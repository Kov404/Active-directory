"""
Kerberos encryption type implementations.

Implements the cipher operations from RFC 3961/3962/4757:
  - RC4-HMAC      (etype 23)   — MS-specific, HMAC-MD5 + RC4
  - AES128-CTS    (etype 17)   — AES128-CTS-HMAC-SHA1-96
  - AES256-CTS    (etype 18)   — AES256-CTS-HMAC-SHA1-96
  - DES-CBC-MD5   (etype 3)    — legacy, for compatibility
  - DES3-CBC-SHA1 (etype 16)   — 3DES-CBC-SHA1-KD

References:
  RFC 3961   — Encryption and Checksum Specifications for Kerberos 5
  RFC 3962   — AES Encryption for Kerberos 5
  RFC 4757   — The RC4-HMAC Kerberos Encryption Types
"""

import hashlib
import hmac
import os
import struct
from typing import Dict, Optional, Type

from Cryptodome.Cipher import AES, ARC4, DES, DES3


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class InvalidChecksum(ValueError):
    pass


# ---------------------------------------------------------------------------
# Key class  (matches impacket.krb5.crypto.Key)
# ---------------------------------------------------------------------------

class Key:
    def __init__(self, enctype: int, contents: bytes):
        self.enctype = enctype
        self.contents = contents

    def __repr__(self) -> str:
        return f"Key(enctype={self.enctype}, len={len(self.contents)})"


# ---------------------------------------------------------------------------
# nfold (RFC 3961 §5.1)
# ---------------------------------------------------------------------------

def _nfold(value: bytes, nbits: int) -> bytes:
    nbytes = nbits // 8

    def _rotate_right(data: bytes, nbits_rot: int) -> bytes:
        num_bytes = len(data)
        total_bits = num_bytes * 8
        nbits_rot %= total_bits
        byte_shift = nbits_rot // 8
        bit_shift = nbits_rot % 8
        result = bytearray(num_bytes)
        for i in range(num_bytes):
            src_idx = (i - byte_shift) % num_bytes
            result[i] = (
                ((data[src_idx] >> bit_shift) |
                 (data[(src_idx - 1) % num_bytes] << (8 - bit_shift)))
                & 0xFF
            )
        return bytes(result)

    slen = len(value)
    lcm_val = nbytes * slen // _gcd(nbytes, slen)

    result = bytearray(nbytes)
    carry = 0
    for i in range(lcm_val - 1, -1, -1):
        rotated = _rotate_right(value, 13 * (i // slen))
        byte_val = rotated[i % slen]
        carry += result[i % nbytes] + byte_val
        result[i % nbytes] = carry & 0xFF
        carry >>= 8

    while carry:
        for i in range(nbytes - 1, -1, -1):
            carry += result[i]
            result[i] = carry & 0xFF
            carry >>= 8

    return bytes(result)


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


# ---------------------------------------------------------------------------
# AES key derivation (RFC 3961 §5.3)
# ---------------------------------------------------------------------------

def _aes_derive_key(key: bytes, constant: bytes, nbytes: int) -> bytes:
    """DK(Key, Constant) = random-to-key(DR(Key, Constant))"""
    return _aes_dr(key, constant, nbytes)


def _aes_dr(key: bytes, constant: bytes, nbytes: int) -> bytes:
    """DR(Key, Constant) — derive random data."""
    block_size = 16  # AES block size
    folded = _nfold(constant, block_size * 8)

    result = b""
    cipher = AES.new(key, AES.MODE_ECB)
    ki = folded
    while len(result) < nbytes:
        ki = cipher.encrypt(ki)
        result += ki

    return result[:nbytes]


# ---------------------------------------------------------------------------
# AES-CTS (Cipher Text Stealing) mode — RFC 3962 §5
# ---------------------------------------------------------------------------

def _aes_cts_encrypt(key: bytes, plaintext: bytes, iv: bytes = None) -> bytes:
    if iv is None:
        iv = bytes(16)
    block_size = 16

    if len(plaintext) == block_size:
        return AES.new(key, AES.MODE_CBC, iv).encrypt(plaintext)

    # Pad to multiple of block_size
    nblocks = (len(plaintext) + block_size - 1) // block_size
    padded = plaintext.ljust(nblocks * block_size, b"\x00")

    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(padded)

    # CTS: swap the last two blocks and truncate
    second_last = encrypted[-2 * block_size:-block_size]
    last = encrypted[-block_size:]
    trimmed_last = second_last[:len(plaintext) - (nblocks - 1) * block_size]

    return encrypted[:-2 * block_size] + last + trimmed_last


def _aes_cts_decrypt(key: bytes, ciphertext: bytes, iv: bytes = None) -> bytes:
    if iv is None:
        iv = bytes(16)
    block_size = 16

    if len(ciphertext) == block_size:
        return AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)

    nblocks = (len(ciphertext) + block_size - 1) // block_size
    last_block_len = len(ciphertext) - (nblocks - 1) * block_size

    # Split into: everything before last 2 blocks, second-to-last, last
    if nblocks > 2:
        initial = ciphertext[:-(last_block_len + block_size)]
    else:
        initial = b""
    second_last = ciphertext[len(initial):len(initial) + block_size]
    last = ciphertext[len(initial) + block_size:]

    # Decrypt second-to-last block to get pad
    if initial:
        prev_iv = AES.new(key, AES.MODE_CBC, iv).encrypt(
            initial.ljust(len(initial), b"\x00")
        )[-block_size:]
    elif len(initial) == 0 and nblocks == 2:
        prev_iv = iv
    else:
        prev_iv = iv

    # Decrypt second-to-last block with ECB to get the padding info
    decrypted_second_last = AES.new(key, AES.MODE_ECB).decrypt(second_last)

    # Reconstruct the last block by padding with decrypted bytes
    last_padded = last + decrypted_second_last[last_block_len:]

    # Now decrypt in CBC with correct ordering
    reordered = initial + last_padded + second_last
    decrypted = AES.new(key, AES.MODE_CBC, iv).decrypt(reordered)

    return decrypted[:len(ciphertext)]


# ---------------------------------------------------------------------------
# RC4-HMAC (etype 23) — RFC 4757
# ---------------------------------------------------------------------------

class _RC4:
    enctype = 23
    keysize = 16
    seedsize = 16

    @classmethod
    def encrypt(cls, key: Key, keyusage: int, plaintext: bytes,
                confounder: Optional[bytes] = None) -> bytes:
        if confounder is None:
            confounder = os.urandom(8)

        k1 = hmac.new(key.contents, struct.pack("<I", keyusage), hashlib.md5).digest()
        cksum = hmac.new(k1, confounder + plaintext, hashlib.md5).digest()
        k3 = hmac.new(k1, cksum, hashlib.md5).digest()
        encrypted = ARC4.new(k3).encrypt(confounder + plaintext)
        return cksum + encrypted

    @classmethod
    def decrypt(cls, key: Key, keyusage: int, ciphertext: bytes) -> bytes:
        if len(ciphertext) < 24:
            raise ValueError("RC4-HMAC ciphertext too short")

        cksum = ciphertext[:16]
        encrypted = ciphertext[16:]

        k1 = hmac.new(key.contents, struct.pack("<I", keyusage), hashlib.md5).digest()
        k3 = hmac.new(k1, cksum, hashlib.md5).digest()
        decrypted = ARC4.new(k3).encrypt(encrypted)

        # Verify checksum
        expected = hmac.new(k1, decrypted, hashlib.md5).digest()
        if not hmac.compare_digest(cksum, expected):
            raise InvalidChecksum("RC4-HMAC checksum verification failed")

        return decrypted[8:]  # strip confounder

    @classmethod
    def string_to_key(cls, string: str, salt: str, params: Optional[bytes] = None) -> Key:
        from Cryptodome.Hash import MD4
        h = MD4.new()
        h.update(string.encode("utf-16-le"))
        return Key(cls.enctype, h.digest())

    @classmethod
    def random_to_key(cls, seed: bytes) -> Key:
        return Key(cls.enctype, seed)

    @classmethod
    def prf(cls, key: Key, string: bytes) -> bytes:
        return hmac.new(key.contents, string, hashlib.sha1).digest()


# ---------------------------------------------------------------------------
# AES128-CTS-HMAC-SHA1-96 (etype 17) — RFC 3962
# ---------------------------------------------------------------------------

class _AES128CTS:
    enctype = 17
    keysize = 16
    seedsize = 16
    blocksize = 16
    padsize = 1
    macsize = 12
    hashmod = hashlib.sha1

    @classmethod
    def string_to_key(cls, string: str, salt: str, params: Optional[bytes] = None) -> Key:
        iterations = 4096
        if params:
            iterations = struct.unpack(">I", params[:4])[0]

        password = string.encode("utf-8")
        salt_bytes = salt.encode("utf-8")

        tkey = hashlib.pbkdf2_hmac("sha1", password, salt_bytes, iterations, dklen=cls.keysize)
        return cls.random_to_key(_aes_derive_key(tkey, b"kerberos", cls.keysize))

    @classmethod
    def random_to_key(cls, seed: bytes) -> Key:
        return Key(cls.enctype, seed[:cls.keysize])

    @classmethod
    def encrypt(cls, key: Key, keyusage: int, plaintext: bytes,
                confounder: Optional[bytes] = None) -> bytes:
        ki = _aes_derive_key(key.contents, _usage_ki(keyusage), cls.keysize)
        ke = _aes_derive_key(key.contents, _usage_ke(keyusage), cls.keysize)

        if confounder is None:
            confounder = os.urandom(cls.blocksize)

        payload = confounder + plaintext
        checksum = hmac.new(ki, payload, cls.hashmod).digest()[:cls.macsize]
        encrypted = _aes_cts_encrypt(ke, payload)
        return encrypted + checksum

    @classmethod
    def decrypt(cls, key: Key, keyusage: int, ciphertext: bytes) -> bytes:
        ki = _aes_derive_key(key.contents, _usage_ki(keyusage), cls.keysize)
        ke = _aes_derive_key(key.contents, _usage_ke(keyusage), cls.keysize)

        if len(ciphertext) < cls.blocksize + cls.macsize:
            raise ValueError("AES ciphertext too short")

        encrypted = ciphertext[:-cls.macsize]
        their_cksum = ciphertext[-cls.macsize:]

        decrypted = _aes_cts_decrypt(ke, encrypted)
        our_cksum = hmac.new(ki, decrypted, cls.hashmod).digest()[:cls.macsize]

        if not hmac.compare_digest(our_cksum, their_cksum):
            raise InvalidChecksum("AES-CTS checksum verification failed")

        return decrypted[cls.blocksize:]  # strip confounder

    @classmethod
    def basic_encrypt(cls, key: Key, plaintext: bytes) -> bytes:
        return _aes_cts_encrypt(key.contents, plaintext)

    @classmethod
    def basic_decrypt(cls, key: Key, ciphertext: bytes) -> bytes:
        return _aes_cts_decrypt(key.contents, ciphertext)

    @classmethod
    def prf(cls, key: Key, string: bytes) -> bytes:
        return hmac.new(key.contents, _nfold(string, cls.blocksize * 8),
                        cls.hashmod).digest()

    @classmethod
    def derive(cls, key: Key, constant: bytes) -> Key:
        return Key(cls.enctype, _aes_derive_key(key.contents, constant, cls.keysize))


# ---------------------------------------------------------------------------
# AES256-CTS-HMAC-SHA1-96 (etype 18) — RFC 3962
# ---------------------------------------------------------------------------

class _AES256CTS(_AES128CTS):
    enctype = 18
    keysize = 32
    seedsize = 32

    @classmethod
    def random_to_key(cls, seed: bytes) -> Key:
        return Key(cls.enctype, seed[:cls.keysize])

    @classmethod
    def derive(cls, key: Key, constant: bytes) -> Key:
        return Key(cls.enctype, _aes_derive_key(key.contents, constant, cls.keysize))


# ---------------------------------------------------------------------------
# DES-CBC-MD5 (etype 3) — RFC 3961, legacy
# ---------------------------------------------------------------------------

class _DESCBC:
    enctype = 3
    keysize = 8
    seedsize = 8
    blocksize = 8

    @classmethod
    def encrypt(cls, key: Key, keyusage: int, plaintext: bytes,
                confounder: Optional[bytes] = None) -> bytes:
        if confounder is None:
            confounder = os.urandom(8)
        payload = confounder + b"\x00" * 16 + plaintext
        # Pad to 8-byte boundary
        pad_len = (8 - len(payload) % 8) % 8
        payload += bytes(pad_len)
        # Compute MD5 checksum and insert
        cksum = hashlib.md5(payload).digest()
        payload = payload[:8] + cksum + payload[24:]
        return DES.new(key.contents, DES.MODE_CBC, bytes(8)).encrypt(payload)

    @classmethod
    def decrypt(cls, key: Key, keyusage: int, ciphertext: bytes) -> bytes:
        decrypted = DES.new(key.contents, DES.MODE_CBC, bytes(8)).decrypt(ciphertext)
        return decrypted[24:]

    @classmethod
    def string_to_key(cls, string: str, salt: str, params: Optional[bytes] = None) -> Key:
        data = (string + salt).encode("utf-8")
        return Key(cls.enctype, _des_string_to_key(data))

    @classmethod
    def random_to_key(cls, seed: bytes) -> Key:
        return Key(cls.enctype, seed[:8])

    @classmethod
    def prf(cls, key: Key, string: bytes) -> bytes:
        return hmac.new(key.contents, string, hashlib.sha1).digest()


def _des_string_to_key(data: bytes) -> bytes:
    """DES string-to-key (simplified)."""
    data = data.ljust(8, b"\x00")[:8]
    # Apply parity
    result = bytearray(8)
    for i in range(8):
        result[i] = (data[i] & 0xFE)
    return bytes(result)


# ---------------------------------------------------------------------------
# DES3-CBC-SHA1-KD (etype 16) — RFC 3961
# ---------------------------------------------------------------------------

class _DES3CBC:
    enctype = 16
    keysize = 24
    seedsize = 21
    blocksize = 8
    macsize = 20

    @classmethod
    def encrypt(cls, key: Key, keyusage: int, plaintext: bytes,
                confounder: Optional[bytes] = None) -> bytes:
        ki = cls._derive_key(key, struct.pack(">IB", keyusage, 0x55))
        ke = cls._derive_key(key, struct.pack(">IB", keyusage, 0xAA))

        if confounder is None:
            confounder = os.urandom(cls.blocksize)

        payload = confounder + plaintext
        pad_len = (cls.blocksize - len(payload) % cls.blocksize) % cls.blocksize
        payload += bytes(pad_len)

        cksum = hmac.new(ki, payload, hashlib.sha1).digest()
        encrypted = DES3.new(ke, DES3.MODE_CBC, bytes(cls.blocksize)).encrypt(payload)
        return encrypted + cksum

    @classmethod
    def decrypt(cls, key: Key, keyusage: int, ciphertext: bytes) -> bytes:
        ki = cls._derive_key(key, struct.pack(">IB", keyusage, 0x55))
        ke = cls._derive_key(key, struct.pack(">IB", keyusage, 0xAA))

        encrypted = ciphertext[:-cls.macsize]
        their_cksum = ciphertext[-cls.macsize:]

        decrypted = DES3.new(ke, DES3.MODE_CBC, bytes(cls.blocksize)).decrypt(encrypted)
        our_cksum = hmac.new(ki, decrypted, hashlib.sha1).digest()

        if not hmac.compare_digest(our_cksum, their_cksum):
            raise InvalidChecksum("DES3-CBC-SHA1 checksum verification failed")

        return decrypted[cls.blocksize:]

    @classmethod
    def string_to_key(cls, string: str, salt: str, params: Optional[bytes] = None) -> Key:
        s = _nfold((string + salt).encode("utf-8"), cls.seedsize * 8)
        return cls.random_to_key(s)

    @classmethod
    def random_to_key(cls, seed: bytes) -> Key:
        key = DES3.adjust_key_parity(seed[:cls.keysize])
        return Key(cls.enctype, key)

    @classmethod
    def _derive_key(cls, key: Key, constant: bytes) -> bytes:
        folded = _nfold(constant, cls.blocksize * 8)
        result = b""
        cipher = DES3.new(key.contents, DES3.MODE_ECB)
        ki = folded
        while len(result) < cls.keysize:
            ki = cipher.encrypt(ki)
            result += ki
        dk = DES3.adjust_key_parity(result[:cls.keysize])
        return dk

    @classmethod
    def prf(cls, key: Key, string: bytes) -> bytes:
        return hmac.new(key.contents, string, hashlib.sha1).digest()


# ---------------------------------------------------------------------------
# Key usage constants for AES key derivation
# ---------------------------------------------------------------------------

def _usage_ke(keyusage: int) -> bytes:
    return struct.pack(">IB", keyusage, 0xAA)


def _usage_ki(keyusage: int) -> bytes:
    return struct.pack(">IB", keyusage, 0x55)


# ---------------------------------------------------------------------------
# Encryption type table
# ---------------------------------------------------------------------------

_enctype_table: Dict[int, type] = {
    3: _DESCBC,
    16: _DES3CBC,
    17: _AES128CTS,
    18: _AES256CTS,
    23: _RC4,
}
