"""
NTLM session security: signing, sealing, and MAC operations.

Implements the session security mechanisms from MS-NLMP section 3.4.4:
  - SIGNKEY / SEALKEY derivation
  - SIGN (MAC) computation
  - SEAL (encrypt) and UNSEAL (decrypt)

Supports both:
  - Extended Session Security (ESS) with RC4 or AES
  - Legacy session security (RC4 without ESS)

References:
  [MS-NLMP] 3.4.4    Session Security Details
  [MS-NLMP] 3.4.4.1  SIGNKEY
  [MS-NLMP] 3.4.4.2  SEALKEY
  [MS-NLMP] 3.4.4.2.1 MAC (with ESS)
"""

import hashlib
import hmac
import struct

from Cryptodome.Cipher import ARC4

from .constants import (
    MESSAGE_SIGNATURE_VERSION,
    NTLMSSP_NEGOTIATE_128,
    NTLMSSP_NEGOTIATE_56,
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
    NTLMSSP_NEGOTIATE_KEY_EXCH,
    NTLMSSP_NEGOTIATE_LM_KEY,
    NTLMSSP_NEGOTIATE_SEAL,
)


# ---------------------------------------------------------------------------
# Key derivation  (MS-NLMP 3.4.4.1 / 3.4.4.2)
# ---------------------------------------------------------------------------

def signkey(flags: int, exported_session_key: bytes, mode: str = "client") -> bytes:
    """
    Derive the signing key (MS-NLMP 3.4.4.1).

    Args:
        flags: Negotiated NTLM flags
        exported_session_key: The exported session key (16 bytes)
        mode: "client" or "server"
    """
    if flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY:
        if mode == "client":
            magic = b"session key to client-to-server signing key\x00"
        else:
            magic = b"session key to server-to-client signing key\x00"
        return hashlib.md5(exported_session_key + magic).digest()
    else:
        return b""


def sealkey(flags: int, exported_session_key: bytes, mode: str = "client") -> bytes:
    """
    Derive the sealing key (MS-NLMP 3.4.4.2).

    Args:
        flags: Negotiated NTLM flags
        exported_session_key: The exported session key (16 bytes)
        mode: "client" or "server"
    """
    if flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY:
        if flags & NTLMSSP_NEGOTIATE_128:
            seal_key = exported_session_key
        elif flags & NTLMSSP_NEGOTIATE_56:
            seal_key = exported_session_key[:7]
        else:
            seal_key = exported_session_key[:5]

        if mode == "client":
            magic = b"session key to client-to-server sealing key\x00"
        else:
            magic = b"session key to server-to-client sealing key\x00"
        return hashlib.md5(seal_key + magic).digest()
    elif flags & NTLMSSP_NEGOTIATE_LM_KEY:
        if flags & NTLMSSP_NEGOTIATE_56:
            return exported_session_key[:7] + b"\xa0"
        else:
            return exported_session_key[:5] + b"\xe5\x38\xb0"
    else:
        if flags & NTLMSSP_NEGOTIATE_56:
            return exported_session_key[:7] + b"\xa0"
        elif flags & NTLMSSP_NEGOTIATE_128:
            return exported_session_key
        else:
            return exported_session_key[:5] + b"\xe5\x38\xb0"


# ---------------------------------------------------------------------------
# RC4 handle wrapper (stateful — keystream advances across calls)
# ---------------------------------------------------------------------------

class RC4Handle:
    """
    Stateful RC4 cipher handle.

    MS-NLMP requires a persistent RC4 state across multiple SEAL/UNSEAL
    operations within a session. Each call continues the keystream from
    where the last one left off (unless re-keyed).
    """

    def __init__(self, key: bytes):
        self._cipher = ARC4.new(key)

    def update(self, data: bytes) -> bytes:
        return self._cipher.encrypt(data)

    def reinit(self, key: bytes) -> None:
        self._cipher = ARC4.new(key)


# ---------------------------------------------------------------------------
# MAC (Message Authentication Code)   MS-NLMP 3.4.4.2.1
# ---------------------------------------------------------------------------

def mac(
    flags: int,
    handle: RC4Handle,
    signing_key: bytes,
    seq_num: int,
    message: bytes,
) -> bytes:
    """
    Compute NTLM MAC (message signature).

    Returns the 16-byte NTLMSSP_MESSAGE_SIGNATURE.

    With Extended Session Security (MS-NLMP 3.4.4.2.1):
      Version(4) + Checksum(8) + SeqNum(4)
      Checksum = RC4(SealingKey_handle, HMAC_MD5(SigningKey, SeqNum + Message))[:8]
      SeqNum   = SeqNum (plaintext)

    Without ESS:
      Version(4) + RandomPad(4) + Checksum(4) + SeqNum(4)
    """
    if flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY:
        seq_bytes = struct.pack("<I", seq_num)
        checksum_full = hmac.new(
            signing_key, seq_bytes + message, hashlib.md5
        ).digest()

        if flags & NTLMSSP_NEGOTIATE_SEAL:
            checksum = handle.update(checksum_full[:8])
        else:
            checksum = checksum_full[:8]

        signature = struct.pack("<I", MESSAGE_SIGNATURE_VERSION)
        signature += checksum
        signature += seq_bytes
        return signature
    else:
        # Legacy MAC (MS-NLMP 3.4.4.2.2 — without ESS)
        crc = _crc32(message)
        seq_bytes = struct.pack("<I", seq_num)
        checksum = struct.pack("<I", crc)

        random_pad = handle.update(struct.pack("<I", 0))
        checksum = handle.update(checksum)
        seq_encrypted = handle.update(seq_bytes)

        random_pad = b"\x00\x00\x00\x00"

        signature = struct.pack("<I", MESSAGE_SIGNATURE_VERSION)
        signature += random_pad
        signature += checksum
        signature += seq_encrypted
        return signature


def _crc32(data: bytes) -> int:
    import binascii
    return binascii.crc32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# SEAL / UNSEAL   MS-NLMP 3.4.4
# ---------------------------------------------------------------------------

def seal(
    flags: int,
    handle: RC4Handle,
    signing_key: bytes,
    seq_num: int,
    message: bytes,
) -> tuple:
    """
    Seal (encrypt and sign) a message.

    Returns:
        (sealed_message, signature)
    """
    sealed = handle.update(message)
    signature = mac(flags, handle, signing_key, seq_num, message)
    return sealed, signature


def unseal(
    flags: int,
    handle: RC4Handle,
    signing_key: bytes,
    seq_num: int,
    sealed_message: bytes,
) -> tuple:
    """
    Unseal (decrypt and verify) a message.

    Returns:
        (plaintext, signature)
    """
    plaintext = handle.update(sealed_message)
    signature = mac(flags, handle, signing_key, seq_num, plaintext)
    return plaintext, signature


# ---------------------------------------------------------------------------
# NTLMMessageSignature (matches impacket interface)
# ---------------------------------------------------------------------------

class NTLMMessageSignature:
    """
    Parsed NTLM message signature (16 bytes).

    Attributes:
        version: Signature version (should be 1)
        checksum: 8-byte checksum (ESS) or 4-byte (legacy)
        seq_num: Sequence number
    """

    def __init__(self, data: bytes = b""):
        if data:
            self.from_bytes(data)
        else:
            self.version = MESSAGE_SIGNATURE_VERSION
            self.checksum = b"\x00" * 8
            self.seq_num = 0

    def from_bytes(self, data: bytes) -> None:
        self.version = struct.unpack_from("<I", data, 0)[0]
        self.checksum = data[4:12]
        self.seq_num = struct.unpack_from("<I", data, 12)[0]

    def to_bytes(self) -> bytes:
        return struct.pack("<I", self.version) + self.checksum + struct.pack("<I", self.seq_num)
