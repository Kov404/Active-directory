"""
NTLMv2 response computation and key derivation.

Implements the core cryptographic operations from MS-NLMP section 3.3:
  - NTOWFv2 / LMOWFv2  (password hashing)
  - NTLMv2 response     (challenge response)
  - Session base key    (session key derivation)
  - Key exchange        (exported session key encryption)

References:
  [MS-NLMP] 3.3.1  NTLM v2 Authentication
  [MS-NLMP] 3.3.2  Session Security
  [MS-NLMP] 3.4.4  AUTHENTICATE_MESSAGE
"""

import hashlib
import hmac
import os
import struct
import time
from typing import Optional, Tuple

from Cryptodome.Cipher import ARC4, DES

from .constants import (
    NTLMSSP_AV_CHANNEL_BINDINGS,
    NTLMSSP_AV_DNS_DOMAINNAME,
    NTLMSSP_AV_EOL,
    NTLMSSP_AV_FLAGS,
    NTLMSSP_AV_TARGET_NAME,
    NTLMSSP_AV_TIMESTAMP,
    NTLMSSP_NEGOTIATE_KEY_EXCH,
)


# ---------------------------------------------------------------------------
# Low-level hash primitives
# ---------------------------------------------------------------------------

def _md4(data: bytes) -> bytes:
    from Cryptodome.Hash import MD4
    h = MD4.new()
    h.update(data)
    return h.digest()


def _md5(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


def _hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def _rc4(key: bytes, data: bytes) -> bytes:
    return ARC4.new(key).encrypt(data)


def _des_ecb(key_7: bytes, data: bytes) -> bytes:
    """DES-ECB encrypt with a 7-byte key expanded to 8 bytes (parity bits)."""
    key_8 = _expand_des_key(key_7)
    return DES.new(key_8, DES.MODE_ECB).encrypt(data)


def _expand_des_key(key_7: bytes) -> bytes:
    """Expand 7-byte key to 8-byte DES key with parity bits."""
    k = bytearray(8)
    k[0] = key_7[0] >> 1
    k[1] = ((key_7[0] & 0x01) << 6) | (key_7[1] >> 2)
    k[2] = ((key_7[1] & 0x03) << 5) | (key_7[2] >> 3)
    k[3] = ((key_7[2] & 0x07) << 4) | (key_7[3] >> 4)
    k[4] = ((key_7[3] & 0x0F) << 3) | (key_7[4] >> 5)
    k[5] = ((key_7[4] & 0x1F) << 2) | (key_7[5] >> 6)
    k[6] = ((key_7[5] & 0x3F) << 1) | (key_7[6] >> 7)
    k[7] = key_7[6] & 0x7F
    for i in range(8):
        k[i] = (k[i] << 1) & 0xFE
    return bytes(k)


# ---------------------------------------------------------------------------
# Password hashing  (MS-NLMP 3.3.1)
# ---------------------------------------------------------------------------

def compute_nthash(password: str) -> bytes:
    """NT hash = MD4(UTF-16LE(password))."""
    return _md4(password.encode("utf-16-le"))


def compute_lmhash(password: str) -> bytes:
    """LM hash (legacy, kept for compatibility)."""
    lm_pw = password.upper().encode("latin-1").ljust(14, b"\x00")[:14]
    magic = b"KGS!@#$%"
    return _des_ecb(lm_pw[:7], magic) + _des_ecb(lm_pw[7:14], magic)


def ntowfv2(password: str, user: str, domain: str) -> bytes:
    """
    NTOWFv2: HMAC_MD5(NT_HASH, UNICODE(UPPER(User) + Domain))

    This is the response key used for NTLMv2 authentication.
    """
    nt_hash = compute_nthash(password)
    identity = (user.upper() + domain).encode("utf-16-le")
    return _hmac_md5(nt_hash, identity)


def ntowfv2_from_hash(nt_hash: bytes, user: str, domain: str) -> bytes:
    """NTOWFv2 using a pre-computed NT hash (pass-the-hash)."""
    identity = (user.upper() + domain).encode("utf-16-le")
    return _hmac_md5(nt_hash, identity)


def lmowfv2(password: str, user: str, domain: str) -> bytes:
    """LMOWFv2 is identical to NTOWFv2 (MS-NLMP 3.3.1)."""
    return ntowfv2(password, user, domain)


# ---------------------------------------------------------------------------
# NTLMv2 response computation  (MS-NLMP 3.3.2)
# ---------------------------------------------------------------------------

def compute_ntlmv2_response(
    response_key_nt: bytes,
    server_challenge: bytes,
    client_challenge: bytes,
    time_bytes: bytes,
    target_info: bytes,
) -> Tuple[bytes, bytes]:
    """
    Compute NTLMv2 response and session base key.

    Args:
        response_key_nt: Output of NTOWFv2
        server_challenge: 8-byte challenge from CHALLENGE_MESSAGE
        client_challenge: 8-byte random client challenge
        time_bytes: 8-byte FILETIME timestamp
        target_info: AV_PAIR blob from CHALLENGE_MESSAGE

    Returns:
        (nt_challenge_response, session_base_key)

    Per MS-NLMP 3.3.2:
      temp = Concat(0x01, 0x01, Z(6), Time, ClientChallenge, Z(4), AvPairs, Z(4))
      NtProofStr = HMAC_MD5(ResponseKeyNT, Concat(ServerChallenge, temp))
      NtChallengeResponse = Concat(NtProofStr, temp)
      SessionBaseKey = HMAC_MD5(ResponseKeyNT, NtProofStr)
    """
    # Build the temp blob (CLIENT_CHALLENGE structure, MS-NLMP 2.2.2.7)
    temp = b"\x01"           # RespType
    temp += b"\x01"          # HiRespType
    temp += b"\x00" * 6      # Reserved1
    temp += time_bytes       # TimeStamp (8 bytes FILETIME)
    temp += client_challenge # ChallengeFromClient (8 bytes)
    temp += b"\x00" * 4      # Reserved2
    temp += target_info      # AvPairs
    temp += b"\x00" * 4      # Reserved3

    # NtProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge + temp)
    nt_proof_str = _hmac_md5(response_key_nt, server_challenge + temp)

    # NtChallengeResponse = NtProofStr + temp
    nt_challenge_response = nt_proof_str + temp

    # SessionBaseKey = HMAC_MD5(ResponseKeyNT, NtProofStr)
    session_base_key = _hmac_md5(response_key_nt, nt_proof_str)

    return nt_challenge_response, session_base_key


def compute_lmv2_response(
    response_key_nt: bytes,
    server_challenge: bytes,
    client_challenge: bytes,
) -> bytes:
    """
    Compute LMv2 response.

    LmChallengeResponse = HMAC_MD5(ResponseKeyNT, ServerChallenge + ClientChallenge) + ClientChallenge
    """
    proof = _hmac_md5(response_key_nt, server_challenge + client_challenge)
    return proof + client_challenge


# ---------------------------------------------------------------------------
# Key exchange  (MS-NLMP 3.4.4)
# ---------------------------------------------------------------------------

def kxkey(
    session_base_key: bytes,
    lm_challenge_response: bytes,
    server_challenge: bytes,
    flags: int,
) -> bytes:
    """
    Key Exchange Key derivation.

    For NTLMv2, KXKEY = SessionBaseKey (MS-NLMP 3.4.4).
    """
    # NTLMv2: KXKEY == SessionBaseKey (MS-NLMP 3.4.4, case NTLMv2)
    return session_base_key


def generate_encrypted_session_key(
    key_exchange_key: bytes,
    exported_session_key: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    """
    Generate and encrypt the session key for key exchange.

    If NTLMSSP_NEGOTIATE_KEY_EXCH is set:
      ExportedSessionKey = NONCE(16)
      EncryptedRandomSessionKey = RC4K(KeyExchangeKey, ExportedSessionKey)
    Else:
      ExportedSessionKey = KeyExchangeKey
      EncryptedRandomSessionKey = empty

    Returns:
        (exported_session_key, encrypted_random_session_key)
    """
    if exported_session_key is None:
        exported_session_key = os.urandom(16)
    encrypted = _rc4(key_exchange_key, exported_session_key)
    return exported_session_key, encrypted


# ---------------------------------------------------------------------------
# AV_PAIR helpers
# ---------------------------------------------------------------------------

class AVPairs:
    """
    Parser and builder for NTLM AV_PAIR structures.

    AV_PAIR format (MS-NLMP 2.2.2.1):
      AvId    (2 bytes LE)
      AvLen   (2 bytes LE)
      Value   (AvLen bytes)
    Terminated by MsvAvEOL (AvId=0, AvLen=0).
    """

    def __init__(self, data: Optional[bytes] = None):
        self._pairs: dict[int, bytes] = {}
        if data is not None:
            self._parse(data)

    def _parse(self, data: bytes) -> None:
        offset = 0
        while offset + 4 <= len(data):
            av_id = struct.unpack_from("<H", data, offset)[0]
            av_len = struct.unpack_from("<H", data, offset + 2)[0]
            offset += 4
            if av_id == NTLMSSP_AV_EOL:
                break
            value = data[offset : offset + av_len]
            self._pairs[av_id] = value
            offset += av_len

    def __getitem__(self, av_id: int) -> Optional[bytes]:
        return self._pairs.get(av_id)

    def __setitem__(self, av_id: int, value: bytes) -> None:
        self._pairs[av_id] = value

    def __contains__(self, av_id: int) -> bool:
        return av_id in self._pairs

    def __delitem__(self, av_id: int) -> None:
        self._pairs.pop(av_id, None)

    def get_string(self, av_id: int) -> Optional[str]:
        val = self._pairs.get(av_id)
        if val is None:
            return None
        return val.decode("utf-16-le")

    def to_bytes(self) -> bytes:
        result = b""
        for av_id, value in self._pairs.items():
            result += struct.pack("<HH", av_id, len(value))
            result += value
        result += struct.pack("<HH", NTLMSSP_AV_EOL, 0)
        return result


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

def filetime_now() -> bytes:
    """Current time as 8-byte Windows FILETIME (100-ns intervals since 1601-01-01)."""
    # Unix epoch in Windows FILETIME ticks
    EPOCH_DIFF = 116444736000000000
    ticks = int(time.time() * 10_000_000) + EPOCH_DIFF
    return struct.pack("<Q", ticks)
