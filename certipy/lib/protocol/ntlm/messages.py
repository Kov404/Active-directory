"""
NTLM message parsing and building.

Implements the three NTLM message types from MS-NLMP:
  - NEGOTIATE_MESSAGE   (Type 1) — client -> server
  - CHALLENGE_MESSAGE   (Type 2) — server -> client
  - AUTHENTICATE_MESSAGE (Type 3) — client -> server

References:
  [MS-NLMP] 2.2.1.1  NEGOTIATE_MESSAGE
  [MS-NLMP] 2.2.1.2  CHALLENGE_MESSAGE
  [MS-NLMP] 2.2.1.3  AUTHENTICATE_MESSAGE
"""

import os
import struct
from typing import Optional, Tuple

from .compute import (
    AVPairs,
    compute_lmv2_response,
    compute_ntlmv2_response,
    filetime_now,
    generate_encrypted_session_key,
    kxkey,
    lmowfv2,
    ntowfv2,
    ntowfv2_from_hash,
)
from .constants import (
    NTLMSSP_AV_CHANNEL_BINDINGS,
    NTLMSSP_AV_DNS_DOMAINNAME,
    NTLMSSP_AV_DNS_HOSTNAME,
    NTLMSSP_AV_FLAGS,
    NTLMSSP_AV_TARGET_NAME,
    NTLMSSP_AV_TIMESTAMP,
    NTLMSSP_NEGOTIATE_128,
    NTLMSSP_NEGOTIATE_56,
    NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
    NTLMSSP_NEGOTIATE_KEY_EXCH,
    NTLMSSP_NEGOTIATE_NTLM,
    NTLMSSP_NEGOTIATE_SEAL,
    NTLMSSP_NEGOTIATE_SIGN,
    NTLMSSP_NEGOTIATE_TARGET_INFO,
    NTLMSSP_NEGOTIATE_UNICODE,
    NTLMSSP_NEGOTIATE_VERSION,
    NTLMSSP_REQUEST_TARGET,
    NTLMSSP_SIGNATURE,
)


# ---------------------------------------------------------------------------
# NEGOTIATE_MESSAGE (Type 1)   MS-NLMP 2.2.1.1
# ---------------------------------------------------------------------------

def build_negotiate(flags: Optional[int] = None) -> bytes:
    """
    Build an NTLM NEGOTIATE_MESSAGE.

    Default flags request NTLMv2 with signing/sealing capabilities.
    """
    if flags is None:
        flags = (
            NTLMSSP_NEGOTIATE_UNICODE
            | NTLMSSP_REQUEST_TARGET
            | NTLMSSP_NEGOTIATE_NTLM
            | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
            | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
            | NTLMSSP_NEGOTIATE_SEAL
            | NTLMSSP_NEGOTIATE_SIGN
            | NTLMSSP_NEGOTIATE_128
            | NTLMSSP_NEGOTIATE_56
            | NTLMSSP_NEGOTIATE_KEY_EXCH
            | NTLMSSP_NEGOTIATE_TARGET_INFO
            | NTLMSSP_NEGOTIATE_VERSION
        )

    # Negotiate message: Signature(8) + MessageType(4) + NegotiateFlags(4)
    # + DomainNameFields(8) + WorkstationFields(8) [+ Version(8)]
    msg = NTLMSSP_SIGNATURE
    msg += struct.pack("<I", 1)       # MessageType = NEGOTIATE
    msg += struct.pack("<I", flags)
    # DomainNameFields: Len(2) + MaxLen(2) + Offset(4)
    msg += struct.pack("<HHI", 0, 0, 0)
    # WorkstationFields: Len(2) + MaxLen(2) + Offset(4)
    msg += struct.pack("<HHI", 0, 0, 0)

    if flags & NTLMSSP_NEGOTIATE_VERSION:
        # Version: Major(1) + Minor(1) + Build(2) + Reserved(3) + NTLMRevision(1)
        # Windows 10 / Server 2019
        msg += struct.pack("<BBHBBB B", 10, 0, 19041, 0, 0, 0, 15)

    return msg


# ---------------------------------------------------------------------------
# CHALLENGE_MESSAGE (Type 2) parser   MS-NLMP 2.2.1.2
# ---------------------------------------------------------------------------

class NTLMChallenge:
    """
    Parsed NTLM CHALLENGE_MESSAGE.

    Attributes:
        flags: Negotiated flags
        server_challenge: 8-byte server challenge
        target_name: Target name string (may be empty)
        target_info: Raw AV_PAIR blob
        av_pairs: Parsed AVPairs object
    """

    def __init__(self, data: bytes):
        if data[:8] != NTLMSSP_SIGNATURE:
            raise ValueError("Invalid NTLM signature")

        msg_type = struct.unpack_from("<I", data, 8)[0]
        if msg_type != 2:
            raise ValueError(f"Expected CHALLENGE (type 2), got type {msg_type}")

        # Target name fields
        tn_len = struct.unpack_from("<H", data, 12)[0]
        tn_offset = struct.unpack_from("<I", data, 16)[0]

        self.flags = struct.unpack_from("<I", data, 20)[0]
        self.server_challenge = data[24:32]

        # Target info fields (at offset 40)
        if len(data) >= 48:
            ti_len = struct.unpack_from("<H", data, 40)[0]
            ti_offset = struct.unpack_from("<I", data, 44)[0]
            self.target_info = data[ti_offset : ti_offset + ti_len]
        else:
            self.target_info = b""

        # Parse target name
        if tn_len > 0 and tn_offset > 0:
            raw = data[tn_offset : tn_offset + tn_len]
            if self.flags & NTLMSSP_NEGOTIATE_UNICODE:
                self.target_name = raw.decode("utf-16-le")
            else:
                self.target_name = raw.decode("ascii", errors="replace")
        else:
            self.target_name = ""

        # Parse AV pairs from target info
        self.av_pairs = AVPairs(self.target_info) if self.target_info else AVPairs()


# ---------------------------------------------------------------------------
# AUTHENTICATE_MESSAGE (Type 3)   MS-NLMP 2.2.1.3
# ---------------------------------------------------------------------------

def build_authenticate(
    challenge: NTLMChallenge,
    user: str,
    password: str,
    domain: str,
    workstation: str = "",
    lmhash: bytes = b"",
    nthash: bytes = b"",
    channel_bindings: Optional[bytes] = None,
    target_spn: Optional[str] = None,
) -> Tuple[bytes, bytes]:
    """
    Build an NTLM AUTHENTICATE_MESSAGE (Type 3).

    Supports NTLMv2 with:
      - Pass-the-password (user/password)
      - Pass-the-hash (lmhash/nthash)
      - Channel bindings (EPA)
      - Target SPN (for relay detection)

    Args:
        challenge: Parsed CHALLENGE_MESSAGE
        user: Username
        password: Password (empty string if using hash)
        domain: Domain name
        workstation: Workstation name (optional)
        lmhash: LM hash bytes (16 bytes, for pass-the-hash)
        nthash: NT hash bytes (16 bytes, for pass-the-hash)
        channel_bindings: MD5 hash of channel bindings struct (16 bytes)
        target_spn: Target SPN string

    Returns:
        (authenticate_message_bytes, exported_session_key)
    """
    flags = challenge.flags

    # Compute response key
    if nthash:
        response_key_nt = ntowfv2_from_hash(nthash, user, domain)
    else:
        response_key_nt = ntowfv2(password, user, domain)

    # Get timestamp from challenge or generate our own
    av_pairs = AVPairs(challenge.target_info) if challenge.target_info else AVPairs()

    time_bytes = av_pairs[NTLMSSP_AV_TIMESTAMP]
    if time_bytes is None:
        time_bytes = filetime_now()

    # Add MIC flag, channel bindings, and target SPN to AV_PAIRS
    if NTLMSSP_AV_FLAGS in av_pairs:
        existing_flags = struct.unpack("<I", av_pairs[NTLMSSP_AV_FLAGS])[0]
        av_pairs[NTLMSSP_AV_FLAGS] = struct.pack("<I", existing_flags | 0x02)
    else:
        av_pairs[NTLMSSP_AV_FLAGS] = struct.pack("<I", 0x02)

    if channel_bindings is not None:
        av_pairs[NTLMSSP_AV_CHANNEL_BINDINGS] = channel_bindings

    if target_spn is not None:
        av_pairs[NTLMSSP_AV_TARGET_NAME] = target_spn.encode("utf-16-le")

    target_info_bytes = av_pairs.to_bytes()

    # Generate client challenge
    client_challenge = os.urandom(8)

    # Compute NTLMv2 response
    nt_challenge_response, session_base_key = compute_ntlmv2_response(
        response_key_nt,
        challenge.server_challenge,
        client_challenge,
        time_bytes,
        target_info_bytes,
    )

    # Compute LMv2 response
    lm_challenge_response = compute_lmv2_response(
        response_key_nt,
        challenge.server_challenge,
        client_challenge,
    )

    # Key exchange
    key_exchange_key = kxkey(
        session_base_key,
        lm_challenge_response,
        challenge.server_challenge,
        flags,
    )

    if flags & NTLMSSP_NEGOTIATE_KEY_EXCH:
        exported_session_key, encrypted_random_session_key = (
            generate_encrypted_session_key(key_exchange_key)
        )
    else:
        exported_session_key = key_exchange_key
        encrypted_random_session_key = b""

    # Encode strings
    if flags & NTLMSSP_NEGOTIATE_UNICODE:
        domain_bytes = domain.encode("utf-16-le")
        user_bytes = user.encode("utf-16-le")
        workstation_bytes = workstation.encode("utf-16-le")
    else:
        domain_bytes = domain.encode("ascii")
        user_bytes = user.encode("ascii")
        workstation_bytes = workstation.encode("ascii")

    # Build the message with security buffer layout
    # Fixed header: 88 bytes (Signature + Type + fields + flags + version + MIC)
    # With MIC: header is 88 bytes
    header_len = 88  # 8 + 4 + (8*6) + 4 + 8 + 16(MIC)

    # Calculate payload offsets
    offset = header_len
    domain_offset = offset
    offset += len(domain_bytes)
    user_offset = offset
    offset += len(user_bytes)
    workstation_offset = offset
    offset += len(workstation_bytes)
    lm_offset = offset
    offset += len(lm_challenge_response)
    nt_offset = offset
    offset += len(nt_challenge_response)
    session_key_offset = offset
    offset += len(encrypted_random_session_key)

    # Build the message
    msg = bytearray()
    msg += NTLMSSP_SIGNATURE                                            # 0: Signature
    msg += struct.pack("<I", 3)                                         # 8: MessageType
    # LmChallengeResponseFields
    msg += struct.pack("<HHI", len(lm_challenge_response),
                       len(lm_challenge_response), lm_offset)          # 12
    # NtChallengeResponseFields
    msg += struct.pack("<HHI", len(nt_challenge_response),
                       len(nt_challenge_response), nt_offset)          # 20
    # DomainNameFields
    msg += struct.pack("<HHI", len(domain_bytes),
                       len(domain_bytes), domain_offset)                # 28
    # UserNameFields
    msg += struct.pack("<HHI", len(user_bytes),
                       len(user_bytes), user_offset)                    # 36
    # WorkstationFields
    msg += struct.pack("<HHI", len(workstation_bytes),
                       len(workstation_bytes), workstation_offset)      # 44
    # EncryptedRandomSessionKeyFields
    msg += struct.pack("<HHI", len(encrypted_random_session_key),
                       len(encrypted_random_session_key),
                       session_key_offset)                              # 52
    # NegotiateFlags
    msg += struct.pack("<I", flags)                                     # 60
    # Version (Windows 10)
    msg += struct.pack("<BBHBBB B", 10, 0, 19041, 0, 0, 0, 15)        # 64
    # MIC (16 bytes, initially zero — filled after message is complete)
    mic_offset = len(msg)
    msg += b"\x00" * 16                                                 # 72

    # Payload
    msg += domain_bytes
    msg += user_bytes
    msg += workstation_bytes
    msg += lm_challenge_response
    msg += nt_challenge_response
    msg += encrypted_random_session_key

    # Compute MIC = HMAC_MD5(ExportedSessionKey, Negotiate + Challenge + Authenticate)
    # We don't have the original negotiate message here, so we skip MIC computation.
    # The caller (ntlm_authenticate) handles MIC if it has the negotiate message.
    # For now, leave MIC as zeros — the caller will fill it in.

    return bytes(msg), exported_session_key


def compute_mic(
    exported_session_key: bytes,
    negotiate_msg: bytes,
    challenge_msg: bytes,
    authenticate_msg: bytes,
) -> bytes:
    """
    Compute the MIC for the AUTHENTICATE_MESSAGE.

    MIC = HMAC_MD5(ExportedSessionKey, ConcatenationOf(NEGOTIATE, CHALLENGE, AUTHENTICATE))

    The AUTHENTICATE_MESSAGE must have its MIC field zeroed before computing.
    """
    import hmac
    import hashlib
    return hmac.new(
        exported_session_key,
        negotiate_msg + challenge_msg + authenticate_msg,
        hashlib.md5,
    ).digest()


def set_mic(authenticate_msg: bytearray, mic: bytes) -> None:
    """Write the MIC into the AUTHENTICATE_MESSAGE at offset 72."""
    authenticate_msg[72:88] = mic


# ---------------------------------------------------------------------------
# High-level convenience: NTLMAuthNegotiate / NTLMAuthChallenge wrappers
# ---------------------------------------------------------------------------

class NTLMAuthNegotiate:
    """
    Mutable wrapper matching impacket's NTLMAuthNegotiate interface.

    Supports dict-style access for "flags" and "os_version", and rebuilds
    the wire bytes lazily on getData().
    """

    _DEFAULT_FLAGS = (
        NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_SEAL
        | NTLMSSP_NEGOTIATE_SIGN
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_56
        | NTLMSSP_NEGOTIATE_KEY_EXCH
        | NTLMSSP_NEGOTIATE_TARGET_INFO
        | NTLMSSP_NEGOTIATE_VERSION
    )

    def __init__(self, flags: Optional[int] = None):
        self._flags = flags if flags is not None else self._DEFAULT_FLAGS
        self._version: Optional[bytes] = None
        self._dirty = True
        self._cached: bytes = b""

    def __getitem__(self, key: str):
        if key == "flags":
            return self._flags
        raise KeyError(key)

    def __setitem__(self, key: str, value) -> None:
        if key == "flags":
            self._flags = value
            self._dirty = True
        elif key == "os_version":
            self._version = value
            self._dirty = True
        else:
            raise KeyError(key)

    def getData(self) -> bytes:
        if self._dirty:
            self._cached = build_negotiate(self._flags)
            self._dirty = False
        return self._cached

    def __bytes__(self) -> bytes:
        return self.getData()


class NTLMAuthChallenge:
    """Wrapper matching impacket's NTLMAuthChallenge interface."""

    def __init__(self, data: bytes = b""):
        self._raw = data
        self._parsed: Optional[NTLMChallenge] = None
        if data:
            self._parsed = NTLMChallenge(data)

    def fromString(self, data: bytes) -> None:
        self._raw = data
        self._parsed = NTLMChallenge(data)

    @property
    def parsed(self) -> NTLMChallenge:
        if self._parsed is None:
            raise ValueError("Challenge message not parsed yet")
        return self._parsed

    def __getitem__(self, key: str):
        p = self.parsed
        if key == "server_challenge" or key == "challenge":
            return p.server_challenge
        elif key == "flags":
            return p.flags
        elif key == "target_info":
            return p.target_info
        elif key == "target_name":
            return p.target_name
        elif key == "TargetInfoFields":
            return p.target_info
        raise KeyError(key)

    def getData(self) -> bytes:
        return self._raw


class NTLMAuthChallengeResponse:
    """
    Wrapper matching impacket's NTLMAuthChallengeResponse interface.

    Wraps pre-built AUTHENTICATE_MESSAGE bytes and provides dict-style
    access to parsed fields (domain_name, user_name, etc.).
    """

    def __init__(self, data: bytes = b""):
        self._data = data
        self._fields: dict = {}
        if data:
            self._parse()

    def fromString(self, data: bytes = b"") -> None:
        self._data = data
        self._fields = {}
        if data:
            self._parse()

    def _parse(self) -> None:
        d = self._data
        if len(d) < 64 or d[:8] != NTLMSSP_SIGNATURE:
            return
        flags = struct.unpack_from("<I", d, 60)[0]

        def _read_field(offset: int) -> bytes:
            flen = struct.unpack_from("<H", d, offset)[0]
            foff = struct.unpack_from("<I", d, offset + 4)[0]
            if flen == 0 or foff == 0:
                return b""
            return d[foff : foff + flen]

        self._fields["lm_response"] = _read_field(12)
        self._fields["nt_response"] = _read_field(20)
        self._fields["domain_name"] = _read_field(28)
        self._fields["user_name"] = _read_field(36)
        self._fields["workstation"] = _read_field(44)
        self._fields["encrypted_random_session_key"] = _read_field(52)
        self._fields["flags"] = flags

    def __getitem__(self, key: str):
        return self._fields[key]

    def getData(self) -> bytes:
        return self._data

    def __bytes__(self) -> bytes:
        return self._data
