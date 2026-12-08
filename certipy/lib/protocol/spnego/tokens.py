"""
SPNEGO (Simple and Protected GSSAPI Negotiation) token handling.

Implements NegTokenInit and NegTokenResp for NTLM/Kerberos negotiation.

References:
  RFC 4178   — SPNEGO
  RFC 2743   — GSS-API
  MS-SPNG    — Microsoft SPNEGO extensions
"""

import struct
from typing import List, Optional


# ---------------------------------------------------------------------------
# OIDs
# ---------------------------------------------------------------------------

OID_SPNEGO    = b"\x06\x06\x2b\x06\x01\x05\x05\x02"  # 1.3.6.1.5.5.2
OID_NTLMSSP   = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"  # 1.3.6.1.4.1.311.2.2.10
OID_KRB5      = b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"  # 1.2.840.113554.1.2.2
OID_KRB5_U2U  = b"\x06\x0a\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x03"  # 1.2.840.113554.1.2.2.3
OID_MS_KRB5   = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x1e"  # 1.3.6.1.4.1.311.2.2.30
OID_NEGOEX    = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"  # Same as NTLMSSP in some contexts


# ---------------------------------------------------------------------------
# ASN.1 DER helpers (minimal — just what SPNEGO needs)
# ---------------------------------------------------------------------------

def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    elif length < 0x100:
        return b"\x81" + bytes([length])
    elif length < 0x10000:
        return b"\x82" + struct.pack(">H", length)
    elif length < 0x1000000:
        return b"\x83" + struct.pack(">I", length)[1:]
    else:
        return b"\x84" + struct.pack(">I", length)


def _decode_length(data: bytes, offset: int) -> tuple:
    """Returns (length, bytes_consumed)."""
    first = data[offset]
    if first < 0x80:
        return first, 1
    num_bytes = first & 0x7F
    if num_bytes == 1:
        return data[offset + 1], 2
    elif num_bytes == 2:
        return struct.unpack_from(">H", data, offset + 1)[0], 3
    elif num_bytes == 3:
        return int.from_bytes(data[offset + 1 : offset + 4], "big"), 4
    elif num_bytes == 4:
        return struct.unpack_from(">I", data, offset + 1)[0], 5
    raise ValueError(f"Unsupported length encoding: {num_bytes} bytes")


def _wrap_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _encode_length(len(value)) + value


def _wrap_context(tag_num: int, value: bytes) -> bytes:
    """Context-specific [tag_num] EXPLICIT wrapper."""
    return _wrap_tlv(0xA0 | tag_num, value)


def _wrap_sequence(value: bytes) -> bytes:
    return _wrap_tlv(0x30, value)


def _wrap_octet_string(value: bytes) -> bytes:
    return _wrap_tlv(0x04, value)


def _wrap_enum(value: int) -> bytes:
    return _wrap_tlv(0x0A, bytes([value]))


# ---------------------------------------------------------------------------
# NegTokenInit (MS-SPNG 2.2.1)
# ---------------------------------------------------------------------------

def build_neg_token_init(
    mech_types: Optional[List[bytes]] = None,
    mech_token: Optional[bytes] = None,
) -> bytes:
    """
    Build a SPNEGO NegTokenInit wrapped in a GSS-API InitialContextToken.

    Args:
        mech_types: List of mechanism OIDs (default: NTLMSSP)
        mech_token: The mechanism-specific token (e.g., NTLM NEGOTIATE)

    Returns:
        Complete GSS-API token bytes
    """
    if mech_types is None:
        mech_types = [OID_NTLMSSP]

    # MechTypeList ::= SEQUENCE OF MechType (OIDs)
    mech_list = b""
    for oid in mech_types:
        mech_list += oid
    mech_list_seq = _wrap_sequence(mech_list)

    # NegTokenInit ::= SEQUENCE {
    #   mechTypes   [0] MechTypeList,
    #   mechToken   [2] OCTET STRING OPTIONAL
    # }
    inner = _wrap_context(0, mech_list_seq)
    if mech_token is not None:
        inner += _wrap_context(2, _wrap_octet_string(mech_token))

    neg_token_init = _wrap_sequence(inner)

    # Wrap in GSS-API InitialContextToken:
    #   [APPLICATION 0] IMPLICIT SEQUENCE {
    #     thisMech  OID (SPNEGO),
    #     innerToken  NegotiationToken
    #   }
    # NegotiationToken is CHOICE — negTokenInit is [0]
    neg_token = _wrap_context(0, neg_token_init)

    gss_inner = OID_SPNEGO + neg_token
    gss_token = bytes([0x60]) + _encode_length(len(gss_inner)) + gss_inner

    return gss_token


# ---------------------------------------------------------------------------
# NegTokenResp (MS-SPNG 2.2.2) — parser
# ---------------------------------------------------------------------------

class NegTokenResp:
    """
    Parsed SPNEGO NegTokenResp.

    Attributes:
        neg_state: Negotiation state (0=accept-completed, 1=accept-incomplete, 2=reject)
        supported_mech: Supported mechanism OID bytes
        response_token: Mechanism-specific response token
        mech_list_mic: Mechanism list MIC
    """

    def __init__(self, data: bytes):
        self.neg_state: Optional[int] = None
        self.supported_mech: Optional[bytes] = None
        self.response_token: Optional[bytes] = None
        self.mech_list_mic: Optional[bytes] = None
        self._parse(data)

    def _parse(self, data: bytes) -> None:
        offset = 0

        # May be wrapped in GSS-API or start directly with NegTokenResp [1]
        if offset < len(data) and data[offset] == 0x60:
            # GSS-API wrapper — skip APPLICATION 0
            offset += 1
            gss_len, consumed = _decode_length(data, offset)
            offset += consumed
            # Skip OID
            if data[offset] == 0x06:
                oid_len = data[offset + 1]
                offset += 2 + oid_len

        # NegotiationToken CHOICE
        # negTokenResp [1] NegTokenResp
        if offset < len(data) and data[offset] == 0xA1:
            offset += 1
            resp_len, consumed = _decode_length(data, offset)
            offset += consumed

        # NegTokenResp ::= SEQUENCE { ... }
        if offset < len(data) and data[offset] == 0x30:
            offset += 1
            seq_len, consumed = _decode_length(data, offset)
            offset += consumed
            end = offset + seq_len

            while offset < end:
                tag = data[offset]
                offset += 1
                field_len, consumed = _decode_length(data, offset)
                offset += consumed
                field_data = data[offset : offset + field_len]
                offset += field_len

                if tag == 0xA0:   # negState [0] ENUMERATED
                    # ENUMERATED is inside the context wrapper
                    if field_data[0] == 0x0A and len(field_data) >= 3:
                        self.neg_state = field_data[2]
                elif tag == 0xA1: # supportedMech [1] OID
                    self.supported_mech = field_data
                elif tag == 0xA2: # responseToken [2] OCTET STRING
                    # Unwrap OCTET STRING
                    if field_data[0] == 0x04:
                        inner_len, consumed = _decode_length(field_data, 1)
                        self.response_token = field_data[1 + consumed : 1 + consumed + inner_len]
                    else:
                        self.response_token = field_data
                elif tag == 0xA3: # mechListMIC [3] OCTET STRING
                    if field_data[0] == 0x04:
                        inner_len, consumed = _decode_length(field_data, 1)
                        self.mech_list_mic = field_data[1 + consumed : 1 + consumed + inner_len]
                    else:
                        self.mech_list_mic = field_data


def build_neg_token_resp(
    neg_state: Optional[int] = None,
    supported_mech: Optional[bytes] = None,
    response_token: Optional[bytes] = None,
    mech_list_mic: Optional[bytes] = None,
) -> bytes:
    """
    Build a SPNEGO NegTokenResp.

    Args:
        neg_state: 0=accept-completed, 1=accept-incomplete, 2=reject
        supported_mech: Mechanism OID bytes
        response_token: Mechanism-specific token
        mech_list_mic: MIC bytes

    Returns:
        NegTokenResp bytes (without GSS-API wrapper)
    """
    inner = b""
    if neg_state is not None:
        inner += _wrap_context(0, _wrap_enum(neg_state))
    if supported_mech is not None:
        inner += _wrap_context(1, supported_mech)
    if response_token is not None:
        inner += _wrap_context(2, _wrap_octet_string(response_token))
    if mech_list_mic is not None:
        inner += _wrap_context(3, _wrap_octet_string(mech_list_mic))

    seq = _wrap_sequence(inner)

    # Wrap as negTokenResp [1]
    return _wrap_context(1, seq)


# ---------------------------------------------------------------------------
# Compatibility wrappers (impacket.spnego interface)
# ---------------------------------------------------------------------------

_RAW_OID_NTLMSSP  = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
_RAW_OID_MS_KRB5  = b"\x2a\x86\x48\x82\xf7\x12\x01\x02\x02"       # 1.2.840.48018.1.2.2
_RAW_OID_KRB5     = b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"       # 1.2.840.113554.1.2.2
_RAW_OID_KRB5_U2U = b"\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x03"  # 1.2.840.113554.1.2.2.3
_RAW_OID_NEGOEX   = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x1e"

TypesMech = {
    "NTLMSSP - Microsoft NTLM Security Support Provider": _RAW_OID_NTLMSSP,
    "MS KRB5 - Microsoft Kerberos 5": _RAW_OID_MS_KRB5,
    "KRB5 - Kerberos 5": _RAW_OID_KRB5,
    "KRB5 - Kerberos 5 - User to User": _RAW_OID_KRB5_U2U,
    "NEGOEX - SPNEGO Extended Negotiation Security Mechanism": _RAW_OID_NEGOEX,
}


class SPNEGO_NegTokenInit:
    """
    Compatibility wrapper matching impacket.spnego.SPNEGO_NegTokenInit.

    Usage:
        blob = SPNEGO_NegTokenInit()
        blob["MechTypes"] = [TypesMech["MS KRB5 - Microsoft Kerberos 5"]]
        blob["MechToken"] = ap_req_bytes
        data = blob.getData()
    """

    def __init__(self, data: Optional[bytes] = None):
        self._fields: dict = {}
        if data is not None:
            self._parse(data)

    def __getitem__(self, key: str):
        return self._fields.get(key)

    def __setitem__(self, key: str, value) -> None:
        self._fields[key] = value

    def __contains__(self, key: str) -> bool:
        return key in self._fields

    def getData(self) -> bytes:
        mech_types = self._fields.get("MechTypes", [])
        mech_token = self._fields.get("MechToken")

        oid_list = []
        for raw_oid in mech_types:
            oid_list.append(bytes([0x06, len(raw_oid)]) + raw_oid)

        return build_neg_token_init(
            mech_types=oid_list,
            mech_token=mech_token,
        )

    def _parse(self, data: bytes) -> None:
        pass


class SPNEGO_NegTokenResp:
    """
    Compatibility wrapper matching impacket.spnego.SPNEGO_NegTokenResp.

    Usage:
        resp = SPNEGO_NegTokenResp(data)
        token = resp["ResponseToken"]
    """

    SPNEGO_NEG_TOKEN_RESP = 0xA1

    def __init__(self, data: Optional[bytes] = None):
        self._parsed: Optional[NegTokenResp] = None
        if data is not None:
            self._parsed = NegTokenResp(data)

    def __getitem__(self, key: str):
        if self._parsed is None:
            return None
        if key == "ResponseToken":
            return self._parsed.response_token
        if key == "NegState":
            return self._parsed.neg_state
        if key == "SupportedMech":
            return self._parsed.supported_mech
        if key == "MechListMIC":
            return self._parsed.mech_list_mic
        raise KeyError(key)

    def getData(self) -> bytes:
        return build_neg_token_resp(
            neg_state=self._parsed.neg_state if self._parsed else None,
            response_token=self._parsed.response_token if self._parsed else None,
        )
