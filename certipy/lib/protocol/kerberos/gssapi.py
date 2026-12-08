"""
Kerberos GSS-API token wrapping — RFC 4121 (AES) and RFC 1964 (RC4).

Provides WRAP/unwrap tokens, rotate/unrotate, CheckSumField, and the
GSSAPI() factory that selects RC4 vs AES based on cipher enctype.
"""

import struct
from typing import Union

from .crypto import _AES128CTS, _AES256CTS, _RC4, _enctype_table

# ---------------------------------------------------------------------------
# GSS-API flags  (RFC 2744 §3.9)
# ---------------------------------------------------------------------------
GSS_C_REPLAY_FLAG = 4
GSS_C_SEQUENCE_FLAG = 8
GSS_C_CONF_FLAG = 16
GSS_C_INTEG_FLAG = 32

# RC4 seal/sign algorithm identifiers  (RFC 4757)
GSS_HMAC = 0x0011
GSS_RC4 = 0x0010

# Key-usage numbers  (RFC 4121 §2)
KG_USAGE_ACCEPTOR_SEAL = 22
KG_USAGE_INITIATOR_SEAL = 24


# ---------------------------------------------------------------------------
# Struct-like helpers
# ---------------------------------------------------------------------------

class CheckSumField:
    """
    GSS-API checksum for Authenticator (RFC 4121 §4.1.1).

    Layout (little-endian):
        Lgth   : uint32   (binding length, normally 16)
        Bnd    : 16 bytes (channel-binding MD5)
        Flags  : uint32   (GSS flags)
    """

    def __init__(self):
        self._lgth: int = 16
        self._bnd: bytes = b"\x00" * 16
        self._flags: int = 0

    def __getitem__(self, key: str):
        if key == "Lgth":
            return self._lgth
        if key == "Bnd":
            return self._bnd
        if key == "Flags":
            return self._flags
        raise KeyError(key)

    def __setitem__(self, key: str, value) -> None:
        if key == "Lgth":
            self._lgth = value
        elif key == "Bnd":
            self._bnd = value
        elif key == "Flags":
            self._flags = value
        else:
            raise KeyError(key)

    def getData(self) -> bytes:
        return struct.pack("<L", self._lgth) + self._bnd + struct.pack("<L", self._flags)


# ---------------------------------------------------------------------------
# RC4 WRAP token  (RFC 1964 / RFC 4757)
# ---------------------------------------------------------------------------

class _RC4WrapToken:
    """
    GSS WRAP token for RC4-HMAC (etype 23).

    Layout (32 bytes):
        TOK_ID     : uint16 LE  (0x0102)
        SGN_ALG    : uint16 LE
        SEAL_ALG   : uint16 LE
        Filler     : uint16 LE  (0xFFFF)
        SND_SEQ    : 8 bytes
        SGN_CKSUM  : 8 bytes
        Confounder : 8 bytes
    """

    def __init__(self, data: bytes = b""):
        self._tok_id: int = 0x0102
        self._sgn_alg: int = 0
        self._seal_alg: int = 0
        self._filler: int = 0xFFFF
        self._snd_seq: bytes = b"\x00" * 8
        self._sgn_cksum: bytes = b"\x00" * 8
        self._confounder: bytes = b"\x00" * 8
        if data:
            self._parse(data)

    def _parse(self, data: bytes) -> None:
        self._tok_id, self._sgn_alg, self._seal_alg, self._filler = struct.unpack_from("<HHHH", data, 0)
        self._snd_seq = data[8:16]
        self._sgn_cksum = data[16:24]
        self._confounder = data[24:32]

    def __getitem__(self, key: str):
        m = {
            "TOK_ID": "_tok_id", "SGN_ALG": "_sgn_alg", "SEAL_ALG": "_seal_alg",
            "Filler": "_filler", "SND_SEQ": "_snd_seq", "SGN_CKSUM": "_sgn_cksum",
            "Confounder": "_confounder",
        }
        return getattr(self, m[key])

    def __setitem__(self, key: str, value) -> None:
        m = {
            "TOK_ID": "_tok_id", "SGN_ALG": "_sgn_alg", "SEAL_ALG": "_seal_alg",
            "Filler": "_filler", "SND_SEQ": "_snd_seq", "SGN_CKSUM": "_sgn_cksum",
            "Confounder": "_confounder",
        }
        setattr(self, m[key], value)

    def getData(self) -> bytes:
        return (
            struct.pack("<HHHH", self._tok_id, self._sgn_alg, self._seal_alg, self._filler)
            + self._snd_seq
            + self._sgn_cksum
            + self._confounder
        )


# ---------------------------------------------------------------------------
# AES WRAP token  (RFC 4121 §4.2.6)
# ---------------------------------------------------------------------------

class _AESWrapToken:
    """
    GSS WRAP token for AES (etypes 17/18).

    Layout (16 bytes, big-endian):
        TOK_ID  : uint16  (0x0504)
        Flags   : uint8
        Filler  : uint8   (0xFF)
        EC      : uint16
        RRC     : uint16
        SND_SEQ : 8 bytes
    """

    def __init__(self, data: bytes = b""):
        self._tok_id: int = 0x0504
        self._flags: int = 0
        self._filler: int = 0xFF
        self._ec: int = 0
        self._rrc: int = 0
        self._snd_seq: bytes = b"\x00" * 8
        if data:
            self._parse(data)

    def _parse(self, data: bytes) -> None:
        self._tok_id, self._flags, self._filler, self._ec, self._rrc = struct.unpack_from(">HBBHH", data, 0)
        self._snd_seq = data[8:16]

    def __getitem__(self, key: str):
        m = {
            "TOK_ID": "_tok_id", "Flags": "_flags", "Filler": "_filler",
            "EC": "_ec", "RRC": "_rrc", "SND_SEQ": "_snd_seq",
        }
        return getattr(self, m[key])

    def __setitem__(self, key: str, value) -> None:
        m = {
            "TOK_ID": "_tok_id", "Flags": "_flags", "Filler": "_filler",
            "EC": "_ec", "RRC": "_rrc", "SND_SEQ": "_snd_seq",
        }
        setattr(self, m[key], value)

    def getData(self) -> bytes:
        return (
            struct.pack(">HBBHH", self._tok_id, self._flags, self._filler, self._ec, self._rrc)
            + self._snd_seq
        )


# ---------------------------------------------------------------------------
# GSSAPI cipher wrappers
# ---------------------------------------------------------------------------

class GSSAPI_RC4:
    """GSS-API wrapper for RC4-HMAC (etype 23)."""

    enctype = 23
    WRAP = _RC4WrapToken

    def __init__(self):
        self.cipherType = _RC4


class GSSAPI_AES128:
    """GSS-API wrapper for AES128-CTS-HMAC-SHA1-96 (etype 17)."""

    enctype = 17
    WRAP = _AESWrapToken

    def __init__(self):
        self.cipherType = _AES128CTS

    @staticmethod
    def rotate(data: bytes, n: int) -> bytes:
        n = n % len(data) if data else 0
        return data[-n:] + data[:-n] if n else data

    @staticmethod
    def unrotate(data: bytes, n: int) -> bytes:
        n = n % len(data) if data else 0
        return data[n:] + data[:n]


class GSSAPI_AES256:
    """GSS-API wrapper for AES256-CTS-HMAC-SHA1-96 (etype 18)."""

    enctype = 18
    WRAP = _AESWrapToken

    def __init__(self):
        self.cipherType = _AES256CTS

    @staticmethod
    def rotate(data: bytes, n: int) -> bytes:
        n = n % len(data) if data else 0
        return data[-n:] + data[:-n] if n else data

    @staticmethod
    def unrotate(data: bytes, n: int) -> bytes:
        n = n % len(data) if data else 0
        return data[n:] + data[:n]


def GSSAPI(cipher) -> Union[GSSAPI_RC4, GSSAPI_AES128, GSSAPI_AES256]:
    """
    Factory: return the appropriate GSSAPI wrapper for a cipher class.

    Args:
        cipher: A cipher class (or instance) from _enctype_table.
    """
    etype = cipher.enctype if hasattr(cipher, "enctype") else getattr(cipher, "etype", None)
    if etype == 23:
        return GSSAPI_RC4()
    elif etype == 17:
        return GSSAPI_AES128()
    elif etype == 18:
        return GSSAPI_AES256()
    else:
        raise ValueError(f"No GSSAPI wrapper for enctype {etype}")
