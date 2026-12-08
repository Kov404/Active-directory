"""
Remote Registry Protocol (MS-RRP) — minimal subset for Certipy.

Replaces impacket.dcerpc.v5.rrp with what Certipy actually uses:
  - MSRPC_UUID_RRP
  - hOpenLocalMachine(dce) → {"phKey": bytes}
  - hBaseRegOpenKey(dce, hKey, lpSubKey) → {"phkResult": bytes}
  - hBaseRegQueryValue(dce, hKey, lpValueName) → (type, value)
"""

import struct
from typing import Any, Dict, Tuple

from certipy.lib.protocol.ldaptypes import uuidtup_to_bin

# MS-RRP UUID: 338cd001-2244-31f1-aaaa-900038001003 v1.0
MSRPC_UUID_RRP = uuidtup_to_bin(("338cd001-2244-31f1-aaaa-900038001003", "1.0"))

# Registry value types
REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_MULTI_SZ = 7
REG_QWORD = 11

# Access rights
MAXIMUM_ALLOWED = 0x02000000


def _encode_rrp_unicode_string(s: str) -> bytes:
    """Encode a string as RPC_UNICODE_STRING (conformant varying wide string).

    Wire format:
      MaximumCount (uint32 LE) — number of wchars including null
      Offset       (uint32 LE) — always 0
      ActualCount  (uint32 LE) — number of wchars including null
      Data         — UTF-16LE encoded string with null terminator
    """
    encoded = s.encode("utf-16-le")
    # Number of wchars including null
    num_wchars = len(encoded) // 2
    return (
        struct.pack("<L", num_wchars)  # MaximumCount
        + struct.pack("<L", 0)  # Offset
        + struct.pack("<L", num_wchars)  # ActualCount
        + encoded
    )


def _encode_rpc_hkey(handle: bytes) -> bytes:
    """Encode an RPC_HKEY (context handle).

    Wire format: context_handle_attributes (uint32) + context_handle_uuid (16 bytes)
    = 20 bytes total.
    """
    if len(handle) == 20:
        return handle
    # Pad/truncate
    return handle[:20].ljust(20, b"\x00")


def _parse_rpc_hkey(data: bytes, offset: int) -> Tuple[bytes, int]:
    """Parse an RPC_HKEY from response data, return (handle_bytes, new_offset)."""
    handle = data[offset : offset + 20]
    return handle, offset + 20


def _parse_error_code(data: bytes, offset: int) -> int:
    """Parse a uint32 error code."""
    return struct.unpack_from("<L", data, offset)[0]


def _unpack_value(value_type: int, raw: bytes) -> Any:
    """Convert raw registry value bytes to Python type."""
    if value_type == REG_DWORD:
        return struct.unpack("<L", raw[:4])[0]
    elif value_type == REG_DWORD_BIG_ENDIAN:
        return struct.unpack(">L", raw[:4])[0]
    elif value_type in (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ):
        return raw.decode("utf-16-le", errors="replace")
    elif value_type == REG_QWORD:
        return struct.unpack("<Q", raw[:8])[0]
    else:
        return raw


class _RRPRequest:
    """Minimal NDRCALL-compatible request object for RRP operations."""

    def __init__(self, opnum: int, data: bytes):
        self.opnum = opnum
        self._data = data

    def getData(self) -> bytes:
        return self._data


class _RRPResponse(dict):
    """Dict-like wrapper for parsed RRP responses."""

    def __init__(self, fields: dict):
        super().__init__(fields)


def hOpenLocalMachine(dce, samDesired: int = MAXIMUM_ALLOWED) -> Dict[str, Any]:
    """Open the HKEY_LOCAL_MACHINE key.

    Opnum 2 — OpenLocalMachine.
    Request: ServerName (PREGISTRY_SERVER_NAME = null pointer) + samDesired (REGSAM = uint32)
    Response: phKey (RPC_HKEY = 20 bytes) + ErrorCode (uint32)
    """
    # Build request: null pointer for ServerName + samDesired
    # PREGISTRY_SERVER_NAME is a unique pointer — referent ID 0 means NULL
    req_data = struct.pack("<L", 0)  # NULL pointer for ServerName
    req_data += struct.pack("<L", samDesired)

    request = _RRPRequest(2, req_data)
    resp_data = dce.request(request, raw=True)

    # Parse response
    handle, off = _parse_rpc_hkey(resp_data, 0)
    error_code = _parse_error_code(resp_data, off)

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException
        raise DCERPCException(error_code=error_code)

    return {"phKey": handle}


def hBaseRegOpenKey(
    dce,
    hKey: bytes,
    lpSubKey: str,
    dwOptions: int = 0x00000001,
    samDesired: int = MAXIMUM_ALLOWED,
) -> Dict[str, Any]:
    """Open a registry sub-key.

    Opnum 15 — BaseRegOpenKey.
    Request: hKey (20) + lpSubKey (RRP_UNICODE_STRING) + dwOptions (uint32) + samDesired (uint32)
    Response: phkResult (RPC_HKEY = 20 bytes) + ErrorCode (uint32)
    """
    if not lpSubKey.endswith("\x00"):
        lpSubKey += "\x00"

    # hKey
    req_data = _encode_rpc_hkey(hKey)

    # lpSubKey — RRP_UNICODE_STRING: Length(H) + MaximumLength(H) + pointer
    encoded = lpSubKey.encode("utf-16-le")
    byte_len = len(encoded)
    req_data += struct.pack("<H", byte_len)  # Length
    req_data += struct.pack("<H", byte_len)  # MaximumLength
    # Pointer to string data
    req_data += struct.pack("<L", 0x00020000)  # referent ID
    req_data += _encode_rrp_unicode_string(lpSubKey)

    # dwOptions + samDesired
    req_data += struct.pack("<L", dwOptions)
    req_data += struct.pack("<L", samDesired)

    request = _RRPRequest(15, req_data)
    resp_data = dce.request(request, raw=True)

    handle, off = _parse_rpc_hkey(resp_data, 0)
    error_code = _parse_error_code(resp_data, off)

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException
        raise DCERPCException(error_code=error_code)

    return {"phkResult": handle}


def hBaseRegQueryValue(
    dce,
    hKey: bytes,
    lpValueName: str,
    dataLen: int = 512,
) -> Tuple[int, Any]:
    """Query a registry value.

    Opnum 17 — BaseRegQueryValue.
    Request: hKey (20) + lpValueName (RRP_UNICODE_STRING) +
             lpType (LPULONG ptr) + lpData (PBYTE_ARRAY ptr) +
             lpcbData (LPULONG ptr) + lpcbLen (LPULONG ptr)
    Response: lpType (LPULONG) + lpData (PBYTE_ARRAY) +
              lpcbData (LPULONG) + lpcbLen (LPULONG) + ErrorCode
    """
    if not lpValueName.endswith("\x00"):
        lpValueName += "\x00"

    while True:
        req_data = _encode_rpc_hkey(hKey)

        # lpValueName — RRP_UNICODE_STRING
        encoded = lpValueName.encode("utf-16-le")
        byte_len = len(encoded)
        req_data += struct.pack("<H", byte_len)  # Length
        req_data += struct.pack("<H", byte_len)  # MaximumLength
        req_data += struct.pack("<L", 0x00020000)  # referent ID
        req_data += _encode_rrp_unicode_string(lpValueName)

        # lpType — LPULONG (pointer to ULONG, initially 0)
        req_data += struct.pack("<L", 0x00020004)  # referent ID
        req_data += struct.pack("<L", 0)  # value

        # lpData — PBYTE_ARRAY (conformant array pointer)
        req_data += struct.pack("<L", 0x00020008)  # referent ID
        req_data += struct.pack("<L", dataLen)  # MaximumCount
        req_data += struct.pack("<L", 0)  # Offset
        req_data += struct.pack("<L", dataLen)  # ActualCount
        req_data += b"\x00" * dataLen  # buffer

        # lpcbData — LPULONG
        req_data += struct.pack("<L", 0x0002000C)  # referent ID
        req_data += struct.pack("<L", dataLen)

        # lpcbLen — LPULONG
        req_data += struct.pack("<L", 0x00020010)  # referent ID
        req_data += struct.pack("<L", dataLen)

        request = _RRPRequest(17, req_data)
        try:
            resp_data = dce.request(request, raw=True)
        except Exception as e:
            error_code = getattr(e, "error_code", 0)
            if error_code == 0xEA:  # ERROR_MORE_DATA
                dataLen *= 2
                continue
            raise

        break

    # Parse response — walk through the NDR fields
    off = 0

    # lpType — LPULONG: referent_id(4) + value(4)
    off += 4  # skip referent id
    value_type = struct.unpack_from("<L", resp_data, off)[0]
    off += 4

    # lpData — PBYTE_ARRAY: referent_id(4) + MaximumCount(4) + Offset(4) + ActualCount(4) + data
    off += 4  # skip referent id
    max_count = struct.unpack_from("<L", resp_data, off)[0]
    off += 4
    offset_val = struct.unpack_from("<L", resp_data, off)[0]
    off += 4
    actual_count = struct.unpack_from("<L", resp_data, off)[0]
    off += 4
    raw_data = resp_data[off : off + actual_count]
    off += actual_count

    # Align to 4 bytes
    off = (off + 3) & ~3

    # lpcbData — LPULONG
    off += 4  # skip referent id
    cb_data = struct.unpack_from("<L", resp_data, off)[0]
    off += 4

    # lpcbLen — LPULONG
    off += 4  # skip referent id
    cb_len = struct.unpack_from("<L", resp_data, off)[0]
    off += 4

    # ErrorCode
    error_code = struct.unpack_from("<L", resp_data, off)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException
        raise DCERPCException(error_code=error_code)

    return value_type, _unpack_value(value_type, raw_data)
