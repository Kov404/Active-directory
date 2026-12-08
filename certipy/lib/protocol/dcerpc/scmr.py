"""
Service Control Manager Remote Protocol (MS-SCMR) — minimal subset for Certipy.

Replaces impacket.dcerpc.v5.scmr with what Certipy actually uses:
  - MSRPC_UUID_SCMR
  - SERVICE_DEMAND_START and other service constants
  - hROpenSCManagerW, hRCreateServiceW, hROpenServiceW
  - hRChangeServiceConfigW, hRStartServiceW
  - hRDeleteService, hRCloseServiceHandle
"""

import struct
from typing import Any, Dict

from certipy.lib.protocol.ldaptypes import uuidtup_to_bin

# MS-SCMR UUID: 367abb81-9844-35f1-ad32-98f038001003 v2.0
MSRPC_UUID_SCMR = uuidtup_to_bin(("367abb81-9844-35f1-ad32-98f038001003", "2.0"))

# Service start types
SERVICE_AUTO_START = 0x00000002
SERVICE_DEMAND_START = 0x00000003
SERVICE_DISABLED = 0x00000004

# Service type
SERVICE_WIN32_OWN_PROCESS = 0x00000010

# Error control
SERVICE_ERROR_IGNORE = 0x00000000
SERVICE_NO_CHANGE = 0xFFFFFFFF

# Access rights
SERVICE_ALL_ACCESS = 0x000F01FF
SERVICE_START = 0x00000010
SERVICE_STOP = 0x00000020
SERVICE_CHANGE_CONFIG = 0x00000002
SERVICE_QUERY_CONFIG = 0x00000001
SERVICE_QUERY_STATUS = 0x00000004
SERVICE_ENUMERATE_DEPENDENTS = 0x00000008

SC_MANAGER_ENUMERATE_SERVICE = 0x00000004

# NULL value for NDR pointers
NULL = b""

# Handle size (SC_RPC_HANDLE)
_HANDLE_SIZE = 20


def _checkNullString(s):
    """Ensure string ends with null terminator."""
    if isinstance(s, str):
        if not s.endswith("\x00"):
            s += "\x00"
    elif isinstance(s, bytes):
        if not s.endswith(b"\x00"):
            s += b"\x00"
    return s


def _encode_wstr(s: str) -> bytes:
    """Encode a non-pointer WSTR (conformant varying wide string).

    Wire: MaximumCount(4) + Offset(4) + ActualCount(4) + data
    """
    if isinstance(s, bytes) and len(s) == 0:
        # NULL string
        return struct.pack("<L", 0) + struct.pack("<L", 0) + struct.pack("<L", 0)
    s = _checkNullString(s)
    encoded = s.encode("utf-16-le")
    num_wchars = len(encoded) // 2
    return (
        struct.pack("<L", num_wchars)
        + struct.pack("<L", 0)
        + struct.pack("<L", num_wchars)
        + encoded
    )


def _encode_lpwstr(s, ref_id: int = 0x00020000) -> bytes:
    """Encode LPWSTR — a unique pointer to a WSTR.

    If s is NULL/empty, encodes as a null pointer.
    """
    if isinstance(s, bytes) and len(s) == 0:
        return struct.pack("<L", 0)  # null pointer
    if not s:
        return struct.pack("<L", 0)
    return struct.pack("<L", ref_id) + _encode_wstr(s)


def _encode_lpbyte(data: bytes, ref_id: int = 0x00020000) -> bytes:
    """Encode LPBYTE — unique pointer to a conformant byte array."""
    if not data:
        return struct.pack("<L", 0)
    return (
        struct.pack("<L", ref_id)
        + struct.pack("<L", len(data))
        + struct.pack("<L", 0)
        + struct.pack("<L", len(data))
        + data
    )


def _encode_lpdword(value, ref_id: int = 0x00020000) -> bytes:
    """Encode LPDWORD — unique pointer to a DWORD."""
    if value is None:
        return struct.pack("<L", 0)
    return struct.pack("<L", ref_id) + struct.pack("<L", value)


def _encode_handle(handle: bytes) -> bytes:
    """Encode SC_RPC_HANDLE (20-byte context handle)."""
    if len(handle) == _HANDLE_SIZE:
        return handle
    return handle[:_HANDLE_SIZE].ljust(_HANDLE_SIZE, b"\x00")


def _parse_handle(data: bytes, offset: int) -> tuple:
    """Parse a 20-byte handle, return (handle, new_offset)."""
    return data[offset : offset + _HANDLE_SIZE], offset + _HANDLE_SIZE


class _SCMRRequest:
    """Minimal NDRCALL-compatible request for SCMR operations."""

    def __init__(self, opnum: int, data: bytes):
        self.opnum = opnum
        self._data = data

    def getData(self) -> bytes:
        return self._data


def hROpenSCManagerW(
    dce,
    lpMachineName: str = "DUMMY\x00",
    lpDatabaseName: str = "ServicesActive\x00",
    dwDesiredAccess: int = (
        SERVICE_START
        | SERVICE_STOP
        | SERVICE_CHANGE_CONFIG
        | SERVICE_QUERY_CONFIG
        | SERVICE_QUERY_STATUS
        | SERVICE_ENUMERATE_DEPENDENTS
        | SC_MANAGER_ENUMERATE_SERVICE
    ),
) -> Dict[str, Any]:
    """Open the Service Control Manager.

    Opnum 15 — ROpenSCManagerW.
    """
    lpMachineName = _checkNullString(lpMachineName)
    lpDatabaseName = _checkNullString(lpDatabaseName)

    # SVCCTL_HANDLEW = LPWSTR (binding handle as string)
    req = _encode_lpwstr(lpMachineName, ref_id=1)
    req += _encode_lpwstr(lpDatabaseName, ref_id=2)
    req += struct.pack("<L", dwDesiredAccess)

    request = _SCMRRequest(15, req)
    resp = dce.request(request, raw=True)

    handle, off = _parse_handle(resp, 0)
    error_code = struct.unpack_from("<L", resp, off)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException

        raise DCERPCException(error_code=error_code)

    return {"lpScHandle": handle}


def hRCreateServiceW(
    dce,
    hSCManager: bytes,
    lpServiceName: str,
    lpDisplayName: str,
    dwDesiredAccess: int = SERVICE_ALL_ACCESS,
    dwServiceType: int = SERVICE_WIN32_OWN_PROCESS,
    dwStartType: int = SERVICE_AUTO_START,
    dwErrorControl: int = SERVICE_ERROR_IGNORE,
    lpBinaryPathName: str = "",
    lpLoadOrderGroup=NULL,
    lpdwTagId=NULL,
    lpDependencies=NULL,
    dwDependSize: int = 0,
    lpServiceStartName=NULL,
    lpPassword=NULL,
    dwPwSize: int = 0,
) -> Dict[str, Any]:
    """Create a new service.

    Opnum 12 — RCreateServiceW.
    """
    req = _encode_handle(hSCManager)
    req += _encode_wstr(_checkNullString(lpServiceName))
    req += _encode_lpwstr(lpDisplayName if lpDisplayName else None, ref_id=0x00020004)
    req += struct.pack("<L", dwDesiredAccess)
    req += struct.pack("<L", dwServiceType)
    req += struct.pack("<L", dwStartType)
    req += struct.pack("<L", dwErrorControl)
    req += _encode_wstr(_checkNullString(lpBinaryPathName))
    req += _encode_lpwstr(lpLoadOrderGroup if lpLoadOrderGroup else None, ref_id=0x00020008)
    req += _encode_lpdword(None)  # lpdwTagId = NULL
    req += _encode_lpbyte(lpDependencies if isinstance(lpDependencies, bytes) and lpDependencies else b"")
    req += struct.pack("<L", dwDependSize)
    req += _encode_lpwstr(lpServiceStartName if lpServiceStartName else None, ref_id=0x0002000C)
    req += _encode_lpbyte(lpPassword if isinstance(lpPassword, bytes) and lpPassword else b"")
    req += struct.pack("<L", dwPwSize)

    request = _SCMRRequest(12, req)
    resp = dce.request(request, raw=True)

    off = 0
    # lpdwTagId — LPWSTR (should be LPDWORD but impacket returns LPWSTR)
    ref_id = struct.unpack_from("<L", resp, off)[0]
    off += 4
    if ref_id != 0:
        # Skip the DWORD value
        off += 4

    handle, off = _parse_handle(resp, off)
    error_code = struct.unpack_from("<L", resp, off)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException

        raise DCERPCException(error_code=error_code)

    return {"lpServiceHandle": handle}


def hROpenServiceW(
    dce,
    hSCManager: bytes,
    lpServiceName: str,
    dwDesiredAccess: int = SERVICE_ALL_ACCESS,
) -> Dict[str, Any]:
    """Open an existing service.

    Opnum 16 — ROpenServiceW.
    """
    req = _encode_handle(hSCManager)
    req += _encode_wstr(_checkNullString(lpServiceName))
    req += struct.pack("<L", dwDesiredAccess)

    request = _SCMRRequest(16, req)
    resp = dce.request(request, raw=True)

    handle, off = _parse_handle(resp, 0)
    error_code = struct.unpack_from("<L", resp, off)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException

        raise DCERPCException(error_code=error_code)

    return {"lpServiceHandle": handle}


def hRChangeServiceConfigW(
    dce,
    hService: bytes,
    dwServiceType: int = SERVICE_NO_CHANGE,
    dwStartType: int = SERVICE_NO_CHANGE,
    dwErrorControl: int = SERVICE_NO_CHANGE,
    lpBinaryPathName=NULL,
    lpLoadOrderGroup=NULL,
    lpdwTagId=NULL,
    lpDependencies=NULL,
    dwDependSize: int = 0,
    lpServiceStartName=NULL,
    lpPassword=NULL,
    dwPwSize: int = 0,
    lpDisplayName=NULL,
) -> Dict[str, Any]:
    """Change service configuration.

    Opnum 11 — RChangeServiceConfigW.
    """
    req = _encode_handle(hService)
    req += struct.pack("<L", dwServiceType)
    req += struct.pack("<L", dwStartType)
    req += struct.pack("<L", dwErrorControl)
    req += _encode_lpwstr(
        lpBinaryPathName if isinstance(lpBinaryPathName, str) and lpBinaryPathName else None,
        ref_id=0x00020004,
    )
    req += _encode_lpwstr(
        lpLoadOrderGroup if isinstance(lpLoadOrderGroup, str) and lpLoadOrderGroup else None,
        ref_id=0x00020008,
    )
    req += _encode_lpdword(None)  # lpdwTagId = NULL
    req += _encode_lpbyte(
        lpDependencies if isinstance(lpDependencies, bytes) and lpDependencies else b""
    )
    req += struct.pack("<L", dwDependSize)
    req += _encode_lpwstr(
        lpServiceStartName if isinstance(lpServiceStartName, str) and lpServiceStartName else None,
        ref_id=0x0002000C,
    )
    req += _encode_lpbyte(
        lpPassword if isinstance(lpPassword, bytes) and lpPassword else b""
    )
    req += struct.pack("<L", dwPwSize)
    req += _encode_lpwstr(
        lpDisplayName if isinstance(lpDisplayName, str) and lpDisplayName else None,
        ref_id=0x00020010,
    )

    request = _SCMRRequest(11, req)
    resp = dce.request(request, raw=True)

    off = 0
    # lpdwTagId — LPDWORD pointer
    ref_id = struct.unpack_from("<L", resp, off)[0]
    off += 4
    if ref_id != 0:
        off += 4

    error_code = struct.unpack_from("<L", resp, off)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException

        raise DCERPCException(error_code=error_code)

    return {"lpdwTagId": 0}


def hRStartServiceW(
    dce,
    hService: bytes,
    argc: int = 0,
    argv=None,
) -> Dict[str, Any]:
    """Start a service.

    Opnum 19 — RStartServiceW.
    """
    req = _encode_handle(hService)
    req += struct.pack("<L", argc)
    # argv — null pointer when argc == 0
    req += struct.pack("<L", 0)

    request = _SCMRRequest(19, req)
    resp = dce.request(request, raw=True)

    error_code = struct.unpack_from("<L", resp, 0)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException

        raise DCERPCException(error_code=error_code)

    return {"ErrorCode": 0}


def hRDeleteService(dce, hService: bytes) -> Dict[str, Any]:
    """Delete a service.

    Opnum 2 — RDeleteService.
    """
    req = _encode_handle(hService)

    request = _SCMRRequest(2, req)
    resp = dce.request(request, raw=True)

    error_code = struct.unpack_from("<L", resp, 0)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException

        raise DCERPCException(error_code=error_code)

    return {"ErrorCode": 0}


def hRCloseServiceHandle(dce, hSCObject: bytes) -> Dict[str, Any]:
    """Close a service handle.

    Opnum 0 — RCloseServiceHandle.
    """
    req = _encode_handle(hSCObject)

    request = _SCMRRequest(0, req)
    resp = dce.request(request, raw=True)

    handle, off = _parse_handle(resp, 0)
    error_code = struct.unpack_from("<L", resp, off)[0]

    if error_code != 0:
        from certipy.lib.protocol.dcerpc.transport import DCERPCException

        raise DCERPCException(error_code=error_code)

    return {"hSCObject": handle}
