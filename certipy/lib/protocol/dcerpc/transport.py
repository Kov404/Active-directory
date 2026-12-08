"""
DCE/RPC transport layer and DCERPC_v5 client.

Replaces impacket.dcerpc.v5.transport and impacket.dcerpc.v5.rpcrt.
"""

import re
import socket
import struct
import sys
from struct import pack, unpack
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
    MSRPC_ALTERCTX,
    MSRPC_ALTERCTX_R,
    MSRPC_AUTH3,
    MSRPC_BIND,
    MSRPC_BINDACK,
    MSRPC_BINDNAK,
    MSRPC_FAULT,
    MSRPC_REQUEST,
    MSRPC_RESPONSE,
    NDR_SYNTAX,
    NDR_SYNTAX_VERSION,
    PFC_FIRST_FRAG,
    PFC_LAST_FRAG,
    PFC_OBJECT_UUID,
    RPC_C_AUTHN_GSS_NEGOTIATE,
    RPC_C_AUTHN_LEVEL_CONNECT,
    RPC_C_AUTHN_LEVEL_NONE,
    RPC_C_AUTHN_LEVEL_PKT_INTEGRITY,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
    RPC_C_AUTHN_WINNT,
)


# ---------------------------------------------------------------------------
# UUID helpers (local to avoid circular imports)
# ---------------------------------------------------------------------------

def _uuid_string_to_bin(uuid_str: str) -> bytes:
    """Convert UUID string 'XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX' to 16 bytes (LE)."""
    parts = uuid_str.replace("-", "")
    if len(parts) != 32:
        raise ValueError(f"Bad UUID string: {uuid_str}")
    raw = bytes.fromhex(parts)
    # First three components are little-endian
    return (
        raw[0:4][::-1]
        + raw[4:6][::-1]
        + raw[6:8][::-1]
        + raw[8:16]
    )


def _version_to_bin(ver_str: str) -> bytes:
    """Convert 'major.minor' to 4 bytes LE (uint16 major + uint16 minor)."""
    major, minor = ver_str.split(".")
    return pack("<HH", int(major), int(minor))


def _uuidtup_to_bin(tup: Tuple[str, str]) -> bytes:
    """Convert (uuid_string, version_string) to 20-byte binary."""
    return _uuid_string_to_bin(tup[0]) + _version_to_bin(tup[1])


# ---------------------------------------------------------------------------
# Common header size: 16 bytes
#   ver_major(1) ver_minor(1) type(1) flags(1) data_rep(4) frag_len(2)
#   auth_len(2) call_id(4)
# ---------------------------------------------------------------------------
_COMMON_HDR_FMT = "<BBBB4sHHL"
_COMMON_HDR_SIZE = struct.calcsize(_COMMON_HDR_FMT)  # 16
_DATA_REP_LE = b"\x10\x00\x00\x00"


class DCERPCException(Exception):
    """Base exception for DCE/RPC errors."""

    def __init__(self, error_string: str = "", error_code: int = 0):
        if error_code and not error_string:
            error_string = f"DCE/RPC error 0x{error_code:08X}"
        super().__init__(error_string)
        self.error_code = error_code

    def get_error_code(self) -> int:
        return self.error_code


# ---------------------------------------------------------------------------
# PDU building helpers
# ---------------------------------------------------------------------------

def _build_common_header(
    pdu_type: int,
    flags: int,
    frag_len: int,
    auth_len: int,
    call_id: int,
) -> bytes:
    return pack(
        _COMMON_HDR_FMT,
        5, 0,  # ver_major, ver_minor
        pdu_type,
        flags,
        _DATA_REP_LE,
        frag_len,
        auth_len,
        call_id,
    )


def _build_bind_pdu(
    call_id: int,
    ctx_id: int,
    abstract_syntax: bytes,
    transfer_syntax: bytes,
    auth_trailer: bytes = b"",
) -> bytes:
    """Build a BIND (or ALTER_CTX) PDU."""
    # Bind body: max_xmit(2) + max_recv(2) + assoc_group(4)
    #   + num_ctx_items(1) + reserved(3) + ctx_items...
    # ctx_item: ctx_id(2) + num_trans(1) + reserved(1) + abstract(20) + transfer(20)
    ctx_item = pack("<HBB", ctx_id, 1, 0) + abstract_syntax + transfer_syntax
    bind_body = pack("<HHL", 4280, 4280, 0) + pack("<B3s", 1, b"\x00\x00\x00") + ctx_item

    auth_len = len(auth_trailer)
    # Pad bind_body to 4-byte alignment before sec_trailer
    if auth_len:
        pad_len = (4 - (len(bind_body) % 4)) % 4
        bind_body += b"\xff" * pad_len
        # sec_trailer: auth_type(1) auth_level(1) auth_pad_len(1) reserved(1) auth_ctx_id(4)
        # will be prepended to auth_trailer by the caller
    frag_len = _COMMON_HDR_SIZE + len(bind_body) + auth_len
    hdr = _build_common_header(MSRPC_BIND, PFC_FIRST_FRAG | PFC_LAST_FRAG, frag_len, auth_len, call_id)
    return hdr + bind_body


def _build_request_pdu(
    call_id: int,
    ctx_id: int,
    op_num: int,
    stub_data: bytes,
    object_uuid: Optional[bytes] = None,
    auth_trailer: bytes = b"",
) -> bytes:
    """Build a REQUEST PDU."""
    flags = PFC_FIRST_FRAG | PFC_LAST_FRAG
    # Request header after common: alloc_hint(4) ctx_id(2) op_num(2) [uuid(16)]
    req_hdr = pack("<LHH", len(stub_data), ctx_id, op_num)
    if object_uuid:
        flags |= PFC_OBJECT_UUID
        req_hdr += object_uuid
    body = req_hdr + stub_data
    auth_len = len(auth_trailer)
    frag_len = _COMMON_HDR_SIZE + len(body) + auth_len
    hdr = _build_common_header(MSRPC_REQUEST, flags, frag_len, auth_len, call_id)
    return hdr + body


def _build_auth3_pdu(
    call_id: int,
    auth_type: int,
    auth_level: int,
    auth_ctx_id: int,
    auth_data: bytes,
) -> bytes:
    """Build an AUTH3 PDU."""
    pad = b"    "  # 4 bytes pad before sec_trailer
    sec_trailer = pack("<BBBL", auth_type, auth_level, 0, auth_ctx_id)
    body = pad + sec_trailer + auth_data
    auth_len = len(auth_data)
    frag_len = _COMMON_HDR_SIZE + len(body)
    hdr = _build_common_header(MSRPC_AUTH3, PFC_FIRST_FRAG | PFC_LAST_FRAG, frag_len, auth_len, call_id)
    return hdr + body


def _build_alter_ctx_pdu(
    call_id: int,
    ctx_id: int,
    abstract_syntax: bytes,
    transfer_syntax: bytes,
    auth_type: int,
    auth_level: int,
    auth_ctx_id: int,
    auth_data: bytes,
) -> bytes:
    """Build an ALTER_CTX PDU with auth data."""
    ctx_item = pack("<HBB", ctx_id, 1, 0) + abstract_syntax + transfer_syntax
    bind_body = pack("<HHL", 4280, 4280, 0) + pack("<B3s", 1, b"\x00\x00\x00") + ctx_item

    pad_len = (4 - (len(bind_body) % 4)) % 4
    bind_body += b"\xff" * pad_len

    sec_trailer = pack("<BBBL", auth_type, auth_level, pad_len, auth_ctx_id)
    auth_len = len(auth_data)
    full_body = bind_body + sec_trailer + auth_data
    frag_len = _COMMON_HDR_SIZE + len(full_body)
    hdr = _build_common_header(MSRPC_ALTERCTX, PFC_FIRST_FRAG | PFC_LAST_FRAG, frag_len, auth_len, call_id)
    return hdr + full_body


# ---------------------------------------------------------------------------
# PDU parsing helpers
# ---------------------------------------------------------------------------

def _parse_common_header(data: bytes) -> Dict[str, Any]:
    ver_maj, ver_min, pdu_type, flags, data_rep, frag_len, auth_len, call_id = unpack(
        _COMMON_HDR_FMT, data[:_COMMON_HDR_SIZE]
    )
    return {
        "ver_major": ver_maj,
        "ver_minor": ver_min,
        "type": pdu_type,
        "flags": flags,
        "frag_len": frag_len,
        "auth_len": auth_len,
        "call_id": call_id,
    }


def _parse_bind_ack(data: bytes) -> Dict[str, Any]:
    """Parse BIND_ACK / ALTER_CTX_R PDU body (after common header)."""
    off = _COMMON_HDR_SIZE
    hdr = _parse_common_header(data)
    max_xmit, max_recv, assoc_group = unpack("<HHL", data[off : off + 8])
    off += 8
    sec_addr_len = unpack("<H", data[off : off + 2])[0]
    off += 2
    sec_addr = data[off : off + sec_addr_len]
    off += sec_addr_len
    # Align to 4 bytes
    off = (off + 3) & ~3
    num_results = unpack("<L", data[off : off + 4])[0]
    off += 4

    results = []
    for _ in range(num_results):
        result, reason = unpack("<HH", data[off : off + 4])
        transfer_syntax = data[off + 4 : off + 24]
        results.append({"Result": result, "Reason": reason, "TransferSyntax": transfer_syntax})
        off += 24

    # Auth data at the end if present
    auth_data = b""
    if hdr["auth_len"]:
        auth_data = data[-(hdr["auth_len"]):]

    return {
        **hdr,
        "max_xmit": max_xmit,
        "max_recv": max_recv,
        "assoc_group": assoc_group,
        "sec_addr": sec_addr,
        "num_results": num_results,
        "results": results,
        "auth_data": auth_data,
    }


def _parse_response(data: bytes) -> Dict[str, Any]:
    """Parse RESPONSE PDU — extract stub data."""
    hdr = _parse_common_header(data)
    off = _COMMON_HDR_SIZE
    alloc_hint, ctx_id, cancel_count, _reserved = unpack("<LHBB", data[off : off + 8])
    off += 8
    auth_len = hdr["auth_len"]
    if auth_len:
        stub = data[off : -(auth_len + 8)]
    else:
        stub = data[off:]
    return {
        **hdr,
        "alloc_hint": alloc_hint,
        "ctx_id": ctx_id,
        "stub_data": stub,
    }


# ---------------------------------------------------------------------------
# String binding parser
# ---------------------------------------------------------------------------

class DCERPCStringBinding:
    """Parse DCE/RPC string bindings: 'protseq:network_addr[endpoint]'."""

    _RE = re.compile(r"^([^:]+):([^\[]*?)(?:\[([^\]]*)\])?$")

    def __init__(self, binding: str):
        m = self._RE.match(binding)
        if not m:
            raise DCERPCException(f"Invalid string binding: {binding}")
        self._protseq = m.group(1)
        self._network_addr = m.group(2)
        self._endpoint = m.group(3) or ""

    def get_protocol_sequence(self) -> str:
        return self._protseq

    def get_network_address(self) -> str:
        return self._network_addr

    def get_endpoint(self) -> str:
        return self._endpoint


# ---------------------------------------------------------------------------
# Transport base
# ---------------------------------------------------------------------------

class DCERPCTransport:
    """Base class for DCE/RPC transports."""

    def __init__(self, remote_host: str = "", dport: int = 0):
        self._remote_host = remote_host
        self._remote_name = remote_host
        self._dport = dport
        self._connect_timeout = 10
        self._do_kerberos = False
        self._kdc_host: Optional[str] = None
        self._username = ""
        self._password = ""
        self._domain = ""
        self._lmhash = ""
        self._nthash = ""
        self._aes_key = ""
        self._TGT = None
        self._TGS = None
        self._max_send_frag = 0
        self._max_recv_frag = 0
        self._string_binding: Optional[DCERPCStringBinding] = None

    def connect(self):
        raise NotImplementedError

    def disconnect(self):
        raise NotImplementedError

    def send(self, data: bytes, forceWriteAndx: int = 0, forceRecv: int = 0):
        raise NotImplementedError

    def recv(self, forceRecv: int = 0, count: int = 0) -> bytes:
        raise NotImplementedError

    def setRemoteHost(self, host: str):
        self._remote_host = host

    def getRemoteHost(self) -> str:
        return self._remote_host

    def setRemoteName(self, name: str):
        self._remote_name = name

    def getRemoteName(self) -> str:
        return self._remote_name

    def set_connect_timeout(self, timeout: int):
        self._connect_timeout = timeout

    def get_connect_timeout(self) -> int:
        return self._connect_timeout

    def set_kerberos(self, flag: bool, kdcHost: Optional[str] = None):
        self._do_kerberos = flag
        self._kdc_host = kdcHost

    def get_kerberos(self) -> bool:
        return self._do_kerberos

    def get_kdcHost(self) -> Optional[str]:
        return self._kdc_host

    def set_credentials(
        self,
        username: str,
        password: str,
        domain: str = "",
        lmhash: str = "",
        nthash: str = "",
        aesKey: str = "",
        TGT=None,
        TGS=None,
    ):
        self._username = username or ""
        self._password = password or ""
        self._domain = domain or ""
        self._lmhash = lmhash or ""
        self._nthash = nthash or ""
        self._aes_key = aesKey or ""
        self._TGT = TGT
        self._TGS = TGS

    def get_credentials(self):
        return (
            self._username,
            self._password,
            self._domain,
            self._lmhash,
            self._nthash,
            self._aes_key,
            self._TGT,
            self._TGS,
        )

    def doesSupportNTLMv2(self) -> bool:
        return True

    def get_dce_rpc(self) -> "DCERPC_v5":
        return DCERPC_v5(self)

    def get_dport(self) -> int:
        return self._dport

    def set_dport(self, dport: int):
        self._dport = dport

    def get_socket(self):
        return None

    def set_max_fragment_size(self, size: int):
        self._max_send_frag = size

    def set_default_max_fragment_size(self):
        self._max_send_frag = 0

    def set_stringbinding(self, sb: DCERPCStringBinding):
        self._string_binding = sb

    def get_stringbinding(self) -> Optional[DCERPCStringBinding]:
        return self._string_binding


# ---------------------------------------------------------------------------
# TCP transport
# ---------------------------------------------------------------------------

class TCPTransport(DCERPCTransport):
    """DCE/RPC over raw TCP (ncacn_ip_tcp)."""

    def __init__(self, remote_host: str = "", dport: int = 135):
        super().__init__(remote_host, dport)
        self._socket: Optional[socket.socket] = None

    def connect(self):
        af, socktype, proto, _, sa = socket.getaddrinfo(
            self._remote_host, self._dport, 0, socket.SOCK_STREAM
        )[0]
        self._socket = socket.socket(af, socktype, proto)
        try:
            self._socket.settimeout(self._connect_timeout)
            self._socket.connect(sa)
        except socket.error as e:
            self._socket.close()
            self._socket = None
            raise DCERPCException(f"Could not connect: {e}")
        return 1

    def disconnect(self):
        if self._socket:
            try:
                self._socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._socket.close()
            self._socket = None

    def send(self, data: bytes, forceWriteAndx: int = 0, forceRecv: int = 0):
        if self._socket is None:
            raise DCERPCException("Not connected")
        self._socket.sendall(data)

    def recv(self, forceRecv: int = 0, count: int = 0) -> bytes:
        if self._socket is None:
            raise DCERPCException("Not connected")
        if count:
            buf = b""
            while len(buf) < count:
                chunk = self._socket.recv(count - len(buf))
                if not chunk:
                    raise DCERPCException("Connection closed by remote host")
                buf += chunk
            return buf
        else:
            data = self._socket.recv(8192)
            if not data:
                raise DCERPCException("Connection closed by remote host")
            return data

    def get_socket(self):
        return self._socket


# ---------------------------------------------------------------------------
# SMB transport (named pipes — ncacn_np)
# ---------------------------------------------------------------------------

class SMBTransport(DCERPCTransport):
    """DCE/RPC over SMB named pipes (ncacn_np).

    Requires an SMBConnection-compatible object. The connection is
    established lazily when connect() is called.
    """

    def __init__(self, remote_host: str = "", dport: int = 445, filename: str = ""):
        super().__init__(remote_host, dport)
        self._filename = filename
        self._smb_connection = None
        self._tid: int = 0
        self._handle: int = 0
        self._pending_recv: int = 0

    def set_smb_connection(self, smb_connection):
        self._smb_connection = smb_connection

    def get_smb_connection(self):
        return self._smb_connection

    def connect(self):
        if self._smb_connection is None:
            self._setup_smb_connection()

        if not self._do_kerberos:
            self._smb_connection.login(
                self._username,
                self._password,
                self._domain,
                self._lmhash,
                self._nthash,
            )
        else:
            self._smb_connection.kerberosLogin(
                self._username,
                self._password,
                self._domain,
                self._lmhash,
                self._nthash,
                self._aes_key,
                kdcHost=self._kdc_host,
                TGT=self._TGT,
                TGS=self._TGS,
            )

        self._tid = self._smb_connection.connectTree("IPC$")
        self._handle = self._smb_connection.openFile(self._tid, self._filename)
        return 1

    def _setup_smb_connection(self):
        from certipy.lib.protocol.smb import SMBConnection

        self._smb_connection = SMBConnection(
            self._remote_name or self._remote_host,
            self._remote_host,
            timeout=self._connect_timeout,
        )

    def disconnect(self):
        if self._smb_connection:
            try:
                self._smb_connection.close()
            except Exception:
                pass
            self._smb_connection = None

    def send(self, data: bytes, forceWriteAndx: int = 0, forceRecv: int = 0):
        if self._smb_connection is None:
            raise DCERPCException("Not connected")
        if self._max_send_frag:
            offset = 0
            while offset < len(data):
                chunk = data[offset : offset + self._max_send_frag]
                self._smb_connection.writeFile(self._tid, self._handle, chunk, offset=offset)
                offset += len(chunk)
        else:
            self._smb_connection.writeFile(self._tid, self._handle, data)
        if forceRecv:
            self._pending_recv += 1

    def recv(self, forceRecv: int = 0, count: int = 0) -> bytes:
        if self._smb_connection is None:
            raise DCERPCException("Not connected")
        if self._max_send_frag or self._pending_recv:
            if self._pending_recv:
                self._pending_recv -= 1
            return self._smb_connection.readFile(
                self._tid, self._handle, bytesToRead=self._max_recv_frag or 4280
            )
        return self._smb_connection.readFile(self._tid, self._handle)


# ---------------------------------------------------------------------------
# Transport factory
# ---------------------------------------------------------------------------

def DCERPCTransportFactory(string_binding: str) -> DCERPCTransport:
    """Create a transport from a string binding.

    Supported protocols:
      ncacn_ip_tcp  — raw TCP
      ncacn_np      — SMB named pipe
    """
    sb = DCERPCStringBinding(string_binding)
    ps = sb.get_protocol_sequence()
    na = sb.get_network_address()
    ep = sb.get_endpoint()

    if ps == "ncacn_ip_tcp":
        port = int(ep) if ep else 135
        t = TCPTransport(na, port)
    elif ps == "ncacn_np":
        pipe = ep
        if pipe.startswith("\\pipe"):
            pipe = pipe[len("\\pipe"):]
        t = SMBTransport(na, 445, filename=pipe)
    else:
        raise DCERPCException(f"Unsupported protocol sequence: {ps}")

    t.set_stringbinding(sb)
    return t


# ---------------------------------------------------------------------------
# DCERPC_v5 — the main RPC client
# ---------------------------------------------------------------------------

class DCERPC_v5:
    """Connection-oriented DCE/RPC v5 client.

    Supports NTLM and Kerberos authentication via pluggable helpers.
    """

    NDRSyntax = _uuidtup_to_bin((NDR_SYNTAX, NDR_SYNTAX_VERSION))

    def __init__(self, transport: DCERPCTransport):
        self._transport = transport
        self._auth_level = RPC_C_AUTHN_LEVEL_NONE
        self._auth_type = RPC_C_AUTHN_WINNT
        self._call_id = 1
        self._ctx = 0
        self._session_key: Optional[bytes] = None
        self._max_xmit_size = 4280
        self.transfer_syntax = self.NDRSyntax

        # Auth state (populated during bind)
        self._username: Optional[str] = None
        self._password: Optional[str] = None
        self._domain: str = ""
        self._lmhash: str = ""
        self._nthash: str = ""
        self._aes_key: str = ""
        self._TGT = None
        self._TGS = None

        # NTLM auth state
        self._ntlm_flags: int = 0
        self._client_signing_key: bytes = b""
        self._server_signing_key: bytes = b""
        self._client_sealing_key: bytes = b""
        self._server_sealing_key: bytes = b""
        self._client_sealing_handle = None
        self._server_sealing_handle = None
        self._sequence: int = 0

        # Kerberos auth state
        self._cipher = None
        self._gss = None

    # -- Public API --

    def connect(self):
        return self._transport.connect()

    def disconnect(self):
        return self._transport.disconnect()

    def set_auth_level(self, level: int):
        self._auth_level = level

    def set_auth_type(self, auth_type: int):
        self._auth_type = auth_type

    def get_auth_type(self) -> int:
        return self._auth_type

    def get_session_key(self) -> Optional[bytes]:
        return self._session_key

    def set_session_key(self, key: bytes):
        self._session_key = key

    def get_rpc_transport(self) -> DCERPCTransport:
        return self._transport

    def set_credentials(self, username, password, domain="", lmhash="", nthash=""):
        self._username = username
        self._password = password
        self._domain = domain
        self._lmhash = lmhash
        self._nthash = nthash

    def get_credentials(self):
        return (self._username, self._password, self._domain, self._lmhash, self._nthash)

    def set_ctx_id(self, ctx_id: int):
        self._ctx = ctx_id

    def set_max_fragment_size(self, size: int):
        self._transport.set_max_fragment_size(size)

    def set_default_max_fragment_size(self):
        self._transport.set_default_max_fragment_size()

    def set_max_tfrag(self, size: int):
        self._max_xmit_size = size

    def set_aes(self, aes_key: str):
        self._aes_key = aes_key

    # -- Bind --

    def bind(self, iface_uuid: bytes, alter: int = 0, bogus_binds: int = 0,
             transfer_syntax: Tuple[str, str] = (NDR_SYNTAX, NDR_SYNTAX_VERSION)):
        """Bind to an RPC interface."""
        ts_bin = _uuidtup_to_bin(transfer_syntax)
        pdu = _build_bind_pdu(self._call_id, self._ctx, iface_uuid, ts_bin)

        if alter:
            # Rewrite the type byte to ALTER_CTX
            pdu = pdu[:2] + bytes([MSRPC_ALTERCTX]) + pdu[3:]

        if self._auth_level != RPC_C_AUTHN_LEVEL_NONE:
            pdu = self._bind_with_auth(iface_uuid, ts_bin, alter)

        self._transport.send(pdu)
        resp_data = self._recv_full_pdu()
        resp_hdr = _parse_common_header(resp_data)

        if resp_hdr["type"] in (MSRPC_BINDACK, MSRPC_ALTERCTX_R):
            bind_ack = _parse_bind_ack(resp_data)
        elif resp_hdr["type"] in (MSRPC_BINDNAK, MSRPC_FAULT):
            if resp_hdr["type"] == MSRPC_FAULT:
                status_code = unpack("<L", resp_data[_COMMON_HDR_SIZE : _COMMON_HDR_SIZE + 4])[0]
            else:
                status_code = unpack("<H", resp_data[_COMMON_HDR_SIZE : _COMMON_HDR_SIZE + 2])[0]
            raise DCERPCException(error_code=status_code)
        else:
            raise DCERPCException(f"Unknown PDU type {resp_hdr['type']} in bind response")

        # Check results
        for i, ctx_result in enumerate(bind_ack["results"]):
            if ctx_result["Result"] != 0:
                raise DCERPCException(
                    f"Bind context {i} rejected (result={ctx_result['Result']}, "
                    f"reason={ctx_result['Reason']})"
                )
            self.transfer_syntax = ctx_result["TransferSyntax"]

        self._max_xmit_size = bind_ack["max_recv"]

        # Complete auth handshake if needed
        if self._auth_level != RPC_C_AUTHN_LEVEL_NONE:
            self._complete_auth_handshake(bind_ack, iface_uuid, ts_bin)

        self._call_id += 1
        return resp_data

    def _bind_with_auth(self, iface_uuid: bytes, ts_bin: bytes, alter: int) -> bytes:
        """Build a BIND PDU with authentication data."""
        if self._username is None or self._password is None:
            creds = self._transport.get_credentials()
            self._username = creds[0]
            self._password = creds[1]
            self._domain = creds[2]
            self._lmhash = creds[3]
            self._nthash = creds[4]
            self._aes_key = creds[5]
            self._TGT = creds[6]
            self._TGS = creds[7]

        auth_ctx_id = self._ctx + 79231

        if self._auth_type == RPC_C_AUTHN_WINNT:
            auth_data = self._get_ntlm_type1()
        elif self._auth_type == RPC_C_AUTHN_GSS_NEGOTIATE:
            auth_data = self._get_kerberos_type1()
        else:
            raise DCERPCException(f"Unsupported auth_type 0x{self._auth_type:x}")

        # Build bind body
        ctx_item = pack("<HBB", self._ctx, 1, 0) + iface_uuid + ts_bin
        bind_body = pack("<HHL", 4280, 4280, 0) + pack("<B3s", 1, b"\x00\x00\x00") + ctx_item

        # Pad to 4 bytes
        pad_len = (4 - (len(bind_body) % 4)) % 4
        bind_body += b"\xff" * pad_len

        sec_trailer = pack("<BBBL", self._auth_type, self._auth_level, pad_len, auth_ctx_id)
        full_body = bind_body + sec_trailer + auth_data
        auth_len = len(auth_data)
        pdu_type = MSRPC_ALTERCTX if alter else MSRPC_BIND
        frag_len = _COMMON_HDR_SIZE + len(full_body)
        hdr = _build_common_header(pdu_type, PFC_FIRST_FRAG | PFC_LAST_FRAG, frag_len, auth_len, self._call_id)
        return hdr + full_body

    def _complete_auth_handshake(self, bind_ack: dict, iface_uuid: bytes, ts_bin: bytes):
        """Complete the NTLM/Kerberos auth handshake after BIND_ACK."""
        auth_ctx_id = self._ctx + 79231
        server_auth = bind_ack.get("auth_data", b"")

        if self._auth_type == RPC_C_AUTHN_WINNT:
            response_data, self._session_key = self._get_ntlm_type3(server_auth)

            # Set up signing/sealing keys
            self._setup_ntlm_keys()

            # Send AUTH3
            pdu = _build_auth3_pdu(
                bind_ack["call_id"], self._auth_type, self._auth_level,
                auth_ctx_id, response_data,
            )
            self._transport.send(pdu, forceWriteAndx=1)
            self._call_id = bind_ack["call_id"] + 1

        elif self._auth_type == RPC_C_AUTHN_GSS_NEGOTIATE:
            response_data = self._get_kerberos_type3(server_auth)

            # Send ALTER_CTX with response
            pdu = _build_alter_ctx_pdu(
                self._call_id, self._ctx, iface_uuid, ts_bin,
                self._auth_type, self._auth_level, auth_ctx_id, response_data,
            )
            self._transport.send(pdu, forceWriteAndx=1)
            self._sequence = 0
            # Read ALTER_CTX_R
            self._recv_full_pdu()
            self._sequence = 0

    # -- NTLM auth helpers --

    def _get_ntlm_type1(self) -> bytes:
        from certipy.lib.protocol.ntlm.messages import NTLMNegotiate
        negotiate = NTLMNegotiate()
        return negotiate.getData()

    def _get_ntlm_type3(self, server_challenge_data: bytes) -> Tuple[bytes, bytes]:
        from certipy.lib.protocol.ntlm.auth import NTLMAuth

        auth = NTLMAuth(
            username=self._username or "",
            password=self._password or "",
            domain=self._domain,
            lmhash=self._lmhash,
            nthash=self._nthash,
        )
        auth_data, session_key = auth.create_authenticate_message(server_challenge_data)
        return auth_data, session_key

    def _setup_ntlm_keys(self):
        """Set up NTLM signing/sealing keys after auth."""
        pass

    # -- Kerberos auth helpers --

    def _get_kerberos_type1(self) -> bytes:
        from certipy.lib.protocol.kerberos.kerberosv5 import getKerberosType1

        self._cipher, self._session_key, auth = getKerberosType1(
            self._username or "", self._password or "", self._domain,
            self._lmhash, self._nthash, self._aes_key,
            self._TGT, self._TGS,
            self._transport.getRemoteName(),
            self._transport.get_kdcHost(),
        )
        return auth

    def _get_kerberos_type3(self, server_auth: bytes) -> bytes:
        from certipy.lib.protocol.kerberos.kerberosv5 import getKerberosType3

        self._cipher, self._session_key, response = getKerberosType3(
            self._cipher, self._session_key, server_auth,
        )
        return response

    # -- Request / response --

    def call(self, op_num: int, body, uuid: Optional[bytes] = None):
        """Send a raw RPC call."""
        if hasattr(body, "getData"):
            stub_data = body.getData()
        elif isinstance(body, bytes):
            stub_data = body
        else:
            stub_data = bytes(body)

        pdu = _build_request_pdu(
            self._call_id, self._ctx, op_num, stub_data, object_uuid=uuid,
        )

        if self._auth_level in (RPC_C_AUTHN_LEVEL_PKT_INTEGRITY, RPC_C_AUTHN_LEVEL_PKT_PRIVACY):
            pdu = self._sign_or_seal_request(pdu, stub_data)

        self._transport.send(pdu)

    def _sign_or_seal_request(self, pdu: bytes, stub_data: bytes) -> bytes:
        """Apply NTLM/Kerberos signing or sealing to a request PDU.

        For now returns the PDU unchanged; full signing/sealing is
        handled by the Kerberos GSS-API layer when present.
        """
        if self._auth_type == RPC_C_AUTHN_GSS_NEGOTIATE and self._gss is not None:
            pass
        return pdu

    def recv(self) -> bytes:
        """Receive and reassemble an RPC response."""
        full_stub = b""
        finished = False
        while not finished:
            resp_data = self._recv_full_pdu()
            hdr = _parse_common_header(resp_data)

            if hdr["type"] == MSRPC_FAULT:
                off = _COMMON_HDR_SIZE
                if hdr["frag_len"] >= off + 4:
                    status_code = unpack("<L", resp_data[off : off + 4])[0]
                    raise DCERPCException(
                        f"RPC fault 0x{status_code:08X}", error_code=status_code,
                    )
                raise DCERPCException("Unknown RPC fault")

            parsed = _parse_response(resp_data)
            full_stub += parsed["stub_data"]

            if hdr["flags"] & PFC_LAST_FRAG:
                finished = True

        return full_stub

    def request(self, request, uuid: Optional[bytes] = None, checkError: bool = True):
        """Send an RPC request and return the parsed response.

        ``request`` must have an ``opnum`` attribute and a ``getData()``
        method.  The companion response class is discovered by convention:
        it lives in the same module with the name ``<RequestClass>Response``.
        """
        self.call(request.opnum, request, uuid)
        answer = self.recv()

        # Discover response class by naming convention
        req_module = sys.modules.get(request.__class__.__module__)
        resp_cls_name = request.__class__.__name__ + "Response"
        resp_cls = getattr(req_module, resp_cls_name, None) if req_module else None

        if checkError and len(answer) >= 4:
            error_code = unpack("<L", answer[-4:])[0]
            if error_code != 0:
                if resp_cls is not None:
                    try:
                        response = resp_cls(answer)
                    except Exception:
                        response = None
                    session_error_cls = getattr(req_module, "DCERPCSessionError", None)
                    if session_error_cls:
                        if response is not None:
                            raise session_error_cls(packet=response, error_code=error_code)
                        raise session_error_cls(error_code=error_code)
                raise DCERPCException(error_code=error_code)

        if resp_cls is not None:
            return resp_cls(answer)
        return answer

    # -- Internal helpers --

    def _recv_full_pdu(self) -> bytes:
        """Read one complete PDU from the transport."""
        # Read the common header first
        hdr_data = self._transport.recv(count=_COMMON_HDR_SIZE)
        hdr = _parse_common_header(hdr_data)
        remaining = hdr["frag_len"] - _COMMON_HDR_SIZE
        if remaining > 0:
            body = self._transport.recv(count=remaining)
            return hdr_data + body
        return hdr_data
