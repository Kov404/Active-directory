"""
Minimal SMB2/3 client — replaces impacket.smbconnection.SMBConnection.

Implements only the operations Certipy needs:
  - NTLM authentication (Kerberos stub for future)
  - Tree connect/disconnect
  - File read (getFile), delete (deleteFile)
  - Named pipe I/O for DCE/RPC transport
"""

import os
import socket
import struct
from typing import Callable, Dict, Optional, Tuple

from certipy.lib.protocol.ntlm.messages import (
    NTLMChallenge,
    build_authenticate,
    build_negotiate,
)
from certipy.lib.protocol.spnego.tokens import (
    NegTokenResp,
    OID_NTLMSSP,
    build_neg_token_init,
    build_neg_token_resp,
)

# ---------------------------------------------------------------------------
# SMB2 constants
# ---------------------------------------------------------------------------

SMB2_MAGIC = b"\xfeSMB"
SMB2_HEADER_SIZE = 64

# Commands
SMB2_NEGOTIATE = 0x0000
SMB2_SESSION_SETUP = 0x0001
SMB2_LOGOFF = 0x0002
SMB2_TREE_CONNECT = 0x0003
SMB2_TREE_DISCONNECT = 0x0004
SMB2_CREATE = 0x0005
SMB2_CLOSE = 0x0006
SMB2_READ = 0x0008
SMB2_WRITE = 0x0009
SMB2_IOCTL = 0x000B

# Flags
SMB2_FLAGS_RESPONSE = 0x00000001

# Dialects
SMB2_DIALECT_202 = 0x0202
SMB2_DIALECT_210 = 0x0210
SMB2_DIALECT_300 = 0x0300
SMB2_DIALECT_311 = 0x0311

# File access
FILE_READ_DATA = 0x00000001
FILE_WRITE_DATA = 0x00000002
FILE_READ_EA = 0x00000008
FILE_READ_ATTRIBUTES = 0x00000080
DELETE = 0x00010000
READ_CONTROL = 0x00020000
SYNCHRONIZE = 0x00100000
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000

# Share access
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004

# Create disposition
FILE_OPEN = 0x00000001
FILE_CREATE = 0x00000002
FILE_OVERWRITE_IF = 0x00000005

# Create options
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_DELETE_ON_CLOSE = 0x00001000

# IOCTL
FSCTL_PIPE_TRANSCEIVE = 0x0011C017

# NT Status codes
STATUS_SUCCESS = 0x00000000
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
STATUS_BUFFER_OVERFLOW = 0x80000005
STATUS_END_OF_FILE = 0xC0000011

# Negotiate contexts (SMB 3.1.1)
SMB2_PREAUTH_INTEGRITY_CAPABILITIES = 0x0001
SMB2_ENCRYPTION_CAPABILITIES = 0x0002


def _pad_to(offset: int, alignment: int) -> int:
    r = offset % alignment
    return (alignment - r) % alignment


class SMBError(Exception):
    def __init__(self, msg: str, status: int = 0):
        self.status = status
        super().__init__(msg)


# ---------------------------------------------------------------------------
# SMB2 Header builder / parser
# ---------------------------------------------------------------------------

def _build_header(
    command: int,
    message_id: int,
    session_id: int = 0,
    tree_id: int = 0,
    flags: int = 0,
    credit_charge: int = 1,
    credit_request: int = 256,
) -> bytearray:
    hdr = bytearray(SMB2_HEADER_SIZE)
    hdr[0:4] = SMB2_MAGIC
    struct.pack_into("<H", hdr, 4, SMB2_HEADER_SIZE)  # StructureSize
    struct.pack_into("<H", hdr, 6, credit_charge)
    struct.pack_into("<I", hdr, 8, 0)  # Status
    struct.pack_into("<H", hdr, 12, command)
    struct.pack_into("<H", hdr, 14, credit_request)
    struct.pack_into("<I", hdr, 16, flags)
    struct.pack_into("<I", hdr, 20, 0)  # NextCommand
    struct.pack_into("<Q", hdr, 24, message_id)
    struct.pack_into("<I", hdr, 32, 0)  # Reserved / ProcessId
    struct.pack_into("<I", hdr, 36, tree_id)
    struct.pack_into("<Q", hdr, 40, session_id)
    # Signature 16 bytes at offset 48 — left as zeros
    return hdr


def _parse_header(data: bytes) -> dict:
    if len(data) < SMB2_HEADER_SIZE or data[0:4] != SMB2_MAGIC:
        raise SMBError("Invalid SMB2 header")
    return {
        "StructureSize": struct.unpack_from("<H", data, 4)[0],
        "CreditCharge": struct.unpack_from("<H", data, 6)[0],
        "Status": struct.unpack_from("<I", data, 8)[0],
        "Command": struct.unpack_from("<H", data, 12)[0],
        "CreditResponse": struct.unpack_from("<H", data, 14)[0],
        "Flags": struct.unpack_from("<I", data, 16)[0],
        "NextCommand": struct.unpack_from("<I", data, 20)[0],
        "MessageId": struct.unpack_from("<Q", data, 24)[0],
        "TreeId": struct.unpack_from("<I", data, 36)[0],
        "SessionId": struct.unpack_from("<Q", data, 40)[0],
    }


# ---------------------------------------------------------------------------
# SMBConnection
# ---------------------------------------------------------------------------

class SMBConnection:
    """
    Minimal SMB2 client matching impacket's SMBConnection interface.

    Usage:
        conn = SMBConnection("server", "10.0.0.1", timeout=10)
        conn.login("user", "pass", "DOMAIN", "", "")
        tid = conn.connectTree("C$")
        conn.getFile("C$", "\\path\\file.txt", callback)
        conn.deleteFile("C$", "\\path\\file.txt")
    """

    def __init__(
        self,
        remoteName: str,
        remoteHost: str,
        myName: str = "",
        sess_port: int = 445,
        timeout: int = 60,
        preferredDialect: Optional[int] = None,
    ):
        self._remote_name = remoteName
        self._remote_host = remoteHost
        self._port = sess_port
        self._timeout = timeout

        self._sock: Optional[socket.socket] = None
        self._message_id: int = 0
        self._session_id: int = 0
        self._dialect: int = 0
        self._max_read_size: int = 65536
        self._max_write_size: int = 65536
        self._max_transact_size: int = 65536
        self._session_key: bytes = b""
        self._trees: Dict[str, int] = {}
        self._gss_negotiate_token: bytes = b""
        self._server_guid: bytes = b""

        self._connect_and_negotiate(preferredDialect)

    # ------------------------------------------------------------------
    # Transport
    # ------------------------------------------------------------------

    def _connect_and_negotiate(self, preferred: Optional[int]) -> None:
        self._sock = socket.create_connection(
            (self._remote_host, self._port), timeout=self._timeout
        )
        self._negotiate(preferred)

    def _send_raw(self, data: bytes) -> None:
        length = len(data)
        # NetBIOS-like 4-byte length prefix (first byte 0)
        header = struct.pack(">I", length)
        header = b"\x00" + header[1:]  # ensure first byte is 0
        self._sock.sendall(header + data)  # type: ignore

    def _recv_raw(self) -> bytes:
        hdr = self._recv_bytes(4)
        length = struct.unpack(">I", b"\x00" + hdr[1:])[0]
        return self._recv_bytes(length)

    def _recv_bytes(self, count: int) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            chunk = self._sock.recv(count - len(buf))  # type: ignore
            if not chunk:
                raise SMBError("Connection closed")
            buf.extend(chunk)
        return bytes(buf)

    def _next_mid(self) -> int:
        mid = self._message_id
        self._message_id += 1
        return mid

    def _send_smb2(self, command: int, payload: bytes, tree_id: int = 0, flags: int = 0) -> bytes:
        hdr = _build_header(
            command=command,
            message_id=self._next_mid(),
            session_id=self._session_id,
            tree_id=tree_id,
            flags=flags,
        )
        self._send_raw(bytes(hdr) + payload)
        return self._recv_raw()

    # ------------------------------------------------------------------
    # Negotiate
    # ------------------------------------------------------------------

    def _negotiate(self, preferred: Optional[int]) -> None:
        if preferred:
            dialects = [preferred]
        else:
            dialects = [SMB2_DIALECT_202, SMB2_DIALECT_210, SMB2_DIALECT_300, SMB2_DIALECT_311]

        # SMB2 NEGOTIATE request
        # StructureSize(2) + DialectCount(2) + SecurityMode(2) + Reserved(2) +
        # Capabilities(4) + ClientGuid(16) + ClientStartTime or NegContexts(8) + Dialects
        dialect_count = len(dialects)
        payload = bytearray(36 + dialect_count * 2)
        struct.pack_into("<H", payload, 0, 36)  # StructureSize
        struct.pack_into("<H", payload, 2, dialect_count)
        struct.pack_into("<H", payload, 4, 0x01)  # SecurityMode: signing enabled
        struct.pack_into("<I", payload, 8, 0)  # Capabilities
        # ClientGuid at offset 12 (16 bytes) — random
        client_guid = os.urandom(16)
        payload[12:28] = client_guid

        # NegotiateContextOffset/Count for 3.1.1
        negotiate_context_offset = 0
        negotiate_context_count = 0
        contexts_data = b""

        if SMB2_DIALECT_311 in dialects:
            negotiate_context_count = 2
            # Offset = header(64) + fixed payload(36) + dialects
            negotiate_context_offset = SMB2_HEADER_SIZE + 36 + dialect_count * 2
            # Pad to 8-byte boundary
            pad_needed = _pad_to(negotiate_context_offset, 8)
            negotiate_context_offset += pad_needed

            # Preauth integrity context
            preauth = struct.pack("<HH", 1, 0x0001)  # HashAlgorithmCount=1, SHA-512
            preauth_salt = os.urandom(32)
            preauth += struct.pack("<H", 32) + preauth_salt  # SaltLength + Salt
            ctx1 = struct.pack("<HHI", SMB2_PREAUTH_INTEGRITY_CAPABILITIES, len(preauth), 0) + preauth

            # Encryption context
            enc = struct.pack("<HHH", 2, 0x0002, 0x0001)  # CipherCount=2, AES-128-GCM, AES-128-CCM
            ctx2_data = enc
            # pad ctx1 to 8 bytes
            ctx1_pad = _pad_to(len(ctx1), 8)
            ctx2 = struct.pack("<HHI", SMB2_ENCRYPTION_CAPABILITIES, len(ctx2_data), 0) + ctx2_data

            contexts_data = b"\x00" * pad_needed + ctx1 + b"\x00" * ctx1_pad + ctx2

        struct.pack_into("<I", payload, 28, negotiate_context_offset)
        struct.pack_into("<H", payload, 32, negotiate_context_count)
        # Reserved2 at 34 already 0

        for i, d in enumerate(dialects):
            struct.pack_into("<H", payload, 36 + i * 2, d)

        # Send negotiate
        hdr = _build_header(
            command=SMB2_NEGOTIATE,
            message_id=self._next_mid(),
            credit_charge=0,
        )
        self._send_raw(bytes(hdr) + bytes(payload) + contexts_data)
        resp = self._recv_raw()

        resp_hdr = _parse_header(resp)
        if resp_hdr["Status"] != STATUS_SUCCESS:
            raise SMBError(f"NEGOTIATE failed: 0x{resp_hdr['Status']:08X}", resp_hdr["Status"])

        body = resp[SMB2_HEADER_SIZE:]
        # Parse negotiate response
        self._dialect = struct.unpack_from("<H", body, 4)[0]
        # SecurityMode at offset 2
        # ServerGuid at offset 8
        self._server_guid = body[8:24]
        # MaxTransactSize, MaxReadSize, MaxWriteSize at offsets 28, 32, 36
        self._max_transact_size = struct.unpack_from("<I", body, 28)[0]
        self._max_read_size = struct.unpack_from("<I", body, 32)[0]
        self._max_write_size = struct.unpack_from("<I", body, 36)[0]
        # SecurityBuffer at offset 56 (SecurityBufferOffset from header start, Length)
        sec_offset = struct.unpack_from("<H", body, 56)[0]
        sec_length = struct.unpack_from("<H", body, 58)[0]
        if sec_offset > 0 and sec_length > 0:
            abs_offset = sec_offset - SMB2_HEADER_SIZE
            self._gss_negotiate_token = body[abs_offset : abs_offset + sec_length]

    # ------------------------------------------------------------------
    # Session setup (NTLM)
    # ------------------------------------------------------------------

    def login(
        self,
        user: str,
        password: str,
        domain: str = "",
        lmhash: str = "",
        nthash: str = "",
    ) -> bool:
        lm_bytes = bytes.fromhex(lmhash) if lmhash else b""
        nt_bytes = bytes.fromhex(nthash) if nthash else b""
        return self._ntlm_auth(user, password, domain, lm_bytes, nt_bytes)

    def kerberosLogin(
        self,
        user: str,
        password: str,
        domain: str,
        lmhash: str = "",
        nthash: str = "",
        aesKey: str = "",
        kdcHost: Optional[str] = None,
        TGT: Optional[dict] = None,
        TGS: Optional[dict] = None,
        useCache: bool = True,
    ) -> bool:
        raise NotImplementedError(
            "Kerberos SMB authentication not yet implemented in the custom SMB client. "
            "This requires AP-REQ token building — will be added in a future update."
        )

    def _ntlm_auth(
        self, user: str, password: str, domain: str, lmhash: bytes, nthash: bytes
    ) -> bool:
        # Step 1: Send NTLM NEGOTIATE wrapped in SPNEGO
        negotiate_msg = build_negotiate()
        spnego_init = build_neg_token_init(
            mech_types=[OID_NTLMSSP],
            mech_token=negotiate_msg,
        )
        resp = self._session_setup(spnego_init)
        resp_hdr = _parse_header(resp)

        if resp_hdr["Status"] != STATUS_MORE_PROCESSING_REQUIRED:
            raise SMBError(
                f"SESSION_SETUP step 1 failed: 0x{resp_hdr['Status']:08X}",
                resp_hdr["Status"],
            )

        self._session_id = resp_hdr["SessionId"]

        # Extract SPNEGO response token (contains NTLM CHALLENGE)
        body = resp[SMB2_HEADER_SIZE:]
        sec_offset = struct.unpack_from("<H", body, 4)[0]
        sec_length = struct.unpack_from("<H", body, 6)[0]
        spnego_resp_bytes = body[sec_offset - SMB2_HEADER_SIZE : sec_offset - SMB2_HEADER_SIZE + sec_length]

        spnego_resp = NegTokenResp(spnego_resp_bytes)
        challenge_bytes = spnego_resp.response_token
        if challenge_bytes is None:
            raise SMBError("No NTLM challenge in SPNEGO response")

        # Step 2: Parse challenge, build authenticate
        challenge = NTLMChallenge(challenge_bytes)
        auth_msg, session_key = build_authenticate(
            challenge=challenge,
            user=user,
            password=password,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
        )
        self._session_key = session_key

        # Wrap in SPNEGO response token
        spnego_auth = build_neg_token_resp(response_token=auth_msg)
        resp = self._session_setup(spnego_auth)
        resp_hdr = _parse_header(resp)

        if resp_hdr["Status"] != STATUS_SUCCESS:
            status = resp_hdr["Status"]
            raise SMBError(
                f"SESSION_SETUP authentication failed: 0x{status:08X} "
                f"({'STATUS_LOGON_FAILURE' if status == 0xC000006D else 'unknown'})",
                status,
            )

        return True

    def _session_setup(self, security_blob: bytes) -> bytes:
        # SESSION_SETUP request structure:
        # StructureSize(2)=25 + Flags(1) + SecurityMode(1) + Capabilities(4) +
        # Channel(4) + SecurityBufferOffset(2) + SecurityBufferLength(2) +
        # PreviousSessionId(8)
        payload = bytearray(24)
        struct.pack_into("<H", payload, 0, 25)  # StructureSize (odd = variable-length)
        struct.pack_into("<B", payload, 2, 0)  # Flags
        struct.pack_into("<B", payload, 3, 0x01)  # SecurityMode: signing enabled
        struct.pack_into("<I", payload, 4, 0)  # Capabilities
        struct.pack_into("<I", payload, 8, 0)  # Channel
        # SecurityBufferOffset = header(64) + fixed(24) = 88
        sec_offset = SMB2_HEADER_SIZE + 24
        struct.pack_into("<H", payload, 12, sec_offset)
        struct.pack_into("<H", payload, 14, len(security_blob))
        # PreviousSessionId at 16 (8 bytes) = 0

        hdr = _build_header(
            command=SMB2_SESSION_SETUP,
            message_id=self._next_mid(),
            session_id=self._session_id,
            credit_charge=0,
        )
        self._send_raw(bytes(hdr) + bytes(payload) + security_blob)
        return self._recv_raw()

    # ------------------------------------------------------------------
    # Tree connect/disconnect
    # ------------------------------------------------------------------

    def connectTree(self, share: str) -> int:
        path = f"\\\\{self._remote_name}\\{share}"
        path_bytes = path.encode("utf-16-le")

        # TREE_CONNECT: StructureSize(2)=9 + Reserved(2) + PathOffset(2) + PathLength(2)
        payload = bytearray(8)
        struct.pack_into("<H", payload, 0, 9)  # StructureSize
        struct.pack_into("<H", payload, 2, 0)  # Reserved / Flags
        path_offset = SMB2_HEADER_SIZE + 8
        struct.pack_into("<H", payload, 4, path_offset)
        struct.pack_into("<H", payload, 6, len(path_bytes))

        resp = self._send_smb2(SMB2_TREE_CONNECT, bytes(payload) + path_bytes)
        resp_hdr = _parse_header(resp)

        if resp_hdr["Status"] != STATUS_SUCCESS:
            status_name = ""
            if resp_hdr["Status"] == 0xC00000CC:
                status_name = "STATUS_BAD_NETWORK_NAME"
            raise SMBError(
                f"TREE_CONNECT to '{share}' failed: 0x{resp_hdr['Status']:08X} {status_name}",
                resp_hdr["Status"],
            )

        tid = resp_hdr["TreeId"]
        self._trees[share] = tid
        return tid

    def disconnectTree(self, tid: int) -> None:
        payload = struct.pack("<HH", 4, 0)  # StructureSize=4, Reserved=0
        self._send_smb2(SMB2_TREE_DISCONNECT, payload, tree_id=tid)

    # ------------------------------------------------------------------
    # Create / Close
    # ------------------------------------------------------------------

    def _create(
        self,
        tree_id: int,
        filename: str,
        desired_access: int,
        share_access: int = FILE_SHARE_READ,
        create_disposition: int = FILE_OPEN,
        create_options: int = FILE_NON_DIRECTORY_FILE,
        impersonation_level: int = 2,  # Impersonation
    ) -> Tuple[bytes, bytes]:
        """Open a file or pipe, return (file_id_persistent, file_id_volatile)."""
        name_bytes = filename.lstrip("\\").encode("utf-16-le")

        # CREATE request (StructureSize=57)
        fixed_size = 56
        name_offset = SMB2_HEADER_SIZE + fixed_size
        payload = bytearray(fixed_size)
        struct.pack_into("<H", payload, 0, 57)  # StructureSize
        struct.pack_into("<B", payload, 2, 0)  # SecurityFlags
        struct.pack_into("<B", payload, 3, 0)  # RequestedOplockLevel
        struct.pack_into("<I", payload, 4, impersonation_level)
        # SmbCreateFlags at 8 (8 bytes) = 0
        # Reserved at 16 (8 bytes) = 0
        struct.pack_into("<I", payload, 24, desired_access)
        struct.pack_into("<I", payload, 28, 0)  # FileAttributes
        struct.pack_into("<I", payload, 32, share_access)
        struct.pack_into("<I", payload, 36, create_disposition)
        struct.pack_into("<I", payload, 40, create_options)
        struct.pack_into("<H", payload, 44, name_offset)  # NameOffset
        struct.pack_into("<H", payload, 46, len(name_bytes))  # NameLength
        # CreateContextsOffset/Length at 48/52 = 0

        resp = self._send_smb2(SMB2_CREATE, bytes(payload) + name_bytes, tree_id=tree_id)
        resp_hdr = _parse_header(resp)

        if resp_hdr["Status"] != STATUS_SUCCESS:
            status_hex = f"0x{resp_hdr['Status']:08X}"
            status_name = ""
            s = resp_hdr["Status"]
            if s == 0xC0000034:
                status_name = "STATUS_OBJECT_NAME_NOT_FOUND"
            elif s == 0xC0000022:
                status_name = "STATUS_ACCESS_DENIED"
            elif s == 0xC000003A:
                status_name = "STATUS_OBJECT_PATH_NOT_FOUND"
            raise SMBError(
                f"CREATE '{filename}' failed: {status_hex} {status_name}", resp_hdr["Status"]
            )

        body = resp[SMB2_HEADER_SIZE:]
        # FileId at offset 64 (persistent 8 bytes + volatile 8 bytes)
        fid_persistent = body[64:72]
        fid_volatile = body[72:80]
        return fid_persistent, fid_volatile

    def _close(self, tree_id: int, fid_persistent: bytes, fid_volatile: bytes) -> None:
        # CLOSE: StructureSize(2)=24 + Flags(2) + Reserved(4) + FileId(16)
        payload = struct.pack("<HHI", 24, 0, 0) + fid_persistent + fid_volatile
        self._send_smb2(SMB2_CLOSE, payload, tree_id=tree_id)

    # ------------------------------------------------------------------
    # Read / Write
    # ------------------------------------------------------------------

    def _read(
        self, tree_id: int, fid_persistent: bytes, fid_volatile: bytes,
        offset: int = 0, length: int = 0,
    ) -> bytes:
        if length == 0:
            length = self._max_read_size

        # READ: StructureSize(2)=49 + Padding(1) + Flags(1) + Length(4) +
        # Offset(8) + FileId(16) + MinimumCount(4) + Channel(4) +
        # RemainingBytes(4) + ReadChannelInfoOffset(2) + ReadChannelInfoLength(2)
        payload = bytearray(48)
        struct.pack_into("<H", payload, 0, 49)  # StructureSize
        struct.pack_into("<B", payload, 2, 0x50)  # Padding
        struct.pack_into("<I", payload, 4, length)
        struct.pack_into("<Q", payload, 8, offset)
        payload[16:24] = fid_persistent
        payload[24:32] = fid_volatile
        struct.pack_into("<I", payload, 32, 1)  # MinimumCount
        # rest zeros

        # Pad one byte for the Buffer field (StructureSize is odd = 49)
        payload += b"\x00"

        resp = self._send_smb2(SMB2_READ, bytes(payload), tree_id=tree_id)
        resp_hdr = _parse_header(resp)

        if resp_hdr["Status"] == STATUS_END_OF_FILE:
            return b""

        if resp_hdr["Status"] != STATUS_SUCCESS and resp_hdr["Status"] != STATUS_BUFFER_OVERFLOW:
            raise SMBError(f"READ failed: 0x{resp_hdr['Status']:08X}", resp_hdr["Status"])

        body = resp[SMB2_HEADER_SIZE:]
        data_offset = struct.unpack_from("<B", body, 2)[0]
        data_length = struct.unpack_from("<I", body, 4)[0]
        abs_offset = data_offset - SMB2_HEADER_SIZE
        return body[abs_offset : abs_offset + data_length]

    def _write(
        self, tree_id: int, fid_persistent: bytes, fid_volatile: bytes,
        data: bytes, offset: int = 0,
    ) -> int:
        # WRITE: StructureSize(2)=49 + DataOffset(2) + Length(4) + Offset(8) +
        # FileId(16) + Channel(4) + RemainingBytes(4) + WriteChannelInfoOffset(2) +
        # WriteChannelInfoLength(2) + Flags(4) + Buffer(variable)
        data_offset = SMB2_HEADER_SIZE + 48  # fixed part is 48 bytes
        payload = bytearray(48)
        struct.pack_into("<H", payload, 0, 49)  # StructureSize
        struct.pack_into("<H", payload, 2, data_offset)  # DataOffset
        struct.pack_into("<I", payload, 4, len(data))
        struct.pack_into("<Q", payload, 8, offset)
        payload[16:24] = fid_persistent
        payload[24:32] = fid_volatile
        # rest zeros

        resp = self._send_smb2(SMB2_WRITE, bytes(payload) + data, tree_id=tree_id)
        resp_hdr = _parse_header(resp)

        if resp_hdr["Status"] != STATUS_SUCCESS:
            raise SMBError(f"WRITE failed: 0x{resp_hdr['Status']:08X}", resp_hdr["Status"])

        body = resp[SMB2_HEADER_SIZE:]
        count = struct.unpack_from("<I", body, 4)[0]
        return count

    # ------------------------------------------------------------------
    # IOCTL (pipe transact)
    # ------------------------------------------------------------------

    def _ioctl(
        self, tree_id: int, fid_persistent: bytes, fid_volatile: bytes,
        ctl_code: int, input_data: bytes, max_output: int = 65536,
    ) -> bytes:
        # IOCTL: StructureSize(2)=57 + Reserved(2) + CtlCode(4) + FileId(16) +
        # InputOffset(4) + InputCount(4) + MaxInputResponse(4) +
        # OutputOffset(4) + OutputCount(4) + MaxOutputResponse(4) +
        # Flags(4) + Reserved2(4) + Buffer
        input_offset = SMB2_HEADER_SIZE + 56
        payload = bytearray(56)
        struct.pack_into("<H", payload, 0, 57)  # StructureSize
        struct.pack_into("<H", payload, 2, 0)  # Reserved
        struct.pack_into("<I", payload, 4, ctl_code)
        payload[8:16] = fid_persistent
        payload[16:24] = fid_volatile
        struct.pack_into("<I", payload, 24, input_offset)
        struct.pack_into("<I", payload, 28, len(input_data))
        struct.pack_into("<I", payload, 32, 0)  # MaxInputResponse
        struct.pack_into("<I", payload, 36, 0)  # OutputOffset (server fills)
        struct.pack_into("<I", payload, 40, 0)  # OutputCount
        struct.pack_into("<I", payload, 44, max_output)
        struct.pack_into("<I", payload, 48, 0x01)  # Flags: IS_FSCTL
        # Reserved2 at 52 = 0

        resp = self._send_smb2(SMB2_IOCTL, bytes(payload) + input_data, tree_id=tree_id)
        resp_hdr = _parse_header(resp)

        if resp_hdr["Status"] != STATUS_SUCCESS and resp_hdr["Status"] != STATUS_BUFFER_OVERFLOW:
            raise SMBError(f"IOCTL failed: 0x{resp_hdr['Status']:08X}", resp_hdr["Status"])

        body = resp[SMB2_HEADER_SIZE:]
        out_offset = struct.unpack_from("<I", body, 36)[0]
        out_count = struct.unpack_from("<I", body, 40)[0]
        abs_off = out_offset - SMB2_HEADER_SIZE
        return body[abs_off : abs_off + out_count]

    # ------------------------------------------------------------------
    # High-level file operations
    # ------------------------------------------------------------------

    def getFile(self, shareName: str, pathName: str, callback: Callable[[bytes], None]) -> None:
        tid = self._trees.get(shareName)
        if tid is None:
            tid = self.connectTree(shareName)

        fid_p, fid_v = self._create(
            tid, pathName,
            desired_access=FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            share_access=FILE_SHARE_READ | FILE_SHARE_DELETE,
        )

        try:
            offset = 0
            while True:
                chunk = self._read(tid, fid_p, fid_v, offset=offset, length=min(65536, self._max_read_size))
                if not chunk:
                    break
                callback(chunk)
                offset += len(chunk)
        finally:
            self._close(tid, fid_p, fid_v)

    def deleteFile(self, shareName: str, pathName: str) -> None:
        tid = self._trees.get(shareName)
        if tid is None:
            tid = self.connectTree(shareName)

        fid_p, fid_v = self._create(
            tid, pathName,
            desired_access=DELETE | FILE_READ_ATTRIBUTES,
            share_access=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            create_options=FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
        )
        self._close(tid, fid_p, fid_v)

    # ------------------------------------------------------------------
    # Named pipe I/O (for DCE/RPC)
    # ------------------------------------------------------------------

    def open_pipe(self, tree_id: int, pipe_name: str) -> Tuple[bytes, bytes]:
        return self._create(
            tree_id, pipe_name,
            desired_access=FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
            share_access=FILE_SHARE_READ | FILE_SHARE_WRITE,
            create_options=FILE_NON_DIRECTORY_FILE,
        )

    def write_pipe(self, tree_id: int, fid_p: bytes, fid_v: bytes, data: bytes) -> int:
        return self._write(tree_id, fid_p, fid_v, data)

    def read_pipe(self, tree_id: int, fid_p: bytes, fid_v: bytes, length: int = 65536) -> bytes:
        return self._read(tree_id, fid_p, fid_v, length=length)

    def transact_pipe(
        self, tree_id: int, fid_p: bytes, fid_v: bytes, data: bytes
    ) -> bytes:
        return self._ioctl(tree_id, fid_p, fid_v, FSCTL_PIPE_TRANSCEIVE, data)

    def close_pipe(self, tree_id: int, fid_p: bytes, fid_v: bytes) -> None:
        self._close(tree_id, fid_p, fid_v)

    # ------------------------------------------------------------------
    # Misc
    # ------------------------------------------------------------------

    def getSessionKey(self) -> bytes:
        return self._session_key

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def __del__(self):
        self.close()
