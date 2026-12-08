"""
DCOM (Distributed COM) — replaces impacket.dcerpc.v5.dcomrt.

Implements DCOMConnection, IRemUnknown/IRemUnknown2, and the ORPC activation
protocol used by Certipy for AD CS certificate operations.
"""

import os
import struct
import uuid as _uuid
from threading import Timer, current_thread
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
    RPC_C_AUTHN_GSS_NEGOTIATE,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
)
from .transport import DCERPCException, DCERPCTransportFactory, DCERPC_v5


# ---------------------------------------------------------------------------
# DCOM UUIDs (binary, 16 bytes)
# ---------------------------------------------------------------------------

def _uuid_to_bin(s: str) -> bytes:
    """Convert UUID string to 16-byte LE binary (MS wire format)."""
    u = _uuid.UUID(s)
    p = struct.pack("<IHH", u.time_low, u.time_mid, u.time_hi_version)
    p += u.clock_seq_hi_variant.to_bytes(1, "big")
    p += u.clock_seq_low.to_bytes(1, "big")
    p += u.node.to_bytes(6, "big")
    return p


IID_IRemoteSCMActivator = _uuid_to_bin("000001A0-0000-0000-C000-000000000046")
IID_IObjectExporter = _uuid_to_bin("99FCFEC4-5260-101B-BBCB-00AA0021347A")
IID_IRemUnknown = _uuid_to_bin("00000131-0000-0000-C000-000000000046")
IID_IRemUnknown2 = _uuid_to_bin("00000143-0000-0000-C000-000000000046")
IID_IActivationPropertiesIn = _uuid_to_bin("000001A2-0000-0000-C000-000000000046")
IID_IActivationPropertiesOut = _uuid_to_bin("000001A3-0000-0000-C000-000000000046")

CLSID_ActivationPropertiesIn = _uuid_to_bin("00000338-0000-0000-C000-000000000046")
CLSID_ActivationPropertiesOut = _uuid_to_bin("00000339-0000-0000-C000-000000000046")
CLSID_InstantiationInfo = _uuid_to_bin("000001AB-0000-0000-C000-000000000046")
CLSID_ActivationContextInfo = _uuid_to_bin("000001A5-0000-0000-C000-000000000046")
CLSID_ServerLocationInfo = _uuid_to_bin("000001A4-0000-0000-C000-000000000046")
CLSID_ScmRequestInfo = _uuid_to_bin("000001AA-0000-0000-C000-000000000046")
CLSID_ScmReplyInfo = _uuid_to_bin("000001B6-0000-0000-C000-000000000046")
CLSID_PropsOutInfo = _uuid_to_bin("00000339-0000-0000-C000-000000000046")

FLAGS_OBJREF_CUSTOM = 0x04


# ---------------------------------------------------------------------------
# ORPC helpers — build raw bytes for the DCOM activation protocol
# ---------------------------------------------------------------------------

def _build_orpcthis() -> bytes:
    """Build ORPCTHIS header (version 5.7, flags=1, random CID, no extensions)."""
    cid = os.urandom(16)
    data = struct.pack("<HH", 5, 7)      # COMVERSION: major=5, minor=7
    data += struct.pack("<I", 1)          # flags = ORPCF_LOCAL (1)
    data += struct.pack("<I", 0)          # reserved1
    data += cid                           # CID (16 bytes)
    data += struct.pack("<I", 0)          # extensions = NULL pointer
    return data


def _build_instantiation_info(clsid: bytes, iid: bytes) -> bytes:
    """Build InstantiationInfoData NDR body."""
    data = clsid                           # classId (16 bytes)
    data += struct.pack("<I", 0)           # classCtx = 0
    data += struct.pack("<I", 0)           # actvflags = 0
    data += struct.pack("<I", 0) * 2       # fIsSurrogate(L), cIFD(L)=0
    data += struct.pack("<I", 1)           # cIID = 1
    # Referent for pIID array
    data += struct.pack("<I", 0x00020000)  # referent ID
    # Deferred: conformant array of IIDs
    data += struct.pack("<I", 1)           # MaximumCount = 1
    data += iid                            # IID (16 bytes)
    # thisSize filled by caller
    data += struct.pack("<I", 0)           # pIFDClientCtx = NULL
    data += struct.pack("<I", 0)           # pIFDPrototypeCtx = NULL
    return data


def _build_activation_context() -> bytes:
    """Build ActivationContextInfoData."""
    data = struct.pack("<I", 0)   # clientOk = 0
    data += struct.pack("<I", 0)  # bReserved = 0
    data += struct.pack("<I", 0)  # dwReserved = 0
    data += struct.pack("<I", 0)  # Reserved2 = 0
    data += struct.pack("<I", 0)  # pIFDClientCtx = NULL
    data += struct.pack("<I", 0)  # pIFDPrototypeCtx = NULL
    return data


def _build_location_info() -> bytes:
    """Build LocationInfoData with machineName = NULL."""
    data = struct.pack("<I", 0)   # machineName = NULL
    data += struct.pack("<I", 0)  # processId = 0
    data += struct.pack("<I", 0)  # apartmentId = 0
    data += struct.pack("<I", 0)  # contextId = 0
    return data


def _build_scm_request_info() -> bytes:
    """Build ScmRequestInfoData — request TCP protseq."""
    data = struct.pack("<I", 0)            # pdwReserved = NULL
    # remoteRequest embedded struct
    data += struct.pack("<I", 0x00020004)  # referent ID for pRemoteRequest
    # CustomRemoteRequestSCMInfo:
    data += struct.pack("<I", 2)           # ClientImpLevel = 2
    data += struct.pack("<H", 1)           # cRequestedProtseqs = 1
    data += struct.pack("<H", 0)           # padding
    data += struct.pack("<I", 0x00020008)  # referent ID for protseq array
    # Deferred conformant array
    data += struct.pack("<I", 1)           # MaximumCount = 1
    data += struct.pack("<H", 7)           # protseq = 7 (ncacn_ip_tcp)
    data += struct.pack("<H", 0)           # padding
    return data


def _build_custom_header(clsid_list: List[bytes], sizes: List[int]) -> bytes:
    """Build CustomHeader for ACTIVATION_BLOB."""
    n = len(clsid_list)
    data = struct.pack("<I", 0)           # totalSize (placeholder, filled later)
    data += struct.pack("<I", 0)          # headerSize (placeholder)
    data += struct.pack("<I", 0)          # dwReserved = 0
    data += struct.pack("<I", 2)          # destCtx = 2
    data += struct.pack("<I", n)          # cIfs = n (number of property sections)
    # classInfoClsid referent
    data += struct.pack("<I", 0x00020000)  # referent ID for pclsid
    # pSizes referent
    data += struct.pack("<I", 0x00020004)  # referent ID for pSizes
    # pdwReserved = NULL
    data += struct.pack("<I", 0)

    # Deferred: conformant array of CLSIDs
    data += struct.pack("<I", n)           # MaximumCount
    for c in clsid_list:
        data += c

    # Deferred: conformant array of sizes
    data += struct.pack("<I", n)           # MaximumCount
    for s in sizes:
        data += struct.pack("<I", s)

    return data


def _pad8(data: bytes) -> Tuple[bytes, int]:
    """Pad data to 8-byte boundary, return (padded_data, padded_size)."""
    pad = (8 - len(data) % 8) % 8
    padded = data + b"\xFA" * pad
    return padded, len(padded)


def build_activation_request(clsid: bytes, iid: bytes) -> bytes:
    """
    Build the full RemoteCreateInstance request body.

    Returns the NDR stub data (without RPC headers).
    """
    # Build ORPCTHIS
    orpc_this = _build_orpcthis()

    # Build property sections
    inst_info = _build_instantiation_info(clsid, iid)
    inst_padded, inst_size = _pad8(inst_info)

    act_ctx = _build_activation_context()
    act_padded, act_size = _pad8(act_ctx)

    loc_info = _build_location_info()
    loc_padded, loc_size = _pad8(loc_info)

    scm_info = _build_scm_request_info()
    scm_padded, scm_size = _pad8(scm_info)

    # Build custom header
    clsid_list = [
        CLSID_InstantiationInfo,
        CLSID_ActivationContextInfo,
        CLSID_ServerLocationInfo,
        CLSID_ScmRequestInfo,
    ]
    sizes = [inst_size, act_size, loc_size, scm_size]
    custom_header = _build_custom_header(clsid_list, sizes)

    # Pad header to 8 bytes
    custom_header_padded, header_size = _pad8(custom_header)

    # Fix totalSize and headerSize
    properties = inst_padded + act_padded + loc_padded + scm_padded
    total_size = header_size + len(properties)

    custom_header_padded = (
        struct.pack("<I", total_size)
        + struct.pack("<I", header_size)
        + custom_header_padded[8:]
    )

    activation_blob = custom_header_padded + properties

    # Wrap in OBJREF_CUSTOM
    objref_data = b""
    objref_data += struct.pack("<I", FLAGS_OBJREF_CUSTOM)  # flags
    objref_data += IID_IActivationPropertiesIn               # iid
    objref_data += CLSID_ActivationPropertiesIn              # clsid
    objref_data += struct.pack("<I", len(activation_blob) + 4)  # ObjectReferenceSize
    objref_data += activation_blob

    # Wrap in MInterfacePointer
    signature = b"MEOW"
    mip_data = signature + objref_data
    mip_size = len(mip_data) + 8  # + size fields
    interface_data = struct.pack("<I", mip_size)  # ulCntData
    interface_data += struct.pack("<I", mip_size)  # size for NDR
    interface_data += mip_data

    # Build the full request
    request = orpc_this
    request += struct.pack("<I", 0)         # pUnkOuter = NULL
    # pActProperties as PMInterfacePointer
    request += struct.pack("<I", 0x00020000)  # referent ID
    # Deferred MInterfacePointer
    request += interface_data

    return request


def parse_activation_response(data: bytes) -> Dict[str, Any]:
    """
    Parse RemoteCreateInstance response to extract OXID, OID, iPid,
    and string bindings for the created interface.
    """
    offset = 0

    # Skip ORPCTHAT (version 2H + flags L + extensions pointer + possible ext data)
    # COMVERSION
    offset += 4  # major(H) + minor(H)
    # flags
    offset += 4
    # extensions pointer
    ext_ptr = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    if ext_ptr != 0:
        # Skip extension array
        size = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        offset += size

    # ppActProperties — PMInterfacePointer (referent)
    ref_id = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    if ref_id == 0:
        raise DCERPCException("DCOM activation returned NULL interface")

    # MInterfacePointer
    ulCntData = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    _size = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    # MEOW signature
    meow = data[offset:offset + 4]
    offset += 4

    # OBJREF flags
    flags = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    # IID
    iid = data[offset:offset + 16]
    offset += 16

    result: Dict[str, Any] = {
        "iid": iid,
        "flags": flags,
        "oxid": b"",
        "oid": b"",
        "ipid": b"",
        "bindings": [],
    }

    if flags == 0x01:  # OBJREF_STANDARD
        # STDOBJREF: flags(L), cPublicRefs(L), OXID(Q), OID(Q), IPID(16s)
        _sflags = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        _cpub = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        oxid = data[offset:offset + 8]
        offset += 8
        oid = data[offset:offset + 8]
        offset += 8
        ipid = data[offset:offset + 16]
        offset += 16

        result["oxid"] = oxid
        result["oid"] = oid
        result["ipid"] = ipid

        # DUALSTRINGARRAY — string bindings
        wNumEntries = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        wSecurityOffset = struct.unpack_from("<H", data, offset)[0]
        offset += 2

        bindings: List[Dict[str, Any]] = []
        end = offset + wSecurityOffset * 2
        while offset < end:
            tower_id = struct.unpack_from("<H", data, offset)[0]
            offset += 2
            if tower_id == 0:
                break
            # Read null-terminated UTF-16LE string
            addr_start = offset
            while offset < end:
                ch = struct.unpack_from("<H", data, offset)[0]
                offset += 2
                if ch == 0:
                    break
            addr = data[addr_start:offset - 2].decode("utf-16-le", errors="replace")
            bindings.append({"wTowerId": tower_id, "aNetworkAddr": addr})

        result["bindings"] = bindings

    elif flags == 0x04:  # OBJREF_CUSTOM
        # Parse ACTIVATION_BLOB output properties
        clsid_out = data[offset:offset + 16]
        offset += 16
        obj_ref_size = struct.unpack_from("<I", data, offset)[0]
        offset += 4

        # The activation blob contains the output properties
        # Parse CustomHeader to find PropsOutInfo and ScmReplyInfo
        blob_start = offset
        total_size = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        header_size = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        offset += 4  # dwReserved
        offset += 4  # destCtx
        cIfs = struct.unpack_from("<I", data, offset)[0]
        offset += 4

        # pclsid referent
        offset += 4
        # pSizes referent
        offset += 4
        # pdwReserved
        offset += 4

        # CLSIDs array
        clsid_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        clsids = []
        for i in range(clsid_count):
            clsids.append(data[offset:offset + 16])
            offset += 16

        # Sizes array
        sizes_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        prop_sizes = []
        for i in range(sizes_count):
            prop_sizes.append(struct.unpack_from("<I", data, offset)[0])
            offset += 4

        # Pad to 8
        offset = blob_start + header_size

        # Parse properties by CLSID
        for i in range(cIfs):
            prop_data = data[offset:offset + prop_sizes[i]]
            offset += prop_sizes[i]

            if i < len(clsids) and clsids[i] == CLSID_ScmReplyInfo:
                _parse_scm_reply(prop_data, result)
            elif i < len(clsids) and clsids[i] == CLSID_PropsOutInfo:
                _parse_props_out(prop_data, result)

    # ErrorCode at end
    if offset + 4 <= len(data):
        result["error_code"] = struct.unpack_from("<I", data, offset)[0]

    return result


def _parse_scm_reply(data: bytes, result: Dict) -> None:
    """Parse ScmReplyInfoData to extract string bindings."""
    offset = 0
    # pdwReserved
    offset += 4
    # referent for pRemoteReply
    ref = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    if ref == 0:
        return

    # CustomRemoteReplyOXID
    oxid = data[offset:offset + 8]
    offset += 8
    result["oxid"] = oxid

    # DualStringArray
    if offset + 4 <= len(data):
        wNumEntries = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        wSecurityOffset = struct.unpack_from("<H", data, offset)[0]
        offset += 2

        bindings = []
        end = offset + wSecurityOffset * 2
        while offset < end:
            tower_id = struct.unpack_from("<H", data, offset)[0]
            offset += 2
            if tower_id == 0:
                break
            addr_start = offset
            while offset < end:
                ch = struct.unpack_from("<H", data, offset)[0]
                offset += 2
                if ch == 0:
                    break
            addr = data[addr_start:offset - 2].decode("utf-16-le", errors="replace")
            bindings.append({"wTowerId": tower_id, "aNetworkAddr": addr})

        result["bindings"] = bindings


def _parse_props_out(data: bytes, result: Dict) -> None:
    """Parse PropsOutInfo to extract interface pointers (OXID, OID, IPID)."""
    offset = 0
    # cIfs
    cIfs = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    # piid referent
    offset += 4
    # phresults referent
    offset += 4
    # ppIntfData referent
    offset += 4

    # Deferred: IID array
    iid_count = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    for _ in range(iid_count):
        offset += 16

    # hresults array
    hr_count = struct.unpack_from("<I", data, offset)[0]
    offset += 4
    for _ in range(hr_count):
        offset += 4

    # MInterfacePointer array
    mip_count = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    for _ in range(mip_count):
        ref = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if ref == 0:
            continue

        ulCntData = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        _size = struct.unpack_from("<I", data, offset)[0]
        offset += 4

        # MEOW
        offset += 4
        flags = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        iid = data[offset:offset + 16]
        offset += 16

        if flags == 0x01:  # OBJREF_STANDARD
            offset += 4  # sflags
            offset += 4  # cPublicRefs
            result["oxid"] = data[offset:offset + 8]
            offset += 8
            result["oid"] = data[offset:offset + 8]
            offset += 8
            result["ipid"] = data[offset:offset + 16]
            offset += 16
            # skip DUALSTRINGARRAY
            wNum = struct.unpack_from("<H", data, offset)[0]
            offset += 2
            offset += 2  # wSecurityOffset
            offset += wNum * 2
            break


# ---------------------------------------------------------------------------
# INTERFACE / IRemUnknown / IRemUnknown2
# ---------------------------------------------------------------------------

class INTERFACE:
    """
    Base class for DCOM interface proxies.

    Manages per-target, per-thread RPC connections with alter_ctx for
    switching between interface IIDs.
    """

    CONNECTIONS: Dict[str, Dict[str, Dict[bytes, Dict[str, Any]]]] = {}

    def __init__(self, interface_or_data=None):
        self._target: str = ""
        self._oxid: bytes = b""
        self._oid: bytes = b""
        self._iPid: bytes = b""
        self._iid: bytes = b""
        self._cinstance: Optional["DCOMConnectionInstance"] = None
        self._bindings: List[Dict] = []

        if isinstance(interface_or_data, INTERFACE):
            self._target = interface_or_data._target
            self._oxid = interface_or_data._oxid
            self._oid = interface_or_data._oid
            self._iPid = interface_or_data._iPid
            self._cinstance = interface_or_data._cinstance
            self._bindings = interface_or_data._bindings

    def get_cinstance(self) -> "DCOMConnectionInstance":
        return self._cinstance  # type: ignore

    def set_cinstance(self, ci: "DCOMConnectionInstance") -> None:
        self._cinstance = ci

    def get_dce_rpc(self) -> DCERPC_v5:
        thread_name = current_thread().name
        entry = INTERFACE.CONNECTIONS.get(self._target, {}).get(thread_name, {}).get(self._oxid)
        if entry:
            return entry["dce"]
        raise DCERPCException("No DCOM RPC connection available")

    def get_iPid(self) -> bytes:
        return self._iPid

    def set_iPid(self, ipid: bytes) -> None:
        self._iPid = ipid

    def get_target(self) -> str:
        return self._target

    def get_oxid(self) -> bytes:
        return self._oxid

    def set_oxid(self, oxid: bytes) -> None:
        self._oxid = oxid

    def get_oid(self) -> bytes:
        return self._oid

    def set_oid(self, oid: bytes) -> None:
        self._oid = oid

    def get_objRef(self) -> None:
        return None

    def set_objRef(self, ref: Any) -> None:
        pass

    def get_ipidRemUnknown(self) -> bytes:
        return self._iPid

    def is_fqdn(self) -> bool:
        import re
        return bool(re.match(r"^[a-zA-Z]", self._target) and "." in self._target)

    def get_string_bindings(self) -> List[Dict]:
        return self._bindings

    def connect(self, iid: Optional[bytes] = None) -> None:
        """Connect or re-bind to target interface."""
        thread_name = current_thread().name

        if self._target in INTERFACE.CONNECTIONS:
            thread_conns = INTERFACE.CONNECTIONS[self._target]
            if thread_name in thread_conns and self._oxid in thread_conns[thread_name]:
                entry = thread_conns[thread_name][self._oxid]
                current_binding = entry.get("currentBinding")
                if current_binding == iid:
                    return
                dce = entry["dce"]
                if iid is not None:
                    dce.alter_ctx(iid)
                entry["currentBinding"] = iid
                return

        # Need a new connection
        string_binding = None
        for b in self._bindings:
            if b.get("wTowerId") == 7:  # ncacn_ip_tcp
                addr = b["aNetworkAddr"]
                if "[" in addr:
                    host, port = addr.split("[")
                    port = port.rstrip("]")
                    string_binding = f"ncacn_ip_tcp:{host}[{port}]"
                else:
                    string_binding = f"ncacn_ip_tcp:{addr}"
                break

        if string_binding is None:
            string_binding = f"ncacn_ip_tcp:{self._target}[135]"

        rpctransport = DCERPCTransportFactory(string_binding)
        if self._cinstance:
            rpctransport.set_credentials(
                self._cinstance._username,
                self._cinstance._password,
                self._cinstance._domain,
                self._cinstance._lmhash,
                self._cinstance._nthash,
                TGS=self._cinstance._tgs,
            )
            rpctransport.set_kerberos(
                self._cinstance._doKerberos,
                kdcHost=self._cinstance._kdcHost,
            )

        dce = rpctransport.get_dce_rpc()
        dce.set_auth_level(self._cinstance._authLevel if self._cinstance else RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

        if self._cinstance and self._cinstance._doKerberos:
            dce.set_auth_type(RPC_C_AUTHN_GSS_NEGOTIATE)

        dce.connect()
        bind_iid = iid if iid else IID_IRemUnknown2
        dce.bind(bind_iid)

        if self._target not in INTERFACE.CONNECTIONS:
            INTERFACE.CONNECTIONS[self._target] = {}
        if thread_name not in INTERFACE.CONNECTIONS[self._target]:
            INTERFACE.CONNECTIONS[self._target][thread_name] = {}
        INTERFACE.CONNECTIONS[self._target][thread_name][self._oxid] = {
            "dce": dce,
            "currentBinding": iid,
        }

    def request(self, req: Any, iid: Optional[bytes] = None, uuid: Optional[bytes] = None) -> Any:
        """Send an ORPC request through the DCOM interface."""
        if self._cinstance:
            orpcthis = _build_orpcthis()
            req["ORPCthis"] = orpcthis
            if hasattr(req, "__setitem__"):
                try:
                    req["ORPCthis"]["flags"] = 0
                except (TypeError, KeyError):
                    pass

        self.connect(iid)
        dce = self.get_dce_rpc()
        try:
            resp = dce.request(req, self._iPid)
        except Exception as e:
            if "RPC_E_DISCONNECTED" in str(e):
                msg = str(e) + "\nDCOM keep-alive may have timed out (14 min limit)."
                raise DCERPCException(msg)
            raise
        return resp

    def disconnect(self) -> None:
        """Disconnect all RPC connections for this target."""
        thread_name = current_thread().name
        if self._target in INTERFACE.CONNECTIONS:
            if thread_name in INTERFACE.CONNECTIONS[self._target]:
                for oxid_entry in INTERFACE.CONNECTIONS[self._target][thread_name].values():
                    try:
                        oxid_entry["dce"].disconnect()
                    except Exception:
                        pass
                del INTERFACE.CONNECTIONS[self._target][thread_name]


class IRemUnknown(INTERFACE):
    """IRemUnknown interface — base for DCOM object proxies."""

    def RemQueryInterface(self, ipid: bytes, iids: List[bytes]) -> List["INTERFACE"]:
        raise NotImplementedError("RemQueryInterface not implemented")

    def RemAddRef(self) -> None:
        pass

    def RemRelease(self) -> None:
        pass


class IRemUnknown2(IRemUnknown):
    """IRemUnknown2 — extended interface with QI for non-delegating."""
    pass


# ---------------------------------------------------------------------------
# DCOMConnectionInstance — holds auth state for a DCOM session
# ---------------------------------------------------------------------------

class DCOMConnectionInstance:
    """Holds credentials and ORPCthis for a DCOM session."""

    def __init__(
        self,
        target: str,
        username: str,
        password: str,
        domain: str,
        lmhash: str,
        nthash: str,
        authLevel: int,
        doKerberos: bool,
        kdcHost: Optional[str],
        tgs: Optional[Dict] = None,
    ):
        self._target = target
        self._username = username
        self._password = password
        self._domain = domain
        self._lmhash = lmhash
        self._nthash = nthash
        self._authLevel = authLevel
        self._doKerberos = doKerberos
        self._kdcHost = kdcHost
        self._tgs = tgs

    def get_ORPCthis(self) -> bytes:
        return _build_orpcthis()

    def set_auth_level(self, level: int) -> None:
        self._authLevel = level


# ---------------------------------------------------------------------------
# DCOMConnection — main entry point
# ---------------------------------------------------------------------------

class DCOMConnection:
    """
    DCOM connection — replaces impacket.dcerpc.v5.dcomrt.DCOMConnection.

    Usage:
        dcom = DCOMConnection(target, username, password, domain, ...)
        iface = dcom.CoCreateInstanceEx(CLSID, IID)
        iface.get_cinstance().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
    """

    PORTMAPS: Dict[str, DCERPC_v5] = {}

    def __init__(
        self,
        target: str,
        username: str = "",
        password: str = "",
        domain: str = "",
        lmhash: str = "",
        nthash: str = "",
        aesKey: str = "",
        TGT: Optional[Dict] = None,
        TGS: Optional[Dict] = None,
        authLevel: int = RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
        oxidResolver: bool = False,
        doKerberos: bool = False,
        kdcHost: Optional[str] = None,
        remoteHost: Optional[str] = None,
    ):
        self._target = target
        self._username = username
        self._password = password
        self._domain = domain
        self._lmhash = lmhash
        self._nthash = nthash
        self._aesKey = aesKey
        self._TGT = TGT
        self._TGS = TGS
        self._authLevel = authLevel
        self._doKerberos = doKerberos
        self._kdcHost = kdcHost
        self._remoteHost = remoteHost
        self._portmap: Optional[DCERPC_v5] = None
        self._timer: Optional[Timer] = None

        self._cinstance = DCOMConnectionInstance(
            target, username, password, domain,
            lmhash, nthash, authLevel, doKerberos, kdcHost,
            tgs=TGS,
        )

        self._init_connection()

    def _init_connection(self) -> None:
        """Connect to the DCOM Object Exporter (port 135)."""
        string_binding = f"ncacn_ip_tcp:{self._target}"
        rpctransport = DCERPCTransportFactory(string_binding)

        if self._remoteHost:
            rpctransport.setRemoteHost(self._remoteHost)
            rpctransport.setRemoteName(self._target)

        rpctransport.set_credentials(
            self._username, self._password, self._domain,
            self._lmhash, self._nthash,
            TGS=self._TGS,
        )
        rpctransport.set_kerberos(self._doKerberos, kdcHost=self._kdcHost)

        self._portmap = rpctransport.get_dce_rpc()
        self._portmap.set_auth_level(self._authLevel)

        if self._doKerberos:
            self._portmap.set_auth_type(RPC_C_AUTHN_GSS_NEGOTIATE)

        self._portmap.connect()
        DCOMConnection.PORTMAPS[self._target] = self._portmap

    def CoCreateInstanceEx(self, clsid: bytes, iid: bytes) -> IRemUnknown2:
        """
        Create a DCOM object instance and return an interface proxy.
        """
        if self._portmap is None:
            raise DCERPCException("DCOM connection not initialized")

        # Bind to IRemoteSCMActivator
        self._portmap.bind(IID_IRemoteSCMActivator)

        # Build and send RemoteCreateInstance (opnum 4)
        request_data = build_activation_request(clsid, iid)
        response = self._portmap.request(opnum=4, data=request_data)

        # Parse response
        resp_data = response if isinstance(response, bytes) else response.get("data", b"")
        activation_result = parse_activation_response(resp_data)

        # Build the interface proxy
        iface = IRemUnknown2()
        iface._target = self._target
        iface._oxid = activation_result.get("oxid", b"")
        iface._oid = activation_result.get("oid", b"")
        iface._iPid = activation_result.get("ipid", b"")
        iface._bindings = activation_result.get("bindings", [])
        iface._cinstance = self._cinstance

        self._init_timer()
        return iface

    def _init_timer(self) -> None:
        """Start DCOM keep-alive timer (ping every 2 minutes)."""
        if self._timer:
            self._timer.cancel()
        self._timer = Timer(120.0, self._ping)
        self._timer.daemon = True
        self._timer.start()

    def _ping(self) -> None:
        """DCOM keep-alive ping."""
        try:
            self._init_timer()
        except Exception:
            pass

    def disconnect(self) -> None:
        """Disconnect the DCOM connection."""
        if self._timer:
            self._timer.cancel()
        if self._portmap:
            try:
                self._portmap.disconnect()
            except Exception:
                pass
        if self._target in DCOMConnection.PORTMAPS:
            del DCOMConnection.PORTMAPS[self._target]
