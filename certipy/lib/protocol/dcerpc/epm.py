"""
Endpoint Mapper (EPM) client — MS-RPCE portmap / ept_map.

Replaces impacket.dcerpc.v5.epm with the subset Certipy needs:
  - MSRPC_UUID_PORTMAP
  - hept_map(target, interface, protocol, dce)
"""

import socket
import struct

from certipy.lib.protocol.ldaptypes import uuidtup_to_bin

# EPM service UUID (e1af8308-5d1f-11c9-91a4-08002b14a0fa v3.0)
MSRPC_UUID_PORTMAP = uuidtup_to_bin(("e1af8308-5d1f-11c9-91a4-08002b14a0fa", "3.0"))

# NDR transfer syntax UUID
_NDR_UUID_BIN = uuidtup_to_bin(("8a885d04-1ceb-11c9-9fe8-08002b104860", "2.0"))

# Floor identifier constants
FLOOR_UUID_IDENTIFIER = 0x0D
FLOOR_RPCV5_IDENTIFIER = 0x0B
FLOOR_TCPPORT_IDENTIFIER = 0x07
FLOOR_IPADDR_IDENTIFIER = 0x09
FLOOR_NAMED_PIPE_IDENTIFIER = 0x0F


def _build_tower(interface_uuid_bin: bytes, protocol: str = "ncacn_ip_tcp") -> bytes:
    """Build an EPM tower for the given interface UUID and protocol."""

    # Floor 1: RPC interface
    # LHSByteCount(2) + UUID_ID(1) + UUID(16) + MajorVer(2) = 21 = 0x15 ... wait
    # From the hex dump: 13 00 = 0x0013 = 19 LHS bytes
    # LHS = 1 (ident) + 16 (uuid) + 2 (major) = 19
    iface_uuid = interface_uuid_bin[:16]
    iface_major = struct.unpack_from("<H", interface_uuid_bin, 16)[0]
    iface_minor = struct.unpack_from("<H", interface_uuid_bin, 18)[0]
    floor1 = struct.pack("<H", 19)  # LHS byte count
    floor1 += struct.pack("B", FLOOR_UUID_IDENTIFIER)
    floor1 += iface_uuid
    floor1 += struct.pack("<H", iface_major)
    floor1 += struct.pack("<H", 2)  # RHS byte count
    floor1 += struct.pack("<H", iface_minor)

    # Floor 2: NDR transfer syntax
    ndr_uuid = _NDR_UUID_BIN[:16]
    ndr_major = struct.unpack_from("<H", _NDR_UUID_BIN, 16)[0]
    ndr_minor = struct.unpack_from("<H", _NDR_UUID_BIN, 18)[0]
    floor2 = struct.pack("<H", 19)
    floor2 += struct.pack("B", FLOOR_UUID_IDENTIFIER)
    floor2 += ndr_uuid
    floor2 += struct.pack("<H", ndr_major)
    floor2 += struct.pack("<H", 2)
    floor2 += struct.pack("<H", ndr_minor)

    # Floor 3: RPC protocol identifier
    floor3 = struct.pack("<H", 1)  # LHS = 1
    floor3 += struct.pack("B", FLOOR_RPCV5_IDENTIFIER)
    floor3 += struct.pack("<H", 2)  # RHS = 2
    floor3 += struct.pack("<H", 0)  # minor version

    if protocol == "ncacn_ip_tcp":
        # Floor 4: TCP port (big-endian)
        floor4 = struct.pack("<H", 1)
        floor4 += struct.pack("B", FLOOR_TCPPORT_IDENTIFIER)
        floor4 += struct.pack("<H", 2)
        floor4 += struct.pack(">H", 0)

        # Floor 5: IP address
        floor5 = struct.pack("<H", 1)
        floor5 += struct.pack("B", FLOOR_IPADDR_IDENTIFIER)
        floor5 += struct.pack("<H", 4)
        floor5 += socket.inet_aton("0.0.0.0")

    elif protocol == "ncacn_np":
        # Floor 4: Named pipe
        pipe_name = b"\x00"
        floor4 = struct.pack("<H", 1)
        floor4 += struct.pack("B", FLOOR_NAMED_PIPE_IDENTIFIER)
        floor4 += struct.pack("<H", len(pipe_name))
        floor4 += pipe_name

        # Floor 5: NetBIOS host name
        host_name = b"\x00"
        floor5 = struct.pack("<H", 1)
        floor5 += struct.pack("B", 0x11)  # NetBIOS
        floor5 += struct.pack("<H", len(host_name))
        floor5 += host_name
    else:
        raise ValueError(f"Unsupported protocol: {protocol}")

    num_floors = 5
    floors = floor1 + floor2 + floor3 + floor4 + floor5
    return struct.pack("<H", num_floors) + floors


def _build_ept_map_request(tower_bytes: bytes, max_towers: int = 4) -> bytes:
    """Build the raw NDR body for ept_map (opnum 3).

    Wire layout (little-endian):
      obj:          PGUID pointer — referent_id(4) + 16-byte GUID (all zeros)
      map_tower:    twr_p_t pointer — referent_id(4) + tower_length(4) +
                    conformant_size(4) + tower_data
      entry_handle: 20 bytes (context handle, all zeros)
      max_towers:   ULONG
    """
    buf = b""

    # obj — pointer to NULL GUID
    buf += struct.pack("<L", 1)  # referent ID
    buf += b"\x00" * 16  # NULL GUID

    # map_tower — pointer to tower
    buf += struct.pack("<L", 2)  # referent ID
    tower_len = len(tower_bytes)
    buf += struct.pack("<L", tower_len)  # tower_length
    buf += struct.pack("<L", tower_len)  # conformant array size
    buf += tower_bytes

    # entry_handle — context handle (20 bytes, zeroed)
    buf += b"\xab" + b"\x00" * 19  # match impacket's pattern for compat

    # max_towers
    buf += struct.pack("<L", max_towers)

    return buf


def _parse_ept_map_response(data: bytes, protocol: str) -> str | None:
    """Parse ept_map response to extract the endpoint string binding.

    Response layout:
      entry_handle: 20 bytes
      num_towers:   ULONG
      ITowers:      array — max_count(4) + offset(4) + actual_count(4) +
                    then per tower: referent_id(4) + twr_t (tower_length(4) +
                    conformant_size(4) + tower_data)
      status:       ULONG  (at the very end)
    """
    if len(data) < 32:
        return None

    off = 20  # skip entry_handle
    num_towers = struct.unpack_from("<L", data, off)[0]
    off += 4

    if num_towers == 0:
        return None

    # NDR conformant array header
    max_count = struct.unpack_from("<L", data, off)[0]
    off += 4
    _offset = struct.unpack_from("<L", data, off)[0]
    off += 4
    actual_count = struct.unpack_from("<L", data, off)[0]
    off += 4

    # Read referent IDs for all towers first (NDR pointer array)
    referent_ids = []
    for _ in range(actual_count):
        ref_id = struct.unpack_from("<L", data, off)[0]
        referent_ids.append(ref_id)
        off += 4

    # Now read the first tower's pointee data
    if not referent_ids or referent_ids[0] == 0:
        return None

    # twr_t: tower_length(4) + conformant_size(4) + tower_octet_string
    tower_length = struct.unpack_from("<L", data, off)[0]
    off += 4
    conf_size = struct.unpack_from("<L", data, off)[0]
    off += 4

    tower_data = data[off : off + conf_size]
    return _parse_tower(tower_data, protocol)


def _parse_tower(tower_data: bytes, protocol: str) -> str | None:
    """Parse a tower's floors to extract the endpoint."""
    if len(tower_data) < 2:
        return None

    num_floors = struct.unpack_from("<H", tower_data, 0)[0]
    off = 2

    floors = []
    for _ in range(num_floors):
        if off + 2 > len(tower_data):
            break
        lhs_len = struct.unpack_from("<H", tower_data, off)[0]
        off += 2
        lhs_data = tower_data[off : off + lhs_len]
        off += lhs_len

        if off + 2 > len(tower_data):
            break
        rhs_len = struct.unpack_from("<H", tower_data, off)[0]
        off += 2
        rhs_data = tower_data[off : off + rhs_len]
        off += rhs_len

        floors.append((lhs_data, rhs_data))

    if len(floors) < 4:
        return None

    if protocol == "ncacn_ip_tcp":
        # Floor 4 (index 3): TCP port — LHS is identifier byte, RHS is port (big-endian)
        port_floor_lhs = floors[3][0]
        port_floor_rhs = floors[3][1]
        if len(port_floor_lhs) >= 1 and port_floor_lhs[0] == FLOOR_TCPPORT_IDENTIFIER:
            port = struct.unpack(">H", port_floor_rhs[:2])[0]
            return f"ncacn_ip_tcp:{{target}}[{port}]"

    elif protocol == "ncacn_np":
        # Floor 4 (index 3): Named pipe
        pipe_floor_lhs = floors[3][0]
        pipe_floor_rhs = floors[3][1]
        if len(pipe_floor_lhs) >= 1 and pipe_floor_lhs[0] == FLOOR_NAMED_PIPE_IDENTIFIER:
            pipe_name = pipe_floor_rhs.rstrip(b"\x00").decode("ascii", errors="replace")
            return f"ncacn_np:{{target}}[{pipe_name}]"

    return None


def hept_map(
    destHost: str,
    remoteIf: bytes,
    protocol: str = "ncacn_ip_tcp",
    dce=None,
) -> str | None:
    """Resolve a dynamic endpoint via the Endpoint Mapper (port 135).

    Args:
        destHost: Target hostname or IP
        remoteIf: 20-byte interface UUID (16-byte UUID + 2-byte major + 2-byte minor)
        protocol: Transport protocol ("ncacn_ip_tcp" or "ncacn_np")
        dce: Optional pre-connected DCERPC_v5 object (if None, creates one)

    Returns:
        String binding like "ncacn_ip_tcp:host[port]" or None on failure.
    """
    disconnect = False
    if dce is None:
        from certipy.lib.protocol.dcerpc.transport import DCERPCTransportFactory

        rpctransport = DCERPCTransportFactory(f"ncacn_ip_tcp:{destHost}[135]")
        dce = rpctransport.get_dce_rpc()
        dce.connect()
        disconnect = True

    try:
        dce.bind(MSRPC_UUID_PORTMAP)

        tower_bytes = _build_tower(remoteIf, protocol)
        request_body = _build_ept_map_request(tower_bytes)

        # Send as opnum 3 (ept_map)
        dce.call(3, request_body)
        response = dce.recv()

        result = _parse_ept_map_response(response, protocol)

        if result is not None:
            # Replace {target} placeholder with actual host
            result = result.replace("{target}", destHost)

        return result
    finally:
        if disconnect:
            try:
                dce.disconnect()
            except Exception:
                pass
