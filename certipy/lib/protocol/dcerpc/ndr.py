"""
NDR (Network Data Representation) types — replaces impacket.dcerpc.v5.ndr and dtypes.

Implements the subset of NDR used by Certipy: NDRSTRUCT, NDRCALL, primitive types
(DWORD, LONG, ULONG, LPWSTR, WSTR, PBYTE), VARIANT, DCOMCALL/DCOMANSWER, and helpers.

Wire format: MS-RPCE NDR (little-endian, IEEE float).
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple, Type, Union


# ---------------------------------------------------------------------------
# NDR primitive type descriptors
# ---------------------------------------------------------------------------
# Each type is a class with class methods:
#   pack(value) -> bytes    — serialize a Python value to NDR bytes
#   unpack(data, offset) -> (value, new_offset)  — deserialize from NDR bytes
#   alignment -> int        — required alignment (bytes)

def _pad_to(offset: int, alignment: int) -> int:
    """Return the next offset aligned to `alignment`."""
    remainder = offset % alignment
    return offset + (alignment - remainder) % alignment


class DWORD:
    """Unsigned 32-bit integer (little-endian)."""
    alignment = 4

    @staticmethod
    def pack(value: int) -> bytes:
        return struct.pack("<I", value & 0xFFFFFFFF)

    @staticmethod
    def unpack(data: bytes, offset: int) -> Tuple[int, int]:
        offset = _pad_to(offset, 4)
        val = struct.unpack_from("<I", data, offset)[0]
        return val, offset + 4


class ULONG(DWORD):
    """Alias for DWORD — unsigned 32-bit integer."""
    pass


class LONG:
    """Signed 32-bit integer (little-endian)."""
    alignment = 4

    @staticmethod
    def pack(value: int) -> bytes:
        return struct.pack("<i", value)

    @staticmethod
    def unpack(data: bytes, offset: int) -> Tuple[int, int]:
        offset = _pad_to(offset, 4)
        val = struct.unpack_from("<i", data, offset)[0]
        return val, offset + 4


class LPWSTR:
    """
    NDR conformant/varying string pointer — null-terminated UTF-16LE.

    Wire format (when non-null):
      ReferentID (4 bytes) | MaximumCount (4) | Offset (4) | ActualCount (4) | UTF-16LE data
    When null:
      ReferentID = 0 (4 bytes)

    pack() emits the full pointer + conformant data inline (no deferred region)
    because Certipy only uses these in NDRCALL.getData() which flattens everything.
    """
    alignment = 4
    _next_referent = 0x20000

    @classmethod
    def _alloc_referent(cls) -> int:
        cls._next_referent += 4
        return cls._next_referent

    @classmethod
    def pack(cls, value: Union[str, bytes, None, "NDRPOINTERNULL"]) -> bytes:
        if value is None or isinstance(value, NDRPOINTERNULL):
            return struct.pack("<I", 0)
        if isinstance(value, bytes):
            raw = value
        else:
            if not value.endswith("\x00"):
                value += "\x00"
            raw = value.encode("utf-16-le")
        char_count = len(raw) // 2
        ref_id = cls._alloc_referent()
        hdr = struct.pack("<I", ref_id)
        hdr += struct.pack("<I", char_count)   # MaximumCount
        hdr += struct.pack("<I", 0)            # Offset
        hdr += struct.pack("<I", char_count)   # ActualCount
        hdr += raw
        # Pad to 4 bytes
        pad_len = (4 - len(raw) % 4) % 4
        hdr += b"\x00" * pad_len
        return hdr

    @staticmethod
    def unpack(data: bytes, offset: int) -> Tuple[Optional[str], int]:
        offset = _pad_to(offset, 4)
        ref_id = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if ref_id == 0:
            return None, offset
        max_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        _offset_val = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        actual_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        byte_len = actual_count * 2
        raw = data[offset:offset + byte_len]
        offset += byte_len
        offset = _pad_to(offset, 4)
        return raw.decode("utf-16-le").rstrip("\x00"), offset


class WSTR:
    """
    Non-pointer embedded UTF-16LE string (no referent ID, no conformant header).

    Wire: MaximumCount(4) | Offset(4) | ActualCount(4) | UTF-16LE data
    """
    alignment = 4

    @staticmethod
    def pack(value: Union[str, bytes]) -> bytes:
        if isinstance(value, bytes):
            raw = value
        else:
            if not value.endswith("\x00"):
                value += "\x00"
            raw = value.encode("utf-16-le")
        char_count = len(raw) // 2
        hdr = struct.pack("<I", char_count)   # MaximumCount
        hdr += struct.pack("<I", 0)            # Offset
        hdr += struct.pack("<I", char_count)   # ActualCount
        hdr += raw
        pad_len = (4 - len(raw) % 4) % 4
        hdr += b"\x00" * pad_len
        return hdr

    @staticmethod
    def unpack(data: bytes, offset: int) -> Tuple[str, int]:
        offset = _pad_to(offset, 4)
        max_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        _offset_val = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        actual_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        byte_len = actual_count * 2
        raw = data[offset:offset + byte_len]
        offset += byte_len
        offset = _pad_to(offset, 4)
        return raw.decode("utf-16-le").rstrip("\x00"), offset


class PBYTE:
    """
    NDR conformant byte array pointer.

    Wire format (when non-null):
      ReferentID (4) | MaximumCount (4) | Offset (4) | ActualCount (4) | raw bytes
    When null:
      ReferentID = 0 (4 bytes)

    On unpack, returns a list of bytes objects (matching impacket's behavior where
    code does ``b"".join(response["pb"])``).
    """
    alignment = 4
    _next_referent = 0x30000

    @classmethod
    def _alloc_referent(cls) -> int:
        cls._next_referent += 4
        return cls._next_referent

    @classmethod
    def pack(cls, value: Union[bytes, List[bytes], None, "NDRPOINTERNULL"]) -> bytes:
        if value is None or isinstance(value, NDRPOINTERNULL):
            return struct.pack("<I", 0)
        if isinstance(value, list):
            value = b"".join(value)
        ref_id = cls._alloc_referent()
        hdr = struct.pack("<I", ref_id)
        hdr += struct.pack("<I", len(value))   # MaximumCount
        hdr += struct.pack("<I", 0)            # Offset
        hdr += struct.pack("<I", len(value))   # ActualCount
        hdr += value
        pad_len = (4 - len(value) % 4) % 4
        hdr += b"\x00" * pad_len
        return hdr

    @staticmethod
    def unpack(data: bytes, offset: int) -> Tuple[List[bytes], int]:
        offset = _pad_to(offset, 4)
        ref_id = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if ref_id == 0:
            return [], offset
        max_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        _offset_val = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        actual_count = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        raw = data[offset:offset + actual_count]
        offset += actual_count
        offset = _pad_to(offset, 4)
        return [raw], offset


class NDRPOINTERNULL:
    """Singleton representing a NULL NDR pointer — serializes as 4 zero bytes."""

    def getData(self) -> bytes:
        return b"\x00\x00\x00\x00"

    def __len__(self) -> int:
        return 4

    def __repr__(self) -> str:
        return "NULL"


NULL = NDRPOINTERNULL()


# ---------------------------------------------------------------------------
# NDRSTRUCT — base class for NDR structure definitions
# ---------------------------------------------------------------------------

class NDRSTRUCT:
    """
    Base class for NDR structures.

    Subclasses define ``structure`` as a tuple of ``(field_name, ndr_type)`` pairs.
    Supports dict-style access (``obj["field"]``), serialization (``getData()``),
    and deserialization (constructor with ``data`` or ``fromString``).
    """

    structure: Tuple[Tuple[str, type], ...] = ()

    def __init__(self, data: Optional[bytes] = None, isNDR64: bool = False):
        self._fields: Dict[str, Any] = {}
        self._raw = data
        if data is not None:
            self.fromString(data)

    def __getitem__(self, key: str) -> Any:
        if key in self._fields:
            return self._fields[key]
        for name, ndr_type in self.structure:
            if name == key:
                if issubclass(ndr_type, NDRSTRUCT):
                    obj = ndr_type()
                    self._fields[key] = obj
                    return obj
                return None
        raise KeyError(key)

    def __setitem__(self, key: str, value: Any) -> None:
        self._fields[key] = value

    def fromString(self, data: bytes) -> None:
        """Parse fields from raw NDR bytes."""
        offset = 0
        for name, ndr_type in self.structure:
            if issubclass(ndr_type, NDRSTRUCT):
                obj = ndr_type()
                obj._fromString_offset(data, offset)
                offset = obj._parsed_end_offset
                self._fields[name] = obj
            else:
                val, offset = ndr_type.unpack(data, offset)
                self._fields[name] = val
        self._parsed_end_offset = offset

    def _fromString_offset(self, data: bytes, start_offset: int) -> None:
        """Parse from a shared buffer starting at start_offset."""
        offset = start_offset
        for name, ndr_type in self.structure:
            if issubclass(ndr_type, NDRSTRUCT):
                obj = ndr_type()
                obj._fromString_offset(data, offset)
                offset = obj._parsed_end_offset
                self._fields[name] = obj
            else:
                val, offset = ndr_type.unpack(data, offset)
                self._fields[name] = val
        self._parsed_end_offset = offset

    def getData(self) -> bytes:
        """Serialize all fields to NDR bytes."""
        result = bytearray()
        for name, ndr_type in self.structure:
            value = self._fields.get(name)
            if issubclass(ndr_type, NDRSTRUCT):
                if value is None:
                    value = ndr_type()
                result.extend(value.getData())
            else:
                if value is None:
                    if ndr_type in (DWORD, ULONG):
                        value = 0
                    elif ndr_type is LONG:
                        value = 0
                    elif ndr_type is LPWSTR:
                        value = None
                    elif ndr_type is WSTR:
                        value = ""
                    elif ndr_type is PBYTE:
                        value = None
                # Pad for alignment
                pad_len = (ndr_type.alignment - len(result) % ndr_type.alignment) % ndr_type.alignment
                result.extend(b"\x00" * pad_len)
                result.extend(ndr_type.pack(value))
        return bytes(result)


# ---------------------------------------------------------------------------
# NDRCALL — base class for NDR RPC call requests
# ---------------------------------------------------------------------------

class NDRCALL(NDRSTRUCT):
    """
    Base for RPC call request structures.

    Subclasses set ``opnum`` and ``structure``.
    """

    opnum: int = 0


# ---------------------------------------------------------------------------
# DCOMCALL / DCOMANSWER — DCOM request/response wrappers
# ---------------------------------------------------------------------------

class DCOMCALL(NDRCALL):
    """Base for DCOM request structures (like NDRCALL with opnum)."""
    pass


class DCOMANSWER(NDRSTRUCT):
    """Base for DCOM response structures."""
    pass


# ---------------------------------------------------------------------------
# VARIANT — MS-OAUT VARIANT type (simplified)
# ---------------------------------------------------------------------------

# Common VARIANT type tags (VT_*)
VT_EMPTY = 0
VT_NULL = 1
VT_I2 = 2
VT_I4 = 3
VT_BSTR = 8
VT_BOOL = 11
VT_UI4 = 19
VT_LPWSTR = 31


class _VariantUnion:
    """Accessor for VARIANT's tagged union — supports ``['bstrVal']`` etc."""

    def __init__(self, vt: int, value: Any):
        self._vt = vt
        self._value = value

    def __getitem__(self, key: str) -> Any:
        if key == "bstrVal" and self._vt in (VT_BSTR, VT_LPWSTR):
            return self._value
        if key == "lVal" and self._vt == VT_I4:
            return self._value
        if key == "ulVal" and self._vt == VT_UI4:
            return self._value
        if key == "boolVal" and self._vt == VT_BOOL:
            return self._value
        return self._value


class VARIANT:
    """
    MS-OAUT VARIANT (simplified).

    Supports dict access: ``variant['_varUnion']['bstrVal']`` and ``variant['vt']``.

    Wire format (simplified — enough for Certipy's usage):
      vt (2 bytes LE) | padding (6 bytes) | value (variable)
    """
    alignment = 4

    def __init__(self, data: Optional[bytes] = None, isNDR64: bool = False):
        self._vt: int = VT_EMPTY
        self._value: Any = None
        self._raw = data
        if data is not None:
            self._parse(data)

    def _parse(self, data: bytes) -> None:
        if len(data) < 4:
            return
        offset = 0
        # Variant header: clSize(4) + padding, then vt(2) + reserved(6) + data
        # In NDR wire format, VARIANT is wrapped with:
        #   clSize(4) | rpcReserved(4) | vt(2) | wReserved1,2,3(6) | data
        if len(data) >= 16:
            # Try to detect the NDR-serialized VARIANT format
            # clSize (4 bytes), rpcReserved (4 bytes), then vt (2 bytes)
            self._vt = struct.unpack_from("<H", data, 8)[0]
            offset = 16
        elif len(data) >= 8:
            self._vt = struct.unpack_from("<H", data, 0)[0]
            offset = 8
        else:
            self._vt = struct.unpack_from("<H", data, 0)[0]
            offset = 2

        if self._vt in (VT_BSTR, VT_LPWSTR):
            # BSTR: ReferentID(4) | MaxCount(4) | Length(4) | data
            if offset + 4 <= len(data):
                ref_id = struct.unpack_from("<I", data, offset)[0]
                offset += 4
                if ref_id != 0 and offset + 4 <= len(data):
                    max_count = struct.unpack_from("<I", data, offset)[0]
                    offset += 4
                    if offset + 4 <= len(data):
                        # For BSTR: MaxCount(4) | Offset(4) | ActualCount(4) | characters
                        str_offset = struct.unpack_from("<I", data, offset)[0]
                        offset += 4
                        if offset + 4 <= len(data):
                            actual_count = struct.unpack_from("<I", data, offset)[0]
                            offset += 4
                            byte_len = actual_count * 2
                            if offset + byte_len <= len(data):
                                raw = data[offset:offset + byte_len]
                                self._value = raw.decode("utf-16-le").rstrip("\x00")
                            else:
                                self._value = ""
                        else:
                            self._value = ""
                    else:
                        self._value = ""
                else:
                    self._value = None
            else:
                self._value = None
        elif self._vt == VT_I4:
            if offset + 4 <= len(data):
                self._value = struct.unpack_from("<i", data, offset)[0]
        elif self._vt == VT_UI4:
            if offset + 4 <= len(data):
                self._value = struct.unpack_from("<I", data, offset)[0]
        elif self._vt == VT_BOOL:
            if offset + 2 <= len(data):
                self._value = struct.unpack_from("<H", data, offset)[0] != 0

    def __getitem__(self, key: str) -> Any:
        if key == "vt":
            return self._vt
        if key == "_varUnion":
            return _VariantUnion(self._vt, self._value)
        raise KeyError(key)

    @staticmethod
    def pack(value: Any) -> bytes:
        return b""

    @staticmethod
    def unpack(data: bytes, offset: int) -> Tuple["VARIANT", int]:
        # VARIANT in NDR is variable-length; for response parsing, consume
        # the remaining data as a VARIANT.
        v = VARIANT(data[offset:])
        return v, len(data)


# ---------------------------------------------------------------------------
# checkNullString — utility
# ---------------------------------------------------------------------------

def checkNullString(s: Union[str, bytes]) -> Union[str, bytes]:
    """Append a null terminator if not already present."""
    if isinstance(s, bytes):
        if not s.endswith(b"\x00"):
            s += b"\x00"
    else:
        if not s.endswith("\x00"):
            s += "\x00"
    return s
