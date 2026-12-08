"""
PAC (Privilege Attribute Certificate) parsing — MS-PAC.

Minimal struct-based implementations covering the subset used by auth.py:
  PACTYPE, PAC_INFO_BUFFER, PAC_CREDENTIAL_INFO,
  PAC_CREDENTIAL_DATA, NTLM_SUPPLEMENTAL_CREDENTIAL,
  TypeSerialization1
"""

import struct


class _StructBase:
    """Lightweight struct parser with dict-style field access."""
    _fields = ()  # (name, fmt) or (name, fmt, default)
    _trailer = False  # if True, last field captures remaining bytes

    def __init__(self, data=None):
        self._values = {}
        self._raw = b""
        offset = 0
        for field_def in self._fields:
            name = field_def[0]
            fmt = field_def[1]
            if fmt == ":" and data is not None:
                self._values[name] = data[offset:]
                offset = len(data)
            elif data is not None:
                size = struct.calcsize(fmt)
                if offset + size <= len(data):
                    self._values[name] = struct.unpack_from(fmt, data, offset)[0]
                    offset += size
                else:
                    self._values[name] = field_def[2] if len(field_def) > 2 else 0
            else:
                self._values[name] = field_def[2] if len(field_def) > 2 else 0
        self._size = offset

    def __getitem__(self, key):
        return self._values[key]

    def __setitem__(self, key, value):
        self._values[key] = value

    def __len__(self):
        size = 0
        for field_def in self._fields:
            fmt = field_def[1]
            if fmt == ":":
                size += len(self._values.get(field_def[0], b""))
            else:
                size += struct.calcsize(fmt)
        return size


class PACTYPE(_StructBase):
    _fields = (
        ("cBuffers", "<L"),
        ("Version", "<L"),
        ("Buffers", ":"),
    )


class PAC_INFO_BUFFER(_StructBase):
    _fields = (
        ("ulType", "<L"),
        ("cbBufferSize", "<L"),
        ("Offset", "<Q"),
    )


class PAC_CREDENTIAL_INFO(_StructBase):
    _fields = (
        ("Version", "<L"),
        ("EncryptionType", "<L"),
        ("SerializedData", ":"),
    )


class TypeSerialization1(_StructBase):
    """16-byte NDR TypeSerialization1 header (CommonHeader + PrivateHeader)."""
    _fields = (
        ("Version", "<B"),
        ("Endianness", "<B"),
        ("CommonHeaderLength", "<H"),
        ("Filler1", "<L"),
        ("ObjectBufferLength", "<L"),
        ("Filler2", "<L"),
    )


class NTLM_SUPPLEMENTAL_CREDENTIAL:
    """NTLM_SUPPLEMENTAL_CREDENTIAL — Version(4) + Flags(4) + LmPassword(16) + NtPassword(16)."""

    def __init__(self, data=None):
        if data and len(data) >= 40:
            self._values = {
                "Version": struct.unpack_from("<L", data, 0)[0],
                "Flags": struct.unpack_from("<L", data, 4)[0],
                "LmPassword": data[8:24],
                "NtPassword": data[24:40],
            }
        else:
            self._values = {
                "Version": 0,
                "Flags": 0,
                "LmPassword": b"\x00" * 16,
                "NtPassword": b"\x00" * 16,
            }

    def __getitem__(self, key):
        return self._values[key]

    def __len__(self):
        return 40


class _SecPkgSupplementalCred:
    """One SECPKG_SUPPLEMENTAL_CRED entry parsed from NDR wire format."""

    def __init__(self):
        self.package_name = ""
        self.credential_size = 0
        self.credentials_data = b""

    def __getitem__(self, key):
        if key == "Credentials":
            return [self.credentials_data]
        raise KeyError(key)


class PAC_CREDENTIAL_DATA:
    """Parse NDR-serialized PAC_CREDENTIAL_DATA.

    NDR wire format for this structure after the TypeSerialization1 header:
      MaxCount (uint32)       — conformant array max (skipped before we get here)
      CredentialCount (uint32)
      For each credential:
        PackageName.Length (uint16)
        PackageName.MaximumLength (uint16)
        PackageName.Pointer (uint32)
        CredentialSize (uint32)
        Credentials.Pointer (uint32)
      Then referent data for each in order:
        PackageName string (UTF-16LE, padded to 4-byte boundary)
        Credentials bytes (MaxCount uint32 + Offset uint32 + ActualCount uint32 + data, padded)
    """

    def __init__(self, data):
        self._credentials = []
        if not data or len(data) < 4:
            return

        offset = 0
        cred_count = struct.unpack_from("<L", data, offset)[0]
        offset += 4

        entries = []
        for _ in range(cred_count):
            if offset + 16 > len(data):
                break
            pkg_len = struct.unpack_from("<H", data, offset)[0]
            pkg_max = struct.unpack_from("<H", data, offset + 2)[0]
            _pkg_ptr = struct.unpack_from("<L", data, offset + 4)[0]
            cred_size = struct.unpack_from("<L", data, offset + 8)[0]
            _cred_ptr = struct.unpack_from("<L", data, offset + 12)[0]
            entries.append((pkg_len, pkg_max, cred_size))
            offset += 16

        for pkg_len, pkg_max, cred_size in entries:
            cred = _SecPkgSupplementalCred()

            if offset + 12 > len(data):
                self._credentials.append(cred)
                continue
            str_max_count = struct.unpack_from("<L", data, offset)[0]
            str_offset_val = struct.unpack_from("<L", data, offset + 4)[0]
            str_actual_count = struct.unpack_from("<L", data, offset + 8)[0]
            offset += 12

            str_byte_len = str_actual_count * 2
            if offset + str_byte_len <= len(data):
                cred.package_name = data[offset:offset + str_byte_len].decode("utf-16-le", errors="replace")
            offset += str_byte_len
            offset = (offset + 3) & ~3  # pad to 4

            if offset + 12 > len(data):
                self._credentials.append(cred)
                continue
            arr_max = struct.unpack_from("<L", data, offset)[0]
            arr_off = struct.unpack_from("<L", data, offset + 4)[0]
            arr_actual = struct.unpack_from("<L", data, offset + 8)[0]
            offset += 12

            if offset + arr_actual <= len(data):
                cred.credentials_data = data[offset:offset + arr_actual]
                cred.credential_size = arr_actual
            offset += arr_actual
            offset = (offset + 3) & ~3  # pad to 4

            self._credentials.append(cred)

    def __getitem__(self, key):
        if key == "Credentials":
            return self._credentials
        if key == "CredentialCount":
            return len(self._credentials)
        raise KeyError(key)
