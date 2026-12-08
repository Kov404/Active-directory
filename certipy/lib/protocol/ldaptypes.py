"""
LDAP Security Descriptor types — reimplements impacket.ldap.ldaptypes + uuid helpers.

Struct-based implementations for Windows Security Descriptor parsing:
  SR_SECURITY_DESCRIPTOR, ACL, ACE, ACCESS_MASK,
  ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_OBJECT_ACE, LDAP_SID

UUID helpers:
  bin_to_string, string_to_bin, uuidtup_to_bin
"""

import re
import struct


def bin_to_string(uuid_bytes):
    """Convert a 16-byte binary UUID to its string representation."""
    uuid1, uuid2, uuid3 = struct.unpack_from('<LHH', uuid_bytes, 0)
    uuid4, uuid5, uuid6 = struct.unpack_from('>HHL', uuid_bytes, 8)
    return '%08X-%04X-%04X-%04X-%04X%08X' % (uuid1, uuid2, uuid3, uuid4, uuid5, uuid6)


def string_to_bin(uuid_str):
    """Convert a UUID string to its 16-byte binary representation."""
    import binascii
    if '-' not in uuid_str:
        return binascii.unhexlify(uuid_str)
    m = re.match(
        r'([\dA-Fa-f]{8})-([\dA-Fa-f]{4})-([\dA-Fa-f]{4})-([\dA-Fa-f]{4})-([\dA-Fa-f]{4})([\dA-Fa-f]{8})',
        uuid_str,
    )
    uuid1, uuid2, uuid3, uuid4, uuid5, uuid6 = (int(x, 16) for x in m.groups())
    return struct.pack('<LHH', uuid1, uuid2, uuid3) + struct.pack('>HHL', uuid4, uuid5, uuid6)


def stringver_to_bin(s):
    """Convert a version string 'major.minor' to 4-byte LE binary."""
    maj, mn = s.split('.')
    return struct.pack('<H', int(maj)) + struct.pack('<H', int(mn))


def uuidtup_to_bin(tup):
    """Convert (uuid_string, version_string) tuple to binary."""
    if len(tup) != 2:
        return None
    return string_to_bin(tup[0]) + stringver_to_bin(tup[1])


class LDAP_SID:
    """Windows Security Identifier (SID)."""

    def __init__(self, data=None):
        self._revision = 1
        self._sub_authority_count = 0
        self._identifier_authority = b'\x00' * 6
        self._sub_authorities = []
        if data is not None:
            self.fromString(data)

    def fromString(self, data):
        if len(data) < 8:
            return
        self._revision = data[0]
        self._sub_authority_count = data[1]
        self._identifier_authority = data[2:8]
        self._sub_authorities = []
        for i in range(self._sub_authority_count):
            off = 8 + i * 4
            if off + 4 <= len(data):
                self._sub_authorities.append(struct.unpack_from('<L', data, off)[0])

    def fromCanonical(self, canonical):
        parts = canonical.split('-')
        self._revision = int(parts[1])
        auth_val = int(parts[2])
        self._identifier_authority = b'\x00\x00\x00\x00\x00' + struct.pack('B', auth_val)
        self._sub_authorities = [int(x) for x in parts[3:]]
        self._sub_authority_count = len(self._sub_authorities)

    def formatCanonical(self):
        ans = 'S-%d-%d' % (self._revision, self._identifier_authority[5])
        for sa in self._sub_authorities:
            ans += '-%d' % sa
        return ans

    def getData(self):
        data = struct.pack('<BB', self._revision, self._sub_authority_count)
        data += self._identifier_authority
        for sa in self._sub_authorities:
            data += struct.pack('<L', sa)
        return data

    def __getitem__(self, key):
        if key == 'Revision':
            return self._revision
        if key == 'SubAuthorityCount':
            return self._sub_authority_count
        if key == 'IdentifierAuthority':
            return {'Value': self._identifier_authority}
        if key == 'SubAuthority':
            return b''.join(struct.pack('<L', sa) for sa in self._sub_authorities)
        raise KeyError(key)

    def __setitem__(self, key, value):
        if key == 'Revision':
            self._revision = value if isinstance(value, int) else value[0]
        elif key == 'SubAuthorityCount':
            self._sub_authority_count = value
        elif key == 'IdentifierAuthority':
            if isinstance(value, dict):
                self._identifier_authority = value['Value']
            elif isinstance(value, LDAP_SID):
                pass  # ignore
            else:
                self._identifier_authority = value
        elif key == 'SubAuthority':
            if isinstance(value, bytes):
                self._sub_authorities = []
                for i in range(len(value) // 4):
                    self._sub_authorities.append(struct.unpack_from('<L', value, i * 4)[0])
                self._sub_authority_count = len(self._sub_authorities)
            else:
                self._sub_authorities = list(value)
                self._sub_authority_count = len(self._sub_authorities)


class ACCESS_MASK:
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    GENERIC_EXECUTE = 0x20000000
    GENERIC_ALL = 0x10000000
    MAXIMUM_ALLOWED = 0x02000000
    ACCESS_SYSTEM_SECURITY = 0x01000000
    SYNCHRONIZE = 0x00100000
    WRITE_OWNER = 0x00080000
    WRITE_DACL = 0x00040000
    READ_CONTROL = 0x00020000
    DELETE = 0x00010000

    def __init__(self, data=None):
        self._mask = 0
        if data is not None:
            if isinstance(data, (bytes, bytearray)):
                self._mask = struct.unpack_from('<L', data, 0)[0]
            elif isinstance(data, int):
                self._mask = data

    def hasPriv(self, priv):
        return self._mask & priv == priv

    def setPriv(self, priv):
        self._mask |= priv

    def removePriv(self, priv):
        self._mask ^= priv

    def getData(self):
        return struct.pack('<L', self._mask)

    def __getitem__(self, key):
        if key == 'Mask':
            return self._mask
        raise KeyError(key)

    def __setitem__(self, key, value):
        if key == 'Mask':
            self._mask = value


class ACCESS_ALLOWED_ACE:
    ACE_TYPE = 0x00

    def __init__(self, data=None):
        self._mask = ACCESS_MASK()
        self._sid = LDAP_SID()
        if data is not None:
            self.fromString(data)

    def fromString(self, data):
        self._mask = ACCESS_MASK(data[0:4])
        self._sid = LDAP_SID(data=data[4:])

    def getData(self):
        return self._mask.getData() + self._sid.getData()

    def __getitem__(self, key):
        if key == 'Mask':
            return self._mask
        if key == 'Sid':
            return self._sid
        raise KeyError(key)

    def __setitem__(self, key, value):
        if key == 'Mask':
            if isinstance(value, ACCESS_MASK):
                self._mask = value
            else:
                self._mask = ACCESS_MASK(value)
        elif key == 'Sid':
            if isinstance(value, LDAP_SID):
                self._sid = value
            else:
                self._sid = LDAP_SID(data=value)


class ACCESS_ALLOWED_OBJECT_ACE:
    ACE_TYPE = 0x05

    ACE_OBJECT_TYPE_PRESENT = 0x01
    ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x02

    ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
    ADS_RIGHT_DS_CREATE_CHILD = 0x00000001
    ADS_RIGHT_DS_DELETE_CHILD = 0x00000002
    ADS_RIGHT_DS_READ_PROP = 0x00000010
    ADS_RIGHT_DS_WRITE_PROP = 0x00000020
    ADS_RIGHT_DS_SELF = 0x00000008

    def __init__(self, data=None):
        self._mask = ACCESS_MASK()
        self._flags = 0
        self._object_type = b''
        self._inherited_object_type = b''
        self._sid = LDAP_SID()
        if data is not None:
            self.fromString(data)

    def fromString(self, data):
        offset = 0
        self._mask = ACCESS_MASK(data[offset:offset + 4])
        offset += 4
        self._flags = struct.unpack_from('<L', data, offset)[0]
        offset += 4
        if self._flags & self.ACE_OBJECT_TYPE_PRESENT:
            self._object_type = data[offset:offset + 16]
            offset += 16
        if self._flags & self.ACE_INHERITED_OBJECT_TYPE_PRESENT:
            self._inherited_object_type = data[offset:offset + 16]
            offset += 16
        self._sid = LDAP_SID(data=data[offset:])

    def getData(self):
        flags = 0
        if self._object_type:
            flags |= self.ACE_OBJECT_TYPE_PRESENT
        if self._inherited_object_type:
            flags |= self.ACE_INHERITED_OBJECT_TYPE_PRESENT
        data = self._mask.getData()
        data += struct.pack('<L', flags)
        if self._object_type:
            data += self._object_type
        if self._inherited_object_type:
            data += self._inherited_object_type
        data += self._sid.getData()
        return data

    def hasFlag(self, flag):
        return self._flags & flag == flag

    def __getitem__(self, key):
        if key == 'Mask':
            return self._mask
        if key == 'Flags':
            return self._flags
        if key == 'ObjectType':
            return self._object_type
        if key == 'InheritedObjectType':
            return self._inherited_object_type
        if key == 'Sid':
            return self._sid
        raise KeyError(key)

    def __setitem__(self, key, value):
        if key == 'Mask':
            self._mask = value if isinstance(value, ACCESS_MASK) else ACCESS_MASK(value)
        elif key == 'Flags':
            self._flags = value
        elif key == 'ObjectType':
            self._object_type = value
        elif key == 'InheritedObjectType':
            self._inherited_object_type = value
        elif key == 'Sid':
            self._sid = value if isinstance(value, LDAP_SID) else LDAP_SID(data=value)


ACE_TYPE_MAP = {
    ACCESS_ALLOWED_ACE.ACE_TYPE: ACCESS_ALLOWED_ACE,
    ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE: ACCESS_ALLOWED_OBJECT_ACE,
}


class ACE:
    CONTAINER_INHERIT_ACE = 0x02
    FAILED_ACCESS_ACE_FLAG = 0x80
    INHERIT_ONLY_ACE = 0x08
    INHERITED_ACE = 0x10
    NO_PROPAGATE_INHERIT_ACE = 0x04
    OBJECT_INHERIT_ACE = 0x01
    SUCCESSFUL_ACCESS_ACE_FLAG = 0x40

    def __init__(self, data=None):
        self._ace_type = 0
        self._ace_flags = 0
        self._ace_size = 0
        self._ace = None
        if data is not None:
            self.fromString(data)

    def fromString(self, data):
        self._ace_type = data[0]
        self._ace_flags = data[1]
        self._ace_size = struct.unpack_from('<H', data, 2)[0]
        ace_data = data[4:self._ace_size]
        ace_cls = ACE_TYPE_MAP.get(self._ace_type)
        if ace_cls is not None:
            self._ace = ace_cls(data=ace_data)
        else:
            self._ace = ace_data

    def getData(self):
        if self._ace is None:
            ace_data = b''
        elif isinstance(self._ace, bytes):
            ace_data = self._ace
        else:
            ace_data = self._ace.getData()
        self._ace_size = 4 + len(ace_data)
        if self._ace_size % 4 != 0:
            self._ace_size += self._ace_size % 4
        data = struct.pack('<BBH', self._ace_type, self._ace_flags, self._ace_size)
        data += ace_data
        if len(data) < self._ace_size:
            data += b'\x00' * (self._ace_size - len(data))
        return data

    def __getitem__(self, key):
        if key == 'AceType':
            return self._ace_type
        if key == 'AceFlags':
            return self._ace_flags
        if key == 'AceSize':
            return self._ace_size
        if key == 'Ace':
            return self._ace
        raise KeyError(key)

    def __setitem__(self, key, value):
        if key == 'AceType':
            self._ace_type = value
        elif key == 'AceFlags':
            self._ace_flags = value
        elif key == 'AceSize':
            self._ace_size = value
        elif key == 'Ace':
            self._ace = value


class ACL:
    def __init__(self, data=None):
        self._revision = 2
        self._sbz1 = 0
        self._acl_size = 8
        self._ace_count = 0
        self._sbz2 = 0
        self.aces = []
        if data is not None:
            self.fromString(data)

    def fromString(self, data):
        self._revision = data[0]
        self._sbz1 = data[1]
        self._acl_size = struct.unpack_from('<H', data, 2)[0]
        self._ace_count = struct.unpack_from('<H', data, 4)[0]
        self._sbz2 = struct.unpack_from('<H', data, 6)[0]
        self.aces = []
        offset = 8
        for _ in range(self._ace_count):
            if offset >= len(data):
                break
            ace = ACE(data=data[offset:])
            self.aces.append(ace)
            offset += ace['AceSize']

    def getData(self):
        ace_data = b''.join(ace.getData() for ace in self.aces)
        self._ace_count = len(self.aces)
        self._acl_size = 8 + len(ace_data)
        header = struct.pack('<BBHHH', self._revision, self._sbz1,
                             self._acl_size, self._ace_count, self._sbz2)
        return header + ace_data

    def __getitem__(self, key):
        if key == 'AclRevision':
            return self._revision
        if key == 'AceCount':
            return self._ace_count
        if key == 'Data':
            return self.aces
        raise KeyError(key)

    def __setitem__(self, key, value):
        if key == 'AclRevision':
            self._revision = value
        elif key == 'Sbz1':
            self._sbz1 = value
        elif key == 'Sbz2':
            self._sbz2 = value
        elif key == 'Data':
            if isinstance(value, list):
                self.aces = value
            else:
                self.aces = []


class SR_SECURITY_DESCRIPTOR:
    def __init__(self, data=None):
        self._revision = b'\x01'
        self._sbz1 = b'\x00'
        self._control = 0
        self._offset_owner = 0
        self._offset_group = 0
        self._offset_sacl = 0
        self._offset_dacl = 0
        self._sacl = b''
        self._dacl = b''
        self._owner_sid = b''
        self._group_sid = b''
        if data is not None:
            self.fromString(data)

    def fromString(self, data):
        self._revision = data[0:1]
        self._sbz1 = data[1:2]
        self._control = struct.unpack_from('<H', data, 2)[0]
        self._offset_owner = struct.unpack_from('<L', data, 4)[0]
        self._offset_group = struct.unpack_from('<L', data, 8)[0]
        self._offset_sacl = struct.unpack_from('<L', data, 12)[0]
        self._offset_dacl = struct.unpack_from('<L', data, 16)[0]

        if self._offset_owner != 0:
            self._owner_sid = LDAP_SID(data=data[self._offset_owner:])
        else:
            self._owner_sid = b''

        if self._offset_group != 0:
            self._group_sid = LDAP_SID(data=data[self._offset_group:])
        else:
            self._group_sid = b''

        if self._offset_sacl != 0:
            self._sacl = ACL(data=data[self._offset_sacl:])
        else:
            self._sacl = b''

        if self._offset_dacl != 0:
            self._dacl = ACL(data=data[self._offset_dacl:])
        else:
            self._dacl = b''

    def getData(self):
        header_len = 20
        body = b''

        if isinstance(self._sacl, ACL):
            self._offset_sacl = header_len + len(body)
            body += self._sacl.getData()
        else:
            self._offset_sacl = 0

        if isinstance(self._dacl, ACL):
            self._offset_dacl = header_len + len(body)
            body += self._dacl.getData()
        else:
            self._offset_dacl = 0

        if isinstance(self._owner_sid, LDAP_SID):
            self._offset_owner = header_len + len(body)
            body += self._owner_sid.getData()
        else:
            self._offset_owner = 0

        if isinstance(self._group_sid, LDAP_SID):
            self._offset_group = header_len + len(body)
            body += self._group_sid.getData()
        else:
            self._offset_group = 0

        rev = self._revision if isinstance(self._revision, bytes) else bytes([self._revision])
        sbz = self._sbz1 if isinstance(self._sbz1, bytes) else bytes([self._sbz1])

        header = rev + sbz
        header += struct.pack('<H', self._control)
        header += struct.pack('<L', self._offset_owner)
        header += struct.pack('<L', self._offset_group)
        header += struct.pack('<L', self._offset_sacl)
        header += struct.pack('<L', self._offset_dacl)

        return header + body

    def __getitem__(self, key):
        _map = {
            'Revision': '_revision', 'Sbz1': '_sbz1', 'Control': '_control',
            'OffsetOwner': '_offset_owner', 'OffsetGroup': '_offset_group',
            'OffsetSacl': '_offset_sacl', 'OffsetDacl': '_offset_dacl',
            'Sacl': '_sacl', 'Dacl': '_dacl',
            'OwnerSid': '_owner_sid', 'GroupSid': '_group_sid',
        }
        if key in _map:
            return getattr(self, _map[key])
        raise KeyError(key)

    def __setitem__(self, key, value):
        _map = {
            'Revision': '_revision', 'Sbz1': '_sbz1', 'Control': '_control',
            'OffsetOwner': '_offset_owner', 'OffsetGroup': '_offset_group',
            'OffsetSacl': '_offset_sacl', 'OffsetDacl': '_offset_dacl',
            'Sacl': '_sacl', 'Dacl': '_dacl',
            'OwnerSid': '_owner_sid', 'GroupSid': '_group_sid',
        }
        if key in _map:
            setattr(self, _map[key], value)
