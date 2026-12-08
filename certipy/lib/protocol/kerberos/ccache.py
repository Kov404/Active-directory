"""
MIT Kerberos Credential Cache (ccache) file format parser.

Binary format reference:
  https://web.mit.edu/kerberos/krb5-devel/doc/formats/ccache_file_format.html

Provides:
  CCache.loadFile(path) — read a ccache file
  CCache.saveFile(path) — write a ccache file
  CCache.getData()      — serialize to bytes
  ccache.principal      — the default principal
  ccache.getCredential(server) — find a credential by SPN
"""

import io
import struct
import time
from datetime import datetime
from typing import List, Optional, Tuple

from .crypto import Key, _enctype_table


# ---------------------------------------------------------------------------
# Binary helpers
# ---------------------------------------------------------------------------

def _read_uint8(f: io.BytesIO) -> int:
    return struct.unpack("!B", f.read(1))[0]


def _read_uint16(f: io.BytesIO) -> int:
    return struct.unpack("!H", f.read(2))[0]


def _read_uint32(f: io.BytesIO) -> int:
    return struct.unpack("!I", f.read(4))[0]


def _read_data(f: io.BytesIO) -> bytes:
    length = _read_uint32(f)
    return f.read(length)


def _write_uint8(f: io.BytesIO, v: int) -> None:
    f.write(struct.pack("!B", v))


def _write_uint16(f: io.BytesIO, v: int) -> None:
    f.write(struct.pack("!H", v))


def _write_uint32(f: io.BytesIO, v: int) -> None:
    f.write(struct.pack("!I", v))


def _write_data(f: io.BytesIO, data: bytes) -> None:
    _write_uint32(f, len(data))
    f.write(data)


# ---------------------------------------------------------------------------
# Principal
# ---------------------------------------------------------------------------

class CCachePrincipal:
    """
    A principal stored in a ccache file.

    Attributes:
        name_type: Kerberos name type integer
        realm: Realm string (e.g., "DOMAIN.COM")
        components: List of name components (e.g., ["krbtgt", "DOMAIN.COM"])
    """

    def __init__(self):
        self.name_type: int = 0
        self.realm: str = ""
        self.components: List[str] = []

    @classmethod
    def read(cls, f: io.BytesIO, version: int) -> "CCachePrincipal":
        p = cls()
        p.name_type = _read_uint32(f)
        num_components = _read_uint32(f)
        realm_data = _read_data(f)
        p.realm = realm_data.decode("utf-8", errors="replace")
        p.components = []
        for _ in range(num_components):
            comp_data = _read_data(f)
            p.components.append(comp_data.decode("utf-8", errors="replace"))
        return p

    def write(self, f: io.BytesIO) -> None:
        _write_uint32(f, self.name_type)
        _write_uint32(f, len(self.components))
        _write_data(f, self.realm.encode("utf-8"))
        for comp in self.components:
            _write_data(f, comp.encode("utf-8"))

    @property
    def name(self) -> str:
        return "/".join(self.components)

    def __str__(self) -> str:
        return f"{self.name}@{self.realm}"

    def __repr__(self) -> str:
        return f"CCachePrincipal({str(self)!r})"

    def __getitem__(self, key: str):
        """Compatibility with impacket's dict-style access."""
        if key == "data":
            return self.realm.encode("utf-8") if hasattr(self, '_accessing_realm') else b""
        raise KeyError(key)


class _PrincipalRealmProxy:
    """Proxy for ccache.principal.realm to support ccache.principal.realm['data']."""
    def __init__(self, realm: str):
        self._realm = realm

    def __getitem__(self, key: str) -> bytes:
        if key == "data":
            return self._realm.encode("utf-8")
        raise KeyError(key)

    def __str__(self) -> str:
        return self._realm


class _PrincipalComponentProxy:
    """Proxy for ccache.principal.components[i] to support ['data'] access."""
    def __init__(self, component: str):
        self._component = component

    def __getitem__(self, key: str) -> bytes:
        if key == "data":
            return self._component.encode("utf-8")
        raise KeyError(key)

    def __str__(self) -> str:
        return self._component


class CCachePrincipalCompat:
    """
    Principal wrapper with impacket-compatible dict-style access.

    Supports:
        principal.realm['data'] -> bytes
        principal.components[i]['data'] -> bytes
    """

    def __init__(self, principal: CCachePrincipal):
        self._principal = principal
        self.realm = _PrincipalRealmProxy(principal.realm)
        self.components = [
            _PrincipalComponentProxy(c) for c in principal.components
        ]

    @property
    def name_type(self) -> int:
        return self._principal.name_type

    def __str__(self) -> str:
        return str(self._principal)


# ---------------------------------------------------------------------------
# Keyblock
# ---------------------------------------------------------------------------

class CCacheKeyblock:
    def __init__(self):
        self.keytype: int = 0
        self.keyvalue: bytes = b""

    @classmethod
    def read(cls, f: io.BytesIO, version: int) -> "CCacheKeyblock":
        kb = cls()
        kb.keytype = _read_uint16(f)
        if version == 0x0503:
            _read_uint16(f)  # etype (v3 only)
        kb.keyvalue = _read_data(f)
        return kb

    def write(self, f: io.BytesIO) -> None:
        _write_uint16(f, self.keytype)
        _write_data(f, self.keyvalue)


# ---------------------------------------------------------------------------
# Times
# ---------------------------------------------------------------------------

class CCacheTimes:
    def __init__(self):
        self.authtime: int = 0
        self.starttime: int = 0
        self.endtime: int = 0
        self.renew_till: int = 0

    @classmethod
    def read(cls, f: io.BytesIO) -> "CCacheTimes":
        t = cls()
        t.authtime = _read_uint32(f)
        t.starttime = _read_uint32(f)
        t.endtime = _read_uint32(f)
        t.renew_till = _read_uint32(f)
        return t

    def write(self, f: io.BytesIO) -> None:
        _write_uint32(f, self.authtime)
        _write_uint32(f, self.starttime)
        _write_uint32(f, self.endtime)
        _write_uint32(f, self.renew_till)


# ---------------------------------------------------------------------------
# Credential
# ---------------------------------------------------------------------------

class CCacheCredential:
    """A single credential entry in a ccache file."""

    def __init__(self):
        self.client: Optional[CCachePrincipal] = None
        self.server: Optional[CCachePrincipal] = None
        self.keyblock = CCacheKeyblock()
        self.times = CCacheTimes()
        self.is_skey: int = 0
        self.tktflags: int = 0
        self.addrs: List[Tuple[int, bytes]] = []
        self.authdata: List[Tuple[int, bytes]] = []
        self.ticket: bytes = b""
        self.second_ticket: bytes = b""

    @classmethod
    def read(cls, f: io.BytesIO, version: int) -> "CCacheCredential":
        c = cls()
        c.client = CCachePrincipal.read(f, version)
        c.server = CCachePrincipal.read(f, version)
        c.keyblock = CCacheKeyblock.read(f, version)
        c.times = CCacheTimes.read(f)
        c.is_skey = _read_uint8(f)
        c.tktflags = _read_uint32(f)

        num_addrs = _read_uint32(f)
        c.addrs = []
        for _ in range(num_addrs):
            addr_type = _read_uint16(f)
            addr_data = _read_data(f)
            c.addrs.append((addr_type, addr_data))

        num_authdata = _read_uint32(f)
        c.authdata = []
        for _ in range(num_authdata):
            ad_type = _read_uint16(f)
            ad_data = _read_data(f)
            c.authdata.append((ad_type, ad_data))

        c.ticket = _read_data(f)
        c.second_ticket = _read_data(f)
        return c

    def write(self, f: io.BytesIO) -> None:
        if self.client:
            self.client.write(f)
        if self.server:
            self.server.write(f)
        self.keyblock.write(f)
        self.times.write(f)
        _write_uint8(f, self.is_skey)
        _write_uint32(f, self.tktflags)

        _write_uint32(f, len(self.addrs))
        for addr_type, addr_data in self.addrs:
            _write_uint16(f, addr_type)
            _write_data(f, addr_data)

        _write_uint32(f, len(self.authdata))
        for ad_type, ad_data in self.authdata:
            _write_uint16(f, ad_type)
            _write_data(f, ad_data)

        _write_data(f, self.ticket)
        _write_data(f, self.second_ticket)

    def getServerPrincipal(self) -> str:
        if self.server:
            return str(self.server)
        return ""

    def toTGT(self):
        """
        Convert credential to TGT format.

        Returns:
            (tgt_data, cipher_class, old_session_key, session_key)
        """
        cipher = _enctype_table.get(self.keyblock.keytype)
        if cipher is None:
            raise ValueError(f"Unsupported encryption type: {self.keyblock.keytype}")

        session_key = Key(self.keyblock.keytype, self.keyblock.keyvalue)
        return self.ticket, cipher, session_key, session_key

    def toTGS(self, new_spn: Optional[str] = None):
        """
        Convert credential to TGS format.

        Returns:
            (tgs_data, cipher_class, old_session_key, session_key)
        """
        cipher = _enctype_table.get(self.keyblock.keytype)
        if cipher is None:
            raise ValueError(f"Unsupported encryption type: {self.keyblock.keytype}")

        session_key = Key(self.keyblock.keytype, self.keyblock.keyvalue)
        return self.ticket, cipher, session_key, session_key

    def __getitem__(self, key: str):
        """Compatibility with impacket's dict-style access."""
        if key == "server":
            return self.server
        elif key == "client":
            return self.client
        elif key == "key":
            return self.keyblock
        elif key == "time":
            return self.times
        elif key == "tktflags":
            return self.tktflags
        elif key == "ticket":
            return self.ticket
        elif key == "secondTicket":
            return self.second_ticket
        raise KeyError(key)

    def __setitem__(self, key: str, value) -> None:
        if key == "server":
            self.server = value
        elif key == "client":
            self.client = value
        elif key == "key":
            self.keyblock = value
        elif key == "tktflags":
            self.tktflags = value
        elif key == "ticket":
            self.ticket = value
        elif key == "secondTicket":
            self.second_ticket = value
        else:
            raise KeyError(key)


# ---------------------------------------------------------------------------
# CCache
# ---------------------------------------------------------------------------

class CCache:
    """
    MIT Kerberos credential cache (ccache) file.

    Supports format version 0x0504 (the standard).
    """

    def __init__(self, data: Optional[bytes] = None):
        self.version: int = 0x0504
        self.header_fields: bytes = b""
        self._principal: Optional[CCachePrincipal] = None
        self.credentials: List[CCacheCredential] = []

        if data is not None:
            self._parse(data)

    @property
    def principal(self) -> Optional[CCachePrincipalCompat]:
        if self._principal is None:
            return None
        return CCachePrincipalCompat(self._principal)

    def _parse(self, data: bytes) -> None:
        f = io.BytesIO(data)

        self.version = _read_uint16(f)
        if self.version not in (0x0503, 0x0504):
            raise ValueError(f"Unsupported ccache version: 0x{self.version:04x}")

        if self.version == 0x0504:
            header_len = _read_uint16(f)
            self.header_fields = f.read(header_len)

        self._principal = CCachePrincipal.read(f, self.version)

        self.credentials = []
        while True:
            pos = f.tell()
            remaining = f.read(1)
            if not remaining:
                break
            f.seek(pos)
            try:
                cred = CCacheCredential.read(f, self.version)
                self.credentials.append(cred)
            except (struct.error, ValueError):
                break

    def getData(self) -> bytes:
        f = io.BytesIO()
        _write_uint16(f, self.version)

        if self.version == 0x0504:
            _write_uint16(f, len(self.header_fields))
            f.write(self.header_fields)

        if self._principal:
            self._principal.write(f)
        else:
            # Write empty principal
            p = CCachePrincipal()
            p.write(f)

        for cred in self.credentials:
            cred.write(f)

        return f.getvalue()

    def getCredential(self, server: str, anySPN: bool = True) -> Optional[CCacheCredential]:
        """
        Find a credential by server principal name.

        Args:
            server: Server principal string (e.g., "krbtgt/DOMAIN.COM@DOMAIN.COM")
            anySPN: If True, match any credential with the same service name
        """
        server_lower = server.upper()

        for cred in self.credentials:
            if cred.server is None:
                continue
            cred_server = str(cred.server).upper()
            if cred_server == server_lower:
                return cred
            if anySPN and "/" in server_lower:
                svc_name = server_lower.split("/")[0]
                cred_svc = cred_server.split("/")[0] if "/" in cred_server else cred_server
                if svc_name == cred_svc:
                    return cred

        return None

    @classmethod
    def loadFile(cls, fileName: str) -> "CCache":
        with open(fileName, "rb") as f:
            data = f.read()
        return cls(data)

    def saveFile(self, fileName: str) -> None:
        with open(fileName, "wb") as f:
            f.write(self.getData())

    def setDefaultHeader(self) -> None:
        self.version = 0x0504
        self.header_fields = b"\x00\x01\x00\x08" + b"\xff\xff\xff\xff\x00\x00\x00\x00"

    def toTimeStamp(self, dt: datetime, epoch: datetime = datetime(1970, 1, 1)) -> int:
        return int((dt - epoch).total_seconds())

    def reverseFlags(self, flags: int) -> int:
        result = 0
        for i in range(32):
            if flags & (1 << i):
                result |= (1 << (31 - i))
        return result

    def prettyPrint(self) -> str:
        lines = []
        if self._principal:
            lines.append(f"Principal: {self._principal}")
        for i, cred in enumerate(self.credentials):
            if cred.server:
                lines.append(f"  [{i}] {cred.server} (etype={cred.keyblock.keytype})")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"CCache(principal={self._principal}, creds={len(self.credentials)})"
