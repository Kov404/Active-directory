"""
Kerberos helper types: KerberosTime, Principal.

These replace impacket.krb5.types with identical semantics.
"""

import calendar
import datetime
import struct
import time
from typing import List, Optional, Sequence, Tuple

from .constants import PrincipalNameType


class KerberosTime:
    """
    Kerberos GeneralizedTime helper.

    Stores a UTC datetime and formats it as Kerberos GeneralizedTime
    (YYYYMMDDHHmmssZ).
    """

    EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)

    def __init__(self, dt: Optional[datetime.datetime] = None):
        if dt is None:
            dt = datetime.datetime.now(datetime.timezone.utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        self.dt = dt

    @classmethod
    def from_asn1(cls, value: bytes | str) -> "KerberosTime":
        if isinstance(value, bytes):
            value = value.decode("ascii")
        value = value.rstrip("Z")
        if len(value) == 14:
            dt = datetime.datetime.strptime(value, "%Y%m%d%H%M%S")
        elif len(value) > 14:
            dt = datetime.datetime.strptime(value[:14], "%Y%m%d%H%M%S")
        else:
            raise ValueError(f"Invalid KerberosTime: {value!r}")
        return cls(dt.replace(tzinfo=datetime.timezone.utc))

    @staticmethod
    def to_asn1(dt) -> str:
        """Format a datetime as Kerberos GeneralizedTime string.

        Compatible with both instance and static usage:
          KerberosTime.to_asn1(some_datetime)
        """
        if isinstance(dt, KerberosTime):
            dt = dt.dt
        return "%04d%02d%02d%02d%02d%02dZ" % (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)

    def __str__(self) -> str:
        return self.to_asn1()

    def __repr__(self) -> str:
        return f"KerberosTime({self.to_asn1()!r})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, KerberosTime):
            return self.dt == other.dt
        return NotImplemented


class Principal:
    """
    Kerberos principal (name + realm).

    Matches impacket's Principal interface:
      Principal(name, type=NT_PRINCIPAL)
      .components — list of name parts
      .realm — realm string
      .type — name type int
    """

    def __init__(
        self,
        name: str = "",
        type: int = PrincipalNameType.NT_PRINCIPAL,
        realm: str = "",
    ):
        self.type = type
        self.realm = realm

        if "/" in name:
            self.components = name.split("/")
        elif name:
            self.components = [name]
        else:
            self.components = []

    @classmethod
    def from_principal_and_realm(
        cls,
        name_type: int,
        components: List[str],
        realm: str,
    ) -> "Principal":
        p = cls.__new__(cls)
        p.type = name_type
        p.components = list(components)
        p.realm = realm
        return p

    def __str__(self) -> str:
        name = "/".join(self.components)
        if self.realm:
            return f"{name}@{self.realm}"
        return name

    def __repr__(self) -> str:
        return f"Principal({str(self)!r})"

    def from_asn1(self, data, realm_component, name_component):
        """Parse Principal from a pyasn1 ASN.1 structure."""
        name = data.getComponentByName(name_component)
        self.type = PrincipalNameType(int(name.getComponentByName("name-type")))
        self.components = [str(c) for c in name.getComponentByName("name-string")]
        self.realm = str(data.getComponentByName(realm_component))
        return self

    def components_to_asn1(self, name):
        """Write Principal components into a pyasn1 PrincipalName structure."""
        name.setComponentByName("name-type", int(self.type))
        strings = name.setComponentByName("name-string").getComponentByName("name-string")
        for i, c in enumerate(self.components):
            strings.setComponentByPosition(i, c if isinstance(c, bytes) else c.encode("utf-8"))
        return name

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Principal):
            return (
                self.type == other.type
                and self.components == other.components
                and self.realm == other.realm
            )
        return NotImplemented
