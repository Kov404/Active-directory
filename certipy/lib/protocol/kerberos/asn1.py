"""
Kerberos ASN.1 type definitions (pyasn1) — RFC 4120.

Provides the pyasn1-based ASN.1 types used by kerberos.py:
  AP_REQ, TGS_REP, Authenticator, Ticket, EncryptedData,
  PrincipalName, Checksum, EncryptionKey, AuthorizationData,
  seq_set, encodeFlags
"""

from pyasn1.type import char, constraint, namedtype, tag, univ, useful

from .constants import ApplicationTagNumbers


# ---------------------------------------------------------------------------
# ASN.1 helper builders
# ---------------------------------------------------------------------------

def _application_tag(tag_value):
    return univ.Sequence.tagSet.tagExplicitly(
        tag.Tag(tag.tagClassApplication, tag.tagFormatConstructed, int(tag_value))
    )


def _sequence_component(name, tag_value, type, **subkwargs):
    return namedtype.NamedType(
        name,
        type.subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, tag_value),
            **subkwargs,
        ),
    )


def _sequence_optional_component(name, tag_value, type, **subkwargs):
    return namedtype.OptionalNamedType(
        name,
        type.subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, tag_value),
            **subkwargs,
        ),
    )


def _vno_component(tag_value, name="pvno"):
    return _sequence_component(
        name, tag_value, univ.Integer(),
        subtypeSpec=constraint.ValueRangeConstraint(5, 5),
    )


def _msg_type_component(tag_value, values):
    c = constraint.ConstraintsUnion(
        *(constraint.SingleValueConstraint(int(v)) for v in values)
    )
    return _sequence_component("msg-type", tag_value, univ.Integer(), subtypeSpec=c)


# ---------------------------------------------------------------------------
# Base Kerberos types
# ---------------------------------------------------------------------------

class KerberosString(char.GeneralString):
    encoding = "utf-8"


class Realm(KerberosString):
    pass


class KerberosTime(useful.GeneralizedTime):
    pass


class KerberosFlags(univ.BitString):
    pass


class APOptions(KerberosFlags):
    pass


class Int32(univ.Integer):
    subtypeSpec = univ.Integer.subtypeSpec + constraint.ValueRangeConstraint(-2147483648, 2147483647)


class UInt32(univ.Integer):
    pass


class Microseconds(univ.Integer):
    subtypeSpec = univ.Integer.subtypeSpec + constraint.ValueRangeConstraint(0, 999999)


# ---------------------------------------------------------------------------
# Composite types
# ---------------------------------------------------------------------------

class PrincipalName(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("name-type", 0, Int32()),
        _sequence_component("name-string", 1, univ.SequenceOf(componentType=KerberosString())),
    )


class EncryptedData(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("etype", 0, Int32()),
        _sequence_optional_component("kvno", 1, UInt32()),
        _sequence_component("cipher", 2, univ.OctetString()),
    )


class Checksum(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("cksumtype", 0, Int32()),
        _sequence_component("checksum", 1, univ.OctetString()),
    )


class EncryptionKey(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("keytype", 0, Int32()),
        _sequence_component("keyvalue", 1, univ.OctetString()),
    )


class AuthorizationData(univ.SequenceOf):
    componentType = univ.Sequence(
        componentType=namedtype.NamedTypes(
            _sequence_component("ad-type", 0, Int32()),
            _sequence_component("ad-data", 1, univ.OctetString()),
        )
    )


class PA_DATA(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("padata-type", 1, Int32()),
        _sequence_component("padata-value", 2, univ.OctetString()),
    )


class METHOD_DATA(univ.SequenceOf):
    componentType = PA_DATA()


class HostAddress(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("addr-type", 0, Int32()),
        _sequence_component("address", 1, univ.OctetString()),
    )


class HostAddresses(univ.SequenceOf):
    componentType = HostAddress()


class TicketFlags(KerberosFlags):
    pass


class KDCOptions(KerberosFlags):
    pass


class LastReq(univ.SequenceOf):
    componentType = univ.Sequence(
        componentType=namedtype.NamedTypes(
            _sequence_component("lr-type", 0, Int32()),
            _sequence_component("lr-value", 1, KerberosTime()),
        )
    )


class ETYPE_INFO_ENTRY(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("etype", 0, Int32()),
        _sequence_optional_component("salt", 1, univ.OctetString()),
    )


class ETYPE_INFO(univ.SequenceOf):
    componentType = ETYPE_INFO_ENTRY()


class ETYPE_INFO2_ENTRY(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("etype", 0, Int32()),
        _sequence_optional_component("salt", 1, KerberosString()),
        _sequence_optional_component("s2kparams", 2, univ.OctetString()),
    )


class ETYPE_INFO2(univ.SequenceOf):
    componentType = ETYPE_INFO2_ENTRY()


class KERB_PA_PAC_REQUEST(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            "include-pac",
            univ.Boolean().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0)
            ),
        ),
    )


class PA_ENC_TS_ENC(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("patimestamp", 0, KerberosTime()),
        _sequence_optional_component("pausec", 1, Microseconds()),
    )


# ---------------------------------------------------------------------------
# Application-tagged types
# ---------------------------------------------------------------------------

class Ticket(univ.Sequence):
    tagSet = _application_tag(ApplicationTagNumbers.Ticket)
    componentType = namedtype.NamedTypes(
        _vno_component(name="tkt-vno", tag_value=0),
        _sequence_component("realm", 1, Realm()),
        _sequence_component("sname", 2, PrincipalName()),
        _sequence_component("enc-part", 3, EncryptedData()),
    )


class Authenticator(univ.Sequence):
    tagSet = _application_tag(ApplicationTagNumbers.Authenticator)
    componentType = namedtype.NamedTypes(
        _vno_component(name="authenticator-vno", tag_value=0),
        _sequence_component("crealm", 1, Realm()),
        _sequence_component("cname", 2, PrincipalName()),
        _sequence_optional_component("cksum", 3, Checksum()),
        _sequence_component("cusec", 4, Microseconds()),
        _sequence_component("ctime", 5, KerberosTime()),
        _sequence_optional_component("subkey", 6, EncryptionKey()),
        _sequence_optional_component("seq-number", 7, UInt32()),
        _sequence_optional_component("authorization-data", 8, AuthorizationData()),
    )


class KDC_REP(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _vno_component(0),
        _msg_type_component(1, (ApplicationTagNumbers.AS_REP, ApplicationTagNumbers.TGS_REP)),
        _sequence_optional_component("padata", 2, univ.SequenceOf(componentType=PA_DATA())),
        _sequence_component("crealm", 3, Realm()),
        _sequence_component("cname", 4, PrincipalName()),
        _sequence_component("ticket", 5, Ticket()),
        _sequence_component("enc-part", 6, EncryptedData()),
    )


class AS_REP(KDC_REP):
    tagSet = _application_tag(ApplicationTagNumbers.AS_REP)


class TGS_REP(KDC_REP):
    tagSet = _application_tag(ApplicationTagNumbers.TGS_REP)


class AP_REQ(univ.Sequence):
    tagSet = _application_tag(ApplicationTagNumbers.AP_REQ)
    componentType = namedtype.NamedTypes(
        _vno_component(0),
        _msg_type_component(1, (ApplicationTagNumbers.AP_REQ,)),
        _sequence_component("ap-options", 2, APOptions()),
        _sequence_component("ticket", 3, Ticket()),
        _sequence_component("authenticator", 4, EncryptedData()),
    )


class AP_REP(univ.Sequence):
    tagSet = _application_tag(ApplicationTagNumbers.AP_REP)
    componentType = namedtype.NamedTypes(
        _vno_component(0),
        _msg_type_component(1, (ApplicationTagNumbers.AP_REP,)),
        _sequence_component("enc-part", 2, EncryptedData()),
    )


class KRB_ERROR(univ.Sequence):
    tagSet = _application_tag(ApplicationTagNumbers.KRB_ERROR)
    componentType = namedtype.NamedTypes(
        _vno_component(0),
        _msg_type_component(1, (ApplicationTagNumbers.KRB_ERROR,)),
        _sequence_optional_component("ctime", 2, KerberosTime()),
        _sequence_optional_component("cusec", 3, Microseconds()),
        _sequence_component("stime", 4, KerberosTime()),
        _sequence_component("susec", 5, Microseconds()),
        _sequence_component("error-code", 6, Int32()),
        _sequence_optional_component("crealm", 7, Realm()),
        _sequence_optional_component("cname", 8, PrincipalName()),
        _sequence_component("realm", 9, Realm()),
        _sequence_component("sname", 10, PrincipalName()),
        _sequence_optional_component("e-text", 11, KerberosString()),
        _sequence_optional_component("e-data", 12, univ.OctetString()),
    )


# ---------------------------------------------------------------------------
# KDC-REQ / KDC-REP body types (after Ticket so forward ref resolves)
# ---------------------------------------------------------------------------

class KDC_REQ_BODY(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("kdc-options", 0, KDCOptions()),
        _sequence_optional_component("cname", 1, PrincipalName()),
        _sequence_component("realm", 2, Realm()),
        _sequence_optional_component("sname", 3, PrincipalName()),
        _sequence_optional_component("from", 4, KerberosTime()),
        _sequence_component("till", 5, KerberosTime()),
        _sequence_optional_component("rtime", 6, KerberosTime()),
        _sequence_component("nonce", 7, UInt32()),
        _sequence_component("etype", 8, univ.SequenceOf(componentType=Int32())),
        _sequence_optional_component("addresses", 9, HostAddresses()),
        _sequence_optional_component("enc-authorization-data", 10, EncryptedData()),
        _sequence_optional_component("additional-tickets", 11, univ.SequenceOf(componentType=Ticket())),
    )


class KDC_REQ(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _vno_component(1),
        _msg_type_component(2, (ApplicationTagNumbers.AS_REQ, ApplicationTagNumbers.TGS_REQ)),
        _sequence_optional_component("padata", 3, univ.SequenceOf(componentType=PA_DATA())),
        _sequence_component("req-body", 4, KDC_REQ_BODY()),
    )


class AS_REQ(KDC_REQ):
    tagSet = _application_tag(ApplicationTagNumbers.AS_REQ)


class TGS_REQ(KDC_REQ):
    tagSet = _application_tag(ApplicationTagNumbers.TGS_REQ)


class EncKDCRepPart(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("key", 0, EncryptionKey()),
        _sequence_component("last-req", 1, LastReq()),
        _sequence_component("nonce", 2, UInt32()),
        _sequence_optional_component("key-expiration", 3, KerberosTime()),
        _sequence_component("flags", 4, TicketFlags()),
        _sequence_component("authtime", 5, KerberosTime()),
        _sequence_optional_component("starttime", 6, KerberosTime()),
        _sequence_component("endtime", 7, KerberosTime()),
        _sequence_optional_component("renew-till", 8, KerberosTime()),
        _sequence_component("srealm", 9, Realm()),
        _sequence_component("sname", 10, PrincipalName()),
        _sequence_optional_component("caddr", 11, HostAddresses()),
        _sequence_optional_component("encrypted_pa_data", 12, METHOD_DATA()),
    )


class EncASRepPart(EncKDCRepPart):
    tagSet = _application_tag(ApplicationTagNumbers.EncASRepPart)


class EncTGSRepPart(EncKDCRepPart):
    tagSet = _application_tag(ApplicationTagNumbers.EncTGSRepPart)


class TransitedEncoding(univ.Sequence):
    componentType = namedtype.NamedTypes(
        _sequence_component("tr-type", 0, Int32()),
        _sequence_component("contents", 1, univ.OctetString()),
    )


class EncTicketPart(univ.Sequence):
    tagSet = _application_tag(ApplicationTagNumbers.EncTicketPart)
    componentType = namedtype.NamedTypes(
        _sequence_component("flags", 0, TicketFlags()),
        _sequence_component("key", 1, EncryptionKey()),
        _sequence_component("crealm", 2, Realm()),
        _sequence_component("cname", 3, PrincipalName()),
        _sequence_component("transited", 4, TransitedEncoding()),
        _sequence_component("authtime", 5, KerberosTime()),
        _sequence_optional_component("starttime", 6, KerberosTime()),
        _sequence_component("endtime", 7, KerberosTime()),
        _sequence_optional_component("renew-till", 8, KerberosTime()),
        _sequence_optional_component("caddr", 9, HostAddresses()),
        _sequence_optional_component("authorization-data", 10, AuthorizationData()),
    )


class AD_IF_RELEVANT(AuthorizationData):
    pass


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def seq_set(seq, name, builder=None, *args, **kwargs):
    """Set a named component of a pyasn1 Sequence, optionally via a builder."""
    component = seq.setComponentByName(name).getComponentByName(name)
    if builder is not None:
        seq.setComponentByName(name, builder(component, *args, **kwargs))
    else:
        seq.setComponentByName(name)
    return seq.getComponentByName(name)


def seq_set_iter(seq, name, iterable):
    """Set a SequenceOf component from an iterable of values."""
    component = seq.setComponentByName(name).getComponentByName(name)
    for pos, v in enumerate(iterable):
        component.setComponentByPosition(pos, v)


def encodeFlags(flags):
    """Encode a list of flag enum values into a 32-element bit list for pyasn1 BitString."""
    final = [0] * 32
    for f in flags:
        final[int(f)] = 1
    return final
