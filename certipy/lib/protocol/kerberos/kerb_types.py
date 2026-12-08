"""
Kerberos high-level wrapper types — drop-in replacements for impacket.krb5.types.

Provides:
  Ticket       — parse/build ASN.1 Ticket from/to pyasn1
  EncryptedData — parse/build ASN.1 EncryptedData
  KerberosError — exception with error code and message
"""

from . import asn1 as krb_asn1
from . import constants
from .types import KerberosTime, Principal

from pyasn1.codec.ber import decoder as _decoder


def _asn1_decode(data, asn1_spec):
    if isinstance(data, bytes):
        data, _ = _decoder.decode(data, asn1Spec=asn1_spec)
    elif hasattr(data, 'hasValue') and not data.hasValue():
        data, _ = _decoder.decode(bytes(data), asn1Spec=asn1_spec)
    return data


class EncryptedData:
    def __init__(self):
        self.etype = None
        self.kvno = None
        self.ciphertext = None

    def from_asn1(self, data):
        data = _asn1_decode(data, krb_asn1.EncryptedData())
        self.etype = int(data.getComponentByName("etype"))
        kvno = data.getComponentByName("kvno")
        if kvno is None or not kvno.hasValue():
            self.kvno = False
        else:
            self.kvno = int(kvno)
        self.ciphertext = bytes(data.getComponentByName("cipher"))
        return self

    def to_asn1(self, component):
        component.setComponentByName("etype", int(self.etype))
        if self.kvno:
            component.setComponentByName("kvno", self.kvno)
        component.setComponentByName("cipher", self.ciphertext)
        return component


class Ticket:
    def __init__(self):
        self.tkt_vno = None
        self.service_principal = None
        self.encrypted_part = None

    def from_asn1(self, data):
        data = _asn1_decode(data, krb_asn1.Ticket())
        self.tkt_vno = int(data.getComponentByName("tkt-vno"))
        self.service_principal = Principal()
        self.service_principal.from_asn1(data, "realm", "sname")
        self.encrypted_part = EncryptedData()
        self.encrypted_part.from_asn1(data.getComponentByName("enc-part"))
        return self

    def to_asn1(self, component):
        component.setComponentByName("tkt-vno", 5)
        component.setComponentByName("realm", self.service_principal.realm)
        krb_asn1.seq_set(component, "sname", self.service_principal.components_to_asn1)
        krb_asn1.seq_set(component, "enc-part", self.encrypted_part.to_asn1)
        return component

    def __str__(self):
        return f"<Ticket for {self.service_principal} vno {self.encrypted_part.kvno}>"


class KerberosError(Exception):
    """Kerberos protocol error with structured error code and message."""

    def __init__(self, error=None, packet=None):
        self._error_code = 0
        self._error_message = ""
        self._packet = packet

        if error is not None:
            self._error_code = int(error)
            msg = constants.ERROR_MESSAGES.get(self._error_code, ("", ""))
            self._error_message = msg[1] if isinstance(msg, tuple) else str(msg)

        if packet is not None:
            try:
                krb_error = _asn1_decode(packet, krb_asn1.KRB_ERROR())
                self._error_code = int(krb_error.getComponentByName("error-code"))
                e_text = krb_error.getComponentByName("e-text")
                if e_text is not None and e_text.hasValue():
                    self._error_message = str(e_text)
                else:
                    msg = constants.ERROR_MESSAGES.get(self._error_code, ("", ""))
                    self._error_message = msg[1] if isinstance(msg, tuple) else str(msg)
            except Exception:
                pass

        super().__init__(str(self))

    def getErrorCode(self) -> int:
        return self._error_code

    def getErrorString(self) -> str:
        return self._error_message

    def getErrorPacket(self):
        return self._packet

    def __str__(self) -> str:
        code = self._error_code
        name = ""
        msg_tuple = constants.ERROR_MESSAGES.get(code)
        if isinstance(msg_tuple, tuple):
            name = msg_tuple[0]
        return f"Kerberos error {code} ({name}): {self._error_message}"
