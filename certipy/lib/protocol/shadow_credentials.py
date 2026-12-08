"""
Shadow Credentials utility — reimplements impacket's shadow_credentials module.

Provides KeyCredential, certificate generation, and DN-with-binary helpers
for the msDS-KeyCredentialLink attribute.
"""

import base64
import binascii
import datetime
import hashlib
import struct
import uuid

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.x509 import (
    BasicConstraints,
    CertificateBuilder,
    Name,
    NameAttribute,
    NameOID,
    random_serial_number,
)


def _long_to_bytes(n):
    byte_length = (n.bit_length() + 7) // 8
    return n.to_bytes(byte_length, byteorder='big')


def createSelfSignedX509Certificate(subject, kSize=2048):
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=kSize,
    )

    subject_name = Name([
        NameAttribute(NameOID.COMMON_NAME, subject),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)

    cert = (
        CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(subject_name)
        .public_key(key.public_key())
        .serial_number(random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, SHA256())
    )

    return key, cert


def getDeviceId():
    return uuid.uuid4().bytes


def toDNWithBinary2String(binaryData, owner):
    hexdata = binascii.hexlify(binaryData).decode("utf-8")
    return "B:%d:%s:%s" % (len(binaryData) * 2, hexdata, owner)


class KeyCredential:
    @staticmethod
    def raw_public_key(public_key):
        kSize = struct.pack("<I", public_key.key_size)
        exponent = _long_to_bytes(public_key.public_key().public_numbers().e)
        exponentSize = struct.pack("<I", len(exponent))
        modulus = _long_to_bytes(public_key.public_key().public_numbers().n)
        modulusSize = struct.pack("<I", len(modulus))
        padding = struct.pack("<I", 0) * 2
        return b'RSA1' + kSize + exponentSize + modulusSize + padding + exponent + modulus

    def __init__(self, key, deviceId, currentTime):
        self.__publicKey = self.raw_public_key(key)
        self.__rawKeyMaterial = (0x3, self.__publicKey)
        self.__usage = (0x4, struct.pack("<B", 0x01))
        self.__source = (0x5, struct.pack("<B", 0x0))
        self.__deviceId = (0x6, deviceId)
        self.__customKeyInfo = (0x7, struct.pack("<BB", 0x1, 0x2))
        self.__creationTime = (0x9, struct.pack("<Q", currentTime))
        self.__version = 0x200
        self.__sha256 = base64.b64encode(hashlib.sha256(self.__publicKey).digest()).decode("utf-8")

    def __packData(self, fields):
        return b''.join(
            struct.pack("<HB", len(field[1]), field[0]) + field[1]
            for field in fields
        )

    def __getKeyIdentifier(self):
        self.__identifier = base64.b64decode(self.__sha256 + "===")
        return (0x1, self.__identifier)

    def __getKeyHash(self, binaryProperties):
        computed_hash = hashlib.sha256(binaryProperties).digest()
        return (0x2, computed_hash)

    def dumpBinary(self):
        version = struct.pack("<L", self.__version)

        binaryProperties = self.__packData([
            self.__rawKeyMaterial,
            self.__usage,
            self.__source,
            self.__deviceId,
            self.__customKeyInfo,
            self.__creationTime,
        ])

        binaryData = self.__packData([
            self.__getKeyIdentifier(),
            self.__getKeyHash(binaryProperties),
        ])

        return version + binaryData + binaryProperties
