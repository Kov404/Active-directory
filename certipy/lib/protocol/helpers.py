"""Small utility functions previously imported from impacket."""

import uuid as _uuid


def check_null_string(s: str) -> str:
    if s[-1:] != "\x00":
        return s + "\x00"
    return s


def uuid_string_to_bin(uuid_str: str) -> bytes:
    return _uuid.UUID(uuid_str).bytes_le


def uuid_uuidtup_to_bin(tup: tuple) -> bytes:
    uuid_str, version = tup
    return uuid_string_to_bin(uuid_str)


def uuid_bin_to_string(data: bytes) -> str:
    return str(_uuid.UUID(bytes_le=data))
