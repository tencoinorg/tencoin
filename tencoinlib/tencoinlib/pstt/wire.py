"""Low-level BIP-174 serialization: compact-size integers and key-value maps."""

import struct
from typing import List, Tuple

from .errors import PSTTFormatError


def write_compact(n: int) -> bytes:
    if n < 0:
        raise ValueError("compact size cannot be negative")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


class Reader:
    """Bounds-checked sequential reader."""

    def __init__(self, data: bytes, pos: int = 0):
        self.data = bytes(data)
        self.pos = pos

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def eof(self) -> bool:
        return self.pos >= len(self.data)

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise PSTTFormatError("unexpected end of data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def read_compact(self) -> int:
        """Canonical (shortest-form) compact size, as BIP-174 requires."""
        first = self.read(1)[0]
        if first < 0xFD:
            return first
        if first == 0xFD:
            value, minimum = struct.unpack("<H", self.read(2))[0], 0xFD
        elif first == 0xFE:
            value, minimum = struct.unpack("<I", self.read(4))[0], 0x10000
        else:
            value, minimum = struct.unpack("<Q", self.read(8))[0], 0x100000000
        if value < minimum:
            raise PSTTFormatError("non-canonical compact size")
        return value


def make_key(key_type: int, key_data: bytes = b"") -> bytes:
    """Key bytes = compact(type) + key data."""
    return write_compact(key_type) + bytes(key_data)


def split_key(key: bytes) -> Tuple[int, bytes]:
    """Key bytes -> (type, key data)."""
    r = Reader(key)
    t = r.read_compact()
    return t, key[r.pos:]


def make_proprietary_key(prefix: bytes, subtype: int, key_data: bytes = b"") -> bytes:
    return make_key(0xFC, write_compact(len(prefix)) + prefix + write_compact(subtype) + key_data)


def split_proprietary(key_data: bytes) -> Tuple[bytes, int, bytes]:
    r = Reader(key_data)
    ln = r.read_compact()
    prefix = r.read(ln)
    subtype = r.read_compact()
    return prefix, subtype, key_data[r.pos:]


def ser_pair(key: bytes, value: bytes) -> bytes:
    return write_compact(len(key)) + key + write_compact(len(value)) + value


def write_map(pairs: List[Tuple[bytes, bytes]]) -> bytes:
    """Serialize key-value pairs sorted by key bytes (deterministic), then the 0x00 separator."""
    out = b"".join(ser_pair(k, v) for k, v in sorted(pairs, key=lambda kv: kv[0]))
    return out + b"\x00"


def read_map(reader: Reader) -> List[Tuple[bytes, bytes]]:
    """Read pairs up to the 0x00 separator. Duplicate keys are rejected."""
    pairs: List[Tuple[bytes, bytes]] = []
    seen = set()
    while True:
        key_len = reader.read_compact()
        if key_len == 0:
            return pairs
        key = reader.read(key_len)
        value = reader.read(reader.read_compact())
        if key in seen:
            raise PSTTFormatError(f"duplicate key {key.hex()} in map")
        seen.add(key)
        pairs.append((key, value))
