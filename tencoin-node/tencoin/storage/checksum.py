"""
CRC-32C (Castagnoli) and the small helpers the LevelDB on-disk format needs.

LevelDB protects every log record and every table block with a *masked* CRC-32C. The masking rotates
the CRC and adds a constant so that a CRC stored inside data that is itself CRC'd does not collapse.

The fast C implementation of the `crc32c` package is used when it is installed (pip install crc32c);
otherwise a pure-Python slice-by-8 implementation is used. Both give identical results.
"""

from __future__ import annotations

import struct

_MASK_DELTA = 0xA282EAD8
_POLY = 0x82F63B78          # reflected Castagnoli polynomial


def _build_tables():
    t0 = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ _POLY if c & 1 else c >> 1
        t0.append(c)
    tables = [t0]
    for t in range(1, 8):
        prev = tables[-1]
        tables.append([(t0[prev[i] & 0xFF] ^ (prev[i] >> 8)) for i in range(256)])
    return tables


_T = _build_tables()
_T0, _T1, _T2, _T3, _T4, _T5, _T6, _T7 = _T


def _crc32c_py(data, crc: int = 0) -> int:
    crc ^= 0xFFFFFFFF
    data = bytes(data)
    n = len(data)
    body = n - (n % 8)
    if body:
        for (q,) in struct.iter_unpack("<Q", data[:body]):
            crc ^= q & 0xFFFFFFFF
            hi = q >> 32
            crc = (_T7[crc & 0xFF] ^ _T6[(crc >> 8) & 0xFF] ^ _T5[(crc >> 16) & 0xFF] ^ _T4[crc >> 24]
                   ^ _T3[hi & 0xFF] ^ _T2[(hi >> 8) & 0xFF] ^ _T1[(hi >> 16) & 0xFF] ^ _T0[hi >> 24])
    for b in data[body:]:
        crc = _T0[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


try:                                    # optional C extension
    import crc32c as _crc32c_ext        # type: ignore

    def crc32c(data, crc: int = 0) -> int:
        return _crc32c_ext.crc32c(bytes(data) if not isinstance(data, (bytes, bytearray)) else data, crc)

    IMPLEMENTATION = "crc32c C extension"
except Exception:                       # pragma: no cover - depends on the environment
    crc32c = _crc32c_py
    IMPLEMENTATION = "pure Python"


def mask_crc(crc: int) -> int:
    return ((((crc >> 15) | (crc << 17)) & 0xFFFFFFFF) + _MASK_DELTA) & 0xFFFFFFFF


def unmask_crc(masked: int) -> int:
    rot = (masked - _MASK_DELTA) & 0xFFFFFFFF
    return ((rot >> 17) | (rot << 15)) & 0xFFFFFFFF


# --------------------------------------------------------------------------------------------------
# Varints (LEB128, as LevelDB writes them)
# --------------------------------------------------------------------------------------------------

def put_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError("varint must be non-negative")
    if n < 0x80:
        return bytes((n,))
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def get_varint(buf, pos: int):
    """-> (value, new_pos). Raises ValueError on a truncated / over-long varint."""
    result = 0
    shift = 0
    n = len(buf)
    while True:
        if pos >= n:
            raise ValueError("varint truncated")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")


# --------------------------------------------------------------------------------------------------
# Snappy (decompression only): a table block written by the real LevelDB may be snappy-compressed
# --------------------------------------------------------------------------------------------------

def snappy_decompress(buf: bytes) -> bytes:
    expected, pos = get_varint(buf, 0)
    out = bytearray()
    n = len(buf)
    while pos < n:
        tag = buf[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:                                       # literal
            length = tag >> 2
            if length < 60:
                length += 1
            else:
                nbytes = length - 59
                length = int.from_bytes(buf[pos:pos + nbytes], "little") + 1
                pos += nbytes
            if pos + length > n:
                raise ValueError("snappy literal overruns input")
            out += buf[pos:pos + length]
            pos += length
            continue
        if kind == 1:
            length = ((tag >> 2) & 7) + 4
            offset = ((tag >> 5) << 8) | buf[pos]
            pos += 1
        elif kind == 2:
            length = (tag >> 2) + 1
            offset = int.from_bytes(buf[pos:pos + 2], "little")
            pos += 2
        else:
            length = (tag >> 2) + 1
            offset = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        if offset == 0 or offset > len(out):
            raise ValueError("snappy copy offset out of range")
        start = len(out) - offset
        if offset >= length:
            out += out[start:start + length]
        else:
            for i in range(length):
                out.append(out[start + i])
    if len(out) != expected:
        raise ValueError("snappy output length mismatch")
    return bytes(out)
