"""
A LevelDB-format key-value store in pure Python.

Why this exists
---------------
Tencoin Core keeps its block index (<datadir>/blocks/index) and its UTXO set (<datadir>/chainstate) in
LevelDB-style databases, exactly like Bitcoin Core. This module writes and reads the REAL LevelDB
on-disk format, so a directory produced here is a normal LevelDB directory:

    000123.ldb        sorted, immutable tables (the data)
    000124.log        write-ahead log: every write lands here first (crash safety)
    MANIFEST-000122   which tables exist, at which level, with which key ranges
    CURRENT           one line naming the live MANIFEST
    LOCK              stops a second process opening the same database
    LOG / LOG.old     human-readable recovery / compaction notes

and the real LevelDB library (plyvel, leveldb-cli, ...) can open it, and the other way round. The
engine needs no native library, which matters for a node that also runs on Windows and Android/Termux.

Crash safety
------------
* A write is one WAL record (a WriteBatch): it is checksummed, so after a crash it is either replayed
  completely or dropped completely -- never half applied.
* A memtable is turned into a table file and fsynced BEFORE the MANIFEST says the table exists; the MANIFEST
  is fsynced BEFORE the old WAL is deleted; CURRENT is replaced atomically (temp file + rename). A crash at
  any point leaves either the old or the new state, and the leftovers are removed on the next open.
* Every table block and WAL record carries a masked CRC-32C that is verified when read. A torn tail of the
  WAL/MANIFEST (the record being written when the power failed) is dropped; damage anywhere else raises
  LDBCorruption so the owner can rebuild the database from the block files instead of trusting it.

Not implemented (not needed here): snapshots, bloom filters, snappy *compression* (snappy tables written
by the real LevelDB are still READ), custom comparators and reverse-direction iterators on disk (a reverse
scan collects its range first).
"""

from __future__ import annotations

import bisect
import heapq
import itertools
import logging
import os
import struct
import threading
import time
from collections import OrderedDict
from typing import Dict, Iterator, List, Optional, Tuple

from .checksum import crc32c, get_varint, mask_crc, put_varint, snappy_decompress, unmask_crc

log = logging.getLogger("Tencoin.ldb")

# --------------------------------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------------------------------


class LDBError(Exception):
    """Any database problem."""


class LDBCorruption(LDBError):
    """A checksum, format or consistency check failed: the database must not be trusted."""


class LDBLocked(LDBError):
    """The database is already open (in this or another process)."""


class SimulatedCrash(BaseException):
    """Raised by fault-injection hooks in tests. Derives from BaseException so that `except Exception`
    handlers in the node can not swallow it (a real power failure is not catchable either)."""


# --------------------------------------------------------------------------------------------------
# Constants of the LevelDB format
# --------------------------------------------------------------------------------------------------

LOG_BLOCK_SIZE = 32768
LOG_HEADER_SIZE = 7                       # crc(4) + length(2) + type(1)
REC_ZERO, REC_FULL, REC_FIRST, REC_MIDDLE, REC_LAST = 0, 1, 2, 3, 4

TABLE_MAGIC = 0xDB4775248B80FB57
FOOTER_SIZE = 48
BLOCK_TRAILER_SIZE = 5                    # compression type (1) + masked crc (4)
BLOCK_SIZE = 4096
RESTART_INTERVAL = 16

TYPE_DELETE, TYPE_VALUE = 0, 1
MAX_TAG = (1 << 64) - 1
COMPARATOR_NAME = b"leveldb.BytewiseComparator"

NUM_LEVELS = 7
L0_COMPACTION_TRIGGER = 4
TARGET_FILE_SIZE = 2 * 1024 * 1024
DEFAULT_WRITE_BUFFER = 4 * 1024 * 1024
DEFAULT_BLOCK_CACHE_ENTRIES = 1024

_TAG_COMPARATOR, _TAG_LOG_NUMBER, _TAG_NEXT_FILE, _TAG_LAST_SEQ = 1, 2, 3, 4
_TAG_COMPACT_POINTER, _TAG_DELETED_FILE, _TAG_NEW_FILE, _TAG_PREV_LOG = 5, 6, 7, 9


def _max_bytes_for_level(level: int) -> float:
    result = 10.0 * 1048576.0              # level 1: 10 MiB, then x10 per level (as LevelDB)
    while level > 1:
        result *= 10
        level -= 1
    return result


# --------------------------------------------------------------------------------------------------
# Fault injection (tests only)
# --------------------------------------------------------------------------------------------------

FAULT_HOOK = None          # callable(name: str) -> None; may raise SimulatedCrash


def _fault(name: str) -> None:
    hook = FAULT_HOOK
    if hook is not None:
        hook(name)


# --------------------------------------------------------------------------------------------------
# Small file helpers
# --------------------------------------------------------------------------------------------------

def _fsync_dir(path: str) -> None:
    """Make a rename/create in `path` durable (POSIX; Windows has no equivalent and needs none)."""
    if os.name == "nt":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_file_atomic(path: str, data: bytes) -> None:
    """Write `data` to `path` so that a crash leaves either the old file or the complete new one."""
    tmp = path + ".dbtmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    _fsync_dir(os.path.dirname(path) or ".")


_OPEN_PATHS: Dict[str, "LevelDB"] = {}
_OPEN_PATHS_LOCK = threading.Lock()


def abandon_all() -> None:
    """TEST HELPER: drop every open database of this process without flushing (the process "dies")."""
    with _OPEN_PATHS_LOCK:
        dbs = list(_OPEN_PATHS.values())
    for db in dbs:
        try:
            db._abandon()
        except Exception:
            pass


def _acquire_os_lock(f) -> None:
    if os.name == "nt":                                      # pragma: no cover - Windows only
        import msvcrt
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release_os_lock(f) -> None:
    try:
        if os.name == "nt":                                  # pragma: no cover - Windows only
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


# --------------------------------------------------------------------------------------------------
# Write-ahead log format (also used by the MANIFEST)
# --------------------------------------------------------------------------------------------------

class _LogWriter:
    """Appends records in the LevelDB log format (32 KiB blocks, fragmented records, masked CRC)."""

    def __init__(self, path: str):
        self.path = path
        self._f = open(path, "wb", buffering=0)
        self.block_offset = 0
        self.size = 0

    def add_record(self, data: bytes) -> None:
        pos, left, begin = 0, len(data), True
        out = bytearray()
        while True:
            leftover = LOG_BLOCK_SIZE - self.block_offset
            if leftover < LOG_HEADER_SIZE:
                if leftover > 0:
                    out += b"\x00" * leftover
                    self.size += leftover
                self.block_offset = 0
            avail = LOG_BLOCK_SIZE - self.block_offset - LOG_HEADER_SIZE
            frag = left if left < avail else avail
            end = left == frag
            rtype = REC_FULL if (begin and end) else REC_FIRST if begin else REC_LAST if end else REC_MIDDLE
            payload = data[pos:pos + frag]
            crc = mask_crc(crc32c(bytes((rtype,)) + payload))
            out += struct.pack("<IHB", crc, frag, rtype) + payload
            self.block_offset += LOG_HEADER_SIZE + frag
            self.size += LOG_HEADER_SIZE + frag
            pos += frag
            left -= frag
            begin = False
            if end:
                break
        self._f.write(bytes(out))        # unbuffered: handed to the OS in one write call

    def sync(self) -> None:
        os.fsync(self._f.fileno())

    def close(self) -> None:
        try:
            self._f.close()
        except OSError:
            pass


def read_log_records(path: str) -> Tuple[List[bytes], bool]:
    """
    Read every complete record of a log file. Returns (records, torn_tail).

    A record that can not be read at the very end of the file (cut off by a crash, or a run of zeros)
    ends the read quietly and torn_tail is True. A bad record anywhere else raises LDBCorruption.
    """
    with open(path, "rb") as f:
        data = f.read()
    size = len(data)
    records: List[bytes] = []
    pending = bytearray()
    in_fragment = False
    pos = 0
    last_block = (size - 1) // LOG_BLOCK_SIZE if size else 0

    def bad(at: int, why: str):
        # Torn tail: the damage is in the last block of the file, or everything after it is zeros.
        if at // LOG_BLOCK_SIZE >= last_block or not any(data[at:]):
            return True
        raise LDBCorruption(f"{os.path.basename(path)}: {why} at offset {at}")

    while pos < size:
        block_left = LOG_BLOCK_SIZE - (pos % LOG_BLOCK_SIZE)
        if block_left < LOG_HEADER_SIZE:                   # block trailer padding
            pos += block_left
            continue
        if pos + LOG_HEADER_SIZE > size:
            bad(pos, "truncated header")
            return records, True
        crc, length, rtype = struct.unpack_from("<IHB", data, pos)
        if rtype == REC_ZERO and length == 0 and crc == 0:
            if not any(data[pos:]):                        # preallocated / zero-filled tail
                return records, True
            bad(pos, "zero record")
            return records, True
        if length > block_left - LOG_HEADER_SIZE or rtype > REC_LAST or rtype == REC_ZERO:
            bad(pos, "bad record length/type")
            return records, True
        if pos + LOG_HEADER_SIZE + length > size:
            bad(pos, "truncated record")
            return records, True
        payload = data[pos + LOG_HEADER_SIZE:pos + LOG_HEADER_SIZE + length]
        if unmask_crc(crc) != crc32c(bytes((rtype,)) + payload):
            bad(pos, "checksum mismatch")
            return records, True
        pos += LOG_HEADER_SIZE + length
        if rtype == REC_FULL:
            if in_fragment:
                raise LDBCorruption(f"{os.path.basename(path)}: FULL record inside a fragmented record")
            records.append(bytes(payload))
        elif rtype == REC_FIRST:
            if in_fragment:
                raise LDBCorruption(f"{os.path.basename(path)}: FIRST record inside a fragmented record")
            pending = bytearray(payload)
            in_fragment = True
        elif rtype == REC_MIDDLE:
            if not in_fragment:
                raise LDBCorruption(f"{os.path.basename(path)}: MIDDLE record without FIRST")
            pending += payload
        else:                                              # LAST
            if not in_fragment:
                raise LDBCorruption(f"{os.path.basename(path)}: LAST record without FIRST")
            pending += payload
            records.append(bytes(pending))
            pending = bytearray()
            in_fragment = False
    return records, in_fragment      # an unfinished fragmented record at EOF is a torn tail


# --------------------------------------------------------------------------------------------------
# WriteBatch
# --------------------------------------------------------------------------------------------------

class WriteBatch:
    """An ordered set of puts and deletes applied atomically (one WAL record)."""

    __slots__ = ("ops", "_bytes")

    def __init__(self):
        self.ops: List[Tuple[int, bytes, bytes]] = []
        self._bytes = 0

    def put(self, key: bytes, value: bytes) -> None:
        self.ops.append((TYPE_VALUE, bytes(key), bytes(value)))
        self._bytes += len(key) + len(value) + 8

    def delete(self, key: bytes) -> None:
        self.ops.append((TYPE_DELETE, bytes(key), b""))
        self._bytes += len(key) + 8

    def clear(self) -> None:
        self.ops = []
        self._bytes = 0

    def __len__(self) -> int:
        return len(self.ops)

    def encode(self, sequence: int) -> bytes:
        out = bytearray(struct.pack("<QI", sequence, len(self.ops)))
        for rtype, key, value in self.ops:
            out.append(rtype)
            out += put_varint(len(key)) + key
            if rtype == TYPE_VALUE:
                out += put_varint(len(value)) + value
        return bytes(out)

    @staticmethod
    def decode(rep: bytes) -> Tuple[int, List[Tuple[int, bytes, bytes]]]:
        if len(rep) < 12:
            raise LDBCorruption("write batch too small")
        sequence, count = struct.unpack_from("<QI", rep, 0)
        pos = 12
        ops = []
        try:
            for _ in range(count):
                rtype = rep[pos]
                pos += 1
                klen, pos = get_varint(rep, pos)
                key = rep[pos:pos + klen]
                pos += klen
                if rtype == TYPE_VALUE:
                    vlen, pos = get_varint(rep, pos)
                    value = rep[pos:pos + vlen]
                    pos += vlen
                elif rtype == TYPE_DELETE:
                    value = b""
                else:
                    raise LDBCorruption("unknown write batch entry type")
                if pos > len(rep):
                    raise LDBCorruption("write batch entry overruns the record")
                ops.append((rtype, bytes(key), bytes(value)))
        except (IndexError, ValueError):
            raise LDBCorruption("write batch is truncated")
        if pos != len(rep):
            raise LDBCorruption("trailing bytes in write batch")
        return sequence, ops


# --------------------------------------------------------------------------------------------------
# Tables (sorted string tables)
# --------------------------------------------------------------------------------------------------

def _internal_key(ukey: bytes, seq: int, rtype: int) -> bytes:
    return ukey + struct.pack("<Q", (seq << 8) | rtype)


def _split_internal(ikey: bytes) -> Tuple[bytes, int]:
    if len(ikey) < 8:
        raise LDBCorruption("internal key shorter than 8 bytes")
    return ikey[:-8], struct.unpack_from("<Q", ikey, len(ikey) - 8)[0]


class _BlockBuilder:
    def __init__(self, restart_interval: int = RESTART_INTERVAL):
        self.restart_interval = restart_interval
        self.buf = bytearray()
        self.restarts = [0]
        self.counter = 0
        self.last_key = b""
        self.entries = 0

    def add(self, key: bytes, value: bytes) -> None:
        shared = 0
        if self.counter < self.restart_interval:
            limit = min(len(self.last_key), len(key))
            while shared < limit and self.last_key[shared] == key[shared]:
                shared += 1
        else:
            self.restarts.append(len(self.buf))
            self.counter = 0
        self.buf += put_varint(shared) + put_varint(len(key) - shared) + put_varint(len(value))
        self.buf += key[shared:]
        self.buf += value
        self.last_key = key
        self.counter += 1
        self.entries += 1

    def estimate(self) -> int:
        return len(self.buf) + 4 * len(self.restarts) + 4

    def finish(self) -> bytes:
        out = bytearray(self.buf)
        for r in self.restarts:
            out += struct.pack("<I", r)
        out += struct.pack("<I", len(self.restarts))
        return bytes(out)


def _parse_block(raw: bytes, name: str = "") -> Tuple[List[bytes], List[bytes]]:
    n = len(raw)
    if n < 4:
        raise LDBCorruption(f"{name}: block too small")
    num_restarts = struct.unpack_from("<I", raw, n - 4)[0]
    restarts_off = n - 4 - 4 * num_restarts
    if restarts_off < 0:
        raise LDBCorruption(f"{name}: bad restart array")
    keys: List[bytes] = []
    vals: List[bytes] = []
    pos = 0
    last = b""
    try:
        while pos < restarts_off:
            b = raw[pos]
            if b < 0x80:
                shared = b
                pos += 1
            else:
                shared, pos = get_varint(raw, pos)
            b = raw[pos]
            if b < 0x80:
                nonshared = b
                pos += 1
            else:
                nonshared, pos = get_varint(raw, pos)
            b = raw[pos]
            if b < 0x80:
                vlen = b
                pos += 1
            else:
                vlen, pos = get_varint(raw, pos)
            if shared > len(last) or pos + nonshared + vlen > restarts_off:
                raise LDBCorruption(f"{name}: block entry overruns the block")
            key = last[:shared] + raw[pos:pos + nonshared]
            pos += nonshared
            vals.append(raw[pos:pos + vlen])
            pos += vlen
            keys.append(key)
            last = key
    except (IndexError, ValueError):
        raise LDBCorruption(f"{name}: truncated block entry")
    return keys, vals


class _FileMeta:
    __slots__ = ("number", "size", "smallest", "largest", "refs")

    def __init__(self, number: int, size: int, smallest: bytes, largest: bytes):
        self.number = number
        self.size = size
        self.smallest = smallest                 # internal keys
        self.largest = largest
        self.refs = 0

    @property
    def smallest_user(self) -> bytes:
        return self.smallest[:-8]

    @property
    def largest_user(self) -> bytes:
        return self.largest[:-8]


class _Table:
    """An open table file: footer + index are loaded once, data blocks are read (and cached) on demand."""

    def __init__(self, db: "LevelDB", meta: _FileMeta, path: str):
        self.db = db
        self.meta = meta
        self.path = path
        self.name = os.path.basename(path)
        self._f = open(path, "rb")
        self._lock = threading.Lock()
        size = os.path.getsize(path)
        if size < FOOTER_SIZE:
            raise LDBCorruption(f"{self.name}: file too short to be a table")
        if meta.size and size != meta.size:
            raise LDBCorruption(f"{self.name}: size {size} differs from the MANIFEST's {meta.size}")
        footer = self._read(size - FOOTER_SIZE, FOOTER_SIZE)
        if struct.unpack_from("<Q", footer, 40)[0] != TABLE_MAGIC:
            raise LDBCorruption(f"{self.name}: bad table magic number")
        try:
            _mo, p = get_varint(footer, 0)
            _ms, p = get_varint(footer, p)
            index_off, p = get_varint(footer, p)
            index_size, p = get_varint(footer, p)
        except ValueError:
            raise LDBCorruption(f"{self.name}: bad footer")
        ikeys, ivals = _parse_block(self._read_block(index_off, index_size), self.name)
        self.idx_ukeys: List[bytes] = []
        self.idx_handles: List[Tuple[int, int]] = []
        for k, v in zip(ikeys, ivals):
            try:
                off, q = get_varint(v, 0)
                sz, _ = get_varint(v, q)
            except ValueError:
                raise LDBCorruption(f"{self.name}: bad index entry")
            self.idx_ukeys.append(k[:-8])
            self.idx_handles.append((off, sz))

    def close(self) -> None:
        with self._lock:
            try:
                self._f.close()
            except OSError:
                pass

    def _read(self, offset: int, n: int) -> bytes:
        with self._lock:
            self._f.seek(offset)
            data = self._f.read(n)
        if len(data) != n:
            raise LDBCorruption(f"{self.name}: short read at {offset} (wanted {n}, got {len(data)})")
        return data

    def _read_block(self, offset: int, size: int) -> bytes:
        raw = self._read(offset, size + BLOCK_TRAILER_SIZE)
        ctype = raw[size]
        stored = struct.unpack_from("<I", raw, size + 1)[0]
        if unmask_crc(stored) != crc32c(raw[:size + 1]):
            raise LDBCorruption(f"{self.name}: block checksum mismatch at offset {offset}")
        body = raw[:size]
        if ctype == 0:
            return body
        if ctype == 1:
            try:
                return snappy_decompress(body)
            except ValueError as e:
                raise LDBCorruption(f"{self.name}: bad snappy block at {offset}: {e}")
        raise LDBCorruption(f"{self.name}: unknown block compression type {ctype}")

    def _data_block(self, i: int):
        off, size = self.idx_handles[i]
        cache_key = (self.meta.number, off)
        hit = self.db._cache_get(cache_key)
        if hit is not None:
            return hit
        keys, vals = _parse_block(self._read_block(off, size), self.name)
        ukeys = [k[:-8] for k in keys]
        tags = [struct.unpack_from("<Q", k, len(k) - 8)[0] for k in keys]
        block = (ukeys, tags, vals)
        self.db._cache_put(cache_key, block)
        return block

    def get(self, ukey: bytes) -> Optional[Tuple[int, bytes]]:
        """-> (tag, value) of the newest version of `ukey` stored in this table, or None."""
        i = bisect.bisect_left(self.idx_ukeys, ukey)
        if i >= len(self.idx_ukeys):
            return None
        ukeys, tags, vals = self._data_block(i)
        j = bisect.bisect_left(ukeys, ukey)
        if j < len(ukeys) and ukeys[j] == ukey:
            return tags[j], vals[j]
        return None

    def entries(self, start: Optional[bytes] = None) -> Iterator[Tuple[bytes, int, bytes]]:
        """(ukey, tag, value) in internal-key order, from the first user key >= start."""
        first = 0 if start is None else bisect.bisect_left(self.idx_ukeys, start)
        for bi in range(first, len(self.idx_handles)):
            ukeys, tags, vals = self._data_block(bi)
            j = bisect.bisect_left(ukeys, start) if (start is not None and bi == first) else 0
            for k in range(j, len(ukeys)):
                yield ukeys[k], tags[k], vals[k]


def _write_table(path: str, entries: Iterator[Tuple[bytes, int, bytes]]) -> Tuple[int, bytes, bytes, int]:
    """
    Write a table file from sorted (ukey, tag, value) entries and fsync it.
    Returns (file_size, smallest_internal_key, largest_internal_key, entry_count).
    """
    data = bytearray()
    index_entries: List[Tuple[bytes, bytes]] = []
    builder = _BlockBuilder()
    smallest = largest = None
    count = 0

    def emit(raw: bytes) -> Tuple[int, int]:
        off = len(data)
        data.extend(raw)
        trailer_crc = mask_crc(crc32c(raw + b"\x00"))
        data.extend(b"\x00" + struct.pack("<I", trailer_crc))
        return off, len(raw)

    last_ikey = b""
    for ukey, tag, value in entries:
        ikey = ukey + struct.pack("<Q", tag)
        if smallest is None:
            smallest = ikey
        largest = ikey
        builder.add(ikey, value)
        last_ikey = ikey
        count += 1
        if builder.estimate() >= BLOCK_SIZE:
            off, size = emit(builder.finish())
            index_entries.append((last_ikey, put_varint(off) + put_varint(size)))
            builder = _BlockBuilder()
    if builder.entries:
        off, size = emit(builder.finish())
        index_entries.append((last_ikey, put_varint(off) + put_varint(size)))
    if smallest is None:
        raise LDBError("refusing to write an empty table")

    meta_off, meta_size = emit(_BlockBuilder().finish())              # empty metaindex block
    ib = _BlockBuilder(restart_interval=1)
    for k, v in index_entries:
        ib.add(k, v)
    idx_off, idx_size = emit(ib.finish())
    footer = put_varint(meta_off) + put_varint(meta_size) + put_varint(idx_off) + put_varint(idx_size)
    footer += b"\x00" * (40 - len(footer)) + struct.pack("<Q", TABLE_MAGIC)
    data.extend(footer)

    with open(path, "wb") as f:
        f.write(bytes(data))
        f.flush()
        os.fsync(f.fileno())
    return len(data), smallest, largest, count


# --------------------------------------------------------------------------------------------------
# Versions and edits
# --------------------------------------------------------------------------------------------------

class _Version:
    """An immutable snapshot of which table files exist at which level. Reference counted: a file is
    deleted from disk only once no version (live iterator included) mentions it any more."""

    def __init__(self, db: "LevelDB", levels: List[List[_FileMeta]]):
        self.db = db
        self.levels = levels
        self.refs = 0
        for lvl in levels:
            for meta in lvl:
                meta.refs += 1

    def ref(self) -> None:
        self.refs += 1

    def unref(self) -> None:
        self.refs -= 1
        if self.refs == 0:
            dead = []
            for lvl in self.levels:
                for meta in lvl:
                    meta.refs -= 1
                    if meta.refs == 0:
                        dead.append(meta)
            self.db._drop_files(dead)

    def all_files(self) -> Iterator[_FileMeta]:
        for lvl in self.levels:
            yield from lvl


class _Edit:
    def __init__(self):
        self.comparator: Optional[bytes] = None
        self.log_number: Optional[int] = None
        self.prev_log_number: Optional[int] = None
        self.next_file: Optional[int] = None
        self.last_sequence: Optional[int] = None
        self.compact_pointers: List[Tuple[int, bytes]] = []
        self.deleted: List[Tuple[int, int]] = []
        self.new_files: List[Tuple[int, _FileMeta]] = []

    def encode(self) -> bytes:
        out = bytearray()
        if self.comparator is not None:
            out += put_varint(_TAG_COMPARATOR) + put_varint(len(self.comparator)) + self.comparator
        if self.log_number is not None:
            out += put_varint(_TAG_LOG_NUMBER) + put_varint(self.log_number)
        if self.prev_log_number is not None:
            out += put_varint(_TAG_PREV_LOG) + put_varint(self.prev_log_number)
        if self.next_file is not None:
            out += put_varint(_TAG_NEXT_FILE) + put_varint(self.next_file)
        if self.last_sequence is not None:
            out += put_varint(_TAG_LAST_SEQ) + put_varint(self.last_sequence)
        for lvl, key in self.compact_pointers:
            out += put_varint(_TAG_COMPACT_POINTER) + put_varint(lvl) + put_varint(len(key)) + key
        for lvl, num in self.deleted:
            out += put_varint(_TAG_DELETED_FILE) + put_varint(lvl) + put_varint(num)
        for lvl, m in self.new_files:
            out += put_varint(_TAG_NEW_FILE) + put_varint(lvl) + put_varint(m.number) + put_varint(m.size)
            out += put_varint(len(m.smallest)) + m.smallest + put_varint(len(m.largest)) + m.largest
        return bytes(out)

    @staticmethod
    def decode(rep: bytes) -> "_Edit":
        e = _Edit()
        pos = 0
        n = len(rep)

        def lenprefixed(p):
            ln, p = get_varint(rep, p)
            if p + ln > n:
                raise ValueError("overrun")
            return rep[p:p + ln], p + ln

        try:
            while pos < n:
                tag, pos = get_varint(rep, pos)
                if tag == _TAG_COMPARATOR:
                    e.comparator, pos = lenprefixed(pos)
                elif tag == _TAG_LOG_NUMBER:
                    e.log_number, pos = get_varint(rep, pos)
                elif tag == _TAG_PREV_LOG:
                    e.prev_log_number, pos = get_varint(rep, pos)
                elif tag == _TAG_NEXT_FILE:
                    e.next_file, pos = get_varint(rep, pos)
                elif tag == _TAG_LAST_SEQ:
                    e.last_sequence, pos = get_varint(rep, pos)
                elif tag == _TAG_COMPACT_POINTER:
                    lvl, pos = get_varint(rep, pos)
                    key, pos = lenprefixed(pos)
                    e.compact_pointers.append((lvl, key))
                elif tag == _TAG_DELETED_FILE:
                    lvl, pos = get_varint(rep, pos)
                    num, pos = get_varint(rep, pos)
                    e.deleted.append((lvl, num))
                elif tag == _TAG_NEW_FILE:
                    lvl, pos = get_varint(rep, pos)
                    num, pos = get_varint(rep, pos)
                    size, pos = get_varint(rep, pos)
                    small, pos = lenprefixed(pos)
                    large, pos = lenprefixed(pos)
                    e.new_files.append((lvl, _FileMeta(num, size, small, large)))
                else:
                    raise LDBCorruption(f"unknown MANIFEST tag {tag}")
        except ValueError:
            raise LDBCorruption("truncated MANIFEST record")
        return e


# --------------------------------------------------------------------------------------------------
# The database
# --------------------------------------------------------------------------------------------------

class LevelDB:
    """
    LevelDB-format store. Thread-safe (one lock). Keys and values are bytes.

        db = LevelDB(path)
        db.put(b"k", b"v");  db.get(b"k")
        b = WriteBatch(); b.put(...); b.delete(...); db.write(b, sync=True)   # atomic
        for k, v in db.iterate(prefix=b"C"): ...
        db.close()
    """

    def __init__(self, path: str, create_if_missing: bool = True,
                 write_buffer_size: int = DEFAULT_WRITE_BUFFER,
                 block_cache_entries: int = DEFAULT_BLOCK_CACHE_ENTRIES):
        self.path = os.path.abspath(path)
        self.write_buffer_size = int(write_buffer_size)
        self._cache_cap = int(block_cache_entries)
        self._cache: "OrderedDict[tuple, tuple]" = OrderedDict()
        self._cache_lock = threading.Lock()
        self._lock = threading.RLock()
        self._closed = False
        self._tables: Dict[int, _Table] = {}
        self._lockfile = None
        self._info_file = None
        self._log: Optional[_LogWriter] = None
        self._manifest: Optional[_LogWriter] = None
        self._manifest_number = 0
        self._log_number = 0
        self._next_file = 2
        self._last_seq = 0
        self._mem_keys: List[bytes] = []
        self._mem: Dict[bytes, Tuple[int, int, bytes]] = {}
        self._compact_pointer: Dict[int, bytes] = {}
        self._current: Optional[_Version] = None
        self.recovery_notes: List[str] = []

        os.makedirs(self.path, exist_ok=True)
        with _OPEN_PATHS_LOCK:
            if self.path in _OPEN_PATHS:
                raise LDBLocked(f"{self.path} is already open in this process")
            _OPEN_PATHS[self.path] = self
        try:
            self._lock_directory()
            self._open(create_if_missing)
        except BaseException:
            self._abort_open()
            raise

    # ------------------------------------------------------------------ naming
    def _p(self, name: str) -> str:
        return os.path.join(self.path, name)

    def _table_path(self, number: int) -> str:
        p = self._p(f"{number:06d}.ldb")
        if not os.path.exists(p):
            legacy = self._p(f"{number:06d}.sst")
            if os.path.exists(legacy):
                return legacy
        return p

    def _info(self, msg: str) -> None:
        line = f"{time.strftime('%Y/%m/%d-%H:%M:%S')} {msg}\n"
        self.recovery_notes.append(msg)
        f = self._info_file
        if f is not None:
            try:
                f.write(line.encode("utf-8", "replace"))
            except OSError:
                pass

    # ------------------------------------------------------------------ lock
    def _lock_directory(self) -> None:
        self._lockfile = open(self._p("LOCK"), "a+b")
        try:
            _acquire_os_lock(self._lockfile)
        except OSError:
            self._lockfile.close()
            self._lockfile = None
            raise LDBLocked(f"{self.path} is locked by another process (is another Tencoin node running?)")

    def _abort_open(self) -> None:
        """Release everything after a failed open (the exception propagates to the caller)."""
        self._closed = True
        for t in list(self._tables.values()):
            t.close()
        self._tables.clear()
        for w in (self._log, self._manifest):
            if w is not None:
                w.close()
        if self._info_file is not None:
            try:
                self._info_file.close()
            except OSError:
                pass
        if self._lockfile is not None:
            _release_os_lock(self._lockfile)
            try:
                self._lockfile.close()
            except OSError:
                pass
            self._lockfile = None
        with _OPEN_PATHS_LOCK:
            if _OPEN_PATHS.get(self.path) is self:
                del _OPEN_PATHS[self.path]

    # ------------------------------------------------------------------ open / recover
    def _open(self, create_if_missing: bool) -> None:
        try:
            if os.path.exists(self._p("LOG")):
                os.replace(self._p("LOG"), self._p("LOG.old"))
            self._info_file = open(self._p("LOG"), "ab", buffering=0)
        except OSError:
            self._info_file = None

        have_current = os.path.exists(self._p("CURRENT"))
        levels: List[List[_FileMeta]] = [[] for _ in range(NUM_LEVELS)]
        if have_current:
            levels = self._read_manifest()
        else:
            if not create_if_missing:
                raise LDBError(f"{self.path} does not exist (create_if_missing is False)")
            self._info("creating a new database")
        self._current = _Version(self, levels)
        self._current.ref()

        # replay every write-ahead log the MANIFEST does not know to be flushed
        logs = sorted(int(n[:-4]) for n in os.listdir(self.path)
                      if n.endswith(".log") and n[:-4].isdigit() and int(n[:-4]) >= self._log_number)
        replayed = 0
        for num in logs:
            self._next_file = max(self._next_file, num + 1)
            records, torn = read_log_records(self._p(f"{num:06d}.log"))
            for rec in records:
                seq, ops = WriteBatch.decode(rec)
                for i, (rtype, key, value) in enumerate(ops):
                    self._mem_put(seq + i, rtype, key, value)
                self._last_seq = max(self._last_seq, seq + len(ops) - 1)
                replayed += 1
            self._info(f"recovered log #{num}: {len(records)} write batch(es)"
                       + (", torn tail dropped" if torn else ""))

        # Like LevelDB: whatever the logs held becomes a level-0 table, then a fresh MANIFEST snapshot
        # and a fresh log start a clean epoch.
        edit = _Edit()
        if self._mem:
            meta = self._flush_memtable_to_table()
            edit.new_files.append((0, meta))
            self._mem_keys, self._mem = [], {}
            self._info(f"level-0 table #{meta.number}: {meta.size} bytes")
        new_manifest = self._new_file_number()
        new_log = self._new_file_number()
        base_levels = [list(l) for l in self._current.levels]
        for lvl, meta in edit.new_files:
            base_levels[lvl].append(meta)
        self._install_version(base_levels)
        self._write_new_manifest(new_manifest, new_log)
        self._log_number = new_log
        self._log = _LogWriter(self._p(f"{new_log:06d}.log"))
        _fsync_dir(self.path)
        self._remove_obsolete_files(keep_logs_from=new_log)
        self._log_bytes = 0
        self._maybe_compact()

    def _read_manifest(self) -> List[List[_FileMeta]]:
        try:
            with open(self._p("CURRENT"), "rb") as f:
                current = f.read()
        except OSError as e:
            raise LDBCorruption(f"cannot read CURRENT: {e}")
        if not current.endswith(b"\n") or len(current) < 10:
            raise LDBCorruption("CURRENT is malformed (does not end with a newline)")
        name = current[:-1].decode("ascii", "replace")
        if not name.startswith("MANIFEST-"):
            raise LDBCorruption(f"CURRENT names '{name}', which is not a MANIFEST")
        mpath = self._p(name)
        if not os.path.exists(mpath):
            raise LDBCorruption(f"CURRENT names {name}, which does not exist")
        try:
            self._manifest_number = int(name[9:])
        except ValueError:
            raise LDBCorruption(f"bad MANIFEST name {name}")
        records, torn = read_log_records(mpath)
        levels: List[Dict[int, _FileMeta]] = [dict() for _ in range(NUM_LEVELS)]
        have = {"comparator": False, "log": False, "next": False, "seq": False}
        for rec in records:
            e = _Edit.decode(rec)
            if e.comparator is not None:
                if e.comparator != COMPARATOR_NAME:
                    raise LDBCorruption(f"database uses comparator {e.comparator!r}, only bytewise is supported")
                have["comparator"] = True
            if e.log_number is not None:
                self._log_number = e.log_number
                have["log"] = True
            if e.next_file is not None:
                self._next_file = e.next_file
                have["next"] = True
            if e.last_sequence is not None:
                self._last_seq = e.last_sequence
                have["seq"] = True
            for lvl, key in e.compact_pointers:
                self._compact_pointer[lvl] = key
            for lvl, num in e.deleted:
                if lvl >= NUM_LEVELS:
                    raise LDBCorruption(f"MANIFEST refers to level {lvl}")
                levels[lvl].pop(num, None)         # (LevelDB itself ignores a deletion of an unknown file)
            for lvl, meta in e.new_files:
                if lvl >= NUM_LEVELS:
                    raise LDBCorruption(f"MANIFEST has a file at level {lvl}")
                levels[lvl][meta.number] = meta
                self._next_file = max(self._next_file, meta.number + 1)
        if not (have["comparator"] and have["log"] and have["next"] and have["seq"]):
            raise LDBCorruption(f"{name} is incomplete (missing comparator/log/next-file/sequence)")
        if torn:
            self._info(f"{name}: torn tail dropped")
        out: List[List[_FileMeta]] = []
        for lvl, files in enumerate(levels):
            lst = list(files.values())
            lst.sort(key=(lambda m: m.number) if lvl == 0 else (lambda m: (m.smallest_user, m.number)))
            out.append(lst)
        for lvl in out:
            for meta in lvl:
                if not (os.path.exists(self._p(f"{meta.number:06d}.ldb"))
                        or os.path.exists(self._p(f"{meta.number:06d}.sst"))):
                    raise LDBCorruption(f"table file {meta.number:06d}.ldb listed in the MANIFEST is missing")
        return out

    def _write_new_manifest(self, number: int, log_number: int) -> None:
        """Start MANIFEST-<number> with a full snapshot, fsync it, then switch CURRENT to it atomically."""
        old_manifest = self._manifest
        path = self._p(f"MANIFEST-{number:06d}")
        writer = _LogWriter(path)
        snap = _Edit()
        snap.comparator = COMPARATOR_NAME
        snap.log_number = log_number
        snap.prev_log_number = 0
        snap.next_file = self._next_file
        snap.last_sequence = self._last_seq
        for lvl, key in self._compact_pointer.items():
            snap.compact_pointers.append((lvl, key))
        for lvl, files in enumerate(self._current.levels):
            for meta in files:
                snap.new_files.append((lvl, meta))
        writer.add_record(snap.encode())
        writer.sync()
        _fault("manifest_written")
        _write_file_atomic(self._p("CURRENT"), f"MANIFEST-{number:06d}\n".encode("ascii"))
        _fault("current_switched")
        self._manifest = writer
        self._manifest_number = number
        if old_manifest is not None:
            old_manifest.close()

    def _log_and_apply(self, edit: _Edit) -> None:
        """Durably record `edit` in the MANIFEST (fsync) and install the resulting version."""
        edit.next_file = self._next_file
        edit.last_sequence = self._last_seq
        if edit.log_number is None:
            edit.log_number = self._log_number
        edit.prev_log_number = 0
        self._manifest.add_record(edit.encode())
        self._manifest.sync()
        _fault("manifest_edit_synced")
        levels = [list(l) for l in self._current.levels]
        for lvl, num in edit.deleted:
            levels[lvl] = [m for m in levels[lvl] if m.number != num]
        for lvl, meta in edit.new_files:
            levels[lvl].append(meta)
        for lvl in range(NUM_LEVELS):
            if lvl == 0:
                levels[lvl].sort(key=lambda m: m.number)
            else:
                levels[lvl].sort(key=lambda m: (m.smallest_user, m.number))
        for lvl, key in edit.compact_pointers:
            self._compact_pointer[lvl] = key
        self._install_version(levels)

    def _install_version(self, levels: List[List[_FileMeta]]) -> None:
        new = _Version(self, levels)
        new.ref()
        old = self._current
        self._current = new
        if old is not None:
            old.unref()

    def _new_file_number(self) -> int:
        n = self._next_file
        self._next_file += 1
        return n

    def _remove_obsolete_files(self, keep_logs_from: int) -> None:
        live = {m.number for m in self._current.all_files()}
        for name in os.listdir(self.path):
            full = self._p(name)
            keep = True
            if name.endswith(".log") and name[:-4].isdigit():
                keep = int(name[:-4]) >= keep_logs_from
            elif name.startswith("MANIFEST-") and name[9:].isdigit():
                keep = int(name[9:]) == self._manifest_number
            elif (name.endswith(".ldb") or name.endswith(".sst")) and name[:-4].isdigit():
                keep = int(name[:-4]) in live
            elif name.endswith(".dbtmp"):
                keep = False
            if not keep:
                try:
                    os.remove(full)
                    self._info(f"deleted obsolete file {name}")
                except OSError:
                    pass

    def _drop_files(self, metas: List[_FileMeta]) -> None:
        """Called when no version mentions these tables any more: close and delete them."""
        for meta in metas:
            t = self._tables.pop(meta.number, None)
            if t is not None:
                t.close()
            for ext in (".ldb", ".sst"):
                try:
                    os.remove(self._p(f"{meta.number:06d}{ext}"))
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            with self._cache_lock:
                for k in [k for k in self._cache if k[0] == meta.number]:
                    del self._cache[k]

    # ------------------------------------------------------------------ block cache
    def _cache_get(self, key):
        with self._cache_lock:
            v = self._cache.get(key)
            if v is not None:
                self._cache.move_to_end(key)
            return v

    def _cache_put(self, key, value) -> None:
        with self._cache_lock:
            self._cache[key] = value
            self._cache.move_to_end(key)
            while len(self._cache) > self._cache_cap:
                self._cache.popitem(last=False)

    def _table(self, meta: _FileMeta) -> _Table:
        t = self._tables.get(meta.number)
        if t is None:
            t = _Table(self, meta, self._table_path(meta.number))
            self._tables[meta.number] = t
        return t

    # ------------------------------------------------------------------ memtable
    def _mem_put(self, seq: int, rtype: int, key: bytes, value: bytes) -> None:
        if key not in self._mem:
            bisect.insort(self._mem_keys, key)
        self._mem[key] = (seq, rtype, value)

    def _flush_memtable_to_table(self) -> _FileMeta:
        number = self._new_file_number()
        path = self._p(f"{number:06d}.ldb")

        def gen():
            for k in self._mem_keys:
                seq, rtype, value = self._mem[k]
                yield k, (seq << 8) | rtype, value

        size, smallest, largest, _count = _write_table(path, gen())
        return _FileMeta(number, size, smallest, largest)

    # ------------------------------------------------------------------ public API
    @property
    def closed(self) -> bool:
        return self._closed

    def _check_open(self) -> None:
        if self._closed:
            raise LDBError("database is closed")

    def get(self, key: bytes) -> Optional[bytes]:
        key = bytes(key)
        with self._lock:
            self._check_open()
            hit = self._mem.get(key)
            if hit is not None:
                return hit[2] if hit[1] == TYPE_VALUE else None
            version = self._current
            # level 0: files may overlap, newest first
            for meta in sorted(version.levels[0], key=lambda m: m.number, reverse=True):
                if meta.smallest_user <= key <= meta.largest_user:
                    r = self._table(meta).get(key)
                    if r is not None:
                        return r[1] if (r[0] & 0xFF) == TYPE_VALUE else None
            for lvl in range(1, NUM_LEVELS):
                files = version.levels[lvl]
                if not files:
                    continue
                i = bisect.bisect_left([m.largest_user for m in files], key)
                if i < len(files) and files[i].smallest_user <= key:
                    r = self._table(files[i]).get(key)
                    if r is not None:
                        return r[1] if (r[0] & 0xFF) == TYPE_VALUE else None
            return None

    def put(self, key: bytes, value: bytes, sync: bool = False) -> None:
        b = WriteBatch()
        b.put(key, value)
        self.write(b, sync=sync)

    def delete(self, key: bytes, sync: bool = False) -> None:
        b = WriteBatch()
        b.delete(key)
        self.write(b, sync=sync)

    def write(self, batch: WriteBatch, sync: bool = False) -> None:
        if not len(batch):
            if sync:
                self.sync()
            return
        with self._lock:
            self._check_open()
            seq = self._last_seq + 1
            rec = batch.encode(seq)
            _fault("before_wal_write")
            self._log.add_record(rec)
            _fault("after_wal_write")
            if sync:
                self._log.sync()
                _fault("after_wal_sync")
            self._last_seq = seq + len(batch) - 1
            for i, (rtype, key, value) in enumerate(batch.ops):
                self._mem_put(seq + i, rtype, key, value)
            self._log_bytes += len(rec) + LOG_HEADER_SIZE
            if self._log_bytes >= self.write_buffer_size:
                self._rotate_memtable()
                self._maybe_compact()

    def sync(self) -> None:
        """fsync the write-ahead log: everything written so far survives a power failure."""
        with self._lock:
            self._check_open()
            self._log.sync()

    def _rotate_memtable(self) -> None:
        """memtable -> level-0 table, MANIFEST edit, fresh WAL (the order is what makes it crash safe)."""
        if not self._mem:
            return
        new_log_no = self._new_file_number()
        new_log = _LogWriter(self._p(f"{new_log_no:06d}.log"))
        _fault("rotate_new_log_created")
        meta = self._flush_memtable_to_table()
        _fault("rotate_table_written")
        edit = _Edit()
        edit.log_number = new_log_no
        edit.new_files.append((0, meta))
        old_log, old_no = self._log, self._log_number
        self._log_and_apply(edit)
        self._log = new_log
        self._log_number = new_log_no
        self._log_bytes = 0
        self._mem_keys, self._mem = [], {}
        old_log.close()
        try:
            os.remove(self._p(f"{old_no:06d}.log"))
        except OSError:
            pass
        self._info(f"flushed memtable to level-0 table #{meta.number} ({meta.size} bytes)")

    def flush(self) -> None:
        """Force the memtable into a table file now."""
        with self._lock:
            self._check_open()
            self._rotate_memtable()
            self._maybe_compact()

    # ------------------------------------------------------------------ iteration
    def iterate(self, prefix: Optional[bytes] = None, start: Optional[bytes] = None,
                stop: Optional[bytes] = None, include_value: bool = True, reverse: bool = False,
                limit: Optional[int] = None):
        """
        Iterate keys in ascending order (descending when reverse=True) inside [start, stop), or under
        `prefix`. Yields (key, value), or just key when include_value is False. The iterator sees the
        database as it was when iterate() was called.
        """
        with self._lock:
            self._check_open()
            lo = start
            if prefix:
                lo = prefix if lo is None or lo < prefix else lo
                hi_prefix = _prefix_end(prefix)
                stop = hi_prefix if stop is None or (hi_prefix is not None and hi_prefix < stop) else stop
            version = self._current
            version.ref()
            mem_items = self._memtable_range(lo, stop)
            sources = [iter(mem_items)]
            for meta in sorted(version.levels[0], key=lambda m: m.number, reverse=True):
                if (stop is None or meta.smallest_user < stop) and (lo is None or meta.largest_user >= lo):
                    sources.append(self._table(meta).entries(lo))
            for lvl in range(1, NUM_LEVELS):
                files = [m for m in version.levels[lvl]
                         if (stop is None or m.smallest_user < stop) and (lo is None or m.largest_user >= lo)]
                if files:
                    sources.append(itertools.chain.from_iterable(self._table(m).entries(lo) for m in files))
        gen = self._merged(sources, lo, stop, version, include_value, limit if not reverse else None)
        if reverse:
            items = list(gen)
            items.reverse()
            if limit is not None:
                items = items[:limit]
            return iter(items)
        return gen

    def _memtable_range(self, lo, stop) -> List[Tuple[bytes, int, bytes]]:
        keys = self._mem_keys
        i = 0 if lo is None else bisect.bisect_left(keys, lo)
        j = len(keys) if stop is None else bisect.bisect_left(keys, stop)
        out = []
        for k in keys[i:j]:
            seq, rtype, value = self._mem[k]
            out.append((k, (seq << 8) | rtype, value))
        return out

    def _merged(self, sources, lo, stop, version, include_value, limit):
        try:
            last = None
            n = 0
            for ukey, tag, value in heapq.merge(*sources, key=lambda e: (e[0], MAX_TAG - e[1])):
                if stop is not None and ukey >= stop:
                    return
                if ukey == last:
                    continue                           # an older version of a key already seen
                last = ukey
                if (tag & 0xFF) != TYPE_VALUE:
                    continue                           # deleted
                if lo is not None and ukey < lo:
                    continue
                yield (ukey, value) if include_value else ukey
                n += 1
                if limit is not None and n >= limit:
                    return
        finally:
            with self._lock:
                version.unref()

    def count_keys(self, prefix: Optional[bytes] = None) -> int:
        return sum(1 for _ in self.iterate(prefix=prefix, include_value=False))

    # ------------------------------------------------------------------ compaction
    def _pick_compaction(self):
        v = self._current
        best, best_score = None, 0.99
        score = len(v.levels[0]) / float(L0_COMPACTION_TRIGGER)
        if score >= 1:
            best, best_score = 0, score
        for lvl in range(1, NUM_LEVELS - 1):
            s = sum(m.size for m in v.levels[lvl]) / _max_bytes_for_level(lvl)
            if s > best_score:
                best, best_score = lvl, s
        if best is None:
            return None
        if best == 0:
            inputs0 = list(v.levels[0])
        else:
            files = v.levels[best]
            ptr = self._compact_pointer.get(best)
            chosen = None
            if ptr is not None:
                for m in files:
                    if m.largest > ptr and m.largest_user > ptr[:-8]:
                        chosen = m
                        break
            inputs0 = [chosen or files[0]]
        return best, inputs0

    def _maybe_compact(self) -> None:
        for _ in range(64):
            pick = self._pick_compaction()
            if pick is None:
                return
            self._compact(*pick)

    def _compact(self, level: int, inputs0: List[_FileMeta]) -> None:
        v = self._current
        lo = min(m.smallest_user for m in inputs0)
        hi = max(m.largest_user for m in inputs0)
        inputs1 = [m for m in v.levels[level + 1] if not (m.largest_user < lo or m.smallest_user > hi)]
        out_level = level + 1
        edit = _Edit()
        for m in inputs0:
            edit.deleted.append((level, m.number))
        for m in inputs1:
            edit.deleted.append((out_level, m.number))
        edit.compact_pointers.append((level, max(m.largest for m in inputs0)))

        if len(inputs0) == 1 and not inputs1:                   # trivial move: just re-level the file
            edit.new_files.append((out_level, inputs0[0]))
            self._log_and_apply(edit)
            self._info(f"moved table #{inputs0[0].number} to level {out_level}")
            return

        sources = []
        for m in inputs0 + inputs1:
            sources.append(self._table(m).entries(None))
        merged = heapq.merge(*sources, key=lambda e: (e[0], MAX_TAG - e[1]))

        def base_level_for(ukey: bytes) -> bool:
            for lvl in range(out_level + 1, NUM_LEVELS):
                for m in v.levels[lvl]:
                    if m.smallest_user <= ukey <= m.largest_user:
                        return False
            return True

        outputs: List[_FileMeta] = []
        pending: List[Tuple[bytes, int, bytes]] = []
        pending_bytes = 0
        last = None

        def finish_output():
            nonlocal pending, pending_bytes
            if not pending:
                return
            number = self._new_file_number()
            size, small, large, _ = _write_table(self._p(f"{number:06d}.ldb"), iter(pending))
            outputs.append(_FileMeta(number, size, small, large))
            pending = []
            pending_bytes = 0

        for ukey, tag, value in merged:
            if ukey == last:
                continue
            last = ukey
            if (tag & 0xFF) == TYPE_DELETE and base_level_for(ukey):
                continue                                        # nothing below can resurrect the key
            pending.append((ukey, tag, value))
            pending_bytes += len(ukey) + len(value) + 16
            if pending_bytes >= TARGET_FILE_SIZE:
                finish_output()
        finish_output()
        _fault("compaction_outputs_written")
        for meta in outputs:
            edit.new_files.append((out_level, meta))
        self._log_and_apply(edit)
        self._info(f"compacted {len(inputs0)}+{len(inputs1)} table(s) at level {level} into "
                   f"{len(outputs)} table(s) at level {out_level}")

    def compact(self) -> None:
        """Full compaction (what `vacuum` means here): every level above the deepest used one is merged
        down into it, dropping overwritten values and deleted keys for good."""
        with self._lock:
            self._check_open()
            self._rotate_memtable()
            deepest = max([lvl for lvl, files in enumerate(self._current.levels) if files] + [1])
            deepest = min(deepest, NUM_LEVELS - 1)
            for lvl in range(0, deepest):
                while self._current.levels[lvl]:
                    files = self._current.levels[lvl]
                    self._compact(lvl, list(files) if lvl == 0 else [files[0]])

    # ------------------------------------------------------------------ integrity / info
    def verify(self) -> Tuple[int, int]:
        """
        Read every block of every table (checksums are verified on the way) and check key order and
        file sizes. Returns (tables, entries). Raises LDBCorruption at the first problem.
        """
        with self._lock:
            self._check_open()
            version = self._current
            tables = entries = 0
            for lvl, files in enumerate(version.levels):
                prev_largest = None
                for meta in files:
                    t = self._table(meta)
                    tables += 1
                    last = None
                    for ukey, tag, _value in t.entries(None):
                        key = (ukey, MAX_TAG - tag)
                        if last is not None and key < last:
                            raise LDBCorruption(f"{t.name}: keys out of order")
                        last = key
                        entries += 1
                    if last is None:
                        raise LDBCorruption(f"{t.name}: table is empty")
                    if lvl > 0 and prev_largest is not None and meta.smallest_user <= prev_largest:
                        raise LDBCorruption(f"level {lvl}: tables overlap")
                    prev_largest = meta.largest_user
            return tables, entries

    def disk_size(self) -> int:
        total = 0
        try:
            for name in os.listdir(self.path):
                try:
                    total += os.path.getsize(self._p(name))
                except OSError:
                    pass
        except OSError:
            pass
        return total

    def level_summary(self) -> List[int]:
        with self._lock:
            return [len(l) for l in self._current.levels]

    # ------------------------------------------------------------------ shutdown
    def close(self, sync: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                if sync and self._log is not None:
                    self._log.sync()
                    if self._manifest is not None:
                        self._manifest.sync()
            except OSError:
                pass
            for t in list(self._tables.values()):
                t.close()
            self._tables.clear()
            for w in (self._log, self._manifest):
                if w is not None:
                    w.close()
            self._info("closed")
            if self._info_file is not None:
                try:
                    self._info_file.close()
                except OSError:
                    pass
            if self._lockfile is not None:
                _release_os_lock(self._lockfile)
                try:
                    self._lockfile.close()
                except OSError:
                    pass
                self._lockfile = None
            with _OPEN_PATHS_LOCK:
                if _OPEN_PATHS.get(self.path) is self:
                    del _OPEN_PATHS[self.path]

    def _abandon(self) -> None:
        """TEST HELPER: behave like a process that was killed -- file handles vanish, nothing is flushed
        or synced beyond what already reached the OS, the lock is released."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for t in list(self._tables.values()):
                t.close()
            self._tables.clear()
            for w in (self._log, self._manifest):
                if w is not None:
                    w.close()
            if self._info_file is not None:
                try:
                    self._info_file.close()
                except OSError:
                    pass
            if self._lockfile is not None:
                _release_os_lock(self._lockfile)
                self._lockfile.close()
                self._lockfile = None
            with _OPEN_PATHS_LOCK:
                if _OPEN_PATHS.get(self.path) is self:
                    del _OPEN_PATHS[self.path]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _prefix_end(prefix: bytes) -> Optional[bytes]:
    """The smallest key greater than every key starting with `prefix` (None when there is none)."""
    p = bytearray(prefix)
    while p:
        if p[-1] != 0xFF:
            p[-1] += 1
            return bytes(p)
        p.pop()
    return None
