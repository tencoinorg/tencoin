"""
Block storage, modelled on Bitcoin Core:

    <datadir>/blocks/
        blk00000.dat    raw blocks, each as  magic(4) + size(4) + block bytes
        rev00000.dat    undo data (the coins a block spent), one record per block:
                            magic(4) + size(4) + payload + sha256d(block hash + payload)
        blk00001.dat ...
        index/          LevelDB:  b'b'+hash -> where the block is (file, position, height, status, header)
                                  b'f'+n    -> bookkeeping of file n (blocks, bytes, heights, times)
                                  b'l'      -> number of the last file in use

Rules the node applies itself:

  * A blk file never grows past MAX_BLOCKFILE_SIZE (128 MiB = 134,217,728 bytes). When the next block would
    not fit, the file is closed (trimmed to its real size) and writing continues in the next number.
  * Files are allocated in chunks (16 MiB for blk, 1 MiB for rev) instead of growing a few bytes at a
    time, so the disk does not fragment. The bytes after the last record are therefore ZEROS: the real
    amount of data is in the index (`BlockFileInfo.size`), not in the file's length.
  * Nothing in a file is trusted just because it is there: a block is addressed through the index and is
    checked against its hash when read; undo data carries a checksum; a record written after the last
    synced index entry is recognised as an unindexed tail on the next start (see Blockchain recovery).

The store never decides what the chain is: that is chainstate + Blockchain's job. It only keeps bytes and
knows where they are.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import struct
import threading
from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple

from ..utils.constants import (
    BLOCK_FILE_PREFIX, BLOCK_FILE_SUFFIX, BLOCK_INDEX_DIR, BLOCKFILE_CHUNK_SIZE, MAX_BLOCKFILE_SIZE,
    TENCOIN_MAGIC, UNDO_FILE_PREFIX, UNDOFILE_CHUNK_SIZE,
)
from .checksum import get_varint, put_varint
from .ldb import LDBCorruption, LevelDB, WriteBatch, _fault

log = logging.getLogger("Tencoin.blockstore")

RECORD_HEADER_SIZE = 8                 # magic(4) + size(4)
HEADER_SIZE = 80                       # a serialized block header

STATUS_HAVE_DATA = 1                   # the block's bytes are in a blk file
STATUS_HAVE_UNDO = 2                   # its undo data is in a rev file
STATUS_FAILED = 4                      # known to be invalid: never connect it again
STATUS_DISCONNECTED = 8                # rolled back by the node (disconnect_tip): not part of the active chain

_KEY_BLOCK = b"b"
_KEY_FILE = b"f"
_KEY_LAST_FILE = b"l"
_KEY_REINDEX = b"R"
_KEY_STATE = b"S"
_KEY_VERSION = b"v"
INDEX_FORMAT_VERSION = 1


class StoreCorruption(Exception):
    """A block or undo record on disk does not match its index entry / checksum."""


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


@dataclass
class BlockIndexEntry:
    hash: str
    height: int
    status: int
    n_tx: int
    file: int                  # number of the blk/rev file pair (-1: none yet)
    data_pos: int              # offset of the block bytes (after the 8-byte record header); -1: none
    undo_pos: int              # offset of the undo payload in rev<file>.dat; -1: none
    header: bytes              # the 80-byte block header

    @property
    def have_data(self) -> bool:
        return bool(self.status & STATUS_HAVE_DATA) and self.data_pos >= 0

    @property
    def have_undo(self) -> bool:
        return bool(self.status & STATUS_HAVE_UNDO) and self.undo_pos >= 0

    @property
    def prev_hash(self) -> str:
        return self.header[4:36][::-1].hex()

    @property
    def timestamp(self) -> int:
        return struct.unpack_from("<I", self.header, 68)[0]

    @property
    def bits(self) -> int:
        return struct.unpack_from("<I", self.header, 72)[0]

    def encode(self) -> bytes:
        return (put_varint(INDEX_FORMAT_VERSION) + put_varint(self.height + 1) + put_varint(self.status)
                + put_varint(self.n_tx) + put_varint(self.file + 1) + put_varint(self.data_pos + 1)
                + put_varint(self.undo_pos + 1) + self.header)

    @staticmethod
    def decode(block_hash: str, raw: bytes) -> "BlockIndexEntry":
        try:
            version, p = get_varint(raw, 0)
            if version != INDEX_FORMAT_VERSION:
                raise LDBCorruption(f"block index entry has format version {version}")
            height, p = get_varint(raw, p)
            status, p = get_varint(raw, p)
            n_tx, p = get_varint(raw, p)
            file_no, p = get_varint(raw, p)
            data_pos, p = get_varint(raw, p)
            undo_pos, p = get_varint(raw, p)
        except ValueError:
            raise LDBCorruption(f"block index entry of {block_hash} is truncated")
        header = raw[p:]
        if len(header) != HEADER_SIZE:
            raise LDBCorruption(f"block index entry of {block_hash} has a {len(header)}-byte header")
        return BlockIndexEntry(block_hash, height - 1, status, n_tx, file_no - 1, data_pos - 1, undo_pos - 1, header)


@dataclass
class BlockFileInfo:
    """Bookkeeping of one blkNNNNN.dat / revNNNNN.dat pair (Bitcoin Core's CBlockFileInfo)."""
    n_blocks: int = 0
    size: int = 0              # bytes of block records written (the file itself may be longer: preallocation)
    undo_size: int = 0         # bytes of undo records written
    height_first: int = 0
    height_last: int = 0
    time_first: int = 0
    time_last: int = 0

    def encode(self) -> bytes:
        return b"".join(put_varint(v) for v in (self.n_blocks, self.size, self.undo_size, self.height_first,
                                                self.height_last, self.time_first, self.time_last))

    @staticmethod
    def decode(raw: bytes) -> "BlockFileInfo":
        vals = []
        p = 0
        try:
            for _ in range(7):
                v, p = get_varint(raw, p)
                vals.append(v)
        except ValueError:
            raise LDBCorruption("block file info is truncated")
        return BlockFileInfo(*vals)


def block_file_name(n: int) -> str:
    return f"{BLOCK_FILE_PREFIX}{n:05d}{BLOCK_FILE_SUFFIX}"


def undo_file_name(n: int) -> str:
    return f"{UNDO_FILE_PREFIX}{n:05d}{BLOCK_FILE_SUFFIX}"


def _hash_key(block_hash: str) -> bytes:
    return _KEY_BLOCK + bytes.fromhex(block_hash)


def _fsync_dir(path: str) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def scan_records(path: str, magic: bytes, max_size: int, start: int = 0) -> Iterator[Tuple[int, bytes]]:
    """
    Yield (payload_position, payload) for every complete  magic + size + payload  record of a block file
    from `start`. Zero filled space (preallocation) is skipped, a damaged stretch is resynchronised on the
    next magic number, and a record cut short at the end of the file ends the scan.
    """
    if not os.path.exists(path):
        return
    with open(path, "rb") as f:
        f.seek(0, 2)
        end = f.tell()
        pos = start
        while pos + RECORD_HEADER_SIZE <= end:
            f.seek(pos)
            head = f.read(RECORD_HEADER_SIZE)
            if head[:4] == magic:
                size = struct.unpack_from("<I", head, 4)[0]
                if 0 < size <= max_size:
                    if pos + RECORD_HEADER_SIZE + size > end:
                        return                                    # cut short by a crash
                    payload = f.read(size)
                    if len(payload) == size:
                        yield pos + RECORD_HEADER_SIZE, payload
                        pos += RECORD_HEADER_SIZE + size
                        continue
            nxt = _find_magic(f, magic, pos + 1, end)             # zeros or garbage: look for the next record
            if nxt < 0:
                return
            pos = nxt


def _find_magic(f, magic: bytes, start: int, end: int) -> int:
    window = 1 << 20
    pos = start
    while pos < end:
        f.seek(pos)
        buf = f.read(min(window + 3, end - pos))
        i = buf.find(magic)
        if i >= 0:
            return pos + i
        if len(buf) <= 3:
            return -1
        pos += len(buf) - 3
    return -1


class BlockStore:
    def __init__(self, blocks_dir, magic: int = TENCOIN_MAGIC, max_file_size: int = MAX_BLOCKFILE_SIZE,
                 chunk_size: int = BLOCKFILE_CHUNK_SIZE, undo_chunk_size: int = UNDOFILE_CHUNK_SIZE,
                 fsync: bool = True):
        if max_file_size <= 0 or chunk_size <= 0 or undo_chunk_size <= 0:
            raise ValueError("file size limits must be positive")
        self.dir = os.path.abspath(str(blocks_dir))
        self.index_dir = os.path.join(self.dir, BLOCK_INDEX_DIR)
        self.magic = int(magic)
        self.magic_bytes = struct.pack("<I", self.magic)
        self.max_file_size = int(max_file_size)
        self.chunk_size = int(chunk_size)
        self.undo_chunk_size = int(undo_chunk_size)
        self.fsync = bool(fsync)
        self._lock = threading.RLock()
        self._closed = False
        self._infos = {}
        self._blk_fh = None
        self._blk_fh_no = -1
        self._rev_fh = None
        self._rev_fh_no = -1
        os.makedirs(self.dir, exist_ok=True)
        self.index_existed = os.path.exists(os.path.join(self.index_dir, "CURRENT"))
        self.db = LevelDB(self.index_dir)                    # LDBCorruption / LDBLocked propagate
        try:
            raw = self.db.get(_KEY_VERSION)
            if raw is None:
                self.db.put(_KEY_VERSION, put_varint(INDEX_FORMAT_VERSION), sync=True)
            elif get_varint(raw, 0)[0] != INDEX_FORMAT_VERSION:
                raise LDBCorruption(f"unsupported block index format {raw!r}")
            state = self.db.get(_KEY_STATE)
            # "dirty" is written at every open and replaced by "clean" only by a proper close(): anything
            # else (a crash, a power failure, a kill) is noticed here on the next start.
            self.unclean_shutdown = state == b"dirty"
            self.db.put(_KEY_STATE, b"dirty", sync=True)
            raw = self.db.get(_KEY_LAST_FILE)
            self.last_file = get_varint(raw, 0)[0] if raw else 0
            self.recovery_notes: List[str] = list(self.db.recovery_notes)
        except BaseException:
            # a database that was opened but can not be read must not stay open (it would keep its lock, and the
            # caller wants to delete and rebuild it)
            try:
                self.db.close(sync=False)
            except Exception:
                self.db._abandon()
            raise

    # ------------------------------------------------------------------ paths
    def block_path(self, n: int) -> str:
        return os.path.join(self.dir, block_file_name(n))

    def undo_path(self, n: int) -> str:
        return os.path.join(self.dir, undo_file_name(n))

    def block_file_numbers(self) -> List[int]:
        nums = []
        pre, suf = BLOCK_FILE_PREFIX, BLOCK_FILE_SUFFIX
        for name in os.listdir(self.dir):
            if name.startswith(pre) and name.endswith(suf) and name[len(pre):-len(suf)].isdigit():
                nums.append(int(name[len(pre):-len(suf)]))
        return sorted(nums)

    # ------------------------------------------------------------------ index access
    def get_entry(self, block_hash: str) -> Optional[BlockIndexEntry]:
        raw = self.db.get(_hash_key(block_hash))
        return None if raw is None else BlockIndexEntry.decode(block_hash, raw)

    def iter_entries(self) -> Iterator[BlockIndexEntry]:
        for key, raw in self.db.iterate(prefix=_KEY_BLOCK):
            yield BlockIndexEntry.decode(key[1:].hex(), raw)

    def set_disconnected(self, block_hash: str, disconnected: bool, sync: bool = True) -> None:
        """Remember (durably) that a block was rolled back, so a restart does not bring it back."""
        with self._lock:
            entry = self.get_entry(block_hash)
            if entry is None:
                raise StoreCorruption(f"block {block_hash} is not in the block index")
            if disconnected:
                entry.status |= STATUS_DISCONNECTED
            else:
                entry.status &= ~STATUS_DISCONNECTED
            self.put_entry(entry, sync=sync)

    def put_entry(self, entry: BlockIndexEntry, sync: bool = False) -> None:
        self.db.put(_hash_key(entry.hash), entry.encode(), sync=sync)

    def remove_entry(self, block_hash: str, sync: bool = False) -> None:
        self.db.delete(_hash_key(block_hash), sync=sync)

    def file_info(self, n: int) -> BlockFileInfo:
        info = self._infos.get(n)
        if info is None:
            raw = self.db.get(_KEY_FILE + struct.pack(">I", n))
            info = BlockFileInfo.decode(raw) if raw else BlockFileInfo()
            self._infos[n] = info
        return info

    def set_file_info(self, n: int, info: BlockFileInfo, sync: bool = False) -> None:
        self._infos[n] = info
        self.db.put(_KEY_FILE + struct.pack(">I", n), info.encode(), sync=sync)

    def set_last_file(self, n: int, sync: bool = False) -> None:
        self.last_file = n
        self.db.put(_KEY_LAST_FILE, put_varint(n), sync=sync)

    # ------------------------------------------------------------------ flags
    def reindex_pending(self) -> bool:
        return self.db.get(_KEY_REINDEX) == b"1"

    def set_reindex_pending(self, value: bool) -> None:
        if value:
            self.db.put(_KEY_REINDEX, b"1", sync=True)
        else:
            self.db.delete(_KEY_REINDEX, sync=True)

    # ------------------------------------------------------------------ low-level file work
    def _handle(self, which: str, n: int):
        """The write handle of blk (`which`='blk') or rev ('rev') file n, created if needed."""
        with self._lock:
            if which == "blk":
                if self._blk_fh is not None and self._blk_fh_no == n:
                    return self._blk_fh
                if self._blk_fh is not None:
                    self._blk_fh.close()
                path = self.block_path(n)
            else:
                if self._rev_fh is not None and self._rev_fh_no == n:
                    return self._rev_fh
                if self._rev_fh is not None:
                    self._rev_fh.close()
                path = self.undo_path(n)
            created = not os.path.exists(path)
            if created:
                open(path, "ab").close()
                _fsync_dir(self.dir)
            fh = open(path, "r+b", buffering=0)
            if which == "blk":
                self._blk_fh, self._blk_fh_no = fh, n
            else:
                self._rev_fh, self._rev_fh_no = fh, n
            return fh

    def _preallocate(self, fh, needed: int, chunk: int, hard_limit: Optional[int] = None) -> None:
        """Make the file at least `needed` bytes long, growing in whole chunks (zero filled)."""
        size = os.fstat(fh.fileno()).st_size
        if needed <= size:
            return
        target = ((needed + chunk - 1) // chunk) * chunk
        if hard_limit is not None:
            target = max(needed, min(target, hard_limit))
        done = False
        if hasattr(os, "posix_fallocate"):
            try:
                os.posix_fallocate(fh.fileno(), 0, target)      # really reserves the space: ENOSPC now, not later
                done = True
            except OSError as e:
                import errno
                if e.errno in (errno.ENOSPC, errno.EDQUOT):
                    raise
        if not done:
            fh.truncate(target)

    def _write_at(self, fh, pos: int, data: bytes) -> None:
        fh.seek(pos)
        fh.write(data)

    def _sync_handles(self) -> None:
        if not self.fsync:
            return
        for fh in (self._blk_fh, self._rev_fh):
            if fh is not None and not fh.closed:
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass

    def sync(self) -> None:
        """Barrier: block bytes, undo bytes and index entries written so far are on stable storage."""
        with self._lock:
            self._sync_handles()
            if self.fsync:
                self.db.sync()

    def _finalize_file(self, n: int) -> None:
        """A file is complete: cut it to the bytes that are really in use and make that durable."""
        info = self.file_info(n)
        for path, size in ((self.block_path(n), info.size), (self.undo_path(n), info.undo_size)):
            if os.path.exists(path) and os.path.getsize(path) > size:
                with open(path, "r+b") as f:
                    f.truncate(size)
                    f.flush()
                    if self.fsync:
                        os.fsync(f.fileno())
        if self._blk_fh is not None and self._blk_fh_no == n:
            self._blk_fh.close()
            self._blk_fh = None
        if self._rev_fh is not None and self._rev_fh_no == n:
            self._rev_fh.close()
            self._rev_fh = None

    # ------------------------------------------------------------------ writing blocks
    def write_block(self, block, height: int, raw: Optional[bytes] = None) -> BlockIndexEntry:
        """Append a block to the current blk file (rolling over to the next one when it would not fit)
        and index it. Idempotent: a block that is already stored is returned as it is. `raw` is the
        block's exact serialization when the caller already has it (a reindex copies bytes verbatim)."""
        block_hash = block.hash()
        raw = raw if raw is not None else block.serialize()
        with self._lock:
            existing = self.get_entry(block_hash)
            if existing is not None and existing.have_data:
                if existing.status & STATUS_DISCONNECTED:      # connected again: back on the active chain
                    existing.status &= ~STATUS_DISCONNECTED
                    self.put_entry(existing)
                return existing
            add = len(raw) + RECORD_HEADER_SIZE
            if add > self.max_file_size:
                raise StoreCorruption(f"a block of {len(raw)} bytes does not fit a {self.max_file_size}-byte file")
            n = self.last_file
            info = self.file_info(n)
            if info.size > 0 and info.size + add > self.max_file_size:
                self._finalize_file(n)
                n += 1
                info = self.file_info(n)
                self.set_last_file(n)
            fh = self._handle("blk", n)
            self._preallocate(fh, info.size + add, self.chunk_size, hard_limit=self.max_file_size)
            pos = info.size
            _fault("before_block_write")
            self._write_at(fh, pos, self.magic_bytes + struct.pack("<I", len(raw)) + raw)
            _fault("after_block_write")
            ts = struct.unpack_from("<I", raw, 68)[0]
            if info.n_blocks == 0:
                info.height_first = info.height_last = height
                info.time_first = info.time_last = ts
            else:
                info.height_first = min(info.height_first, height)
                info.height_last = max(info.height_last, height)
                info.time_first = min(info.time_first, ts)
                info.time_last = max(info.time_last, ts)
            info.n_blocks += 1
            info.size += add
            if existing is not None:                       # a stub made by write_undo: keep what it knows
                entry = existing
                entry.height = height
                if entry.have_undo and entry.file != n:    # data and undo of a block live in the same numbered pair
                    entry.status &= ~STATUS_HAVE_UNDO
                    entry.undo_pos = -1
                entry.file = n
            else:
                entry = BlockIndexEntry(block_hash, height, 0, len(block.transactions), n, -1, -1, raw[:HEADER_SIZE])
            entry.n_tx = len(block.transactions)
            entry.data_pos = pos + RECORD_HEADER_SIZE
            entry.status |= STATUS_HAVE_DATA
            b = WriteBatch()
            b.put(_hash_key(block_hash), entry.encode())
            b.put(_KEY_FILE + struct.pack(">I", n), info.encode())
            self.db.write(b)
            return entry

    def read_raw_block(self, entry: BlockIndexEntry) -> bytes:
        if not entry.have_data:
            raise StoreCorruption(f"block {entry.hash} has no data on disk")
        path = self.block_path(entry.file)
        try:
            with open(path, "rb") as f:
                f.seek(entry.data_pos - RECORD_HEADER_SIZE)
                head = f.read(RECORD_HEADER_SIZE)
                if len(head) < RECORD_HEADER_SIZE or head[:4] != self.magic_bytes:
                    raise StoreCorruption(f"{os.path.basename(path)}: no record header at {entry.data_pos - 8}")
                size = struct.unpack_from("<I", head, 4)[0]
                if size > self.max_file_size:
                    raise StoreCorruption(f"{os.path.basename(path)}: absurd record size {size}")
                raw = f.read(size)
        except OSError as e:
            raise StoreCorruption(f"cannot read {os.path.basename(path)}: {e}")
        if len(raw) != size:
            raise StoreCorruption(f"{os.path.basename(path)}: record at {entry.data_pos} is cut short")
        return raw

    def read_block(self, block_hash_or_entry):
        from ..blockchain.block import Block
        entry = (self.get_entry(block_hash_or_entry) if isinstance(block_hash_or_entry, str)
                 else block_hash_or_entry)
        if entry is None:
            raise StoreCorruption(f"block {block_hash_or_entry} is not in the block index")
        raw = self.read_raw_block(entry)
        try:
            block, end = Block.parse(raw, 0)
        except Exception as e:
            raise StoreCorruption(f"block {entry.hash} in {block_file_name(entry.file)} does not parse: {e}")
        if end != len(raw) or block.hash() != entry.hash:
            raise StoreCorruption(f"block {entry.hash} in {block_file_name(entry.file)} does not match its index entry")
        return block

    # ------------------------------------------------------------------ undo data
    def write_undo(self, block_hash: str, height: int, header: bytes, n_tx: int, payload: bytes) -> BlockIndexEntry:
        """Append the undo record of a block to the rev file paired with the block's blk file."""
        with self._lock:
            entry = self.get_entry(block_hash)
            if entry is None:       # block bytes not stored (yet): a stub entry that remembers the undo
                entry = BlockIndexEntry(block_hash, height, 0, n_tx, -1, -1, -1, header)
            n = entry.file if entry.file >= 0 else self.last_file
            info = self.file_info(n)
            record = payload + sha256d(bytes.fromhex(block_hash) + payload)
            add = RECORD_HEADER_SIZE + len(record)
            fh = self._handle("rev", n)
            self._preallocate(fh, info.undo_size + add, self.undo_chunk_size)
            pos = info.undo_size
            _fault("before_undo_write")
            self._write_at(fh, pos, self.magic_bytes + struct.pack("<I", len(payload)) + record)
            _fault("after_undo_write")
            info.undo_size += add
            entry.file = n
            entry.undo_pos = pos + RECORD_HEADER_SIZE
            entry.status |= STATUS_HAVE_UNDO
            b = WriteBatch()
            b.put(_hash_key(block_hash), entry.encode())
            b.put(_KEY_FILE + struct.pack(">I", n), info.encode())
            self.db.write(b)
            return entry

    def read_undo(self, block_hash_or_entry) -> Optional[bytes]:
        """The undo payload of a block, or None when it has none. StoreCorruption when it is damaged."""
        entry = (self.get_entry(block_hash_or_entry) if isinstance(block_hash_or_entry, str)
                 else block_hash_or_entry)
        if entry is None or not entry.have_undo:
            return None
        path = self.undo_path(entry.file)
        try:
            with open(path, "rb") as f:
                f.seek(entry.undo_pos - RECORD_HEADER_SIZE)
                head = f.read(RECORD_HEADER_SIZE)
                if len(head) < RECORD_HEADER_SIZE or head[:4] != self.magic_bytes:
                    raise StoreCorruption(f"{os.path.basename(path)}: no undo record at {entry.undo_pos - 8}")
                size = struct.unpack_from("<I", head, 4)[0]
                if size > self.max_file_size:
                    raise StoreCorruption(f"{os.path.basename(path)}: absurd undo size {size}")
                body = f.read(size + 32)
        except OSError as e:
            raise StoreCorruption(f"cannot read {os.path.basename(path)}: {e}")
        if len(body) != size + 32:
            raise StoreCorruption(f"{os.path.basename(path)}: undo record of {entry.hash} is cut short")
        payload, checksum = body[:size], body[size:]
        if sha256d(bytes.fromhex(entry.hash) + payload) != checksum:
            raise StoreCorruption(f"{os.path.basename(path)}: undo record of {entry.hash} fails its checksum")
        return payload

    # ------------------------------------------------------------------ scanning (reindex / tail recovery)
    def scan_block_file(self, n: int, start: int = 0) -> Iterator[Tuple[int, bytes]]:
        """(payload_position, block_bytes) of every complete record of blk file n from `start`."""
        return scan_records(self.block_path(n), self.magic_bytes, self.max_file_size, start)

    def register_existing_block(self, block, height: int, n: int, payload_pos: int, raw_len: int) -> BlockIndexEntry:
        """Index a block whose bytes are already in blk file n (found by scanning): bookkeeping only."""
        with self._lock:
            block_hash = block.hash()
            info = self.file_info(n)
            ts = block.header.timestamp
            if info.n_blocks == 0:
                info.height_first = info.height_last = height
                info.time_first = info.time_last = ts
            else:
                info.height_first = min(info.height_first, height)
                info.height_last = max(info.height_last, height)
                info.time_first = min(info.time_first, ts)
                info.time_last = max(info.time_last, ts)
            info.n_blocks += 1
            info.size = max(info.size, payload_pos + raw_len)
            entry = BlockIndexEntry(block_hash, height, STATUS_HAVE_DATA, len(block.transactions), n,
                                    payload_pos, -1, block.header.serialize())
            b = WriteBatch()
            b.put(_hash_key(block_hash), entry.encode())
            b.put(_KEY_FILE + struct.pack(">I", n), info.encode())
            self.db.write(b)
            return entry

    def reset_undo(self) -> None:
        """Forget every undo record (they are regenerated when the chainstate is rebuilt): the rev files are
        deleted and each index entry / file info loses its undo position."""
        with self._lock:
            self.wipe_undo_files()
            b = WriteBatch()
            for entry in list(self.iter_entries()):
                if entry.status & STATUS_HAVE_UNDO or entry.undo_pos >= 0:
                    entry.status &= ~STATUS_HAVE_UNDO
                    entry.undo_pos = -1
                    b.put(_hash_key(entry.hash), entry.encode())
            for n in self.block_file_numbers():
                info = self.file_info(n)
                if info.undo_size:
                    info.undo_size = 0
                    self._infos[n] = info
                    b.put(_KEY_FILE + struct.pack(">I", n), info.encode())
            self.db.write(b, sync=True)

    def zero_tail(self, n: int, start: int) -> None:
        """Overwrite everything in blk file n after `start` with zeros (stale bytes of a torn write)."""
        path = self.block_path(n)
        if not os.path.exists(path):
            return
        with open(path, "r+b") as f:
            f.seek(0, 2)
            end = f.tell()
            pos = start
            while pos < end:
                f.seek(pos)
                chunk = f.read(min(1 << 20, end - pos))
                if chunk.strip(b"\x00"):
                    f.seek(pos)
                    f.write(b"\x00" * len(chunk))
                pos += len(chunk)
            f.flush()
            if self.fsync:
                os.fsync(f.fileno())

    # ------------------------------------------------------------------ maintenance
    def wipe_index(self) -> None:
        """Delete the block index (blocks/index) and start an empty one. The blk/rev files stay."""
        with self._lock:
            self.db.close(sync=False)
            shutil.rmtree(self.index_dir, ignore_errors=True)
            self._infos.clear()
            self.db = LevelDB(self.index_dir)
            self.db.put(_KEY_VERSION, put_varint(INDEX_FORMAT_VERSION), sync=True)
            self.db.put(_KEY_STATE, b"dirty", sync=True)
            self.last_file = 0

    def wipe_undo_files(self) -> None:
        with self._lock:
            if self._rev_fh is not None:
                self._rev_fh.close()
                self._rev_fh = None
            for name in os.listdir(self.dir):
                if name.startswith(UNDO_FILE_PREFIX) and name.endswith(BLOCK_FILE_SUFFIX):
                    try:
                        os.remove(os.path.join(self.dir, name))
                    except OSError:
                        pass

    def disk_usage(self) -> dict:
        blk = rev = 0
        for name in os.listdir(self.dir):
            p = os.path.join(self.dir, name)
            if not os.path.isfile(p):
                continue
            if name.startswith(BLOCK_FILE_PREFIX) and name.endswith(BLOCK_FILE_SUFFIX):
                blk += os.path.getsize(p)
            elif name.startswith(UNDO_FILE_PREFIX) and name.endswith(BLOCK_FILE_SUFFIX):
                rev += os.path.getsize(p)
        nums = self.block_file_numbers()
        infos = [self.file_info(n) for n in nums]
        blk_used = sum(i.size for i in infos)           # the bytes that really hold blocks (no preallocated zeros)
        rev_used = sum(i.undo_size for i in infos)
        return {
            "blk_bytes": blk, "rev_bytes": rev,          # size of the files on disk, preallocation included
            "blk_used_bytes": blk_used, "rev_used_bytes": rev_used,
            "block_data_bytes": blk_used,                # what getblockchaininfo reports as size_on_disk
            "index_bytes": self.db.disk_size(),
            "total_bytes": blk + rev + self.db.disk_size(), "files": len(nums),
        }

    # ------------------------------------------------------------------ shutdown
    def close(self, clean: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._sync_handles()
                for fh in (self._blk_fh, self._rev_fh):
                    if fh is not None:
                        fh.close()
                self._blk_fh = self._rev_fh = None
                if clean:
                    self.db.put(_KEY_STATE, b"clean", sync=True)
            finally:
                self.db.close()

    def abandon(self) -> None:
        """TEST HELPER: drop every handle without syncing or marking the shutdown clean (a killed process)."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for fh in (self._blk_fh, self._rev_fh):
                if fh is not None:
                    try:
                        fh.close()
                    except OSError:
                        pass
            self._blk_fh = self._rev_fh = None
            self.db._abandon()
