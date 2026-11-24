"""
The chainstate database: every unspent output, in a LevelDB-format store (<datadir>/chainstate).

Until 1.6 the UTXO set was one SQLite file (utxo.db). Like Bitcoin Core it is now a directory of
LevelDB files (NNNNNN.ldb, NNNNNN.log, CURRENT, MANIFEST-N, LOCK), written by tencoin.storage.ldb.

Key layout (one byte of namespace, then the payload):

    b'C' + txid(32) + varint(vout)          -> the coin (see encode_coin)
    b'S' + sha256(script_pubkey) + outpoint -> b''     index: which coins pay a script
    b'R' + sha256(refund_script) + outpoint -> b''     index: C4 / C5 coins by their refund owner
    b'A' + address                          -> varint(first_seen_height)   (scanhdaccount)
    b'M' + name                             -> value   (last_applied_height, last_applied_block_hash, ...)
    b'I' + block hash(32)                   -> block info

A block is applied with ONE atomic write batch (begin() ... commit()): the coins it creates and spends,
the address-activity marks and the new best-block metadata become durable together or not at all, so the
chainstate always describes a whole number of blocks.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..storage.checksum import get_varint, put_varint
from ..storage.ldb import LevelDB, WriteBatch

_K_COIN = b"C"
_K_SCRIPT = b"S"
_K_REFUND = b"R"
_K_ADDR = b"A"
_K_META = b"M"
_K_INFO = b"I"

_HAS_TIME_MODE, _HAS_LOCK_TIME, _HAS_SECRET, _HAS_REFUND = 1, 2, 4, 8
_HAS_EXPIRY = 16  # C5 only: expiry_time. A new mask bit and a trailing field, so every coin written
                  # before C5 (bits 1..8 only) still decodes byte-for-byte as it did.


# --------------------------------------------------------------------------------------------------
# Coin serialization
# --------------------------------------------------------------------------------------------------

def _as_bytes(v) -> Optional[bytes]:
    if v is None:
        return None
    if isinstance(v, str):
        return bytes.fromhex(v)
    return bytes(v)


def encode_coin(value: int, script_pubkey: bytes, height: int = -1, is_coinbase: bool = False,
                condition_flag: int = 0, time_mode=None, lock_time=None, secret_hash=None,
                refund_script=None, expiry_time=None) -> bytes:
    """
    varint((height+1)*2 + coinbase) varint(value) varint(len) script  flag  mask  [time_mode] [lock_time]
    [len secret_hash] [len refund_script] [expiry_time]. Every field the conditional outputs (C1..C5)
    need is kept, so an undo record restores a coin exactly.
    """
    if value < 0:
        raise ValueError("an output value can not be negative")
    if height < -1:
        raise ValueError("height must be >= -1")
    spk = _as_bytes(script_pubkey) or b""
    sh = _as_bytes(secret_hash)
    rs = _as_bytes(refund_script)
    mask = 0
    tail = b""
    if time_mode is not None:
        mask |= _HAS_TIME_MODE
        tail += put_varint(int(time_mode))
    if lock_time is not None:
        mask |= _HAS_LOCK_TIME
        tail += put_varint(int(lock_time))
    if sh is not None:
        mask |= _HAS_SECRET
        tail += put_varint(len(sh)) + sh
    if rs is not None:
        mask |= _HAS_REFUND
        tail += put_varint(len(rs)) + rs
    if expiry_time is not None:
        mask |= _HAS_EXPIRY
        tail += put_varint(int(expiry_time))
    return (put_varint((height + 1) * 2 + (1 if is_coinbase else 0)) + put_varint(value)
            + put_varint(len(spk)) + spk + bytes((int(condition_flag or 0) & 0xFF, mask)) + tail)


def decode_coin(raw: bytes) -> Dict[str, Any]:
    """Inverse of encode_coin: the fields (script_pubkey as bytes). Raises ValueError when damaged."""
    code, p = get_varint(raw, 0)
    value, p = get_varint(raw, p)
    n, p = get_varint(raw, p)
    spk = bytes(raw[p:p + n])
    if len(spk) != n:
        raise ValueError("coin truncated")
    p += n
    if p + 2 > len(raw):
        raise ValueError("coin truncated")
    flag, mask = raw[p], raw[p + 1]
    p += 2
    time_mode = lock_time = secret_hash = refund_script = expiry_time = None
    if mask & _HAS_TIME_MODE:
        time_mode, p = get_varint(raw, p)
    if mask & _HAS_LOCK_TIME:
        lock_time, p = get_varint(raw, p)
    if mask & _HAS_SECRET:
        n, p = get_varint(raw, p)
        secret_hash = bytes(raw[p:p + n])
        p += n
    if mask & _HAS_REFUND:
        n, p = get_varint(raw, p)
        refund_script = bytes(raw[p:p + n])
        p += n
    if mask & _HAS_EXPIRY:
        expiry_time, p = get_varint(raw, p)
    if p != len(raw):
        raise ValueError("trailing bytes after coin")
    return {"value": value, "script_pubkey": spk, "height": (code >> 1) - 1, "is_coinbase": bool(code & 1),
            "condition_flag": flag, "time_mode": time_mode, "lock_time": lock_time,
            "secret_hash": secret_hash, "refund_script": refund_script, "expiry_time": expiry_time}


def coin_to_row(txid: str, vout: int, coin: Dict[str, Any]) -> Dict[str, Any]:
    """The dict shape the rest of the node has always received from get_utxo()."""
    return {
        "txid": txid, "vout": vout, "value": coin["value"], "script_pubkey": coin["script_pubkey"].hex(),
        "height": coin["height"], "is_coinbase": coin["is_coinbase"],
        "condition_flag": int(coin["condition_flag"] or 0), "time_mode": coin["time_mode"],
        "lock_time": coin["lock_time"], "secret_hash": coin["secret_hash"],
        "refund_script": coin["refund_script"], "expiry_time": coin.get("expiry_time"),
    }


def utxo_row_to_dict(row) -> Dict[str, Any]:
    """Kept for callers of the SQLite era: a (txid, vout, value, script, height, is_coinbase, ...) row."""
    d = {
        "txid": row[0], "vout": row[1], "value": row[2],
        "script_pubkey": row[3].hex() if isinstance(row[3], (bytes, bytearray)) else row[3],
        "height": row[4], "is_coinbase": bool(row[5]),
    }
    n = len(row)
    d["condition_flag"] = int(row[6] or 0) if n > 6 else 0
    d["time_mode"] = row[7] if n > 7 else None
    d["lock_time"] = row[8] if n > 8 else None
    d["secret_hash"] = bytes(row[9]) if n > 9 and row[9] is not None else None
    d["refund_script"] = bytes(row[10]) if n > 10 and row[10] is not None else None
    d["expiry_time"] = int(row[11]) if n > 11 and row[11] is not None else None  # C5 (monolith utxo.db)
    return d


def _txid_bytes(txid: str) -> bytes:
    raw = bytes.fromhex(txid)
    if len(raw) != 32:
        raise ValueError(f"a txid is 32 bytes (64 hex digits), got {txid!r}")
    return raw


def _coin_key(txid_raw: bytes, vout: int) -> bytes:
    return _K_COIN + txid_raw + put_varint(vout)


def _sha(script: bytes) -> bytes:
    return hashlib.sha256(script).digest()


# --------------------------------------------------------------------------------------------------
# The database
# --------------------------------------------------------------------------------------------------

class UTXODatabase:
    """Low-level operations of the UTXO set on top of a LevelDB-format store."""

    def __init__(self, db_path: str):
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._db: Optional[LevelDB] = None
        self._batch: Optional[WriteBatch] = None
        self._pending: Dict[bytes, Optional[bytes]] = {}
        self._depth = 0
        self._open()

    # ------------------------------------------------------------------ lifecycle
    def _open(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db = LevelDB(str(self.db_path))

    @property
    def engine(self) -> LevelDB:
        return self._db

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                if self._batch is not None:             # an unfinished batch is never half-written
                    self.rollback()
                self._db.close()
                self._db = None

    def sync(self) -> None:
        with self._lock:
            if self._db is not None:
                self._db.sync()

    def disk_size(self) -> int:
        return self._db.disk_size() if self._db is not None else 0

    def verify(self) -> Tuple[int, int]:
        """Checksum every block of every table; raises LDBCorruption on damage. -> (tables, entries)."""
        with self._lock:
            return self._db.verify()

    def clear_all(self) -> None:
        """Delete everything (for a rebuild): the directory is emptied and recreated."""
        with self._lock:
            self._batch = None
            self._pending = {}
            self._depth = 0
            if self._db is not None:
                self._db.close(sync=False)
                self._db = None
            shutil.rmtree(self.db_path, ignore_errors=True)
            self._open()

    def vacuum(self) -> None:
        with self._lock:
            self._db.compact()

    # ------------------------------------------------------------------ batching
    def begin(self) -> None:
        """Start collecting writes. Reads see them at once; nothing reaches the disk until commit()."""
        with self._lock:
            if self._batch is not None:
                raise RuntimeError("a UTXO batch is already open")
            self._batch = WriteBatch()
            self._pending = {}

    def commit(self, sync: bool = False) -> None:
        """Write the whole batch as one atomic, checksummed record (fsynced when sync=True)."""
        with self._lock:
            batch, self._batch, self._pending = self._batch, None, {}
            if batch is None:
                return
            self._db.write(batch, sync=sync)

    def rollback(self) -> None:
        with self._lock:
            self._batch = None
            self._pending = {}

    @property
    def in_batch(self) -> bool:
        return self._batch is not None

    @contextmanager
    def batch(self, sync: bool = False):
        self.begin()
        try:
            yield self
        except BaseException:
            self.rollback()
            raise
        else:
            self.commit(sync=sync)

    @contextmanager
    def _tx(self):
        """Every public mutator is atomic: inside begin()/commit() it joins the batch, outside it is
        one write batch of its own."""
        with self._lock:
            own = self._batch is None
            if own:
                self.begin()
            try:
                yield
            except BaseException:
                if own:
                    self.rollback()
                raise
            else:
                if own:
                    self.commit(sync=False)

    # ------------------------------------------------------------------ raw access honouring the batch
    def _get(self, key: bytes) -> Optional[bytes]:
        if self._batch is not None and key in self._pending:
            return self._pending[key]
        return self._db.get(key)

    def _put(self, key: bytes, value: bytes) -> None:
        self._batch.put(key, value)
        self._pending[key] = value

    def _del(self, key: bytes) -> None:
        self._batch.delete(key)
        self._pending[key] = None

    def _scan(self, prefix: bytes, include_value: bool = True) -> Iterator:
        """Keys under prefix in order, as the open batch would leave them."""
        if self._batch is None or not self._pending:
            yield from self._db.iterate(prefix=prefix, include_value=include_value)
            return
        merged = {k: v for k, v in self._db.iterate(prefix=prefix)}
        for k, v in self._pending.items():
            if k.startswith(prefix):
                if v is None:
                    merged.pop(k, None)
                else:
                    merged[k] = v
        for k in sorted(merged):
            yield (k, merged[k]) if include_value else k

    # ------------------------------------------------------------------ metadata
    def get_meta(self, key: str) -> Optional[str]:
        with self._lock:
            raw = self._get(_K_META + key.encode("utf-8"))
            return None if raw is None else raw.decode("utf-8")

    def set_meta(self, key: str, value: str) -> None:
        with self._tx():
            self._put(_K_META + key.encode("utf-8"), str(value).encode("utf-8"))

    # ------------------------------------------------------------------ UTXO operations
    def add_utxo(self, txid: str, vout: int, value: int, script_pubkey: bytes,
                 height: int = -1, is_coinbase: bool = False,
                 condition_flag: int = 0, time_mode=None, lock_time=None,
                 secret_hash=None, refund_script=None, expiry_time=None):
        raw_txid = _txid_bytes(txid)
        spk = _as_bytes(script_pubkey) or b""
        rs = _as_bytes(refund_script)
        coin = encode_coin(value, spk, height, is_coinbase, condition_flag, time_mode, lock_time,
                           secret_hash, rs, expiry_time)
        outpoint = raw_txid + put_varint(vout)
        key = _K_COIN + outpoint
        with self._tx():
            old = self._get(key)
            if old is not None:                         # INSERT OR REPLACE: drop the old coin's index entries
                self._unindex(outpoint, decode_coin(old))
            self._put(key, coin)
            self._put(_K_SCRIPT + _sha(spk) + outpoint, b"")
            if rs is not None:
                self._put(_K_REFUND + _sha(rs) + outpoint, b"")

    def _unindex(self, outpoint: bytes, coin: Dict[str, Any]) -> None:
        self._del(_K_SCRIPT + _sha(coin["script_pubkey"]) + outpoint)
        if coin["refund_script"] is not None:
            self._del(_K_REFUND + _sha(coin["refund_script"]) + outpoint)

    def remove_utxo(self, txid: str, vout: int) -> bool:
        try:
            raw_txid = _txid_bytes(txid)
        except ValueError:
            return False
        outpoint = raw_txid + put_varint(vout)
        key = _K_COIN + outpoint
        with self._tx():
            old = self._get(key)
            if old is None:
                return False
            self._unindex(outpoint, decode_coin(old))
            self._del(key)
            return True

    def get_utxo(self, txid: str, vout: int) -> Optional[Dict[str, Any]]:
        try:
            key = _coin_key(_txid_bytes(txid), vout)
        except ValueError:
            return None
        with self._lock:
            raw = self._get(key)
        if raw is None:
            return None
        return coin_to_row(bytes.fromhex(txid).hex(), vout, decode_coin(raw))

    def get_coin_raw(self, txid: str, vout: int) -> Optional[bytes]:
        """The stored coin bytes (what an undo record keeps), or None."""
        try:
            key = _coin_key(_txid_bytes(txid), vout)
        except ValueError:
            return None
        with self._lock:
            return self._get(key)

    def put_coin_raw(self, txid: str, vout: int, raw: bytes) -> None:
        """Restore a coin from its stored bytes (undo)."""
        c = decode_coin(raw)
        self.add_utxo(txid, vout, c["value"], c["script_pubkey"], c["height"], c["is_coinbase"],
                      c["condition_flag"], c["time_mode"], c["lock_time"], c["secret_hash"], c["refund_script"],
                      c["expiry_time"])

    def _rows_for_outpoints(self, outpoints: List[bytes]) -> List[Dict[str, Any]]:
        rows = []
        for op in outpoints:
            raw = self._get(_K_COIN + op)
            if raw is None:
                continue
            txid = op[:32].hex()
            vout, _ = get_varint(op, 32)
            rows.append(coin_to_row(txid, vout, decode_coin(raw)))
        return rows

    def get_utxos_by_address(self, address: str) -> List[Dict[str, Any]]:
        """Get all UTXOs for an address: its scriptPubKey, or (C4) its refund_script."""
        from ..utils.addresses import script_for_address, validate_address

        if not validate_address(address).get("isvalid"):
            return []
        target_script = script_for_address(address)
        if not target_script:
            return []
        return self.get_utxos_by_scripts([bytes(target_script)])

    def get_utxos_by_scripts(self, scripts: List[bytes]) -> List[Dict[str, Any]]:
        """
        All UTXOs whose scriptPubKey -- or, for a C4 output, whose refund_script -- is in `scripts`, found
        through the script indexes (one prefix scan per distinct script). An output matched through both
        of its owners is returned once. Rows are in outpoint order per script.
        """
        scripts = list(dict.fromkeys(bytes(s) for s in scripts if s))
        rows: List[Dict[str, Any]] = []
        seen = set()
        with self._lock:
            for script in scripts:
                digest = _sha(script)
                for ns, field in ((_K_SCRIPT, "script_pubkey"), (_K_REFUND, "refund_script")):
                    prefix = ns + digest
                    ops = [k[len(prefix):] for k in self._scan(prefix, include_value=False)]
                    for row in self._rows_for_outpoints(ops):
                        key = (row["txid"], row["vout"])
                        if key in seen:
                            continue
                        stored = (bytes.fromhex(row["script_pubkey"]) if field == "script_pubkey"
                                  else row["refund_script"])
                        if stored != script:                    # the hash matched but not the script: never
                            continue
                        seen.add(key)
                        rows.append(row)
        return rows

    def iter_utxos(self) -> Iterator[Dict[str, Any]]:
        """Every unspent output (a full scan; a consistent snapshot of the committed state)."""
        for key, raw in self._db.iterate(prefix=_K_COIN):
            txid = key[1:33].hex()
            vout, _ = get_varint(key, 33)
            yield coin_to_row(txid, vout, decode_coin(raw))

    def count_utxos(self) -> int:
        with self._lock:
            return sum(1 for _ in self._scan(_K_COIN, include_value=False))

    def get_total_value(self) -> int:
        with self._lock:
            return sum(decode_coin(v)["value"] for _, v in self._scan(_K_COIN))

    def coinbase_stats(self) -> Tuple[int, int]:
        with self._lock:
            count = value = 0
            for _, raw in self._scan(_K_COIN):
                c = decode_coin(raw)
                if c["is_coinbase"]:
                    count += 1
                    value += c["value"]
            return count, value

    # ------------------------------------------------------------------ scanhdaccount: address activity
    def mark_address_active(self, address: str, height: int):
        """Record that `address` has appeared in an output as of `height`. Idempotent: the FIRST height
        is kept. Once active, an address stays active whether or not its outputs are later spent."""
        self.mark_addresses_active([address], height)

    def mark_addresses_active(self, addresses: List[str], height: int):
        if not addresses:
            return
        with self._tx():
            for addr in addresses:
                key = _K_ADDR + addr.encode("utf-8")
                if self._get(key) is None:
                    self._put(key, put_varint(max(height, 0)))

    def is_address_active(self, address: str) -> bool:
        with self._lock:
            return self._get(_K_ADDR + address.encode("utf-8")) is not None

    def address_first_seen(self, address: str) -> Optional[int]:
        with self._lock:
            raw = self._get(_K_ADDR + address.encode("utf-8"))
            return None if raw is None else get_varint(raw, 0)[0]

    def forget_addresses_first_seen_at(self, addresses: List[str], height: int) -> None:
        """Rollback of a block: addresses whose activity began in that very block are unseen again."""
        with self._tx():
            for addr in addresses:
                key = _K_ADDR + addr.encode("utf-8")
                raw = self._get(key)
                if raw is not None and get_varint(raw, 0)[0] == max(height, 0):
                    self._del(key)

    # ------------------------------------------------------------------ block info (kept for compatibility)
    def record_block_info(self, block_hash: str, height: int, total_fees: int, tx_count: int, received_at: int):
        with self._tx():
            self._put(_K_INFO + bytes.fromhex(block_hash),
                      json.dumps([height, total_fees, tx_count, received_at]).encode())

    def get_block_info(self, block_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            raw = self._get(_K_INFO + bytes.fromhex(block_hash))
        if raw is None:
            return None
        h, fees, n, at = json.loads(raw.decode())
        return {"height": h, "total_fees": fees, "tx_count": n, "received_at": at}
