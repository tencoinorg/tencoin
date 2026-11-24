"""
Support for `verifychain` levels 3 and 4: re-validate blocks that are already in the chain.

ReplayUTXOView is a temporary, in-memory UTXO view that answers `get_utxo` for the state BEFORE
each block of the checked range, so BlockValidator.validate_block can judge a historical block
exactly as if it had just arrived: signatures, hash locks, time locks, coinbase maturity,
conservation of value, coinbase reward, duplicate inputs, double spends.

It is built from the chain itself, not from the undo records (those do not store the lock data
of conditional outputs, and trusting them would hide exactly the kind of damage verifychain is
meant to find):

  * outputs created by blocks of the range are invisible until the replay reaches their block;
  * outputs spent by blocks of the range are looked up in the block that created them
    (searching backwards from the start of the range) when the live UTXO set no longer has them;
  * everything else comes from the live UTXO set.

After the whole range has been replayed, compare_with_live() checks that the result is exactly
what the live UTXO set holds: every output the range created and nobody spent must be there with
identical contents, and every output the range spent must be gone.
"""

from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional, Set, Tuple


MIN_CHECKLEVEL, MAX_CHECKLEVEL = 0, 4


def validate_verify_args(checklevel: Any, nblocks: Any) -> Tuple[int, int]:
    """
    Strict argument check for verifychain: checklevel must be an integer 0..4 and nblocks an integer >= 0
    (0 = the whole chain). Out-of-range values are an ERROR, never silently clamped (so `verifychain 300 0`
    is refused instead of quietly running level 4). Returns (checklevel, nblocks) as ints.
    """
    def as_int(value: Any, name: str) -> int:
        if isinstance(value, bool) or isinstance(value, float) and not float(value).is_integer():
            raise ValueError(f"{name} must be an integer")
        try:
            return int(value)
        except (TypeError, ValueError):
            raise ValueError(f"{name} must be an integer")

    level = as_int(checklevel, "checklevel")
    count = as_int(nblocks, "nblocks")
    if not MIN_CHECKLEVEL <= level <= MAX_CHECKLEVEL:
        raise ValueError(f"checklevel must be between {MIN_CHECKLEVEL} and {MAX_CHECKLEVEL} (got {level})")
    if count < 0:
        raise ValueError(f"nblocks must be 0 (the whole chain) or a positive number of blocks (got {count})")
    return level, count


@dataclass
class VerifyResult:
    """What verifychain found. `bool(result)` is `result.ok`."""
    ok: bool
    checklevel: int = 0
    checked: int = 0                  # number of blocks examined
    start_height: int = 0
    tip_height: int = 0
    error_height: Optional[int] = None
    reason: Optional[str] = None
    full_chain: bool = False          # True only when blocks 0..tip were ALL examined
    note: Optional[str] = None        # e.g. "level 4 always checks the whole chain; nblocks ignored"
    # level 3+: what the independent conditional audit (conditional_audit.py) looked at, e.g.
    # {"C4 outputs": 2, "C4 redeem": 1, "C4 refund": 1}; empty when the range holds no conditional output
    conditional: Dict[str, int] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def describe(self) -> str:
        if self.ok:
            audit = ""
            if self.conditional:
                from .conditional_audit import describe_stats
                audit = f" Conditional audit: {describe_stats(self.conditional)}."
            if self.full_chain:
                return (f"verifychain OK: level {self.checklevel}, WHOLE chain verified "
                        f"({self.checked} blocks, heights {self.start_height}-{self.tip_height})" + audit)
            return (f"verifychain OK for a PARTIAL range only: level {self.checklevel}, heights "
                    f"{self.start_height}-{self.tip_height} ({self.checked} blocks) of a chain whose "
                    f"blocks 0-{self.start_height - 1} were NOT examined; use nblocks=0 to check everything" + audit)
        where = f"block {self.error_height}" if self.error_height is not None else "chain"
        return f"verifychain FAILED at {where}: {self.reason}"


def _output_dict(tx, idx: int, height: int) -> Dict[str, Any]:
    out = tx.vout[idx]
    return {
        "value": out.value,
        "script_pubkey": bytes(out.script_pubkey).hex(),
        "height": height,
        "is_coinbase": tx.is_coinbase(),
        "condition_flag": int(getattr(out, "condition_flag", 0) or 0),
        "time_mode": getattr(out, "time_mode", None),
        "lock_time": getattr(out, "lock_time", None),
        "secret_hash": getattr(out, "secret_hash", None),
        "refund_script": getattr(out, "refund_script", None),
        "expiry_time": getattr(out, "expiry_time", None),
    }


_COMPARED = ("value", "script_pubkey", "height", "is_coinbase", "condition_flag",
             "time_mode", "lock_time", "secret_hash", "refund_script", "expiry_time")


def _norm(utxo: Dict[str, Any], key: str):
    v = utxo.get(key)
    if key == "condition_flag":
        return int(v or 0)
    if key == "is_coinbase":
        return bool(v)
    if key in ("secret_hash", "refund_script"):
        return bytes(v) if v is not None else None
    if key == "script_pubkey" and isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    return v


class ReplayUTXOView:
    """UTXO state before the block currently being replayed (see the module docstring)."""

    def __init__(self, live_utxo_set, blocks: List, first_height: int, last_height: int):
        self.live = live_utxo_set
        self.blocks = blocks
        self.first_height = first_height
        self.last_height = last_height
        self.created: Dict[Tuple[str, int], Dict[str, Any]] = {}   # created by replayed blocks, still unspent
        self.spent: Set[Tuple[str, int]] = set()                   # spent by replayed blocks
        self.spent_height: Dict[Tuple[str, int], int] = {}         # which block spent it
        self.created_height: Dict[Tuple[str, int], int] = {}       # which block created it (all created ones)
        self.range_outputs: Set[Tuple[str, int]] = set()           # every output of the range
        self.range_inputs: Set[Tuple[str, int]] = set()            # every outpoint spent by the range
        range_txids: Set[str] = set()
        self.range_txids = range_txids
        for h in range(first_height, last_height + 1):
            for tx in blocks[h].transactions:
                txid = tx.txid()
                range_txids.add(txid)
                for i in range(len(tx.vout)):
                    self.range_outputs.add((txid, i))
                if not tx.is_coinbase():
                    for txin in tx.vin:
                        self.range_inputs.add((txin.prev_txid, txin.vout))
        # Outputs the range spends that were created before it: found lazily in the chain
        self._needed_txids = {t for t, _ in self.range_inputs} - range_txids
        self._pre_range: Optional[Dict[str, Tuple[int, Any]]] = None   # txid -> (height, tx)

    def extend(self, blocks: List, new_first: int, new_last: int) -> None:
        """
        The chain grew while verifychain was running (blocks new_first..new_last were appended after the
        snapshot): make the view cover them too, exactly as if they had been in the range from the start.
        """
        self.blocks = blocks
        self.last_height = new_last
        new_inputs: Set[Tuple[str, int]] = set()
        for h in range(new_first, new_last + 1):
            for tx in blocks[h].transactions:
                txid = tx.txid()
                self.range_txids.add(txid)
                for i in range(len(tx.vout)):
                    self.range_outputs.add((txid, i))
                if not tx.is_coinbase():
                    for txin in tx.vin:
                        new_inputs.add((txin.prev_txid, txin.vout))
        self.range_inputs |= new_inputs
        fresh = {t for t, _ in new_inputs} - self.range_txids - self._needed_txids
        if fresh:
            self._needed_txids |= fresh
            self._pre_range = None          # rebuilt lazily with the new txids included

    # ------------------------------------------------------------------ lookups
    def _build_pre_range_index(self) -> Dict[str, Tuple[int, Any]]:
        """Find the creating transaction of every needed pre-range txid, newest block first."""
        found: Dict[str, Tuple[int, Any]] = {}
        todo = set(self._needed_txids)
        h = self.first_height - 1
        while todo and h >= 0:
            for tx in self.blocks[h].transactions:
                txid = tx.txid()
                if txid in todo:
                    found[txid] = (h, tx)
                    todo.discard(txid)
            h -= 1
        return found

    def _restore(self, txid: str, vout: int) -> Optional[Dict[str, Any]]:
        if self._pre_range is None:
            self._pre_range = self._build_pre_range_index()
        hit = self._pre_range.get(txid)
        if hit is None:
            return None
        height, tx = hit
        if not isinstance(vout, int) or not (0 <= vout < len(tx.vout)):
            return None
        return _output_dict(tx, vout, height)

    def get_utxo(self, txid: str, vout: int) -> Optional[Dict[str, Any]]:
        key = (txid, vout)
        if key in self.spent:
            return None
        if key in self.created:
            return dict(self.created[key])
        if key in self.range_outputs:
            return None          # created by a block the replay has not reached yet
        live = self.live.get_utxo(txid, vout)
        if live:
            return live
        if key in self.range_inputs:
            return self._restore(txid, vout)   # spent by the range: it existed before it
        return None

    # ------------------------------------------------------------------ replay
    def apply_block(self, block, height: int) -> None:
        for tx in block.transactions:
            txid = tx.txid()
            if not tx.is_coinbase():
                for txin in tx.vin:
                    key = (txin.prev_txid, txin.vout)
                    self.created.pop(key, None)
                    self.spent.add(key)
                    self.spent_height[key] = height
            for i in range(len(tx.vout)):
                self.created[(txid, i)] = _output_dict(tx, i, height)
                self.created_height[(txid, i)] = height

    def _compare_one(self, key: Tuple[str, int], expected: Dict[str, Any], height: int) -> Optional[Tuple[int, str]]:
        live = self.live.get_utxo(*key)
        if live is None:
            return height, f"UTXO set is missing output {key[0]}:{key[1]} created by this block and never spent"
        for field in _COMPARED:
            if _norm(live, field) != _norm(expected, field):
                return height, (f"UTXO set disagrees with the chain for output {key[0]}:{key[1]}: "
                                f"{field} is {_norm(live, field)!r}, the block says {_norm(expected, field)!r}")
        return None

    def compare_with_live(self, min_height: int = 0,
                          defer_missing: Optional[List[Tuple[str, int]]] = None) -> Optional[Tuple[int, str]]:
        """
        After the replay: None if the live UTXO set is what the replay produced, otherwise (block height,
        reason) for the first difference found.

        Only outputs created / spent by blocks at height >= `min_height` are looked at.

        `defer_missing`: when verifychain runs without holding the chain lock a block that arrives meanwhile
        may legitimately spend an output this replay still thinks unspent. With a list given, such
        "missing from the live set" outputs are not failures yet but are appended to it, to be settled by
        recheck_deferred() once the late blocks have been replayed under the lock. Every other kind of
        difference (wrong contents, a spent output that is still there) can never be caused by a later
        block, so it is reported immediately.
        """
        for key, expected in self.created.items():
            h = self.created_height[key]
            if h < min_height:
                continue
            if defer_missing is not None and self.live.get_utxo(*key) is None:
                defer_missing.append(key)
                continue
            bad = self._compare_one(key, expected, h)
            if bad:
                return bad
        for key in self.spent:
            if self.spent_height[key] >= min_height and self.live.get_utxo(*key) is not None:
                return self.spent_height[key], f"output {key[0]}:{key[1]} was spent by this block but is still in the UTXO set"
        return None

    def recheck_deferred(self, deferred: List[Tuple[str, int]]) -> Optional[Tuple[int, str]]:
        """Settle what compare_with_live(defer_missing=...) postponed (call with the chain locked)."""
        for key in deferred:
            expected = self.created.get(key)
            if expected is None:
                continue          # a block that arrived meanwhile spent it: legitimately gone
            bad = self._compare_one(key, expected, self.created_height[key])
            if bad:
                return bad
        return None

    def unspent_count_and_value(self) -> Tuple[int, int]:
        """What the whole UTXO set must hold after a replay of the WHOLE chain (blocks 0..tip)."""
        return len(self.created), sum(int(v["value"]) for v in self.created.values())
