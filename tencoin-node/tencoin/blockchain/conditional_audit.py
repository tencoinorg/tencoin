"""
verifychain: an INDEPENDENT audit of every conditional output (C1..C5) and every spend of one.

BlockValidator.validate_block already judges a replayed block with the consensus code. This module is a
second, separately written opinion on the same block, so a mistake in one of the two can not hide a bad
spend: it re-derives, from the raw transactions and the replayed UTXO view only,

  * every OUTPUT of the block: a known flag, a usable clock (time_mode), a 32-byte secret_hash where there is
    one, a refund script where there is one, C5 lock <= expiry, and that the output survives a
    serialize -> parse round trip with every field intact (a lock that changes on the wire is a lock nobody
    agreed to);
  * every conditional INPUT, with its own comparisons written out in plain integers (no shared helper):

        C1  time lock           height / block timestamp  >=  lock_time          (never earlier)
        C2  hash lock           the item at the preimage position hashes to secret_hash, 1..64 bytes
        C3  time + hash lock    both of the above
        C4  refund lock         REDEEM  (a matching preimage)    needs  current <= expiry
                                REFUND  (no matching preimage)   needs  current >  expiry
        C5  full lock           nothing before lock_time;
                                REDEEM  lock <= current <= expiry;   REFUND  current > expiry

    `current` is the height of the block holding the spend (time_mode 0x01) or that block's header
    timestamp (0x02). For C4 / C5 it also re-runs the signature check against the owner of the path IT
    decided on (redeem owner = script_pubkey, with a preimage; refund owner = refund_script, none), so a
    refund signed by the redeem owner, or a redeem signed by the refund owner, is found even if the
    consensus code took the wrong script.

It returns counters too, so a clean verifychain can say what it actually looked at.
"""

import hashlib
from typing import Any, Dict, List, Optional, Tuple

from ..transaction.script import verify_input_signature
from ..transaction.serialization import parse_tx_from_bytes
from ..utils.constants import (
    COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL, HASHLOCK_MIN_PREIMAGE_SIZE, HASHLOCK_MAX_PREIMAGE_SIZE,
    TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
)
from .replay import _output_dict
from .validation import _extract_c4_redeem_candidate, _find_hashlock_preimage

_NAMES = {
    COND_FLAG_TIMELOCK: "C1", COND_FLAG_HASHLOCK: "C2", COND_FLAG_TIMELOCK_HASHLOCK: "C3",
    COND_FLAG_HASHLOCK_EXPIRY: "C4", COND_FLAG_FULL: "C5",
}
_FIELDS = ("value", "script_pubkey", "condition_flag", "time_mode", "lock_time", "secret_hash",
           "refund_script", "expiry_time")


def new_stats() -> Dict[str, int]:
    return {}


def _bump(stats: Dict[str, int], key: str) -> None:
    stats[key] = stats.get(key, 0) + 1


def describe_stats(stats: Dict[str, int]) -> str:
    """'C1 spends 2, C4 redeem 1, C4 refund 1, ...' (empty when nothing conditional was seen)."""
    if not stats:
        return ""
    order = sorted(stats, key=lambda k: (k.split()[0], k))
    return ", ".join(f"{k} {stats[k]}" for k in order)


def _bytes(v) -> bytes:
    if v is None:
        return b""
    if isinstance(v, str):
        try:
            return bytes.fromhex(v)
        except ValueError:
            return b""
    return bytes(v)


def _same(a, b) -> bool:
    if isinstance(a, (bytes, bytearray)) or isinstance(b, (bytes, bytearray)):
        return _bytes(a) == _bytes(b)
    return a == b


# --------------------------------------------------------------------------------------------- outputs
def _audit_output(txid: str, idx: int, out) -> Optional[str]:
    flag = int(getattr(out, "condition_flag", 0) or 0)
    if flag == 0 or flag < 0xC0:
        return None
    where = f"output {txid}:{idx}"
    name = _NAMES.get(flag)
    if name is None:
        return f"{where} has the unknown conditional flag 0x{flag:02x}"
    mode = getattr(out, "time_mode", None)
    lock = getattr(out, "lock_time", None)
    expiry = getattr(out, "expiry_time", None)
    sh = _bytes(getattr(out, "secret_hash", None))
    refund = _bytes(getattr(out, "refund_script", None))
    if flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL):
        if mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
            return f"{where} ({name}) has an unusable time_mode {mode!r}"
        if lock is None:
            return f"{where} ({name}) has no lock / expiry time"
    if flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL):
        if len(sh) != 32:
            return f"{where} ({name}) has a secret_hash of {len(sh)} bytes (must be 32)"
    if flag in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL) and not refund:
        return f"{where} ({name}) has no refund script"
    if flag == COND_FLAG_FULL:
        if expiry is None:
            return f"{where} (C5) has no expiry_time"
        if lock > expiry:
            return f"{where} (C5) has lock_time {lock} after expiry_time {expiry} (empty redeem window)"
    return None


def _audit_round_trip(tx) -> Optional[str]:
    """Every conditional output must read back from the wire exactly as the block holds it."""
    if not any(int(getattr(o, "condition_flag", 0) or 0) >= 0xC0 for o in tx.vout):
        return None
    try:
        again, _ = parse_tx_from_bytes(tx.serialize(), 0)
    except Exception as e:
        return f"transaction {tx.txid()} does not survive serialize/parse ({type(e).__name__}: {e})"
    if len(again.vout) != len(tx.vout):
        return f"transaction {tx.txid()} changes its output count on the wire"
    for i, (a, b) in enumerate(zip(tx.vout, again.vout)):
        for f in _FIELDS:
            if not _same(getattr(a, f, None), getattr(b, f, None)):
                return (f"output {tx.txid()}:{i} changes {f} on the wire "
                        f"({getattr(a, f, None)!r} -> {getattr(b, f, None)!r})")
    return None


# --------------------------------------------------------------------------------------------- inputs
def _clock(mode, height: int, block_time: int) -> int:
    return height if mode == TIMELOCK_MODE_HEIGHT else block_time


def _preimage_matches(tx, idx: int, utxo: dict, sh: bytes) -> Tuple[bool, str]:
    """C2 / C3: the preimage at the documented position exists, has a legal size and hashes to secret_hash."""
    pre, err = _find_hashlock_preimage(tx, idx, utxo)
    if err or pre is None:
        return False, err or "no preimage"
    if not HASHLOCK_MIN_PREIMAGE_SIZE <= len(pre) <= HASHLOCK_MAX_PREIMAGE_SIZE:
        return False, f"preimage of {len(pre)} bytes is outside {HASHLOCK_MIN_PREIMAGE_SIZE}..{HASHLOCK_MAX_PREIMAGE_SIZE}"
    if hashlib.sha256(pre).digest() != sh:
        return False, "SHA-256(preimage) is not the secret_hash"
    return True, ""


def _audit_input(tx, idx: int, utxo: dict, height: int, block_time: int, stats: Dict[str, int]) -> Optional[str]:
    flag = int(utxo.get("condition_flag") or 0)
    if flag < 0xC0:
        return None
    name = _NAMES.get(flag)
    ref = f"input {idx} of {tx.txid()} (spends {tx.vin[idx].prev_txid}:{tx.vin[idx].vout})"
    if name is None:
        return f"{ref} spends an output with the unknown conditional flag 0x{flag:02x}"
    mode = utxo.get("time_mode")
    lock = utxo.get("lock_time")
    expiry_c5 = utxo.get("expiry_time")
    sh = _bytes(utxo.get("secret_hash"))
    unit = "height" if mode == TIMELOCK_MODE_HEIGHT else "timestamp"

    if flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        if mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP) or lock is None:
            return f"{ref}: {name} output has no usable time lock"
        now = _clock(mode, height, block_time)
        if now < lock:
            return f"{ref}: {name} spent too early ({unit} {now} < lock_time {lock})"
    if flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        if len(sh) != 32:
            return f"{ref}: {name} output has no usable secret_hash"
        ok, why = _preimage_matches(tx, idx, utxo, sh)
        if not ok:
            return f"{ref}: {name} hash lock not opened ({why})"
        ok, why = verify_input_signature(tx, idx, utxo)
        if not ok:
            return f"{ref}: {name} signature: {why}"
        _bump(stats, f"{name} spends")
        return None
    if flag == COND_FLAG_TIMELOCK:
        ok, why = verify_input_signature(tx, idx, utxo)
        if not ok:
            return f"{ref}: {name} signature: {why}"
        _bump(stats, f"{name} spends")
        return None

    # ---- C4 / C5: two owners, two paths ------------------------------------------------------------
    if mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        return f"{ref}: {name} output has no usable clock"
    refund = _bytes(utxo.get("refund_script"))
    owner = _bytes(utxo.get("script_pubkey"))
    if len(sh) != 32 or not refund:
        return f"{ref}: {name} output is malformed (secret_hash / refund_script)"
    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        start, expiry = None, lock
    else:
        start, expiry = lock, expiry_c5
        if start is None or expiry is None or start > expiry:
            return f"{ref}: C5 output has no usable window ({start!r}..{expiry!r})"
    if expiry is None:
        return f"{ref}: {name} output has no expiry"
    now = _clock(mode, height, block_time)

    cand = _extract_c4_redeem_candidate(tx, idx, utxo)
    redeem = cand is not None and hashlib.sha256(cand).digest() == sh
    if redeem and not HASHLOCK_MIN_PREIMAGE_SIZE <= len(cand) <= HASHLOCK_MAX_PREIMAGE_SIZE:
        return f"{ref}: {name} preimage of {len(cand)} bytes is outside {HASHLOCK_MIN_PREIMAGE_SIZE}..{HASHLOCK_MAX_PREIMAGE_SIZE}"

    if start is not None and now < start:
        return (f"{ref}: C5 spent while still LOCKED ({unit} {now} < lock_time {start}); "
                f"{'redeem' if redeem else 'refund'} attempt")
    if redeem:
        if now > expiry:
            return (f"{ref}: {name} REDEEM after the expiry ({unit} {now} > expiry {expiry}; "
                    f"the expiry itself is the last redeem {unit})")
        script, path = owner, "redeem"
    else:
        if now <= expiry:
            return (f"{ref}: {name} REFUND before the expiry has passed ({unit} {now} <= expiry {expiry}; "
                    f"refund opens at {expiry + 1})")
        script, path = refund, "refund"
    ok, why = verify_input_signature(tx, idx, utxo, script_override=script, is_hashlock_override=(path == "redeem"))
    if not ok:
        return f"{ref}: {name} {path.upper()} is not signed by the {path} owner: {why}"
    _bump(stats, f"{name} {path}")
    return None


# --------------------------------------------------------------------------------------------- block
def audit_block(block, height: int, view, stats: Dict[str, int]) -> Optional[str]:
    """
    Audit one block against the replayed UTXO view (the state BEFORE the block). Returns None when every
    conditional output and spend is in order, otherwise a reason naming the transaction. `stats` is updated.
    """
    block_time = int(block.header.timestamp)
    in_block: Dict[str, Any] = {}
    for tx_index, tx in enumerate(block.transactions):
        txid = tx.txid()
        for i, out in enumerate(tx.vout):
            why = _audit_output(txid, i, out)
            if why:
                return why
            flag = int(getattr(out, "condition_flag", 0) or 0)
            if flag in _NAMES:
                _bump(stats, f"{_NAMES[flag]} outputs")
        why = _audit_round_trip(tx)
        if why:
            return why
        if tx_index > 0 and not tx.is_coinbase():
            for idx, txin in enumerate(tx.vin):
                utxo = view.get_utxo(txin.prev_txid, txin.vout)
                if utxo is None:
                    prev = in_block.get(txin.prev_txid)
                    if prev is not None and isinstance(txin.vout, int) and 0 <= txin.vout < len(prev.vout):
                        utxo = _output_dict(prev, txin.vout, height)
                if utxo is None:
                    return f"input {idx} of {txid} spends {txin.prev_txid}:{txin.vout}, which does not exist"
                why = _audit_input(tx, idx, utxo, height, block_time, stats)
                if why:
                    return why
        in_block[txid] = tx
    return None
