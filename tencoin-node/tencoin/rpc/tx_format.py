"""
Transaction -> JSON helpers shared by gettransaction, getrawtransaction, decoderawtransaction and getblock,
so all of them describe a transaction identically. Every one takes a `verbosity`, in the way the reference node
does -- a higher level only ADDS to the lower ones:

  0  hex only (the callers return just the string; decoderawtransaction treats it like 1)
  1  the default.  txid, version, locktime, size, has_witness, vin[], vout[] (+ hex) where
       vin[]  : {txid, vout, scriptSig (hex string), [secret], sequence}  (+ coinbase / txinwitness)
                `secret` exists ONLY on an input that spends a hash-locked output (C2 / C3, or a C4 redeem) and
                shows the secret that input reveals; a normal input has no `secret` field at all.
       vout[] : {value (Teno), n, scriptPubKey (hex string), condition}
     `condition` is null for a normal output and an object for C1 (timelock), C2 (hashlock), C3 (timelock +
     hashlock), C4 (hashlock + expiry + refund) and C5 (timelock + hashlock + expiry + refund), always
     with its `flag`. Callers that read this level
     (the TMSG inbox, ...) never see a change of type.
  2  decoded scripts.  scriptSig -> {asm, hex}; scriptPubKey -> {asm, hex, type, address};
     `condition` complete: C1 spendable_when; C2 hash_algo / preimage_size / unlock_layout; C3 both;
     C4 redeem_scriptPubKey / refund_scriptPubKey / paths / preimage_size / expiry_datetime / owners;
     C5 the same plus lock_datetime and a third `locked` zone in paths.
  3  chain-aware (needs a DecodeContext): vin[].prevout {value, scriptPubKey, condition};
     vin[].spend for inputs that spend a C2/C3/C4/C5 output (which path, which preimage); and, for
     gettransaction / getrawtransaction only, vout[].state of every output (unspent? which C4 path /
     C5 zone is open? how long until it changes?).
TMSG transactions additionally carry  is_tmsg / tmsg  (and vout[].tmsg).

The C4 spend path and the place of the preimage are NOT worked out again here: the consensus functions
(blockchain.validation.resolve_c4_spend_path, _find_hashlock_preimage, c4_active_path, c5_active_zone) are called, so
what is shown can never differ from what the node validates. C4 / C5 times are judged like the mempool judges them: by the NEXT block
(tip height + 1) and, for timestamps, the tip block's time -- never the wall clock.
"""

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from ..utils.constants import (
    COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL,
    TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
    HASHLOCK_MIN_PREIMAGE_SIZE, HASHLOCK_MAX_PREIMAGE_SIZE,
)
from ..utils.tmsg import is_tmsg_tx, tmsg_info, tmsg_summary
from .script_decode import (
    describe_script, describe_script_sig, legacy_address, script_address, unlock_layout,
)

MAX_VERBOSITY = 3


# ------------------------------------------------------------------------------------------ verbosity argument
def parse_verbosity(value: Any, default: int = 1, maximum: int = MAX_VERBOSITY, what: str = "verbosity") -> int:
    """
    The `verbosity` argument as an int 0..maximum. true / false (and "true" / "false") stay accepted, as in the
    reference node: true is 1, false is 0. None / "" mean the default. ValueError for anything else.
    """
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "on"):
            return 1
        if low in ("false", "no", "off"):
            return 0
        try:
            value = int(low, 0)
        except ValueError:
            raise ValueError(f"{what} must be a number from 0 to {maximum} (or true / false), got {value!r}") from None
    if isinstance(value, float) and value == int(value):
        value = int(value)
    if not isinstance(value, int):
        raise ValueError(f"{what} must be a number from 0 to {maximum} (or true / false), got {value!r}")
    if not 0 <= value <= maximum:
        raise ValueError(f"{what} must be between 0 and {maximum}, got {value}")
    return value


class DecodeContext:
    """
    What a chain-aware level (3) needs to know about the chain, supplied by the RPC layer:
      find_tx(txid)         -> the Transaction (confirmed or in the mempool) or None
      is_unspent(txid, n)   -> True / False (None = not known), for vout[].state
      next_height           -> height of the next block (tip + 1)
      tip_time              -> timestamp of the tip block
    """

    def __init__(self, find_tx: Callable[[str], Any], is_unspent: Optional[Callable[[str, int], Optional[bool]]] = None,
                 next_height: int = 0, tip_time: int = 0):
        self.find_tx = find_tx
        self.is_unspent = is_unspent
        self.next_height = next_height
        self.tip_time = tip_time


def _hex(value) -> Optional[str]:
    return value.hex() if isinstance(value, (bytes, bytearray)) else value


def _lock_mode(time_mode: Optional[int]) -> str:
    if time_mode == TIMELOCK_MODE_HEIGHT:
        return "block_height"
    if time_mode == TIMELOCK_MODE_TIMESTAMP:
        return "timestamp"
    return "unknown" if time_mode is None else f"unknown(0x{int(time_mode):02x})"


def _utc(timestamp: int) -> Optional[str]:
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _add_datetime(cond: Dict[str, Any], out) -> None:
    if out.time_mode == TIMELOCK_MODE_TIMESTAMP and out.lock_time:
        text = _utc(out.lock_time)
        if text:
            cond["datetime"] = text


_PREIMAGE_SIZE = {"min": HASHLOCK_MIN_PREIMAGE_SIZE, "max": HASHLOCK_MAX_PREIMAGE_SIZE}


# ------------------------------------------------------------------------------------------ condition
def _condition_v1(out) -> Optional[Dict[str, Any]]:
    """The `condition` object as every client has always read it, plus its `flag`."""
    flag = out.condition_flag
    if flag == COND_FLAG_TIMELOCK:
        cond: Dict[str, Any] = {
            "type": "timelock",
            "lock_type": "timelock",
            "flag": f"0x{flag:02x}",
            "lock_mode": _lock_mode(out.time_mode),
            "lock_time": out.lock_time,
            "requires_preimage": False,
        }
        _add_datetime(cond, out)
        return cond
    if flag == COND_FLAG_HASHLOCK:
        return {
            "type": "hashlock",
            "lock_type": "hashlock",
            "flag": f"0x{flag:02x}",
            "secret_hash": _hex(out.secret_hash),
            "requires_preimage": True,
        }
    if flag == COND_FLAG_TIMELOCK_HASHLOCK:
        cond = {
            "type": "timelock_hashlock",
            "lock_type": "timelock_hashlock",
            "flag": f"0x{flag:02x}",
            "lock_mode": _lock_mode(out.time_mode),
            "lock_time": out.lock_time,
            "secret_hash": _hex(out.secret_hash),
            "requires_preimage": True,
        }
        _add_datetime(cond, out)
        return cond
    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        # Two owners, two mutually exclusive paths:
        #   redeem  (script_pubkey owner): while current <= expiry_time, needs the preimage
        #   refund  (refund_script owner): once   current >  expiry_time, no preimage
        # `lock_mode` / `lock_time` repeat expiry_mode / expiry_time so a client that already reads
        # the C1/C3 fields shows the right instant.
        cond = {
            "type": "hashlock_expiry_refund",
            "lock_type": "hashlock_expiry_refund",
            "flag": f"0x{flag:02x}",
            "secret_hash": _hex(out.secret_hash),
            "expiry_mode": _lock_mode(out.time_mode),
            "expiry_time": out.lock_time,
            "lock_mode": _lock_mode(out.time_mode),
            "lock_time": out.lock_time,
            "redeem_address": legacy_address(out.script_pubkey),
            "refund_address": legacy_address(out.refund_script) if out.refund_script else None,
            "refund_script": _hex(out.refund_script),
            "requires_preimage": True,   # the redeem path; the refund path needs none
        }
        _add_datetime(cond, out)
        return cond
    if flag == COND_FLAG_FULL:
        # Two owners, three zones on ONE shared clock:
        #   locked  current <  lock_time                    nobody can spend
        #   redeem  lock_time <= current <= expiry_time     script_pubkey owner, needs the preimage
        #   refund  current >  expiry_time                  refund_script owner, no preimage
        # The shared mode is reported under both names (lock_mode / expiry_mode).
        cond = {
            "type": "timelock_hashlock_expiry_refund",
            "lock_type": "timelock_hashlock_expiry_refund",
            "flag": f"0x{flag:02x}",
            "secret_hash": _hex(out.secret_hash),
            "lock_mode": _lock_mode(out.time_mode),
            "lock_time": out.lock_time,
            "expiry_mode": _lock_mode(out.time_mode),
            "expiry_time": out.expiry_time,
            "redeem_address": legacy_address(out.script_pubkey),
            "refund_address": legacy_address(out.refund_script) if out.refund_script else None,
            "refund_script": _hex(out.refund_script),
            "requires_preimage": True,   # the redeem path; the refund path needs none
        }
        if out.time_mode == TIMELOCK_MODE_TIMESTAMP:
            for key, value in (("lock_datetime", out.lock_time), ("expiry_datetime", out.expiry_time)):
                if value:
                    text = _utc(value)
                    if text:
                        cond[key] = text
        return cond
    return None


def _extend_condition_v2(cond: Dict[str, Any], out) -> None:
    """Verbosity 2: spell out the rules of the condition, and decode its scripts."""
    flag = out.condition_flag
    if flag == COND_FLAG_TIMELOCK:
        cond["spendable_when"] = "current >= lock_time"
    elif flag == COND_FLAG_HASHLOCK:
        cond["hash_algo"] = "sha256"
        cond["preimage_size"] = dict(_PREIMAGE_SIZE)
        cond["unlock_layout"] = unlock_layout(out.script_pubkey)
    elif flag == COND_FLAG_TIMELOCK_HASHLOCK:
        cond["spendable_when"] = "current >= lock_time AND preimage"
        cond["hash_algo"] = "sha256"
        cond["preimage_size"] = dict(_PREIMAGE_SIZE)
        cond["unlock_layout"] = unlock_layout(out.script_pubkey)
    elif flag == COND_FLAG_HASHLOCK_EXPIRY:
        redeem_address = script_address(out.script_pubkey) or cond.get("redeem_address")
        refund_address = (script_address(out.refund_script) or cond.get("refund_address")) if out.refund_script else None
        cond["redeem_scriptPubKey"] = describe_script(out.script_pubkey)
        cond["refund_scriptPubKey"] = describe_script(out.refund_script) if out.refund_script else None
        cond["paths"] = {
            "redeem": {"owner": "redeem", "valid_when": "current <= expiry_time", "needs_preimage": True,
                       "unlock_layout": unlock_layout(out.script_pubkey)},
            "refund": {"owner": "refund", "valid_when": "current > expiry_time", "needs_preimage": False},
        }
        cond["preimage_size"] = dict(_PREIMAGE_SIZE)
        if out.time_mode == TIMELOCK_MODE_TIMESTAMP and out.lock_time:
            text = _utc(out.lock_time)
            if text:
                cond["expiry_datetime"] = text
        # Both owners, with their role: the output's own `scriptPubKey` is only the redeem owner.
        cond["owners"] = [
            {"role": "redeem", "address": redeem_address},
            {"role": "refund", "address": refund_address},
        ]
    elif flag == COND_FLAG_FULL:
        redeem_address = script_address(out.script_pubkey) or cond.get("redeem_address")
        refund_address = (script_address(out.refund_script) or cond.get("refund_address")) if out.refund_script else None
        cond["redeem_scriptPubKey"] = describe_script(out.script_pubkey)
        cond["refund_scriptPubKey"] = describe_script(out.refund_script) if out.refund_script else None
        cond["paths"] = {
            "locked": {"owner": None, "valid_when": "current < lock_time", "needs_preimage": False,
                       "spendable": False},
            "redeem": {"owner": "redeem", "valid_when": "lock_time <= current <= expiry_time",
                       "needs_preimage": True, "unlock_layout": unlock_layout(out.script_pubkey)},
            "refund": {"owner": "refund", "valid_when": "current > expiry_time", "needs_preimage": False},
        }
        cond["hash_algo"] = "sha256"
        cond["preimage_size"] = dict(_PREIMAGE_SIZE)
        # Both owners, with their role: the output's own `scriptPubKey` is only the redeem owner.
        cond["owners"] = [
            {"role": "redeem", "address": redeem_address},
            {"role": "refund", "address": refund_address},
        ]


def build_condition(out, verbosity: int = 1) -> Optional[Dict[str, Any]]:
    """'condition' object of one output (None for standard outputs); see the module docstring for the levels."""
    cond = _condition_v1(out)
    if cond is not None and verbosity >= 2:
        _extend_condition_v2(cond, out)
    return cond


# ------------------------------------------------------------------------------------------ chain-aware parts
def _utxo_view(out) -> Dict[str, Any]:
    """An output in the dict shape the consensus functions take."""
    return {
        "script_pubkey": out.script_pubkey,
        "condition_flag": out.condition_flag,
        "time_mode": out.time_mode,
        "lock_time": out.lock_time,
        "secret_hash": out.secret_hash,
        "refund_script": out.refund_script,
        "expiry_time": getattr(out, "expiry_time", None),
    }


def _remaining(time_mode, target: int, ctx: DecodeContext) -> Dict[str, Any]:
    """How far the next block / the tip time is from `target` (> 0): blocks for a height, seconds for a time."""
    if time_mode == TIMELOCK_MODE_HEIGHT:
        return {"unit": "blocks", "value": max(0, int(target) - ctx.next_height)}
    return {"unit": "seconds", "value": max(0, int(target) - ctx.tip_time)}


def build_spend(tx, index: int, prev_out) -> Optional[Dict[str, Any]]:
    """
    How input `index` of `tx` spends the C2 / C3 / C4 / C5 output `prev_out` (None for any other kind of output).
    Where the preimage sits, and which C4 / C5 path the spend takes, come from the consensus functions themselves.
    """
    from ..blockchain.validation import _find_hashlock_preimage, resolve_c4_spend_path

    flag = prev_out.condition_flag
    utxo = _utxo_view(prev_out)
    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        path, preimage, _verify_script, reason = resolve_c4_spend_path(tx, index, utxo)
        spend: Dict[str, Any] = {
            "condition_type": "hashlock_expiry_refund",
            "path": path,
            "preimage": preimage.hex() if preimage is not None else None,
            "preimage_sha256_matches": path == "redeem",
        }
        if reason:
            spend["reason"] = reason
        return spend
    if flag == COND_FLAG_FULL:
        path, preimage, _verify_script, reason = resolve_c4_spend_path(tx, index, utxo, label="C5")
        spend = {
            "condition_type": "timelock_hashlock_expiry_refund",
            "path": path,
            "preimage": preimage.hex() if preimage is not None else None,
            "preimage_sha256_matches": path == "redeem",
        }
        if reason:
            spend["reason"] = reason
        return spend
    if flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        preimage, reason = _find_hashlock_preimage(tx, index, utxo)
        secret_hash = bytes(prev_out.secret_hash or b"")
        spend = {
            "condition_type": "hashlock" if flag == COND_FLAG_HASHLOCK else "timelock_hashlock",
            "preimage": preimage.hex() if preimage is not None else None,
            "preimage_sha256_matches": bool(preimage) and hashlib.sha256(preimage).digest() == secret_hash,
        }
        if reason:
            spend["reason"] = reason
        return spend
    return None


def build_state(txid: str, n: int, out, ctx: DecodeContext) -> Dict[str, Any]:
    """
    vout[].state: is the output still unspent and, for a conditional one, what a spend in the NEXT block would
    meet. C4: `active_path` (the consensus helper c4_active_path) and, while the redeem path is open,
    `refund_opens_in`. C5: `active_path` ('locked' | 'redeem' | 'refund', from c5_active_zone) with
    `unlocks_in` while locked and `refund_opens_in` up to the expiry (counted to expiry + 1, the first refund block). C1 / C3: `locked` and, while locked, `unlocks_in`. Counted from the next block.
    """
    from ..blockchain.validation import c4_active_path, c5_active_zone

    if out.is_op_return():
        return {"unspent": False, "unspendable": True}
    unspent = ctx.is_unspent(txid, n) if ctx.is_unspent is not None else None
    state: Dict[str, Any] = {"unspent": unspent}
    if not unspent:
        return state
    flag = out.condition_flag
    if flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK) and out.lock_time is not None:
        current = ctx.next_height if out.time_mode == TIMELOCK_MODE_HEIGHT else ctx.tip_time
        locked = current < out.lock_time
        state["locked"] = locked
        if locked:
            state["unlocks_in"] = _remaining(out.time_mode, out.lock_time, ctx)
    elif flag == COND_FLAG_HASHLOCK_EXPIRY and out.lock_time is not None:
        path = c4_active_path(_utxo_view(out), ctx.next_height, ctx.tip_time)
        state["active_path"] = path
        if path == "redeem":
            state["refund_opens_in"] = _remaining(out.time_mode, out.lock_time + 1, ctx)    # refund opens AFTER the expiry
    elif flag == COND_FLAG_FULL and out.lock_time is not None and out.expiry_time is not None:
        zone = c5_active_zone(_utxo_view(out), ctx.next_height, ctx.tip_time)
        state["active_path"] = zone
        if zone == "locked":
            state["unlocks_in"] = _remaining(out.time_mode, out.lock_time, ctx)
        if zone in ("locked", "redeem"):
            state["refund_opens_in"] = _remaining(out.time_mode, out.expiry_time + 1, ctx)  # refund opens AFTER the expiry
    return state


# ------------------------------------------------------------------------------------------ vin / vout / tx
def _secret_text(preimage: bytes) -> str:
    """A revealed secret as the text the sender typed (printable ASCII, like a TCS- secret), else as hex."""
    if all(0x20 <= b <= 0x7E for b in preimage):
        return preimage.decode("ascii")
    return preimage.hex()


def revealed_secret(tx, index: int, prev_out) -> Optional[str]:
    """
    The secret input `index` of `tx` reveals when it spends the hash-locked output `prev_out` (C2, C3, or the
    redeem path of a C4), else None. The preimage is located by the consensus functions and only shown when its
    SHA-256 really is the output's secret_hash, so the field never shows a wrong item.
    """
    from ..blockchain.validation import _find_hashlock_preimage, resolve_c4_spend_path

    flag = prev_out.condition_flag
    utxo = _utxo_view(prev_out)
    if flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        preimage, _reason = _find_hashlock_preimage(tx, index, utxo)
    elif flag == COND_FLAG_HASHLOCK_EXPIRY:
        path, preimage, _script, _reason = resolve_c4_spend_path(tx, index, utxo)
        if path != "redeem":
            return None
    elif flag == COND_FLAG_FULL:
        path, preimage, _script, _reason = resolve_c4_spend_path(tx, index, utxo, label="C5")
        if path != "redeem":
            return None
    else:
        return None
    if not preimage or hashlib.sha256(preimage).digest() != bytes(prev_out.secret_hash or b""):
        return None
    return _secret_text(bytes(preimage))


def build_vin_list(tx, verbosity: int = 1, ctx: Optional[DecodeContext] = None) -> List[Dict[str, Any]]:
    result = []
    coinbase = tx.is_coinbase()
    for index, inp in enumerate(tx.vin):
        prev_out = None
        if ctx is not None and not coinbase:
            parent = ctx.find_tx(inp.prev_txid)
            if parent is not None and 0 <= inp.vout < len(parent.vout):
                prev_out = parent.vout[inp.vout]
        entry: Dict[str, Any] = {
            "txid": inp.prev_txid,
            "vout": inp.vout,
            "scriptSig": describe_script_sig(inp.script_sig) if verbosity >= 2 else inp.script_sig.hex(),
        }
        # `secret`: only for an input that spends a hash-locked output, right after scriptSig.
        secret = revealed_secret(tx, index, prev_out) if prev_out is not None else None
        if secret is not None:
            entry["secret"] = secret
        entry["sequence"] = inp.sequence
        if coinbase:
            entry["coinbase"] = inp.script_sig.hex()
        if inp.witness:
            entry["txinwitness"] = [w.hex() for w in inp.witness]
        if verbosity >= 3 and prev_out is not None:
            entry["prevout"] = {
                "value": prev_out.value,
                "scriptPubKey": describe_script(prev_out.script_pubkey),
                "condition": build_condition(prev_out, 2),
            }
            spend = build_spend(tx, index, prev_out)
            if spend is not None:
                entry["spend"] = spend
        result.append(entry)
    return result


def build_vout_list(tx, verbosity: int = 1, ctx: Optional[DecodeContext] = None,
                    include_state: bool = False) -> List[Dict[str, Any]]:
    result = []
    tmsg_tx = is_tmsg_tx(tx)
    txid = tx.txid() if (include_state and ctx is not None) else None
    for idx, out in enumerate(tx.vout):
        entry: Dict[str, Any] = {
            "value": out.value,  # in Teno (1 TEC = 100,000,000 Teno)
            "n": idx,
            "scriptPubKey": describe_script(out.script_pubkey) if verbosity >= 2 else out.script_pubkey.hex(),
            "condition": build_condition(out, verbosity),
        }
        if tmsg_tx:
            info = tmsg_info(out.script_pubkey)
            if info:
                entry["tmsg"] = info
        if verbosity >= 3 and txid is not None:
            entry["state"] = build_state(txid, idx, out, ctx)
        result.append(entry)
    return result


def conditional_output_counts(transactions) -> Dict[str, int]:
    """How many C1..C5 outputs the given transactions create: {"c1": n, "c2": n, "c3": n, "c4": n, "c5": n}."""
    counts = {"c1": 0, "c2": 0, "c3": 0, "c4": 0, "c5": 0}
    names = {COND_FLAG_TIMELOCK: "c1", COND_FLAG_HASHLOCK: "c2",
             COND_FLAG_TIMELOCK_HASHLOCK: "c3", COND_FLAG_HASHLOCK_EXPIRY: "c4", COND_FLAG_FULL: "c5"}
    for tx in transactions:
        for out in tx.vout:
            key = names.get(out.condition_flag)
            if key:
                counts[key] += 1
    return counts


def tx_to_dict(tx, include_hex: bool = True, verbosity: int = 1, ctx: Optional[DecodeContext] = None,
               include_state: bool = False) -> Dict[str, Any]:
    """
    One transaction as JSON at `verbosity` 1..3 (see the module docstring). `ctx` is needed for level 3;
    `include_state` adds vout[].state (gettransaction / getrawtransaction -- not for a transaction that is
    already history inside a block).
    """
    raw = tx.serialize()
    result: Dict[str, Any] = {
        "txid": tx.txid(),
        "version": tx.version,
        "locktime": tx.locktime,
        "size": len(raw),
        "has_witness": bool(tx.has_witness),
        "vin": build_vin_list(tx, verbosity, ctx),
        "vout": build_vout_list(tx, verbosity, ctx, include_state),
    }
    if include_hex:
        result["hex"] = raw.hex()
    summary = tmsg_summary(tx)
    result["is_tmsg"] = summary is not None
    if summary is not None:
        result["tmsg"] = summary
    return result
