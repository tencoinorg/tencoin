"""
Block and transaction validation logic
"""

from typing import Tuple, Optional, List, TYPE_CHECKING
import hashlib
import logging
import struct
from ..utils.expiry import redeem_open, refund_open
from ..utils.constants import (
    COINBASE_MATURITY,
    PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT,
    DUST_LIMIT,
    OP_RETURN,
    OP_RETURN_MAX_SIZE,
    OP_0,
    OP_DUP,
    OP_HASH160,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_CHECKSIG,
    COND_FLAG_TIMELOCK,
    COND_FLAG_HASHLOCK,
    COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL,
    TIMELOCK_MODE_RESERVED,
    TIMELOCK_MODE_HEIGHT,
    TIMELOCK_MODE_TIMESTAMP,
    LOCKTIME_THRESHOLD,
    MIN_DIFFICULTY_HEIGHT,
    MIN_DIFFICULTY,
    BITCOIN_RETARGET_HEIGHT,
    GENESIS_HASH,
    HASHLOCK_MAX_PREIMAGE_SIZE,
    HASHLOCK_MIN_PREIMAGE_SIZE,
)
from ..utils.work import difficulty_from_bits
from ..utils.tmsg import dust_limit_for_tx
from ..utils.crypto import bits_to_target
from ..utils.descriptors import pubkey_from_p2pk_script
from ..transaction.tx import Transaction
from ..transaction.script import verify_input_signature

if TYPE_CHECKING:
    from .blockchain import Blockchain
    from ..utxo.utxo_set import UTXOSet

log = logging.getLogger("Tencoin.validation")


def find_order_violations(block) -> List[Tuple[int, int, int]]:
    """
    The blocks' "parent before child" audit: [(child_index, parent_index, input_index)] for every input of a
    transaction of `block` that spends an output of a transaction that is NOT in front of it (a parent that
    comes later, or the transaction itself). Empty list = the block obeys the rule.
    """
    position = {}
    for i, tx in enumerate(block.transactions):
        position.setdefault(tx.txid(), i)
    found = []
    for i, tx in enumerate(block.transactions):
        if tx.is_coinbase():
            continue
        for k, txin in enumerate(tx.vin):
            j = position.get(txin.prev_txid)
            if j is not None and j >= i:
                found.append((i, j, k))
    return found


def utxo_from_output(prev_out, height: int, is_coinbase: bool = False) -> dict:
    """
    The UTXO-style dict (what UTXOSet.get_utxo returns) for an output that is not in the UTXO set yet:
    an output of an earlier transaction of the same block, or of an unconfirmed (mempool) parent.
    Every spending rule -- time locks, hash locks, C4 / C5 paths, the signature -- is then applied to
    it exactly as to a confirmed coin.
    """
    script = prev_out.script_pubkey
    return {
        "value": prev_out.value,
        "script_pubkey": script.hex() if isinstance(script, (bytes, bytearray)) else script,
        "height": height,
        "is_coinbase": is_coinbase,
        "condition_flag": getattr(prev_out, "condition_flag", 0),
        "time_mode": getattr(prev_out, "time_mode", None),
        "lock_time": getattr(prev_out, "lock_time", None),
        "secret_hash": getattr(prev_out, "secret_hash", None),
        "refund_script": getattr(prev_out, "refund_script", None),
        "expiry_time": getattr(prev_out, "expiry_time", None),
    }


def validate_conditional_spend(utxo: dict, current_height: int, current_block_time: int) -> Tuple[bool, str]:
    flag = utxo.get("condition_flag", 0x00) if utxo else 0
    if not flag or flag < 0xC0:
        return True, ""
    if flag == COND_FLAG_TIMELOCK:
        time_mode = utxo.get("time_mode")
        lock_time = utxo.get("lock_time")
        if time_mode is None or lock_time is None:
            return False, "TIMELOCK output missing time_mode or lock_time"
        if time_mode == TIMELOCK_MODE_HEIGHT:
            if current_height < lock_time:
                return False, f"TIMELOCK not satisfied: height {current_height} < {lock_time}"
            return True, ""
        if time_mode == TIMELOCK_MODE_TIMESTAMP:
            if current_block_time < lock_time:
                return False, f"TIMELOCK not satisfied: time {current_block_time} < {lock_time}"
            return True, ""
        return False, f"TIMELOCK unknown time_mode 0x{int(time_mode):02x}"
    if flag == COND_FLAG_HASHLOCK:
        secret_hash = utxo.get("secret_hash")
        if isinstance(secret_hash, str):
            try:
                secret_hash = bytes.fromhex(secret_hash)
            except ValueError:
                secret_hash = None
        if secret_hash is None or len(secret_hash) != 32:
            return False, "HASHLOCK output has missing or invalid secret_hash (must be 32 bytes)"
        return True, ""
    if flag == COND_FLAG_TIMELOCK_HASHLOCK:
        # C3 is spendable only when BOTH the TIMELOCK part (as in C1) and the
        # HASHLOCK part (as in C2) are satisfied. The preimage itself is
        # checked later in validate_hashlock_spend; here we only check that
        # the timelock has matured and that the stored secret_hash is well-formed.
        time_mode = utxo.get("time_mode")
        lock_time = utxo.get("lock_time")
        if time_mode is None or lock_time is None:
            return False, "C3 output missing time_mode or lock_time"
        if time_mode == TIMELOCK_MODE_HEIGHT:
            if current_height < lock_time:
                return False, f"C3 TIMELOCK not satisfied: height {current_height} < {lock_time}"
        elif time_mode == TIMELOCK_MODE_TIMESTAMP:
            if current_block_time < lock_time:
                return False, f"C3 TIMELOCK not satisfied: time {current_block_time} < {lock_time}"
        else:
            return False, f"C3 unknown time_mode 0x{int(time_mode):02x}"
        secret_hash = utxo.get("secret_hash")
        if isinstance(secret_hash, str):
            try:
                secret_hash = bytes.fromhex(secret_hash)
            except ValueError:
                secret_hash = None
        if secret_hash is None or len(secret_hash) != 32:
            return False, "C3 output has missing or invalid secret_hash (must be 32 bytes)"
        return True, ""
    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        # Unlike C1/C2/C3 this function CANNOT decide pass/fail for C4 on its own: which time
        # comparison applies (< for redeem, >= for refund) depends on which of the two paths the
        # spending transaction takes, and that can only be resolved from the spend's own
        # scriptSig / witness shape (resolve_c4_spend_path). So it is limited to confirming that the
        # stored UTXO data is well-formed; the path + time + preimage decision is validate_c4_spend(),
        # which the callers run separately, exactly as validate_hashlock_spend() is run for C2/C3.
        time_mode = utxo.get("time_mode")
        expiry_time = utxo.get("lock_time")
        secret_hash = utxo.get("secret_hash")
        if isinstance(secret_hash, str):
            try:
                secret_hash = bytes.fromhex(secret_hash)
            except ValueError:
                secret_hash = None
        refund_script = utxo.get("refund_script")
        if time_mode is None or expiry_time is None:
            return False, "C4 output missing time_mode or expiry_time"
        if time_mode == TIMELOCK_MODE_RESERVED:
            return False, "C4 output has reserved/invalid time_mode 0x00"
        if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
            return False, f"C4 output has unknown time_mode 0x{int(time_mode):02x}"
        if secret_hash is None or len(secret_hash) != 32:
            return False, "C4 output has missing or invalid secret_hash (HASHLOCK part, must be 32 bytes)"
        if not refund_script:
            return False, "C4 output has missing refund_script (REFUND part)"
        # The UTXO itself is well-formed; path / time / preimage are decided at spend time.
        return True, ""
    if flag == COND_FLAG_FULL:
        # Same division of labour as C4: this only confirms the stored UTXO is well-formed. Which zone
        # applies (LOCKED / REDEEM / REFUND) depends on the path the spending data takes, so
        # validate_c5_spend() decides that.
        time_mode = utxo.get("time_mode")
        lock_time = utxo.get("lock_time")
        expiry_time = utxo.get("expiry_time")
        secret_hash = utxo.get("secret_hash")
        if isinstance(secret_hash, str):
            try:
                secret_hash = bytes.fromhex(secret_hash)
            except ValueError:
                secret_hash = None
        refund_script = utxo.get("refund_script")
        if time_mode is None or lock_time is None or expiry_time is None:
            return False, "C5 output missing time_mode, lock_time or expiry_time"
        if time_mode == TIMELOCK_MODE_RESERVED:
            return False, "C5 output has reserved/invalid time_mode 0x00"
        if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
            return False, f"C5 output has unknown time_mode 0x{int(time_mode):02x}"
        if not lock_time <= expiry_time:
            return False, f"C5 output has lock_time {lock_time} > expiry_time {expiry_time} (empty redeem window)"
        if secret_hash is None or len(secret_hash) != 32:
            return False, "C5 output has missing or invalid secret_hash (HASHLOCK part, must be 32 bytes)"
        if not refund_script:
            return False, "C5 output has missing refund_script (REFUND part)"
        return True, ""
    return False, f"Unknown conditional output flag 0x{flag:02x}"


def _is_nested_p2wsh_script_sig(script_sig) -> bool:
    """
    True when `script_sig` is exactly ONE direct push of a 34-byte P2WSH program (`22 00 20 <32 bytes>`),
    i.e. the scriptSig of a P2SH-P2WSH (BIP-141 nested) spend. A nested P2WPKH scriptSig is `16 00 14 <20 bytes>`
    and a classic P2SH scriptSig carries signatures and the redeem script, so neither matches. Only the SHAPE is
    tested here; that the program hashes to the output's script hash is checked by verify_p2sh_script.
    """
    ss = bytes(script_sig or b"")
    return len(ss) == 35 and ss[0] == 0x22 and ss[1] == OP_0 and ss[2] == 0x20


def _find_hashlock_preimage(tx: Transaction, input_index: int, utxo: dict) -> Tuple[Optional[bytes], str]:
    """
    Where the preimage sits in input `input_index` of `tx`, judged by the spent output's scriptPubKey
    (never by the contents of the items): returns (preimage, "") or (None, reason). Consensus code:
    validate_hashlock_spend() and extract_hashlock_preimage() both go through here, so the wallet's
    secret watcher reads the preimage exactly the way the node validates it.

    Position of the preimage by spent output type:
      P2PKH / P2PK        scriptSig = [sig, (pubkey,) preimage]              last push
      classic P2SH        scriptSig = [OP_0, sig1.., preimage, redeemScript] second-to-last push
      P2WPKH              witness   = [sig, pubkey, preimage]                last witness item
      P2SH-P2WPKH         scriptSig = push(0014<pkh>), witness as P2WPKH     last witness item
      P2WSH               witness   = ["", sig1.., preimage, witnessScript]  second-to-last witness item
      P2SH-P2WSH          scriptSig = push(0020<sha256(ws)>), witness as P2WSH  second-to-last witness item
    """
    txin = tx.vin[input_index]
    preimage = None
    if txin.witness:
        w = txin.witness
        if not w:
            return None, "HASHLOCK: witness is empty, preimage missing"
        spk_hex = utxo.get("script_pubkey", "")
        try:
            spk = bytes.fromhex(spk_hex) if isinstance(spk_hex, str) else (spk_hex or b"")
        except Exception:
            spk = b""
        is_p2wsh = len(spk) == 34 and spk[0] == OP_0 and spk[1] == 0x20
        # P2SH-P2WSH (nested): the output is a plain P2SH, but its scriptSig is exactly ONE push of the
        # 34-byte program `OP_0 <32-byte sha256(witnessScript)>` and the real unlocking data is in the
        # witness: [... sigs ..., preimage, witnessScript]. Same position as native P2WSH.
        is_nested_p2wsh = (not is_p2wsh and len(spk) == 23 and spk[0] == OP_HASH160 and spk[1] == 0x14
                           and spk[22] == OP_EQUAL and _is_nested_p2wsh_script_sig(txin.script_sig))
        if is_p2wsh or is_nested_p2wsh:
            if len(w) < 2:
                return None, "HASHLOCK P2WSH: witness too short, preimage missing"
            preimage = w[-2]
        else:
            preimage = w[-1]
    else:
        ss = txin.script_sig or b""
        if not ss:
            return None, "HASHLOCK: scriptSig is empty, preimage missing"
        items = []
        i = 0
        while i < len(ss):
            op = ss[i]
            i += 1
            if op == 0x00:
                items.append(b"")
            elif 1 <= op <= 0x4B:
                items.append(ss[i:i + op])
                i += op
            elif op == 0x4C:
                if i >= len(ss):
                    break
                n = ss[i]
                i += 1
                items.append(ss[i:i + n])
                i += n
            elif op == 0x4D:
                if i + 2 > len(ss):
                    break
                n = struct.unpack_from("<H", ss, i)[0]
                i += 2
                items.append(ss[i:i + n])
                i += n
            elif op == 0x4E:
                if i + 4 > len(ss):
                    break
                n = struct.unpack_from("<I", ss, i)[0]
                i += 4
                items.append(ss[i:i + n])
                i += n
            else:
                break
        if not items:
            return None, "HASHLOCK: no push items found in scriptSig"
        # Script type comes from the spent output's scriptPubKey, never from the item contents:
        #   classic P2SH: scriptSig = [sig, ..., preimage, redeemScript] -> preimage = items[-2]
        #   P2PKH:        scriptSig = [sig, pubkey, preimage]            -> preimage = items[-1]
        spk_hex = utxo.get("script_pubkey", "")
        try:
            spk_legacy = bytes.fromhex(spk_hex) if isinstance(spk_hex, str) else bytes(spk_hex or b"")
        except Exception:
            spk_legacy = b""
        is_p2sh = len(spk_legacy) == 23 and spk_legacy[0] == OP_HASH160 and spk_legacy[1] == 0x14 and spk_legacy[22] == OP_EQUAL
        if is_p2sh:
            if len(items) < 2:
                return None, "HASHLOCK P2SH: scriptSig too short, preimage missing"
            preimage = items[-2]
        else:
            preimage = items[-1]
    return preimage, ""


def extract_hashlock_preimage(tx: Transaction, input_index: int, utxo: dict) -> Optional[bytes]:
    """
    The preimage input `input_index` of `tx` carries for the hash-locked output `utxo` it spends
    (None if it carries none). It only LOCATES the preimage -- whether it is the right one is
    validate_hashlock_spend()'s business.
    """
    return _find_hashlock_preimage(tx, input_index, utxo)[0]


def validate_hashlock_spend(tx: Transaction, input_index: int, utxo: dict) -> Tuple[bool, str]:
    secret_hash = utxo.get("secret_hash")
    if isinstance(secret_hash, str):
        try:
            secret_hash = bytes.fromhex(secret_hash)
        except ValueError:
            secret_hash = None
    if secret_hash is None or len(secret_hash) != 32:
        return False, "HASHLOCK UTXO has no valid secret_hash"

    preimage, error = _find_hashlock_preimage(tx, input_index, utxo)
    if error:
        return False, error

    if preimage is None:
        return False, "HASHLOCK: could not extract preimage"
    if len(preimage) < HASHLOCK_MIN_PREIMAGE_SIZE:
        return False, f"HASHLOCK: preimage is empty (min {HASHLOCK_MIN_PREIMAGE_SIZE} byte)"
    if len(preimage) > HASHLOCK_MAX_PREIMAGE_SIZE:
        return False, f"HASHLOCK: preimage too large ({len(preimage)} bytes, max {HASHLOCK_MAX_PREIMAGE_SIZE})"
    if hashlib.sha256(preimage).digest() != bytes(secret_hash):
        return False, "HASHLOCK: SHA256(preimage) does not match stored secret_hash"
    return True, ""


# ---------------------------------------------------------------------------
# C4: HASHLOCK + EXPIRY + REFUND
# ---------------------------------------------------------------------------

def _as_bytes(value) -> bytes:
    """A script / hash that may be bytes or a hex string (UTXO dicts carry both forms)."""
    if value is None:
        return b""
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return b""
    return bytes(value)


def _extract_c4_redeem_candidate(tx: Transaction, input_index: int, utxo: dict) -> Optional[bytes]:
    """
    The item that WOULD BE a redeem preimage: the one at the position a C2/C3 preimage occupies,
    judged by the shape of the output's own scriptPubKey (the redeem owner).

    Deliberately a standalone copy of _find_hashlock_preimage() instead of a shared helper: this is
    consensus code, and C4's redeem / refund path resolution must not be exposed to a future edit of
    the C2/C3 code (one parser per flag). Returns None when there is nothing to test (empty
    scriptSig / witness); None never means "redeem with an empty preimage".
    """
    txin = tx.vin[input_index]
    spk = _as_bytes(utxo.get("script_pubkey"))

    if txin.witness:
        w = txin.witness
        is_p2wsh = len(spk) == 34 and spk[0] == OP_0 and spk[1] == 0x20
        # P2SH-P2WSH (nested): see _find_hashlock_preimage -- the preimage is the second-to-last witness item.
        is_nested_p2wsh = (not is_p2wsh and len(spk) == 23 and spk[0] == OP_HASH160 and spk[1] == 0x14
                           and spk[22] == OP_EQUAL and _is_nested_p2wsh_script_sig(txin.script_sig))
        if is_p2wsh or is_nested_p2wsh:
            return w[-2] if len(w) >= 2 else None
        return w[-1]

    ss = txin.script_sig or b""
    if not ss:
        return None
    items = []
    i = 0
    while i < len(ss):
        op = ss[i]
        i += 1
        if op == 0x00:
            items.append(b"")
        elif 0x01 <= op <= 0x4B:
            items.append(ss[i:i + op])
            i += op
        elif op == 0x4C:
            if i >= len(ss):
                break
            n = ss[i]
            i += 1
            items.append(ss[i:i + n])
            i += n
        elif op == 0x4D:
            if i + 2 > len(ss):
                break
            n = struct.unpack_from("<H", ss, i)[0]
            i += 2
            items.append(ss[i:i + n])
            i += n
        elif op == 0x4E:
            if i + 4 > len(ss):
                break
            n = struct.unpack_from("<I", ss, i)[0]
            i += 4
            items.append(ss[i:i + n])
            i += n
        else:
            break
    if not items:
        return None
    is_p2sh = len(spk) == 23 and spk[0] == OP_HASH160 and spk[1] == 0x14 and spk[22] == OP_EQUAL
    if is_p2sh:
        return items[-2] if len(items) >= 2 else None
    return items[-1]


def resolve_c4_spend_path(tx: Transaction, input_index: int, utxo: dict,
                          label: str = "C4") -> Tuple[str, Optional[bytes], Optional[bytes], str]:
    """
    Which of C4's two mutually exclusive spend paths input `input_index` takes, read purely from the
    SHAPE of the spending data -- the protocol has no path marker byte.

    Rule: take the item at the position a REDEEM preimage would occupy and test whether
    SHA256(item) equals the UTXO's secret_hash.
      * A hash match is only possible for a spender who knows the preimage (a chance SHA-256
        collision is cryptographically negligible), so the rule is unambiguous even when the redeem
        and refund owners use identical script types.
      * No match (or nothing to test) -> REFUND by elimination; the signature must then verify
        against refund_script.

    C5 uses exactly the same rule (its redeem / refund owners and its preimage position are those of
    C4), so validate_c5_spend() calls this with label="C5" -- the label only changes the wording of
    the error messages.

    Returns (path, preimage_or_None, verify_script, reason):
      path          'redeem' | 'refund' | 'invalid'
      preimage      the confirmed preimage, only when path == 'redeem'
      verify_script the script the caller must verify the signature against
      reason        only when path == 'invalid' (the UTXO itself is malformed, or the preimage size is
                    outside the consensus bounds); an ordinary failed spend is reported by the caller
    """
    secret_hash = _as_bytes(utxo.get("secret_hash"))
    if len(secret_hash) != 32:
        return "invalid", None, None, f"{label} UTXO has missing or invalid secret_hash"
    refund_script = _as_bytes(utxo.get("refund_script"))
    if not refund_script:
        return "invalid", None, None, f"{label} UTXO has missing refund_script"

    candidate = _extract_c4_redeem_candidate(tx, input_index, utxo)
    if candidate is not None and hashlib.sha256(candidate).digest() == secret_hash:
        if not (HASHLOCK_MIN_PREIMAGE_SIZE <= len(candidate) <= HASHLOCK_MAX_PREIMAGE_SIZE):
            return "invalid", None, None, (
                f"{label} redeem preimage size {len(candidate)} bytes outside consensus bounds "
                f"[{HASHLOCK_MIN_PREIMAGE_SIZE}, {HASHLOCK_MAX_PREIMAGE_SIZE}]"
            )
        return "redeem", candidate, _as_bytes(utxo.get("script_pubkey")), ""
    return "refund", None, refund_script, ""


def validate_c4_spend(tx: Transaction, input_index: int, utxo: dict, current_height: int,
                      current_block_time: int) -> Tuple[bool, str, Optional[bytes], bool]:
    """
    Full C4 spend validation: resolve the path, then apply that path's time rule. The signature is NOT
    checked here (as for every conditional type that stays the caller's verify_input_signature call);
    this decides (a) whether the attempt is valid so far and (b) which script and which is_hashlock
    flag the caller must use for the signature check.

    The two time rules are exact complements around expiry_time -- never both valid, never both
    invalid, for a well-formed UTXO. expiry_time is the LAST block at which REDEEM is valid:
        REDEEM  current <= expiry_time  (inclusive)
        REFUND  current >  expiry_time
    `current` is the height (time_mode 0x01) or the timestamp (0x02) of the block that will contain
    the spend. Block validation passes the block's own height / timestamp; the mempool passes "next
    block" (tip height + 1) and the tip's timestamp -- never the bare tip, or there would be a block
    in which neither path is valid.

    Returns (ok, reason, verify_script, is_hashlock_for_signature_check). On failure the last two are
    still returned when known (so the caller can log which path was attempted); ok=False means the
    caller must not go on to the signature check.
    """
    time_mode = utxo.get("time_mode")
    expiry_time = utxo.get("lock_time")  # C4 reuses the lock_time column as expiry_time
    if time_mode is None or expiry_time is None:
        return False, "C4 UTXO missing time_mode or expiry_time", None, False
    if time_mode == TIMELOCK_MODE_RESERVED:
        return False, "C4 UTXO has reserved/invalid time_mode 0x00", None, False
    if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        return False, f"C4 UTXO has unknown time_mode 0x{int(time_mode):02x}", None, False

    current = current_height if time_mode == TIMELOCK_MODE_HEIGHT else current_block_time
    unit = "height" if time_mode == TIMELOCK_MODE_HEIGHT else "timestamp"

    path, _preimage, verify_script, reason = resolve_c4_spend_path(tx, input_index, utxo)
    if path == "invalid":
        return False, reason, None, False

    if path == "redeem":
        if not redeem_open(current, expiry_time):
            return False, (
                f"C4 REDEEM rejected: {unit} {current} > expiry {expiry_time} "
                f"(expired -- only REFUND is valid now; the expiry itself was the last redeem block)"
            ), verify_script, True
        return True, "", verify_script, True

    # path == "refund"
    if not refund_open(current, expiry_time):
        return False, (
            f"C4 REFUND rejected: {unit} {current} <= expiry {expiry_time} "
            f"(not yet expired -- only REDEEM is valid now, and no matching "
            f"preimage was found for this spend)"
        ), verify_script, False
    return True, "", verify_script, False


def c4_active_path(utxo: dict, next_height: int, tip_block_time: int) -> str:
    """
    The path a spend of this C4 output would take if it were mined in the next block:
    'redeem' up to and including the expiry, 'refund' from expiry + 1 on. Display / wallet
    helper (listunspent, decoded transactions, the UTXOs window); consensus is validate_c4_spend().
    """
    expiry_time = utxo.get("lock_time")
    if expiry_time is None:
        return "refund"
    current = next_height if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT else tip_block_time
    return "redeem" if redeem_open(current, expiry_time) else "refund"


# ---------------------------------------------------------------------------
# C5: TIMELOCK + HASHLOCK + EXPIRY + REFUND
# ---------------------------------------------------------------------------

def validate_c5_spend(tx: Transaction, input_index: int, utxo: dict, current_height: int,
                      current_block_time: int) -> Tuple[bool, str, Optional[bytes], bool]:
    """
    Full C5 spend validation. Same contract and return shape as validate_c4_spend(): resolve which
    path the spend takes, apply that path's time rule, and tell the caller which script and which
    is_hashlock flag the signature check must use. The signature itself is checked by the caller.

    ONE shared clock (utxo["time_mode"]) governs both instants, giving three consecutive zones that
    neither overlap nor leave a gap:
        LOCKED  current <  lock_time                  nothing is spendable
        REDEEM  lock_time <= current <= expiry_time   owner = script_pubkey, needs the preimage
        REFUND  current >  expiry_time                owner = refund_script, no preimage
    (expiry_time is the LAST redeem block, inclusive; lock_time == expiry_time is a one-block window.)

    Column mapping on the stored UTXO: lock_time = START of the redeem window, expiry_time = its END.
    (C4 differs: it keeps its single expiry in lock_time.)

    The path is read from the spending data exactly as for C4 (resolve_c4_spend_path): the item at the
    preimage position hashes to secret_hash -> REDEEM, otherwise REFUND by elimination.
    `current` is the height / timestamp of the block that will contain the spend; the mempool passes
    "next block" (tip height + 1) and the tip's timestamp.
    """
    time_mode = utxo.get("time_mode")
    lock_time = utxo.get("lock_time")
    expiry_time = utxo.get("expiry_time")
    if time_mode is None or lock_time is None or expiry_time is None:
        return False, "C5 UTXO missing time_mode, lock_time or expiry_time", None, False
    if time_mode == TIMELOCK_MODE_RESERVED:
        return False, "C5 UTXO has reserved/invalid time_mode 0x00", None, False
    if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        return False, f"C5 UTXO has unknown time_mode 0x{int(time_mode):02x}", None, False
    if not lock_time <= expiry_time:
        # Unreachable for an output the parser accepted (it enforces this); kept so a corrupted row
        # can never be spent through a bogus window.
        return False, (f"C5 UTXO has lock_time {lock_time} > expiry_time {expiry_time} "
                       f"(empty redeem window)"), None, False

    current = current_height if time_mode == TIMELOCK_MODE_HEIGHT else current_block_time
    unit = "height" if time_mode == TIMELOCK_MODE_HEIGHT else "timestamp"

    path, _preimage, verify_script, reason = resolve_c4_spend_path(tx, input_index, utxo, label="C5")
    if path == "invalid":
        return False, reason, None, False

    if path == "redeem":
        if current < lock_time:
            return False, (
                f"C5 REDEEM rejected: {unit} {current} < lock_time {lock_time} "
                f"(still LOCKED -- nothing is spendable until the lock opens)"
            ), verify_script, True
        if not redeem_open(current, expiry_time):
            return False, (
                f"C5 REDEEM rejected: {unit} {current} > expiry {expiry_time} "
                f"(expired -- only REFUND is valid now; the expiry itself was the last redeem block)"
            ), verify_script, True
        return True, "", verify_script, True

    # path == "refund"
    if not refund_open(current, expiry_time):
        if current < lock_time:
            return False, (
                f"C5 REFUND rejected: {unit} {current} <= expiry {expiry_time} "
                f"(output is still in its LOCKED period until {lock_time}; "
                f"REFUND only opens after the expiry)"
            ), verify_script, False
        return False, (
            f"C5 REFUND rejected: {unit} {current} <= expiry {expiry_time} "
            f"(not yet expired -- only REDEEM is valid now, and no matching "
            f"preimage was found for this spend)"
        ), verify_script, False
    return True, "", verify_script, False


def c5_active_zone(utxo: dict, next_height: int, tip_block_time: int) -> str:
    """
    The zone a C5 output is in if a spend were mined in the next block: 'locked' before lock_time,
    'redeem' from lock_time up to and including expiry_time, 'refund' from expiry_time + 1 on. Display /
    wallet helper (listunspent, decoded transactions, the UTXOs window); consensus is
    validate_c5_spend().
    """
    lock_time = utxo.get("lock_time")
    expiry_time = utxo.get("expiry_time")
    if lock_time is None or expiry_time is None:
        return "locked"
    current = next_height if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT else tip_block_time
    if current < lock_time:
        return "locked"
    return "redeem" if redeem_open(current, expiry_time) else "refund"


def _classify_owner_script(script: Optional[bytes]) -> Optional[str]:
    """'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2wsh' | 'p2pk' for a spendable standard script, else None."""
    if not script:
        return None
    s = bytes(script)
    n = len(s)
    if pubkey_from_p2pk_script(s) is not None:
        return "p2pk"
    if n == 25 and s[0] == OP_DUP and s[1] == OP_HASH160 and s[2] == 0x14 \
            and s[23] == OP_EQUALVERIFY and s[24] == OP_CHECKSIG:
        return "p2pkh"
    if n == 23 and s[0] == OP_HASH160 and s[1] == 0x14 and s[22] == OP_EQUAL:
        return "p2sh"
    if n == 22 and s[0] == OP_0 and s[1] == 0x14:
        return "p2wpkh"
    if n == 34 and s[0] == OP_0 and s[1] == 0x20:
        return "p2wsh"
    return None


def check_c4_output_policy(out, next_height: int, last_block_time: int) -> Tuple[bool, str]:
    """
    MEMPOOL-ONLY standardness check for a newly created C4 output (never a consensus rule: a block
    holding such an output stays valid).

    Consensus only validates a C4 output when it is SPENT, so without this a user could create an
    output that can never be spent: an unsupported owner script, an expiry already in the past, a
    timestamp typed into the height field... These checks only stop honest wallets from burning funds.
    """
    if getattr(out, "condition_flag", 0) != COND_FLAG_HASHLOCK_EXPIRY:
        return True, ""
    redeem_kind = _classify_owner_script(out.script_pubkey)
    if redeem_kind not in ("p2pkh", "p2sh", "p2wpkh", "p2pk", "p2wsh"):
        return False, ("C4 redeem owner must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH "
                       "(other script types cannot carry the preimage; a P2WSH owner carries it as the "
                       "second-to-last witness item)")
    if _classify_owner_script(out.refund_script) is None:
        return False, "C4 refund_script must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH"
    if out.secret_hash is None or len(out.secret_hash) != 32:
        return False, "C4 secret_hash must be 32 bytes"
    if out.time_mode == TIMELOCK_MODE_HEIGHT:
        if out.lock_time >= LOCKTIME_THRESHOLD:
            return False, "C4 expiry looks like a timestamp but time_mode is block height"
        if out.lock_time < next_height:
            return False, (f"C4 expiry height {out.lock_time} is already past (next block is {next_height}; "
                           f"the expiry is the last block where REDEEM is valid)")
    elif out.time_mode == TIMELOCK_MODE_TIMESTAMP:
        if out.lock_time < LOCKTIME_THRESHOLD:
            return False, "C4 expiry looks like a block height but time_mode is timestamp"
        if out.lock_time <= last_block_time:
            return False, "C4 expiry timestamp is not in the future"
    else:
        return False, "C4 has invalid time_mode"
    return True, ""


def check_c5_output_policy(out, next_height: int, last_block_time: int) -> Tuple[bool, str]:
    """
    MEMPOOL-ONLY standardness check for a newly created C5 output (never a consensus rule). Same intent
    and the same owner-script rules as check_c4_output_policy: P2WSH is a valid redeem owner too (its
    preimage is the second-to-last witness item).

    Consensus (the parser) already guarantees lock_time <= expiry_time. This adds the wallet-protection
    rules consensus deliberately does not enforce: supported owner scripts, a plausible unit for BOTH
    instants, and an expiry that is still in the future. A lock_time that is already in the past is
    accepted on purpose: it is harmless (the redeem window is simply already open).
    """
    if getattr(out, "condition_flag", 0) != COND_FLAG_FULL:
        return True, ""
    redeem_kind = _classify_owner_script(out.script_pubkey)
    if redeem_kind not in ("p2pkh", "p2sh", "p2wpkh", "p2pk", "p2wsh"):
        return False, ("C5 redeem owner must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH "
                       "(other script types cannot carry the preimage)")
    if _classify_owner_script(out.refund_script) is None:
        return False, "C5 refund_script must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH"
    if out.secret_hash is None or len(out.secret_hash) != 32:
        return False, "C5 secret_hash must be 32 bytes"
    if out.lock_time is None or out.expiry_time is None:
        return False, "C5 requires both lock_time and expiry_time"
    if not out.lock_time <= out.expiry_time:
        return False, "C5 lock_time must not be after expiry_time"
    if out.time_mode == TIMELOCK_MODE_HEIGHT:
        if out.lock_time >= LOCKTIME_THRESHOLD or out.expiry_time >= LOCKTIME_THRESHOLD:
            return False, "C5 lock/expiry looks like a timestamp but time_mode is block height"
        if out.expiry_time < next_height:
            return False, (f"C5 expiry height {out.expiry_time} is already past (next block is {next_height}; "
                           f"the expiry is the last block where REDEEM is valid)")
    elif out.time_mode == TIMELOCK_MODE_TIMESTAMP:
        if out.lock_time < LOCKTIME_THRESHOLD or out.expiry_time < LOCKTIME_THRESHOLD:
            return False, "C5 lock/expiry looks like a block height but time_mode is timestamp"
        if out.expiry_time <= last_block_time:
            return False, "C5 expiry timestamp is not in the future"
    else:
        return False, "C5 has invalid time_mode"
    return True, ""


class BlockValidator:
    def __init__(self, blockchain: "Blockchain"):
        self.blockchain = blockchain

    def validate_block(self, block, utxo_set, height: Optional[int] = None,
                       prev_block=None) -> Tuple[bool, Optional[str]]:
        """
        Full validation of `block` against `utxo_set` (the state BEFORE the block).

        By default the block is judged as the next block on top of the live chain tip. verifychain
        passes `height` and `prev_block` to re-validate a block that is already in the chain, as the
        block at that height with that parent (everything that depends on the chain position --
        parent hash, timestamp, difficulty, reward, dust limit, lock heights -- then uses them).
        """
        try:
            if not block.transactions:
                return False, "Block has no transactions"

            if height is None:
                latest = self.blockchain.get_latest_block()
                height = self.blockchain.get_height()
                has_parent = bool(self.blockchain.blocks)
                next_height = height + 1 if has_parent else 0
                historical = False
            else:
                next_height = int(height)
                latest = prev_block
                height = next_height - 1
                has_parent = next_height > 0
                historical = True
                if has_parent and latest is None:
                    return False, "Parent block not available"

            if not has_parent:
                if block.hash() != GENESIS_HASH:
                    return False, "First block must be the canonical genesis"
                if block.header.prev_block_hash != "0" * 64:
                    return False, "Genesis prev hash must be zero"
            else:
                if block.hash() == GENESIS_HASH:
                    return False, "Cannot replace canonical genesis"
                if block.header.prev_block_hash != latest.hash():
                    return False, (
                        f"Invalid previous block hash: block.prev={block.header.prev_block_hash} "
                        f"but our tip (height {height}) is {latest.hash()}"
                    )
                if block.header.timestamp <= latest.header.timestamp:
                    return False, (
                        f"Block timestamp must be greater than previous block "
                        f"({block.header.timestamp} <= {latest.header.timestamp})"
                    )

            target = bits_to_target(block.header.bits)
            if not block.header.is_valid(target):
                return False, (
                    f"Block hash does not meet difficulty target "
                    f"(hash={block.hash()}, bits=0x{block.header.bits:08x})"
                )

            if next_height >= BITCOIN_RETARGET_HEIGHT:
                # Periods >= 9: exact Bitcoin retarget, and it IS enforced -- the
                # block's bits must match the computed value exactly, like Bitcoin.
                required_bits = self.blockchain.difficulty_manager.required_bits(
                    self.blockchain.get_block_at_height, next_height,
                    prev_bits=(latest.header.bits if historical and latest is not None else None),
                )
                if required_bits is not None and block.header.bits != required_bits:
                    return False, (
                        f"Block bits 0x{block.header.bits:08x} does not match the required "
                        f"difficulty 0x{required_bits:08x} for height {next_height} "
                        f"(Bitcoin-style retarget, enforced from height {BITCOIN_RETARGET_HEIGHT})"
                    )
            else:
                # Periods 0-8: unchanged -- not enforced (early chain used genesis
                # bits, then POW_BITS_INITIAL); the block only has to meet its own
                # claimed target.
                expected_bits = self.blockchain.difficulty_manager.get_current_bits()
                if has_parent and not historical and block.header.bits != expected_bits:
                    log.debug(
                        "Block for height %d claims bits=0x%08x, node expects 0x%08x (accepted, not enforced)",
                        next_height, block.header.bits, expected_bits,
                    )

            if next_height >= MIN_DIFFICULTY_HEIGHT:
                diff = difficulty_from_bits(block.header.bits)
                if diff + 1e-12 < MIN_DIFFICULTY:
                    return False, (
                        f"Difficulty {diff} (bits=0x{block.header.bits:08x}) below minimum "
                        f"{MIN_DIFFICULTY} (enforced from height {MIN_DIFFICULTY_HEIGHT})"
                    )

            if not block.transactions[0].is_coinbase():
                return False, "First transaction is not coinbase"
            for i, tx in enumerate(block.transactions[1:], 1):
                if tx.is_coinbase():
                    return False, f"Coinbase transaction found at position {i}"

            block_txids = [tx.txid() for tx in block.transactions]
            if len(set(block_txids)) != len(block_txids):
                return False, "Block contains a duplicate transaction"

            calculated_merkle = self._calculate_merkle_root(block_txids)
            if calculated_merkle != block.header.merkle_root:
                return False, f"Invalid merkle root (expected {calculated_merkle})"

            current_height = next_height
            expected_reward = self.blockchain.halving_manager.get_block_reward(current_height)
            total_fees = 0
            block_time = block.header.timestamp
            # Every outpoint spent so far in this block: a coin can be spent only once per block.
            spent_in_block = set()
            # Parent / child transactions in the same block: a transaction may spend an output of ANOTHER
            # transaction of this block, but only of one that comes EARLIER in the block (1=A->B, 4=B->C,
            # 13=C->D is fine; C->D placed before B->C is not). `earlier` holds exactly the transactions
            # before the one being checked (the coinbase included, so that spending it is refused with
            # its own message), `position` where every transaction of the block sits.
            position = {txid: i for i, txid in enumerate(block_txids)}
            earlier = {block_txids[0]: block.transactions[0]}
            # Protocol rule with an activation height (constants.PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT): below it the
            # legacy lookup -- the whole block, in any order -- applies unchanged.
            enforce_order = current_height >= PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT
            if not enforce_order:
                earlier = {block_txids[i]: tx for i, tx in enumerate(block.transactions)}

            for tx_index, tx in enumerate(block.transactions[1:], 1):
                for txin in (tx.vin if enforce_order else ()):
                    parent_index = position.get(txin.prev_txid)
                    if parent_index is not None and parent_index >= tx_index:
                        return False, (
                            f"Transaction {block_txids[tx_index]} (index {tx_index}) spends an output of "
                            f"transaction {txin.prev_txid} (index {parent_index}), which does not come before "
                            f"it in the block: a parent must come before its child"
                        )
                valid, reason = self.validate_transaction(
                    tx, utxo_set, None, current_height, block_time,
                    spent_in_block=spent_in_block, block_outputs=earlier,
                )
                if not valid:
                    return False, f"Transaction {tx.txid()} (index {tx_index}) invalid: {reason}"
                input_value = self._get_transaction_input_value(tx, utxo_set, None, block_outputs=earlier)
                output_value = sum(vout.value for vout in tx.vout)
                total_fees += input_value - output_value
                if enforce_order:
                    earlier[block_txids[tx_index]] = tx

            coinbase_value = sum(vout.value for vout in block.transactions[0].vout)
            max_reward = expected_reward + total_fees
            if coinbase_value > max_reward:
                return False, f"Coinbase reward {coinbase_value} exceeds allowed {max_reward}"

            for tx in block.transactions:
                ok, reason = self._validate_outputs_policy(tx, current_height)
                if not ok:
                    return False, reason

            return True, None
        except Exception as e:
            log.exception("Exception while validating block")
            return False, f"Exception during validation: {type(e).__name__}: {e}"

    def _validate_outputs_policy(self, tx: Transaction, height: Optional[int] = None) -> Tuple[bool, Optional[str]]:
        # height < DUST_LIMIT_HEIGHT: none; TMSG tx: 1 Teno; other tx: DUST_LIMIT
        dust_limit = dust_limit_for_tx(tx, height)
        for idx, vout in enumerate(tx.vout):
            spk = vout.script_pubkey or b""
            if spk and spk[0] == OP_RETURN:
                data_size = max(0, len(spk) - 1)
                if data_size > OP_RETURN_MAX_SIZE:
                    return False, f"OP_RETURN output {idx} exceeds max size: {data_size} > {OP_RETURN_MAX_SIZE}"
                continue
            if vout.condition_flag == COND_FLAG_TIMELOCK:
                if vout.time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                    return False, f"Invalid TIMELOCK time_mode on output {idx}"
                if vout.lock_time is None:
                    return False, f"TIMELOCK output {idx} missing lock_time"
            elif vout.condition_flag == COND_FLAG_HASHLOCK:
                if vout.secret_hash is None or len(vout.secret_hash) != 32:
                    return False, f"HASHLOCK output {idx} requires 32-byte secret_hash"
            elif vout.condition_flag == COND_FLAG_TIMELOCK_HASHLOCK:
                if vout.time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                    return False, f"Invalid C3 time_mode on output {idx}"
                if vout.lock_time is None:
                    return False, f"C3 output {idx} missing lock_time"
                if vout.secret_hash is None or len(vout.secret_hash) != 32:
                    return False, f"C3 output {idx} requires 32-byte secret_hash"
            elif vout.condition_flag == COND_FLAG_HASHLOCK_EXPIRY:
                if vout.time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                    return False, f"Invalid C4 time_mode on output {idx}"
                if vout.lock_time is None:
                    return False, f"C4 output {idx} missing expiry_time"
                if vout.secret_hash is None or len(vout.secret_hash) != 32:
                    return False, f"C4 output {idx} requires 32-byte secret_hash"
                if not vout.refund_script:
                    return False, f"C4 output {idx} requires a non-empty refund_script"
            elif vout.condition_flag == COND_FLAG_FULL:
                if vout.time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
                    return False, f"Invalid C5 time_mode on output {idx}"
                if vout.lock_time is None or vout.expiry_time is None:
                    return False, f"C5 output {idx} missing lock_time or expiry_time"
                if not vout.lock_time <= vout.expiry_time:
                    return False, f"C5 output {idx} has lock_time > expiry_time (empty redeem window)"
                if vout.secret_hash is None or len(vout.secret_hash) != 32:
                    return False, f"C5 output {idx} requires 32-byte secret_hash"
                if not vout.refund_script:
                    return False, f"C5 output {idx} requires a non-empty refund_script"
            elif vout.condition_flag >= 0xC0:
                return False, f"Unknown conditional flag 0x{vout.condition_flag:02x}"
            if vout.value < dust_limit:
                return False, f"Output {idx} value {vout.value} below dust limit {dust_limit} (height {height})"
        return True, None

    def validate_transaction(
        self,
        tx: Transaction,
        utxo_set,
        block_transactions: List[Transaction] = None,
        current_height: int = None,
        current_block_time: int = None,
        spent_in_block: Optional[set] = None,
        check_policy: Optional[bool] = None,
        block_outputs: Optional[dict] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        `block_outputs`: {txid: Transaction} of the transactions of the block that come BEFORE this one.
        An input that is not in the UTXO set may spend an output of one of them (a child spending its
        parent inside the same block); a transaction that comes later or is not in the block does not
        count. When it is omitted, `block_transactions` (the whole block) is used instead and only the
        transactions in front of `tx` are taken from it, so the order rule holds for that caller too.

        `spent_in_block`: the outpoints already spent by earlier transactions of the block being
        validated; a transaction spending one of them is a double spend inside the block. The
        outpoints this transaction spends are added to it once the transaction is valid.

        Context: when `current_height` is given it is the height of the block that holds the
        transaction (block validation, consensus). When it is omitted the transaction is judged as
        a candidate for the NEXT block (tip height + 1, tip timestamp) -- the mempool view -- and
        the mempool-only output policy (check_c4_output_policy) applies too. `check_policy`
        overrides that default. The next-block context matters for C4, whose redeem and refund
        paths are strict complements around the expiry.
        """
        if tx.is_coinbase():
            return False, "Coinbase transaction not allowed outside block context"
        if not tx.vin:
            return False, "No inputs"
        if not tx.vout:
            return False, "No outputs"

        # The same coin can not be an input twice in one transaction (its value would be counted twice)
        outpoints = [(txin.prev_txid, txin.vout) for txin in tx.vin]
        if len(set(outpoints)) != len(outpoints):
            dup = next(op for op in outpoints if outpoints.count(op) > 1)
            return False, f"Duplicate input {dup[0]}:{dup[1]} in the same transaction"
        if spent_in_block is not None:
            for txid_, vout_ in outpoints:
                if (txid_, vout_) in spent_in_block:
                    return False, f"Double spend of {txid_}:{vout_} inside the block"

        block_context = current_height is not None
        if current_height is None:
            current_height = self.blockchain.get_height()
        if current_block_time is None:
            latest = self.blockchain.get_latest_block()
            current_block_time = latest.header.timestamp if latest else 0
        # Height C4/C5 compare its expiry with: the block's own height, or "next block" for a candidate.
        c4_height = current_height if block_context else current_height + 1
        if check_policy is None:
            check_policy = not block_context

        if block_outputs is None:
            block_outputs = self._earlier_in_block(tx, block_transactions)

        input_sum = 0
        for idx, txin in enumerate(tx.vin):
            utxo = utxo_set.get_utxo(txin.prev_txid, txin.vout)
            if not utxo and block_outputs:
                prev_tx = block_outputs.get(txin.prev_txid)
                if prev_tx is not None:
                    if prev_tx.is_coinbase():
                        return False, "Cannot spend coinbase from same block"
                    if isinstance(txin.vout, int) and 0 <= txin.vout < len(prev_tx.vout):
                        # The coin exists only once its transaction is in the block, so its rules (time
                        # lock reached, preimage, C4 / C5 path, signature) are judged right here, at THIS
                        # block's height and time -- the same as for any confirmed coin.
                        utxo = utxo_from_output(prev_tx.vout[txin.vout], current_height, False)
            if not utxo:
                return False, f"Missing UTXO {txin.prev_txid}:{txin.vout}"

            ok, reason = validate_conditional_spend(utxo, current_height, current_block_time)
            if not ok:
                return False, reason
            cflag = int(utxo.get("condition_flag") or 0)
            # C4 has two owners: which script must sign this input, and whether its unlocking data
            # carries a preimage, depends on the spend path (decided below); everything else has one.
            sig_script = None
            sig_hashlock = None
            if cflag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK):
                ok, reason = validate_hashlock_spend(tx, idx, utxo)
                if not ok:
                    return False, reason
            elif cflag == COND_FLAG_HASHLOCK_EXPIRY:
                ok, reason, sig_script, sig_hashlock = validate_c4_spend(
                    tx, idx, utxo, c4_height, current_block_time)
                if not ok:
                    return False, reason
            elif cflag == COND_FLAG_FULL:
                # C5: three zones (locked / redeem / refund) on one clock, two owners -- same
                # "next block" context as C4 for a candidate, the block's own context otherwise.
                ok, reason, sig_script, sig_hashlock = validate_c5_spend(
                    tx, idx, utxo, c4_height, current_block_time)
                if not ok:
                    return False, reason

            if utxo.get("is_coinbase", False):
                utxo_height = utxo.get("height", -1)
                if utxo_height >= 0:
                    confirmations = current_height - utxo_height + 1
                    if confirmations < COINBASE_MATURITY:
                        return False, f"Spending immature coinbase (need {COINBASE_MATURITY} confirmations)"

            ok, reason = verify_input_signature(tx, idx, utxo, script_override=sig_script,
                                                is_hashlock_override=sig_hashlock)
            if not ok:
                return False, reason

            input_sum += utxo["value"]

        ok, reason = self._validate_outputs_policy(tx, current_height)
        if not ok:
            return False, reason

        if check_policy:
            for out_idx, vout in enumerate(tx.vout):
                ok, why = check_c4_output_policy(vout, c4_height, current_block_time)
                if not ok:
                    return False, f"Output {out_idx} rejected by C4 output policy: {why}"
                ok, why = check_c5_output_policy(vout, c4_height, current_block_time)
                if not ok:
                    return False, f"Output {out_idx} rejected by C5 output policy: {why}"

        output_sum = sum(vout.value for vout in tx.vout)
        if output_sum > input_sum:
            return False, "Outputs exceed inputs"
        if spent_in_block is not None:
            spent_in_block.update(outpoints)
        return True, None

    def _calculate_merkle_root(self, txids: List[str]) -> str:
        if not txids:
            return "0" * 64
        from ..utils.crypto import sha256d
        level = [bytes.fromhex(txid)[::-1] for txid in txids]
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            next_level = []
            for i in range(0, len(level), 2):
                next_level.append(sha256d(level[i] + level[i + 1]))
            level = next_level
        return level[0][::-1].hex()

    @staticmethod
    def _earlier_in_block(tx: Transaction, block_transactions: Optional[List[Transaction]]) -> dict:
        """{txid: Transaction} of the transactions of `block_transactions` in front of `tx` (all of them
        when `tx` is not in the list). Transactions behind it can not be spent by it."""
        earlier = {}
        if not block_transactions:
            return earlier
        own_txid = tx.txid()
        for other in block_transactions:
            other_txid = other.txid()
            if other_txid == own_txid:
                break
            earlier[other_txid] = other
        return earlier

    def _get_transaction_input_value(self, tx: Transaction, utxo_set, block_transactions: Optional[List[Transaction]],
                                     block_outputs: Optional[dict] = None) -> int:
        if block_outputs is None:
            block_outputs = self._earlier_in_block(tx, block_transactions)
        total = 0
        for txin in tx.vin:
            utxo = utxo_set.get_utxo(txin.prev_txid, txin.vout)
            if utxo:
                total += utxo["value"]
            elif block_outputs:
                prev_tx = block_outputs.get(txin.prev_txid)
                if prev_tx is not None and isinstance(txin.vout, int) and 0 <= txin.vout < len(prev_tx.vout):
                    total += prev_tx.vout[txin.vout].value
        return total
