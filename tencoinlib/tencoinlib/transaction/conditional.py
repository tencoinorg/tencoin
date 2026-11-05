# tencoinlib/transaction/conditional.py
"""
Conditional outputs C1..C5: state, policy checks and SPENDING.

Locking side (creating an output) lives in ``TransactionBuilder.add_*_output`` and the
``*TxOut`` classes in core.py. C2 has its own, older spending module (hashlock.py). This
module is the UNLOCKING side for the flag types

    C1 0xC1  TIMELOCK                              owner signs once the lock is open
    C2 0xC2  HASHLOCK                              owner signs + preimage
    C3 0xC3  TIMELOCK + HASHLOCK                   owner signs + preimage, once the lock is open
    C4 0xC4  HASHLOCK + EXPIRY + REFUND            REDEEM (owner + preimage) until expiry,
                                                   then REFUND (refund owner, no preimage)
    C5 0xC5  TIMELOCK + HASHLOCK + EXPIRY + REFUND LOCKED -> REDEEM -> REFUND on one clock

and everything needed to reason about them (zones, node-style descriptions, the node's
mempool output policy).

Unlocking data (the preimage is always the item right before the script, if any)
--------------------------------------------------------------------------------
    owner         without preimage (C1, refund)        with preimage (C2, C3, redeem)
    P2WPKH        witness [sig, pubkey]                witness [sig, pubkey, preimage]
    P2PKH         scriptSig <sig> <pubkey>             scriptSig <sig> <pubkey> <preimage>
    P2PK          scriptSig <sig>                      scriptSig <sig> <preimage>
    P2WSH         witness [.., sigs.., script]         witness [.., sigs.., preimage, script]
    P2SH          scriptSig <.. sigs..> <script>       scriptSig <.. sigs..> <preimage> <script>
    P2SH-P2WPKH   scriptSig <redeem>, witness          witness [sig, pubkey, preimage]
                  [sig, pubkey]

C4/C5 have NO explicit path marker: the node hashes the item at the preimage position and
treats the spend as REDEEM if it equals ``secret_hash``, otherwise as REFUND. So a refund
simply omits the preimage.

Time semantics: ``current`` is the height / timestamp of the block that will CONTAIN the
spend. Pass ``current_height`` = tip height + 1 and ``current_time`` = the tip block's
timestamp (that is what the node's mempool and ``listunspent`` use). Near a boundary the
mined block can still differ, so keep a safety margin.

Typical use
-----------
    result = spend_conditional(
        utxo,                       # from rpc.list_unspent_conditional(...) or a parsed output
        private_key,                # or a list of keys (multisig)
        destination="tc1q...",
        secret=tcs_secret,          # REDEEM / C2 / C3.  Omit it for REFUND (C4/C5).
        current_height=tip + 1, current_time=tip_block_time,
    )
    rpc.send_raw_transaction(result.raw_transaction)

NEVER log a whole secret (see secret.py): log at most its hash.
"""

import hmac
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Tuple, Union

from ..constants import (
    COND_FLAG_FULL,
    COND_FLAG_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_TIMELOCK,
    COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAGS,
    COND_TYPE_NAMES,
    DUST_LIMIT,
    HASHLOCK_HASH_SIZE,
    HASHLOCK_MAX_PREIMAGE,
    HASHLOCK_MIN_PREIMAGE,
    LOCKTIME_THRESHOLD,
    MAX_LOCK_TIME,
    MIN_RELAY_FEE,
    PATH_LOCKED,
    PATH_OPEN,
    PATH_REDEEM,
    PATH_REFUND,
    TIMELOCK_MODE_HEIGHT,
    TIMELOCK_MODE_TIMESTAMP,
)
from ..utils import hash160, sha256
from .address import AddressError, address_to_script, script_to_address
from .builder import TransactionBuilder, TransactionBuilderError
from .core import Transaction, TxIn, TxOut, parse_transaction
from .fee import FeeCalculator
from .hashlock import (
    HashlockError,
    InvalidHashlockSecretError,
    finalize_hashlock_spend,
    prepare_hashlock_secret,
)
from .script import owner_script_kind
from .signer import (
    LegacySigner,
    SegWitSigner,
    SigningError,
    _is_multisig_script,
    _key_bytes,
    _parse_multisig_script,
    _push_data,
    _sign_multisig,
)

__all__ = [
    "ConditionalError",
    "InvalidConditionalUTXOError",
    "ConditionalSpendBuildError",
    "ConditionalSpendSigningError",
    "ConditionalPathError",
    "ConditionalUTXO",
    "ConditionalSpendResult",
    "normalize_conditional_utxo",
    "conditional_utxo_from_output",
    "spend_zone",
    "describe_condition",
    "describe_state",
    "check_conditional_output_policy",
    "resolve_spend_path",
    "build_conditional_spend",
    "sign_conditional_input",
    "finalize_conditional_spend",
    "spend_conditional",
]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class ConditionalError(HashlockError):
    """Base class for all conditional-output spend errors (also a HashlockError)."""


class InvalidConditionalUTXOError(ConditionalError, ValueError):
    """UTXO is not a usable C1..C5 output (wrong flag, missing/bad fields, unsupported owner)."""


class ConditionalSpendBuildError(ConditionalError, ValueError):
    """Bad destination / amount / fee, or the transaction cannot be built."""


class ConditionalSpendSigningError(ConditionalError, SigningError):
    """Signing failed (no key owns the chosen path, missing script, outpoint mismatch, ...)."""


class ConditionalPathError(ConditionalError, ValueError):
    """The requested spend path is not open at the given chain position (or is inconsistent)."""


# ---------------------------------------------------------------------------
# UTXO model
# ---------------------------------------------------------------------------

class ConditionalUTXO(NamedTuple):
    txid: str
    vout: int
    value: int
    flag: int                      # 0xC1..0xC5
    script_pubkey: bytes           # the (redeem) owner script
    time_mode: Optional[int]       # 0x01 / 0x02, None for C2
    lock_time: Optional[int]       # C1/C3/C5: start of the lock. None for C2/C4
    expiry_time: Optional[int]     # C4/C5: last REDEEM block / timestamp. None otherwise
    secret_hash: Optional[bytes]   # C2..C5
    refund_script: Optional[bytes] # C4/C5

    @property
    def condition_flag(self) -> int:
        return self.flag

    @property
    def type_name(self) -> str:
        return COND_TYPE_NAMES[self.flag]

    @property
    def needs_preimage_always(self) -> bool:
        """True for C2/C3 (every spend needs the preimage)."""
        return self.flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK)

    @property
    def has_refund_path(self) -> bool:
        return self.flag in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL)


class ConditionalSpendResult(NamedTuple):
    tx: Transaction
    raw_transaction: str    # hex, ready for sendrawtransaction
    txid: str
    fee: int                # Tenos
    amount: int             # Tenos sent to the destination
    change: int             # Tenos returned to change_address (0 if none)
    flag: int               # 0xC1..0xC5
    path: str               # "open" | "redeem" | "refund"
    secret_hash: Optional[str]   # hex, None for C1


_SCRIPT_KEYS = ("script_pubkey", "scriptPubKey", "scriptpubkey")
_HASH_KEYS = ("secret_hash", "hashlock", "hash")
_NAME_TO_FLAG = {name: flag for flag, name in COND_TYPE_NAMES.items()}


def _hex_or_bytes(value: Any, what: str) -> Optional[bytes]:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            return bytes.fromhex(value.strip())
        except ValueError:
            raise InvalidConditionalUTXOError(f"{what} is not valid hex") from None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise InvalidConditionalUTXOError(f"{what} must be bytes or hex, got {type(value).__name__}")


def _mode_value(value: Any, what: str) -> int:
    """0x01/0x02 or the node's names ('block_height', 'timestamp', ...) -> 1 / 2."""
    if isinstance(value, bool):
        raise InvalidConditionalUTXOError(f"{what} is invalid: {value!r}")
    if isinstance(value, int):
        if value in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
            return value
        raise InvalidConditionalUTXOError(f"{what} 0x{value:02x} is not a valid time mode (1 or 2)")
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("block_height", "height", "blockheight"):
            return TIMELOCK_MODE_HEIGHT
        if v in ("timestamp", "unix_timestamp", "time"):
            return TIMELOCK_MODE_TIMESTAMP
    raise InvalidConditionalUTXOError(f"{what} is not a valid time mode: {value!r}")


def _time_int(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= MAX_LOCK_TIME):
        raise InvalidConditionalUTXOError(f"{what} must be an integer in 0..{MAX_LOCK_TIME}, got {value!r}")
    return value


def normalize_conditional_utxo(utxo: Union[Mapping, ConditionalUTXO]) -> ConditionalUTXO:
    """
    Validate a C1..C5 UTXO dict and return it in canonical form.

    Accepted sources: a dict you build yourself, a ``listunspent`` entry (``amount``,
    ``scriptPubKey``, ``lock_type``, ``lock_mode`` / ``expiry_mode`` names,
    ``refund_address`` ...) or the dict from ``conditional_utxo_from_output()``.

    Required: ``txid``, ``vout``, ``value`` (or ``amount``), the redeem-owner script
    (``script_pubkey`` / ``scriptPubKey``, or ``address`` / ``redeem_address``), the type
    (``condition_flag`` as int, or ``lock_type`` as the node's name) and the fields of that
    type: C1 ``time_mode`` + ``lock_time``; C2 ``secret_hash``; C3 both; C4 ``secret_hash`` +
    ``time_mode`` + ``expiry_time`` + ``refund_script`` / ``refund_address``; C5 all of them.
    For C4 the expiry may also arrive as ``lock_time`` (the node stores it in that column).

    Raises:
        InvalidConditionalUTXOError
    """
    if isinstance(utxo, ConditionalUTXO):
        return utxo
    if not isinstance(utxo, Mapping):
        raise InvalidConditionalUTXOError("utxo must be a dict")

    # --- type ---
    flag = utxo.get("condition_flag")
    if flag is None:
        name = utxo.get("lock_type") or utxo.get("type")
        if name is not None:
            flag = _NAME_TO_FLAG.get(str(name).strip().lower())
            if flag is None:
                raise InvalidConditionalUTXOError(f"Unknown conditional lock_type: {name!r}")
    if isinstance(flag, bool) or not isinstance(flag, int) or flag not in COND_FLAGS:
        raise InvalidConditionalUTXOError(
            f"Not a conditional UTXO: condition_flag/lock_type is {flag!r} (expected 0xC1..0xC5)"
        )

    # --- outpoint & value ---
    txid = utxo.get("txid")
    if not isinstance(txid, str) or len(txid) != 64:
        raise InvalidConditionalUTXOError("txid must be a 64-char hex string")
    try:
        bytes.fromhex(txid)
    except ValueError:
        raise InvalidConditionalUTXOError("txid is not valid hex") from None
    vout = utxo.get("vout")
    value = utxo.get("value", utxo.get("amount"))
    if isinstance(vout, bool) or not isinstance(vout, int) or vout < 0:
        raise InvalidConditionalUTXOError(f"Invalid vout: {vout!r}")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise InvalidConditionalUTXOError(f"Invalid value (Tenos, positive int): {value!r}")

    # --- redeem owner script ---
    script = None
    for k in _SCRIPT_KEYS:
        if utxo.get(k) is not None:
            script = _hex_or_bytes(utxo[k], k)
            break
    if script is None:
        addr = utxo.get("address") or utxo.get("redeem_address")
        if addr:
            try:
                script = address_to_script(addr)
            except AddressError as exc:
                raise InvalidConditionalUTXOError(f"Invalid address: {exc}") from exc
    if not script:
        raise InvalidConditionalUTXOError("UTXO has no script_pubkey (or address)")
    if owner_script_kind(script) is None:
        raise InvalidConditionalUTXOError(
            "Unsupported owner script: must be P2PKH, P2PK (valid key), P2SH, P2WPKH or P2WSH"
        )

    # --- secret hash ---
    secret_hash = None
    if flag != COND_FLAG_TIMELOCK:
        raw_hash = None
        for k in _HASH_KEYS:
            if utxo.get(k) is not None:
                raw_hash = utxo[k]
                break
        if raw_hash is None:
            raise InvalidConditionalUTXOError(
                "UTXO has no secret_hash: it is required to verify the secret before signing"
            )
        secret_hash = _hex_or_bytes(raw_hash, "secret_hash")
        if len(secret_hash) != HASHLOCK_HASH_SIZE:
            raise InvalidConditionalUTXOError(f"secret_hash must be exactly {HASHLOCK_HASH_SIZE} bytes")

    # --- times ---
    time_mode = lock_time = expiry_time = None
    if flag != COND_FLAG_HASHLOCK:
        mode_raw = utxo.get("time_mode")
        if mode_raw is None:
            mode_raw = utxo.get("lock_mode") if flag != COND_FLAG_HASHLOCK_EXPIRY else None
        if mode_raw is None:
            mode_raw = utxo.get("expiry_mode") or utxo.get("lock_mode")
        if mode_raw is None:
            raise InvalidConditionalUTXOError("UTXO has no time_mode")
        time_mode = _mode_value(mode_raw, "time_mode")

        if flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_FULL):
            if utxo.get("lock_time") is None:
                raise InvalidConditionalUTXOError("UTXO has no lock_time")
            lock_time = _time_int(utxo["lock_time"], "lock_time")
        if flag in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL):
            raw_exp = utxo.get("expiry_time")
            if raw_exp is None and flag == COND_FLAG_HASHLOCK_EXPIRY:
                raw_exp = utxo.get("lock_time")      # node DB convention for C4
            if raw_exp is None:
                raise InvalidConditionalUTXOError("UTXO has no expiry_time")
            expiry_time = _time_int(raw_exp, "expiry_time")
        if flag == COND_FLAG_FULL and lock_time > expiry_time:
            raise InvalidConditionalUTXOError(
                f"C5 UTXO has lock_time {lock_time} > expiry_time {expiry_time} (empty redeem window)"
            )

    # --- refund owner ---
    refund_script = None
    if flag in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL):
        refund_script = _hex_or_bytes(utxo.get("refund_script"), "refund_script")
        if not refund_script and utxo.get("refund_address"):
            try:
                refund_script = address_to_script(utxo["refund_address"])
            except AddressError as exc:
                raise InvalidConditionalUTXOError(f"Invalid refund_address: {exc}") from exc
        if not refund_script:
            raise InvalidConditionalUTXOError("UTXO has no refund_script (or refund_address)")
        if owner_script_kind(refund_script) is None:
            raise InvalidConditionalUTXOError(
                "Unsupported refund owner script: must be P2PKH, P2PK (valid key), P2SH, P2WPKH or P2WSH"
            )

    return ConditionalUTXO(
        txid.lower(), vout, value, flag, script, time_mode, lock_time, expiry_time,
        secret_hash, refund_script,
    )


def conditional_utxo_from_output(txid: str, vout: int, out: TxOut, **extra: Any) -> Dict[str, Any]:
    """
    Build the UTXO dict for a parsed conditional output.

        funding = parse_transaction(rpc.get_raw_transaction(txid))
        utxo = conditional_utxo_from_output(funding.txid(), 0, funding.vout[0])

    ``extra`` is merged in (use it for ``redeem_script`` / ``witness_script`` etc.).
    """
    flag = getattr(out, "condition_flag", 0)
    if flag not in COND_FLAGS:
        raise InvalidConditionalUTXOError("output is not a conditional output (C1..C5)")
    d: Dict[str, Any] = {
        "txid": txid, "vout": vout, "value": out.value,
        "condition_flag": flag, "script_pubkey": out.script_pubkey.hex(),
    }
    if out.time_mode is not None:
        d["time_mode"] = out.time_mode
    if out.lock_time is not None:
        d["lock_time"] = out.lock_time
    if out.expiry_time is not None:
        d["expiry_time"] = out.expiry_time
    if out.secret_hash is not None:
        d["secret_hash"] = out.secret_hash.hex()
    if out.refund_script is not None:
        d["refund_script"] = out.refund_script.hex()
    d.update(extra)
    return d


# ---------------------------------------------------------------------------
# State: zones, descriptions, output policy
# ---------------------------------------------------------------------------

def _timing(obj) -> Tuple[int, Optional[int], Optional[int], Optional[int]]:
    """(flag, time_mode, lock, expiry) of a ConditionalUTXO, a conditional TxOut or a dict."""
    if isinstance(obj, Mapping):
        obj = normalize_conditional_utxo(obj)
    flag = getattr(obj, "condition_flag", 0)
    if flag not in COND_FLAGS:
        raise InvalidConditionalUTXOError("not a conditional output (C1..C5)")
    return flag, obj.time_mode, obj.lock_time, obj.expiry_time


def spend_zone(obj, current_height: Optional[int] = None,
               current_time: Optional[int] = None) -> Optional[str]:
    """
    Which spend zone a conditional output is in right now.

        C1, C3   "locked"  (current < lock_time)  or  "open"
        C2       "open"    (a preimage is always needed)
        C4       "redeem"  (current <= expiry)    or  "refund"
        C5       "locked"  (current < lock_time),  "redeem"  or  "refund" (current > expiry)

    The same names the node reports as ``active_path``. ``current`` is the height of the
    block that will contain the spend (tip + 1) in height mode, or the tip block's
    timestamp in timestamp mode. Returns None if the needed ``current_*`` was not given.

    ``obj`` may be a conditional ``TxOut``, a ``ConditionalUTXO`` or a UTXO dict.
    """
    flag, mode, lock, expiry = _timing(obj)
    if flag == COND_FLAG_HASHLOCK:
        return PATH_OPEN
    cur = current_height if mode == TIMELOCK_MODE_HEIGHT else current_time
    if cur is None:
        return None
    if flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        return PATH_LOCKED if cur < lock else PATH_OPEN
    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        return PATH_REDEEM if cur <= expiry else PATH_REFUND
    # C5
    if cur > expiry:
        return PATH_REFUND
    if cur < lock:
        return PATH_LOCKED
    return PATH_REDEEM


def _iso(ts: int) -> Optional[str]:
    from datetime import datetime, timezone
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _mode_name(mode: Optional[int]) -> str:
    if mode == TIMELOCK_MODE_HEIGHT:
        return "block_height"
    if mode == TIMELOCK_MODE_TIMESTAMP:
        return "timestamp"
    return "unknown" if mode is None else f"unknown(0x{int(mode):02x})"


_PREIMAGE_SIZE = {"min": HASHLOCK_MIN_PREIMAGE, "max": HASHLOCK_MAX_PREIMAGE}


def describe_condition(obj, current_height: Optional[int] = None,
                       current_time: Optional[int] = None, *, verbosity: int = 1) -> Dict[str, Any]:
    """
    The ``condition`` object of a conditional output, computed locally. It is the same object the node puts
    under ``vout[n].condition`` in ``gettransaction`` / ``getrawtransaction`` / ``decoderawtransaction`` /
    ``getblock`` (the library's tests compare the two for every type).

    ``verbosity`` 1 (default) is the basic object, 2 adds the decoded scripts and the spelled-out rules:

        C1  type, lock_type, flag, lock_mode, lock_time, requires_preimage (False)  [datetime]
            v2: spendable_when
        C2  type, lock_type, flag, secret_hash, requires_preimage (True)
            v2: hash_algo, preimage_size, unlock_layout
        C3  type, lock_type, flag, lock_mode, lock_time, secret_hash, requires_preimage (True)  [datetime]
            v2: spendable_when, hash_algo, preimage_size, unlock_layout
        C4  type, lock_type, flag, secret_hash, expiry_mode, expiry_time, lock_mode, lock_time (= expiry),
            redeem_address, refund_address, refund_script, requires_preimage (True = the redeem path)  [datetime]
            v2: redeem_scriptPubKey, refund_scriptPubKey, paths, preimage_size, owners  [expiry_datetime]
        C5  type, lock_type, flag, secret_hash, lock_mode, lock_time, expiry_mode, expiry_time, redeem_address,
            refund_address, refund_script, requires_preimage (True)  [lock_datetime, expiry_datetime]
            v2: redeem_scriptPubKey, refund_scriptPubKey, paths (locked / redeem / refund), hash_algo,
                preimage_size, owners

    ``flag`` is the hex string (``"0xc4"``), ``lock_mode`` / ``expiry_mode`` are ``"block_height"`` or
    ``"timestamp"``. The node does NOT put the live zone in this object (it is in ``vout[].state`` at
    verbosity 3 and in ``listunspent``); pass ``current_height`` / ``current_time`` to add an ``active_path``
    key here as a library extension (``"locked"`` / ``"redeem"`` / ``"refund"`` for C4/C5). Use
    ``describe_state()`` for the node's own ``state`` object.

    Works on a conditional ``TxOut``, a ``ConditionalUTXO`` or a UTXO dict.
    """
    from .decode import describe_script, legacy_address, script_address, unlock_layout

    flag, mode, lock, expiry = _timing(obj)
    if isinstance(obj, Mapping):
        obj = normalize_conditional_utxo(obj)
    name = COND_TYPE_NAMES[flag]
    mname = _mode_name(mode)
    sh = obj.secret_hash.hex() if obj.secret_hash is not None else None
    cond: Dict[str, Any] = {"type": name, "lock_type": name, "flag": f"0x{flag:02x}"}

    def add_datetime(value):
        if mode == TIMELOCK_MODE_TIMESTAMP and value:
            text = _iso(value)
            if text:
                cond["datetime"] = text

    if flag == COND_FLAG_TIMELOCK:
        cond.update(lock_mode=mname, lock_time=lock, requires_preimage=False)
        add_datetime(lock)
        if verbosity >= 2:
            cond["spendable_when"] = "current >= lock_time"
    elif flag == COND_FLAG_HASHLOCK:
        cond.update(secret_hash=sh, requires_preimage=True)
        if verbosity >= 2:
            cond.update(hash_algo="sha256", preimage_size=dict(_PREIMAGE_SIZE),
                        unlock_layout=unlock_layout(obj.script_pubkey))
    elif flag == COND_FLAG_TIMELOCK_HASHLOCK:
        cond.update(lock_mode=mname, lock_time=lock, secret_hash=sh, requires_preimage=True)
        add_datetime(lock)
        if verbosity >= 2:
            cond.update(spendable_when="current >= lock_time AND preimage", hash_algo="sha256",
                        preimage_size=dict(_PREIMAGE_SIZE), unlock_layout=unlock_layout(obj.script_pubkey))
    else:
        refund = obj.refund_script
        redeem_addr = legacy_address(obj.script_pubkey)
        refund_addr = legacy_address(refund) if refund else None
        if flag == COND_FLAG_HASHLOCK_EXPIRY:
            cond.update(secret_hash=sh, expiry_mode=mname, expiry_time=expiry,
                        lock_mode=mname, lock_time=expiry)
            add_datetime(expiry)
        else:
            cond.update(secret_hash=sh, lock_mode=mname, lock_time=lock,
                        expiry_mode=mname, expiry_time=expiry)
        cond.update(redeem_address=redeem_addr, refund_address=refund_addr,
                    refund_script=refund.hex() if refund else None, requires_preimage=True)
        if flag == COND_FLAG_FULL and mode == TIMELOCK_MODE_TIMESTAMP:
            for key, value in (("lock_datetime", lock), ("expiry_datetime", expiry)):
                if value:
                    text = _iso(value)
                    if text:
                        cond[key] = text
        if verbosity >= 2:
            r_addr = script_address(obj.script_pubkey) or redeem_addr
            f_addr = (script_address(refund) or refund_addr) if refund else None
            cond["redeem_scriptPubKey"] = describe_script(obj.script_pubkey)
            cond["refund_scriptPubKey"] = describe_script(refund) if refund else None
            if flag == COND_FLAG_HASHLOCK_EXPIRY:
                cond["paths"] = {
                    "redeem": {"owner": "redeem", "valid_when": "current <= expiry_time", "needs_preimage": True,
                               "unlock_layout": unlock_layout(obj.script_pubkey)},
                    "refund": {"owner": "refund", "valid_when": "current > expiry_time", "needs_preimage": False},
                }
                cond["preimage_size"] = dict(_PREIMAGE_SIZE)
                if mode == TIMELOCK_MODE_TIMESTAMP and expiry:
                    text = _iso(expiry)
                    if text:
                        cond["expiry_datetime"] = text
            else:
                cond["paths"] = {
                    "locked": {"owner": None, "valid_when": "current < lock_time", "needs_preimage": False,
                               "spendable": False},
                    "redeem": {"owner": "redeem", "valid_when": "lock_time <= current <= expiry_time",
                               "needs_preimage": True, "unlock_layout": unlock_layout(obj.script_pubkey)},
                    "refund": {"owner": "refund", "valid_when": "current > expiry_time", "needs_preimage": False},
                }
                cond["hash_algo"] = "sha256"
                cond["preimage_size"] = dict(_PREIMAGE_SIZE)
            cond["owners"] = [{"role": "redeem", "address": r_addr}, {"role": "refund", "address": f_addr}]
        zone = spend_zone(obj, current_height, current_time)
        if zone is not None:
            cond["active_path"] = zone
    return cond


def _remaining(mode: Optional[int], target: int, next_height: int, tip_time: int) -> Dict[str, Any]:
    if mode == TIMELOCK_MODE_HEIGHT:
        return {"unit": "blocks", "value": max(0, int(target) - next_height)}
    return {"unit": "seconds", "value": max(0, int(target) - tip_time)}


def describe_state(obj, next_height: int, tip_time: int, unspent: Optional[bool] = True) -> Dict[str, Any]:
    """
    The node's ``vout[].state`` object (``gettransaction`` / ``getrawtransaction`` at verbosity 3): is the
    output unspent and, for a conditional one, what a spend in the NEXT block would meet.

        C1, C3  locked (bool) and, while locked, unlocks_in {unit, value}
        C2      only ``unspent``
        C4      active_path ("redeem" | "refund") and, while REDEEM is open, refund_opens_in
        C5      active_path ("locked" | "redeem" | "refund"), unlocks_in while locked,
                refund_opens_in until the expiry (counted to expiry + 1, the first refund block)

    ``unlocks_in`` / ``refund_opens_in`` are ``{"unit": "blocks" | "seconds", "value": n}``: blocks counted from
    ``next_height`` (tip + 1), seconds from ``tip_time`` (the tip block's timestamp). Pass ``unspent=False``
    for a spent output (the object is then just ``{"unspent": false}``).
    """
    state: Dict[str, Any] = {"unspent": unspent}
    if not unspent:
        return state
    flag, mode, lock, expiry = _timing(obj)
    current = next_height if mode == TIMELOCK_MODE_HEIGHT else tip_time
    if flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        locked = current < lock
        state["locked"] = locked
        if locked:
            state["unlocks_in"] = _remaining(mode, lock, next_height, tip_time)
    elif flag == COND_FLAG_HASHLOCK_EXPIRY:
        zone = spend_zone(obj, next_height, tip_time)
        state["active_path"] = zone
        if zone == PATH_REDEEM:
            state["refund_opens_in"] = _remaining(mode, expiry + 1, next_height, tip_time)
    elif flag == COND_FLAG_FULL:
        zone = spend_zone(obj, next_height, tip_time)
        state["active_path"] = zone
        if zone == PATH_LOCKED:
            state["unlocks_in"] = _remaining(mode, lock, next_height, tip_time)
        if zone in (PATH_LOCKED, PATH_REDEEM):
            state["refund_opens_in"] = _remaining(mode, expiry + 1, next_height, tip_time)
    return state


def check_conditional_output_policy(out: TxOut, next_height: int,
                                    last_block_time: int) -> Tuple[bool, str]:
    """
    The node's MEMPOOL-ONLY standardness check for a NEW C4 / C5 output
    (``check_c4_output_policy`` / ``check_c5_output_policy``). Returns ``(ok, reason)``.

    Consensus only validates a C4/C5 output when it is SPENT, so without this check an
    output that can never be spent (unsupported owner script, expiry already in the past,
    a timestamp typed into a height field ...) would be accepted into a block and the funds
    lost. The node's mempool refuses such outputs; run this before you broadcast.
    Outputs of any other type always pass.

    Args:
        out:             the output to check.
        next_height:     tip height + 1.
        last_block_time: timestamp of the tip block.
    """
    flag = getattr(out, "condition_flag", 0)
    if flag not in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL):
        return True, ""
    label = "C4" if flag == COND_FLAG_HASHLOCK_EXPIRY else "C5"
    if owner_script_kind(out.script_pubkey) is None:
        return False, (f"{label} redeem owner must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH "
                       "(multisig owners: preimage sits right before the redeem/witness script)")
    if owner_script_kind(out.refund_script) is None:
        return False, f"{label} refund_script must be P2PKH, P2PK (valid key), P2SH, P2WPKH or P2WSH"
    if out.secret_hash is None or len(out.secret_hash) != HASHLOCK_HASH_SIZE:
        return False, f"{label} secret_hash must be 32 bytes"

    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        expiry, times = out.expiry_time, [out.expiry_time]
    else:
        if out.lock_time > out.expiry_time:
            return False, "C5 lock_time must not be after expiry_time"
        expiry, times = out.expiry_time, [out.lock_time, out.expiry_time]

    if out.time_mode == TIMELOCK_MODE_HEIGHT:
        if any(t >= LOCKTIME_THRESHOLD for t in times):
            return False, (f"{label} expiry looks like a timestamp but time_mode is block height"
                           if label == "C4" else
                           "C5 lock/expiry looks like a timestamp but time_mode is block height")
        if expiry < next_height:
            return False, (f"{label} expiry height {expiry} is already past "
                           f"(next block is {next_height}; no block can still redeem)")
    elif out.time_mode == TIMELOCK_MODE_TIMESTAMP:
        if any(t < LOCKTIME_THRESHOLD for t in times):
            return False, (f"{label} expiry looks like a block height but time_mode is timestamp"
                           if label == "C4" else
                           "C5 lock/expiry looks like a block height but time_mode is timestamp")
        if expiry <= last_block_time:
            return False, f"{label} expiry timestamp is not in the future"
    else:
        return False, f"{label} has invalid time_mode"
    return True, ""


# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------

def resolve_spend_path(
    utxo: Union[Mapping, ConditionalUTXO],
    secret: Union[str, bytes, bytearray, None] = None,
    path: Optional[str] = None,
    current_height: Optional[int] = None,
    current_time: Optional[int] = None,
) -> str:
    """
    Decide how an input will spend this UTXO: ``"open"`` (C1/C2/C3), ``"redeem"`` or
    ``"refund"`` (C4/C5), and check it against the chain position when one is given.

    * ``path`` None: C4/C5 → REDEEM if a secret is given, otherwise REFUND (the node makes
      the same decision from the spending data). When the chain position is given the
      zone must agree.
    * C2/C3 always need the secret; C1 never does; REFUND never includes one.
    * With ``current_height`` / ``current_time`` a closed zone raises ConditionalPathError
      (e.g. spending a C3 before its lock, REDEEM after expiry, REFUND before expiry,
      anything while LOCKED) instead of producing a transaction the node will refuse.

    Raises:
        InvalidConditionalUTXOError, ConditionalPathError
    """
    u = normalize_conditional_utxo(utxo)
    if path not in (None, PATH_OPEN, PATH_REDEEM, PATH_REFUND):
        raise ConditionalPathError(f"path must be None, 'open', 'redeem' or 'refund', got {path!r}")

    if u.flag in (COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        if path in (PATH_REDEEM, PATH_REFUND):
            raise ConditionalPathError(
                f"{u.type_name} (0x{u.flag:02x}) has a single spend path ('open'); "
                f"'{path}' only exists for C4/C5"
            )
        chosen = PATH_OPEN
    else:
        if path == PATH_OPEN:
            raise ConditionalPathError(
                f"{u.type_name} (0x{u.flag:02x}) has two paths: use 'redeem' or 'refund'"
            )
        chosen = path or (PATH_REDEEM if secret is not None else PATH_REFUND)

    needs_secret = u.flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) or chosen == PATH_REDEEM
    if needs_secret and secret is None:
        raise InvalidHashlockSecretError(
            f"a secret is required to spend this output ({u.type_name}, path '{chosen}')"
        )

    zone = spend_zone(u, current_height, current_time)
    if zone is not None:
        if zone == PATH_LOCKED:
            raise ConditionalPathError(
                f"{u.type_name} output is still LOCKED (lock_time {u.lock_time}): nothing can be spent yet"
            )
        if u.flag in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL) and zone != chosen:
            if zone == PATH_REFUND:
                raise ConditionalPathError(
                    f"REDEEM is closed: the output expired after {u.expiry_time}; only REFUND is valid now"
                )
            raise ConditionalPathError(
                f"REFUND is not open yet: it starts after expiry {u.expiry_time}; only REDEEM is valid now"
            )
    return chosen


# ---------------------------------------------------------------------------
# Unlocking data per owner type
# ---------------------------------------------------------------------------

_DUMMY_SIG = b"\x00" * 73
_DUMMY_PUB = b"\x00" * 33


def _script_data(u: ConditionalUTXO, utxo: Mapping, path: str):
    """(owner_script, redeem_script, witness_script) of the owner that signs this path."""
    if path == PATH_REFUND:
        return (u.refund_script,
                _hex_or_bytes(utxo.get("refund_redeem_script"), "refund_redeem_script") if isinstance(utxo, Mapping) else None,
                _hex_or_bytes(utxo.get("refund_witness_script"), "refund_witness_script") if isinstance(utxo, Mapping) else None)
    return (u.script_pubkey,
            _hex_or_bytes(utxo.get("redeem_script"), "redeem_script") if isinstance(utxo, Mapping) else None,
            _hex_or_bytes(utxo.get("witness_script"), "witness_script") if isinstance(utxo, Mapping) else None)


def _unlock_layout(kind: str, redeem_script: Optional[bytes], witness_script: Optional[bytes]) -> str:
    """Concrete layout of the unlocking data; raises for missing / unsupported scripts."""
    if kind in ("p2wpkh", "p2pkh", "p2pk"):
        return kind
    if kind == "p2wsh":
        if not witness_script:
            raise ConditionalSpendSigningError("P2WSH owner: the UTXO needs 'witness_script'")
        if _is_multisig_script(witness_script):
            return "p2wsh-multisig"
        if len(witness_script) == 25 and witness_script[:3] == b"\x76\xa9\x14" and witness_script[23:] == b"\x88\xac":
            return "p2wsh-p2pkh"
        raise ConditionalSpendSigningError(
            "P2WSH owner: only multisig and P2PKH witness scripts can be signed by this library"
        )
    if kind == "p2sh":
        if not redeem_script:
            raise ConditionalSpendSigningError("P2SH owner: the UTXO needs 'redeem_script'")
        if len(redeem_script) == 22 and redeem_script[:2] == b"\x00\x14":
            return "p2sh-p2wpkh"
        if _is_multisig_script(redeem_script):
            return "p2sh-multisig"
        if len(redeem_script) == 25 and redeem_script[:3] == b"\x76\xa9\x14" and redeem_script[23:] == b"\x88\xac":
            return "p2sh-p2pkh"
        raise ConditionalSpendSigningError(
            "P2SH owner: only multisig, P2PKH and P2WPKH redeem scripts can be signed by this library"
        )
    raise ConditionalSpendSigningError(f"unsupported owner type {kind!r}")


def _estimate_unlock(layout: str, preimage_len: Optional[int],
                     redeem_script: Optional[bytes], witness_script: Optional[bytes]):
    """Dummy (script_sig, witness) of the right SIZE, for the fee estimate."""
    pre = [b"\x00" * preimage_len] if preimage_len else []
    pre_push = b"".join(_push_data(p) for p in pre)
    if layout == "p2wpkh":
        return b"", [_DUMMY_SIG, _DUMMY_PUB] + pre
    if layout == "p2pkh":
        return _push_data(_DUMMY_SIG) + _push_data(_DUMMY_PUB) + pre_push, []
    if layout == "p2pk":
        return _push_data(_DUMMY_SIG) + pre_push, []
    if layout == "p2wsh-p2pkh":
        return b"", [_DUMMY_SIG, _DUMMY_PUB] + pre + [witness_script]
    if layout == "p2wsh-multisig":
        m, _ = _parse_multisig_script(witness_script)
        return b"", [b""] + [_DUMMY_SIG] * m + pre + [witness_script]
    if layout == "p2sh-p2wpkh":
        return _push_data(redeem_script), [_DUMMY_SIG, _DUMMY_PUB] + pre
    if layout == "p2sh-p2pkh":
        return (_push_data(_DUMMY_SIG) + _push_data(_DUMMY_PUB) + pre_push
                + _push_data(redeem_script)), []
    if layout == "p2sh-multisig":
        m, _ = _parse_multisig_script(redeem_script)
        return (b"\x00" + b"".join(_push_data(_DUMMY_SIG) for _ in range(m)) + pre_push
                + _push_data(redeem_script)), []
    raise ConditionalSpendSigningError(f"unsupported layout {layout!r}")


def _normalise_keys(private_keys) -> List[bytes]:
    if isinstance(private_keys, (bytes, bytearray, str)):
        private_keys = [private_keys]
    try:
        keys = [_key_bytes(k) for k in private_keys]
    except TypeError:
        raise ConditionalSpendSigningError("private_key must be a key or a list of keys") from None
    except SigningError as exc:
        raise ConditionalSpendSigningError(f"invalid private key: {exc}") from exc
    if not keys:
        raise ConditionalSpendSigningError("no private key given")
    return keys


def _find_hash_key(keys: List[bytes], target: bytes, allow_uncompressed: bool):
    from ..keys.pubkey import public_key_for_hash160
    for k in keys:
        try:
            pub = public_key_for_hash160(k, target, allow_uncompressed=allow_uncompressed)
        except Exception:
            continue
        if pub is not None:
            return k, pub
    return None, None


def _sign_legacy(tx, idx, script_code, key) -> bytes:
    from ..keys.ec import sign
    return sign(key, LegacySigner.legacy_digest(tx, idx, script_code, 1)) + b"\x01"


def _build_unlock(tx: Transaction, idx: int, value: int, kind: str, owner: bytes,
                  keys: List[bytes], preimage: Optional[bytes],
                  redeem_script: Optional[bytes], witness_script: Optional[bytes]):
    """Sign for the owner and return (script_sig, witness)."""
    from ..keys.ec import privkey_to_pubkey, sign

    layout = _unlock_layout(kind, redeem_script, witness_script)
    pre = [preimage] if preimage is not None else []
    pre_push = b"".join(_push_data(p) for p in pre)
    no_key = ConditionalSpendSigningError(
        "None of the given private keys owns this path "
        "(the key does not match the owner script)"
    )

    if layout == "p2wpkh":
        key, pub = _find_hash_key(keys, owner[2:], allow_uncompressed=False)
        if key is None:
            raise no_key
        code = b"\x76\xa9\x14" + owner[2:] + b"\x88\xac"
        sig = SegWitSigner.create_witness_signature(tx, idx, key, code, value)
        return b"", [sig, pub] + pre

    if layout == "p2pkh":
        key, pub = _find_hash_key(keys, owner[3:23], allow_uncompressed=True)
        if key is None:
            raise no_key
        sig = _sign_legacy(tx, idx, owner, key)
        return _push_data(sig) + _push_data(pub) + pre_push, []

    if layout == "p2pk":
        pubkey = owner[1:-1]
        for k in keys:
            if privkey_to_pubkey(k, compressed=(len(pubkey) == 33)) == pubkey:
                return _push_data(_sign_legacy(tx, idx, owner, k)) + pre_push, []
        raise no_key

    if layout.startswith("p2wsh"):
        if sha256(witness_script) != owner[2:]:
            raise ConditionalSpendSigningError("witness_script does not hash to the P2WSH owner script")
        if layout == "p2wsh-multisig":
            digest = SegWitSigner.bip143_digest(tx, idx, witness_script, value)
            sigs = _sign_multisig(keys, digest, witness_script)
            return b"", [b""] + sigs + pre + [witness_script]
        key, pub = _find_hash_key(keys, witness_script[3:23], allow_uncompressed=False)
        if key is None:
            raise no_key
        sig = SegWitSigner.create_witness_signature(tx, idx, key, witness_script, value)
        return b"", [sig, pub] + pre + [witness_script]

    # P2SH family
    if hash160(redeem_script) != owner[2:22]:
        raise ConditionalSpendSigningError("redeem_script does not hash to the P2SH owner script")
    if layout == "p2sh-p2wpkh":
        key, pub = _find_hash_key(keys, redeem_script[2:], allow_uncompressed=False)
        if key is None:
            raise no_key
        code = b"\x76\xa9\x14" + redeem_script[2:] + b"\x88\xac"
        sig = SegWitSigner.create_witness_signature(tx, idx, key, code, value)
        return _push_data(redeem_script), [sig, pub] + pre
    if layout == "p2sh-p2pkh":
        key, pub = _find_hash_key(keys, redeem_script[3:23], allow_uncompressed=True)
        if key is None:
            raise no_key
        sig = _sign_legacy(tx, idx, redeem_script, key)
        return _push_data(sig) + _push_data(pub) + pre_push + _push_data(redeem_script), []
    # p2sh-multisig
    digest = LegacySigner.legacy_digest(tx, idx, redeem_script, 1)
    sigs = _sign_multisig(keys, digest, redeem_script)
    return (b"\x00" + b"".join(_push_data(s) for s in sigs) + pre_push
            + _push_data(redeem_script)), []


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def build_conditional_spend(
    utxo: Union[Mapping, ConditionalUTXO],
    destination: str,
    amount: Optional[int] = None,
    fee: Optional[int] = None,
    secret: Union[str, bytes, bytearray, None] = None,
    *,
    path: Optional[str] = None,
    fee_rate: Optional[int] = None,
    change_address: Optional[str] = None,
    current_height: Optional[int] = None,
    current_time: Optional[int] = None,
) -> Transaction:
    """
    Build the UNSIGNED transaction spending one C1..C5 UTXO.

    Args:
        utxo:           see normalize_conditional_utxo(). For P2SH / P2WSH owners add
                        ``redeem_script`` / ``witness_script`` (and for the REFUND owner
                        ``refund_redeem_script`` / ``refund_witness_script``).
        destination:    address receiving ``amount``.
        amount:         Tenos to send. None = sweep: everything minus the fee.
        fee:            exact fee in Tenos. None = estimate from ``fee_rate``
                        (default FeeCalculator.DEFAULT_FEE_RATE per vbyte, floor MIN_RELAY_FEE).
        secret:         validated against the UTXO's hash when given (needed for C2/C3 and
                        the REDEEM path; its real size is used for the fee estimate).
        path:           None / "open" / "redeem" / "refund" — see resolve_spend_path().
        change_address: required when ``amount`` leaves >= DUST_LIMIT behind.
        current_height, current_time: chain position of the block that will contain the
                        spend (tip+1 / tip block time). Optional; when given, a closed zone
                        raises ConditionalPathError.

    A remainder below DUST_LIMIT is added to the fee.

    Raises:
        InvalidConditionalUTXOError, InvalidHashlockSecretError, ConditionalPathError,
        ConditionalSpendBuildError
    """
    u = normalize_conditional_utxo(utxo)
    chosen = resolve_spend_path(u if not isinstance(utxo, Mapping) else utxo,
                                secret, path, current_height, current_time)

    preimage_len = None
    if u.flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) or chosen == PATH_REDEEM:
        preimage_len = HASHLOCK_MAX_PREIMAGE
        if secret is not None:
            prepared = prepare_hashlock_secret(secret)
            if not hmac.compare_digest(prepared.hash, u.secret_hash):
                raise InvalidHashlockSecretError(
                    "SHA256(preimage) does not match the secret_hash of this UTXO (wrong secret)"
                )
            preimage_len = len(prepared.preimage)

    try:
        dest_script = address_to_script(destination)
        change_script = address_to_script(change_address) if change_address else None
    except (AddressError, ValueError) as exc:
        raise ConditionalSpendBuildError(f"Invalid address: {exc}") from exc

    for name, v in (("amount", amount), ("fee", fee)):
        if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v < 0):
            raise ConditionalSpendBuildError(f"{name} must be a non-negative integer (Tenos), got {v!r}")
    if amount is not None and amount < DUST_LIMIT:
        raise ConditionalSpendBuildError(f"amount {amount} is below the dust limit ({DUST_LIMIT})")

    # --- fee ---------------------------------------------------------------
    if fee is None:
        rate = FeeCalculator.DEFAULT_FEE_RATE if fee_rate is None else fee_rate
        if isinstance(rate, bool) or not isinstance(rate, int) or rate <= 0:
            raise ConditionalSpendBuildError(f"fee_rate must be a positive integer, got {rate!r}")
        owner, redeem_s, witness_s = _script_data(u, utxo, chosen)
        try:
            layout = _unlock_layout(owner_script_kind(owner), redeem_s, witness_s)
            script_sig, witness = _estimate_unlock(layout, preimage_len, redeem_s, witness_s)
        except ConditionalSpendSigningError as exc:
            raise ConditionalSpendBuildError(str(exc)) from exc
        outs = [TxOut(max(amount or u.value, 1), dest_script)]
        if amount is not None and change_script:
            outs.append(TxOut(DUST_LIMIT, change_script))
        probe = Transaction(version=1, vin=[TxIn(u.txid, u.vout, script_sig=script_sig, witness=witness)],
                            vout=outs)
        fee = max(probe.calculate_vsize() * rate, MIN_RELAY_FEE)

    # --- amounts -----------------------------------------------------------
    if fee >= u.value:
        raise ConditionalSpendBuildError(f"Fee ({fee}) exceeds or equals UTXO value ({u.value})")
    if amount is None:
        amount = u.value - fee
        if amount < DUST_LIMIT:
            raise ConditionalSpendBuildError(
                f"Nothing left after fee: UTXO {u.value} - fee {fee} = {amount} (< dust {DUST_LIMIT})"
            )
    leftover = u.value - amount - fee
    if leftover < 0:
        raise ConditionalSpendBuildError(f"Insufficient funds: UTXO {u.value} < amount {amount} + fee {fee}")
    if leftover >= DUST_LIMIT and not change_address:
        raise ConditionalSpendBuildError(
            f"{leftover} Tenos would be burned as extra fee: pass change_address, "
            "or omit amount to sweep the whole UTXO"
        )

    # --- assemble via the standard builder ----------------------------------
    try:
        b = TransactionBuilder()
        b.add_input(u.txid, u.vout, u.value, u.script_pubkey)
        b.add_output(destination, amount)
        if change_address and leftover >= DUST_LIMIT:
            b.set_change_address(change_address)
        b.set_fee(fee)
        tx, _ = b.build()
    except TransactionBuilderError as exc:
        raise ConditionalSpendBuildError(str(exc)) from exc
    return tx


# ---------------------------------------------------------------------------
# Sign
# ---------------------------------------------------------------------------

def sign_conditional_input(
    tx: Transaction,
    input_index: int,
    utxo: Union[Mapping, ConditionalUTXO],
    private_keys,
    secret: Union[str, bytes, bytearray, None] = None,
    *,
    path: Optional[str] = None,
    current_height: Optional[int] = None,
    current_time: Optional[int] = None,
) -> Transaction:
    """
    Sign input ``input_index`` of ``tx`` (in place) as a spend of a C1..C5 UTXO.

    ``private_keys`` is one key (bytes / hex / WIF) or a list of keys: the keys that own the
    chosen path are picked automatically (REDEEM / C1..C3 → the owner of ``script_pubkey``,
    REFUND → the owner of ``refund_script``); a key that matches is required. For
    multisig owners pass at least ``m`` matching keys.

    The preimage is placed right before the script (REDEEM, C2, C3); it is verified against
    the UTXO's ``secret_hash`` first. A REFUND never contains one. Other inputs are left
    untouched. Sign ordinary inputs with TransactionSigner BEFORE conditional inputs:
    TransactionSigner returns a copy that drops existing witnesses.

    Raises:
        InvalidConditionalUTXOError, InvalidHashlockSecretError, ConditionalPathError,
        ConditionalSpendSigningError
    """
    u = normalize_conditional_utxo(utxo)
    if not isinstance(input_index, int) or isinstance(input_index, bool) or not 0 <= input_index < len(tx.vin):
        raise ConditionalSpendSigningError(f"input_index {input_index!r} out of range")
    txin = tx.vin[input_index]
    if txin.prev_txid.lower() != u.txid or txin.vout != u.vout:
        raise ConditionalSpendSigningError(
            f"Input {input_index} spends {txin.prev_txid}:{txin.vout}, "
            f"but the given UTXO is {u.txid}:{u.vout}"
        )

    chosen = resolve_spend_path(u, secret, path, current_height, current_time)

    preimage = None
    if u.flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) or chosen == PATH_REDEEM:
        prepared = prepare_hashlock_secret(secret)
        if not hmac.compare_digest(prepared.hash, u.secret_hash):
            raise InvalidHashlockSecretError(
                "SHA256(preimage) does not match the secret_hash of this UTXO (wrong secret)"
            )
        preimage = prepared.preimage

    keys = _normalise_keys(private_keys)
    owner, redeem_s, witness_s = _script_data(u, utxo, chosen)
    kind = owner_script_kind(owner)
    try:
        script_sig, witness = _build_unlock(
            tx, input_index, u.value, kind, owner, keys, preimage, redeem_s, witness_s)
    except ConditionalSpendSigningError:
        raise
    except SigningError as exc:
        raise ConditionalSpendSigningError(str(exc)) from exc
    except Exception as exc:
        raise ConditionalSpendSigningError(f"Failed to sign input {input_index}: {exc}") from exc

    txin.script_sig = script_sig
    txin.witness = witness
    tx.has_witness = any(i.witness for i in tx.vin)
    return tx


def finalize_conditional_spend(tx: Transaction) -> str:
    """
    Last checks, then the raw transaction hex for ``sendrawtransaction``
    (same checks as ``finalize_hashlock_spend``: every input signed, no negative output,
    the serialization re-parses to the same txid).
    """
    return finalize_hashlock_spend(tx)


# ---------------------------------------------------------------------------
# One call
# ---------------------------------------------------------------------------

def spend_conditional(
    utxo: Union[Mapping, ConditionalUTXO],
    private_keys,
    destination: str,
    amount: Optional[int] = None,
    fee: Optional[int] = None,
    secret: Union[str, bytes, bytearray, None] = None,
    *,
    path: Optional[str] = None,
    fee_rate: Optional[int] = None,
    change_address: Optional[str] = None,
    current_height: Optional[int] = None,
    current_time: Optional[int] = None,
) -> ConditionalSpendResult:
    """
    Full spend of one C1..C5 UTXO with explicit private key(s): resolve the path, build,
    sign and finalize. See ``build_conditional_spend`` and ``sign_conditional_input``.
    """
    u = normalize_conditional_utxo(utxo)
    chosen = resolve_spend_path(utxo, secret, path, current_height, current_time)
    tx = build_conditional_spend(
        utxo, destination, amount=amount, fee=fee, secret=secret, path=chosen,
        fee_rate=fee_rate, change_address=change_address,
        current_height=current_height, current_time=current_time,
    )
    sign_conditional_input(tx, 0, utxo, private_keys, secret, path=chosen,
                           current_height=current_height, current_time=current_time)
    raw = finalize_conditional_spend(tx)

    total_out = sum(o.value for o in tx.vout)
    sent = tx.vout[0].value
    return ConditionalSpendResult(
        tx=tx,
        raw_transaction=raw,
        txid=tx.txid(),
        fee=u.value - total_out,
        amount=sent,
        change=total_out - sent,
        flag=u.flag,
        path=chosen,
        secret_hash=u.secret_hash.hex() if u.secret_hash is not None else None,
    )
