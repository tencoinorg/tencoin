# tencoinlib/rpc/conditional.py
"""
Typed views of the node's answers about transactions and conditional outputs (C1..C5).

The node describes a transaction the same way in ``gettransaction``, ``getrawtransaction``,
``decoderawtransaction`` and ``getblock`` (verbosity 2/3), and a spendable output in ``listunspent``. This
module turns those answers into small immutable objects with the node's own field names, a readable
``describe()`` and ``to_dict()``:

    Condition            vout[n].condition               (C1..C5, with the decoded rules at verbosity 2)
    OutputState          vout[n].state                   (verbosity 3: unspent? which path / zone is open? when does it change?)
    OutputInfo           vout[n]
    SpendInfo, PrevOut   vin[n].spend / vin[n].prevout   (verbosity 3)
    InputInfo            vin[n]                          (incl. the secret an input reveals)
    DecodedTransaction   a whole transaction
    BlockInfo            getblock (incl. conditional_outputs {c1..c5})
    ConditionalUnspent   one listunspent entry
    MempoolAcceptResult  one testmempoolaccept entry
    CreatedOutputTransaction   the answer of the create*output commands
    ChainPosition        where the next block is

Amounts: every integer amount in these objects is in **Tenos**. (The node itself reports ``listunspent``
amounts and fees in TEC floats; the client converts them, see ``rpc/units.py``.)

Every object keeps the node's untouched dictionary in ``.raw``.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

from ..constants import (
    COND_FLAG_FULL,
    COND_FLAG_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_TIMELOCK,
    COND_FLAG_TIMELOCK_HASHLOCK,
    COND_TYPE_NAMES,
)
from .units import tec_to_tenos

__all__ = [
    "Condition",
    "OutputState",
    "OutputInfo",
    "PrevOut",
    "SpendInfo",
    "InputInfo",
    "DecodedTransaction",
    "BlockInfo",
    "ConditionalUnspent",
    "MempoolAcceptResult",
    "CreatedOutputTransaction",
    "HashlockOutputResult",
    "TimelockOutputResult",
    "SignRawTransactionResult",
    "HDChainScan",
    "HDAccountScan",
    "ChainPosition",
    "parse_condition",
    "parse_state",
    "parse_vin",
    "parse_vout",
    "parse_decoded_transaction",
    "parse_block",
    "parse_conditional_unspent",
    "parse_mempool_accept",
    "parse_created_output",
    "parse_hd_scan",
]

_NAME_TO_FLAG = {name: flag for flag, name in COND_TYPE_NAMES.items()}

_LABELS = {
    COND_FLAG_TIMELOCK: "C1 TIMELOCK",
    COND_FLAG_HASHLOCK: "C2 HASHLOCK",
    COND_FLAG_TIMELOCK_HASHLOCK: "C3 TIMELOCK+HASHLOCK",
    COND_FLAG_HASHLOCK_EXPIRY: "C4 HASHLOCK+EXPIRY+REFUND",
    COND_FLAG_FULL: "C5 TIMELOCK+HASHLOCK+EXPIRY+REFUND",
}


class _Raw:
    """Mixin: ``obj["key"]`` reads the node's untouched dictionary."""

    def __getitem__(self, key):
        return self.raw[key]

    def get(self, key, default=None):
        return self.raw.get(key, default)


def _short(h: Optional[str]) -> str:
    return (h[:16] + "...") if h else "?"


# ---------------------------------------------------------------------------
# Condition
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Condition(_Raw):
    """
    The spending condition of one output, as the node reports it in ``vout[n].condition``.

    ``lock_type`` is the node's name (``timelock``, ``hashlock``, ``timelock_hashlock``,
    ``hashlock_expiry_refund``, ``timelock_hashlock_expiry_refund``); ``flag`` is the flag byte 0xC1..0xC5.
    Fields a type does not have are ``None``. For C4 the node repeats the expiry as ``lock_time`` /
    ``lock_mode``; here C4 only has ``expiry_*``.

    The node's verbosity-2 fields: ``spendable_when`` (C1, C3), ``hash_algo``, ``preimage_size``,
    ``unlock_layout`` (C2, C3), ``redeem_script_pubkey`` / ``refund_script_pubkey`` (decoded script dicts),
    ``paths`` and ``owners`` (C4, C5). ``active_path`` / ``requires_preimage`` in a ``listunspent`` entry are
    relative to the address that was queried.
    """
    lock_type: str
    lock_mode: Optional[str] = None          # "block_height" | "timestamp"  (C1, C3, C5)
    lock_time: Optional[int] = None          # C1, C3, C5
    lock_datetime: Optional[str] = None      # ISO-8601 UTC, timestamp mode
    secret_hash: Optional[str] = None        # hex, C2..C5
    expiry_mode: Optional[str] = None        # C4, C5
    expiry_time: Optional[int] = None        # C4, C5: the LAST block / timestamp at which REDEEM is valid
    expiry_datetime: Optional[str] = None
    redeem_address: Optional[str] = None     # C4, C5
    refund_address: Optional[str] = None     # C4, C5
    refund_script: Optional[str] = None      # hex, C4, C5 (exact: also right for a P2PK refund owner)
    active_path: Optional[str] = None        # "locked" | "redeem" | "refund" (listunspent)
    requires_preimage: Optional[bool] = None
    spendable_when: Optional[str] = None
    hash_algo: Optional[str] = None
    preimage_size: Optional[Dict[str, int]] = None
    unlock_layout: Optional[str] = None
    redeem_script_pubkey: Optional[Dict[str, Any]] = None
    refund_script_pubkey: Optional[Dict[str, Any]] = None
    paths: Optional[Dict[str, Any]] = None
    owners: Optional[List[Dict[str, Any]]] = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def flag(self) -> int:
        return _NAME_TO_FLAG[self.lock_type]

    @property
    def label(self) -> str:
        return _LABELS[self.flag]

    @property
    def has_refund_path(self) -> bool:
        return self.flag in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL)

    @property
    def is_locked(self) -> bool:
        """``active_path`` is ``"locked"`` (C5, nothing can be spent yet)."""
        return self.active_path == "locked"

    @property
    def is_redeemable(self) -> bool:
        """``active_path`` is ``"redeem"`` (C4/C5)."""
        return self.active_path == "redeem"

    @property
    def is_refundable(self) -> bool:
        """``active_path`` is ``"refund"`` (C4/C5)."""
        return self.active_path == "refund"

    @classmethod
    def from_output(cls, out, verbosity: int = 1) -> Optional["Condition"]:
        """The condition of a parsed ``TxOut`` (computed locally, identical to the node's); None for a standard output."""
        from ..transaction.conditional import describe_condition

        if getattr(out, "condition_flag", 0) == 0:
            return None
        return parse_condition(describe_condition(out, verbosity=verbosity))

    def to_dict(self) -> Dict[str, Any]:
        """Only the fields that are set, with the node's names (JSON-friendly)."""
        d: Dict[str, Any] = {"type": self.lock_type, "lock_type": self.lock_type}
        # C1, C3 and C4 have a single time: the node calls its ISO form plain "datetime";
        # only C5 (two times) uses "lock_datetime" / "expiry_datetime".
        single_date = self.flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY)
        renames = {"redeem_script_pubkey": "redeem_scriptPubKey", "refund_script_pubkey": "refund_scriptPubKey"}
        for key in ("lock_mode", "lock_time", "lock_datetime", "secret_hash", "expiry_mode", "expiry_time",
                    "expiry_datetime", "redeem_address", "refund_address", "refund_script", "active_path",
                    "requires_preimage", "spendable_when", "hash_algo", "preimage_size", "unlock_layout",
                    "redeem_script_pubkey", "refund_script_pubkey", "paths", "owners"):
            v = getattr(self, key)
            if v is None:
                continue
            if single_date and key in ("lock_datetime", "expiry_datetime"):
                d["datetime"] = v
            else:
                d[renames.get(key, key)] = v
        return d

    def describe(self) -> str:
        """One-line human-readable summary."""
        unit = "height" if "block_height" in (self.lock_mode, self.expiry_mode) else "time"

        def when(value, dt):
            return f"{value} ({dt})" if dt else f"{value}"

        f = self.flag
        if f == COND_FLAG_TIMELOCK:
            return f"{self.label}: spendable from {unit} {when(self.lock_time, self.lock_datetime)}"
        if f == COND_FLAG_HASHLOCK:
            return f"{self.label}: needs the preimage of {_short(self.secret_hash)}"
        if f == COND_FLAG_TIMELOCK_HASHLOCK:
            return (f"{self.label}: needs the preimage of {_short(self.secret_hash)}, "
                    f"from {unit} {when(self.lock_time, self.lock_datetime)}")
        redeem = (f"redeem {self.redeem_address} with the preimage of {_short(self.secret_hash)} "
                  f"up to {unit} {when(self.expiry_time, self.expiry_datetime)}")
        refund = f"refund to {self.refund_address} after that"
        state = f" [active: {self.active_path}]" if self.active_path else ""
        if f == COND_FLAG_HASHLOCK_EXPIRY:
            return f"{self.label}: {redeem}; {refund}{state}"
        return (f"{self.label}: locked until {unit} {when(self.lock_time, self.lock_datetime)}; "
                f"then {redeem}; {refund}{state}")


def parse_condition(data: Optional[Mapping[str, Any]]) -> Optional[Condition]:
    """
    Parse a node ``condition`` object (or a ``listunspent`` entry of a C4/C5 output, which carries
    ``lock_type``). Returns None for a standard output (``None`` / empty).

    Raises:
        ValueError: the object names an unknown ``lock_type``.
    """
    if not data:
        return None
    lock_type = data.get("lock_type") or data.get("type")
    if lock_type is None:
        return None
    if lock_type not in _NAME_TO_FLAG:
        raise ValueError(f"unknown conditional lock_type: {lock_type!r}")
    c4 = lock_type == "hashlock_expiry_refund"
    single = data.get("datetime")
    return Condition(
        lock_type=lock_type,
        lock_mode=None if c4 else data.get("lock_mode"),
        lock_time=None if c4 else data.get("lock_time"),
        lock_datetime=data.get("lock_datetime") or (single if lock_type in ("timelock", "timelock_hashlock") else None),
        secret_hash=data.get("secret_hash"),
        expiry_mode=data.get("expiry_mode"),
        expiry_time=data.get("expiry_time"),
        expiry_datetime=data.get("expiry_datetime") or (single if c4 else None),
        redeem_address=data.get("redeem_address"),
        refund_address=data.get("refund_address"),
        refund_script=data.get("refund_script"),
        active_path=data.get("active_path"),
        requires_preimage=data.get("requires_preimage"),
        spendable_when=data.get("spendable_when"),
        hash_algo=data.get("hash_algo"),
        preimage_size=data.get("preimage_size"),
        unlock_layout=data.get("unlock_layout"),
        redeem_script_pubkey=data.get("redeem_scriptPubKey"),
        refund_script_pubkey=data.get("refund_scriptPubKey"),
        paths=data.get("paths"),
        owners=data.get("owners"),
        raw=dict(data),
    )


# ---------------------------------------------------------------------------
# Output state (verbosity 3)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OutputState(_Raw):
    """
    ``vout[n].state`` (``gettransaction`` / ``getrawtransaction`` at verbosity 3), judged by the NEXT block.

    ``unspent`` None = not known. ``unspendable`` is set for an ``OP_RETURN`` output. C1/C3: ``locked`` (and
    ``unlocks_in``). C4/C5: ``active_path`` (``"locked"`` / ``"redeem"`` / ``"refund"``), ``unlocks_in`` while
    locked and ``refund_opens_in`` while REDEEM can still be used. ``*_in`` are ``{"unit": "blocks" |
    "seconds", "value": n}``.
    """
    unspent: Optional[bool] = None
    unspendable: bool = False
    locked: Optional[bool] = None
    unlocks_in: Optional[Dict[str, Any]] = None
    active_path: Optional[str] = None
    refund_opens_in: Optional[Dict[str, Any]] = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.raw)


def parse_state(data: Optional[Mapping[str, Any]]) -> Optional[OutputState]:
    if data is None:
        return None
    return OutputState(
        unspent=data.get("unspent"),
        unspendable=bool(data.get("unspendable", False)),
        locked=data.get("locked"),
        unlocks_in=data.get("unlocks_in"),
        active_path=data.get("active_path"),
        refund_opens_in=data.get("refund_opens_in"),
        raw=dict(data),
    )


# ---------------------------------------------------------------------------
# Outputs, inputs, transactions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OutputInfo(_Raw):
    """One decoded output (``vout[n]``): value in Tenos, its script and its condition (None for a standard output)."""
    n: int
    value: int
    script_pubkey: str                       # hex
    script: Optional[Dict[str, Any]] = None  # {asm, hex, type, address?} at verbosity >= 2
    script_type: Optional[str] = None        # pubkeyhash | scripthash | witness_v0_keyhash | witness_v0_scripthash | pubkey | nulldata | nonstandard
    address: Optional[str] = None
    condition: Optional[Condition] = None
    state: Optional[OutputState] = None      # verbosity 3 of gettransaction / getrawtransaction
    tmsg: Optional[Dict[str, Any]] = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def is_conditional(self) -> bool:
        return self.condition is not None

    def to_dict(self) -> Dict[str, Any]:
        d = dict(self.raw)
        d["condition"] = self.condition.to_dict() if self.condition else None
        return d


def parse_vout(vout: List[Mapping[str, Any]]) -> List[OutputInfo]:
    """Parse the ``vout`` array of ``gettransaction`` / ``getrawtransaction`` / ``decoderawtransaction`` / ``getblock``."""
    result = []
    for i, o in enumerate(vout or []):
        spk = o.get("scriptPubKey", "")
        script = spk if isinstance(spk, dict) else None
        result.append(OutputInfo(
            n=o.get("n", i),
            value=o.get("value", 0),
            script_pubkey=script["hex"] if script else spk,
            script=script,
            script_type=script.get("type") if script else o.get("scriptType"),
            address=script.get("address") if script else o.get("address"),
            condition=parse_condition(o.get("condition")),
            state=parse_state(o.get("state")),
            tmsg=o.get("tmsg"),
            raw=dict(o),
        ))
    return result


@dataclass(frozen=True)
class SpendInfo(_Raw):
    """
    ``vin[n].spend`` (verbosity 3): how an input spends a C2/C3/C4/C5 output. ``path`` is ``"redeem"`` /
    ``"refund"`` for C4/C5 (``None`` for C2/C3); ``preimage`` is the hex item found at the preimage position and
    ``preimage_sha256_matches`` says whether it really hashes to the output's ``secret_hash``.
    """
    condition_type: str
    path: Optional[str] = None
    preimage: Optional[str] = None
    preimage_sha256_matches: bool = False
    reason: Optional[str] = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)


@dataclass(frozen=True)
class PrevOut(_Raw):
    """``vin[n].prevout`` (verbosity 3): the output this input spends."""
    value: int
    script: Optional[Dict[str, Any]] = None
    condition: Optional[Condition] = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)


@dataclass(frozen=True)
class InputInfo(_Raw):
    """
    One decoded input (``vin[n]``). ``secret`` exists only on an input that spends a hash-locked output (C2, C3,
    or a C4/C5 redeem) and is the secret that input reveals (printable text, else hex).
    """
    txid: str
    vout: int
    script_sig: str                          # hex
    sequence: int
    script_sig_asm: Optional[str] = None     # verbosity >= 2
    coinbase: Optional[str] = None
    witness: List[str] = field(default_factory=list)
    secret: Optional[str] = None
    prevout: Optional[PrevOut] = None        # verbosity 3
    spend: Optional[SpendInfo] = None        # verbosity 3
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)


def parse_vin(vin: List[Mapping[str, Any]]) -> List[InputInfo]:
    result = []
    for i in vin or []:
        sig = i.get("scriptSig", "")
        asm = sig.get("asm") if isinstance(sig, dict) else None
        prev = i.get("prevout")
        spend = i.get("spend")
        result.append(InputInfo(
            txid=i.get("txid", ""),
            vout=i.get("vout", 0),
            script_sig=sig.get("hex", "") if isinstance(sig, dict) else sig,
            sequence=i.get("sequence", 0xFFFFFFFF),
            script_sig_asm=asm,
            coinbase=i.get("coinbase"),
            witness=list(i.get("txinwitness", [])),
            secret=i.get("secret"),
            prevout=PrevOut(value=prev.get("value", 0), script=prev.get("scriptPubKey"),
                            condition=parse_condition(prev.get("condition")), raw=dict(prev)) if prev else None,
            spend=SpendInfo(condition_type=spend.get("condition_type", ""), path=spend.get("path"),
                            preimage=spend.get("preimage"),
                            preimage_sha256_matches=bool(spend.get("preimage_sha256_matches", False)),
                            reason=spend.get("reason"), raw=dict(spend)) if spend else None,
            raw=dict(i),
        ))
    return result


@dataclass(frozen=True)
class DecodedTransaction(_Raw):
    """
    A transaction as ``gettransaction`` / ``getrawtransaction`` / ``decoderawtransaction`` / ``getblock`` describe it.

    ``blockhash`` / ``blockheight`` / ``blocktime`` exist for a confirmed transaction; ``confirmations`` is 0 for
    a transaction that waits in the mempool. A ``decoderawtransaction`` answer has none of them.
    """
    txid: str
    version: int
    locktime: int
    size: int
    has_witness: bool
    vin: List[InputInfo]
    outputs: List[OutputInfo]
    hex: Optional[str] = None
    blockhash: Optional[str] = None
    blockheight: Optional[int] = None
    confirmations: Optional[int] = None
    time: Optional[int] = None
    blocktime: Optional[int] = None
    is_tmsg: bool = False
    tmsg: Optional[Dict[str, Any]] = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def confirmed(self) -> bool:
        return self.blockhash is not None

    @property
    def in_mempool(self) -> bool:
        return self.confirmations == 0 and self.blockhash is None

    @property
    def conditional_outputs(self) -> List[OutputInfo]:
        """Outputs that carry a C1..C5 condition."""
        return [o for o in self.outputs if o.condition is not None]

    @property
    def revealed_secrets(self) -> List[str]:
        """The secrets this transaction reveals (inputs that spend a hash-locked output)."""
        return [i.secret for i in self.vin if i.secret is not None]

    def to_dict(self) -> Dict[str, Any]:
        d = dict(self.raw)
        d["vout"] = [o.to_dict() for o in self.outputs]
        return d


def parse_decoded_transaction(data: Mapping[str, Any]) -> DecodedTransaction:
    """Parse a ``gettransaction`` / ``getrawtransaction`` / ``decoderawtransaction`` answer (verbosity 1, 2 or 3)."""
    return DecodedTransaction(
        txid=data.get("txid", ""),
        version=data.get("version", 1),
        locktime=data.get("locktime", 0),
        size=data.get("size", 0),
        has_witness=bool(data.get("has_witness", False)),
        vin=parse_vin(data.get("vin", [])),
        outputs=parse_vout(data.get("vout", [])),
        hex=data.get("hex"),
        blockhash=data.get("blockhash"),
        blockheight=data.get("blockheight"),
        confirmations=data.get("confirmations"),
        time=data.get("time"),
        blocktime=data.get("blocktime"),
        is_tmsg=bool(data.get("is_tmsg", False)),
        tmsg=data.get("tmsg"),
        raw=dict(data),
    )


@dataclass(frozen=True)
class BlockInfo(_Raw):
    """
    ``getblock``. ``tx`` is a list of txids at verbosity 1 and a list of ``DecodedTransaction`` at 2 and 3.
    ``conditional_outputs`` says how many outputs of each conditional kind the block creates:
    ``{"c1": n, "c2": n, "c3": n, "c4": n, "c5": n}``.
    """
    hash: str
    height: int
    confirmations: int
    version: int
    merkleroot: str
    time: int
    mediantime: int
    nonce: int
    bits: str
    difficulty: float
    chainwork: str
    n_tx: int
    size: int
    previousblockhash: Optional[str]
    nextblockhash: Optional[str]
    tx: List[Any]
    conditional_outputs: Dict[str, int]
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def txids(self) -> List[str]:
        return [t if isinstance(t, str) else t.txid for t in self.tx]


def parse_block(data: Mapping[str, Any]) -> BlockInfo:
    txs = [t if isinstance(t, str) else parse_decoded_transaction(t) for t in data.get("tx", [])]
    return BlockInfo(
        hash=data.get("hash", ""), height=data.get("height", 0), confirmations=data.get("confirmations", 0),
        version=data.get("version", 0), merkleroot=data.get("merkleroot", ""), time=data.get("time", 0),
        mediantime=data.get("mediantime", 0), nonce=data.get("nonce", 0), bits=data.get("bits", ""),
        difficulty=data.get("difficulty", 0.0), chainwork=data.get("chainwork", ""), n_tx=data.get("nTx", len(txs)),
        size=data.get("size", 0), previousblockhash=data.get("previousblockhash"),
        nextblockhash=data.get("nextblockhash"), tx=txs,
        conditional_outputs=dict(data.get("conditional_outputs", {})), raw=dict(data),
    )


# ---------------------------------------------------------------------------
# listunspent
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ConditionalUnspent(_Raw):
    """
    One ``listunspent`` entry. ``amount`` is in **Tenos** (the node reports TEC; the client converts).

    ``spendable`` is relative to the ADDRESS that was queried: the redeem owner of a C4/C5 output sees True only
    in the REDEEM zone, the refund owner only in the REFUND zone, and nobody while a C5 output is LOCKED
    (``owner_role`` says which owner matched: ``"redeem"``, ``"refund"`` or ``"redeem+refund"``).

    The node's ``listunspent`` carries the condition of **C4 and C5 only**. For C1, C2 and C3 outputs the entry
    looks like an ordinary one; the client's ``list_unspent_conditional(resolve=True)`` looks the funding
    transaction up, which sets ``output`` (the parsed ``TxOut``) and ``condition`` for every type and makes
    ``to_utxo()`` exact.
    """
    txid: str
    vout: int
    amount: int                              # Tenos
    script_pubkey: str                       # hex (the redeem owner's script)
    address: Optional[str] = None
    confirmations: Optional[int] = None
    spendable: bool = True
    solvable: bool = True
    safe: bool = True
    owner_role: Optional[str] = None
    condition: Optional[Condition] = None
    output: Any = None                       # the parsed TxOut, when the funding transaction was looked up
    height: Optional[int] = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    @property
    def is_conditional(self) -> bool:
        return self.condition is not None or (self.output is not None and self.output.condition_flag != 0)

    def to_utxo(self, **extra: Any) -> Dict[str, Any]:
        """
        The UTXO dict the spending functions take (``spend_conditional`` / ``wallet.spend_conditional`` ...).

        Exact when ``output`` is set (``list_unspent_conditional(resolve=True)``): every script and time comes from
        the real output. Otherwise it is built from the entry (C4/C5 only; the refund owner is then known by its
        address, so a P2PK refund owner needs ``refund_script=...`` in ``extra``).

        Add ``redeem_script`` / ``witness_script`` (and ``refund_redeem_script`` / ``refund_witness_script``)
        through ``extra`` for P2SH / P2WSH owners.
        """
        if self.output is not None and self.output.condition_flag != 0:
            from ..transaction.conditional import conditional_utxo_from_output
            return conditional_utxo_from_output(self.txid, self.vout, self.output, **extra)
        if self.condition is None:
            raise ValueError("not a conditional UTXO")
        c = self.condition
        d: Dict[str, Any] = {
            "txid": self.txid, "vout": self.vout, "value": self.amount,
            "script_pubkey": self.script_pubkey, "condition_flag": c.flag,
        }
        if c.secret_hash:
            d["secret_hash"] = c.secret_hash
        mode = c.lock_mode or c.expiry_mode
        if mode:
            d["time_mode"] = 1 if mode == "block_height" else 2
        if c.lock_time is not None:
            d["lock_time"] = c.lock_time
        if c.expiry_time is not None:
            d["expiry_time"] = c.expiry_time
        if c.refund_script:
            d["refund_script"] = c.refund_script
        elif c.refund_address:
            d["refund_address"] = c.refund_address
        d.update(extra)
        return d

    def to_dict(self) -> Dict[str, Any]:
        d = dict(self.raw)
        d["amount"] = self.amount
        return d


def parse_conditional_unspent(entry: Mapping[str, Any]) -> ConditionalUnspent:
    """Parse one entry of ``listunspent``; ``amount`` (TEC in the node's answer) becomes Tenos."""
    return ConditionalUnspent(
        txid=entry.get("txid", ""),
        vout=entry.get("vout", 0),
        amount=tec_to_tenos(entry.get("amount", entry.get("value", 0))),
        script_pubkey=entry.get("scriptPubKey", entry.get("script_pubkey", "")),
        address=entry.get("address"),
        confirmations=entry.get("confirmations"),
        spendable=bool(entry.get("spendable", True)),
        solvable=bool(entry.get("solvable", True)),
        safe=bool(entry.get("safe", True)),
        owner_role=entry.get("owner_role"),
        condition=parse_condition(entry) if entry.get("lock_type") else None,
        raw=dict(entry),
    )


# ---------------------------------------------------------------------------
# testmempoolaccept, create*output, signrawtransaction, scanhdaccount, chain position
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MempoolAcceptResult(_Raw):
    """
    One ``testmempoolaccept`` entry: ``allowed`` and, when refused, the node's ``reject_reason``; when accepted the
    ``fee`` in Tenos. The truth value is ``allowed``. The node judges with exactly the rules ``sendrawtransaction``
    applies (``mempool.check_transaction``) and adds nothing.
    """
    allowed: bool
    txid: Optional[str] = None
    reject_reason: Optional[str] = None
    fee: Optional[int] = None                # Tenos
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def __bool__(self) -> bool:
        return self.allowed

    def describe(self) -> str:
        return "accepted" if self.allowed else f"rejected: {self.reject_reason}"


def parse_mempool_accept(entry: Mapping[str, Any]) -> MempoolAcceptResult:
    fees = entry.get("fees") or {}
    return MempoolAcceptResult(
        allowed=bool(entry.get("allowed", False)),
        txid=entry.get("txid"),
        reject_reason=entry.get("reject-reason"),
        fee=tec_to_tenos(fees["base"]) if "base" in fees else None,
        raw=dict(entry),
    )


@dataclass(frozen=True)
class CreatedOutputTransaction(_Raw):
    """
    The answer of ``createtimelockoutput`` / ``createhashlockoutput`` / ``createconditionaloutput`` /
    ``createhashlockexpiryoutput`` / ``createfulllockoutput``: an UNSIGNED transaction whose output 0 is the
    conditional output (a change output follows when there is change). Inputs are plain UTXOs of the funding
    address. Sign it, then broadcast it.
    """
    txid: str
    raw_transaction: str
    inputs: int
    outputs: int
    note: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def transaction(self):
        """The parsed ``Transaction``."""
        from ..transaction.core import parse_transaction
        return parse_transaction(self.raw_transaction)

    @property
    def output(self):
        """The conditional output (output 0) as a ``TxOut`` subclass."""
        return self.transaction().vout[0]


HashlockOutputResult = CreatedOutputTransaction     # names of the first version
TimelockOutputResult = CreatedOutputTransaction


def parse_created_output(r: Mapping[str, Any]) -> CreatedOutputTransaction:
    return CreatedOutputTransaction(
        txid=r.get("txid", ""), raw_transaction=r.get("raw", ""), inputs=r.get("inputs", 0),
        outputs=r.get("outputs", 0), note=r.get("note", ""), raw=dict(r),
    )


@dataclass(frozen=True)
class SignRawTransactionResult(_Raw):
    """
    ``signrawtransaction``. The node returns the schema of its ``wallet/rawsign.sign_raw``; ``raw`` holds the
    untouched dictionary, ``hex`` / ``complete`` / ``errors`` are read from it when the node provides them.
    """
    raw: Mapping[str, Any] = field(default_factory=dict)

    @property
    def hex(self) -> Optional[str]:
        return self.raw.get("hex")

    @property
    def complete(self) -> Optional[bool]:
        return self.raw.get("complete")

    @property
    def errors(self) -> Any:
        return self.raw.get("errors")


@dataclass(frozen=True)
class HDChainScan(_Raw):
    """One chain (receive or change) of ``scanhdaccount``. ``balance`` of each address is in Tenos."""
    path: str
    last_active_index: Optional[int]
    next_unused_index: int
    addresses_scanned: int
    addresses: List[Dict[str, Any]]
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)


@dataclass(frozen=True)
class HDAccountScan(_Raw):
    """``scanhdaccount``: gap-limit discovery of a watch-only account (receive chain 0, change chain 1)."""
    account: int
    type: str
    receive: HDChainScan
    change: HDChainScan
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)


def _chain(d: Mapping[str, Any]) -> HDChainScan:
    return HDChainScan(path=d.get("path", ""), last_active_index=d.get("last_active_index"),
                       next_unused_index=d.get("next_unused_index", 0),
                       addresses_scanned=d.get("addresses_scanned", 0),
                       addresses=list(d.get("addresses", [])), raw=dict(d))


def parse_hd_scan(r: Mapping[str, Any]) -> HDAccountScan:
    return HDAccountScan(account=r.get("account", 0), type=r.get("type", ""),
                         receive=_chain(r.get("receive", {})), change=_chain(r.get("change", {})), raw=dict(r))


@dataclass(frozen=True)
class ChainPosition:
    """
    Where the next block is: what conditional outputs are evaluated against.

    ``next_height`` (tip + 1) is used for height-mode outputs, ``block_time`` (the tip block's timestamp) for
    timestamp-mode outputs. Pass them to ``spend_conditional(current_height=..., current_time=...)``.
    """
    height: int
    block_time: int
    median_time: Optional[int] = None

    @property
    def next_height(self) -> int:
        return self.height + 1
