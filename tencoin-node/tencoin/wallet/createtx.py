"""
createtransaction "<file>": read a transaction description file (.txt / .json, see wallet/txfile.py), choose coins
from the open wallet and return an UNSIGNED transaction with a full report. Console-only (like getxpub and
importprivkey): the node RPC cannot see the open wallet, and a file path must never be readable remotely.

It never signs and never broadcasts. The only things it may write are a reserved change address (and only when the
wallet has no unused internal address to reuse, so repeated calls do not eat address indexes) and, when the file
carries the secrets of hash-locked outputs, those secrets in the wallet's .tcs file (see `secrets_save` below).
Coin selection, the fee rules and the unsigned build are the wallet's own (wallet/send.py); nothing of them is
rewritten here.

Secrets of hash-locked outputs. Each of hashlock / conditional / hashlock_expiry / timelock_hashlock_expiry names its secret in exactly one way:
  secret_hash=<64 hex>        only the hash: the node does not know the secret, so there is nothing to save
  secret=<text>               the secret itself: its hash is computed here, and it can be saved
  secret=<generate_new>       the node makes a new secret (OS CSPRNG, the Tencoin TCS- format), and it can be saved
`secrets_save` (default true, like the Send tab's "Save Secret") decides whether the secrets this node knows are put
in the wallet's .tcs file, under the transaction ID, where File > My Secrets lists them and the node removes each one
once its coins are spent. Every secret the node knows is ALSO returned in the answer, with `saved` true or false; one
that was not saved comes with a SECRET_NOT_SAVED warning that says what losing it would mean for that output type.
A transaction whose inputs are not all native SegWit gets a different txid when it is signed, so a secret cannot be
saved under it yet: that is reported as not saved (the secret is still in the answer).

  parse_console_path(line)   the path of the raw console line, taken literally (no escape processing)
  create_transaction(...)    TxFilePlan + open wallet + chain -> the response dict (section 6.8 of the specification)
  run(...)                   parse_console_path + read the file + create_transaction

Every failure is a CreateTxError with a message ready to show; there is never a half-successful answer.
"""

import re
import unicodedata
from fractions import Fraction
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import dataclasses
import datetime

from . import hd_wallet, tcb
from . import secret_engine
from . import send as wallet_send
from . import tcs as tcs_module
from .hashlock import PATH_REDEEM, HashLock, c4_wallet_path, REFUND_FLAGS
from .privkey import can_sign, has_seed, imported_keys_of
from .send import (
    HIGH_FEE_WARNING_MULTIPLE, InsufficientFundsError, SendError, TooManyInputsError,
    build_unsigned_multi_transaction, format_fee_rate, recommended_fee_rates,
)
from .timelock import TimeLock, TimelockError, chain_reference
from .txfile import SECRET_TYPES, OutputSpec, TxFileError, TxFilePlan, parse_file
from ..transaction.script import extract_address_from_script
from ..transaction.tx import Transaction, TxOut
from ..utils.addresses import script_for_address
from ..utils.constants import (
    COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
)

USAGE = 'createtransaction "<file.txt | file.json>"'

HELP = """createtransaction "<file>"

Reads a transaction description file (.txt or .json, chosen by the extension), picks coins from the OPEN
wallet and returns an UNSIGNED transaction with a full report. It never signs and never broadcasts. Console only.

  createtransaction "C:\\Users\\me\\Desktop\\transaction.txt"
  createtransaction C:\\temp\\new tx.json

The path is taken exactly as typed (backslashes and spaces are fine; one pair of surrounding quotes is removed;
invisible characters that Windows adds to a pasted path are dropped). A relative path is looked up in the node's folder.
Then:  signrawtransaction "<hex>" adaptive   and   sendrawtransaction "<signed hex>".

TXT file:  header lines  key=value  (version=1 is required; network, from, fee, change, secrets_save are optional),
then one output per line:   type|field=value|...|description="text"
JSON file: {"version": 1, "funding": {"sources": [...]}, "fee": {...}, "change": {...}, "secrets_save": true,
            "outputs": [...]}

Header fields
  from          auto  |  address:<addr>  |  label:<name>   (comma separated; coins ONLY from these, never from others)
  fee           auto  |  rate:<teno_per_byte>  |  fixed:<tenos>
  change        auto  |  <address>            (auto reuses an unused internal address of the wallet)
  secrets_save  true (default) | false        (save the secrets the node knows in the wallet's .tcs file)

Output types (amounts are integer Tenos, at least 546)
  payment          to, amount_tenos
  timelock         to, amount_tenos, time_mode (height|timestamp), lock_time
  hashlock         to, amount_tenos, <secret>
  conditional      to, amount_tenos, time_mode, lock_time, <secret>
  hashlock_expiry  to, refund_address, amount_tenos, <secret>, time_mode, expiry_time
  timelock_hashlock_expiry
                   to, refund_address, amount_tenos, <secret>, time_mode, lock_time, expiry_time
                   (full lock, C5: LOCKED until lock_time; then `to` redeems with the secret up to and including expiry_time;
                   after expiry_time `refund_address` takes the coins back. ONE time_mode, lock_time <= expiry_time)
  (in .json the address field is called to_address)
  description      optional, up to 256 bytes. It is shown in the answer only: it is NOT part of the
                   transaction and this wallet does not store it.

<secret> is exactly ONE of (two of them, or none, is an error):
  secret_hash=<64 hex digits>   the SHA-256 of a secret you hold; the node never sees the secret
  secret=<text>                 the secret itself (1 to 64 bytes); the node computes its hash
  secret=<generate_new>         the node makes a new secret and returns it
A secret the node knows is returned in the answer. With secrets_save=true it is also saved in <wallet>.tcs (not
encrypted); with secrets_save=false it is NOT saved: write it down, because if it is lost a hashlock / conditional
output can never be spent, and a hashlock_expiry / timelock_hashlock_expiry output can only be reclaimed by the refund address after the expiry.
secrets_save has no effect on an output that only has a secret_hash. A secret with a | in it needs the .json format.

refund_address is  address:<addr>  (any valid address, also one of another wallet)  or  label:<name>  (a label of the
open wallet; it must name exactly one address). In .json:  {"type": "address" | "label", "value": "..."}.

A lock must still be in the future. The answer says whether the wallet can sign every input (ready_to_sign).
"""


class CreateTxError(Exception):
    """A problem whose message can be shown as it is. Nothing was built."""


# ---------------------------------------------------------------------------
# the command line
# ---------------------------------------------------------------------------

def strip_invisible(text: str) -> str:
    """
    `text` without invisible formatting characters (Unicode category Cf: U+202A..U+202E, U+200B..U+200F, U+2066..U+2069,
    U+FEFF, ...). Windows puts U+202A (left-to-right embedding) in front of a path copied from a file's Properties >
    Security tab or from some "copy path" commands; it cannot be seen, but it makes `C:\\Users\\me\\pay.txt` a
    relative path that does not exist. A real file name never contains one.
    """
    return "".join(c for c in (text or "") if unicodedata.category(c) != "Cf")


def parse_console_path(line: str) -> str:
    """
    The file path in the RAW console line `createtransaction <path>`: whatever follows the command word, trimmed,
    with ONE pair of matching " or ' removed. No escape processing at all, so C:\\temp\\new tx.txt arrives as
    typed (the console's generic parser would turn \\t into a tab). Invisible formatting characters (see
    strip_invisible) are dropped first, wherever they sit, also in front of or inside the quotes.
    """
    text = strip_invisible(line).strip()
    m = re.match(r"(?i)^createtransaction(?:\s+|$)", text)
    rest = text[m.end():] if m else text
    rest = rest.strip()
    if not rest:
        raise CreateTxError(f"Usage: {USAGE}")
    if rest[0] in "\"'":
        if len(rest) < 2 or rest[-1] != rest[0]:
            raise CreateTxError(f"The quotes around the path do not match.\n\nUsage: {USAGE}")
        rest = rest[1:-1].strip()
        if not rest:
            raise CreateTxError(f"Usage: {USAGE}")
    return rest


# ---------------------------------------------------------------------------
# outputs
# ---------------------------------------------------------------------------

_MODE = {"height": TIMELOCK_MODE_HEIGHT, "timestamp": TIMELOCK_MODE_TIMESTAMP}


def build_txout(spec: OutputSpec, tip_height: int, tip_time: int) -> TxOut:
    """
    The TxOut of one output spec, with the same checks the Send tab and the create*output RPCs apply. A file only
    has the secret's HASH, so this builds the output directly (a HashLock wraps a secret); the fields are exactly
    those of wallet.send._payment_txout / RefundLock, which the tests compare byte for byte.
    """
    script = script_for_address(spec.to)
    if script is None:
        raise CreateTxError(f"{spec.where('to')}: could not resolve a valid script for {spec.to}")
    kind = spec.type
    if kind == "payment":
        return TxOut(spec.amount_tenos, script)

    secret_hash = bytes.fromhex(spec.secret_hash) if spec.secret_hash else None
    mode = _MODE.get(spec.time_mode or "")
    where = spec.where(spec.lock_field or "lock_time")

    if kind == "hashlock":
        return TxOut(spec.amount_tenos, script, condition_flag=COND_FLAG_HASHLOCK, secret_hash=secret_hash)

    if kind in ("timelock", "conditional"):
        try:
            TimeLock(mode, spec.lock_time).check_in_future(tip_height, tip_time)
        except TimelockError as e:
            raise CreateTxError(f"{where}: lock time is not in the future ({e})") from None
        if kind == "timelock":
            return TxOut(spec.amount_tenos, script, condition_flag=COND_FLAG_TIMELOCK,
                         time_mode=mode, lock_time=spec.lock_time)
        return TxOut(spec.amount_tenos, script, condition_flag=COND_FLAG_TIMELOCK_HASHLOCK,
                     time_mode=mode, lock_time=spec.lock_time, secret_hash=secret_hash)

    if kind == "hashlock_expiry":
        # the same rule as RefundLock.check_expiry_ahead: the payment is mined at the NEXT block at the earliest
        if mode == TIMELOCK_MODE_HEIGHT:
            if spec.lock_time <= tip_height + 1:
                raise CreateTxError(f"{where}: expiry time is not in the future (the expiry height must be greater "
                                    f"than the next block, {tip_height + 1}; otherwise the receiver could never "
                                    f"redeem the coins)")
        elif spec.lock_time <= tip_time:
            raise CreateTxError(f"{where}: expiry time is not in the future (it must be later than the latest "
                                f"block's time)")
        refund_script = script_for_address(spec.refund_address)
        if refund_script is None:
            raise CreateTxError(f"{spec.where('refund_address')}: could not resolve a valid script for "
                                f"{spec.refund_address}")
        out = TxOut(spec.amount_tenos, script, condition_flag=COND_FLAG_HASHLOCK_EXPIRY, time_mode=mode,
                    lock_time=spec.lock_time, secret_hash=secret_hash, refund_script=refund_script)
        from ..blockchain.validation import check_c4_output_policy
        ok, why = check_c4_output_policy(out, tip_height + 1, tip_time)
        if not ok:
            raise CreateTxError(f"{spec.where()}: {why}")
        return out

    if kind == "timelock_hashlock_expiry":
        # the same rule as RefundLock.check_expiry_ahead, for the END of the redeem window: the payment is mined
        # at the NEXT block at the earliest. (A lock already in the past is fine: the window is then open.)
        expiry_where = spec.where("expiry_time")
        if mode == TIMELOCK_MODE_HEIGHT:
            if spec.expiry_time < tip_height + 1:
                raise CreateTxError(f"{expiry_where}: expiry time is not in the future (the expiry height must be "
                                    f"the next block, {tip_height + 1}, or later; otherwise the receiver could "
                                    f"never redeem the coins)")
        elif spec.expiry_time <= tip_time:
            raise CreateTxError(f"{expiry_where}: expiry time is not in the future (it must be later than the "
                                f"latest block's time)")
        refund_script = script_for_address(spec.refund_address)
        if refund_script is None:
            raise CreateTxError(f"{spec.where('refund_address')}: could not resolve a valid script for "
                                f"{spec.refund_address}")
        out = TxOut(spec.amount_tenos, script, condition_flag=COND_FLAG_FULL, time_mode=mode,
                    lock_time=spec.lock_time, secret_hash=secret_hash, refund_script=refund_script,
                    expiry_time=spec.expiry_time)
        from ..blockchain.validation import check_c5_output_policy
        ok, why = check_c5_output_policy(out, tip_height + 1, tip_time)
        if not ok:
            raise CreateTxError(f"{spec.where()}: {why}")
        return out

    raise CreateTxError(f"{spec.where()}: unknown output type {kind!r}")


# ---------------------------------------------------------------------------
# refund addresses by label
# ---------------------------------------------------------------------------

def resolve_refund_labels(plan: TxFilePlan, rows: List[dict]) -> None:
    """
    A refund address written as label:<name> becomes the one address of the OPEN wallet that carries the label
    (spec.refund_address is filled in; spec.refund_label stays, for the report). A label that names no address, or
    several, is refused: the node never picks one of several on its own.
    """
    for spec in plan.outputs:
        if spec.refund_label is None:
            continue
        where = spec.where("refund_address")
        wanted = spec.refund_label.strip().casefold()
        found = list(dict.fromkeys(r["address"] for r in rows if (r.get("label") or "").strip().casefold() == wanted))
        if not found:
            raise CreateTxError(f'{where}: no address with label "{spec.refund_label}" in the open wallet')
        if len(found) > 1:
            raise CreateTxError(f'{where}: the label "{spec.refund_label}" belongs to {len(found)} addresses '
                                f'({", ".join(found)}); the refund address must be exactly one address, '
                                f'so write address:<addr> or give the label to one address only')
        spec.refund_address = found[0]


# ---------------------------------------------------------------------------
# secrets of hash-locked outputs
# ---------------------------------------------------------------------------

def resolve_secrets(plan: TxFilePlan) -> Tuple[List[dict], List[OutputSpec]]:
    """
    Gives every hash-locked output its secret_hash. (secrets, hash_only):
      secrets    one {output_index, type, secret, secret_hash, source} per output whose secret the node knows:
                 source "generated" (secret=<generate_new>: made here, from the OS random generator) or "provided"
      hash_only  the outputs that were given only a secret_hash (there is no secret to save for them)
    Nothing is written anywhere here; a failure later in the build simply drops what was made.
    """
    secrets_found: List[dict] = []
    hash_only: List[OutputSpec] = []
    for spec in plan.outputs:
        if spec.type not in SECRET_TYPES:
            continue
        if spec.secret_hash is not None:
            hash_only.append(spec)
            continue
        if spec.generate_secret:
            text, source = secret_engine.generate_secret(), "generated"
        else:
            text, source = spec.secret, "provided"
        lock = HashLock.from_text(text)
        spec.secret_hash = lock.secret_hash.hex()
        secrets_found.append({"output_index": spec.index, "type": spec.type, "secret": lock.secret_text,
                              "secret_hash": spec.secret_hash, "source": source})
    return secrets_found, hash_only


def _expiry_text(spec: OutputSpec) -> str:
    # C4 keeps its single instant (the expiry) in lock_time; C5 has its own expiry_time
    value = spec.expiry_time if spec.type == "timelock_hashlock_expiry" else spec.lock_time
    if spec.time_mode == "height":
        return f"block height {value}"
    try:
        when = datetime.datetime.fromtimestamp(value, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        return f"timestamp {value} ({when})"
    except (OverflowError, OSError, ValueError):
        return f"timestamp {value}"


def _not_saved_message(spec: OutputSpec, why: str) -> str:
    """What losing the secret of this output means, for the warning of a secret that was not saved."""
    head = f"Output {spec.index}: its secret was not saved ({why}). Back it up securely."
    if spec.type in ("hashlock_expiry", "timelock_hashlock_expiry"):
        return (f"{head} If it is lost, the receiver cannot redeem this output; the coins can only be reclaimed by "
                f"the owner of the refund address ({spec.refund_address}) once the expiry is reached "
                f"({_expiry_text(spec)}), and that needs the private key of that address.")
    return (f"{head} If it is lost, this output can never be spent: it has no refund path.")


def save_secrets(wallet: dict, secrets_found: List[dict], txid: Optional[str]) -> Tuple[bool, str]:
    """
    Put the secrets into the open wallet's .tcs under `txid` (the same file the Send tab's "Save Secret" writes, so
    File > My Secrets lists them and the node removes each when its coins are spent). (saved, reason): a failure is
    a report, never an exception: the secrets are in the answer anyway. A secret is never logged.
    """
    if txid is None:
        return False, ("the transaction ID is not final yet: this transaction has inputs that are not native SegWit, "
                       "so signing changes its ID and the secret could not be filed under the right one")
    path = tcs_module.tcs_path_of(wallet)
    try:
        if path is None:
            raise tcs_module.TcsError("this wallet has no secrets file")
        tcs_module.TcsStore(path).add_entry(txid, {item["output_index"]: item["secret"] for item in secrets_found})
    except Exception as e:                       # TcsError, or anything unexpected: the build itself is done
        return False, f"the secrets file could not be written: {e}"
    return True, ""


# ---------------------------------------------------------------------------
# funding sources
# ---------------------------------------------------------------------------

def resolve_sources(plan: TxFilePlan, rows: List[dict]) -> Optional[Dict[str, str]]:
    """
    None for `auto` (the whole wallet), else {address: tag} for every wallet address the named sources allow
    (a label can expand to several; the first source that names an address wins). An address that is not in the
    open wallet is refused: such a transaction could never be signed by it.
    """
    if plan.sources is None:
        return None
    by_address = {r["address"]: r for r in rows}
    allowed: Dict[str, str] = {}
    for n, src in enumerate(plan.sources):
        where = "from" if plan.format == "txt" else f"$.funding.sources[{n}]"
        if src.kind == "address":
            if src.value not in by_address:
                raise CreateTxError(f"{where}: address {src.value} is not in the open wallet")
            allowed.setdefault(src.value, f"address:{src.value}")
        else:
            wanted = src.value.strip().casefold()
            matches = [r for r in rows if (r.get("label") or "").strip().casefold() == wanted]
            if not matches:
                raise CreateTxError(f'{where}: no address with label "{src.value}" in the open wallet')
            for r in matches:
                allowed.setdefault(r["address"], f"label:{src.value}")
    return allowed


# ---------------------------------------------------------------------------
# readiness
# ---------------------------------------------------------------------------

def signing_issues(wallet: dict, selection_utxos: List[dict]) -> List[dict]:
    """
    Why this wallet could NOT sign an input right now (a report, never a failure): no private keys at all
    (watch-only), no seed / imported key behind the address, a hash lock without its saved secret, a refund-lock
    path that was not decided. [{index, issue}], empty when every input is signable.
    """
    issues: List[dict] = []
    keys = {e.get("address") for e in imported_keys_of(wallet)}
    cannot_sign = bool(wallet.get("is_watch_only")) or not can_sign(wallet)
    for i, u in enumerate(selection_utxos):
        row = u.get("wallet_address") or {}
        flag = int(u.get("condition_flag") or 0)
        if cannot_sign:
            issues.append({"index": i, "issue": "this wallet has no private keys (watch-only); sign with an explicit key"})
            continue
        if not row:
            issues.append({"index": i, "issue": "no wallet address owns this input"})
            continue
        if row.get("chain") == hd_wallet.CHAIN_IMPORTED:
            if row.get("address") not in keys:
                issues.append({"index": i, "issue": f"the private key of {row.get('address')} is not in the wallet file"})
                continue
        elif not has_seed(wallet):
            issues.append({"index": i, "issue": "this wallet has no seed to derive the key of this address from"})
            continue
        if flag in REFUND_FLAGS and u.get("c4_role") not in (PATH_REDEEM, "refund"):
            issues.append({"index": i, "issue": "the path to spend this refund-lock / full-lock coin on is not decided"})
            continue
        needs_secret = flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) or u.get("c4_role") == PATH_REDEEM
        if needs_secret and not u.get("preimage"):
            issues.append({"index": i, "issue": f"the secret for hash-locked coin {u['txid']}:{u['vout']} is missing; "
                                                f"enter it first (File > UTXOs)"})
    return issues


# ---------------------------------------------------------------------------
# the build
# ---------------------------------------------------------------------------

_KIND = {0: "plain", COND_FLAG_TIMELOCK: "timelock", COND_FLAG_HASHLOCK: "hashlock",
         COND_FLAG_TIMELOCK_HASHLOCK: "conditional", COND_FLAG_HASHLOCK_EXPIRY: "hashlock_expiry",
         COND_FLAG_FULL: "timelock_hashlock_expiry"}


def _spent_in_mempool(mempool) -> set:
    if mempool is None:
        return set()
    spent = mempool.spent_inputs                  # a property
    return set(spent() if callable(spent) else spent)


def _output_dict(index: int, spec: OutputSpec) -> dict:
    d = {"index": index, "role": "payment", "type": spec.type, "address": spec.to}
    if spec.refund_address is not None:
        d["refund_address"] = spec.refund_address
    if spec.refund_label is not None:
        d["refund_label"] = spec.refund_label
    d["amount_tenos"] = spec.amount_tenos
    if spec.secret_hash is not None:
        d["secret_hash"] = spec.secret_hash
    if spec.time_mode is not None:
        d["time_mode"] = spec.time_mode
    if spec.lock_time is not None:
        d[spec.lock_field or "lock_time"] = spec.lock_time
    if spec.expiry_time is not None:
        d["expiry_time"] = spec.expiry_time
    d["description"] = spec.description
    return d


def create_transaction(plan: TxFilePlan, source_file, wallet: dict, blockchain, mempool=None) -> dict:
    """
    The response of section 6.8 for an already parsed file. See the module docstring. `wallet` is the open wallet
    (needs `_tcb_path`; no secret key is needed to BUILD), `blockchain` provides the UTXO set and the tip.
    """
    if not wallet or not wallet.get("_tcb_path"):
        raise CreateTxError("createtransaction: no wallet is open. Open one first (File > Wallet > Open Wallet).")
    if blockchain is None:
        raise CreateTxError("createtransaction: the node is not running (it needs the chain and the UTXO set).")

    height, block_time = chain_reference(blockchain)

    # the plan is only read; the copies below get their refund address and secret hash filled in
    plan = dataclasses.replace(plan, outputs=[dataclasses.replace(spec) for spec in plan.outputs])

    # ---- 1. validate everything that does not need the wallet database to be written -------------------
    if any(spec.refund_label is not None for spec in plan.outputs):
        label_conn = tcb.open_tcb(wallet["_tcb_path"])
        try:
            resolve_refund_labels(plan, tcb.list_addresses(label_conn))
        finally:
            label_conn.close()
    secrets_found, hash_only = resolve_secrets(plan)
    outputs = [build_txout(spec, height, block_time) for spec in plan.outputs]

    change_address = None
    notes: List[str] = []
    conn = tcb.open_tcb(wallet["_tcb_path"])
    try:
        rows = tcb.list_addresses(conn)
        wallet_addresses = {r["address"] for r in rows}
        allowed = resolve_sources(plan, rows)
        for spec in plan.outputs:
            if spec.type in ("hashlock_expiry", "timelock_hashlock_expiry") and spec.refund_address not in wallet_addresses:
                notes.append(f"output {spec.index}: the refund address {spec.refund_address} is not in this wallet, so "
                             f"this wallet cannot reclaim the coins after the expiry; that needs the private key of "
                             f"that address")

        if plan.change != "auto":
            if script_for_address(plan.change) is None:
                raise CreateTxError(f"change: {plan.change} is not a valid Tencoin address")
            change_address = plan.change
            if plan.change not in wallet_addresses:
                notes.append("change address is not in this wallet")

        # ---- 2. fee --------------------------------------------------------------------------------------
        fee_rate, fixed_fee = None, None
        rates = recommended_fee_rates(blockchain)
        if plan.fee.mode == "fixed":
            fixed_fee = plan.fee.fixed
        elif plan.fee.mode == "rate":
            fee_rate = plan.fee.rate
            limit = rates["high"] * HIGH_FEE_WARNING_MULTIPLE
            if fee_rate > limit:
                raise CreateTxError(
                    f"fee: the rate {format_fee_rate(fee_rate)} Teno/byte is more than {HIGH_FEE_WARNING_MULTIPLE} times "
                    f"the \"high\" rate ({format_fee_rate(rates['high'])} Teno/byte), which looks like a typing mistake. "
                    f"A file has no confirmation dialog, so it is refused; use a lower rate or fee=fixed:<tenos>.")
        else:
            fee_rate = rates["normal"]

        # ---- 3. coins, selection, the unsigned transaction -------------------------------------------------
        utxos = hd_wallet.wallet_utxos(conn, blockchain.utxo_set)
        existing_change = {r["address"] for r in tcb.list_addresses(conn, "p2wpkh", hd_wallet.CHAIN_INTERNAL)}
        try:
            tx, selection, change_row = build_unsigned_multi_transaction(
                conn, utxos, outputs, height, block_time,
                fee_rate=fee_rate, fixed_fee=fixed_fee,
                allowed_owners=allowed, excluded_outpoints=_spent_in_mempool(mempool),
                change_address=change_address)
        except InsufficientFundsError as e:
            where = "" if allowed is None else " from the funding sources named in the file (no other address was used)"
            raise CreateTxError(f"Insufficient funds{where}: {e}") from None
        except TooManyInputsError as e:
            raise CreateTxError(str(e)) from None
        except SendError as e:
            raise CreateTxError(str(e)) from None
        except TimelockError as e:
            raise CreateTxError(str(e)) from None
    finally:
        conn.close()

    # ---- 4. the report -------------------------------------------------------------------------------------
    payments = sum(spec.amount_tenos for spec in plan.outputs)
    total_in = sum(int(u["value"]) for u in selection.utxos)
    has_change = selection.change > 0
    change_value = int(tx.vout[-1].value) if has_change else 0
    fee = total_in - payments - change_value
    if fee < 0 or total_in != payments + change_value + fee or len(tx.vout) != len(outputs) + (1 if has_change else 0):
        raise CreateTxError("createtransaction: internal error, the amounts of the transaction do not add up; "
                            "nothing was returned")
    if selection.fee > fee:
        raise CreateTxError("createtransaction: internal error, the fee is below the selected fee; nothing was returned")

    addr_types = [(u.get("wallet_address") or {}).get("addr_type", "p2wpkh") for u in selection.utxos]
    plens = [wallet_send._preimage_len(u) for u in selection.utxos]
    signed_size = len(wallet_send._dummy_signed_copy(tx, addr_types, plens).serialize())
    unsigned_raw = tx.serialize()
    all_native = all(t == "p2wpkh" for t in addr_types)

    issues = signing_issues(wallet, selection.utxos)
    issue_by_index = {i["index"] for i in issues}

    inputs = []
    for i, u in enumerate(selection.utxos):
        row = u.get("wallet_address") or {}
        tag = u.get("from_source", "auto")
        owner_script = bytes.fromhex(u["script_pubkey"])
        if int(u.get("condition_flag") or 0) in REFUND_FLAGS and u.get("c4_role") == "refund":
            owner_script = bytes(u["refund_script"])
        inputs.append({
            "index": i, "txid": u["txid"], "vout": int(u["vout"]),
            "address": extract_address_from_script(owner_script) or row.get("address"),
            "address_type": row.get("addr_type"),
            "amount_tenos": int(u["value"]),
            "kind": _KIND.get(int(u.get("condition_flag") or 0), "plain"),
            "source": tag.split(":", 1)[0],
            "label": row.get("label") or "",
            "signable": i not in issue_by_index,
        })

    out_list = [_output_dict(i, spec) for i, spec in enumerate(plan.outputs)]
    change_addr_text = None
    if has_change:
        change_addr_text = extract_address_from_script(bytes(tx.vout[-1].script_pubkey))
        out_list.append({"index": len(out_list), "role": "change", "type": "payment", "address": change_addr_text,
                         "amount_tenos": change_value, "description": ""})
        if change_address is None and change_row is not None:
            if change_row["address"] in existing_change:
                notes.append("the change goes to an unused internal address of this wallet that was already there "
                             "(it is reused until it has been used on-chain, so building does not use up address indexes)")
            else:
                notes.append("a new internal change address was created for this transaction")
    if any(spec.description for spec in plan.outputs):
        notes.append("descriptions are shown in this answer only: they are not part of the transaction and this "
                     "wallet does not store them")

    unsigned_txid = tx.txid()

    # ---- 5. secrets: save them (or not) and report ---------------------------------------------------------
    warnings: List[dict] = []
    if secrets_found:
        wanted_save = plan.secrets_save is not False          # not written in the file: save, like the Send tab
        if wanted_save:
            saved, reason = save_secrets(wallet, secrets_found, unsigned_txid if all_native else None)
        else:
            saved, reason = False, "secrets_save=false"
        by_index = {spec.index: spec for spec in plan.outputs}
        for item in secrets_found:
            item["saved"] = saved
            if not saved:
                warnings.append({"code": "SECRET_NOT_SAVED", "output_index": item["output_index"], "reason": reason,
                                 "message": _not_saved_message(by_index[item["output_index"]], reason)})
        if saved:
            where = tcs_module.tcs_path_of(wallet)
            notes.append(f"the secret of output(s) {', '.join(str(i['output_index']) for i in secrets_found)} was saved "
                         f"under the transaction ID {unsigned_txid} in {where.name if where else 'the wallet'} (not "
                         f"encrypted; File > My Secrets). The transaction is not sent yet: if you never send it, "
                         f"delete the secret there")
    if plan.secrets_save is True and hash_only:
        for spec in hash_only:
            notes.append(f"output {spec.index}: secrets_save has no effect here: only the secret hash was given, so "
                         f"the node does not know the secret and there is nothing to save")

    response = {
        "success": True,
        "status": "unsigned",
        "ready_to_sign": not issues,
        "source_file": str(source_file),
        "format": plan.format,
        "network": "main",
        "transaction": {
            "hex": unsigned_raw.hex(),
            "unsigned_txid": unsigned_txid,
            "txid": unsigned_txid if all_native else None,
            "txid_is_final": all_native,
            "size_unsigned_bytes": len(unsigned_raw),
            "estimated_signed_size_bytes": signed_size,
            "fee_tenos": fee,
            "fee_rate_tenos_per_byte": format_fee_rate(Fraction(fee, signed_size)),
            "total_input_tenos": total_in,
            "total_output_tenos": payments,
            "change_tenos": change_value,
            "change_address": change_addr_text,
            "inputs": inputs,
            "outputs": out_list,
        },
        "signing_issues": issues,
    }
    if secrets_found:                            # these two keys exist only when the node knows a secret
        response["secrets"] = secrets_found
        response["warnings"] = warnings
    response["notes"] = notes
    response["next_step"] = 'signrawtransaction "<hex>" adaptive'
    return response


def run(line_or_path: str, wallet: Optional[dict], blockchain, mempool=None, is_command_line: bool = True) -> dict:
    """
    The whole command for the console: the raw line (or a bare path) -> file -> plan -> the response.
    Raises CreateTxError for every problem, whatever its stage.
    """
    path = parse_console_path(line_or_path) if is_command_line else strip_invisible(str(line_or_path)).strip()
    if not wallet or not wallet.get("_tcb_path"):
        raise CreateTxError("createtransaction: no wallet is open. Open one first (File > Wallet > Open Wallet).")
    try:
        plan, absolute = parse_file(path)
    except TxFileError as e:
        raise CreateTxError(str(e)) from None
    try:
        return create_transaction(plan, absolute, wallet, blockchain, mempool)
    except CreateTxError:
        raise
    except Exception as e:
        raise CreateTxError(f"createtransaction failed: {e}") from None
