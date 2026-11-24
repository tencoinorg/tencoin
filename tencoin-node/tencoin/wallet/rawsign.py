"""
signrawtransaction: the one Qt-free core behind the node RPC (explicit private keys only) and the GUI console
(adaptive / label: / address: / keys).

  parse_signers(signers)               -> normalised list of items, or SignerError
  plan_from_keys(items)                -> SignPlan from explicit private keys (no wallet; node RPC)
  plan_from_wallet(wallet, items)      -> SignPlan from the OPEN wallet (adaptive / label / address / keys)
  make_prevout_lookup(utxo_set, mempool) -> callable (txid, vout) -> (prevout dict | None, unconfirmed: bool)
  sign_raw(tx_hex, plan, lookup, chain_ctx) -> the result dict of section 4.5 of the change specification

Signing itself is wallet/send._sign_input; the check of every signature is wallet/send.verify_signed_input,
the very code create_multi_send_transaction runs before a send. Nothing here broadcasts.

Key material: never logged, never put in a message, dropped as soon as the input is signed.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import hd_wallet, tcb
from . import send as wallet_send
from .hashlock import (
    PATH_REDEEM, PATH_REFUND, c4_open_path, c4_wallet_path, has_valid_expiry_part,
    REFUND_FLAGS, ZONE_LOCKED, c5_open_zone, has_valid_full_part, refund_wallet_path,
)
from .hd_wallet import CHAIN_IMPORTED, KeyRing
from .privkey import (
    ParsedPrivateKey, PrivateKeyError, can_sign, derive_address, parse_private_key, signing_secret,
)
from .send import SendError
from .timelock import is_timelocked
from ..transaction.script import extract_address_from_script
from ..utils.descriptors import pubkey_from_p2pk_script
from ..transaction.serialization import parse_tx_from_bytes
from ..utils.addresses import validate_address
from ..utils.constants import (
    COINBASE_MATURITY, COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL, TIMELOCK_MODE_HEIGHT,
)

NO_KEYS_MESSAGE = ('no private keys given (labels, addresses and "adaptive" are available only in the GUI '
                   'console, which can see the open wallet)')
NO_WALLET_MESSAGE = "no wallet is open; give a private key"
WATCH_ONLY_MESSAGE = "this wallet has no private keys (watch-only); use an explicit private key"
SECRET_ONLY_CONSOLE = "are available only in the GUI console"
_MAX_ECHO = 40                   # an unknown item longer than this is never printed back (it may be a key)

KIND_BY_FLAG = {
    0: "plain",
    COND_FLAG_TIMELOCK: "timelock",
    COND_FLAG_HASHLOCK: "hashlock",
    COND_FLAG_TIMELOCK_HASHLOCK: "conditional",
    COND_FLAG_HASHLOCK_EXPIRY: "hashlock_expiry",
    COND_FLAG_FULL: "timelock_hashlock_expiry",
}


_INPUT_FIELDS = ("index", "txid", "vout", "amount_tenos", "address", "address_type", "kind", "status", "signed_with")


class SignerError(ValueError):
    """The signers argument (or the transaction hex) cannot be used; the message is ready to show."""


# ---------------------------------------------------------------------------
# signer items
# ---------------------------------------------------------------------------

def parse_signers(signers) -> List[str]:
    """None / "" / [] -> []. A string or a list of strings -> the stripped, non-empty, de-duplicated items
    (order kept). Anything else is a SignerError."""
    if signers is None:
        return []
    if isinstance(signers, str):
        signers = [signers]
    if not isinstance(signers, (list, tuple)):
        raise SignerError("signers must be a string or a list of strings")
    out: List[str] = []
    for item in signers:
        if not isinstance(item, str):
            raise SignerError("every signer must be a string")
        item = item.strip()
        if item and item not in out:
            out.append(item)
    return out


def _shown(item: str, number: int) -> str:
    return f'"{item}"' if len(item) <= _MAX_ECHO else f"signer #{number}"


def _split_prefix(item: str) -> Tuple[Optional[str], str]:
    low = item.lower()
    for prefix in ("label:", "address:", "privkey:"):
        if low.startswith(prefix):
            return prefix[:-1], item[len(prefix):].strip()
    return None, item


def _parse_key(text: str, number: int) -> ParsedPrivateKey:
    try:
        return parse_private_key(text)
    except PrivateKeyError as e:
        raise SignerError(f"signer #{number}: {e}") from None


def classify_items(items: List[str], label_exists: Optional[Callable[[str], bool]] = None) -> List[Tuple[str, object]]:
    """
    Every item as (kind, value): ("adaptive", None), ("label", name), ("address", addr) or ("privkey",
    ParsedPrivateKey). Bare strings are resolved in the order of the specification: adaptive, a valid address, a
    private key, a label of the open wallet (`label_exists`), else an error that never echoes a long item.
    `adaptive` cannot be combined with anything else.
    """
    out: List[Tuple[str, object]] = []
    for n, item in enumerate(items, 1):
        prefix, rest = _split_prefix(item)
        if prefix == "label":
            if not rest:
                raise SignerError(f"signer #{n}: label: needs a label name")
            out.append(("label", rest))
        elif prefix == "address":
            info = validate_address(rest)
            if not info.get("isvalid"):
                raise SignerError(f"signer #{n}: address: needs a valid address")
            out.append(("address", info["address"]))          # canonical text (pk(<hex>) for a p2pk key)
        elif prefix == "privkey":
            out.append(("privkey", _parse_key(rest, n)))
        elif item.lower() == "adaptive":
            out.append(("adaptive", None))
        elif validate_address(item).get("isvalid"):
            out.append(("address", validate_address(item)["address"]))
        else:
            try:
                out.append(("privkey", parse_private_key(item)))
            except PrivateKeyError:
                if label_exists is not None and label_exists(item):
                    out.append(("label", item))
                else:
                    raise SignerError(
                        f'{_shown(item, n)} is not an address, a private key, a label of the open wallet, '
                        f'or "adaptive"') from None
    if any(k == "adaptive" for k, _ in out) and len(out) > 1:
        raise SignerError('"adaptive" cannot be combined with other signers')
    return out


# ---------------------------------------------------------------------------
# plans: who may sign what, and with which secret
# ---------------------------------------------------------------------------

@dataclass
class SignPlan:
    secret: object = None                                   # bare seed / KeyRing handed to derive_private_key_for_address
    allowed: Dict[str, dict] = field(default_factory=dict)  # scriptPubKey hex -> address row we MAY sign for
    known: Dict[str, dict] = field(default_factory=dict)    # scriptPubKey hex -> every row we can name an owner by
    tags: Dict[str, str] = field(default_factory=dict)      # address -> adaptive | label:<n> | address:<a> | privkey
    key_scripts: Dict[int, set] = field(default_factory=dict)   # explicit key number -> scripts it can own
    tcb_path: Optional[str] = None                          # the wallet's .tcb, for saved secrets (None: no wallet)

    def drop_secrets(self):
        self.secret = None


def _key_rows(parsed: ParsedPrivateKey) -> List[Tuple[dict, bytes]]:
    """(synthetic address row, key) for every address form this key can own (specification 4.6)."""
    forms: List[Tuple[str, bool]]
    if parsed.source == "hex":
        forms = [("p2pkh", True), ("p2sh", True), ("p2wpkh", True), ("p2pkh", False),
                 ("p2pk", True), ("p2pk", False)]
    elif parsed.compressed:
        forms = [("p2pkh", True), ("p2sh", True), ("p2wpkh", True), ("p2pk", True)]
    else:
        forms = [("p2pkh", False), ("p2pk", False)]
    rows = []
    for addr_type, compressed in forms:
        address, script, _pub = derive_address(ParsedPrivateKey(parsed.key, compressed, parsed.source), addr_type)
        rows.append(({"addr_type": addr_type, "chain": CHAIN_IMPORTED, "idx": 0, "address": address,
                      "script_pubkey": script.hex(), "label": "", "used": 1}, parsed.key))
    return rows


def _add_explicit_keys(plan: SignPlan, keys: List[ParsedPrivateKey], imported: Dict[str, bytes]):
    for number, parsed in enumerate(keys, 1):
        plan.key_scripts[number] = set()
        for row, key in _key_rows(parsed):
            plan.allowed[row["script_pubkey"]] = row
            plan.known[row["script_pubkey"]] = row
            plan.tags[row["address"]] = "privkey"
            plan.key_scripts[number].add(row["script_pubkey"])
            imported[row["address"]] = key


def plan_from_keys(items: List[str]) -> SignPlan:
    """The node RPC's plan: explicit private keys only. Labels, addresses and "adaptive" need the open wallet,
    which only the GUI console can see."""
    if not items:
        raise SignerError(NO_KEYS_MESSAGE)
    keys = []
    for n, item in enumerate(items, 1):
        prefix, rest = _split_prefix(item)
        if prefix in ("label", "address") or item.lower() == "adaptive" or validate_address(item).get("isvalid"):
            raise SignerError(f"signer #{n} is not a private key. Labels, addresses and \"adaptive\" are available "
                              f"only in the GUI console, which can see the open wallet; here give private keys "
                              f"(WIF or 64 hex digits)")
        try:
            keys.append(parse_private_key(rest if prefix == "privkey" else item))
        except PrivateKeyError as e:
            raise SignerError(f"signer #{n} is not a usable private key: {e}") from None
    plan = SignPlan()
    imported: Dict[str, bytes] = {}
    _add_explicit_keys(plan, keys, imported)
    plan.secret = KeyRing(None, imported)
    return plan


def plan_from_wallet(wallet: Optional[dict], items: List[str]) -> SignPlan:
    """
    The console's plan. No items = adaptive. Items that name the wallet (adaptive, label:, address:) need an open,
    signing wallet; explicit private keys work with or without one. Wallet and explicit keys can be mixed.
    """
    has_wallet = bool(wallet and wallet.get("_tcb_path"))
    conn = tcb.open_tcb(wallet["_tcb_path"]) if has_wallet else None
    try:
        rows = tcb.list_addresses(conn) if conn else []
        by_label: Dict[str, List[dict]] = {}
        for r in rows:
            key = (r.get("label") or "").strip().casefold()
            if key:
                by_label.setdefault(key, []).append(r)
        classified = classify_items(
            items or ["adaptive"],
            label_exists=lambda text: text.strip().casefold() in by_label)
        uses_wallet = any(k in ("adaptive", "label", "address") for k, _ in classified)

        plan = SignPlan()
        imported: Dict[str, bytes] = {}
        seed = None
        if uses_wallet:
            if not has_wallet:
                raise SignerError(NO_WALLET_MESSAGE)
            if wallet.get("is_watch_only") or not can_sign(wallet):
                raise SignerError(WATCH_ONLY_MESSAGE)
            secret = signing_secret(wallet)
            if isinstance(secret, KeyRing):
                seed, imported = secret.seed, dict(secret.imported)
            else:
                seed = secret
            plan.tcb_path = wallet["_tcb_path"]
            for r in rows:
                plan.known[r["script_pubkey"]] = r
        elif has_wallet:
            plan.tcb_path = wallet["_tcb_path"]     # saved secrets are still the wallet's to offer

        by_address = {r["address"]: r for r in rows}
        keys: List[ParsedPrivateKey] = []
        for kind, value in classified:
            if kind == "adaptive":
                for r in rows:
                    plan.allowed[r["script_pubkey"]] = r
                    plan.tags.setdefault(r["address"], "adaptive")
            elif kind == "label":
                matches = by_label.get(str(value).strip().casefold())
                if not matches:
                    raise SignerError(f'no address with label "{value}" in the open wallet')
                for r in matches:
                    plan.allowed[r["script_pubkey"]] = r
                    plan.tags.setdefault(r["address"], f"label:{str(value).strip()}")
            elif kind == "address":
                r = by_address.get(value)
                if r is None:
                    raise SignerError(f"address {value} is not in the open wallet")
                plan.allowed[r["script_pubkey"]] = r
                plan.tags.setdefault(r["address"], f"address:{value}")
            else:
                keys.append(value)
        _add_explicit_keys(plan, keys, imported)
        plan.secret = KeyRing(seed, imported) if (imported or seed is not None) else None
        return plan
    finally:
        if conn is not None:
            conn.close()


# ---------------------------------------------------------------------------
# previous outputs
# ---------------------------------------------------------------------------

def txout_to_prevout(txid: str, vout: int, txout) -> dict:
    """A transaction output (a mempool parent's) in the dict form _sign_input and the verifiers read."""
    return {
        "txid": txid, "vout": vout, "value": int(txout.value),
        "script_pubkey": bytes(txout.script_pubkey).hex(),
        "condition_flag": int(getattr(txout, "condition_flag", 0) or 0),
        "time_mode": getattr(txout, "time_mode", None),
        "lock_time": getattr(txout, "lock_time", None),
        "secret_hash": getattr(txout, "secret_hash", None),
        "refund_script": getattr(txout, "refund_script", None),
        "is_coinbase": False, "height": None,
    }


def make_prevout_lookup(utxo_set, mempool=None) -> Callable[[str, int], Tuple[Optional[dict], bool]]:
    """(txid, vout) -> (prevout dict, unconfirmed). The confirmed UTXO set first, then a mempool parent."""
    def lookup(txid: str, vout: int):
        u = utxo_set.get_utxo(txid, vout) if utxo_set is not None else None
        if u is not None:
            return dict(u), False
        if mempool is not None:
            parent = mempool.get_transaction(txid)
            if parent is not None and 0 <= vout < len(parent.vout):
                return txout_to_prevout(txid, vout, parent.vout[vout]), True
        return None, False
    return lookup


# ---------------------------------------------------------------------------
# the signing algorithm
# ---------------------------------------------------------------------------

def _script_shape(script: bytes) -> Optional[str]:
    s = bytes(script)
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return "p2pkh"
    if len(s) == 23 and s[:2] == b"\xa9\x14" and s[22:] == b"\x87":
        return "p2sh"
    if len(s) == 22 and s[:2] == b"\x00\x14":
        return "p2wpkh"
    if pubkey_from_p2pk_script(s) is not None:
        return "p2pk"
    return None


def _hex(value) -> Optional[str]:
    if value is None:
        return None
    return bytes(value).hex() if isinstance(value, (bytes, bytearray)) else str(value)


def _decode(tx_hex: str):
    text = (tx_hex or "").strip()
    if not text:
        raise SignerError("empty transaction hex")
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raise SignerError("the transaction is not valid hex") from None
    try:
        tx, offset = parse_tx_from_bytes(raw, 0)
    except Exception as e:
        raise SignerError(f"cannot decode the transaction: {e}") from None
    if offset != len(raw):
        raise SignerError("cannot decode the transaction: extra bytes after the end of the transaction")
    if not tx.vin:
        raise SignerError("the transaction has no inputs")
    seen = set()
    for txin in tx.vin:
        outpoint = (txin.prev_txid, txin.vout)
        if outpoint in seen:
            raise SignerError(f"the transaction spends {txin.prev_txid}:{txin.vout} twice")
        seen.add(outpoint)
    return tx


def _lock_text(u: dict) -> str:
    mode = u.get("time_mode")
    return f"{'height' if mode == TIMELOCK_MODE_HEIGHT else 'timestamp'} {u.get('lock_time')}"


def sign_raw(tx_hex: str, plan: SignPlan, lookup: Callable, chain_ctx: Tuple[int, int]) -> dict:
    """
    Sign every input of `tx_hex` that `plan` covers and return the result dict of section 4.5 (hex, complete,
    txid, size, total_inputs, signed_inputs, inputs, errors, warnings). Inputs already carrying a correct
    signature are left alone, so several passes can be made. Raises SignerError for a transaction that cannot
    be decoded; per-input problems are reported in the result, never raised. Never broadcasts.
    """
    height, block_time = chain_ctx
    tx = _decode(tx_hex)
    inputs: List[dict] = []
    errors: List[dict] = []
    warnings: List[str] = []

    conn = tcb.open_tcb(plan.tcb_path) if plan.tcb_path else None
    matched_scripts = set()
    signed_now: List[Tuple[int, dict]] = []
    try:
        for i, txin in enumerate(tx.vin):
            entry = {"index": i, "txid": txin.prev_txid, "vout": txin.vout}
            inputs.append(entry)

            def fail(status: str, message: str):
                entry["status"] = status
                errors.append({"index": i, "txid": txin.prev_txid, "vout": txin.vout,
                               "scriptSig": bytes(txin.script_sig or b"").hex(), "sequence": txin.sequence,
                               "error": message})

            prevout, unconfirmed = lookup(txin.prev_txid, txin.vout)
            if prevout is None:
                entry.update({"amount_tenos": None, "address": None, "address_type": None, "kind": None})
                fail("missing_prevout", f"previous output {txin.prev_txid}:{txin.vout} not found "
                                        f"(unknown or already spent)")
                continue
            if unconfirmed:
                warnings.append(f"input {i} spends an unconfirmed output")
            u = dict(prevout)
            u["script_pubkey"] = _hex(u["script_pubkey"])
            flag = int(u.get("condition_flag") or 0)
            u["condition_flag"] = flag
            if u.get("refund_script") is not None:
                u["refund_script"] = bytes(bytes.fromhex(u["refund_script"])
                                           if isinstance(u["refund_script"], str) else u["refund_script"])
            spk_hex = u["script_pubkey"]
            kind = KIND_BY_FLAG.get(flag)
            entry["amount_tenos"] = int(u["value"])
            entry["kind"] = kind

            if kind is None:
                entry.update({"address": None, "address_type": None})
                fail("unsupported_script", f"input {i}: unknown conditional output type 0x{flag:02x}")
                continue

            # ---- already signed (by an earlier pass, or by somebody else)? Leave it alone. -------------
            # This comes before any question of ownership: a correct signature counts whoever made it.
            if txin.script_sig or txin.witness:
                ok, _why = wallet_send.verify_signed_input(tx, i, u)
                if ok:
                    spk_bytes = bytes.fromhex(spk_hex)
                    entry["address"] = extract_address_from_script(spk_bytes)
                    entry["address_type"] = _script_shape(spk_bytes)
                    entry["status"] = "already_signed"
                    continue

            # ---- who owns it, and with which path -----------------------------------------------
            owner_row = None
            if flag in REFUND_FLAGS:
                is_full = flag == COND_FLAG_FULL
                if not (has_valid_full_part(u) if is_full else has_valid_expiry_part(u)):
                    entry.update({"address": None, "address_type": None})
                    fail("unsupported_script", f"input {i}: malformed {'full' if is_full else 'refund'}-lock output")
                    continue
                rs_hex = _hex(u["refund_script"])
                u["redeem_wallet_address"] = plan.allowed.get(spk_hex)
                u["refund_wallet_address"] = plan.allowed.get(rs_hex)
                for s in (spk_hex, rs_hex):
                    if s in plan.known or s in plan.allowed:
                        matched_scripts.add(s)
                open_path = c5_open_zone(u, height, block_time) if is_full else c4_open_path(u, height, block_time)
                locked_c5 = is_full and open_path == ZONE_LOCKED
                open_script = bytes.fromhex(rs_hex if open_path == PATH_REFUND else spk_hex)
                entry["address"] = extract_address_from_script(open_script)
                role = refund_wallet_path(u, height, block_time)
                if locked_c5:
                    # LOCKED: nobody can spend it yet. Like every lock this is warned about, never refused:
                    # sign as the owner this wallet is (the redeem owner first), so a signature can be prepared
                    # for later. The node rejects the transaction until the lock is reached.
                    role = (PATH_REDEEM if u["redeem_wallet_address"] is not None
                            else PATH_REFUND if u["refund_wallet_address"] is not None else None)
                    warnings.append(f"input {i} is a full-lock coin that is still LOCKED until {_lock_text(u)}; "
                                    f"the node will reject this transaction until then")
                if role is None:
                    owner_known = plan.known.get(rs_hex if open_path == PATH_REFUND else spk_hex)
                    entry["address_type"] = (owner_known or {}).get("addr_type")
                    if owner_known is not None:
                        fail("not_covered", f"{'full' if is_full else 'refund'}-lock coin: the open path belongs to {entry['address']}, "
                                            f"which is not covered by the given signer(s)")
                    else:
                        fail("not_ours", f"{'full' if is_full else 'refund'}-lock coin: the path that is open now ({open_path}) belongs to "
                                         f"{entry['address']}, which is not an address of this wallet or key set")
                    continue
                u["c4_role"] = role
                owner_row = u["redeem_wallet_address"] if role == PATH_REDEEM else u["refund_wallet_address"]
                u["wallet_address"] = owner_row
                owner_script = bytes.fromhex(spk_hex if role == PATH_REDEEM else rs_hex)
            else:
                owner_script = bytes.fromhex(spk_hex)
                entry["address"] = extract_address_from_script(owner_script)
                if spk_hex in plan.known or spk_hex in plan.allowed:
                    matched_scripts.add(spk_hex)

            shape = _script_shape(owner_script)
            if shape is None:
                entry["address_type"] = None
                fail("unsupported_script", f"input {i}: this wallet can sign only p2pkh, p2pk, p2sh-p2wpkh and "
                                           f"p2wpkh outputs; this script is something else")
                continue
            entry["address_type"] = shape

            if owner_row is None:
                owner_row = plan.allowed.get(spk_hex)
                if owner_row is None:
                    known = plan.known.get(spk_hex)
                    if known is not None:
                        fail("not_covered", f"input {i} belongs to {known['address']}, which is not covered "
                                            f"by the given signer(s)")
                    else:
                        fail("not_ours", f"input {i}: no given key or wallet address owns this output")
                    continue
                u["wallet_address"] = owner_row

            # ---- the secret of a hash lock ----------------------------------------------------------
            needs_secret = flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) or u.get("c4_role") == PATH_REDEEM
            if needs_secret:
                if conn is not None:
                    hd_wallet.attach_preimages(conn, [u])
                if not u.get("preimage"):
                    where = "" if conn is not None else f" (saved secrets {SECRET_ONLY_CONSOLE})"
                    fail("missing_secret", f"the secret for hash-locked coin {txin.prev_txid}:{txin.vout} "
                                           f"is missing; enter it first (File > UTXOs){where}")
                    continue

            # ---- locks are warned about, never refused ----------------------------------------------
            if flag in (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK) and is_timelocked(u, height, block_time):
                warnings.append(f"input {i} is time-locked until {_lock_text(u)}; the node will reject the "
                                f"transaction until then")
            if u.get("is_coinbase") and u.get("height") is not None and (height + 1 - int(u["height"])) < COINBASE_MATURITY:
                warnings.append(f"input {i} spends a coinbase output that is not mature yet; the node will "
                                f"reject the transaction until it is")

            # ---- sign (restore the input if signing fails) -------------------------------------------
            snapshot = (txin.script_sig, list(txin.witness or []), tx.has_witness)
            txin.script_sig, txin.witness = b"", []
            key = None
            try:
                key = hd_wallet.derive_private_key_for_address(plan.secret, owner_row)
                wallet_send._sign_input(tx, i, u, key)
            except (SendError, ValueError, KeyError) as e:
                txin.script_sig, txin.witness, tx.has_witness = snapshot[0], snapshot[1], snapshot[2]
                fail("failed", str(e))
                continue
            finally:
                key = None

            tx.has_witness = any(t.witness for t in tx.vin)
            ok, reason = wallet_send.verify_signed_input(tx, i, u)
            if not ok:
                txin.script_sig, txin.witness = snapshot[0], snapshot[1]
                tx.has_witness = any(t.witness for t in tx.vin)
                fail("failed", reason)
                continue
            entry["status"] = "signed"
            entry["signed_with"] = plan.tags.get(owner_row["address"], "privkey")
            signed_now.append((i, u))
    finally:
        if conn is not None:
            conn.close()

    tx.has_witness = any(t.witness for t in tx.vin)

    for number, scripts in sorted(plan.key_scripts.items()):
        if not (scripts & matched_scripts):
            warnings.append(f"key #{number} does not match any input")

    inputs = [{k: e[k] for k in _INPUT_FIELDS if k in e} for e in inputs]
    done = sum(1 for e in inputs if e.get("status") in ("signed", "already_signed"))
    complete = done == len(tx.vin) and not errors
    raw = tx.serialize()
    return {
        "hex": raw.hex(),
        "complete": complete,
        "txid": tx.txid(),
        "size": len(raw),
        "total_inputs": len(tx.vin),
        "signed_inputs": done,
        "inputs": inputs,
        "errors": errors,
        "warnings": warnings,
    }
