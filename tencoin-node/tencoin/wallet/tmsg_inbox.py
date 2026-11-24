"""
The Inbox logic behind the GUI tab (no Qt in here, so all of it is testable):

    accounts            which wallet addresses act as Inbox accounts (labelled receive addresses
                        of type P2PKH / P2WPKH)
    scan_inbox          finds received TMSG messages: for every coin the wallet received, the
                        transaction is fetched with `gettransaction`; if it carries a TMSG
                        OP_RETURN, the payment output tells which wallet address it was sent to and
                        input 0 tells who sent it -- the sender's address is read from the output
                        that input spends, which the sender had to sign for, so it is backed by a
                        signature and not just a claim inside the message
    resolve_public_key  the recipient's public key (from the chat, from the wallet itself, or the
                        node's `getpublickey`)
    prepare_message / submit_message
                        encrypt, choose coins, sign -- then put into the mempool, broadcast, and
                        record in the .tcm
    decrypt_message     decrypts one stored message with the address's own private key -- only
                        when the user asks for it; the text is then stored for good

Received messages are never decrypted automatically.
"""

import time
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Callable, Dict, List, Optional

from ..transaction.script import extract_address_from_script, candidate_pubkeys_from_txin
from ..utils.addresses import validate_address
from ..utils.constants import TMSG_MIN_AMOUNT, TMSG_MAX_MESSAGE_BYTES, TMSG_PAYLOAD_OVERHEAD
from ..utils.crypto import hash160
from ..utils.tmsg import is_tmsg_tx
from . import tcb, tcm, hd_wallet
from .send import SendError
from .tmsg_crypto import (
    TmsgError, compress_pubkey, decrypt_payload, encrypt_message, is_valid_payload,
    message_size, public_key_for_private, pubkey_from_hex,
)
from .tmsg_send import (
    MESSAGE_ADDRESS_TYPES, TmsgPlan, check_message_address, plan_tmsg_transaction,
    build_and_sign_tmsg_transaction,
)

UNKNOWN_PEER = "unknown"      # contact name of a message whose sender could not be resolved
MAX_NEW_TX_PER_SCAN = 40      # transactions looked at per scan pass (the rest wait for the next one)
INBOX_CHAINS = (hd_wallet.CHAIN_EXTERNAL, hd_wallet.CHAIN_IMPORTED)   # receiving addresses + imported-key addresses

GetTx = Callable[[str], Optional[dict]]    # txid -> `gettransaction` result, or None if not found


class LookupError_(Exception):
    """The public key of an address could not be found."""


# ---------------------------------------------------------------------------
# accounts
# ---------------------------------------------------------------------------

def list_accounts(tcb_conn, labelled_only: bool = True) -> List[dict]:
    """
    The wallet addresses that are Inbox accounts: receiving (chain 0) P2PKH and P2WPKH addresses plus
    the addresses of imported private keys (chain 2: importprivkey, restore from private key), P2PKH
    first, each in index order. By default only the ones with a label (the Receive tab's labels) --
    the Inbox shows them like separate accounts. The addresses of imported private keys are always
    listed, label or not: a wallet made from a private key cannot create another address, so a
    missing label (importprivkey without one, or a label deleted in the Receive tab) must not leave
    it with no Inbox account at all.
    """
    rows = []
    for addr_type in MESSAGE_ADDRESS_TYPES:
        for chain in INBOX_CHAINS:
            for row in tcb.list_addresses(tcb_conn, addr_type, chain):
                if (labelled_only and chain != hd_wallet.CHAIN_IMPORTED
                        and not (row["label"] or "").strip()):
                    continue
                rows.append(row)
    return rows


def rpc_get_tx(node_controller) -> GetTx:
    """A GetTx that asks the node's own `gettransaction` command."""
    def get(txid: str) -> Optional[dict]:
        res = node_controller.rpc_call("gettransaction", {"txid": txid})
        if isinstance(res, dict) and "error" not in res and res.get("txid"):
            return res
        return None
    return get


def mempool_tmsg_txids(mempool) -> List[str]:
    """Txids of the mempool's TMSG transactions."""
    try:
        return [txid for txid, tx in list(mempool.transactions.items()) if is_tmsg_tx(tx)]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# who sent it
# ---------------------------------------------------------------------------

def peer_from_script(script: bytes) -> Optional[dict]:
    """
    {address, type, ok} of a scriptPubKey. `ok` says whether an encrypted reply is possible: only a
    P2PKH / P2WPKH address reveals a public key that can be tied to it; P2SH / P2WSH cannot.
    """
    address = extract_address_from_script(script)
    if not address:
        return None
    info = validate_address(address)
    addr_type = info.get("type", "unknown")
    return {"address": address, "type": addr_type, "ok": addr_type in MESSAGE_ADDRESS_TYPES}


def _hash160_of_address(address: str) -> Optional[bytes]:
    info = validate_address(address)
    hex_ = info.get("hash160") or info.get("witness_program")
    return bytes.fromhex(hex_) if hex_ and info.get("type") in MESSAGE_ADDRESS_TYPES else None


def verified_pubkey_from_input(vin: dict, address: str) -> str:
    """
    The compressed public key (hex) that input `vin` of a `gettransaction` result reveals for `address`
    -- only if hash160(key) really equals the address (never a guess). '' if there is none.
    """
    want = _hash160_of_address(address)
    if want is None:
        return ""
    txin = SimpleNamespace(
        witness=[bytes.fromhex(w) for w in vin.get("txinwitness") or []],
        script_sig=bytes.fromhex(vin.get("scriptSig") or ""),
    )
    for candidate, _source in candidate_pubkeys_from_txin(txin):
        if hash160(candidate) == want:
            try:
                return compress_pubkey(candidate).hex()
            except TmsgError:
                continue
    return ""


def resolve_sender(info: dict, get_tx: GetTx) -> Optional[dict]:
    """{address, type, ok, pubkey} of whoever signed input 0 of a transaction, or None if unknown."""
    vin = info.get("vin") or []
    if not vin or vin[0].get("coinbase"):
        return None
    first = vin[0]
    prev = get_tx(first["txid"])
    if not prev:
        return None
    try:
        script = bytes.fromhex(prev["vout"][first["vout"]]["scriptPubKey"])
    except (KeyError, IndexError, ValueError):
        return None
    peer = peer_from_script(script)
    if not peer:
        return None
    peer["pubkey"] = verified_pubkey_from_input(first, peer["address"]) if peer["ok"] else ""
    return peer


# ---------------------------------------------------------------------------
# scanning for received messages
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    new_messages: List[dict] = field(default_factory=list)   # {chat_id, message_id, account, peer, new_chat}
    looked_at: int = 0
    updated: int = 0                                          # pending messages that got confirmed / failed


def _tmsg_payload(info: dict) -> Optional[bytes]:
    for out in info.get("vout") or []:
        tm = out.get("tmsg")
        if tm and tm.get("payload"):
            try:
                return bytes.fromhex(tm["payload"])
            except ValueError:
                return None
    return None


def scan_inbox(tcb_conn, tcm_conn, utxo_set, get_tx: GetTx, extra_txids: Optional[List[str]] = None,
               limit: int = MAX_NEW_TX_PER_SCAN) -> ScanResult:
    """
    Look at every coin the wallet's Inbox addresses received (and the given unconfirmed TMSG txids) that
    has not been looked at yet; store each TMSG message found, creating the sender's chat on first contact.
    Every transaction is examined once (seen_txids), so deleted chats and messages stay deleted.
    """
    result = ScanResult()
    accounts = {r["script_pubkey"]: r for r in list_accounts(tcb_conn, labelled_only=False)}
    if not accounts:
        return result

    seen = tcm.seen_txids(tcm_conn)
    txids: List[str] = []
    for utxo in utxo_set.get_unspent_by_scripts([bytes.fromhex(s) for s in accounts]):
        if utxo["txid"] not in seen and utxo["txid"] not in txids:
            txids.append(utxo["txid"])
    for txid in extra_txids or []:
        if txid not in seen and txid not in txids:
            txids.append(txid)

    for txid in txids[:limit]:
        info = get_tx(txid)
        if info is None:
            continue                       # not found right now: look again on the next pass
        result.looked_at += 1
        payload = _tmsg_payload(info) if info.get("is_tmsg") else None
        if payload is None or not is_valid_payload(payload):
            tcm.mark_seen(tcm_conn, txid)
            continue

        # The recipients are the payment outputs BEFORE the OP_RETURN. Whatever follows it is change -- and a
        # message's change goes back to its sender's own address, which must not look like a message to itself.
        opret_n = next(n for n, out in enumerate(info["vout"]) if out.get("tmsg"))
        paid: Dict[str, int] = {}          # our account address -> amount it was paid
        for out in info["vout"][:opret_n]:
            row = accounts.get(out["scriptPubKey"])
            if row is not None:
                paid[row["address"]] = paid.get(row["address"], 0) + int(out["value"])
        if not paid:
            tcm.mark_seen(tcm_conn, txid)
            continue

        sender = resolve_sender(info, get_tx)
        peer_address = sender["address"] if sender else UNKNOWN_PEER
        stamp = int(info.get("time") or time.time())
        height = info.get("blockheight")
        for account, amount in paid.items():
            chat, created = tcm.get_or_create_chat(
                tcm_conn, account, peer_address,
                sender["type"] if sender else "", sender["pubkey"] if sender else "", commit=False)
            message_id = tcm.add_message(
                tcm_conn, chat["id"], "received", txid, peer_address, account, stamp, height,
                payload.hex(), amount=amount, commit=False)
            if message_id is not None:
                result.new_messages.append({"chat_id": chat["id"], "message_id": message_id, "account": account,
                                            "peer": peer_address, "new_chat": created})
        tcm.mark_seen(tcm_conn, txid, commit=False)
        tcm_conn.commit()
    return result


def refresh_pending(tcm_conn, get_tx: GetTx, now: Optional[int] = None) -> int:
    """Mark pending messages confirmed once their transaction is in a block, or failed once it has vanished."""
    now = int(now if now is not None else time.time())
    changed = 0
    for msg in tcm.pending_messages(tcm_conn):
        info = get_tx(msg["txid"])
        if info is not None and info.get("blockheight") is not None:
            tcm.set_confirmed(tcm_conn, msg["id"], int(info["blockheight"]), info.get("time"))
            changed += 1
        elif info is None and now - msg["timestamp"] > tcm.PENDING_TIMEOUT_SECONDS:
            tcm.set_failed(tcm_conn, msg["id"])
            changed += 1
    return changed


# ---------------------------------------------------------------------------
# the recipient's public key
# ---------------------------------------------------------------------------

def resolve_public_key(address: str, tcb_conn=None, seed: Optional[bytes] = None, tcm_conn=None,
                       account_address: Optional[str] = None, rpc_call: Optional[Callable] = None) -> bytes:
    """
    The compressed public key of `address`: from the chat if it is already known there, derived locally
    if the address is one of this wallet's own, otherwise by asking the node's `getpublickey` (which only
    knows addresses that have spent coins at least once). Raises LookupError_ with a message for the user.
    """
    check_message_address(address, "recipient address")
    if tcm_conn is not None and account_address:
        chat = tcm.find_chat(tcm_conn, account_address, address)
        if chat and chat["peer_pubkey"]:
            return bytes.fromhex(chat["peer_pubkey"])
    if tcb_conn is not None and seed is not None:
        row = tcb.get_address_row(tcb_conn, address)
        if row:
            return public_key_for_private(hd_wallet.derive_private_key_for_address(seed, row))
    if rpc_call is None:
        raise LookupError_("The node is not running, so the public key cannot be looked up.")
    res = rpc_call("getpublickey", {"address": address})
    if isinstance(res, dict) and res.get("success") and res.get("public_key"):
        return compress_pubkey(bytes.fromhex(res["public_key"]))
    reason = (res or {}).get("error") if isinstance(res, dict) else None
    raise LookupError_(reason or "The public key of this address could not be found.")


def pubkey_matches_address(pubkey: bytes, address: str) -> bool:
    """True if hash160 of the key (compressed or uncompressed form) is the address's hash."""
    want = _hash160_of_address(address)
    if want is None:
        return False
    pubkey = bytes(pubkey)
    forms = {pubkey}
    try:
        from ecdsa import SECP256k1, VerifyingKey
        vk = VerifyingKey.from_string(compress_pubkey(pubkey), curve=SECP256k1)
        forms.add(vk.to_string("compressed"))
        forms.add(vk.to_string("uncompressed"))
    except Exception:
        pass
    return any(hash160(f) == want for f in forms)


# ---------------------------------------------------------------------------
# sending
# ---------------------------------------------------------------------------

@dataclass
class PreparedMessage:
    tx: object
    plan: TmsgPlan
    payload: bytes
    change_row: Optional[dict]
    from_address: str
    to_address: str
    to_type: str
    text: str
    recipient_pubkey: bytes


def check_text(text: str) -> None:
    if not text or not text.strip():
        raise SendError("Write a message first.")
    if message_size(text) > TMSG_MAX_MESSAGE_BYTES:
        raise SendError(f"The message is {message_size(text)} bytes; the most one message can carry is "
                        f"{TMSG_MAX_MESSAGE_BYTES}.")


def spendable_utxos(tcb_conn, tcm_conn, utxo_set, mempool, from_address: str) -> List[dict]:
    """
    The wallet's coins a message may spend: every UTXO not already spent by a transaction waiting in the
    mempool, plus -- so that a second message does not have to wait for the first to be mined -- the
    still unconfirmed change that the wallet's own pending messages sent back to `from_address`.
    """
    utxos = hd_wallet.wallet_utxos(tcb_conn, utxo_set)
    spent = set(mempool.spent_inputs) if mempool is not None else set()
    utxos = [u for u in utxos if (u["txid"], u["vout"]) not in spent]

    row = tcb.get_address_row(tcb_conn, from_address)
    if row is None or mempool is None or tcm_conn is None:
        return utxos
    script = bytes.fromhex(row["script_pubkey"])
    for msg in tcm.pending_messages(tcm_conn):
        if msg["direction"] != "sent":
            continue
        tx = mempool.transactions.get(msg["txid"])
        if tx is None:
            continue
        for n, out in enumerate(tx.vout):
            if out.script_pubkey == script and out.value > 0 and (msg["txid"], n) not in spent:
                utxos.append({
                    "txid": msg["txid"], "vout": n, "value": out.value, "script_pubkey": script.hex(),
                    "height": None, "is_coinbase": False, "condition_flag": 0, "time_mode": None,
                    "lock_time": None, "secret_hash": None, "spendable": True, "confirmations": 0,
                    "wallet_address": row,
                })
    return utxos


def preview_plan(tcb_conn, tcm_conn, utxo_set, mempool, from_address: str, to_address: str, text: str,
                 amount: int, height: int, block_time: int) -> TmsgPlan:
    """The coins and the fee a message would use right now, without encrypting, signing or reserving anything."""
    payload_len = message_size(text) + TMSG_PAYLOAD_OVERHEAD
    utxos = spendable_utxos(tcb_conn, tcm_conn, utxo_set, mempool, from_address)
    return plan_tmsg_transaction(utxos, from_address, to_address, payload_len, amount, height, block_time)


def prepare_message(tcb_conn, tcm_conn, seed: bytes, utxo_set, mempool, from_address: str, to_address: str,
                    recipient_pubkey: bytes, text: str, amount: int, height: int, block_time: int
                    ) -> PreparedMessage:
    """Encrypt the text, choose the coins (from-address first), build and sign the transaction."""
    check_text(text)
    to_type = check_message_address(to_address, "recipient address")
    row = tcb.get_address_row(tcb_conn, from_address)
    if (not row or row["chain"] not in INBOX_CHAINS or row["addr_type"] not in MESSAGE_ADDRESS_TYPES):
        raise SendError("The From address is not a receiving P2PKH / P2WPKH address of this wallet.")
    if amount < TMSG_MIN_AMOUNT:
        raise SendError("The amount cannot be less than 0.00000001 TEC.")

    payload = encrypt_message(text.encode("utf-8"), recipient_pubkey)
    utxos = spendable_utxos(tcb_conn, tcm_conn, utxo_set, mempool, from_address)
    plan = plan_tmsg_transaction(utxos, from_address, to_address, len(payload), amount, height, block_time)
    tx, change_row = build_and_sign_tmsg_transaction(
        tcb_conn, seed, plan, to_address, payload, height, block_time, from_address)
    return PreparedMessage(tx, plan, payload, change_row, from_address, to_address, to_type, text,
                           compress_pubkey(recipient_pubkey))


def submit_message(prepared: PreparedMessage, tcb_conn, tcm_conn, mempool, utxo_set, p2p_node,
                   height: int, block_time: int, now: Optional[int] = None) -> dict:
    """
    Put the transaction into the mempool, broadcast it, and record the message in the .tcm (creating the
    chat if this is the first message to that address). Returns {"txid", "chat_id", "message_id", "new_chat"}.
    """
    tx = prepared.tx
    ok, reason = mempool.add_transaction(tx, utxo_set, height, current_block_time=block_time)
    if not ok:
        if prepared.change_row:
            tcb.remove_address(tcb_conn, prepared.change_row["address"])
        raise SendError(f"The node rejected the message: {reason}")
    if p2p_node is not None:
        p2p_node.broadcast_transaction(tx)

    chat, created = tcm.get_or_create_chat(
        tcm_conn, prepared.from_address, prepared.to_address, prepared.to_type,
        prepared.recipient_pubkey.hex())
    message_id = tcm.add_message(
        tcm_conn, chat["id"], "sent", tx.txid(), prepared.from_address, prepared.to_address,
        int(now if now is not None else time.time()), None, prepared.payload.hex(),
        plaintext=prepared.text, amount=prepared.plan.amount, fee=prepared.plan.fee)
    return {"txid": tx.txid(), "chat_id": chat["id"], "message_id": message_id, "new_chat": created}


# ---------------------------------------------------------------------------
# decrypting
# ---------------------------------------------------------------------------

def decrypt_message(tcb_conn, tcm_conn, seed: bytes, message_id: int) -> str:
    """
    Decrypt one received message with the private key of the wallet address it was sent to, store the text
    in the .tcm (so it is shown decrypted from then on) and return it.
    """
    msg = tcm.get_message(tcm_conn, message_id)
    if msg is None:
        raise TmsgError("That message no longer exists.")
    if msg["decrypted"]:
        return msg["plaintext"] or ""
    chat = tcm.get_chat(tcm_conn, msg["chat_id"])
    row = tcb.get_address_row(tcb_conn, chat["account_address"]) if chat else None
    if row is None:
        raise TmsgError("The address this message was sent to is not in this wallet.")
    private_key = hd_wallet.derive_private_key_for_address(seed, row)
    try:
        plain = decrypt_payload(bytes.fromhex(msg["payload_hex"]), private_key)
    finally:
        del private_key
    text = plain.decode("utf-8", errors="replace")
    tcm.set_decrypted(tcm_conn, message_id, text)
    return text
