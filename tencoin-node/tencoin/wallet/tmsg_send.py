"""
Building a TMSG transaction (an encrypted on-chain message).

    vout[0]  the recipient's address, `amount` Teno (default and minimum: 1 Teno -- the TMSG dust limit)
    vout[1]  OP_RETURN <the encrypted TMSG payload, whole and unchanged>      value 0
    vout[2]  change (only when something is left over): back to the From address (TMSG_CHANGE_TO_SENDER,
             so the account keeps its funds) or, if that is switched off, to a fresh BIP-84 change address

Inputs are chosen differently from a normal send, on purpose:

  * The address the message is sent FROM (the Inbox account the user picked) comes first, and at
    least one of its coins is always spent -- that is what ties the message to that address (the
    recipient resolves the sender from vin[0], and the input also reveals the sender's public key).
  * Only if that address cannot cover the amount plus the fee, change-address coins (chain 1)
    are added.
  * No other receiving address, index or label of the wallet is ever touched.
  * Hash-locked coins can pay too: C2 / C3 when the wallet holds the secret (and the time lock is
    reached), and a refund-lock (C4) coin on its REDEEM path.

The fee is fixed: TMSG_FEE_RATE (655) Teno for every byte of the finished transaction, counted on a
real, dummy-signed serialization of exactly this transaction (the same method the normal Send tab uses).
"""

from dataclasses import dataclass
from typing import List, Tuple

from ..utils.constants import (TMSG_FEE_RATE, TMSG_MIN_AMOUNT, TMSG_CHANGE_TO_SENDER, COND_FLAG_HASHLOCK_EXPIRY,
                               COND_FLAG_FULL)
from ..utils.addresses import script_for_address, validate_address
from ..utils.tmsg import op_return_payload, is_tmsg_tx
from ..transaction.tx import Transaction, TxIn, TxOut
from ..transaction.script import verify_input_signature
from . import tcb, hd_wallet
from .send import (
    SendError, InsufficientFundsError, TooManyInputsError, MAX_SEND_INPUTS,
    is_utxo_spendable_now, _dummy_signed_copy, _preimage_len, _sign_input, _assert_inputs_unlocked,
    change_destination, resolve_c4_inputs, PATH_REDEEM,
)
from .tmsg_crypto import op_return_script

MESSAGE_ADDRESS_TYPES = ("p2pkh", "p2wpkh")     # the address types a message can be sent to / from


@dataclass
class TmsgPlan:
    """Which coins a message will spend and what it costs. Nothing is reserved or signed yet."""
    utxos: List[dict]
    amount: int          # Teno to the recipient
    fee: int             # Teno (always TMSG_FEE_RATE * size, plus a few Teno of dust folded in when the change would be empty)
    change: int          # Teno back to the wallet (0 = no change output)
    size: int            # bytes of the finished transaction (estimate on a dummy-signed copy)
    fee_rate: int
    input_total: int


def check_message_address(address: str, what: str = "address") -> str:
    """The address type ('p2pkh' / 'p2wpkh') or a SendError -- messages need an address whose public key can be revealed."""
    info = validate_address((address or "").strip())
    if not info.get("isvalid"):
        raise SendError(f"The {what} is not a valid Tencoin address.")
    if info["type"] not in MESSAGE_ADDRESS_TYPES:
        raise SendError(f"The {what} must be a P2PKH or a P2WPKH address (got {info['type'].upper()}).")
    return info["type"]


def estimate_size(input_types: List[str], payload_len: int, dest_script: bytes, with_change: bool,
                  preimage_lens: List[int] = None, change_script: bytes = bytes(22)) -> int:
    """Byte size of the finished TMSG transaction, from a real dummy-signed serialization."""
    outputs = [TxOut(TMSG_MIN_AMOUNT, dest_script), TxOut(0, op_return_script(bytes(payload_len)))]
    if with_change:
        outputs.append(TxOut(TMSG_MIN_AMOUNT, change_script))
    tx = Transaction(1, [TxIn("00" * 32, 0) for _ in input_types], outputs)
    return len(_dummy_signed_copy(tx, input_types, preimage_lens).serialize())


def _types(utxos):
    return [(u.get("wallet_address") or {}).get("addr_type", "p2wpkh") for u in utxos]


def _c4_redeem_coin(utxo: dict, current_height: int, current_time: int):
    """
    A refund-lock (C4) or full-lock (C5) coin this wallet can spend on the REDEEM path right now, as a resolved copy (the
    caller's dict is left alone): u["c4_role"] = "redeem" and u["wallet_address"] = the redeem owner's row, so
    the right key signs and the saved secret is carried. None when the open path is not the redeem path of
    this wallet.

    Only the redeem path is used for messages. There the signer is the owner of the coin's scriptPubKey --
    the address the recipient resolves from vin[0] (and its public key is revealed by the input). On the
    refund path the signer is the OTHER owner, so the recipient would be shown the wrong sender.
    """
    coin = dict(utxo)
    try:
        resolve_c4_inputs([coin], current_height, current_time)
    except (SendError, KeyError, TypeError):
        return None
    return coin if coin.get("c4_role") == PATH_REDEEM else None


def plan_tmsg_transaction(wallet_utxos: List[dict], from_address: str, destination_address: str,
                          payload_len: int, amount: int, current_height: int, current_time: int,
                          fee_rate: int = TMSG_FEE_RATE) -> TmsgPlan:
    """Choose the coins (from-address first, then change) and work out the fee. Side-effect free."""
    check_message_address(destination_address, "recipient address")
    if amount < TMSG_MIN_AMOUNT:
        raise SendError(f"The amount cannot be less than {TMSG_MIN_AMOUNT} Teno (0.00000001 TEC).")
    dest_script = script_for_address(destination_address)
    if dest_script is None:
        raise SendError("Could not resolve a script for the recipient address.")
    change_script = (script_for_address(from_address) if TMSG_CHANGE_TO_SENDER else bytes(22)) or bytes(22)

    # Plain and C1-C3 coins are used as they are. A refund-lock (C4) coin is used on its redeem path only
    # (the wallet holds its secret and the expiry has not been reached); a coin whose open path is the
    # refund path is left out (see _c4_redeem_coin).
    spendable = []
    for u in wallet_utxos:
        if int(u.get("condition_flag") or 0) in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL):
            u = _c4_redeem_coin(u, current_height, current_time)
            if u is None:
                continue
        if is_utxo_spendable_now(u, current_height, current_time):
            spendable.append(u)
    own = [u for u in spendable if (u.get("wallet_address") or {}).get("address") == from_address]
    change_coins = [u for u in spendable
                    if (u.get("wallet_address") or {}).get("chain") == hd_wallet.CHAIN_INTERNAL]
    if not own:
        raise InsufficientFundsError(
            "The address this message is sent from has no spendable coins right now. Send some TEC to it, or "
            "wait until its pending transaction is confirmed (a message must be paid from the address it is sent from).")
    # fewest inputs = lowest fee at a fixed rate per byte: biggest coins first within each group
    own.sort(key=lambda u: -u["value"])
    change_coins.sort(key=lambda u: -u["value"])

    selected: List[dict] = []
    total = 0
    for utxo in own + change_coins:
        selected.append(utxo)
        total += utxo["value"]
        if len(selected) > MAX_SEND_INPUTS:
            raise TooManyInputsError(
                f"This message would need more than {MAX_SEND_INPUTS} inputs; consolidate the address's coins first.")
        size = estimate_size(_types(selected), payload_len, dest_script, True,
                             [_preimage_len(u) for u in selected], change_script)
        if total >= amount + size * fee_rate:
            break
    else:
        raise InsufficientFundsError(
            f"Not enough spendable funds on the selected address (and its change): have {total} Teno, "
            f"need {amount + size * fee_rate if selected else amount} Teno "
            f"({amount} to the recipient + a {size * fee_rate} Teno fee).")

    fee = size * fee_rate
    change = total - amount - fee
    if change < TMSG_MIN_AMOUNT:
        # too little left for a change output: leave it out (and the 31 bytes it would have cost)
        size = estimate_size(_types(selected), payload_len, dest_script, False,
                             [_preimage_len(u) for u in selected])
        fee = total - amount           # the (tiny) leftover is added to the fee
        change = 0
    return TmsgPlan(utxos=selected, amount=amount, fee=fee, change=change, size=size,
                    fee_rate=fee_rate, input_total=total)


def build_and_sign_tmsg_transaction(tcb_conn, seed: bytes, plan: TmsgPlan, destination_address: str,
                                    payload: bytes, current_height: int, current_time: int,
                                    from_address: str = None) -> Tuple[Transaction, dict]:
    """
    Build and sign the transaction of `plan`. Returns (tx, change_address_row_or_None). The row is only set
    when a fresh change address had to be reserved (TMSG_CHANGE_TO_SENDER off); if the caller then fails to
    broadcast it must call tcb.remove_address(conn, change_row["address"]) so the reserved index is not wasted
    (same contract as send.build_and_sign_transaction).
    """
    dest_script = script_for_address(destination_address)
    if dest_script is None:
        raise SendError("Could not resolve a script for the recipient address.")

    class _Sel:      # what _assert_inputs_unlocked expects
        utxos = plan.utxos
    _assert_inputs_unlocked(_Sel, current_height, current_time)

    vout = [TxOut(plan.amount, dest_script), TxOut(0, op_return_script(payload))]
    change_row = None
    if plan.change > 0:
        if TMSG_CHANGE_TO_SENDER and from_address:
            vout.append(TxOut(plan.change, script_for_address(from_address)))
        else:
            change_script, change_row = change_destination(tcb_conn, plan.utxos)
            vout.append(TxOut(plan.change, change_script))

    tx = Transaction(1, [TxIn(u["txid"], u["vout"]) for u in plan.utxos], vout)
    try:
        for i, utxo in enumerate(plan.utxos):
            addr_row = utxo.get("wallet_address")
            if not addr_row:
                raise SendError(f"UTXO {utxo['txid']}:{utxo['vout']} is not annotated with a wallet address")
            privkey = hd_wallet.derive_private_key_for_address(seed, addr_row)
            try:
                _sign_input(tx, i, utxo, privkey)
            finally:
                del privkey
        tx.has_witness = any(txin.witness for txin in tx.vin)

        for i, utxo in enumerate(plan.utxos):
            ok, reason = verify_input_signature(tx, i, utxo)
            if not ok:
                raise SendError(f"Internal signing check failed: {reason}")
        if not is_tmsg_tx(tx) or op_return_payload(tx.vout[1].script_pubkey) != bytes(payload):
            raise SendError("Internal check failed: the OP_RETURN output does not carry the encrypted payload.")
    except Exception:
        if change_row is not None:
            tcb.remove_address(tcb_conn, change_row["address"])
        raise
    return tx, change_row
