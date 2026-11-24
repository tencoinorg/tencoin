"""
Wallet Send: coin selection, fee handling, and building + signing a
transaction that spends from this wallet's own UTXOs (as returned by
wallet/hd_wallet.py's wallet_utxos()).

Coin selection order: UTXOs on change addresses first, then ascending by
value within each group ("change first, then smallest-first"). Hashlock
UTXOs (and anything combining a hashlock) are never selected -- spending
them isn't implemented yet. A pure timelock (C1) UTXO is selected once its
lock has actually been reached, never before: a height lock compares with the
chain height, a timestamp lock with the timestamp of the LATEST BLOCK (what the
node itself validates against -- not this computer's clock).

A payment can optionally carry a time lock (C1): the paid output then becomes
a C1 output and cannot be spent by anyone until the chosen block height / block
time is reached. Change is always a plain, immediately spendable output.

Or a full lock (C5, passed through the same `refundlock` argument as a FullLock): a C4 with a START lock,
so the payment is LOCKED for everybody until the lock, redeemable until the expiry, refundable after it.
Or a refund lock (C4): the paid output stores SHA256(secret), an expiry and a refund address. The
payment's destination redeems it with the secret up to and including the expiry; after the expiry the refund
address takes it back, without any secret. Which of the two a wallet plays for a coin it holds is
decided by the chain (resolve_c4_inputs), and spending it signs with the matching owner's key.

Or a hash lock (C2): the paid output stores SHA256(secret) and can only be spent by
an input that carries the secret (preimage) as well as the signature. Or both at once
-- a dual lock (C3): [0xC3][time_mode][lock_time][secret_hash], spendable only after the
time lock has been reached AND with the secret. A received C2 coin is spendable here once
its secret has been saved with it (File > UTXOs), a C3 coin once the secret is saved AND
its time lock has been reached: the wallet then adds the preimage to the spending
transaction by itself --
P2WPKH / nested SegWit: witness [sig, pubkey, preimage]; legacy P2PKH:
scriptSig [sig][pubkey][preimage]; P2PK (the public key is in the output itself): scriptSig [sig][preimage].

Signing is not limited to one address type: whichever of the wallet's
p2pkh / p2pk / p2sh (BIP-49) / p2wpkh UTXOs are needed to cover the amount are
used together in the same transaction, each signed the correct way for
its own type. All signatures come from transaction/signer.py (DER-encoded,
RFC 6979 deterministic, low-S) -- never from a raw ecdsa sign_digest() call,
whose default output is a raw r||s string the node rejects.
"""

from dataclasses import dataclass
from fractions import Fraction
from typing import List, Optional, Tuple, Union

from ..utils.constants import (
    DUST_LIMIT, COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK,
    COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL,
    TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
)
from ..utils.crypto import hash160
from ..utils.addresses import script_for_address
from ..keys.ec import privkey_to_pubkey
from ..transaction.tx import Transaction, TxIn, TxOut
from ..transaction.signer import SegWitSigner, LegacySigner, SigningError
from ..transaction.script import verify_input_signature
from ..mempool.fee import FeeCalculator, recommended_rates_per_kb
from . import tcb, hd_wallet
from .timelock import TimeLock, TimelockError, is_timelocked
from .hashlock import (
    HashLock, RefundLock, FullLock, HashlockError, has_usable_preimage, c4_wallet_path, refund_wallet_path,
    PATH_REDEEM, PATH_REFUND, REFUND_FLAGS,
)

SIGHASH_ALL = 1
MAX_SEND_INPUTS = 500  # a practical ceiling so coin selection can't build an absurdly large, expensive tx

# Dummy signature/pubkey sizes used only for fee-size estimation (never broadcast).
_DUMMY_DER_SIG = bytes(72)
_DUMMY_PUBKEY = bytes(33)


class SendError(Exception):
    """Base class for Send-side errors (insufficient funds, too many inputs, bad params)."""


class InsufficientFundsError(SendError):
    pass


class TooManyInputsError(SendError):
    pass


def is_utxo_spendable_now(utxo: dict, current_height: int, current_time: int) -> bool:
    """
    Whether the wallet can spend this UTXO right now, on its own, with a
    plain signature.

    `current_height` is the chain's tip height and `current_time` the
    timestamp of the tip block -- the two values the node's validation compares
    a timelock with. Pass the latest block's time, not time.time().

    - Immature coinbase outputs (utxo["mature"] is False): never.
    - Plain outputs (condition_flag 0): always.
    - Pure timelock (0xC1): only once its lock has actually been reached. A
      C1 output with a missing/unknown time_mode or no lock_time is invalid
      (the node would reject a spend of it), so it is never selected.
    - Pure hashlock (0xC2): only when the wallet holds its secret -- the user
      entered it and it was saved with the UTXO (utxo["preimage"], and
      SHA-256 of it equals the UTXO's secret_hash). Without it, never.
    - Time + hash lock (0xC3): only when BOTH hold -- its time lock has been
      reached (same comparison as 0xC1) AND the wallet holds its secret.
    - Refund lock (0xC4): only on the path that is open for the NEXT block AND belongs to this wallet:
      the redeem path (up to the expiry) needs the saved secret, the refund path (after the expiry)
      needs nothing. A coin whose open path belongs to somebody else is never selected.
    - Full lock (0xC5): like C4, but nothing at all before its lock (the LOCKED zone): then the redeem path
      (needs the saved secret) up to the expiry, the refund path (needs nothing) after the expiry.
    - Any other condition flag: never.
    """
    # `mature`: immature coinbase outputs never. (Not `spendable`: for a C4 row that also folds in
    # whose path is open, which is decided below from the same chain numbers the node uses.)
    if not utxo.get("mature", utxo.get("spendable", True)):
        return False
    flag = int(utxo.get("condition_flag") or 0)
    if flag == 0:
        return True
    if flag == COND_FLAG_TIMELOCK:
        if utxo.get("lock_time") is None or utxo.get("time_mode") not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
            return False
        return not is_timelocked(utxo, current_height, current_time)
    if flag == COND_FLAG_HASHLOCK:
        return has_usable_preimage(utxo)
    if flag == COND_FLAG_TIMELOCK_HASHLOCK:
        if utxo.get("lock_time") is None or utxo.get("time_mode") not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
            return False
        return (not is_timelocked(utxo, current_height, current_time)) and has_usable_preimage(utxo)
    if flag in REFUND_FLAGS:
        path = refund_wallet_path(utxo, current_height, current_time)   # None while a C5 is LOCKED
        if path == PATH_REFUND:
            return True
        if path == PATH_REDEEM:
            return has_usable_preimage(utxo)
        return False
    return False  # any other condition flag: not supported


def resolve_c4_inputs(utxos: List[dict], current_height: int, current_time: int) -> None:
    """
    For every C4 / C5 coin in `utxos`, fix the role this wallet plays NOW and point the coin at that owner:
    u["c4_role"] = "redeem" | "refund", and u["wallet_address"] = the wallet's address row of THAT owner
    (so the right private key is derived and the right address type is signed). Other coins are left
    alone. Raises SendError for a C4 / C5 coin whose open path does not belong to this wallet (or, for a C5,
    that is still LOCKED: nobody can spend it before its lock).
    """
    for u in utxos:
        flag = int(u.get("condition_flag") or 0)
        if flag not in REFUND_FLAGS:
            continue
        path = refund_wallet_path(u, current_height, current_time)
        if path is None:
            if flag == COND_FLAG_FULL:
                from .hashlock import c5_open_zone, ZONE_LOCKED
                if c5_open_zone(u, current_height, current_time) == ZONE_LOCKED:
                    raise SendError(
                        f"Full-lock coin {u['txid']}:{u['vout']} cannot be spent by anybody yet: "
                        f"it is still in its LOCKED period (until its lock)."
                    )
            raise SendError(
                f"{'Full' if flag == COND_FLAG_FULL else 'Refund'}-lock coin {u['txid']}:{u['vout']} cannot be "
                f"spent by this wallet right now: the path that is open belongs to the other owner."
            )
        u["c4_role"] = path
        u["wallet_address"] = u["redeem_wallet_address"] if path == PATH_REDEEM else u["refund_wallet_address"]


def c4_refund_output(amount: int, dest_script: bytes, refundlock) -> TxOut:
    """The C4 payment output: the destination is the REDEEM owner, the refund address the REFUND owner.
    Given a FullLock it builds the C5 output instead (see c5_full_output)."""
    if isinstance(refundlock, FullLock):
        return c5_full_output(amount, dest_script, refundlock)
    refund_script = script_for_address(refundlock.refund_address.strip())
    if refund_script is None:
        raise SendError(f"Could not resolve a valid script for the refund address {refundlock.refund_address!r}")
    return TxOut(amount, dest_script, condition_flag=COND_FLAG_HASHLOCK_EXPIRY,
                 time_mode=refundlock.expiry.time_mode, lock_time=refundlock.expiry.lock_time,
                 secret_hash=refundlock.hash_lock.secret_hash, refund_script=refund_script)


def c5_full_output(amount: int, dest_script: bytes, fulllock: FullLock) -> TxOut:
    """The C5 payment output: the destination is the REDEEM owner (secret needed, from the lock up to the
    expiry), the refund address the REFUND owner (after the expiry); before the lock nobody can spend it."""
    refund_script = script_for_address(fulllock.refund_address.strip())
    if refund_script is None:
        raise SendError(f"Could not resolve a valid script for the refund address {fulllock.refund_address!r}")
    return TxOut(amount, dest_script, condition_flag=COND_FLAG_FULL,
                 time_mode=fulllock.time_mode, lock_time=fulllock.lock.lock_time,
                 secret_hash=fulllock.hash_lock.secret_hash, refund_script=refund_script,
                 expiry_time=fulllock.expiry.lock_time)


def _payment_txout(dest_script: bytes, amount: int, timelock: Optional[TimeLock] = None,
                   hashlock: Optional[HashLock] = None, refundlock=None) -> TxOut:
    """
    The output that pays one recipient. With `timelock` it is a C1 output, with `hashlock` a C2 output, with both
    a C3 output, with `refundlock` a C4 output (a FullLock gives a C5 output); neither can be combined with the
    others; otherwise a plain one.
    """
    if refundlock is not None:
        if timelock is not None or hashlock is not None:
            raise SendError("A refund / full lock cannot be combined with a time lock or a hash lock.")
        return c4_refund_output(amount, dest_script, refundlock)
    if timelock is not None and hashlock is not None:
        return TxOut(amount, dest_script, condition_flag=COND_FLAG_TIMELOCK_HASHLOCK,
                     time_mode=timelock.time_mode, lock_time=timelock.lock_time,
                     secret_hash=hashlock.secret_hash)
    if timelock is not None:
        return TxOut(amount, dest_script, condition_flag=COND_FLAG_TIMELOCK,
                     time_mode=timelock.time_mode, lock_time=timelock.lock_time)
    if hashlock is not None:
        return TxOut(amount, dest_script, condition_flag=COND_FLAG_HASHLOCK,
                     secret_hash=hashlock.secret_hash)
    return TxOut(amount, dest_script)


def payment_output(destination_address: str, amount: int, timelock: Optional[TimeLock] = None,
                   hashlock: Optional[HashLock] = None, refundlock: Optional[Union[RefundLock, FullLock]] = None) -> TxOut:
    """`_payment_txout` for an address (SendError if the address has no script)."""
    dest_script = script_for_address(destination_address)
    if dest_script is None:
        raise SendError(f"Could not resolve a valid script for address {destination_address!r}")
    return _payment_txout(dest_script, amount, timelock, hashlock, refundlock)


def _is_change(utxo: dict) -> bool:
    addr = utxo.get("wallet_address") or {}
    return addr.get("chain") == hd_wallet.CHAIN_INTERNAL


def _sort_key(utxo: dict):
    return (0 if _is_change(utxo) else 1, utxo["value"])


def _dummy_signed_copy(tx: Transaction, addr_types: List[str],
                       preimage_lens: Optional[List[int]] = None) -> Transaction:
    """A copy of `tx` with realistic-size placeholder signatures filled in,
    purely so len(serialize()) gives an honest fee-estimation size.
    `preimage_lens[i]` > 0 adds a preimage of that many bytes to input i (a hash-locked coin)."""
    import copy
    dummy = copy.deepcopy(tx)
    lens = list(preimage_lens or [])
    lens += [0] * (len(dummy.vin) - len(lens))
    for txin, addr_type, plen in zip(dummy.vin, addr_types, lens):
        preimage = bytes(plen)
        if addr_type == "p2pkh":
            txin.script_sig = (
                bytes([len(_DUMMY_DER_SIG) + 1]) + _DUMMY_DER_SIG + bytes([SIGHASH_ALL])
                + bytes([len(_DUMMY_PUBKEY)]) + _DUMMY_PUBKEY
                + ((bytes([plen]) + preimage) if plen else b"")
            )
        elif addr_type == "p2pk":
            # <sig> only: the public key lives in the output being spent
            txin.script_sig = (
                bytes([len(_DUMMY_DER_SIG) + 1]) + _DUMMY_DER_SIG + bytes([SIGHASH_ALL])
                + ((bytes([plen]) + preimage) if plen else b"")
            )
        elif addr_type == "p2sh":
            redeem_script = bytes([0x00, 0x14]) + bytes(20)
            txin.script_sig = bytes([len(redeem_script)]) + redeem_script
            txin.witness = [_DUMMY_DER_SIG + bytes([SIGHASH_ALL]), _DUMMY_PUBKEY] + ([preimage] if plen else [])
        else:  # p2wpkh
            txin.witness = [_DUMMY_DER_SIG + bytes([SIGHASH_ALL]), _DUMMY_PUBKEY] + ([preimage] if plen else [])
    # serialize() leaves the witness out unless this is set (build_and_sign_transaction sets it on the
    # real transaction); without it the estimate ignored ~108 bytes per SegWit input and the fee came
    # out at about half of the chosen rate.
    dummy.has_witness = any(txin.witness for txin in dummy.vin)
    return dummy


def _preimage_len(utxo: dict) -> int:
    """Bytes of preimage a spend of this UTXO has to carry (0 for everything but a hash-locked coin: C2, C3, or the redeem path of a C4)."""
    flag = int(utxo.get("condition_flag") or 0)
    if flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) and utxo.get("preimage"):
        return len(utxo["preimage"])
    # C4 / C5: only the REDEEM path carries the preimage; the refund path is a plain signature
    if flag in REFUND_FLAGS and utxo.get("c4_role") == PATH_REDEEM and utxo.get("preimage"):
        return len(utxo["preimage"])
    return 0


def _change_script_len(utxos: List[dict]) -> int:
    """
    Bytes of the change output's scriptPubKey for a send that spends `utxos`: a P2WPKH script (22) -- except
    that coins of an imported key send their change back to the output they came from, and a P2PK output
    (35 bytes, 67 for an uncompressed key) or a P2PKH one (25) is longer. The longest of the inputs' scripts
    is assumed so the fee is never underestimated.
    """
    from .hd_wallet import CHAIN_IMPORTED
    longest = 22
    for u in utxos:
        row = u.get("wallet_address") or {}
        if row.get("chain") == CHAIN_IMPORTED and row.get("script_pubkey"):
            longest = max(longest, len(row["script_pubkey"]) // 2)
    return longest


def estimate_size(num_inputs_by_type: List[str], num_outputs: int, timelock_output: bool = False,
                  hashlock_output: bool = False, preimage_lens: Optional[List[int]] = None,
                  refundlock_output: bool = False, dest_script_len: int = 22,
                  change_script_len: int = 22, fulllock_output: bool = False) -> int:
    """Byte size of a transaction with these input types and this many outputs,
    via a real (dummy-signed) serialization -- not a hand-tuned formula.

    `timelock_output=True` makes the first output a C1 time lock output, which
    is 10 bytes bigger than a plain one ([0xC1][time_mode][lock_time 8B]);
    `hashlock_output=True` a C2 hash lock output, 33 bytes bigger ([0xC2][secret_hash 32B]);
    both together a C3 dual lock output, 42 bytes bigger ([0xC3][time_mode][lock_time 8B][secret_hash 32B]);
    `refundlock_output=True` a C4 refund lock output ([0xC4][secret_hash 32B][time_mode][expiry 8B]
    [refund script, length-prefixed]; sized with the longest standard refund script, 34 bytes);
    `fulllock_output=True` a C5 full lock output ([0xC5][time_mode][lock 8B][secret_hash 32B][expiry 8B]
    [refund script, length-prefixed]: 8 bytes bigger than the C4 one);
    `preimage_lens` lists, per input, the preimage bytes a hash-locked coin adds when spent.
    `dest_script_len` / `change_script_len` are the scriptPubKey sizes of the payment (first output) and of the
    change (any other): 22 for P2WPKH, 25 P2PKH, 35 / 67 for a P2PK output of a compressed / uncompressed key."""
    dummy_spk = bytes(dest_script_len)
    outputs = [TxOut(1, dummy_spk if i == 0 else bytes(change_script_len)) for i in range(num_outputs)]
    if fulllock_output and outputs:
        outputs[0] = TxOut(1, dummy_spk, condition_flag=COND_FLAG_FULL,
                           time_mode=TIMELOCK_MODE_HEIGHT, lock_time=2 ** 32 - 1, secret_hash=bytes(32),
                           refund_script=bytes(34), expiry_time=2 ** 32)
    elif refundlock_output and outputs:
        outputs[0] = TxOut(1, dummy_spk, condition_flag=COND_FLAG_HASHLOCK_EXPIRY,
                           time_mode=TIMELOCK_MODE_HEIGHT, lock_time=2 ** 32, secret_hash=bytes(32),
                           refund_script=bytes(34))
    elif timelock_output and hashlock_output and outputs:
        outputs[0] = TxOut(1, dummy_spk, condition_flag=COND_FLAG_TIMELOCK_HASHLOCK,
                           time_mode=TIMELOCK_MODE_HEIGHT, lock_time=2 ** 32, secret_hash=bytes(32))
    elif timelock_output and outputs:
        outputs[0] = TxOut(1, dummy_spk, condition_flag=COND_FLAG_TIMELOCK,
                           time_mode=TIMELOCK_MODE_HEIGHT, lock_time=2 ** 32)
    elif hashlock_output and outputs:
        outputs[0] = TxOut(1, dummy_spk, condition_flag=COND_FLAG_HASHLOCK, secret_hash=bytes(32))
    tx = Transaction(
        1,
        [TxIn("00" * 32, 0) for _ in num_inputs_by_type],
        outputs,
    )
    return len(_dummy_signed_copy(tx, num_inputs_by_type, preimage_lens).serialize())


@dataclass
class CoinSelection:
    utxos: List[dict]
    fee: int
    change: int  # 0 if folded into fee (below dust)


def select_coins(wallet_utxos: List[dict], target_amount: int, fee_rate: int,
                  current_height: int, current_time: int,
                  max_inputs: int = MAX_SEND_INPUTS,
                  timelock_output: bool = False,
                  hashlock_output: bool = False,
                  refundlock_output: bool = False,
                  dest_script_len: int = 22,
                  fulllock_output: bool = False) -> CoinSelection:
    """
    Select UTXOs to cover `target_amount` (Teno) plus fee, at `fee_rate`
    (Teno/byte). Change-address UTXOs are tried first, then ascending by
    value. Raises InsufficientFundsError or TooManyInputsError.

    `timelock_output` / `hashlock_output` say the payment output will be a C1 / C2 output (both:
    a C3 output), `refundlock_output` a C4 output, `fulllock_output` a C5 output, so the fee is estimated on the (slightly larger) real size. Spending a
    hash-locked coin adds its preimage to the input, which the estimate includes too.
    """
    if target_amount <= 0:
        raise SendError("Amount must be positive")

    candidates = [u for u in wallet_utxos if is_utxo_spendable_now(u, current_height, current_time)]
    resolve_c4_inputs(candidates, current_height, current_time)   # C4: the role (and so the key) per coin
    candidates.sort(key=_sort_key)

    selected: List[dict] = []
    input_sum = 0
    fee = 0

    for utxo in candidates:
        selected.append(utxo)
        input_sum += utxo["value"]
        if len(selected) > max_inputs:
            raise TooManyInputsError(
                f"This send would need more than {max_inputs} inputs; "
                f"consolidate this wallet's UTXOs first."
            )
        types = [(u.get("wallet_address") or {}).get("addr_type", "p2wpkh") for u in selected]
        plens = [_preimage_len(u) for u in selected]
        size = estimate_size(types, num_outputs=2, timelock_output=timelock_output,
                             hashlock_output=hashlock_output, preimage_lens=plens,
                             refundlock_output=refundlock_output, dest_script_len=dest_script_len,
                             change_script_len=_change_script_len(selected), fulllock_output=fulllock_output)  # assume a change output for now
        fee = fee_for_size(size, fee_rate)
        if input_sum >= target_amount + fee:
            break
    else:
        raise InsufficientFundsError(
            f"Not enough spendable funds: have {input_sum} Teno, need {target_amount + fee} Teno "
            f"(including an estimated {fee} Teno fee)."
        )

    change = input_sum - target_amount - fee
    if change < DUST_LIMIT:
        # Folding dust into the fee needs one fewer output -- recompute at that size.
        types = [(u.get("wallet_address") or {}).get("addr_type", "p2wpkh") for u in selected]
        size_no_change = estimate_size(types, num_outputs=1, timelock_output=timelock_output,
                                       hashlock_output=hashlock_output,
                                       preimage_lens=[_preimage_len(u) for u in selected],
                                       refundlock_output=refundlock_output, dest_script_len=dest_script_len,
                                       fulllock_output=fulllock_output)
        fee = input_sum - target_amount
        if fee < fee_for_size(size_no_change, fee_rate):
            raise InsufficientFundsError(
                f"Not enough spendable funds once the leftover change ({change} Teno) is "
                f"folded into the fee instead (it's below the {DUST_LIMIT}-Teno dust limit)."
            )
        change = 0

    return CoinSelection(utxos=selected, fee=fee, change=change)


def _sign_p2sh_p2wpkh_input(tx: Transaction, index: int, utxo: dict, privkey: bytes) -> None:
    """
    BIP-49 (P2SH-wrapped P2WPKH) -- the 'p2sh' addresses this wallet derives.

    transaction/signer.py's P2SH path signs *legacy* P2SH (the signature goes
    in the scriptSig). A BIP-49 output is spent differently: scriptSig only
    pushes the redeem script (0x00 0x14 <hash160(pubkey)>) and the signature
    lives in the witness, with a BIP-143 digest. The signature itself is still
    produced by SegWitSigner, so it is DER / low-S like every other input.
    """
    pubkey = privkey_to_pubkey(privkey, compressed=True)
    pkh = hash160(pubkey)
    redeem_script = bytes([0x00, 0x14]) + pkh
    script_code = bytes([0x76, 0xa9, 0x14]) + pkh + bytes([0x88, 0xac])

    spk = bytes.fromhex(utxo["script_pubkey"])
    if hash160(redeem_script) != spk[2:22]:
        raise SendError(
            f"Derived key does not match the P2SH output being spent "
            f"({utxo['txid']}:{utxo['vout']}) -- wallet address/key mismatch"
        )

    signature = SegWitSigner.create_witness_signature(
        tx, index, privkey, script_code, utxo["value"], SIGHASH_ALL
    )
    tx.vin[index].script_sig = bytes([len(redeem_script)]) + redeem_script
    tx.vin[index].witness = [signature, pubkey]


def _push(data: bytes) -> bytes:
    """A canonical script push of `data` (1..64 bytes here, so a plain length byte is enough)."""
    return bytes([len(data)]) + data


def _add_preimage(tx: Transaction, index: int, utxo: dict, addr_type: str) -> None:
    """
    Hash-locked (C2, or C3) coin: put its preimage into the unlocking data, LAST, after the signature
    data. The signatures do not cover the witness / scriptSig contents they sit in, so this is
    done after signing.

      p2wpkh and p2sh (nested SegWit):  witness   = [sig, pubkey, preimage]
                                        (the nested scriptSig stays push(0014<pkh>))
      p2pkh:                            scriptSig = [sig][pubkey][preimage]
      p2pk:                             scriptSig = [sig][preimage]
    """
    preimage = utxo.get("preimage")
    if not has_usable_preimage(utxo):
        raise SendError(
            f"The secret for hash-locked coin {utxo['txid']}:{utxo['vout']} is missing. "
            f"Enter it first in File > UTXOs."
        )
    preimage = bytes(preimage)
    txin = tx.vin[index]
    if addr_type in ("p2wpkh", "p2sh"):
        txin.witness = list(txin.witness) + [preimage]
    elif addr_type in ("p2pkh", "p2pk"):
        txin.script_sig = bytes(txin.script_sig) + _push(preimage)
    else:
        raise SendError(f"Don't know how to add a hash lock secret to address type {addr_type!r}")


def _p2pkh_hash(spk: bytes) -> bytes:
    """The 20-byte hash inside a P2PKH scriptPubKey (OP_DUP OP_HASH160 <20> hash OP_EQUALVERIFY OP_CHECKSIG)."""
    return spk[3:23]


def _is_uncompressed_p2pkh(privkey: bytes, spk: bytes) -> bool:
    """
    True if this P2PKH output pays the hash of the key's UNCOMPRESSED public key (an imported
    WIF key of the uncompressed kind) -- the HD wallet and ordinary imports only ever have the
    compressed form. Decided by the output itself, so nothing else has to carry a flag.
    """
    if len(spk) != 25 or spk[:3] != bytes([0x76, 0xa9, 0x14]):
        return False
    if _p2pkh_hash(spk) == hash160(privkey_to_pubkey(privkey, compressed=True)):
        return False
    return _p2pkh_hash(spk) == hash160(privkey_to_pubkey(privkey, compressed=False))


def _sign_p2pkh_uncompressed(tx: Transaction, index: int, privkey: bytes, spk: bytes) -> None:
    """Legacy P2PKH input spent with the 65-byte (uncompressed) public key: scriptSig = <sig> <pubkey>."""
    from ..keys.ec import sign
    pubkey = privkey_to_pubkey(privkey, compressed=False)
    digest = LegacySigner.legacy_digest(tx, index, spk, SIGHASH_ALL)
    sig = sign(privkey, digest) + bytes([SIGHASH_ALL])
    tx.vin[index].script_sig = _push(sig) + _push(pubkey)


def _sign_input(tx: Transaction, index: int, utxo: dict, privkey: bytes) -> None:
    flag = int(utxo.get("condition_flag") or 0)
    c4_role = None
    if flag in REFUND_FLAGS:
        c4_role = utxo.get("c4_role")
        if c4_role not in (PATH_REDEEM, PATH_REFUND):
            raise SendError(
                f"Refund/full-lock coin {utxo['txid']}:{utxo['vout']}: the path to spend it on was not decided "
                f"(resolve_c4_inputs was not run)."
            )
        if c4_role == PATH_REFUND:
            # The refund owner's script is what the signature has to satisfy: the helpers below (hash
            # check, legacy sighash script code) read "script_pubkey", so hand them the refund script.
            utxo = dict(utxo)
            rs = utxo["refund_script"]
            utxo["script_pubkey"] = (bytes(rs) if not isinstance(rs, str) else bytes.fromhex(rs)).hex()
    addr_type = utxo["wallet_address"]["addr_type"]
    spk = bytes.fromhex(utxo["script_pubkey"])

    try:
        if addr_type == "p2pkh":
            if _is_uncompressed_p2pkh(privkey, spk):
                _sign_p2pkh_uncompressed(tx, index, privkey, spk)
            else:
                LegacySigner.sign_p2pkh_input(tx, index, privkey, spk, SIGHASH_ALL)
            tx.vin[index].witness = []
        elif addr_type == "p2pk":
            # the output holds the public key (compressed or uncompressed); sign for exactly that one
            LegacySigner.sign_p2pk_input(tx, index, privkey, spk, SIGHASH_ALL)
            tx.vin[index].witness = []
        elif addr_type == "p2wpkh":
            SegWitSigner.sign_p2wpkh_input(tx, index, {"value": utxo["value"]}, privkey)
        elif addr_type == "p2sh":
            _sign_p2sh_p2wpkh_input(tx, index, utxo, privkey)
        else:
            raise SendError(f"Don't know how to sign address type {addr_type!r}")
    except SigningError as e:
        raise SendError(f"Could not sign input {index} ({utxo['txid']}:{utxo['vout']}): {e}") from e

    if flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK) or c4_role == PATH_REDEEM:
        _add_preimage(tx, index, utxo, addr_type)


def change_destination(tcb_conn, utxos: List[dict]) -> Tuple[bytes, Optional[dict]]:
    """
    Where the leftover (change) of a transaction spending `utxos` goes: (scriptPubKey, reserved_row).

    * An HD wallet (it has account xpubs) spending HD coins: a freshly reserved BIP-84 change
      address, as always. `reserved_row` is that row (the caller must free it if the send fails).
    * Coins that belong to an imported private key (no HD tree behind them): back to the
      address they came from -- p2pkh, p2sh or p2wpkh, whichever it is -- so the money stays
      under its own key. If the inputs come from several imported addresses, the change goes to
      the one that contributed the most. `reserved_row` is None (nothing is reserved).
      This is also the only possible rule for a wallet without an HD tree (made from a key).
    """
    from .hd_wallet import CHAIN_IMPORTED
    imported_value: dict = {}
    hd_inputs = 0
    for u in utxos:
        row = u.get("wallet_address") or {}
        if row.get("chain") == CHAIN_IMPORTED:
            imported_value[row["script_pubkey"]] = imported_value.get(row["script_pubkey"], 0) + int(u["value"])
        else:
            hd_inputs += 1
    has_hd_tree = tcb.get_account_xpub(tcb_conn, "p2wpkh") is not None
    if imported_value and (hd_inputs == 0 or not has_hd_tree):
        best = max(imported_value.items(), key=lambda kv: kv[1])[0]     # first-seen wins a tie
        return bytes.fromhex(best), None
    row = hd_wallet.get_or_create_next_address(tcb_conn, "p2wpkh", hd_wallet.CHAIN_INTERNAL)
    return bytes.fromhex(row["script_pubkey"]), row


def build_and_sign_transaction(
    tcb_conn, seed: bytes, selection: CoinSelection,
    destination_address: str, amount: int,
    timelock: Optional[TimeLock] = None,
    hashlock: Optional[HashLock] = None,
    refundlock: Optional[Union[RefundLock, FullLock]] = None,
) -> Tuple[Transaction, Optional[dict]]:
    """
    Build and fully sign a transaction paying `amount` Teno to
    `destination_address`, spending `selection.utxos`, with any change
    going to a freshly reserved BIP-84 (native SegWit) change address.

    With `timelock`, the payment (output 0) is a C1 output:
    [value][0xC1][time_mode][lock_time][script_pubkey]. With `hashlock`, it is a C2
    output: [value][0xC2][secret_hash = SHA256(preimage), 32 bytes][script_pubkey]
    (the secret itself is never put on the chain here). With both, it is a C3 output:
    [value][0xC3][time_mode][lock_time][secret_hash][script_pubkey]. With `refundlock`, it is a C4
    output: [value][0xC4][secret_hash][time_mode][expiry_time][refund_script][script_pubkey] -- the
    destination redeems it with the secret up to and including the expiry, the refund address takes it back after
    it. The change output is never locked.

    Returns (signed_transaction, change_address_row_or_None). The caller
    is responsible for calling tcb.remove_address(conn, change_row["address"])
    if broadcasting the transaction fails, so the reserved index isn't wasted.
    """
    vout = [payment_output(destination_address, amount, timelock, hashlock, refundlock)]
    return _finish_transaction(tcb_conn, seed, selection, vout)


def verify_signed_input(tx: Transaction, index: int, utxo: dict) -> Tuple[bool, str]:
    """
    The node's OWN checks for one signed input, run before anything is broadcast: the hash-lock rule
    (C2 / C3), the refund-lock path (C4; it must be the path `utxo["c4_role"]` names, when that is set) and
    the signature itself (transaction.script.verify_input_signature, with the C4 overrides). Returns
    (True, "") or (False, reason). Used by _finish_transaction and by signrawtransaction (wallet/rawsign.py),
    so both judge a signature exactly as the node will.
    """
    from ..blockchain.validation import validate_hashlock_spend, resolve_c4_spend_path
    sig_script = None
    sig_hashlock = None
    flag = int(utxo.get("condition_flag") or 0)
    if flag in (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK):
        ok, reason = validate_hashlock_spend(tx, index, utxo)
        if not ok:
            return False, f"Internal hash lock check failed: {reason}"
    elif flag in REFUND_FLAGS:
        # The node reads the path off the unlocking data we just built; it must be the one we meant.
        # (C5 reads it exactly like C4: same owners, same preimage position.)
        path, _pre, sig_script, reason = resolve_c4_spend_path(
            tx, index, utxo, label="C5" if flag == COND_FLAG_FULL else "C4")
        if path == "invalid":
            return False, f"Internal refund lock check failed: {reason}"
        wanted = utxo.get("c4_role")
        if wanted and path != wanted:
            return False, (f"Internal refund lock check failed: input {index} was meant to take the "
                           f"{wanted} path but the node would read it as {path}.")
        sig_hashlock = (path == PATH_REDEEM)
    ok, reason = verify_input_signature(tx, index, utxo, script_override=sig_script,
                                        is_hashlock_override=sig_hashlock)
    if not ok:
        return False, f"Internal signing check failed: {reason}"
    return True, ""


def _build_unsigned(tcb_conn, selection: CoinSelection, vout: List[TxOut],
                    change_row: Optional[dict] = None,
                    change_script: Optional[bytes] = None) -> Tuple[Transaction, Optional[dict]]:
    """
    Add the change output (when `selection.change` > 0) to the payment outputs `vout` and spend
    `selection.utxos` with empty scriptSigs / witnesses: the UNSIGNED transaction.

    Where the change goes: `change_script` when given (the caller chose it; nothing is reserved), else
    `change_row` (an address row the caller already picked), else send.change_destination (a freshly
    reserved BIP-84 internal address, or back to an imported key's own address). Returns
    (unsigned_transaction, reserved_row_or_None); a row only counts as reserved when it was made here.
    """
    reserved = None
    if selection.change > 0:
        if change_script is not None:
            script = bytes(change_script)
        elif change_row is not None:
            script = bytes.fromhex(change_row["script_pubkey"])
        else:
            script, reserved = change_destination(tcb_conn, selection.utxos)
        vout.append(TxOut(selection.change, script))
    vin = [TxIn(u["txid"], u["vout"]) for u in selection.utxos]
    return Transaction(1, vin, vout), reserved


def _finish_transaction(tcb_conn, seed: bytes, selection: CoinSelection,
                        vout: List[TxOut]) -> Tuple[Transaction, Optional[dict]]:
    """
    The part of building a send that does not depend on how many recipients there are: add the change
    output (when `selection.change` > 0), spend `selection.utxos`, sign every input and run the node's own
    input checks on the result. `vout` holds the payment outputs, in order; the change output comes last.
    Returns (signed_transaction, change_address_row_or_None); see build_and_sign_transaction.
    """
    tx, change_row = _build_unsigned(tcb_conn, selection, vout)

    try:
        for i, utxo in enumerate(selection.utxos):
            addr_row = utxo.get("wallet_address")
            if not addr_row:
                raise SendError(f"UTXO {utxo['txid']}:{utxo['vout']} is not annotated with a wallet address")
            privkey = hd_wallet.derive_private_key_for_address(seed, addr_row)
            try:
                _sign_input(tx, i, utxo, privkey)
            finally:
                del privkey  # best-effort: don't keep the derived key around longer than needed

        # Segwit inputs keep their signature in the witness; without this flag
        # tx.serialize() (used for P2P relay and the mempool's on-disk copy)
        # silently drops the witness and every peer would reject the tx.
        tx.has_witness = any(txin.witness for txin in tx.vin)

        # Pre-flight: run the node's own input check on what we just signed, so a
        # bad signature is reported here instead of as a rejected broadcast.
        for i, utxo in enumerate(selection.utxos):
            ok, reason = verify_signed_input(tx, i, utxo)
            if not ok:
                raise SendError(reason)
    except Exception:
        if change_row is not None:  # don't leave the reserved change index behind
            tcb.remove_address(tcb_conn, change_row["address"])
        raise

    return tx, change_row


def _assert_inputs_unlocked(selection: CoinSelection, current_height: int, current_time: int) -> None:
    """
    Last line of defence, independent of coin selection: run the node's OWN
    conditional-spend rule on every input about to be spent, so a still-locked
    time lock UTXO can never end up in a transaction (the node would reject it).
    """
    from ..blockchain.validation import validate_conditional_spend
    for utxo in selection.utxos:
        ok, reason = validate_conditional_spend(utxo, current_height, current_time)
        if not ok:
            raise SendError(f"Input {utxo['txid']}:{utxo['vout']} is not spendable yet: {reason}")


def _check_lock_timing(timelock: Optional[TimeLock], hashlock: Optional[HashLock], refundlock,
                       current_height: int, current_time: int) -> None:
    """A time lock / an expiry must still be ahead of the chain; a refund lock stands alone. SendError otherwise."""
    if timelock is not None:
        try:
            timelock.check_in_future(current_height, current_time)
        except TimelockError as e:
            raise SendError(str(e)) from e

    if refundlock is not None:
        if timelock is not None or hashlock is not None:
            raise SendError("A refund lock cannot be combined with a time lock or a hash lock.")
        try:
            refundlock.check_expiry_ahead(current_height, current_time)
        except HashlockError as e:
            raise SendError(str(e)) from e


def _check_c4_policy(destination_address: str, amount: int, refundlock,
                     current_height: int, current_time: int) -> None:
    """
    For a refund lock: the very same standardness check the mempool applies, so an output the node would refuse
    (or that nothing could ever spend: an unsupported redeem owner script, an unknown refund script ...) is refused
    here. A P2WSH redeem owner is fine: it carries the secret as the second-to-last witness item.
    Nothing to check for any other payment.
    """
    if refundlock is None:
        return
    from ..blockchain.validation import check_c4_output_policy, check_c5_output_policy
    dest = script_for_address(destination_address)
    if dest is None:
        raise SendError(f"Could not resolve a valid script for address {destination_address!r}")
    check = check_c5_output_policy if isinstance(refundlock, FullLock) else check_c4_output_policy
    ok, why = check(c4_refund_output(amount, dest, refundlock), current_height + 1, current_time)
    if not ok:
        raise SendError(why)


def create_send_transaction(
    tcb_conn, seed: bytes, wallet_utxos: List[dict],
    destination_address: str, amount: int,
    current_height: int, current_time: int,
    fee_rate: Optional[int] = None, fixed_fee: Optional[int] = None,
    timelock: Optional[TimeLock] = None,
    hashlock: Optional[HashLock] = None,
    refundlock: Optional[Union[RefundLock, FullLock]] = None,
) -> Tuple[Transaction, CoinSelection, Optional[dict]]:
    """
    End-to-end: select coins, build, and sign. Exactly one of `fee_rate`
    (Teno/byte) or `fixed_fee` (an exact total, Teno) must be given.

    `current_height` / `current_time` are the chain tip's height and the
    timestamp of the tip block (NOT the computer's clock) -- what the node
    validates time locks against. With `timelock`, the payment is locked (C1)
    and the lock must still be ahead of them. With `hashlock`, the payment is locked
    with SHA256(secret) (C2). With both, the payment is a dual lock (C3): the time lock
    must still be ahead of the chain, and the secret is needed as well. With `refundlock`, the payment
    is a refund lock (C4): `destination_address` redeems it with the secret up to and including the expiry,
    `refundlock.refund_address` takes it back after the expiry; the expiry must still be ahead.

    On any failure, nothing is left reserved. On success, if a change
    address was created, the caller must remove it (tcb.remove_address)
    if it then fails to broadcast the transaction.
    """
    if (fee_rate is None) == (fixed_fee is None):
        raise SendError("Specify exactly one of fee_rate or fixed_fee, not both and not neither")

    _check_lock_timing(timelock, hashlock, refundlock, current_height, current_time)
    _check_c4_policy(destination_address, amount, refundlock, current_height, current_time)

    if fixed_fee is not None:
        if fixed_fee <= 0:
            raise SendError("Fixed fee must be positive")
        selection = _select_coins_fixed_fee(wallet_utxos, amount, fixed_fee, current_height, current_time)
    else:
        if fee_rate <= 0:
            raise SendError("Fee rate must be positive")
        selection = select_coins(wallet_utxos, amount, fee_rate, current_height, current_time,
                                 timelock_output=timelock is not None,
                                 hashlock_output=hashlock is not None,
                                 refundlock_output=refundlock is not None and not isinstance(refundlock, FullLock),
                                 fulllock_output=isinstance(refundlock, FullLock),
                                 dest_script_len=len(script_for_address(destination_address) or bytes(22)))

    _assert_inputs_unlocked(selection, current_height, current_time)
    resolve_c4_inputs(selection.utxos, current_height, current_time)   # re-checked against this very chain state

    try:
        tx, change_row = build_and_sign_transaction(
            tcb_conn, seed, selection, destination_address, amount, timelock=timelock, hashlock=hashlock,
            refundlock=refundlock)
    except Exception:
        raise
    return tx, selection, change_row


def _select_coins_fixed_fee(wallet_utxos: List[dict], target_amount: int, fixed_fee: int,
                             current_height: int, current_time: int,
                             max_inputs: int = MAX_SEND_INPUTS) -> CoinSelection:
    """Same change-first/smallest-first selection, but the fee is an exact amount
    the caller chose, not derived from a rate."""
    candidates = [u for u in wallet_utxos if is_utxo_spendable_now(u, current_height, current_time)]
    resolve_c4_inputs(candidates, current_height, current_time)
    candidates.sort(key=_sort_key)

    selected: List[dict] = []
    input_sum = 0
    needed = target_amount + fixed_fee
    for utxo in candidates:
        selected.append(utxo)
        input_sum += utxo["value"]
        if len(selected) > max_inputs:
            raise TooManyInputsError(
                f"This send would need more than {max_inputs} inputs; consolidate this wallet's UTXOs first."
            )
        if input_sum >= needed:
            break
    else:
        raise InsufficientFundsError(
            f"Not enough spendable funds: have {input_sum} Teno, need {needed} Teno "
            f"({fixed_fee} Teno fixed fee)."
        )

    change = input_sum - needed
    fee = fixed_fee
    if 0 < change < DUST_LIMIT:
        fee += change  # fold dust into the fee rather than creating an uneconomical output
        change = 0

    return CoinSelection(utxos=selected, fee=fee, change=change)


# --------------------------------------------------------------------------
# Several recipients in one transaction, and "send everything" (sweep)
# --------------------------------------------------------------------------

@dataclass
class Payment:
    """One recipient of a send: where, how much, and -- optionally -- the lock of THAT payment only.
    Every payment has its own lock; the locks of different payments never mix."""
    address: str
    amount: int                                  # Teno
    timelock: Optional[TimeLock] = None
    hashlock: Optional[HashLock] = None
    refundlock: Optional[Union[RefundLock, FullLock]] = None


@dataclass
class SweepPlan:
    """What "send everything" would do: spend `selection.utxos` (all of them, no change) and pay `amount`."""
    selection: CoinSelection
    amount: int                  # Teno that reaches the recipient: the spendable total minus the fee
    size: Optional[int]          # estimated transaction size in bytes (None with a fixed fee)
    skipped: int = 0             # spendable coins that did not fit in one transaction (MAX_SEND_INPUTS)


def _tec(teno: int) -> str:
    return f"{teno // 100_000_000}.{abs(teno) % 100_000_000:08d} TEC"


def estimate_size_for_outputs(input_types: List[str], outputs: List[TxOut], preimage_lens: Optional[List[int]] = None,
                              with_change: bool = False, change_script_len: int = 22) -> int:
    """
    Byte size of a transaction that spends inputs of these address types and creates exactly `outputs` (plus a
    change output of `change_script_len` bytes -- P2WPKH-sized by default -- when `with_change`). Like estimate_size, but it uses the REAL outputs -- the
    recipient's own script length and the real lock fields -- so every recipient and every lock kind is counted
    exactly. Done by a real (dummy-signed) serialization, not by a formula.
    """
    outs = list(outputs)
    if with_change:
        outs.append(TxOut(1, bytes(change_script_len)))
    tx = Transaction(1, [TxIn("00" * 32, 0) for _ in input_types], outs)
    return len(_dummy_signed_copy(tx, input_types, preimage_lens).serialize())


def preview_output(kind: Optional[str] = None, dest_script: Optional[bytes] = None,
                   refund_script: Optional[bytes] = None) -> TxOut:
    """
    A stand-in payment output, only for ESTIMATING the size of a send before the user has filled everything in.
    `kind` is None (plain), "time" (C1), "hash" (C2), "dual" (C3), "refund" (C4) or "full" (C5); a missing destination /
    refund script is replaced by a native-SegWit-sized one (a refund script by the longest standard one). The
    lock values are placeholders of the right width. Never broadcast.
    """
    spk = bytes(dest_script) if dest_script else bytes(22)
    if kind == "time":
        return TxOut(1, spk, condition_flag=COND_FLAG_TIMELOCK, time_mode=TIMELOCK_MODE_HEIGHT, lock_time=2 ** 32)
    if kind == "hash":
        return TxOut(1, spk, condition_flag=COND_FLAG_HASHLOCK, secret_hash=bytes(32))
    if kind == "dual":
        return TxOut(1, spk, condition_flag=COND_FLAG_TIMELOCK_HASHLOCK, time_mode=TIMELOCK_MODE_HEIGHT,
                     lock_time=2 ** 32, secret_hash=bytes(32))
    if kind == "full":
        return TxOut(1, spk, condition_flag=COND_FLAG_FULL, time_mode=TIMELOCK_MODE_HEIGHT,
                     lock_time=2 ** 32 - 1, secret_hash=bytes(32), expiry_time=2 ** 32,
                     refund_script=bytes(refund_script) if refund_script else bytes(34))
    if kind == "refund":
        return TxOut(1, spk, condition_flag=COND_FLAG_HASHLOCK_EXPIRY, time_mode=TIMELOCK_MODE_HEIGHT,
                     lock_time=2 ** 32, secret_hash=bytes(32),
                     refund_script=bytes(refund_script) if refund_script else bytes(34))
    return TxOut(1, spk)


def select_coins_for_outputs(wallet_utxos: List[dict], outputs: List[TxOut], fee_rate: int,
                             current_height: int, current_time: int,
                             max_inputs: int = MAX_SEND_INPUTS) -> CoinSelection:
    """
    select_coins for ANY number of payment outputs: same order (change first, then smallest first), but the
    fee is estimated on the real outputs (see estimate_size_for_outputs) plus a change output. Raises
    InsufficientFundsError or TooManyInputsError.
    """
    target_amount = sum(int(o.value) for o in outputs)
    if target_amount <= 0:
        raise SendError("Amount must be positive")

    candidates = [u for u in wallet_utxos if is_utxo_spendable_now(u, current_height, current_time)]
    resolve_c4_inputs(candidates, current_height, current_time)
    candidates.sort(key=_sort_key)

    selected: List[dict] = []
    input_sum = 0
    fee = 0
    for utxo in candidates:
        selected.append(utxo)
        input_sum += utxo["value"]
        if len(selected) > max_inputs:
            raise TooManyInputsError(
                f"This send would need more than {max_inputs} inputs; "
                f"consolidate this wallet's UTXOs first."
            )
        types = [(u.get("wallet_address") or {}).get("addr_type", "p2wpkh") for u in selected]
        plens = [_preimage_len(u) for u in selected]
        fee = fee_for_size(estimate_size_for_outputs(types, outputs, plens, with_change=True,
                                                     change_script_len=_change_script_len(selected)), fee_rate)
        if input_sum >= target_amount + fee:
            break
    else:
        raise InsufficientFundsError(
            f"Not enough spendable funds: have {input_sum} Teno, need {target_amount + fee} Teno "
            f"(including an estimated {fee} Teno fee)."
        )

    change = input_sum - target_amount - fee
    if change < DUST_LIMIT:
        # Folding dust into the fee needs one fewer output -- recompute at that size.
        types = [(u.get("wallet_address") or {}).get("addr_type", "p2wpkh") for u in selected]
        size_no_change = estimate_size_for_outputs(types, outputs, [_preimage_len(u) for u in selected])
        fee = input_sum - target_amount
        if fee < fee_for_size(size_no_change, fee_rate):
            raise InsufficientFundsError(
                f"Not enough spendable funds once the leftover change ({change} Teno) is "
                f"folded into the fee instead (it's below the {DUST_LIMIT}-Teno dust limit)."
            )
        change = 0

    return CoinSelection(utxos=selected, fee=fee, change=change)


def create_multi_send_transaction(
    tcb_conn, seed: bytes, wallet_utxos: List[dict], payments: List[Payment],
    current_height: int, current_time: int,
    fee_rate: Optional[int] = None, fixed_fee: Optional[int] = None,
) -> Tuple[Transaction, CoinSelection, Optional[dict]]:
    """
    Select coins, build and sign ONE transaction that pays every `payment` (output i = payment i, in order;
    the change output, if any, comes last). Each payment carries its own lock, checked on its own with the
    same rules as a single send; a problem is reported as "Recipient N: ...". Exactly one of `fee_rate`
    (Teno/byte) or `fixed_fee` (an exact total, Teno).

    Same contract as create_send_transaction: returns (tx, selection, change_row_or_None); on any failure
    nothing stays reserved, and the caller removes `change_row` if it then fails to broadcast.
    """
    if (fee_rate is None) == (fixed_fee is None):
        raise SendError("Specify exactly one of fee_rate or fixed_fee, not both and not neither")
    if not payments:
        raise SendError("Add at least one recipient.")

    outputs: List[TxOut] = []
    for number, pay in enumerate(payments, 1):
        try:
            if int(pay.amount) < DUST_LIMIT:
                raise SendError(f"The amount is below the minimum of {DUST_LIMIT} Teno ({_tec(DUST_LIMIT)}).")
            _check_lock_timing(pay.timelock, pay.hashlock, pay.refundlock, current_height, current_time)
            _check_c4_policy(pay.address, pay.amount, pay.refundlock, current_height, current_time)
            outputs.append(payment_output(pay.address, int(pay.amount), pay.timelock, pay.hashlock, pay.refundlock))
        except SendError as e:
            raise SendError(f"Recipient {number}: {e}") from e

    total = sum(int(o.value) for o in outputs)
    if fixed_fee is not None:
        if fixed_fee <= 0:
            raise SendError("Fixed fee must be positive")
        selection = _select_coins_fixed_fee(wallet_utxos, total, fixed_fee, current_height, current_time)
    else:
        if fee_rate <= 0:
            raise SendError("Fee rate must be positive")
        selection = select_coins_for_outputs(wallet_utxos, outputs, fee_rate, current_height, current_time)

    _assert_inputs_unlocked(selection, current_height, current_time)
    resolve_c4_inputs(selection.utxos, current_height, current_time)
    tx, change_row = _finish_transaction(tcb_conn, seed, selection, outputs)
    return tx, selection, change_row


def pick_change_row(tcb_conn, utxos: List[dict]) -> Tuple[bytes, Optional[dict], bool]:
    """
    Where the change of an UNSIGNED transaction spending `utxos` goes: (scriptPubKey, address_row, created).

    A transaction that is only built (createtransaction) may never be signed or sent, so it must not eat a
    new address index every time. Same rule as change_destination (coins of imported keys go back to their
    own address; nothing is reserved), but for an HD wallet the NEWEST UNUSED internal native-SegWit address
    is reused, and a new one is derived only when there is none (`created` is then True). Calling it again
    therefore returns the same address until it has really been used on-chain.
    """
    from .hd_wallet import CHAIN_IMPORTED, CHAIN_INTERNAL
    imported_value: dict = {}
    hd_inputs = 0
    for u in utxos:
        row = u.get("wallet_address") or {}
        if row.get("chain") == CHAIN_IMPORTED:
            imported_value[row["script_pubkey"]] = imported_value.get(row["script_pubkey"], 0) + int(u["value"])
        else:
            hd_inputs += 1
    has_hd_tree = tcb.get_account_xpub(tcb_conn, "p2wpkh") is not None
    if imported_value and (hd_inputs == 0 or not has_hd_tree):
        best = max(imported_value.items(), key=lambda kv: kv[1])[0]
        return bytes.fromhex(best), tcb.get_address_row_by_script(tcb_conn, best), False
    unused = [r for r in tcb.list_addresses(tcb_conn, "p2wpkh", CHAIN_INTERNAL) if not r["used"]]
    if unused:
        row = max(unused, key=lambda r: int(r["idx"]))
        return bytes.fromhex(row["script_pubkey"]), row, False
    row = hd_wallet.get_or_create_next_address(tcb_conn, "p2wpkh", CHAIN_INTERNAL)
    return bytes.fromhex(row["script_pubkey"]), row, True


def _coin_owner_row(utxo: dict, current_height: int, current_time: int) -> Optional[dict]:
    """The wallet address row that owns this coin NOW: its own row, or for a C4 coin the row of the owner of
    the path that is open (c4_wallet_path), None if that path is not ours."""
    if int(utxo.get("condition_flag") or 0) in REFUND_FLAGS:
        path = refund_wallet_path(utxo, current_height, current_time)
        if path == PATH_REDEEM:
            return utxo.get("redeem_wallet_address")
        if path == PATH_REFUND:
            return utxo.get("refund_wallet_address")
        return None
    return utxo.get("wallet_address")


def build_unsigned_multi_transaction(
    tcb_conn, wallet_utxos: List[dict], outputs: List[TxOut],
    current_height: int, current_time: int,
    fee_rate=None, fixed_fee: Optional[int] = None,
    allowed_owners=None, excluded_outpoints=frozenset(), change_address: Optional[str] = None,
) -> Tuple[Transaction, CoinSelection, Optional[dict]]:
    """
    Select coins and build ONE UNSIGNED transaction that creates exactly `outputs` (ready-made TxOuts, in
    order; change last). Same selection and fee rules as create_multi_send_transaction, but it takes finished
    outputs (a file carries only a secret HASH, never the secret) and does not sign anything.

    allowed_owners   None = every wallet coin; else a set of addresses, or a dict {address: source_tag}, and only
                     coins owned by one of them are eligible (a C4 coin by the owner of its open path). The
                     tag of the admitting owner is put on each selected coin as u["from_source"].
    excluded_outpoints  {(txid, vout)} never selected (e.g. already spent by a mempool transaction).
    change_address   an address the change must go to; default pick_change_row (reuses an unused internal
                     address). `fee_rate` (Teno/byte, int / Fraction / str) or `fixed_fee` (exact Teno), not both.

    Returns (unsigned_tx, selection, change_row_or_None). `selection.utxos` are in transaction input order.
    A change address derived here is removed again if the build fails afterwards.
    """
    if (fee_rate is None) == (fixed_fee is None):
        raise SendError("Specify exactly one of fee_rate or fixed_fee, not both and not neither")
    if not outputs:
        raise SendError("Add at least one recipient.")
    if fixed_fee is not None and fixed_fee <= 0:
        raise SendError("Fixed fee must be positive")
    if fixed_fee is None and Fraction(fee_rate) <= 0:
        raise SendError("Fee rate must be positive")

    tags = None
    if allowed_owners is not None:
        tags = dict(allowed_owners) if isinstance(allowed_owners, dict) else {a: "address" for a in allowed_owners}
    excluded = set(excluded_outpoints or ())

    candidates: List[dict] = []
    for u in wallet_utxos:
        if (u["txid"], int(u["vout"])) in excluded:
            continue
        copy = dict(u)
        if tags is not None:
            owner = _coin_owner_row(copy, current_height, current_time)
            if not owner or owner["address"] not in tags:
                continue
            copy["from_source"] = tags[owner["address"]]
        candidates.append(copy)

    total = sum(int(o.value) for o in outputs)
    if fixed_fee is not None:
        selection = _select_coins_fixed_fee(candidates, total, fixed_fee, current_height, current_time)
    else:
        selection = select_coins_for_outputs(candidates, list(outputs), fee_rate, current_height, current_time)

    _assert_inputs_unlocked(selection, current_height, current_time)
    resolve_c4_inputs(selection.utxos, current_height, current_time)

    change_row = None
    created = False
    change_script = None
    if selection.change > 0:
        if change_address is not None:
            change_script = script_for_address(change_address)
            if change_script is None:
                raise SendError(f"Could not resolve a valid script for the change address {change_address!r}")
        else:
            change_script, change_row, created = pick_change_row(tcb_conn, selection.utxos)
    try:
        tx, _reserved = _build_unsigned(tcb_conn, selection, list(outputs), change_script=change_script)
    except Exception:
        if created and change_row is not None:
            tcb.remove_address(tcb_conn, change_row["address"])
        raise
    return tx, selection, change_row


def plan_sweep(wallet_utxos: List[dict], template: TxOut, current_height: int, current_time: int,
               fee_rate: Optional[int] = None, fixed_fee: Optional[int] = None,
               max_inputs: int = MAX_SEND_INPUTS) -> SweepPlan:
    """
    "Send everything": spend EVERY coin this wallet can spend right now, in one transaction with a single
    output and no change, so the spendable balance goes to zero.

        amount = (sum of all spendable coins) - fee

    where fee = estimated size x `fee_rate` (the size of the real transaction: all those inputs, this one
    output -- `template` supplies the output's script and lock, see preview_output / payment_output), or the
    exact `fixed_fee`. If more than `max_inputs` coins are spendable only the largest ones fit in one
    transaction; the rest is reported as `skipped`.

    Raises InsufficientFundsError when there is nothing to send or the fee eats (almost) everything.
    """
    if (fee_rate is None) == (fixed_fee is None):
        raise SendError("Specify exactly one of fee_rate or fixed_fee, not both and not neither")
    if fixed_fee is not None and fixed_fee <= 0:
        raise SendError("Fixed fee must be positive")
    if fixed_fee is None and fee_rate <= 0:
        raise SendError("Fee rate must be positive")

    candidates = [u for u in wallet_utxos if is_utxo_spendable_now(u, current_height, current_time)]
    resolve_c4_inputs(candidates, current_height, current_time)
    if not candidates:
        raise InsufficientFundsError("There are no spendable coins in this wallet right now.")
    candidates.sort(key=lambda u: (-int(u["value"]), u["txid"], u["vout"]))   # largest first
    chosen = candidates[:max_inputs]
    skipped = len(candidates) - len(chosen)
    total = sum(int(u["value"]) for u in chosen)

    size = None
    if fixed_fee is not None:
        fee = int(fixed_fee)
    else:
        types = [(u.get("wallet_address") or {}).get("addr_type", "p2wpkh") for u in chosen]
        size = estimate_size_for_outputs(types, [template], [_preimage_len(u) for u in chosen])
        fee = fee_for_size(size, fee_rate)

    amount = total - fee
    if amount < DUST_LIMIT:
        raise InsufficientFundsError(
            f"The available balance ({_tec(total)}) does not cover the fee ({_tec(fee)}) plus the minimum "
            f"amount of {DUST_LIMIT} Teno."
        )
    return SweepPlan(selection=CoinSelection(utxos=chosen, fee=fee, change=0), amount=amount, size=size,
                     skipped=skipped)


def create_sweep_transaction(
    tcb_conn, seed: bytes, wallet_utxos: List[dict], destination_address: str,
    current_height: int, current_time: int,
    fee_rate: Optional[int] = None, fixed_fee: Optional[int] = None,
    timelock: Optional[TimeLock] = None, hashlock: Optional[HashLock] = None,
    refundlock: Optional[Union[RefundLock, FullLock]] = None,
) -> Tuple[Transaction, SweepPlan]:
    """
    Build and sign the "send everything" transaction planned by plan_sweep: all spendable coins in, one
    (optionally locked) output to `destination_address` out, no change. The amount is worked out here from
    the coins and the fee, never typed in. Returns (tx, plan); `plan.amount` is what the recipient gets.
    """
    _check_lock_timing(timelock, hashlock, refundlock, current_height, current_time)
    template = payment_output(destination_address, 1, timelock, hashlock, refundlock)
    plan = plan_sweep(wallet_utxos, template, current_height, current_time, fee_rate=fee_rate, fixed_fee=fixed_fee)
    _check_c4_policy(destination_address, plan.amount, refundlock, current_height, current_time)

    _assert_inputs_unlocked(plan.selection, current_height, current_time)
    resolve_c4_inputs(plan.selection.utxos, current_height, current_time)
    output = payment_output(destination_address, plan.amount, timelock, hashlock, refundlock)
    tx, _no_change = _finish_transaction(tcb_conn, seed, plan.selection, [output])
    return tx, plan


def fee_for_size(size: int, fee_rate) -> int:
    """
    The fee in Teno for a transaction of `size` bytes at `fee_rate` Teno/byte -- exact integer arithmetic,
    rounded UP, so a fractional rate (the estimate from the chain, x0.75, x1.5...) never loses a Teno to
    floating point. `fee_rate` may be an int, a Fraction, a Decimal or a numeric string (a float is read
    through its decimal text, so 0.1 means one tenth).
    """
    if isinstance(fee_rate, float):
        fee_rate = str(fee_rate)
    rate = Fraction(fee_rate)
    return -((-int(size) * rate.numerator) // rate.denominator)


def recommended_fee_rates(blockchain=None) -> dict:
    """
    {'low': .., 'normal': .., 'high': ..} in Teno/byte, as exact Fractions -- the single source of truth
    for the Send UI's rate presets.

        normal = the node's `estimatefee` (average of the last 10 blocks that carry normal transactions)
        low    = normal x 0.75
        high   = normal x 1.50

    `blockchain` is the node's chain. Without it (the node is not running) the node's default rate stands in
    for the estimate, as it does when the chain has no usable fee data yet.
    """
    return {name: Fraction(per_kb, 1000) for name, per_kb in recommended_rates_per_kb(blockchain).items()}


def format_fee_rate(rate) -> str:
    """A rate for display: up to 3 decimals, no trailing zeros (5, 3.75, 7.5, 5.373)."""
    text = f"{float(Fraction(rate)):.3f}".rstrip("0").rstrip(".")
    return text or "0"


# A fee rate (Teno/vByte-equivalent) this many times the "high" preset is
# flagged to the user as unusually high, in case of a fat-fingered entry.
HIGH_FEE_WARNING_MULTIPLE = 5
