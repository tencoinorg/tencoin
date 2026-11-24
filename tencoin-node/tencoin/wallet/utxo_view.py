"""
What File > UTXOs shows, and what its "Spend" button does for a hash-locked coin.

Pure Python (no Qt) so it can be unit-tested; gui/utxo_dialog.py only draws it.

Every UTXO of the open wallet becomes one UtxoRow:

    normal              Available
    time lock (C1)      Locked until <height / date>, or Available once the lock is reached
    hash lock (C2)      Locked - secret needed (with a Spend button), or Available once its
                        secret has been saved with the UTXO
    refund lock (C4)    hash lock + expiry + refund address: the redeem owner can spend it (with the
                        secret) up to and including the expiry block, the refund owner AFTER it (no secret).
                        Available only while the open path is the wallet's own; otherwise Locked
    dual lock (C3)      time lock AND hash lock: Locked until BOTH hold -- the time has been
                        reached and the secret is saved. A Spend button asks for the secret
                        (saved exactly like a C2 secret), but with the secret saved it stays
                        Locked until the time comes, exactly like a time lock coin
    immature coinbase   Immature (needs 100 confirmations)

"Available" / "Locked" here are exactly the Available / Locked of the Overview balances.
"""

from dataclasses import dataclass
from typing import List, Optional

from ..utils.constants import (
    TENOS_PER_TEC, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP, COINBASE_MATURITY,
)
from . import hashlock as hl
from . import tcb, timelock as tl

STATUS_AVAILABLE = "available"
STATUS_LOCKED = "locked"
STATUS_IMMATURE = "immature"

KIND_LABELS = {
    hl.KIND_NORMAL: "Normal",
    hl.KIND_TIMELOCK: "Time lock",
    hl.KIND_HASHLOCK: "Hash lock",
    hl.KIND_TIMELOCK_HASHLOCK: "Dual Lock",
    hl.KIND_HASHLOCK_EXPIRY: "Refund Lock",
    hl.KIND_FULL: "Full Lock",
    hl.KIND_UNKNOWN: "Unknown conditional",
}


@dataclass
class UtxoRow:
    txid: str
    vout: int
    value: int                 # Teno
    kind: str                  # hl.KIND_*
    kind_label: str
    status: str                # STATUS_*
    status_text: str
    detail: str                # lock details: the height / date, or the secret hash
    address: str
    confirmations: int
    needs_secret: bool         # a hash lock without a saved secret: show the Spend button
    utxo: dict                 # the underlying UTXO (with "preimage" when a secret is saved)

    @property
    def outpoint(self) -> str:
        return f"{self.txid}:{self.vout}"

    @property
    def amount_text(self) -> str:
        return f"{self.value / TENOS_PER_TEC:.8f}"


def _timelock_detail(utxo: dict, height: int, block_time: int) -> str:
    lock_time = utxo.get("lock_time")
    mode = utxo.get("time_mode")
    if lock_time is None or mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        return "invalid time lock data"
    if mode == TIMELOCK_MODE_HEIGHT:
        return f"unlock at block height {lock_time}"
    return f"unlock at {tl.format_utc(lock_time)}"


def _timelock_status(utxo: dict, height: int, block_time: int) -> str:
    lock_time = utxo.get("lock_time")
    if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT:
        n = lock_time - height
        return f"Locked until block {lock_time} ({n} block{'' if n == 1 else 's'} to go)"
    return f"Locked until {tl.format_utc(lock_time)} (in {tl.format_remaining(block_time, lock_time)})"


def _short(address: Optional[str]) -> str:
    return address if address else "?"


def _expiry_text(utxo: dict) -> str:
    """The expiry of a C4 coin as the user reads it."""
    expiry = utxo.get("lock_time")
    if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT:
        return f"block {expiry}"
    return tl.format_utc(expiry)


def _refund_lock_view(utxo: dict, height: int, block_time: int):
    """(detail, status, status_text, needs_secret) of a refund-lock (C4) coin."""
    if not hl.has_valid_expiry_part(utxo):
        return "invalid refund lock data", STATUS_LOCKED, "Invalid refund lock (cannot be spent)", False

    from ..transaction.script import extract_address_from_script
    redeem_addr = (utxo.get("redeem_wallet_address") or {}).get("address")
    if not redeem_addr:
        try:
            redeem_addr = extract_address_from_script(bytes.fromhex(utxo["script_pubkey"]))
        except Exception:
            redeem_addr = None
    refund_addr = (utxo.get("refund_wallet_address") or {}).get("address")
    if not refund_addr:
        try:
            rs = utxo.get("refund_script")
            refund_addr = extract_address_from_script(bytes.fromhex(rs) if isinstance(rs, str) else bytes(rs))
        except Exception:
            refund_addr = None
    sh = hl.utxo_secret_hash(utxo)
    detail = (f"redeem: {_short(redeem_addr)} up to {_expiry_text(utxo)} (needs the secret); "
              f"refund: {_short(refund_addr)} after {_expiry_text(utxo)}; SHA-256 of the secret: {sh.hex()}")

    open_path = hl.c4_open_path(utxo, height, block_time)
    mine = hl.c4_wallet_path(utxo, height, block_time)
    expiry_txt = _expiry_text(utxo)
    if mine == hl.PATH_REFUND:
        return detail, STATUS_AVAILABLE, f"Available - refundable (expired after {expiry_txt})", False
    if mine == hl.PATH_REDEEM:
        if hl.has_usable_preimage(utxo):
            return detail, STATUS_AVAILABLE, f"Available - redeemable until {expiry_txt} (secret saved)", False
        return detail, STATUS_LOCKED, f"Locked - secret needed (redeem up to {expiry_txt})", True
    # the open path is the other owner's
    if open_path == hl.PATH_REDEEM:
        # we are the refund owner only: wait for the expiry
        if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT:
            n = utxo["lock_time"] + 1 - height      # how far the first refund block (expiry + 1) is from the tip
            wait = f"{n} block{'' if n == 1 else 's'} to go" if n > 0 else "next block"
        else:
            wait = f"in {tl.format_remaining(block_time, utxo['lock_time'])}"
        return detail, STATUS_LOCKED, f"Locked - refundable after {expiry_txt} ({wait})", False
    # we are the redeem owner only and the coin has expired: only the refund owner can take it now
    return detail, STATUS_LOCKED, f"Expired after {expiry_txt} - only the refund owner can spend it now", False


def _instant_text(utxo: dict, value) -> str:
    """One instant (lock_time or expiry_time) of a C5 coin, on its shared clock, as the user reads it."""
    if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT:
        return f"block {value}"
    return tl.format_utc(value)


def _wait_text(utxo: dict, target: int, height: int, block_time: int) -> str:
    if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT:
        n = target - height
        return f"{n} block{'' if n == 1 else 's'} to go" if n > 0 else "next block"
    return f"in {tl.format_remaining(block_time, target)}"


def _full_lock_view(utxo: dict, height: int, block_time: int):
    """(detail, status, status_text, needs_secret) of a full-lock (C5) coin: LOCKED -> REDEEM -> REFUND."""
    if not hl.has_valid_full_part(utxo):
        return "invalid full lock data", STATUS_LOCKED, "Invalid full lock (cannot be spent)", False

    from ..transaction.script import extract_address_from_script
    redeem_addr = (utxo.get("redeem_wallet_address") or {}).get("address")
    if not redeem_addr:
        try:
            redeem_addr = extract_address_from_script(bytes.fromhex(utxo["script_pubkey"]))
        except Exception:
            redeem_addr = None
    refund_addr = (utxo.get("refund_wallet_address") or {}).get("address")
    if not refund_addr:
        try:
            rs = utxo.get("refund_script")
            refund_addr = extract_address_from_script(bytes.fromhex(rs) if isinstance(rs, str) else bytes(rs))
        except Exception:
            refund_addr = None
    sh = hl.utxo_secret_hash(utxo)
    lock_txt = _instant_text(utxo, utxo["lock_time"])
    expiry_txt = _instant_text(utxo, utxo["expiry_time"])
    detail = (f"locked until {lock_txt}; redeem: {_short(redeem_addr)} from {lock_txt} up to {expiry_txt} "
              f"(needs the secret); refund: {_short(refund_addr)} after {expiry_txt}; "
              f"SHA-256 of the secret: {sh.hex()}")

    zone = hl.c5_open_zone(utxo, height, block_time)
    mine = hl.c5_wallet_path(utxo, height, block_time)
    have_secret = hl.has_usable_preimage(utxo)
    if zone == hl.ZONE_LOCKED:
        # nobody can spend it, whoever owns it; show how long, and whether the secret is already at hand
        text = f"Locked until {lock_txt} ({_wait_text(utxo, utxo['lock_time'], height, block_time)})"
        owns_redeem = utxo.get("redeem_wallet_address") is not None
        if owns_redeem:
            text += " - secret saved" if have_secret else " - secret needed"
        return detail, STATUS_LOCKED, text, owns_redeem and not have_secret
    if mine == hl.PATH_REFUND:
        return detail, STATUS_AVAILABLE, f"Available - refundable (expired after {expiry_txt})", False
    if mine == hl.PATH_REDEEM:
        if have_secret:
            return detail, STATUS_AVAILABLE, f"Available - redeemable until {expiry_txt} (secret saved)", False
        return detail, STATUS_LOCKED, f"Locked - secret needed (redeem up to {expiry_txt})", True
    if zone == hl.PATH_REDEEM:
        # the redeem window is open but it is the other owner's: the refund owner waits for the expiry
        return (detail, STATUS_LOCKED,
                f"Locked - refundable after {expiry_txt} "
                f"({_wait_text(utxo, utxo['expiry_time'] + 1, height, block_time)})",
                False)
    return detail, STATUS_LOCKED, f"Expired after {expiry_txt} - only the refund owner can spend it now", False


def describe(utxo: dict, height: int, block_time: int) -> UtxoRow:
    """One UtxoRow for one UTXO, judged against the chain tip (height, tip block time)."""
    kind = hl.utxo_kind(utxo)
    addr = (utxo.get("wallet_address") or {}).get("address", "")
    needs_secret = False
    detail = ""
    status = STATUS_AVAILABLE
    status_text = "Available"

    if kind == hl.KIND_TIMELOCK:
        detail = _timelock_detail(utxo, height, block_time)
        if tl.is_timelocked(utxo, height, block_time):
            status, status_text = STATUS_LOCKED, _timelock_status(utxo, height, block_time)
        elif not tl.is_matured_timelock(utxo, height, block_time):
            status, status_text = STATUS_LOCKED, "Invalid time lock (cannot be spent)"
        else:
            status_text = "Available (lock reached)"
    elif kind == hl.KIND_HASHLOCK:
        sh = hl.utxo_secret_hash(utxo)
        detail = f"SHA-256 of the secret: {sh.hex()}" if sh else "invalid hash lock data"
        if sh is None:
            status, status_text = STATUS_LOCKED, "Invalid hash lock (cannot be spent)"
        elif hl.has_usable_preimage(utxo):
            status_text = "Available (secret saved)"
        else:
            status, status_text = STATUS_LOCKED, "Locked - secret needed"
            needs_secret = True
    elif kind == hl.KIND_TIMELOCK_HASHLOCK:
        sh = hl.utxo_secret_hash(utxo)
        detail = (_timelock_detail(utxo, height, block_time)
                  + (f"; SHA-256 of the secret: {sh.hex()}" if sh else "; invalid hash lock data"))
        if sh is None or not tl.has_valid_time_part(utxo):
            status, status_text = STATUS_LOCKED, "Invalid dual lock (cannot be spent)"
        else:
            time_pending = tl.is_timelocked(utxo, height, block_time)
            have_secret = hl.has_usable_preimage(utxo)
            needs_secret = not have_secret
            if time_pending:
                status = STATUS_LOCKED
                status_text = _timelock_status(utxo, height, block_time)
                status_text += " - secret saved" if have_secret else " - secret needed"
            elif not have_secret:
                status, status_text = STATUS_LOCKED, "Locked - secret needed (time lock reached)"
            else:
                status_text = "Available (lock reached, secret saved)"
    elif kind == hl.KIND_HASHLOCK_EXPIRY:
        detail, status, status_text, needs_secret = _refund_lock_view(utxo, height, block_time)
    elif kind == hl.KIND_FULL:
        detail, status, status_text, needs_secret = _full_lock_view(utxo, height, block_time)
    elif kind == hl.KIND_UNKNOWN:
        detail = f"condition flag 0x{int(utxo.get('condition_flag') or 0):02x}"
        status, status_text = STATUS_LOCKED, "Locked - unknown condition"

    confirmations = int(utxo.get("confirmations") or 0)
    # `mature`, not `spendable`: for a refund-lock coin `spendable` also says whose path is open
    if not utxo.get("mature", utxo.get("spendable", True)):
        # immature coinbase (checked after the lock kinds only to keep their detail text)
        status = STATUS_IMMATURE
        status_text = f"Immature (needs {COINBASE_MATURITY} confirmations, has {confirmations})"
        needs_secret = False

    return UtxoRow(
        txid=utxo["txid"], vout=utxo["vout"], value=utxo["value"], kind=kind, kind_label=KIND_LABELS[kind],
        status=status, status_text=status_text, detail=detail, address=addr, confirmations=confirmations,
        needs_secret=needs_secret, utxo=utxo,
    )


def build_rows(utxos: List[dict], height: int, block_time: int) -> List[UtxoRow]:
    """All rows, hash locks that still need a secret first, then the rest by amount (largest first)."""
    rows = [describe(u, height, block_time) for u in utxos]
    rows.sort(key=lambda r: (0 if r.needs_secret else 1, -r.value, r.txid, r.vout))
    return rows


def enter_secret(conn, utxo: dict, secret_text: str) -> bytes:
    """
    The Spend button of a hash-locked coin: check that SHA-256 of the secret equals the secret_hash
    stored in the UTXO; if it does, save the secret in this wallet's .tcb next to that UTXO and
    return it. From then on the wallet treats the coin like any other and puts the secret into the
    spending transaction by itself. Raises hl.HashlockError (and saves nothing) if it does not match.
    """
    preimage = hl.check_secret_for_utxo(secret_text, utxo)
    tcb.save_utxo_secret(conn, utxo["txid"], utxo["vout"], hl.utxo_secret_hash(utxo).hex(), preimage)
    return preimage


def totals(rows: List[UtxoRow]) -> dict:
    """Teno per status, matching the Overview: {'available', 'locked', 'immature'}."""
    out = {STATUS_AVAILABLE: 0, STATUS_LOCKED: 0, STATUS_IMMATURE: 0}
    for r in rows:
        out[r.status] += r.value
    return out
