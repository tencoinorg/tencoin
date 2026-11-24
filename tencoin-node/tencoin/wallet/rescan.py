"""
Wallet rescan: File > Wallet > Rescan (and the Rescan button of the Receive tab).

Pure Python (no Qt) so every step can be unit-tested; the GUI only draws it.

Why it exists
-------------
A wallet only knows the addresses it has handed out (they are stored in its .tcb, one at a
time). If somebody pays an address of the same HD tree that this .tcb never created -- say
index 7 while the wallet only ever made 0..3, because the same seed is also used somewhere
else -- the wallet cannot see that money: balance and UTXOs are computed only from the
addresses in the .tcb.

Rescan is the Restore scan, run on top of the .tcb that already exists:

  * The account xpubs come from the .tcb itself, so the wallet does NOT have to be unlocked
    and no password is asked (Restore needs the seed because it builds a brand-new .tcb).
  * For p2pkh, then p2sh, then p2wpkh, the node's `scanhdaccount` runs with gap limit 200.
    If a scan ends on a used address (the node cut it short) it is repeated with the gap
    limit doubled, up to MAX_GAP_LIMIT -- the same rule Restore uses.
  * Every address the node reports `active` is MERGED into the .tcb:
        - already in the .tcb  -> left exactly as it is (label and payment requests stay);
                                  it is only flagged used.
        - not in the .tcb      -> added under its real index, flagged used, no label.
    Nothing is ever deleted or overwritten, and labels are never renumbered.
  * Because the next address is always MAX(index)+1, the next address the wallet hands out
    lies after the highest address that was found, so it can never repeat one.

The scan itself writes nothing: all answers are collected first and merged in ONE short
transaction at the end. A cancel or an error before that point therefore changes nothing.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ..utils.constants import TENOS_PER_TEC, MAX_GAP_LIMIT
from . import hd_wallet, tcb
from .restore import (
    RESTORE_GAP_LIMIT, SCAN_ORDER, TYPE_NAMES, ProgressFn, CancelFn, ScanFn,
    RestoreError, _say, _check_cancel, _check_gap_limit, _scan_was_cut_short,
)


class RescanError(RestoreError):
    """The rescan could not be done (the message is meant for the user)."""


@dataclass
class RescanResult:
    gap_limit: int = RESTORE_GAP_LIMIT
    # {type: {"receive_new", "change_new", "marked_used"}}
    per_type: Dict[str, Dict[str, int]] = field(default_factory=dict)
    new_addresses: int = 0
    marked_used: int = 0
    utxo_count: int = 0
    utxo_value: int = 0               # Teno, over every UTXO of the wallet after the rescan
    new_utxo_count: int = 0           # UTXOs that the wallet could not see before the rescan
    new_utxo_value: int = 0

    def describe(self) -> str:
        lines = [f"Rescan finished (gap limit {self.gap_limit})."]
        if self.new_addresses:
            lines.append(f"{self.new_addresses} new address(es) found on the blockchain and added to the wallet:")
        else:
            lines.append("No new addresses were found: the wallet already knew every address that was used.")
        for t in SCAN_ORDER:
            c = self.per_type.get(t)
            if c and (c["receive_new"] or c["change_new"]):
                lines.append(f"  {TYPE_NAMES[t]}: {c['receive_new']} receive, {c['change_new']} change")
        if self.marked_used:
            lines.append(f"{self.marked_used} known address(es) were flagged as used.")
        lines.append(f"UTXOs: {self.utxo_count} totalling {self.utxo_value / TENOS_PER_TEC:.8f} TEC "
                     f"({self.new_utxo_count} new, {self.new_utxo_value / TENOS_PER_TEC:.8f} TEC).")
        return "\n".join(lines)


def merge_active_addresses(conn, addr_type: str, chain: int, result: dict) -> Dict[str, int]:
    """
    Merge the ACTIVE addresses of one scanhdaccount `receive` / `change` result into the .tcb
    (no commit; the caller commits). Each address is derived again from the stored xpub and must
    equal the one the node reported. Returns {"new": n, "marked_used": m}.
    """
    new = marked = 0
    for entry in (result or {}).get("addresses", []):
        if not entry.get("active"):
            continue
        idx = int(entry["index"])
        address, script = hd_wallet.peek_address(conn, addr_type, chain, idx)
        if entry.get("address") != address:
            raise RescanError(
                f"The node's scan answer does not match the keys of this wallet "
                f"({addr_type}, chain {chain}, index {idx}). Nothing was changed.")
        existing = tcb.get_address_row(conn, address)
        if existing is not None:
            if not existing["used"]:
                tcb.mark_address_used(conn, address, commit=False)
                marked += 1
            continue                       # label, requests, everything else stays as it is
        tcb.add_address(conn, addr_type, chain, idx, address, script.hex(), "", used=True, commit=False)
        new += 1
    return {"new": new, "marked_used": marked}


def _scan_type(xpub: str, addr_type: str, account: int, scan_fn: ScanFn, gap_limit: int,
               progress: Optional[ProgressFn], cancel: Optional[CancelFn]) -> tuple:
    """One address type: scan, doubling the gap limit while the node cut the scan short."""
    gap = gap_limit
    while True:
        _check_cancel(cancel)
        _say(progress, f"Scanning {TYPE_NAMES[addr_type]} addresses (gap limit {gap}) ...")
        result = scan_fn(xpub, addr_type, account, gap)
        _check_cancel(cancel)
        if not isinstance(result, dict) or result.get("error"):
            reason = result.get("error") if isinstance(result, dict) else "no answer"
            raise RescanError(f"The scan of {addr_type} addresses failed: {reason}")
        if gap < MAX_GAP_LIMIT and _scan_was_cut_short(result, gap):
            gap = min(gap * 2, MAX_GAP_LIMIT)
            continue
        return result, gap


def rescan_wallet(tcb_path, scan_fn: ScanFn, utxo_set, gap_limit: int = RESTORE_GAP_LIMIT,
                  progress: Optional[ProgressFn] = None, cancel: Optional[CancelFn] = None) -> RescanResult:
    """
    Rescan the wallet whose .tcb is at `tcb_path` and merge what the blockchain shows into it.

    The .tcb is opened here (not passed in) so this can run in a worker thread. Raises
    RescanError / RestoreCancelled; in both cases the .tcb is unchanged.
    """
    gap_limit = _check_gap_limit(gap_limit)
    if scan_fn is None:
        raise RescanError("The node is not running, so the wallet cannot be scanned.")

    # ---- phase 1: read the xpubs and ask the node (nothing is written) ----
    conn = tcb.open_tcb(tcb_path)
    try:
        xpubs = tcb.get_account_xpub_rows(conn)
        before = {(u["txid"], u["vout"]): int(u["value"]) for u in hd_wallet.wallet_utxos(conn, utxo_set)}
    finally:
        conn.close()
    if not any(t in xpubs for t in SCAN_ORDER):
        raise RescanError(
            "This wallet has no HD tree to scan: it was made from private key(s), and the coins of "
            "their addresses are read straight from the blockchain data, so a rescan is not needed.")

    answers: List[tuple] = []              # (addr_type, result)
    gap_used = gap_limit
    for addr_type in SCAN_ORDER:
        row = xpubs.get(addr_type)
        if row is None:
            continue
        result, gap = _scan_type(row["xpub"], addr_type, row["account"], scan_fn, gap_limit, progress, cancel)
        gap_used = max(gap_used, gap)
        answers.append((addr_type, result))
    _check_cancel(cancel)

    # ---- phase 2: one short transaction that merges everything ----
    _say(progress, "Adding the addresses that were found ...")
    out = RescanResult(gap_limit=gap_used)
    conn = tcb.open_tcb(tcb_path)
    try:
        try:
            for addr_type, result in answers:
                rec = merge_active_addresses(conn, addr_type, hd_wallet.CHAIN_EXTERNAL, result.get("receive"))
                chg = merge_active_addresses(conn, addr_type, hd_wallet.CHAIN_INTERNAL, result.get("change"))
                out.per_type[addr_type] = {"receive_new": rec["new"], "change_new": chg["new"],
                                           "marked_used": rec["marked_used"] + chg["marked_used"]}
                out.new_addresses += rec["new"] + chg["new"]
                out.marked_used += rec["marked_used"] + chg["marked_used"]
            _check_cancel(cancel)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        _say(progress, "Fetching the wallet's UTXOs ...")
        after = {(u["txid"], u["vout"]): int(u["value"]) for u in hd_wallet.wallet_utxos(conn, utxo_set)}
    finally:
        conn.close()

    out.utxo_count = len(after)
    out.utxo_value = sum(after.values())
    fresh = {k: v for k, v in after.items() if k not in before}
    out.new_utxo_count = len(fresh)
    out.new_utxo_value = sum(fresh.values())
    return out
