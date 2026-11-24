"""
Balances shown on the Overview tab.

Available : confirmed balance of the open wallet that can be spent right now
            (the same number the Send tab shows -- hd_wallet.wallet_balances).
Pending   : unconfirmed coins still in the mempool that pay to the OPEN wallet
            only. A payment to another wallet of the same data directory is
            not shown here: it appears as pending when THAT wallet is the open
            one. (Reading the .tcb needs no password: it holds addresses only,
            never keys.) With no wallet open there is nothing pending.
            What a wallet sends to ITSELF is not pending income: when a mempool
            transaction spends coins of a wallet, the outputs it pays back to
            that same wallet (the change) are left out. Those coins are not new
            money -- they are the part of an already-counted confirmed coin that
            comes back -- and counting them too would show the same funds twice.
Locked    : confirmed coins of the open wallet sitting in a time-lock (C1)
            output whose lock has not been reached yet. They are not
            spendable until then, and move to Available on their own once the
            chain passes the lock. (Also the other locks the wallet cannot
            spend yet; a refund-lock (C4) coin is Available only while the
            path the wallet owns is the open one.)
Total     : Available + Pending + Locked.
"""

from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set

from . import hd_wallet, tcb
from .manager import list_wallets, wallet_path


def wallet_script_groups(data_dir) -> List[Set[bytes]]:
    """One set of scriptPubKeys per wallet in <data_dir>/wallets (an unreadable wallet is skipped)."""
    groups: List[Set[bytes]] = []
    for name in list_wallets(data_dir):
        path = Path(wallet_path(data_dir, name)).with_suffix(".tcb")
        if not path.exists():
            continue
        try:
            conn = tcb.open_tcb(path)
            try:
                groups.append({bytes.fromhex(s) for s in tcb.get_all_script_pubkeys(conn)})
            finally:
                conn.close()
        except Exception:
            continue  # an unreadable wallet file must not break the Overview
    return groups


def wallet_scripts(wallet: Optional[dict]) -> Set[bytes]:
    """Every scriptPubKey derived by ONE wallet (the open one, given as the payload dict
    main_window.current_wallet holds). Empty when no wallet is open or its .tcb is unreadable."""
    if not wallet or not wallet.get("_tcb_path"):
        return set()
    try:
        conn = tcb.open_tcb(wallet["_tcb_path"])
        try:
            return {bytes.fromhex(s) for s in tcb.get_all_script_pubkeys(conn)}
        finally:
            conn.close()
    except Exception:
        return set()


def all_wallet_scripts(data_dir) -> Set[bytes]:
    """Every scriptPubKey derived by every wallet in <data_dir>/wallets (each counted once)."""
    scripts: Set[bytes] = set()
    for group in wallet_script_groups(data_dir):
        scripts |= group
    return scripts


def _as_script(value) -> Optional[bytes]:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    try:
        return bytes.fromhex(value)
    except (TypeError, ValueError):
        return None


def pending_in_mempool(transactions: Iterable, scripts: Set[bytes],
                       groups: Optional[List[Set[bytes]]] = None,
                       input_script: Optional[Callable[[object], Optional[bytes]]] = None) -> int:
    """
    Teno paid to `scripts` by the given (unconfirmed) transactions.

    Given `groups` (the script set of each wallet) and `input_script` (maps a transaction
    input to the scriptPubKey of the output it spends, or None if unknown), the outputs a
    wallet pays back to ITSELF are not counted: if a transaction spends coins of wallet W,
    its outputs that pay to W (change, or a transfer between W's own addresses) are skipped.
    What it pays to other wallets is still pending income for them. Without those two
    arguments every output paying to `scripts` is counted.
    """
    if not scripts:
        return 0
    txs = list(transactions)
    by_txid = {}
    if input_script is not None:
        for tx in txs:
            try:
                by_txid[tx.txid()] = tx
            except Exception:
                pass

    def spent_script(txin) -> Optional[bytes]:
        script = input_script(txin) if input_script is not None else None
        if script is None:  # spends an output of another unconfirmed transaction (a chain)
            parent = by_txid.get(getattr(txin, "prev_txid", None))
            idx = getattr(txin, "vout", None)
            if parent is not None and isinstance(idx, int) and 0 <= idx < len(parent.vout):
                script = bytes(parent.vout[idx].script_pubkey)
        return script

    total = 0
    for tx in txs:
        funding = []  # indexes of the wallets whose coins this transaction spends
        if groups and input_script is not None:
            spent = {spent_script(txin) for txin in tx.vin}
            funding = [i for i, g in enumerate(groups) if any(sc in g for sc in spent if sc)]
        for out in tx.vout:
            # The owners of an output: its scriptPubKey and, for a C4 refund lock, the refund script too
            # (the refund owner has a claim on the coins as well). Counted once per output.
            owners = [bytes(out.script_pubkey)]
            refund_script = getattr(out, "refund_script", None)
            if refund_script:
                owners.append(bytes(refund_script))
            mine = [s for s in owners if s in scripts]
            if not mine:
                continue
            if funding and any(s in groups[i] for s in mine for i in funding):
                continue  # paid back to a wallet that funded this very transaction
            total += out.value
    return total


def _utxo_input_script(utxo_set) -> Optional[Callable[[object], Optional[bytes]]]:
    """txin -> scriptPubKey of the confirmed output it spends (None when not in the UTXO set)."""
    get_utxo = getattr(utxo_set, "get_utxo", None)
    if get_utxo is None:
        return None

    def lookup(txin):
        try:
            u = get_utxo(txin.prev_txid, txin.vout)
        except Exception:
            return None
        return _as_script(u.get("script_pubkey")) if u else None
    return lookup


def wallet_balances(wallet: dict, utxo_set, current_height: int, current_block_time: int) -> tuple:
    """(available, locked) in Teno for the open wallet; (0, 0) when no wallet is open.
    `current_height` / `current_block_time` are the chain tip's height and the
    timestamp of the tip block."""
    if not wallet or not wallet.get("_tcb_path"):
        return 0, 0
    conn = tcb.open_tcb(wallet["_tcb_path"])
    try:
        return hd_wallet.wallet_balances(conn, utxo_set, current_height, current_block_time)
    finally:
        conn.close()


def overview_balances(data_dir, wallet: dict, utxo_set, mempool,
                      current_height: int, current_block_time: int) -> tuple:
    """(available, pending, locked, total) in Teno, all for the OPEN wallet.

    `data_dir` is kept for compatibility with older callers; it is no longer used: the other
    wallets of the data directory must not leak into the open wallet's pending balance."""
    available, locked = wallet_balances(wallet, utxo_set, current_height, current_block_time)
    scripts = wallet_scripts(wallet)
    pending = pending_in_mempool(mempool.get_transactions(), scripts,
                                 groups=[scripts] if scripts else None,
                                 input_script=_utxo_input_script(utxo_set))
    return available, pending, locked, available + pending + locked
