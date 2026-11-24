"""
.tch -- wallet transaction history (Tencoin Wallet History), the fourth file of a wallet:

    MyWallet.tcw   encrypted seed (needs the password)
    MyWallet.tcb   public bookkeeping: xpubs, addresses, labels, requests
    MyWallet.tcm   TMSG messages
    MyWallet.tch   every transaction that paid to or spent from the wallet (this module)

Like the others it is plain SQLite (WAL) and holds no key material.

The history is BUILT FROM THE CHAIN, never from "the user pressed Send in this program": a payment that was
sent from another computer holding the same wallet shows up exactly like one sent from here. The only thing
the chain cannot give back is what the user typed -- the comments -- so those are what a backup must keep.

How a transaction is recognised (no RPC, no Qt; this module reads the node's own objects)
-----------------------------------------------------------------------------------------
    ledger    (txid, n) -> (script, value, address, spent_by) for every output that paid one of the
              wallet's scripts (for a C4 output: its script_pubkey OR its refund_script)
    spent     the inputs of a transaction that are in the ledger. Every spend of wallet coins is the
              spend of an earlier wallet output, so "is this input mine?" is one dict lookup; nothing
              has to be fetched for it, and it does not matter which device signed.
    paid      the outputs that pay one of the wallet's scripts

    kind      mined     coinbase paying the wallet
              receive   no input of the wallet, at least one output to it
              send      at least one input of the wallet and an output that is not the wallet's
              self      every input and every output (OP_RETURN aside) is the wallet's: "payment to yourself"
    net       (outputs paid to the wallet) - (inputs of the wallet). For a send this includes the fee.
    fee       exact only when every input is the wallet's, otherwise NULL.
    change    an output to the wallet inside a transaction that spends wallet coins is change: it is part of
              `net` and never a separate "receive" row (there is one row per transaction).

What is scanned
---------------
    * every block after `scanned_height` (incremental), and the whole mempool (pending transactions);
    * the whole chain from block 0 whenever the wallet has an address that is already active on the chain
      but not yet covered by the history (restore, rescan, importprivkey, an import of another computer's
      addresses). A brand-new address (Receive tab / change) has no past, so it is simply marked as covered;
    * if the chain no longer contains the block the scan stopped at (reorg), the transactions above the fork
      are put back to "pending" and the scan resumes from the fork;
    * a pending transaction that is neither in the mempool nor in a block any more is "conflicted".

A send that this program did not make (found while syncing) means another device spent the wallet's coins and
may have used a change address this device has not derived yet: the engine then asks for a wallet rescan.
"""

import json
import logging
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

from ..transaction.script import extract_address_from_script
from ..utils.addresses import hash160_to_bech32_tc
from ..utils.constants import COINBASE_MATURITY, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL
from ..utils.tmsg import is_tmsg_tx
from . import tcb

log = logging.getLogger("Tencoin.history")

KIND_MINED = "mined"
KIND_RECEIVE = "receive"
KIND_SEND = "send"
KIND_SELF = "self"
KINDS = (KIND_MINED, KIND_RECEIVE, KIND_SEND, KIND_SELF)

STATUS_PENDING = "pending"
STATUS_CONFIRMED = "confirmed"
STATUS_CONFLICTED = "conflicted"

PENDING_GRACE_SECONDS = 120      # a pending transaction must be missing for this long before it is "conflicted"
COMMIT_EVERY_BLOCKS = 200
PASS_INTERVAL_SECONDS = 5.0

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS transactions (
    txid         TEXT PRIMARY KEY,
    kind         TEXT    NOT NULL,
    net          INTEGER NOT NULL,
    fee          INTEGER,
    height       INTEGER,
    block_hash   TEXT,
    block_time   INTEGER NOT NULL DEFAULT 0,
    first_seen   INTEGER NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'pending',
    from_addrs   TEXT    NOT NULL DEFAULT '[]',
    to_addrs     TEXT    NOT NULL DEFAULT '[]',
    wallet_addrs TEXT    NOT NULL DEFAULT '[]',
    is_tmsg      INTEGER NOT NULL DEFAULT 0,
    is_coinbase  INTEGER NOT NULL DEFAULT 0,
    comment      TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_transactions_height ON transactions(height);
CREATE INDEX IF NOT EXISTS idx_transactions_status ON transactions(status);

CREATE TABLE IF NOT EXISTS wallet_outputs (
    txid     TEXT    NOT NULL,
    n        INTEGER NOT NULL,
    script   TEXT    NOT NULL,
    value    INTEGER NOT NULL,
    address  TEXT    NOT NULL DEFAULT '',
    spent_by TEXT,
    PRIMARY KEY (txid, n)
);
CREATE INDEX IF NOT EXISTS idx_wallet_outputs_spent ON wallet_outputs(spent_by);

CREATE TABLE IF NOT EXISTS scan_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- scriptPubKeys (hex) the history already covers
CREATE TABLE IF NOT EXISTS scanned_scripts (
    script TEXT PRIMARY KEY
);

-- where a spend came from: 'local' = made by this program, 'other' = found on the chain and already handled
CREATE TABLE IF NOT EXISTS device_txids (
    txid   TEXT PRIMARY KEY,
    origin TEXT NOT NULL
);
"""


class HistoryError(Exception):
    pass


class HistoryCancelled(HistoryError):
    pass


# ---------------------------------------------------------------------------
# the .tch file
# ---------------------------------------------------------------------------

def open_tch(path) -> sqlite3.Connection:
    """Open the .tch of a wallet, creating it (empty) if it does not exist yet."""
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def is_tch_file(path) -> bool:
    """True if `path` is a usable .tch (used before a backup's .tch is adopted)."""
    try:
        conn = sqlite3.connect(str(path))
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        return False
    return {"transactions", "wallet_outputs", "scan_state"} <= tables


def adopt_backup(tcw_source, dest_tch) -> bool:
    """
    Restore from file: if a .tch sits next to the backed-up .tcw (same name), copy it to `dest_tch` so the user's
    comments come back. The chain-derived part is checked against the chain anyway on the next pass (and a .tch of
    another wallet is thrown away there). The user's file is not touched. True if one was adopted.
    """
    import shutil
    source = Path(tcw_source).with_suffix(".tch")
    if not source.is_file():
        return False
    with tempfile.TemporaryDirectory() as tmp:
        local = Path(tmp) / "source.tch"
        shutil.copyfile(source, local)
        for suffix in ("-wal", "-shm"):
            side = Path(str(source) + suffix)
            if side.is_file():
                shutil.copyfile(side, Path(str(local) + suffix))
        if not is_tch_file(local):
            return False
        src = sqlite3.connect(str(local))
        try:
            dest = sqlite3.connect(str(dest_tch))
            try:
                src.backup(dest)
            finally:
                dest.close()
        finally:
            src.close()
    return True


def _get_state(conn, key: str, default=None):
    row = conn.execute("SELECT value FROM scan_state WHERE key = ?", (key,)).fetchone()
    return default if row is None else row[0]


def _set_state(conn, key: str, value) -> None:
    conn.execute("INSERT INTO scan_state (key, value) VALUES (?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))


def list_transactions(conn, limit: Optional[int] = None, include_conflicted: bool = True) -> List[dict]:
    """Newest first. Pending / conflicted rows (no block yet) sort by when they were first seen."""
    query = ("SELECT * FROM transactions "
             + ("" if include_conflicted else "WHERE status != 'conflicted' ")
             + "ORDER BY CASE WHEN height IS NULL THEN first_seen ELSE block_time END DESC, rowid DESC")
    params: tuple = ()
    if limit:
        query += " LIMIT ?"
        params = (int(limit),)
    return [dict(r) for r in conn.execute(query, params).fetchall()]


def get_transaction(conn, txid: str) -> Optional[dict]:
    row = conn.execute("SELECT * FROM transactions WHERE txid = ?", (txid,)).fetchone()
    return dict(row) if row is not None else None


def set_comment(conn, txid: str, comment: str) -> bool:
    cur = conn.execute("UPDATE transactions SET comment = ? WHERE txid = ?", ((comment or "").strip(), txid))
    conn.commit()
    return cur.rowcount > 0


def note_local_tx(conn, txid: str) -> None:
    """Remember that THIS program made (broadcast) `txid`, so it is not mistaken for another device's spend."""
    conn.execute("INSERT OR REPLACE INTO device_txids (txid, origin) VALUES (?, 'local')", (txid,))
    conn.commit()


def count_transactions(conn) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0])


def count_in_file(path) -> int:
    conn = open_tch(path)
    try:
        return count_transactions(conn)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# what the GUI needs to show a row (no Qt here)
# ---------------------------------------------------------------------------

def json_list(text) -> List[str]:
    try:
        value = json.loads(text or "[]")
    except (TypeError, ValueError):
        return []
    return [str(v) for v in value] if isinstance(value, list) else []


def confirmations(row: dict, tip_height: int) -> int:
    height = row.get("height")
    if height is None or row.get("status") != STATUS_CONFIRMED:
        return 0
    return max(0, int(tip_height) - int(height) + 1)


def is_immature(row: dict, tip_height: int) -> bool:
    """A mined (coinbase) row is immature for COINBASE_MATURITY blocks."""
    return bool(row.get("is_coinbase")) and row.get("status") == STATUS_CONFIRMED \
        and confirmations(row, tip_height) <= COINBASE_MATURITY


def row_time(row: dict) -> int:
    return int(row["block_time"]) if row.get("height") is not None and row.get("block_time") else int(row["first_seen"])


def short_address(address: str) -> str:
    return address if len(address) <= 22 else f"{address[:10]}...{address[-8:]}"


def kind_title(row: dict) -> str:
    return {KIND_MINED: "Mined", KIND_RECEIVE: "Received", KIND_SEND: "Sent",
            KIND_SELF: "Payment to yourself"}.get(row.get("kind"), str(row.get("kind")))


def describe(row: dict, labels: Optional[Dict[str, str]] = None) -> str:
    """
    The text next to a transaction: the user's comment if there is one; otherwise, for a payment received the
    label of the address it was paid to (else the address), for a payment sent where it went, and for the
    other kinds their name. A TMSG transaction says so.
    """
    comment = (row.get("comment") or "").strip()
    if comment:
        return comment
    labels = labels or {}
    kind = row.get("kind")
    if kind == KIND_MINED:
        text = "Mined"
    elif kind == KIND_SELF:
        text = "Payment to yourself"
    elif kind == KIND_RECEIVE:
        own = json_list(row.get("wallet_addrs"))
        first = own[0] if own else ""
        label = (labels.get(first) or "").strip()
        text = label or (short_address(first) if first else "Received")
        if len(own) > 1:
            text += f" (+{len(own) - 1})"
        if not label and first:
            text = f"Received with {text}"
    else:
        dest = json_list(row.get("to_addrs"))
        if dest:
            text = f"Sent to {short_address(dest[0])}" + (f" (+{len(dest) - 1})" if len(dest) > 1 else "")
        else:
            text = "Sent"
    if row.get("is_tmsg"):
        text += "  [message]"
    return text


# ---------------------------------------------------------------------------
# the wallet as the scanner sees it
# ---------------------------------------------------------------------------

def script_to_address(script) -> Optional[str]:
    """The address of a scriptPubKey, including P2WSH (multisig), which extract_address_from_script does not do."""
    script = bytes(script or b"")
    address = extract_address_from_script(script)
    if address:
        return address
    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:       # P2WSH: OP_0 <32 bytes>
        try:
            return hash160_to_bech32_tc(script[2:], witver=0) or None
        except Exception:
            return None
    return None


@dataclass
class WalletView:
    scripts: Set[bytes]
    address_of: Dict[bytes, str]
    labels: Dict[str, str]
    key: str                      # identifies the wallet this history belongs to


def load_wallet_view(tcb_path) -> WalletView:
    conn = tcb.open_tcb(tcb_path)
    try:
        rows = tcb.list_addresses(conn)
        xpubs = tcb.get_all_account_xpubs(conn)
    finally:
        conn.close()
    scripts, address_of, labels = set(), {}, {}
    for row in rows:
        script = bytes.fromhex(row["script_pubkey"])
        scripts.add(script)
        address_of[script] = row["address"]
        if (row["label"] or "").strip():
            labels[row["address"]] = row["label"].strip()
    import hashlib
    key = hashlib.sha256("|".join(sorted(xpubs.values())).encode()).hexdigest()[:32] if xpubs else "no-xpubs"
    return WalletView(scripts, address_of, labels, key)


def address_labels(tcb_path) -> Dict[str, str]:
    try:
        return load_wallet_view(tcb_path).labels
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# the scan engine
# ---------------------------------------------------------------------------

@dataclass
class PassResult:
    changed: bool = False
    rebuilt: bool = False                 # the whole chain was (re)scanned
    blocks_scanned: int = 0
    transactions_found: int = 0
    pending: int = 0
    foreign_sends: List[str] = field(default_factory=list)
    rescanned: bool = False


class _Ctx:
    """The state of one pass."""

    def __init__(self, conn, view: WalletView):
        self.conn = conn
        self.view = view
        self.ledger: Dict[tuple, list] = {}          # (txid, n) -> [script, value, address, spent_by]
        self.device: Dict[str, str] = {}
        self.prev_cache: Dict[tuple, Optional[str]] = {}
        self.foreign: List[str] = []
        self.live = False
        self.found = 0
        self.changed = False
        self.block_hashes: Dict[int, str] = {}

    def mine(self, out):
        """(script, address) if the output pays the wallet (a C4 output also counts for its refund owner)."""
        script = bytes(out.script_pubkey)
        if script in self.view.scripts:
            return script, self.view.address_of.get(script, "")
        if getattr(out, "condition_flag", 0) in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL) and out.refund_script:
            refund = bytes(out.refund_script)
            if refund in self.view.scripts:
                return refund, self.view.address_of.get(refund, "")
        return None


class HistoryEngine:
    def __init__(self, blockchain, mempool, utxo_set, tcb_path, tch_path,
                 rescan_fn: Optional[Callable[[], bool]] = None):
        """`rescan_fn()` runs a wallet rescan and returns True if it ran (False: not now, try again later)."""
        self.blockchain = blockchain
        self.mempool = mempool
        self.utxo_set = utxo_set
        self.tcb_path = str(tcb_path)
        self.tch_path = str(tch_path)
        self.rescan_fn = rescan_fn

    # ------------------------------------------------------------------ one pass
    def run_pass(self, progress: Optional[Callable[[str], None]] = None,
                 cancel: Optional[Callable[[], bool]] = None, allow_rescan: bool = True) -> PassResult:
        conn = open_tch(self.tch_path)
        try:
            result = self._pass(conn, progress, cancel)
        finally:
            conn.close()
        if allow_rescan and result.foreign_sends and self.rescan_fn is not None:
            ran = False
            try:
                ran = bool(self.rescan_fn())
            except Exception:
                log.exception("wallet rescan after a spend from another device failed (ignored)")
            if ran:
                result.rescanned = True
                conn = open_tch(self.tch_path)
                try:
                    for txid in result.foreign_sends:
                        conn.execute("INSERT OR IGNORE INTO device_txids (txid, origin) VALUES (?, 'other')", (txid,))
                    conn.commit()
                finally:
                    conn.close()
                again = self.run_pass(progress, cancel, allow_rescan=False)     # new addresses -> backfill
                result.changed = result.changed or again.changed
                result.blocks_scanned += again.blocks_scanned
                result.rebuilt = result.rebuilt or again.rebuilt
        return result

    def _pass(self, conn, progress, cancel) -> PassResult:
        result = PassResult()
        view = load_wallet_view(self.tcb_path)
        ctx = _Ctx(conn, view)

        # a .tch that belongs to another wallet (a copied file) is thrown away, not trusted
        stored_key = _get_state(conn, "wallet_key")
        if stored_key not in (None, view.key):
            for table in ("transactions", "wallet_outputs", "scan_state", "scanned_scripts", "device_txids"):
                conn.execute(f"DELETE FROM {table}")
            conn.commit()
        _set_state(conn, "wallet_key", view.key)

        for row in conn.execute("SELECT txid, n, script, value, address, spent_by FROM wallet_outputs"):
            ctx.ledger[(row["txid"], row["n"])] = [bytes.fromhex(row["script"]), int(row["value"]),
                                                   row["address"], row["spent_by"]]
        ctx.device = {r["txid"]: r["origin"] for r in conn.execute("SELECT txid, origin FROM device_txids")}

        scanned = int(_get_state(conn, "scanned_height", -1))
        scanned_hash = _get_state(conn, "scanned_block_hash", "")

        # 1. did the chain change under us?
        if scanned >= 0:
            block = self.blockchain.get_block_at_height(scanned)
            if block is None or block.hash() != scanned_hash:
                scanned = self._fork_point(conn, ctx)
                result.changed = True

        # 2. addresses the history does not cover yet
        known = {r[0] for r in conn.execute("SELECT script FROM scanned_scripts")}
        new_scripts = [s for s in view.scripts if s.hex() not in known]
        backfill = False
        for script in new_scripts:
            address = view.address_of.get(script)
            if address and self.utxo_set.is_address_active(address):
                backfill = True
                break
        if backfill and scanned >= 0:
            scanned = -1
            result.rebuilt = True
        if scanned < 0:
            result.rebuilt = True
        ctx.live = scanned >= 0

        # 3. blocks
        tip = self.blockchain.get_height()
        height = scanned + 1
        last_height, last_hash = scanned, scanned_hash
        try:
            while height <= tip:
                blocks = self.blockchain.get_blocks_from_height(height, 500)
                if not blocks:
                    break
                for block in blocks:
                    if cancel and cancel():
                        raise HistoryCancelled("cancelled")
                    if height > tip:
                        break
                    self._process_block(ctx, height, block)
                    last_height, last_hash = height, block.hash()
                    result.blocks_scanned += 1
                    if (height - scanned) % COMMIT_EVERY_BLOCKS == 0:
                        _set_state(conn, "scanned_height", last_height)
                        _set_state(conn, "scanned_block_hash", last_hash)
                        conn.commit()
                        if progress:
                            progress(f"Scanning the blockchain for wallet transactions: block {height:,} of {tip:,}")
                    height += 1
        except HistoryCancelled:
            conn.rollback()
            raise
        if last_height >= 0:
            _set_state(conn, "scanned_height", last_height)
            _set_state(conn, "scanned_block_hash", last_hash)

        # 4. pending transactions (mempool)
        if progress:
            progress("Looking at unconfirmed transactions ...")
        self._process_mempool(ctx)
        self._settle_pending(ctx)

        # 5. the history now covers every script of the wallet
        if height > tip:
            for script in new_scripts:
                conn.execute("INSERT OR IGNORE INTO scanned_scripts (script) VALUES (?)", (script.hex(),))
        conn.commit()

        result.changed = result.changed or ctx.changed or result.blocks_scanned > 0
        result.transactions_found = ctx.found
        result.pending = int(conn.execute("SELECT COUNT(*) FROM transactions WHERE status = 'pending'").fetchone()[0])
        result.foreign_sends = [t for t in ctx.foreign if t not in ctx.device]
        return result

    # ------------------------------------------------------------------ reorgs
    def _fork_point(self, conn, ctx: _Ctx) -> int:
        """
        The scan stopped on a block that is no longer in the chain. Find the highest block that still is,
        put every transaction above it back to 'pending' (the next scan confirms them again, or finds them
        gone), and return that height: the scan resumes right after it.
        """
        fork = -1
        rows = conn.execute("SELECT DISTINCT height, block_hash FROM transactions "
                            "WHERE height IS NOT NULL ORDER BY height DESC").fetchall()
        for row in rows:
            block = self.blockchain.get_block_at_height(int(row["height"]))
            if block is not None and block.hash() == row["block_hash"]:
                fork = int(row["height"])
                break
        conn.execute("UPDATE transactions SET status = 'pending', height = NULL, block_hash = NULL, block_time = 0 "
                     "WHERE height IS NOT NULL AND height > ?", (fork,))
        block = self.blockchain.get_block_at_height(fork) if fork >= 0 else None
        _set_state(conn, "scanned_height", fork)
        _set_state(conn, "scanned_block_hash", block.hash() if block is not None else "")
        conn.commit()
        return fork

    # ------------------------------------------------------------------ blocks / mempool
    def _process_block(self, ctx: _Ctx, height: int, block) -> None:
        block_hash = None
        for tx in block.transactions:
            if not self._relevant(ctx, tx):
                continue
            if block_hash is None:
                block_hash = block.hash()
            self._record(ctx, tx, None, height, block_hash, int(block.header.timestamp), None)

    def _process_mempool(self, ctx: _Ctx) -> None:
        with self.mempool.lock:
            items = list(self.mempool.transactions.items())
            added = dict(getattr(self.mempool, "added_at", {}) or {})
        items.sort(key=lambda kv: added.get(kv[0], 0))
        remaining = [(txid, tx) for txid, tx in items]
        for _ in range(3):                      # a pending child may be listed before its pending parent
            progressed, still = False, []
            for txid, tx in remaining:
                row = ctx.conn.execute("SELECT status FROM transactions WHERE txid = ?", (txid,)).fetchone()
                if row is not None and row["status"] == STATUS_CONFIRMED:
                    continue
                if self._relevant(ctx, tx):
                    if self._record(ctx, tx, txid, None, None, 0, int(added.get(txid) or time.time())):
                        progressed = True
                else:
                    still.append((txid, tx))
            if not progressed:
                break
            remaining = still

    def _settle_pending(self, ctx: _Ctx) -> None:
        """A pending transaction that is in neither the mempool nor a block (for a while) is conflicted."""
        with self.mempool.lock:
            in_mempool = set(self.mempool.transactions.keys())
        now = int(time.time())
        rows = ctx.conn.execute("SELECT txid, first_seen FROM transactions WHERE status = 'pending'").fetchall()
        for row in rows:
            txid = row["txid"]
            if txid in in_mempool:
                continue
            if self.blockchain.find_transaction(txid) is not None:
                continue                        # in a block the scan has not reached yet
            if now - int(row["first_seen"]) > PENDING_GRACE_SECONDS:
                self._conflict(ctx, txid)

    # ------------------------------------------------------------------ one transaction
    @staticmethod
    def _relevant(ctx: _Ctx, tx) -> bool:
        ledger = ctx.ledger
        for txin in tx.vin:
            if (txin.prev_txid, txin.vout) in ledger:
                return True
        for out in tx.vout:
            if ctx.mine(out) is not None:
                return True
        return False

    def _prev_address(self, ctx: _Ctx, prev_txid: str, vout: int) -> Optional[str]:
        key = (prev_txid, vout)
        if key in ctx.prev_cache:
            return ctx.prev_cache[key]
        address = None
        try:
            found = self.blockchain.find_transaction(prev_txid)
            prev = found[2] if found else self.mempool.get_transaction(prev_txid)
            if prev is not None and 0 <= vout < len(prev.vout):
                address = script_to_address(prev.vout[vout].script_pubkey)
        except Exception:
            address = None
        ctx.prev_cache[key] = address
        return address

    def _record(self, ctx: _Ctx, tx, txid: Optional[str], height: Optional[int], block_hash: Optional[str],
                block_time: int, first_seen: Optional[int]) -> bool:
        """Record one transaction that touches the wallet. False if it turned out not to."""
        txid = txid or tx.txid()
        conn, ledger = ctx.conn, ctx.ledger

        spent = []                                              # ledger keys this transaction spends
        for txin in tx.vin:
            key = (txin.prev_txid, txin.vout)
            entry = ledger.get(key)
            if entry is None:
                continue
            owner = entry[3]
            if owner is None or owner == txid:
                spent.append(key)
            elif height is not None:                            # a mined spend beats a pending one
                self._conflict(ctx, owner)
                spent.append(key)
        paid = []
        for n, out in enumerate(tx.vout):
            hit = ctx.mine(out)
            if hit is not None:
                paid.append((n, out, hit[0], hit[1]))
        if not spent and not paid:
            return False

        is_cb = tx.is_coinbase()
        in_sum = sum(ledger[k][1] for k in spent)
        paid_sum = sum(int(out.value) for _n, out, _s, _a in paid)
        paid_ns = {n for n, _o, _s, _a in paid}
        externals = [out for n, out in enumerate(tx.vout) if n not in paid_ns and not out.is_op_return()]
        all_inputs_mine = (not is_cb) and bool(tx.vin) and len(spent) == len(tx.vin)

        if is_cb:
            kind = KIND_MINED
        elif not spent:
            kind = KIND_RECEIVE
        elif all_inputs_mine and not externals:
            kind = KIND_SELF
        else:
            kind = KIND_SEND
        net = paid_sum - in_sum
        fee = (in_sum - sum(int(o.value) for o in tx.vout)) if all_inputs_mine else None

        from_addrs: List[str] = []
        if not is_cb:
            for txin in tx.vin:
                entry = ledger.get((txin.prev_txid, txin.vout))
                address = entry[2] if entry is not None and entry[2] else self._prev_address(
                    ctx, txin.prev_txid, txin.vout)
                if address and address not in from_addrs:
                    from_addrs.append(address)
        to_addrs: List[str] = []
        for out in externals:
            address = script_to_address(out.script_pubkey)
            if address and address not in to_addrs:
                to_addrs.append(address)
        wallet_addrs: List[str] = []
        for _n, _out, _script, address in paid:
            if address and address not in wallet_addrs:
                wallet_addrs.append(address)

        status = STATUS_CONFIRMED if height is not None else STATUS_PENDING
        existing = conn.execute("SELECT kind, net, fee, height, block_hash, block_time, status, from_addrs, to_addrs, "
                                "wallet_addrs, is_tmsg, is_coinbase FROM transactions WHERE txid = ?",
                                (txid,)).fetchone()
        stamp = int(first_seen or block_time or time.time())
        values = (kind, net, fee, height, block_hash, block_time, status, json.dumps(from_addrs),
                  json.dumps(to_addrs), json.dumps(wallet_addrs), 1 if is_tmsg_tx(tx) else 0, 1 if is_cb else 0)
        if existing is None:
            conn.execute(
                "INSERT INTO transactions (kind, net, fee, height, block_hash, block_time, status, from_addrs, "
                "to_addrs, wallet_addrs, is_tmsg, is_coinbase, txid, first_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                values + (txid, stamp))
            ctx.found += 1
            ctx.changed = True
        elif tuple(existing) != values:
            conn.execute(
                "UPDATE transactions SET kind=?, net=?, fee=?, height=?, block_hash=?, block_time=?, status=?, "
                "from_addrs=?, to_addrs=?, wallet_addrs=?, is_tmsg=?, is_coinbase=? WHERE txid=?", values + (txid,))
            ctx.changed = True

        for n, out, script, address in paid:
            key = (txid, n)
            if key not in ledger:
                conn.execute("INSERT OR IGNORE INTO wallet_outputs (txid, n, script, value, address, spent_by) "
                             "VALUES (?,?,?,?,?,NULL)", (txid, n, script.hex(), int(out.value), address))
                ledger[key] = [script, int(out.value), address, None]
        for key in spent:
            conn.execute("UPDATE wallet_outputs SET spent_by = ? WHERE txid = ? AND n = ?", (txid, key[0], key[1]))
            ledger[key][3] = txid

        if ctx.live and kind in (KIND_SEND, KIND_SELF) and txid not in ctx.device:
            if txid not in ctx.foreign:
                ctx.foreign.append(txid)
        return True

    def _conflict(self, ctx: _Ctx, txid: str) -> None:
        """`txid` can never confirm: give back the outputs it spent and drop the ones it created."""
        conn = ctx.conn
        conn.execute("UPDATE transactions SET status = 'conflicted', height = NULL, block_hash = NULL, "
                     "block_time = 0 WHERE txid = ?", (txid,))
        for row in conn.execute("SELECT n FROM wallet_outputs WHERE txid = ?", (txid,)).fetchall():
            ctx.ledger.pop((txid, row["n"]), None)
        conn.execute("DELETE FROM wallet_outputs WHERE txid = ?", (txid,))
        for row in conn.execute("SELECT txid, n FROM wallet_outputs WHERE spent_by = ?", (txid,)).fetchall():
            entry = ctx.ledger.get((row["txid"], row["n"]))
            if entry is not None:
                entry[3] = None
        conn.execute("UPDATE wallet_outputs SET spent_by = NULL WHERE spent_by = ?", (txid,))
        ctx.changed = True


def rebuild_history(blockchain, mempool, utxo_set, tcb_path, tch_path, progress=None, cancel=None) -> PassResult:
    """Scan the whole chain for the wallet right now (restore / rescan show this behind a progress window)."""
    conn = open_tch(tch_path)
    try:
        _set_state(conn, "scanned_height", -1)
        _set_state(conn, "scanned_block_hash", "")
        conn.execute("DELETE FROM scanned_scripts")
        conn.commit()
    finally:
        conn.close()
    return HistoryEngine(blockchain, mempool, utxo_set, tcb_path, tch_path).run_pass(
        progress=progress, cancel=cancel, allow_rescan=False)


# ---------------------------------------------------------------------------
# the background worker (one per GUI)
# ---------------------------------------------------------------------------

class HistoryWorker:
    """
    Keeps the history of the OPEN wallet up to date: every few seconds (or at once after wake()) one pass of
    the engine. The GUI only reads the .tch; `version` goes up whenever a pass changed it.
    """

    def __init__(self, node_getter: Callable[[], object], interval: float = PASS_INTERVAL_SECONDS):
        self._node_getter = node_getter
        self._interval = interval
        self._tcb_path: Optional[str] = None
        self._tch_path: Optional[str] = None
        self._run_lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._cancel = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.version = 0
        self.last_error: Optional[str] = None
        self.busy = False

    # ------------------------------------------------------------------ life cycle
    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="HistoryWorker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._cancel.set()
        self._wake.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)

    def set_wallet(self, wallet: Optional[dict]) -> None:
        """Point the worker at the open wallet (None = no wallet). Returns once a running pass has let go of the files."""
        self._cancel.set()
        with self._run_lock:
            self._cancel.clear()
            self._tcb_path = (wallet or {}).get("_tcb_path")
            tch = (wallet or {}).get("_tch_path")
            if not tch and self._tcb_path:
                tch = str(Path(self._tcb_path).with_suffix(".tch"))
            self._tch_path = tch if self._tcb_path else None
            self.version += 1
        self._wake.set()

    @property
    def tch_path(self) -> Optional[str]:
        return self._tch_path

    def wake(self) -> None:
        self._wake.set()

    def note_local_tx(self, txid: str) -> None:
        """This program just broadcast `txid`: file it as ours and look at the mempool now."""
        path = self._tch_path
        if path:
            try:
                conn = open_tch(path)
                try:
                    note_local_tx(conn, txid)
                finally:
                    conn.close()
            except Exception:
                log.exception("could not note a local transaction (ignored)")
        self._wake.set()

    # ------------------------------------------------------------------ passes
    def _engine(self, node) -> HistoryEngine:
        tcb_path = self._tcb_path

        def rescan() -> bool:
            if not node.is_fully_synced():
                return False
            from . import restore as wallet_restore
            from . import rescan as wallet_rescan
            wallet_rescan.rescan_wallet(tcb_path, wallet_restore.make_rpc_scan_fn(node), node.blockchain.utxo_set)
            return True

        return HistoryEngine(node.blockchain, node.mempool, node.blockchain.utxo_set,
                             tcb_path, self._tch_path, rescan_fn=rescan)

    def run_now(self, progress=None, cancel=None) -> Optional[PassResult]:
        """One pass, in the calling thread (waits for a pass that is already running). None if nothing to scan."""
        return self._pass(progress, cancel, raise_errors=True)

    def _pass(self, progress=None, cancel=None, raise_errors: bool = False) -> Optional[PassResult]:
        with self._run_lock:
            node = self._node_getter()
            if node is None or not self._tcb_path or not self._tch_path or not Path(self._tcb_path).exists():
                return None
            self.busy = True
            try:
                result = self._engine(node).run_pass(
                    progress=progress, cancel=lambda: self._cancel.is_set() or bool(cancel and cancel()))
                self.last_error = None
                if result.changed:
                    self.version += 1
                return result
            except HistoryCancelled:
                if raise_errors and not self._cancel.is_set():
                    raise
                return None
            except Exception as e:
                self.last_error = str(e)
                if raise_errors:
                    raise
                log.exception("history pass failed (will try again)")
                return None
            finally:
                self.busy = False

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(self._interval)
            self._wake.clear()
            if self._stop.is_set():
                break
            self._pass()
