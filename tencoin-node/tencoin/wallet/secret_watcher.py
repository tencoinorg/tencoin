"""
Secret watcher: keeps the wallets' .tcs files free of secrets that are no longer needed.

A hash-locked output's secret becomes public the moment the output is spent -- the preimage is in the
spending input -- so keeping it in <wallet>.tcs after that only leaves a stale secret around. The
watcher removes it automatically, in two ways that cover each other:

  * live:      Blockchain calls us for every newly applied block that spends an output whose
               transaction is in one of the .tcs files; the saved secret is removed once it is
               confirmed that the block revealed that very secret
  * reconcile: for every saved (txid, vout), if the transaction is confirmed but its output is no
               longer in the UTXO set, the output was spent (while the node was off, or before the
               secret was saved): the secret is removed. Runs at start-up and whenever asked
               (a wallet is opened, My Secrets is opened). A transaction that is not confirmed yet
               (still in the mempool, or not synced yet) is always left alone

The node's block-processing thread only does a set lookup per spent input and a queue put; every
file operation happens on the watcher's own thread. Nothing here may ever make a block fail.

Never logs a whole secret: txid:vout only.
"""

import logging
import queue
import threading
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..blockchain.validation import extract_hashlock_preimage, resolve_c4_spend_path
from ..utils.constants import COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL
from .hashlock import HASH_PART_FLAGS
from .tcs import TcsStore

log = logging.getLogger("Tencoin.secrets")

REFRESH_SECONDS = 5.0           # how often the watcher looks for new / changed .tcs files

# where a saved secret's output stands on the chain (see output_state)
STATE_UNCONFIRMED = "unconfirmed"     # its transaction is not in a block (mempool, or not synced yet)
STATE_UNSPENT = "unspent"             # confirmed, and the output is still in the UTXO set
STATE_SPENT = "spent"                 # confirmed, and the output is gone from the UTXO set
STATE_UNKNOWN = "unknown"             # confirmed, but the transaction has no such output (bad data)


def output_state(blockchain, txid: str, vout: int) -> Tuple[str, Optional[dict]]:
    """
    (state, utxo): the chain's verdict on one output. `utxo` is the UTXO record when it is unspent.
    Looking an output up never raises: any failure is reported as STATE_UNCONFIRMED (= leave it alone).
    """
    try:
        found = blockchain.find_transaction(txid)
        if found is None:
            return STATE_UNCONFIRMED, None
        tx = found[2]
        if int(vout) >= len(tx.vout):
            return STATE_UNKNOWN, None
        utxo = blockchain.utxo_set.get_utxo(txid, int(vout))
        if utxo is None:
            return STATE_SPENT, None
        return STATE_UNSPENT, utxo
    except Exception:
        log.exception("could not look up output %s:%s", txid, vout)
        return STATE_UNCONFIRMED, None


class SecretWatcher:
    """One per node. start() / stop() are called by the NodeController."""

    def __init__(self, data_dir, blockchain):
        self.data_dir = Path(data_dir)
        self.blockchain = blockchain
        self.wallets_dir = self.data_dir / "wallets"
        self._index: Dict[str, Tuple[str, ...]] = {}       # txid -> the .tcs files that hold a secret of it
        self._signatures: Dict[str, tuple] = {}            # .tcs path -> file signature at the last index build
        self._index_lock = threading.Lock()
        self._queue: "queue.Queue" = queue.Queue()
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._reconcile_wanted = threading.Event()

    # ------------------------------------------------------------------ life cycle
    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self.refresh_index()
        self.blockchain.add_spend_listener(self.on_spends, self.is_watched)
        self._reconcile_wanted.set()                       # look at what happened while the node was off
        self._thread = threading.Thread(target=self._run, name="SecretWatcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        try:
            self.blockchain.remove_spend_listener(self.on_spends)
        except Exception:
            pass
        self._stop.set()
        self._queue.put(None)
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)

    # ------------------------------------------------------------------ what Blockchain calls (block thread)
    def is_watched(self, txid: str) -> bool:
        """A plain dict lookup: runs for every input of every block."""
        return txid in self._index

    def on_spends(self, matches) -> None:
        """Queue the work; the watcher thread does it."""
        self._queue.put(list(matches))

    # ------------------------------------------------------------------ the index of watched transactions
    def _tcs_files(self) -> List[Path]:
        try:
            return sorted(self.wallets_dir.glob("*.tcs")) if self.wallets_dir.is_dir() else []
        except OSError:
            return []

    def refresh_index(self, force: bool = True) -> bool:
        """
        Rebuild the txid index from the .tcs files. With force=False only when a file appeared,
        disappeared or changed since the last build (a few stat() calls). Safe to call from any
        thread (the GUI calls it right after saving a secret, so a spend in the very next block is seen).
        """
        with self._index_lock:
            files = self._tcs_files()
            signatures = {str(p): TcsStore(p).signature() for p in files}
            if not force and signatures == self._signatures:
                return False
            index: Dict[str, List[str]] = {}
            for p in files:
                try:
                    for txid in TcsStore(p).txids():
                        index.setdefault(txid, []).append(str(p))
                except Exception:
                    log.exception("could not read %s", p.name)
            self._index = {txid: tuple(paths) for txid, paths in index.items()}      # replaced, never edited
            self._signatures = signatures
            return True

    def request_reconcile(self) -> None:
        """Ask the watcher thread to run reconcile() soon (returns at once)."""
        self._reconcile_wanted.set()
        self._queue.put(None)

    # ------------------------------------------------------------------ the work
    def process_spends(self, matches) -> int:
        """Remove the secrets that `matches` (SpentInput records) revealed. Returns how many were removed."""
        removed = 0
        for m in matches:
            paths = self._index.get(m.prev_txid)
            if not paths or not m.utxo:
                continue
            try:
                flag = int(m.utxo.get("condition_flag") or 0)
                if flag in (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL):
                    # C4 / C5: the output is gone either way. REDEEM revealed the secret (checked like a C2/C3
                    # spend); REFUND revealed nothing but the saved secret is just as stale now.
                    c4_path, c4_preimage, _script, _why = resolve_c4_spend_path(
                        m.tx, m.input_index, m.utxo, label="C5" if flag == COND_FLAG_FULL else "C4")
                    if c4_path == "redeem":
                        for path in paths:
                            if TcsStore(path).remove_if_spent(m.prev_txid, m.vout, c4_preimage):
                                removed += 1
                                log.info("secret of %s:%d removed from %s: the output was redeemed",
                                         m.prev_txid, m.vout, Path(path).name)
                    elif c4_path == "refund":
                        for path in paths:
                            if TcsStore(path).remove_secret(m.prev_txid, m.vout):
                                removed += 1
                                log.info("secret of %s:%d removed from %s: the output was refunded",
                                         m.prev_txid, m.vout, Path(path).name)
                    continue
                if flag not in HASH_PART_FLAGS:
                    continue
                preimage = extract_hashlock_preimage(m.tx, m.input_index, m.utxo)
                if preimage is None:
                    continue
                for path in paths:
                    if TcsStore(path).remove_if_spent(m.prev_txid, m.vout, preimage):
                        removed += 1
                        log.info("secret of %s:%d removed from %s: the output was spent", m.prev_txid, m.vout,
                                 Path(path).name)
            except Exception:
                log.exception("could not process the spend of %s:%s", m.prev_txid, m.vout)
        if removed:
            self.refresh_index()
        return removed

    def reconcile(self) -> int:
        """
        Remove every saved secret whose output the chain shows as spent. Returns how many were removed.
        Does nothing at all (not even touching the chain) when there are no saved secrets.
        """
        removed = 0
        for path in self._tcs_files():
            try:
                store = TcsStore(path)
                for row in store.list_entries():
                    if self._stop.is_set():
                        return removed
                    state, _ = output_state(self.blockchain, row["txid"], row["vout"])
                    if state == STATE_SPENT and store.remove_secret(row["txid"], row["vout"]):
                        removed += 1
                        log.info("secret of %s:%d removed from %s: the output is spent", row["txid"],
                                 row["vout"], path.name)
            except Exception:
                log.exception("could not reconcile %s", path.name)
        if removed:
            self.refresh_index()
        return removed

    # ------------------------------------------------------------------ the thread
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=REFRESH_SECONDS)
            except queue.Empty:
                item = None
                self.refresh_index(force=False)
            if self._stop.is_set():
                break
            try:
                if item:
                    self.process_spends(item)
                if self._reconcile_wanted.is_set():
                    self._reconcile_wanted.clear()
                    self.refresh_index(force=False)
                    self.reconcile()
            except Exception:
                log.exception("secret watcher error (ignored)")
