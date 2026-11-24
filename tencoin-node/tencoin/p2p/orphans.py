"""
Orphan transactions: children that arrive before their parent.

Relay is asynchronous: when a peer announces a parent and its child, the child may reach us first, and then
its input points at a transaction we do not have yet ("Missing UTXO"). Throwing it away (and remembering it as
rejected) would lose it for good, because the peer announces it only once. So it is kept here, in a small,
BOUNDED pool, and tried again as soon as its parent shows up -- in the mempool or in a block.

Limits (they make the pool useless as a memory-exhaustion weapon):

  * at most MAX_ORPHAN_TXS orphans, the oldest one is evicted first;
  * an orphan larger than MAX_ORPHAN_TX_BYTES is not kept;
  * an orphan older than ORPHAN_TX_EXPIRY_SECONDS is dropped;
  * the orphans of a peer are dropped when that peer disconnects.

The pool only holds; it never validates. Whatever leaves it goes through Mempool.add_transaction, which applies
every rule (signature, amounts, time locks, C1..C5, chain limits), exactly as for a transaction that arrived in
the right order.
"""

import threading
import time
from collections import OrderedDict
from typing import Dict, Iterable, List, Optional, Set, Tuple

from ..transaction.tx import Transaction
from ..utils.constants import MAX_ORPHAN_TXS, MAX_ORPHAN_TX_BYTES, ORPHAN_TX_EXPIRY_SECONDS


class OrphanPool:
    def __init__(self, max_txs: int = MAX_ORPHAN_TXS, max_tx_bytes: int = MAX_ORPHAN_TX_BYTES,
                 expiry_seconds: int = ORPHAN_TX_EXPIRY_SECONDS):
        self.lock = threading.RLock()
        self.max_txs = max_txs
        self.max_tx_bytes = max_tx_bytes
        self.expiry_seconds = expiry_seconds
        # txid -> (tx, peer_key, added_at); insertion order = age
        self._orphans: "OrderedDict[str, Tuple[Transaction, Optional[str], float]]" = OrderedDict()
        self._by_parent: Dict[str, Set[str]] = {}        # parent txid -> orphan txids that spend it

    def __len__(self):
        with self.lock:
            return len(self._orphans)

    def __contains__(self, txid: str):
        with self.lock:
            return txid in self._orphans

    def txids(self) -> List[str]:
        with self.lock:
            return list(self._orphans)

    def get(self, txid: str) -> Optional[Transaction]:
        with self.lock:
            entry = self._orphans.get(txid)
            return entry[0] if entry else None

    def add(self, tx: Transaction, peer_key: Optional[str] = None, now: Optional[float] = None) -> bool:
        """Keep `tx`. False when it is already here or too big."""
        now = time.time() if now is None else now
        txid = tx.txid()
        if len(tx.serialize()) > self.max_tx_bytes:
            return False
        with self.lock:
            if txid in self._orphans:
                return False
            self._expire_locked(now)
            while len(self._orphans) >= self.max_txs:
                self._remove_locked(next(iter(self._orphans)))          # the oldest goes
            self._orphans[txid] = (tx, peer_key, now)
            for txin in tx.vin:
                self._by_parent.setdefault(txin.prev_txid, set()).add(txid)
            return True

    def _remove_locked(self, txid: str) -> bool:
        entry = self._orphans.pop(txid, None)
        if entry is None:
            return False
        for txin in entry[0].vin:
            spenders = self._by_parent.get(txin.prev_txid)
            if spenders is not None:
                spenders.discard(txid)
                if not spenders:
                    del self._by_parent[txin.prev_txid]
        return True

    def remove(self, txid: str) -> bool:
        with self.lock:
            return self._remove_locked(txid)

    def children_of(self, parent_txid: str) -> List[Transaction]:
        """The orphans that spend an output of `parent_txid` (they stay in the pool until the caller removes them)."""
        with self.lock:
            return [self._orphans[t][0] for t in sorted(self._by_parent.get(parent_txid, ())) if t in self._orphans]

    def missing_parents(self, tx: Transaction) -> List[str]:
        """The distinct parent txids of `tx`, in input order."""
        seen, out = set(), []
        for txin in tx.vin:
            if txin.prev_txid not in seen:
                seen.add(txin.prev_txid)
                out.append(txin.prev_txid)
        return out

    def _expire_locked(self, now: float) -> int:
        old = [t for t, (_tx, _peer, at) in self._orphans.items() if now - at > self.expiry_seconds]
        for t in old:
            self._remove_locked(t)
        return len(old)

    def expire(self, now: Optional[float] = None) -> int:
        with self.lock:
            return self._expire_locked(time.time() if now is None else now)

    def drop_peer(self, peer_key: str) -> int:
        with self.lock:
            gone = [t for t, (_tx, peer, _at) in self._orphans.items() if peer == peer_key]
            for t in gone:
                self._remove_locked(t)
            return len(gone)

    def erase_for_block(self, block_transactions: Iterable[Transaction]) -> int:
        """A block was connected: orphans that it contains, or that spend an outpoint it spends (they can never be
        valid now), leave the pool."""
        txids, spent = set(), set()
        for tx in block_transactions:
            txids.add(tx.txid())
            if not tx.is_coinbase():
                for txin in tx.vin:
                    spent.add((txin.prev_txid, txin.vout))
        with self.lock:
            doomed = set(txids) & set(self._orphans)
            for txid, (tx, _peer, _at) in self._orphans.items():
                if any((i.prev_txid, i.vout) in spent for i in tx.vin):
                    doomed.add(txid)
            for t in doomed:
                self._remove_locked(t)
            return len(doomed)
