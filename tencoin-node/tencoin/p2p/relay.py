"""
Transaction relay bookkeeping (what each peer already knows, what has been requested, what failed).

The relay protocol itself is the Bitcoin one, in four steps:

  1. a node that learns of a new transaction announces it to its peers with INV (the txid only);
  2. a peer that does not have it asks for it with GETDATA;
  3. the announcer answers with TX (or NOTFOUND if it no longer has it);
  4. the receiver validates it, adds it to its mempool and announces it onward (step 1).

This module keeps the state that makes those steps cheap and safe:

  * known       per peer: txids it told us about or we told it about, so a transaction is never
                announced to a peer that already has it;
  * in flight   txids we asked for and are still waiting for, so the same one is not requested from
                every peer at once (a request that gets no answer expires after TX_REQUEST_TIMEOUT
                and may then go to another peer);
  * rejected    txids the mempool refused recently, so they are not requested again and again.
"""

import threading
import time
from collections import OrderedDict
from typing import Dict, Iterable, List, Optional, Tuple

from .protocol import TX_REQUEST_TIMEOUT

KNOWN_PER_PEER = 50000
REJECT_MEMORY = 10 * 60
REJECT_MAX = 20000


class RelayState:
    def __init__(self):
        self.lock = threading.RLock()
        self._known: Dict[str, "OrderedDict[str, None]"] = {}
        self._inflight: Dict[str, Tuple[str, float]] = {}      # txid -> (peer_key, asked at)
        self._rejected: "OrderedDict[str, float]" = OrderedDict()
        self.counters = {"inv_received": 0, "requested": 0, "tx_received": 0, "tx_added": 0}

    # ---- what a peer knows
    def mark_known(self, peer_key: str, txid: str):
        with self.lock:
            d = self._known.setdefault(peer_key, OrderedDict())
            d[txid] = None
            d.move_to_end(txid)
            while len(d) > KNOWN_PER_PEER:
                d.popitem(last=False)

    def is_known(self, peer_key: str, txid: str) -> bool:
        with self.lock:
            return txid in self._known.get(peer_key, ())

    # ---- requests
    def want(self, txid: str, now: Optional[float] = None) -> bool:
        """True if we should ask for `txid` now (not recently rejected, not already requested)."""
        now = time.time() if now is None else now
        with self.lock:
            t = self._rejected.get(txid)
            if t is not None:
                if now - t < REJECT_MEMORY:
                    return False
                del self._rejected[txid]
            asked = self._inflight.get(txid)
            if asked and now - asked[1] < TX_REQUEST_TIMEOUT:
                return False
            return True

    def requested(self, txid: str, peer_key: str, now: Optional[float] = None):
        with self.lock:
            self._inflight[txid] = (peer_key, time.time() if now is None else now)
            self.counters["requested"] += 1

    def received(self, txid: str):
        with self.lock:
            self._inflight.pop(txid, None)

    def not_found(self, peer_key: str, txids: Iterable[str]):
        with self.lock:
            for t in txids:
                if self._inflight.get(t, (None,))[0] == peer_key:
                    del self._inflight[t]

    def reject(self, txid: str):
        with self.lock:
            self._rejected[txid] = time.time()
            self._rejected.move_to_end(txid)
            while len(self._rejected) > REJECT_MAX:
                self._rejected.popitem(last=False)

    def clear_rejects(self):
        with self.lock:
            self._rejected.clear()

    def inflight_for(self, peer_key: str) -> List[str]:
        with self.lock:
            return [t for t, (p, _) in self._inflight.items() if p == peer_key]

    def drop_peer(self, peer_key: str):
        """Forget a disconnected peer; what it was asked for may be requested from someone else."""
        with self.lock:
            self._known.pop(peer_key, None)
            for t in [t for t, (p, _) in self._inflight.items() if p == peer_key]:
                del self._inflight[t]
