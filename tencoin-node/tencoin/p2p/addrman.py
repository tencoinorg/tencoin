"""
Address manager (addrman): the node's book of peer addresses, modelled on Bitcoin Core's.

Every known address lives in exactly one of two tables:

  new    addresses heard about (DNS seed, ADDR gossip, typed by the user) but never connected to
  tried  addresses this node has connected to successfully at least once

Each table is split into buckets and each bucket into slots. Which bucket/slot an address gets is a
keyed hash (the key is secret and random, stored with the data) of the address, its network group
and -- for `new` -- the group of the peer that told us about it. Consequences, all of them the
point of the design:

  * one peer (or one /16) can only ever reach a small part of the `new` table, so it cannot flood
    the book with its own addresses;
  * a /16 can only reach a few `tried` buckets, so it cannot take over the connections we keep;
  * placement cannot be predicted from outside, so an attacker cannot aim at a given slot.

The records themselves are the dicts owned by PeerManager (shared by reference, persisted in
peers.db), so there is one copy of every address. AddrMan only adds the table/bucket bookkeeping,
the selection rules, the "terrible address" rules and the ADDR answer sampling.
"""

import hashlib
import math
import os
import random
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from .netaddress import netgroup, is_routable

NEW_BUCKET_COUNT = 256
TRIED_BUCKET_COUNT = 64
BUCKET_SIZE = 64
NEW_BUCKETS_PER_SOURCE_GROUP = 32
TRIED_BUCKETS_PER_GROUP = 8

HORIZON_SECONDS = 30 * 24 * 3600      # an address not heard of for this long is terrible
RETRIES = 3                           # ...so is one tried this often without ever connecting
MAX_FAILURES = 10                     # ...or one that failed this often (and not succeeded) in MIN_FAIL...
MIN_FAIL_SECONDS = 7 * 24 * 3600
ADDR_MAX_PERCENT = 23                 # an ADDR answer holds at most this share of the book...
ADDR_MAX_COUNT = 250                  # ...and never more than this many addresses
FUTURE_SLACK = 10 * 60                # an announced time further ahead than this is clamped to "now"


def _h(*parts) -> int:
    m = hashlib.sha256()
    for p in parts:
        if isinstance(p, int):
            p = p.to_bytes(8, "little", signed=False)
        elif isinstance(p, str):
            p = p.encode()
        m.update(p)
    return int.from_bytes(m.digest()[:8], "little")


class AddrMan:
    def __init__(self, records: Dict[str, Dict[str, Any]], key: Optional[bytes] = None):
        """`records` is PeerManager.peers (shared, not copied)."""
        self.records = records
        self.key = key or os.urandom(32)
        self.lock = threading.RLock()
        # table[bucket][slot] = peer_key
        self.new_table: Dict[int, Dict[int, str]] = {}
        self.tried_table: Dict[int, Dict[int, str]] = {}

    # ------------------------------------------------------------------ placement
    def _new_bucket(self, ip: str, source_ip: str) -> int:
        g, sg = netgroup(ip), netgroup(source_ip or ip)
        k = _h(self.key, g, sg) % NEW_BUCKETS_PER_SOURCE_GROUP
        return _h(self.key, "new", sg, k) % NEW_BUCKET_COUNT

    def _tried_bucket(self, ip: str, port: int) -> int:
        k = _h(self.key, f"{ip}:{port}") % TRIED_BUCKETS_PER_GROUP
        return _h(self.key, "tried", netgroup(ip), k) % TRIED_BUCKET_COUNT

    def _slot(self, table: str, bucket: int, peer_key: str) -> int:
        return _h(self.key, table, bucket, peer_key) % BUCKET_SIZE

    def _entries(self):
        return ((k, r) for k, r in list(self.records.items()) if not r.get("ephemeral"))

    @staticmethod
    def _table_of(rec) -> Optional[str]:
        return rec.get("table")

    def _unplace(self, peer_key: str):
        rec = self.records.get(peer_key)
        if not rec:
            return
        t, b, s = rec.get("table"), rec.get("bucket"), rec.get("slot")
        table = self.new_table if t == "new" else self.tried_table if t == "tried" else None
        if table is not None and b is not None and table.get(b, {}).get(s) == peer_key:
            del table[b][s]
        rec["table"] = rec["bucket"] = rec["slot"] = None

    def _place(self, peer_key: str, table: str, bucket: int, now: float) -> bool:
        """Put the record into (table, bucket). False if the slot is held by a better address."""
        rec = self.records[peer_key]
        tbl = self.new_table if table == "new" else self.tried_table
        slot = self._slot(table, bucket, peer_key)
        occupant = tbl.setdefault(bucket, {}).get(slot)
        if occupant and occupant != peer_key:
            occ = self.records.get(occupant)
            if occ is not None and not self.is_terrible(occ, now):
                if table == "new":
                    return False
                # tried: the old occupant is demoted to `new` instead of being lost
                self._unplace(occupant)
                self._place_new_or_drop(occupant, now)
            else:
                self._unplace(occupant)
        self._unplace(peer_key)
        tbl[bucket][slot] = peer_key
        rec["table"], rec["bucket"], rec["slot"] = table, bucket, slot
        return True

    def _place_new_or_drop(self, peer_key: str, now: float):
        rec = self.records.get(peer_key)
        if rec is None:
            return
        b = self._new_bucket(rec["ip"], rec.get("source") or rec["ip"])
        if not self._place(peer_key, "new", b, now):
            rec["table"] = rec["bucket"] = rec["slot"] = None   # stays in the record store, just unindexed

    # ------------------------------------------------------------------ public API
    def rebuild(self):
        """Place every record (used after loading peers.db). Records that worked before go to `tried`."""
        with self.lock:
            now = time.time()
            self.new_table.clear()
            self.tried_table.clear()
            for key, rec in self._entries():
                rec["table"] = rec["bucket"] = rec["slot"] = None
            for key, rec in sorted(self._entries(), key=lambda kv: -(kv[1].get("last_connected") or 0)):
                if rec.get("successful_connections", 0) > 0 or rec.get("last_connected"):
                    if self._place(key, "tried", self._tried_bucket(rec["ip"], rec["port"]), now):
                        continue
                self._place_new_or_drop(key, now)

    def add(self, peer_key: str, source_ip: Optional[str] = None) -> bool:
        """Index a record that was just created (or touched). Returns False if it found no free slot."""
        with self.lock:
            rec = self.records.get(peer_key)
            if rec is None or rec.get("ephemeral"):
                return False
            if rec.get("table"):
                return True
            if source_ip:
                rec["source"] = source_ip
            return self._place(peer_key, "new",
                               self._new_bucket(rec["ip"], rec.get("source") or rec["ip"]), time.time())

    def attempt(self, peer_key: str):
        rec = self.records.get(peer_key)
        if rec is not None:
            rec["last_try"] = int(time.time())
            rec["attempts"] = int(rec.get("attempts", 0) or 0) + 1

    def good(self, peer_key: str):
        """The node connected to this address successfully: it moves to the `tried` table."""
        with self.lock:
            rec = self.records.get(peer_key)
            if rec is None or rec.get("ephemeral"):
                return
            rec["attempts"] = 0
            rec["last_success"] = int(time.time())
            if rec.get("table") == "tried":
                return
            if not self._place(peer_key, "tried", self._tried_bucket(rec["ip"], rec["port"]), time.time()):
                self._place_new_or_drop(peer_key, time.time())

    def remove(self, peer_key: str):
        with self.lock:
            self._unplace(peer_key)

    # ------------------------------------------------------------------ quality rules
    def is_terrible(self, rec: Dict[str, Any], now: Optional[float] = None) -> bool:
        """An address that is not worth keeping or handing out (rules of Bitcoin Core's CAddrInfo)."""
        now = time.time() if now is None else now
        last_seen = rec.get("last_seen") or 0
        last_ok = rec.get("last_connected") or 0
        last_try = rec.get("last_try") or 0
        if last_try and last_try >= now - 60:
            return False                                      # tried in the last minute: leave it alone
        if last_seen and last_seen > now + FUTURE_SLACK:
            return True                                       # from the future: a lie
        if not last_seen or now - last_seen > HORIZON_SECONDS:
            return True                                       # not heard of for a month
        if not last_ok and int(rec.get("attempts", 0) or 0) >= RETRIES:
            return True                                       # never worked, tried several times
        if last_ok and now - last_ok > MIN_FAIL_SECONDS and int(rec.get("failed_connections", 0) or 0) >= MAX_FAILURES:
            return True                                       # worked once, dead for a week
        return False

    def chance(self, rec: Dict[str, Any], now: Optional[float] = None) -> float:
        """Relative selection weight of an address: falls with recent attempts."""
        now = time.time() if now is None else now
        c = 1.0
        if now - (rec.get("last_try") or 0) < 600:
            c *= 0.01
        return c * (0.66 ** min(int(rec.get("attempts", 0) or 0), 8))

    # ------------------------------------------------------------------ selection
    def select(self, new_only: bool = False, tried_only: bool = False,
               exclude=()) -> Optional[Dict[str, Any]]:
        """
        One address, chosen at random: first the table (tried or new, about half each when both are
        non-empty), then a random non-empty bucket and slot, accepted with a probability that falls
        with failed attempts. Returns the record or None.
        """
        with self.lock:
            tried_n = sum(len(b) for b in self.tried_table.values())
            new_n = sum(len(b) for b in self.new_table.values())
            if new_only or (not tried_n):
                use_tried = False
            elif tried_only or (not new_n):
                use_tried = True
            else:
                use_tried = random.random() < 0.5
            tbl = self.tried_table if use_tried else self.new_table
            buckets = [b for b in tbl if tbl[b]]
            if not buckets:
                return None
            factor = 1.0
            now = time.time()
            for _ in range(2000):
                b = random.choice(buckets)
                slots = tbl[b]
                if not slots:
                    continue
                key = random.choice(list(slots.values()))
                rec = self.records.get(key)
                if rec is None or key in exclude:
                    continue
                if random.random() < factor * self.chance(rec, now):
                    return rec
                factor *= 1.2
            return None

    def get_addr(self, max_count: int = ADDR_MAX_COUNT, max_pct: int = ADDR_MAX_PERCENT) -> List[Dict[str, Any]]:
        """A random sample for an ADDR answer: not terrible, routable, at most `max_pct` % of the book."""
        with self.lock:
            now = time.time()
            pool = [r for _, r in self._entries()
                    if r.get("table") and not self.is_terrible(r, now) and is_routable(r["ip"])]
            random.shuffle(pool)
            limit = len(pool) if max_pct <= 0 else min(len(pool), math.ceil(len(pool) * max_pct / 100))
            if max_count:
                limit = min(limit, max_count)
            return pool[:limit]

    def cleanup(self) -> int:
        """Drop terrible addresses from the `new` table (kept in the store if they ever worked)."""
        with self.lock:
            now = time.time()
            n = 0
            for key, rec in list(self._entries()):
                if rec.get("table") == "new" and self.is_terrible(rec, now) and not rec.get("last_connected"):
                    self._unplace(key)
                    n += 1
            return n

    def info(self) -> Dict[str, int]:
        with self.lock:
            tried = sum(len(b) for b in self.tried_table.values())
            new = sum(len(b) for b in self.new_table.values())
            return {"new": new, "tried": tried, "total": new + tried}
