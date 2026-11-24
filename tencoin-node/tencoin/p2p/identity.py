"""
Node identity: who a peer IS, independent of the IP address it connects from.

Every node has a random 32-byte node id, created once and stored in peers.db (table
`node_identity_meta`), so it survives restarts. It is announced to every peer in an IDENTITY message
right after VERSION. The book below remembers, per node id:

  * the last address it was seen at (so an address change is noticed and the old, now dead address
    can be dropped from the address book),
  * its reliability score (carried over to its new address),
  * its misbehaviour score (decays with time) and a ban by id (so changing IP does not wipe a ban).

NOTE: the id is not authenticated (there is no signature), so it identifies a node for bookkeeping
only. It must never grant anything beyond what the same node had before: restoring a score or a ban
is all it does.
"""

import logging
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

log = logging.getLogger("Tencoin.identity")

NODE_ID_LEN = 32
MISBEHAVIOR_DECAY_PER_HOUR = 100.0 / 24.0     # a full ban score fades in a day
MAX_IDENTITIES = 5000                          # oldest (by last_seen) are dropped beyond this


class IdentityBook:
    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.lock = threading.RLock()
        self._ids: Dict[str, Dict[str, Any]] = {}      # node id (hex) -> record
        self.local_id: bytes = b""
        self._init_db()
        self._load()

    # ------------------------------------------------------------------ storage
    def _connect(self):
        return sqlite3.connect(str(self.db_path), timeout=30)

    def _init_db(self):
        conn = self._connect()
        try:
            conn.execute('CREATE TABLE IF NOT EXISTS node_identity_meta (name TEXT PRIMARY KEY, value BLOB)')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS node_identities (
                    node_id TEXT PRIMARY KEY,
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    last_ip TEXT,
                    dial_port INTEGER,
                    height INTEGER DEFAULT 0,
                    user_agent TEXT,
                    connections INTEGER DEFAULT 0,
                    reliability REAL DEFAULT 1.0,
                    misbehavior REAL DEFAULT 0.0,
                    misbehavior_ts REAL DEFAULT 0.0,
                    banned_until REAL DEFAULT 0.0,
                    ban_reason TEXT
                )
            ''')
            row = conn.execute("SELECT value FROM node_identity_meta WHERE name='node_id'").fetchone()
            if row and len(bytes(row[0])) == NODE_ID_LEN:
                self.local_id = bytes(row[0])
            else:
                self.local_id = os.urandom(NODE_ID_LEN)
                conn.execute("INSERT OR REPLACE INTO node_identity_meta (name, value) VALUES ('node_id', ?)",
                             (self.local_id,))
                log.info(f"[ID] New node id created: {self.local_id.hex()[:16]}...")
            conn.commit()
        finally:
            conn.close()

    def _load(self):
        try:
            conn = self._connect()
            rows = conn.execute('SELECT node_id, first_seen, last_seen, last_ip, dial_port, height, user_agent, '
                                'connections, reliability, misbehavior, misbehavior_ts, banned_until, ban_reason '
                                'FROM node_identities').fetchall()
            conn.close()
        except Exception as e:
            log.warning(f"[ID] Could not load node identities: {e!r}")
            return
        for r in rows:
            self._ids[r[0]] = {
                'node_id': r[0], 'first_seen': r[1], 'last_seen': r[2], 'last_ip': r[3], 'dial_port': r[4],
                'height': r[5] or 0, 'user_agent': r[6] or '', 'connections': r[7] or 0,
                'reliability': r[8] if r[8] is not None else 1.0,
                'misbehavior': r[9] or 0.0, 'misbehavior_ts': r[10] or 0.0,
                'banned_until': r[11] or 0.0, 'ban_reason': r[12] or '',
            }

    def _save(self, rec: Dict[str, Any]):
        try:
            conn = self._connect()
            conn.execute('''
                INSERT OR REPLACE INTO node_identities
                (node_id, first_seen, last_seen, last_ip, dial_port, height, user_agent, connections,
                 reliability, misbehavior, misbehavior_ts, banned_until, ban_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (rec['node_id'], rec['first_seen'], rec['last_seen'], rec['last_ip'], rec['dial_port'],
                  rec['height'], rec['user_agent'], rec['connections'], rec['reliability'],
                  rec['misbehavior'], rec['misbehavior_ts'], rec['banned_until'], rec['ban_reason']))
            conn.commit()
            conn.close()
        except Exception as e:
            log.warning(f"[ID] Could not save node identity {rec.get('node_id', '')[:16]}: {e!r}")

    def _prune(self):
        if len(self._ids) <= MAX_IDENTITIES:
            return
        now = time.time()
        keep = sorted(self._ids.values(), key=lambda r: r['last_seen'], reverse=True)[:MAX_IDENTITIES]
        keep_ids = {r['node_id'] for r in keep}
        drop = [k for k, r in self._ids.items() if k not in keep_ids and r['banned_until'] <= now]
        if not drop:
            return
        for k in drop:
            del self._ids[k]
        try:
            conn = self._connect()
            conn.executemany('DELETE FROM node_identities WHERE node_id = ?', [(k,) for k in drop])
            conn.commit()
            conn.close()
        except Exception as e:
            log.warning(f"[ID] Could not prune node identities: {e!r}")

    # ------------------------------------------------------------------ queries
    def get(self, node_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            rec = self._ids.get(node_id)
            return dict(rec) if rec else None

    def _decayed(self, rec: Dict[str, Any], now: float) -> float:
        if rec['misbehavior'] <= 0:
            return 0.0
        hours = max(0.0, (now - rec['misbehavior_ts']) / 3600.0)
        return max(0.0, rec['misbehavior'] - hours * MISBEHAVIOR_DECAY_PER_HOUR)

    def misbehavior(self, node_id: str) -> float:
        with self.lock:
            rec = self._ids.get(node_id)
            return self._decayed(rec, time.time()) if rec else 0.0

    def is_banned(self, node_id: str) -> bool:
        with self.lock:
            rec = self._ids.get(node_id)
            return bool(rec and rec['banned_until'] > time.time())

    # ------------------------------------------------------------------ changes
    def touch(self, node_id: str, ip: str, dial_port: Optional[int], height: int,
              user_agent: str) -> Optional[Dict[str, Any]]:
        """
        The node `node_id` is connected right now from `ip` (dialable at `ip`:`dial_port`, None if
        unknown). Returns a copy of what was known BEFORE this call (None for a node never seen).
        """
        now = time.time()
        with self.lock:
            rec = self._ids.get(node_id)
            prev = dict(rec) if rec else None
            if rec is None:
                rec = self._ids[node_id] = {
                    'node_id': node_id, 'first_seen': int(now), 'last_seen': int(now), 'last_ip': ip,
                    'dial_port': dial_port, 'height': height, 'user_agent': user_agent, 'connections': 0,
                    'reliability': 1.0, 'misbehavior': 0.0, 'misbehavior_ts': now,
                    'banned_until': 0.0, 'ban_reason': '',
                }
            rec['last_seen'] = int(now)
            rec['last_ip'] = ip
            if dial_port:
                rec['dial_port'] = int(dial_port)
            rec['height'] = height
            rec['user_agent'] = user_agent
            rec['connections'] += 1
            self._save(rec)
            self._prune()
            return prev

    def set_reliability(self, node_id: str, score: float):
        with self.lock:
            rec = self._ids.get(node_id)
            if rec is not None:
                rec['reliability'] = float(score)
                self._save(rec)

    def add_misbehavior(self, node_id: str, score: float) -> float:
        """Add to the node's misbehaviour score (after letting the old score decay). Returns the new total."""
        now = time.time()
        with self.lock:
            rec = self._ids.get(node_id)
            if rec is None:
                return float(score)
            rec['misbehavior'] = self._decayed(rec, now) + float(score)
            rec['misbehavior_ts'] = now
            self._save(rec)
            return rec['misbehavior']

    def ban(self, node_id: str, seconds: float, reason: str = ""):
        with self.lock:
            rec = self._ids.get(node_id)
            if rec is None:
                return
            rec['banned_until'] = time.time() + float(seconds)
            rec['ban_reason'] = reason
            self._save(rec)
        log.info(f"[ID] node {node_id[:16]} banned for {int(seconds)}s ({reason})")

    def unban_by_ip(self, ip: str) -> int:
        """An operator lifted the ban of `ip`: lift the ban of every node id last seen there too."""
        n = 0
        with self.lock:
            for rec in self._ids.values():
                if rec['last_ip'] == ip and rec['banned_until'] > time.time():
                    rec['banned_until'] = 0.0
                    rec['misbehavior'] = 0.0
                    self._save(rec)
                    n += 1
        return n

    def unban_all(self) -> int:
        n = 0
        with self.lock:
            for rec in self._ids.values():
                if rec['banned_until'] > time.time():
                    rec['banned_until'] = 0.0
                    rec['misbehavior'] = 0.0
                    self._save(rec)
                    n += 1
        return n
