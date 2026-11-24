"""
Peer management with persistence, scoring, and subnet diversity
Compatible with node1.py protocol
"""

import logging
import sqlite3
import socket
import threading
import time
import random
from typing import Dict, List, Optional, Any, Set, Tuple
from collections import defaultdict
from pathlib import Path

from ..utils.time_utils import utc_now_ts
from ..utils.constants import BANLIST_FILE
from .addrman import AddrMan
from ..utils.startup import notify
from .banman import BanMan
from .identity import IdentityBook
from .netaddress import is_routable, is_valid_ip, is_valid_port, netgroup

# A peer that has connected successfully within this long is never pruned just because
# it failed to answer for a while (it was probably only offline, e.g. while this node
# was being restarted). Only peers that never worked, or have been dead this long, go.
PEER_KEEP_AFTER_SUCCESS = 30 * 24 * 3600
# A failing peer is re-dialed after DIAL_BACKOFF_BASE * 2**(failures-1) seconds, capped.
# The back-off lives in memory only, so right after a restart every known peer is tried.
DIAL_BACKOFF_BASE = 10
DIAL_BACKOFF_MAX = 600


class PeerManager:
    def __init__(self, db_path: str = "peers.db", p2p_port: int = 10110, progress=None):
        self.db_path = Path(db_path)
        self.p2p_port = p2p_port
        self.lock = threading.RLock()
        
        self.peers: Dict[str, Dict[str, Any]] = {}
        self.connected_peers: Set[str] = set()
        self.connection_sockets: Dict[str, socket.socket] = {}
        self.ping_cache: Dict[str, float] = {}
        self.traffic_stats: Dict[str, Dict[str, Any]] = {}
        # Per-connection facts learned during the handshake (not persisted):
        # inbound, version, services (raw, 0 = legacy), user_agent, served_sync
        self.conn_info: Dict[str, Dict[str, Any]] = {}
        # Dialing state (memory only): when each peer was last dialed, and which dials are running now
        self._last_attempt: Dict[str, float] = {}
        self._dialing: Set[str] = set()
        # One lock per connection: several threads send on one socket (reader thread, relay,
        # RPC broadcast) and their messages must not interleave.
        self._send_locks: Dict[str, threading.Lock] = {}
        # Nodes added by hand (addnode / the user): redialed whatever their score, never evicted.
        self.added_nodes: Set[str] = set()

        # The address book (new/tried tables) works on the records of self.peers.
        self.addrman = AddrMan(self.peers)
        
        notify(progress, "Loading P2P addresses...")
        self._init_db()
        self._load_peers()
        
        # Persistent node ids: who a peer is, whatever address it connects from (see identity.py).
        self.identity = IdentityBook(self.db_path)
        
        # The ban list lives next to peers.db and survives a restart.
        notify(progress, "Loading banlist...")
        self.banman = BanMan(str(self.db_path.parent / BANLIST_FILE))
    
    def _init_db(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.execute('PRAGMA journal_mode=WAL')
        
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS peers (
                peer_key TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                last_connected INTEGER,
                successful_connections INTEGER DEFAULT 0,
                failed_connections INTEGER DEFAULT 0,
                reliability_score REAL DEFAULT 1.0,
                is_banned INTEGER DEFAULT 0,
                height INTEGER DEFAULT 0,
                version INTEGER DEFAULT 0
            )
        ''')
        
        # 1.5.9: address book columns (an existing peers.db is upgraded in place)
        have = {row[1] for row in cursor.execute('PRAGMA table_info(peers)')}
        for col, ddl in (('services', 'INTEGER DEFAULT 0'), ('source', 'TEXT'),
                         ('last_try', 'INTEGER DEFAULT 0'), ('attempts', 'INTEGER DEFAULT 0'),
                         ('last_success', 'INTEGER DEFAULT 0')):
            if col not in have:
                cursor.execute(f'ALTER TABLE peers ADD COLUMN {col} {ddl}')
        # the addrman key is random and secret, and must stay the same between runs
        cursor.execute('CREATE TABLE IF NOT EXISTS addrman_meta (name TEXT PRIMARY KEY, value BLOB)')
        row = cursor.execute("SELECT value FROM addrman_meta WHERE name='key'").fetchone()
        if row:
            self.addrman.key = bytes(row[0])
        else:
            cursor.execute("INSERT INTO addrman_meta (name, value) VALUES ('key', ?)", (self.addrman.key,))
        
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peers_reliability ON peers(reliability_score DESC)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peers_last_seen ON peers(last_seen DESC)')
        
        conn.commit()
        conn.close()
    
    def _load_peers(self):
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=30)
            cursor = conn.cursor()
            cursor.execute('''
                SELECT peer_key, ip, port, first_seen, last_seen, last_connected,
                       successful_connections, failed_connections, reliability_score, 
                       height, version, services, source, last_try, attempts, last_success
                FROM peers WHERE is_banned = 0
            ''')
            
            rows = cursor.fetchall()
            conn.close()
            
            for row in rows:
                peer_key = row[0]
                self.peers[peer_key] = {
                    'ip': row[1],
                    'port': row[2],
                    'first_seen': row[3],
                    'last_seen': row[4],
                    'last_connected': row[5],
                    'successful_connections': row[6],
                    'failed_connections': row[7],
                    'reliability_score': row[8],
                    'height': row[9],
                    'version': row[10],
                    'services': row[11] or 0,
                    'source': row[12],
                    'last_try': row[13] or 0,
                    'attempts': row[14] or 0,
                    'last_success': row[15] or 0,
                }
            
            self.addrman.rebuild()
            info = self.addrman.info()
            print(f"Loaded {len(self.peers)} peers from database "
                  f"({info['tried']} tried, {info['new']} new)")
        except Exception as e:
            print(f"Failed to load peers: {e}")
    
    def _save_peer(self, peer_key: str, peer_data: Dict[str, Any]):
        if peer_data.get('ephemeral'):
            return  # a connection-only entry (see register_inbound): never written to peers.db
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=30)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO peers 
                (peer_key, ip, port, first_seen, last_seen, last_connected,
                 successful_connections, failed_connections, reliability_score,
                 height, version, is_banned, services, source, last_try, attempts, last_success)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
            ''', (
                peer_key, peer_data['ip'], peer_data['port'],
                peer_data.get('first_seen', utc_now_ts()),
                peer_data.get('last_seen', utc_now_ts()),
                peer_data.get('last_connected'),
                peer_data.get('successful_connections', 0),
                peer_data.get('failed_connections', 0),
                peer_data.get('reliability_score', 1.0),
                peer_data.get('height', 0),
                peer_data.get('version', 0),
                int(peer_data.get('services', 0) or 0) & 0x7FFFFFFFFFFFFFFF,
                peer_data.get('source'),
                int(peer_data.get('last_try', 0) or 0),
                int(peer_data.get('attempts', 0) or 0),
                int(peer_data.get('last_success', 0) or 0),
            ))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Failed to save peer {peer_key}: {e}")
    
    def add_peer(self, ip: str, port: int, source: Optional[str] = None, services: int = 0,
                 gossip: bool = False, timestamp: Optional[int] = None) -> bool:
        """
        Remember a dialable address.

        `source`    IP of the peer that told us (None: DNS seed / typed by the user). It decides which
                    `new` buckets the address can land in (see addrman).
        `gossip`    the address came from an ADDR/ADDR2 message: it must be routable, valid and not
                    banned, and `timestamp` (when its owner says it was last seen) is used, clamped.
        """
        with self.lock:
            if not is_valid_ip(ip) or not is_valid_port(port):
                return False
            port = int(port)
            local_ip = self._get_local_ip()
            # Don't add ourselves: same IP and same port
            if (ip == local_ip or ip == '127.0.0.1') and port == self.p2p_port:
                return False
            if gossip and (not is_routable(ip) or self.banman.is_banned(ip)):
                return False
            
            peer_key = f"{ip}:{port}"
            now = utc_now_ts()
            seen = now
            if gossip and timestamp:
                seen = min(int(timestamp), now)          # a time in the future is a lie: "now"
                if now - seen > 30 * 24 * 3600:
                    return False                          # not seen for a month: not worth keeping
            
            if peer_key in self.peers:
                rec = self.peers[peer_key]
                rec['last_seen'] = max(rec.get('last_seen') or 0, seen) if gossip else now
                if services:
                    rec['services'] = int(services)
                self._save_peer(peer_key, rec)
                return True
            
            peer_data = {
                'ip': ip,
                'port': port,
                'first_seen': now,
                'last_seen': now,
                'last_connected': None,
                'successful_connections': 0,
                'failed_connections': 0,
                'reliability_score': 1.0,
                'height': 0,
                'version': 0,
                'services': int(services or 0),
                'source': source,
                'last_try': 0,
                'attempts': 0,
                'last_success': 0,
            }
            peer_data['first_seen'] = peer_data['last_seen'] = seen
            self.peers[peer_key] = peer_data
            self.addrman.add(peer_key, source)
            self._save_peer(peer_key, peer_data)
            print(f"Added peer {peer_key}")
            return True
    
    def register_inbound(self, ip: str, conn_port: int, listen_port: Optional[int], height: int = 0) -> Optional[str]:
        """
        An inbound peer connected from `ip`:`conn_port`. That port is a random, short-lived
        source port of the OTHER side -- nobody can dial it, so it must never end up in the
        list of peers we reconnect to (it used to, and after a restart those dead entries
        crowded out the real ones). Two things are recorded instead:

          * a memory-only entry under the connection key `ip:conn_port`, so everything that looks a
            connected peer up by its key (getpeerinfo, sync, status) keeps working; it is dropped
            again when the connection closes;
          * the peer's real, dialable address `ip:listen_port` (the listening port it announced in
            its VERSION message), saved like any other known peer.

        Returns the dialable peer key, or None if the peer did not announce a usable port.
        """
        with self.lock:
            conn_key = f"{ip}:{conn_port}"
            now = utc_now_ts()
            if conn_key not in self.peers:
                self.peers[conn_key] = {
                    'ip': ip, 'port': conn_port, 'first_seen': now, 'last_seen': now,
                    'last_connected': now, 'successful_connections': 0, 'failed_connections': 0,
                    'reliability_score': 1.0, 'height': height, 'version': 0,
                    'ephemeral': True,
                }
            else:
                self.peers[conn_key]['height'] = height
                self.peers[conn_key]['last_seen'] = now

            if not listen_port or not (0 < int(listen_port) < 65536) or int(listen_port) == conn_port:
                return None
            if not self.add_peer(ip, int(listen_port)):
                return None
            real_key = f"{ip}:{int(listen_port)}"
            self.update_peer_height(ip, height, int(listen_port))
            return real_key

    def mark_connected(self, ip: str, port: int):
        with self.lock:
            peer_key = f"{ip}:{port}"
            self.connected_peers.add(peer_key)
            now = utc_now_ts()
            
            if peer_key in self.peers:
                self.peers[peer_key]['last_seen'] = now
                self.peers[peer_key]['last_connected'] = now
                self.peers[peer_key]['successful_connections'] += 1
                self.peers[peer_key]['failed_connections'] = 0  # reachable again: forget the old failures
                self.peers[peer_key]['reliability_score'] = min(
                    self.peers[peer_key]['reliability_score'] + 0.05, 2.0
                )
                if not self.peers[peer_key].get('ephemeral'):
                    self.addrman.good(peer_key)          # worked: it belongs in the `tried` table
                self._save_peer(peer_key, self.peers[peer_key])
            self._last_attempt.pop(peer_key, None)
    
    def mark_disconnected(self, ip: str, port: int):
        with self.lock:
            peer_key = f"{ip}:{port}"
            self.connected_peers.discard(peer_key)
            self.conn_info.pop(peer_key, None)
            self.traffic_stats.pop(peer_key, None)
            self._send_locks.pop(peer_key, None)
            self.banman.forget(peer_key)
            if self.peers.get(peer_key, {}).get('ephemeral'):
                del self.peers[peer_key]  # connection-only entry: gone with the connection
            sock = self.connection_sockets.pop(peer_key, None)
            if sock:
                try:
                    sock.close()
                except:
                    pass
    
    def mark_failed(self, ip: str, port: int):
        with self.lock:
            peer_key = f"{ip}:{port}"
            
            if peer_key in self.peers:
                self.peers[peer_key]['failed_connections'] += 1
                self.peers[peer_key]['reliability_score'] = max(
                    self.peers[peer_key]['reliability_score'] - 0.1, 0.0
                )
                self._save_peer(peer_key, self.peers[peer_key])
                
                peer = self.peers[peer_key]
                if peer['failed_connections'] > 10 and peer['reliability_score'] < 0.2:
                    # Only a peer that never worked, or that has been silent for a very long time, is
                    # dropped. One that connected recently is just offline for now -- keep it, so it
                    # is found again (e.g. right after this node restarts).
                    last_ok = peer.get('last_connected') or 0
                    if utc_now_ts() - last_ok > PEER_KEEP_AFTER_SUCCESS:
                        self._prune_peer(peer_key)

    def _age_score(self, peer_data: Dict[str, Any]) -> float:
        """
        Reliability score adjusted for time since we last saw this peer fail
        or succeed. A peer that has been sitting quietly (not retried) slowly
        recovers score, so a bad run right after a restart doesn't permanently
        exclude it -- only get_peers()'s ordering uses this, not the stored value.
        """
        score = peer_data.get('reliability_score', 0.0)
        last_seen = peer_data.get('last_seen', 0)
        if not last_seen:
            return score
        hours_idle = max(0.0, (utc_now_ts() - last_seen) / 3600.0)
        # +0.05 per idle hour, capped at +1.0 total recovery, never above 2.0
        recovered = min(score + 0.05 * hours_idle, 2.0)
        return recovered
    
    def _prune_peer(self, peer_key: str):
        with self.lock:
            if peer_key in self.peers:
                self.addrman.remove(peer_key)
                del self.peers[peer_key]
                try:
                    conn = sqlite3.connect(str(self.db_path), timeout=30)
                    cursor = conn.cursor()
                    cursor.execute('DELETE FROM peers WHERE peer_key = ?', (peer_key,))
                    conn.commit()
                    conn.close()
                    print(f"Pruned dead peer {peer_key}")
                except Exception as e:
                    print(f"Failed to prune peer {peer_key}: {e}")
    
    def update_peer_height(self, ip: str, height: int, port: int):
        with self.lock:
            peer_key = f"{ip}:{port}"
            logging.getLogger("Tencoin.peers").debug(f"update_peer_height: {peer_key} height={height}")
            
            if peer_key not in self.peers:
                self.add_peer(ip, port)
            
            if peer_key in self.peers:
                old_height = self.peers[peer_key].get('height', 0)
                self.peers[peer_key]['height'] = height
                self._save_peer(peer_key, self.peers[peer_key])
                logging.getLogger("Tencoin.peers").debug(f"Updated peer {peer_key} height from {old_height} to {height}")
            else:
                # Force add peer if still not found
                now = utc_now_ts()
                self.peers[peer_key] = {
                    'ip': ip, 'port': port, 'first_seen': now, 'last_seen': now,
                    'last_connected': None, 'successful_connections': 0,
                    'failed_connections': 0, 'reliability_score': 1.0,
                    'height': height, 'version': 0
                }
                self._save_peer(peer_key, self.peers[peer_key])
                print(f"[DEBUG] Force added peer {peer_key} with height {height}")
    
    def update_peer_version(self, ip: str, version: int, port: int):
        with self.lock:
            peer_key = f"{ip}:{port}"
            if peer_key in self.peers:
                self.peers[peer_key]['version'] = version
                self._save_peer(peer_key, self.peers[peer_key])
    
    def set_conn_info(self, peer_key: str, **fields):
        with self.lock:
            self.conn_info.setdefault(peer_key, {}).update(fields)

    def get_conn_info(self, peer_key: str) -> Dict[str, Any]:
        with self.lock:
            return dict(self.conn_info.get(peer_key, {}))

    def transfer_traffic(self, src_key: str, dst_key: str):
        """Add the traffic counters of src to dst (used to fold a sync connection into its peer)."""
        with self.lock:
            src = self.traffic_stats.get(src_key)
            if not src or src_key == dst_key:
                return
            dst = self._ensure_traffic(dst_key)
            dst["bytes_sent"] += src["bytes_sent"]
            dst["bytes_recv"] += src["bytes_recv"]
            for field in ("bytessent_per_msg", "bytesrecv_per_msg"):
                for name, n in src[field].items():
                    dst[field][name] = dst[field].get(name, 0) + n

    def get_peers(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self.lock:
            # Peers that have not been pruned outright (failed_connections <= 10)
            # are still eligible for reconnection attempts, even if their
            # reliability_score has dropped low from past failures. A low score
            # only pushes them to the back of the list (via the sort below) --
            # it must not remove them from consideration entirely, otherwise a
            # peer that failed ~9 times in a row (e.g. because it wasn't online
            # yet right after this node's own restart) becomes permanently
            # invisible to the automatic connect loop while still sitting in
            # peers.db, and only `addnode` (which bypasses this filter) can
            # reach it again.
            good_peers = [p for p in self.peers.values()
                         if not p.get('ephemeral')
                         and (p.get('failed_connections', 0) <= 10 or self._worked_recently(p))]
            good_peers.sort(key=lambda p: self._age_score(p), reverse=True)
            return good_peers[:limit]

    @staticmethod
    def _worked_recently(peer: Dict[str, Any]) -> bool:
        last_ok = peer.get('last_connected') or 0
        return bool(last_ok) and utc_now_ts() - last_ok <= PEER_KEEP_AFTER_SUCCESS

    def get_dial_candidates(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """
        EVERY saved peer this node may dial now, best first -- used on startup and by the
        reconnect loop (unlike get_random_peers, nothing is dropped by a random sample or a
        per-subnet cap, and a peer is not hidden because it failed a few times).

        Left out: peers that are connected or being dialed right now, session-only entries, and
        peers still inside their back-off window after a failed attempt. Order: peers that have
        connected before (most recent first), then the rest by reliability.
        """
        now = time.time() if now is None else now
        with self.lock:
            out = []
            for key, p in self.peers.items():
                if p.get('ephemeral') or key in self.connected_peers or key in self._dialing:
                    continue
                if self.banman.is_banned(p['ip']):
                    continue
                fails = int(p.get('failed_connections', 0) or 0)
                last = self._last_attempt.get(key)
                if fails and last is not None:
                    wait = min(DIAL_BACKOFF_BASE * (2 ** (fails - 1)), DIAL_BACKOFF_MAX)
                    if now - last < wait:
                        continue
                out.append(p)
            out.sort(key=lambda p: (1 if p.get('last_connected') else 0,
                                    p.get('last_connected') or 0,
                                    self._age_score(p)), reverse=True)
            return out

    def begin_dial(self, peer_key: str) -> bool:
        """Reserve `peer_key` for one outgoing connection attempt. False if it is connected or already being dialed."""
        with self.lock:
            if peer_key in self.connected_peers or peer_key in self._dialing:
                return False
            self._dialing.add(peer_key)
            self._last_attempt[peer_key] = time.time()
            self.addrman.attempt(peer_key)
            return True

    def end_dial(self, peer_key: str):
        with self.lock:
            self._dialing.discard(peer_key)
    
    def get_random_peers(self, count: int = 5) -> List[Dict[str, Any]]:
        with self.lock:
            peers = self.get_peers()
            if not peers:
                return []
            
            peers_by_subnet = defaultdict(list)
            for peer in peers:
                ip = peer['ip']
                parts = ip.split('.')
                if len(parts) == 4:
                    subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                    peers_by_subnet[subnet].append(peer)
            
            selected = []
            for subnet, subnet_peers in peers_by_subnet.items():
                random.shuffle(subnet_peers)
                selected.extend(subnet_peers[:2])
            
            random.shuffle(selected)
            return selected[:count]
    
    def get_send_lock(self, peer_key: str) -> threading.Lock:
        with self.lock:
            lk = self._send_locks.get(peer_key)
            if lk is None:
                lk = self._send_locks[peer_key] = threading.Lock()
            return lk

    # ------------------------------------------------------------------ bans
    def ban_address(self, address: str, seconds: Optional[float] = None, reason: str = "manually added",
                    absolute: bool = False) -> str:
        """Ban an IP / subnet and drop every connection from it. Returns the banned subnet."""
        net = self.banman.ban(address, seconds, reason, absolute)
        self.disconnect_banned()
        return net

    def disconnect_banned(self) -> List[str]:
        """Close every live connection whose IP is banned now. Returns the keys that were closed."""
        closed = []
        for key in self.get_connected_peers():
            if self.banman.is_banned(key.rsplit(":", 1)[0]):
                self.disconnect_peer(key)
                closed.append(key)
        return closed

    def unban_address(self, address: str) -> bool:
        ok = self.banman.unban(address)
        if "/" not in str(address):
            self.identity.unban_by_ip(str(address).strip())    # a ban by node id must not outlive it
        return ok

    def clear_bans(self) -> int:
        """Lift every ban: addresses AND node ids."""
        n = self.banman.clear()
        self.identity.unban_all()
        return n

    # ------------------------------------------------------------------ node identity
    def bind_identity(self, node_id: str, dial_key: Optional[str], prev: Optional[Dict[str, Any]]):
        """
        Connect what is known about a node id to the address it is connected from now.
        `dial_key` is that address as `ip:port` (None if it cannot be dialed), `prev` what the identity
        book knew before this connection. When the node has moved to a new address, its reliability
        score moves with it and the old address (dead by now) leaves the address book.
        """
        with self.lock:
            rec = self.peers.get(dial_key) if dial_key else None
            if rec is not None and rec.get('ephemeral'):
                rec = None
            old_key = None
            if prev and prev.get('last_ip') and prev.get('dial_port'):
                old_key = f"{prev['last_ip']}:{prev['dial_port']}"
            moved = bool(prev and dial_key and old_key and old_key != dial_key)
            if moved:
                if rec is not None:
                    rec['reliability_score'] = max(0.0, min(2.0, float(prev['reliability'])))
                    self._save_peer(dial_key, rec)
                self.forget_address(old_key)
            elif rec is not None:
                self.identity.set_reliability(node_id, rec.get('reliability_score', 1.0))
            return moved

    def forget_address(self, peer_key: str) -> bool:
        """Drop a known address (not one that is connected now, nor one the user added by hand)."""
        with self.lock:
            if peer_key in self.connected_peers or peer_key in self.added_nodes:
                return False
            rec = self.peers.get(peer_key)
            if rec is None or rec.get('ephemeral'):
                return False
            self._prune_peer(peer_key)
            return True

    def remember_identity_score(self, conn_key: str):
        """Save the current reliability of a connection's node id (called when the connection closes)."""
        with self.lock:
            info = self.conn_info.get(conn_key) or {}
            node_id, dial_key = info.get('node_id'), info.get('dial_key')
            rec = self.peers.get(dial_key) if dial_key else None
            if node_id and rec is not None and not rec.get('ephemeral'):
                self.identity.set_reliability(node_id, rec.get('reliability_score', 1.0))

    def is_banned(self, ip: str) -> bool:
        return self.banman.is_banned(ip)

    def get_addr_sample(self) -> List[Dict[str, Any]]:
        """Addresses for an ADDR / ADDR2 answer (see AddrMan.get_addr)."""
        return self.addrman.get_addr()

    def store_connection_socket(self, peer_key: str, sock: socket.socket):
        with self.lock:
            self.connection_sockets[peer_key] = sock
    
    def get_connection_socket(self, peer_key: str) -> Optional[socket.socket]:
        with self.lock:
            return self.connection_sockets.get(peer_key)
    
    def get_connected_peers(self) -> List[str]:
        with self.lock:
            return list(self.connected_peers)
    
    def get_connected_count(self) -> int:
        with self.lock:
            return len(self.connected_peers)
    
    def get_peer_count(self) -> int:
        with self.lock:
            return sum(1 for p in self.peers.values() if not p.get('ephemeral'))
    
    def disconnect_peer(self, peer_key: str):
        with self.lock:
            sock = self.connection_sockets.get(peer_key)
            if sock:
                try:
                    sock.close()
                except:
                    pass
                self.connection_sockets.pop(peer_key, None)
            self.connected_peers.discard(peer_key)
    
    def cleanup_dead_peers(self, max_age_days: int = 30):
        with self.lock:
            now = utc_now_ts()
            max_age = max_age_days * 24 * 3600
            to_remove = []
            
            for peer_key, peer_data in self.peers.items():
                last_seen = peer_data.get('last_seen', 0)
                if now - last_seen > max_age:
                    to_remove.append(peer_key)
            
            for peer_key in to_remove:
                self._prune_peer(peer_key)
            
            if to_remove:
                print(f"Cleaned up {len(to_remove)} old peers")
            self.addrman.cleanup()
    
    def get_peer_stats(self) -> Dict[str, Any]:
        with self.lock:
            total = sum(1 for p in self.peers.values() if not p.get('ephemeral'))
            connected = len(self.connected_peers)
            good = sum(1 for p in self.peers.values() if p.get('reliability_score', 0) > 0.5)
            
            high_reliability = sum(1 for p in self.peers.values() if p.get('reliability_score', 0) > 0.8)
            medium_reliability = sum(1 for p in self.peers.values() if 0.3 < p.get('reliability_score', 0) <= 0.8)
            low_reliability = sum(1 for p in self.peers.values() if p.get('reliability_score', 0) <= 0.3)
            
            return {
                'total_peers': total,
                'connected_peers': connected,
                'good_peers': good,
                'high_reliability': high_reliability,
                'medium_reliability': medium_reliability,
                'low_reliability': low_reliability,
                'addrman': self.addrman.info(),
                'banned': len(self.banman.list()),
            }
    
    def _get_local_ip(self) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.1)
            try:
                s.connect(('10.254.254.254', 1))
                ip = s.getsockname()[0]
            except Exception:
                ip = '127.0.0.1'
            finally:
                s.close()
            return ip
        except Exception:
            return '127.0.0.1'
    
    def get_ping(self, peer_key: str) -> Optional[float]:
        return self.ping_cache.get(peer_key)
    
    def set_ping(self, peer_key: str, rtt: float):
        self.ping_cache[peer_key] = rtt

    def _ensure_traffic(self, peer_key: str) -> Dict[str, Any]:
        if peer_key not in self.traffic_stats:
            self.traffic_stats[peer_key] = {
                "bytes_sent": 0,
                "bytes_recv": 0,
                "bytessent_per_msg": {},
                "bytesrecv_per_msg": {},
            }
        return self.traffic_stats[peer_key]

    def record_bytes_sent(self, peer_key: str, msg_name: str, nbytes: int):
        with self.lock:
            st = self._ensure_traffic(peer_key)
            st["bytes_sent"] += nbytes
            st["bytessent_per_msg"][msg_name] = st["bytessent_per_msg"].get(msg_name, 0) + nbytes

    def record_bytes_recv(self, peer_key: str, msg_name: str, nbytes: int):
        with self.lock:
            st = self._ensure_traffic(peer_key)
            st["bytes_recv"] += nbytes
            st["bytesrecv_per_msg"][msg_name] = st["bytesrecv_per_msg"].get(msg_name, 0) + nbytes

    def get_traffic_stats(self, peer_key: str) -> Dict[str, Any]:
        with self.lock:
            return dict(self._ensure_traffic(peer_key))