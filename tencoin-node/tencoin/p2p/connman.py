"""
Connection manager (connman): decides WHO this node is connected to.

It owns the connection policy; the byte-level work (sockets, framing, messages) stays in P2PNode.

  Outbound   keeps TARGET_PEER_CONNECTIONS outbound connections: saved peers first (tried before
             new, best first), never two routable peers of one network group (/16) at a time
             (eclipse defence), failed peers put on a growing back-off, banned peers never dialed.
  DNS seed   asked ONLY when the node has nobody to connect to: no saved address, or none of them
             could be reached and no connection is up. Never while peers are connected.
  Inbound    accepts at most (max_connections - outbound target) inbound connections and at most
             MAX_INBOUND_PER_IP from one address; refuses banned addresses; when full it evicts the
             least valuable inbound peer (see select_inbound_to_evict) instead of just refusing
             everybody new.
"""

import logging
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from .netaddress import is_routable, netgroup
from .protocol import (
    TARGET_PEER_CONNECTIONS, MAX_PEER_CONNECTIONS, MAX_INBOUND_PER_IP,
    PEER_RECONNECT_INTERVAL, PEER_MAINTENANCE_INTERVAL, DIAL_PARALLELISM,
    MAX_DIAL_ATTEMPTS_PER_ROUND, DNS_RETRY_INTERVAL, DEFAULT_DNS_SEED, DEFAULT_P2P_PORT,
)
from ..utils.constants import OBSOLETE_DNS_SEEDS

log = logging.getLogger("Tencoin.connman")

PROTECT_BY_PING = 4        # inbound peers with the best ping are never evicted
PROTECT_BY_AGE = 4         # ...nor the ones connected the longest


class ConnectionManager:
    def __init__(self, node):
        self.node = node
        self.lock = threading.RLock()
        self._outbound_groups: Dict[str, str] = {}      # netgroup -> peer_key (routable outbound only)
        self.last_dns_query = 0.0

    # ------------------------------------------------------------------ settings
    @property
    def pm(self):
        return self.node.peer_manager

    def _cfg(self, key, default=None):
        cfg = self.node.config
        return default if cfg is None else cfg.get(key, default)

    def max_connections(self) -> int:
        try:
            return max(2, int(self._cfg("max_connections", MAX_PEER_CONNECTIONS)))
        except (TypeError, ValueError):
            return MAX_PEER_CONNECTIONS

    def target_outbound(self) -> int:
        return min(TARGET_PEER_CONNECTIONS, max(1, self.max_connections() // 2))

    def max_inbound(self) -> int:
        return max(0, self.max_connections() - self.target_outbound())

    # ------------------------------------------------------------------ counting
    def _info(self, key: str) -> Dict[str, Any]:
        return self.pm.get_conn_info(key)

    def inbound_peers(self) -> List[str]:
        return [k for k in self.pm.get_connected_peers() if self._info(k).get("inbound")]

    def outbound_peers(self) -> List[str]:
        return [k for k in self.pm.get_connected_peers() if not self._info(k).get("inbound")]

    # ------------------------------------------------------------------ network-group diversity
    def claim_outbound(self, ip: str, peer_key: str, manual: bool = False) -> bool:
        """Reserve the network group of `ip` for one outbound connection. Manual nodes always pass."""
        if manual or not is_routable(ip):
            return True
        g = netgroup(ip)
        with self.lock:
            holder = self._outbound_groups.get(g)
            if holder and holder != peer_key:
                return False
            self._outbound_groups[g] = peer_key
            return True

    def release_outbound(self, peer_key: str):
        with self.lock:
            for g in [g for g, k in self._outbound_groups.items() if k == peer_key]:
                del self._outbound_groups[g]

    def _group_taken(self, ip: str) -> bool:
        if not is_routable(ip):
            return False
        with self.lock:
            return netgroup(ip) in self._outbound_groups

    # ------------------------------------------------------------------ inbound
    def select_inbound_to_evict(self) -> Optional[str]:
        """
        The inbound connection to drop to make room: protect the PROTECT_BY_PING lowest-ping and the
        PROTECT_BY_AGE longest-connected peers, then take the newest peer of the network group that
        has the most connections left. None if everyone is protected.
        """
        now = time.time()
        cands = []
        for k in self.inbound_peers():
            info = self._info(k)
            cands.append({"key": k, "group": netgroup(k.rsplit(":", 1)[0]),
                          "ping": self.pm.get_ping(k), "since": info.get("connected_at", now)})
        if not cands:
            return None
        protected = set()
        for c in sorted([c for c in cands if c["ping"] is not None], key=lambda c: c["ping"])[:PROTECT_BY_PING]:
            protected.add(c["key"])
        for c in sorted(cands, key=lambda c: c["since"])[:PROTECT_BY_AGE]:
            protected.add(c["key"])
        rest = [c for c in cands if c["key"] not in protected]
        if not rest:
            return None
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for c in rest:
            groups.setdefault(c["group"], []).append(c)
        biggest = max(groups.values(), key=lambda g: (len(g), max(c["since"] for c in g)))
        return max(biggest, key=lambda c: c["since"])["key"]

    def accept_inbound(self, ip: str) -> Tuple[bool, str]:
        """Decide about a new inbound connection from `ip`. Returns (accept, reason)."""
        if self.pm.is_banned(ip):
            return False, "address is banned"
        inbound = self.inbound_peers()
        if sum(1 for k in inbound if k.rsplit(":", 1)[0] == ip) >= MAX_INBOUND_PER_IP:
            return False, f"already {MAX_INBOUND_PER_IP} inbound connections from this address"
        if len(inbound) >= self.max_inbound():
            victim = self.select_inbound_to_evict()
            if victim is None:
                return False, "inbound slots are full"
            log.info(f"[CONNMAN] inbound slots full ({len(inbound)}/{self.max_inbound()}): evicting {victim}")
            self.pm.disconnect_peer(victim)
        return True, ""

    # ------------------------------------------------------------------ DNS seed
    def dns_seed_host(self) -> Optional[str]:
        """The configured seed, or None when seeding is switched off. Obsolete names are replaced."""
        if not self._cfg("dns_seed_enabled", True):
            return None
        host = str(self._cfg("dns_seed", DEFAULT_DNS_SEED) or "").strip()
        if not host or host in OBSOLETE_DNS_SEEDS:
            host = DEFAULT_DNS_SEED
        return host

    def query_dns_seed(self) -> List[str]:
        """Resolve the seed's A records and save the answers as known peers (default P2P port)."""
        self.last_dns_query = time.time()
        host = self.dns_seed_host()
        if not host:
            log.info("DNS seed is disabled in the settings")
            return []
        log.info(f"Querying DNS seed (A records): {host}")
        ips: List[str] = []
        try:
            import dns.resolver
            for r in dns.resolver.resolve(host, "A", lifetime=5):
                ips.append(r.to_text())
        except Exception as e:
            log.debug(f"dnspython lookup failed ({e!r}), falling back to the system resolver")
            try:
                ips = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)})
            except Exception as e2:
                log.warning(f"DNS seed lookup failed: {e2!r}")
        else:
            log.info(f"DNS seed returned {len(ips)} address(es): {ips}")
        for ip in ips:
            try:
                socket.inet_aton(ip)
            except OSError:
                continue
            self.pm.add_peer(ip, DEFAULT_P2P_PORT)       # the seeds' peers listen on the default port
        return ips

    # ------------------------------------------------------------------ outbound
    def bootstrap(self):
        """
        On every start: reconnect to the saved peers FIRST. The DNS seed is only asked when there are
        no saved peers at all, or none of them could be reached.
        """
        time.sleep(0.5)
        known = self.pm.get_dial_candidates()
        if known:
            log.info(f"Found {len(known)} known peers - connecting to them first")
            self.node._connect_to_peers()
            if self.pm.get_connected_count() > 0:
                return
            log.warning("None of the known peers could be reached right now; they will be retried "
                        "automatically. Asking the DNS seed as well.")
        self.node._query_dns_seed()
        self.node._connect_to_peers()

    def _dial_wave(self, need: int, budget: int) -> List[Dict[str, Any]]:
        """The next group of peers to dial: best first, one per network group, none in a taken group."""
        wave, groups = [], set()
        limit = min(DIAL_PARALLELISM, max(need, 1) * 2, budget)
        for p in self.pm.get_dial_candidates():
            ip = p["ip"]
            if is_routable(ip):
                g = netgroup(ip)
                if g in groups or self._group_taken(ip):
                    continue
                groups.add(g)
            wave.append(p)
            if len(wave) >= limit:
                break
        return wave

    def connect_round(self) -> int:
        """
        One reconnect round: dial saved peers (best first, several at a time) until the outbound
        target is reached or this round's attempt budget is used up. Returns how many connected.
        """
        made = attempts = 0
        node = self.node
        while node.running and attempts < MAX_DIAL_ATTEMPTS_PER_ROUND:
            need = self.target_outbound() - len(self.outbound_peers())
            if need <= 0:
                break
            wave = self._dial_wave(need, MAX_DIAL_ATTEMPTS_PER_ROUND - attempts)
            if not wave:
                break
            with ThreadPoolExecutor(max_workers=len(wave)) as pool:
                results = list(pool.map(lambda p: node.connect_to_peer(p["ip"], p["port"]), wave))
            attempts += len(wave)
            made += sum(1 for r in results if r)
        if attempts:
            log.info(f"Reconnect round: {attempts} attempt(s), {made} connected, "
                     f"{self.pm.get_connected_count()} peer(s) connected in total")
        return made

    def maintain_loop(self):
        node = self.node
        time.sleep(2)
        while node.running:
            try:
                if len(self.outbound_peers()) < self.target_outbound():
                    self.connect_round()
                    if (self.pm.get_connected_count() == 0
                            and time.time() - self.last_dns_query > DNS_RETRY_INTERVAL):
                        node._query_dns_seed()          # nobody reachable at all: look for new peers
                alone = self.pm.get_connected_count() == 0
                time.sleep(PEER_RECONNECT_INTERVAL if alone else PEER_MAINTENANCE_INTERVAL)
            except Exception as e:
                log.exception(f"Peer maintenance error: {e}")
                time.sleep(60)
