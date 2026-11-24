"""
P2P Node - handles peer connections, block sync, and message broadcasting
Compatible with node1.py protocol
"""

import logging
import socket
import threading
import time
import struct
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional, Dict, Any

from .protocol import (
    PROTOCOL_VERSION, TARGET_PEER_CONNECTIONS, MAX_PEER_CONNECTIONS,
    PEER_CONNECTION_TIMEOUT, PEER_MAINTENANCE_INTERVAL, PEER_DISCOVERY_INTERVAL,
    PEER_RECONNECT_INTERVAL, DIAL_PARALLELISM, MAX_DIAL_ATTEMPTS_PER_ROUND, DNS_RETRY_INTERVAL,
    ADAPTIVE_CHUNKS, CHUNK_RTT_THRESHOLDS, DEFAULT_DNS_SEED,
    PING_INTERVAL, HANDSHAKE_TIMEOUT, MEMPOOL_SYNC_PEERS, INV_BATCH, GETDATA_BATCH,
    MAX_INV_ITEMS, RATE_LIMITS, INV_TX, INV_BLOCK,
    MSG_VERSION, MSG_VERACK, MSG_GETBLOCKS, MSG_BLOCK, MSG_TX, MSG_INV, MSG_GETDATA,
    MSG_NOTFOUND, MSG_MEMPOOL, MSG_ADDR2, MSG_IDENTITY, NODE_ID_LEN,
    MSG_PING, MSG_PONG, MSG_GETADDR, MSG_ADDR, MSG_NAMES,
)
from .messages import P2PMessage, MessageFactory, MessageHandler, OversizedMessage
from .peer_manager import PeerManager
from .banman import BAN_THRESHOLD, DEFAULT_BAN_SECONDS
from .connman import ConnectionManager
from .relay import RelayState
from .orphans import OrphanPool
from .ratelimit import RateLimiter
from ..utils.constants import USER_AGENT
from ..utils.features import (
    services_from_config, has_service, SERVICE_RELAY_TX, SERVICE_RELAY_BLOCK,
    SERVICE_NETWORK, SERVICE_P2P_V2, SERVICE_MEMPOOL,
)

from ..blockchain.blockchain import Blockchain
from ..blockchain.block import Block
from ..mempool.mempool import Mempool
from ..transaction.tx import Transaction
from ..transaction.serialization import parse_tx_from_bytes, parse_block_from_bytes

log = logging.getLogger("Tencoin.p2p")

# Give up a sync round after this many failed chunks in a row (then wait and retry)
MAX_FAILED_CHUNKS = 6
# Chunk receive: stop waiting after this many silent 60s periods
MAX_IDLE_TIMEOUTS = 3
# Blocks a peer sends per GETBLOCKS (see _handle_getblocks)
SYNC_BATCH = 500
# A second connection with a node id that is already connected: the old link is probed with a PING;
# if it does not answer within this many seconds it is dead (the node changed its address) and the
# newcomer replaces it
DUPLICATE_PROBE_SECONDS = 6


class P2PNode:
    def __init__(self, blockchain: Blockchain, mempool: Mempool, 
                 peer_manager: PeerManager, p2p_port: int = 10110, config=None):
        self.config = config
        self.blockchain = blockchain
        self.mempool = mempool
        self.peer_manager = peer_manager
        self.p2p_port = p2p_port
        
        self.running = False
        self.server_socket: Optional[socket.socket] = None
        self.sync_in_progress = False
        self.sync_lock = threading.RLock()
        # Set when a peer (inbound OR outbound) reports a height above ours, so the sync loop
        # reacts at once instead of waiting for its next poll.
        self._sync_wakeup = threading.Event()

        self.message_handler = MessageHandler()
        self._register_handlers()
        
        self.last_peer_discovery = 0
        self.ping_cache: Dict[str, float] = {}

        # 1.5.9 pieces: who we connect to (connman), what each peer knows (relay), request limits.
        self.connman = ConnectionManager(self)
        self.relay = RelayState()
        self.orphans = OrphanPool()          # children that arrived before their parent (see orphans.py)
        self.ratelimit = RateLimiter(RATE_LIMITS)

        # The mempool is requested from peers ONCE per start-up, after the chain is in sync (see
        # _mempool_sync_loop). It is not repeated while the node keeps running.
        self._mempool_sync_done = False
        self._mempool_asked: List[str] = []
        self._mempool_poll = 5.0           # seconds between checks (tests make it shorter)
        self._mempool_stable_checks = 2    # the "in sync" state must hold for this many checks in a row

        # Per-session random nonce, sent on every VERSION message. If we
        # ever receive back a VERSION carrying this same nonce, we dialed
        # ourselves (e.g. via a loopback/NAT reflection) and should drop
        # the connection -- this is exactly what Bitcoin Core's nonce
        # field is for.
        import os
        self._nonce = struct.unpack("<Q", os.urandom(8))[0]

        # What the sync code is doing right now (shown in the heartbeat log line)
        self._sync_phase = "starting"
        self._sync_phase_since = time.time()

    def _set_phase(self, phase: str):
        self._sync_phase = phase
        self._sync_phase_since = time.time()

    def _msg_name(self, msg_type: int) -> str:
        return MSG_NAMES.get(msg_type, f"unknown({msg_type})")

    def _local_services(self) -> int:
        """Service bits we advertise (read live from config, so Save in Settings applies)."""
        return services_from_config(self.config)

    def _version_message(self, peer_ip: str = "0.0.0.0", peer_port: int = 0) -> bytes:
        return MessageFactory.version_message(
            PROTOCOL_VERSION, self.blockchain.get_height(),
            user_agent=USER_AGENT, services=self._local_services(),
            nonce=self._nonce,
            addr_recv=(peer_ip, peer_port),
            addr_from=(self.peer_manager._get_local_ip(), self.p2p_port),
        )

    def _send(self, peer_key: str, sock: socket.socket, data: bytes, msg_type: Optional[int] = None):
        """sendall + traffic accounting. Every message we send goes through here."""
        with self.peer_manager.get_send_lock(peer_key):
            sock.sendall(data)
        self._track_send(peer_key, data, msg_type)
        self.peer_manager.set_conn_info(peer_key, last_send=time.time())

    def _peer_accepts(self, peer_key: str, service_bit: int) -> bool:
        """
        False only if the peer explicitly advertised services WITHOUT `service_bit`
        (e.g. it switched Relay TX off). Legacy peers (services=0) accept everything.
        """
        raw = self.peer_manager.get_conn_info(peer_key).get("services", 0)
        return (not raw) or bool(raw & service_bit)

    def _peer_services(self, peer_key: str) -> int:
        return int(self.peer_manager.get_conn_info(peer_key).get("services", 0) or 0)

    def _peer_is_v2(self, peer_key: str) -> bool:
        """True if the peer announced P2P v2 (INV/GETDATA relay, ADDR2, height in ping)."""
        return has_service(self._peer_services(peer_key), SERVICE_P2P_V2)

    def _misbehaving(self, peer_key: str, score: int, reason: str) -> bool:
        """
        Raise a peer's ban score. At the threshold its IP is banned and every connection from it
        closed. The score is also kept per NODE ID, so a node does not start from zero by changing its
        address: at the threshold the node id is banned too.
        """
        pm = self.peer_manager
        node_id = pm.get_conn_info(peer_key).get("node_id")
        banned = pm.banman.misbehaving(peer_key, score, reason)
        id_banned = False
        if node_id:
            total = pm.identity.add_misbehavior(node_id, score)
            if total >= BAN_THRESHOLD:
                pm.identity.ban(node_id, DEFAULT_BAN_SECONDS, reason)
                id_banned = True
                if not banned:
                    try:
                        pm.banman.ban(peer_key.rsplit(":", 1)[0], DEFAULT_BAN_SECONDS,
                                      f"node id {node_id[:16]} banned: {reason}")
                    except ValueError:
                        pass
                    banned = True
        if banned:
            log.warning(f"[P2P] Banning {peer_key.rsplit(':', 1)[0]} (24 h): {reason}")
            pm.disconnect_banned()
            if id_banned:
                for k in pm.get_connected_peers():
                    if pm.get_conn_info(k).get("node_id") == node_id:
                        pm.disconnect_peer(k)
            return True
        return False

    def _send_to(self, peer_key: str, data: bytes, msg_type: Optional[int] = None) -> bool:
        sock = self.peer_manager.get_connection_socket(peer_key)
        if not sock:
            return False
        try:
            self._send(peer_key, sock, data, msg_type)
            return True
        except Exception as e:
            log.debug(f"[P2P] Send to {peer_key} failed: {e!r}")
            return False

    def _fold_sync_traffic(self, peer_key: str, peer_ip: str):
        """
        Blocks are served over a short-lived extra connection (node1 protocol).
        When it closes, add its traffic to the long-lived inbound connection of the
        same peer, so that peer's Sent/Received shows the real total. Only done when
        that connection is unambiguous (exactly one other inbound peer at that IP).
        """
        pm = self.peer_manager
        if not pm.get_conn_info(peer_key).get("served_sync"):
            return
        candidates = [
            k for k in pm.get_connected_peers()
            if k != peer_key and k.rsplit(":", 1)[0] == peer_ip
            and pm.get_conn_info(k).get("inbound") and not pm.get_conn_info(k).get("served_sync")
        ]
        if len(candidates) == 1:
            pm.transfer_traffic(peer_key, candidates[0])

    def _track_send(self, peer_key: str, data: bytes, msg_type: Optional[int] = None):
        if msg_type is None and len(data) >= 5:
            msg_type = data[4]
        name = self._msg_name(msg_type) if msg_type is not None else "raw"
        self.peer_manager.record_bytes_sent(peer_key, name, len(data))

    def _track_recv(self, peer_key: str, msg_type: int, payload: bytes, header_size: int = 13):
        name = self._msg_name(msg_type)
        self.peer_manager.record_bytes_recv(peer_key, name, header_size + len(payload))
    
    def _register_handlers(self):
        self.message_handler.register_handler(MSG_VERSION, self._handle_version)
        self.message_handler.register_handler(MSG_VERACK, self._handle_verack)
        self.message_handler.register_handler(MSG_GETBLOCKS, self._handle_getblocks)
        self.message_handler.register_handler(MSG_BLOCK, self._handle_block)
        self.message_handler.register_handler(MSG_TX, self._handle_tx)
        self.message_handler.register_handler(MSG_PING, self._handle_ping)
        self.message_handler.register_handler(MSG_PONG, self._handle_pong)
        self.message_handler.register_handler(MSG_GETADDR, self._handle_getaddr)
        self.message_handler.register_handler(MSG_ADDR, self._handle_addr)
        self.message_handler.register_handler(MSG_ADDR2, self._handle_addr2)
        self.message_handler.register_handler(MSG_INV, self._handle_inv)
        self.message_handler.register_handler(MSG_GETDATA, self._handle_getdata)
        self.message_handler.register_handler(MSG_NOTFOUND, self._handle_notfound)
        self.message_handler.register_handler(MSG_MEMPOOL, self._handle_mempool)
        self.message_handler.register_handler(MSG_IDENTITY, self._handle_identity)
    
    def start(self):
        self.running = True
        threading.Thread(target=self._run_server, daemon=True).start()
        threading.Thread(target=self._bootstrap_peers, daemon=True).start()
        threading.Thread(target=self._sync_with_peers, daemon=True).start()
        threading.Thread(target=self._maintain_peer_connections, daemon=True).start()
        threading.Thread(target=self._peer_discovery_loop, daemon=True).start()
        threading.Thread(target=self._keepalive_loop, daemon=True, name="p2p-keepalive").start()
        threading.Thread(target=self._mempool_sync_loop, daemon=True, name="mempool-sync").start()
        threading.Thread(target=self._sync_watchdog, daemon=True, name="sync-watchdog").start()
        log.info(f"P2P node started on port {self.p2p_port}")
    
    def stop(self):
        self.running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        for peer_key in self.peer_manager.get_connected_peers():
            sock = self.peer_manager.get_connection_socket(peer_key)
            if sock:
                try:
                    sock.close()
                except:
                    pass
    
    def _run_server(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind(('0.0.0.0', self.p2p_port))
            self.server_socket.listen(128)
            
            while self.running:
                try:
                    self.server_socket.settimeout(1.0)
                    client_sock, client_addr = self.server_socket.accept()
                    ip, port = client_addr
                    ok, why = self.connman.accept_inbound(ip)
                    if not ok:
                        log.info(f"[P2P] Refused inbound connection from {ip}:{port}: {why}")
                        try:
                            client_sock.close()
                        except Exception:
                            pass
                        continue
                    threading.Thread(
                        target=self._handle_peer_connection,
                        args=(client_sock, ip, port),
                        daemon=True
                    ).start()
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        log.exception(f"P2P server accept error: {e}")
        except Exception as e:
            log.exception(f"Failed to start P2P server on port {self.p2p_port}: {e}")
    
    def _handle_peer_connection(self, sock: socket.socket, peer_ip: str, peer_port: int,
                               send_version: bool = True):
        peer_key = f"{peer_ip}:{peer_port}"
        buffer = b''
        direction = "inbound" if send_version else "outbound"
        end_reason = "node stopping"
        log.info(f"[P2P] Peer connection opened: {peer_key} ({direction})")
        
        try:
            self.peer_manager.mark_connected(peer_ip, peer_port)
            self.peer_manager.store_connection_socket(peer_key, sock)
            now = time.time()
            self.peer_manager.set_conn_info(
                peer_key, inbound=(direction == "inbound"), connected_at=now, last_recv=now,
                conn_type=self.peer_manager.get_conn_info(peer_key).get("conn_type") or
                          ("inbound" if direction == "inbound" else "outbound-full-relay"))
            if send_version:
                self._send(peer_key, sock, self._version_message(peer_ip, peer_port), MSG_VERSION)
                self._send_identity(peer_key, sock)
            sock.settimeout(30.0)
            
            while self.running:
                try:
                    chunk = sock.recv(8192)
                    if not chunk:
                        end_reason = "closed by peer"
                        break
                    buffer += chunk
                    try:
                        messages, buffer = P2PMessage.unpack_all(buffer)
                    except OversizedMessage as e:
                        end_reason = f"protocol violation: {e}"
                        self._misbehaving(peer_key, 100, str(e))
                        break
                    self.peer_manager.set_conn_info(peer_key, last_recv=time.time())
                    for msg_type, payload in messages:
                        log.debug(f"[P2P] <- {self._msg_name(msg_type)} ({len(payload)} bytes) from {peer_key}")
                        self._track_recv(peer_key, msg_type, payload)
                        if not self.ratelimit.allow(peer_key, "msg"):
                            end_reason = "message flood"
                            self._misbehaving(peer_key, 100, "message flood")
                            raise ConnectionAbortedError(end_reason)
                        self.message_handler.handle_message(msg_type, payload, peer_key)
                except socket.timeout:
                    info = self.peer_manager.get_conn_info(peer_key)
                    if (not info.get("got_version") and not info.get("served_sync")
                            and time.time() - info.get("connected_at", time.time()) > HANDSHAKE_TIMEOUT):
                        end_reason = f"no VERSION within {HANDSHAKE_TIMEOUT}s"
                        break
                    try:
                        self._send(peer_key, sock, MessageFactory.ping_message(
                            self.blockchain.get_height() if self._peer_is_v2(peer_key) else None), MSG_PING)
                    except Exception as e:
                        end_reason = f"could not send keep-alive ping: {e!r}"
                        break
                except ConnectionAbortedError:
                    break
                except Exception as e:
                    if not self.running:        # the node is shutting down and closed this socket itself
                        break
                    end_reason = f"receive error: {e!r}"
                    log.warning(f"[P2P] Error receiving from {peer_key}: {e!r}", exc_info=True)
                    break
        except Exception as e:
            end_reason = f"handler error: {e!r}"
            log.warning(f"[P2P] Error handling peer {peer_key}: {e!r}", exc_info=True)
        finally:
            log.info(f"[P2P] Peer connection closed: {peer_key} ({direction}) - {end_reason}")
            self._fold_sync_traffic(peer_key, peer_ip)
            try:
                self.peer_manager.remember_identity_score(peer_key)
            except Exception:
                pass
            self.connman.release_outbound(peer_key)
            self.relay.drop_peer(peer_key)
            self.orphans.drop_peer(peer_key)
            self.ratelimit.forget(peer_key)
            self.peer_manager.mark_disconnected(peer_ip, peer_port)
            try:
                sock.close()
            except:
                pass

    def connect_to_peer(self, ip: str, port: int):
        peer_key = f"{ip}:{port}"
        manual = peer_key in self.peer_manager.added_nodes
        if self.peer_manager.is_banned(ip):
            log.info(f"Not connecting to {peer_key}: address is banned")
            return False
        # Refuses when already connected, or when another thread is dialing this very peer right now
        if not self.peer_manager.begin_dial(peer_key):
            return False
        
        sock = None
        claimed = False
        try:
            # Never two routable outbound peers of one network group (/16) -- addnode peers excepted
            claimed = self.connman.claim_outbound(ip, peer_key, manual)
            if not claimed:
                log.debug(f"Not connecting to {peer_key}: its network group already has an outbound peer")
                return False
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(PEER_CONNECTION_TIMEOUT)
            sock.connect((ip, port))
            sock.settimeout(30.0)
            
            self.peer_manager.mark_connected(ip, port)
            self.peer_manager.store_connection_socket(peer_key, sock)
            
            self.peer_manager.set_conn_info(peer_key, inbound=False,
                                            conn_type="manual" if manual else "outbound-full-relay")
            self._send(peer_key, sock, self._version_message(ip, port), MSG_VERSION)
            self._send_identity(peer_key, sock)
            
            threading.Thread(
                target=self._handle_peer_connection,
                args=(sock, ip, port, False),
                daemon=True
            ).start()
            
            log.info(f"Connected to peer {peer_key}")
            return True
        except Exception as e:
            self.connman.release_outbound(peer_key)
            self.peer_manager.mark_failed(ip, port)
            self.peer_manager.mark_disconnected(ip, port)  # undo a half-made connection (also closes the socket)
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            log.warning(f"Failed to connect to {peer_key}: {e!r}")
            return False
        finally:
            self.peer_manager.end_dial(peer_key)

    def _bootstrap_peers(self):
        """On every start: saved peers first, the DNS seed only if nobody saved can be reached."""
        self.connman.bootstrap()

    def _query_dns_seed(self):
        """Ask the DNS seed for A records and save them as known peers. Returns the list of IPs."""
        return self.connman.query_dns_seed()

    def _connect_to_peers(self) -> int:
        """One reconnect round (see ConnectionManager.connect_round). Returns how many connections were made."""
        return self.connman.connect_round()

    def _maintain_peer_connections(self):
        self.connman.maintain_loop()

    def _peer_discovery_loop(self):
        while self.running:
            try:
                now = time.time()
                if now - self.last_peer_discovery > PEER_DISCOVERY_INTERVAL:
                    for peer_key in self.peer_manager.get_connected_peers():
                        if self.peer_manager.get_conn_info(peer_key).get("served_sync"):
                            continue
                        self._send_to(peer_key, MessageFactory.getaddr_message(), MSG_GETADDR)
                    self.last_peer_discovery = now
                time.sleep(60)
            except Exception as e:
                log.exception(f"Peer discovery error: {e}")
                time.sleep(60)

    def _keepalive_loop(self):
        """A PING to every peer every PING_INTERVAL: keeps the link alive, measures the round trip, and
        (P2P v2 peers) tells each side the other's current height, so a node that is behind notices."""
        time.sleep(5)
        while self.running:
            try:
                now = time.time()
                for peer_key in self.peer_manager.get_connected_peers():
                    info = self.peer_manager.get_conn_info(peer_key)
                    if info.get("served_sync") or not info.get("got_version"):
                        continue
                    if now - info.get("last_ping", 0) < PING_INTERVAL:
                        continue
                    self.peer_manager.set_conn_info(peer_key, last_ping=now)
                    self._send_to(peer_key, MessageFactory.ping_message(
                        self.blockchain.get_height() if self._peer_is_v2(peer_key) else None), MSG_PING)
                time.sleep(10)
            except Exception as e:
                log.exception(f"Keep-alive error: {e}")
                time.sleep(30)

    def _find_best_peer(self, quiet: bool = False) -> Optional[Dict[str, Any]]:
        """
        The connected peer with the highest chain -- whoever opened the connection. Blocks are
        always requested over that same connection (see _sync_blocks), so it does not matter which
        side dialed. Between two peers at the same height an outbound one wins.
        """
        best_peer = None
        best_rank = (0, False)

        for peer_key in self.peer_manager.get_connected_peers():
            if peer_key in self.peer_manager.peers:
                peer_data = self.peer_manager.peers[peer_key]
                height = peer_data.get('height', 0)
                svc = self._peer_services(peer_key)
                if svc and not (svc & SERVICE_NETWORK):
                    continue        # a pruned (NETWORK_LIMITED) peer cannot serve the old blocks we need
                info = self.peer_manager.get_conn_info(peer_key)
                inbound = bool(info.get("inbound"))
                rank = (height, not inbound)
                if height > 0 and rank > best_rank:
                    best_rank = rank
                    best_peer = {
                        'peer_key': peer_key,
                        'ip': peer_data['ip'],
                        'port': peer_data['port'],
                        'height': height,
                        'inbound': inbound,
                    }

        if best_peer and not quiet:
            log.debug(f"[SYNC] Best peer: {best_peer['peer_key']} with height {best_peer['height']} "
                      f"({'inbound' if best_peer['inbound'] else 'outbound'})")
        return best_peer
    
    def _sync_with_peers(self):
        time.sleep(10)
        log.info("[SYNC] Sync loop started")
        
        while self.running:
            try:
                if self.sync_in_progress:
                    time.sleep(5)
                    continue
                
                best_peer = self._find_best_peer()
                if not best_peer:
                    self._set_phase("idle: no connected peer with a known height")
                    log.debug(f"[SYNC] No usable peer (connected={self.peer_manager.get_connected_count()})")
                    self._sync_wakeup.wait(5)
                    self._sync_wakeup.clear()
                    continue

                my_height = self.blockchain.get_height()
                remote_height = best_peer.get('height', 0)

                log.debug(f"[SYNC] my_height={my_height}, remote_height={remote_height}")

                if remote_height <= my_height:
                    self._set_phase("idle: up to date with best peer")
                    self._sync_wakeup.wait(10)
                    self._sync_wakeup.clear()
                    continue

                log.info(f"[SYNC] >>> STARTING SYNC from height {my_height} to {remote_height} "
                         f"(peer {best_peer['peer_key']}, "
                         f"{'inbound' if best_peer.get('inbound') else 'outbound'}) <<<")
                self.sync_in_progress = True
                round_start = time.time()
                result = "error"
                
                try:
                    result = self._sync_blocks(best_peer, my_height, remote_height)
                finally:
                    self.sync_in_progress = False
                    self._set_phase(f"idle: last sync round ended ({result})")
                    log.info(f"[SYNC] Round finished: result={result}, {time.time() - round_start:.1f}s, "
                             f"height {my_height} -> {self.blockchain.get_height()} (target {remote_height})")
                
                if result == "stalled":
                    log.error("[SYNC] Round aborted because no progress could be made; "
                              "waiting 60s before trying again")
                    time.sleep(60)
                else:
                    time.sleep(5)
            except Exception as e:
                log.exception(f"[SYNC] Unexpected error in sync loop: {e}")
                time.sleep(5)
    
    def _sync_blocks(self, peer: Dict[str, Any], start_height: int, target_height: int) -> str:
        """
        Fetch blocks from a peer over the connection we already have with it -- inbound or outbound,
        the same socket and port. NO new connection is ever opened for syncing.

        GETBLOCKS goes out on that connection; the peer answers with up to SYNC_BATCH blocks on the
        same socket, and the normal receive loop feeds them to _handle_block (which validates and adds
        them). This thread only asks and watches the chain height.
        Returns "complete", "stalled" or "stopped".
        """
        peer_key = peer['peer_key']
        failed_rounds = 0
        log.info(f"[SYNC] Fetching blocks {start_height + 1}..{target_height} over the connection of {peer_key}")

        while self.running:
            cur = self.blockchain.get_height()
            if cur >= target_height:
                log.info("[SYNC] ========== SYNC COMPLETED ==========")
                log.info(f"[SYNC] Final height: {cur}")
                return "complete"
            if peer_key not in self.peer_manager.get_connected_peers():
                log.warning(f"[SYNC] {peer_key} disconnected during sync at height {cur}")
                return "stalled"

            self._set_phase(f"asking {peer_key} for blocks from height {cur + 1}")
            if not self._send_to(peer_key, MessageFactory.getblocks_message(cur + 1), MSG_GETBLOCKS):
                log.warning(f"[SYNC] Could not send GETBLOCKS to {peer_key}")
                return "stalled"

            # The peer sends a burst of blocks. Wait while the height moves; ask again once the burst
            # is over (quiet for BURST_QUIET s), or give up on this request after IDLE_LIMIT s of nothing.
            BURST_QUIET, IDLE_LIMIT = 10.0, 60.0
            last_h = cur
            last_progress = time.time()
            while self.running:
                time.sleep(0.5)
                h = self.blockchain.get_height()
                if h >= target_height or h - cur >= SYNC_BATCH:
                    break       # done, or the whole batch has arrived: ask for the next one at once
                if h != last_h:
                    last_h, last_progress = h, time.time()
                    self._set_phase(f"receiving blocks over connection, height {h}/{target_height}")
                quiet = time.time() - last_progress
                if peer_key not in self.peer_manager.get_connected_peers():
                    break
                if (h > cur and quiet > BURST_QUIET) or quiet > IDLE_LIMIT:
                    break

            if last_h > cur:
                failed_rounds = 0
            else:
                failed_rounds += 1
                log.warning(f"[SYNC] No blocks from {peer_key} after GETBLOCKS {cur + 1} "
                            f"({failed_rounds}/{MAX_FAILED_CHUNKS})")
                if failed_rounds >= MAX_FAILED_CHUNKS:
                    return "stalled"
                time.sleep(min(30, 2 ** failed_rounds))

        log.info("[SYNC] Sync interrupted: node is stopping")
        return "stopped"

    def _sync_watchdog(self):
        """
        Heartbeat + stall detector. Every 30s writes one status line to the log.
        If we are behind the best peer and our height has not moved for 90s it
        logs an error plus a dump of every thread's stack (shows deadlocks/hangs).
        """
        from ..node.logger import dump_all_threads  # lazy: avoids a circular import
        time.sleep(15)
        last_height = self.blockchain.get_height()
        last_change = time.time()
        last_dump = 0.0
        while self.running:
            try:
                time.sleep(30)
                now = time.time()
                height = self.blockchain.get_height()
                if height != last_height:
                    last_height, last_change = height, now
                best = self._find_best_peer(quiet=True)
                remote = best['height'] if best else 0
                log.info(f"[HEARTBEAT] height={height} best_peer_height={remote} "
                         f"connected={self.peer_manager.get_connected_count()} "
                         f"sync_in_progress={self.sync_in_progress} "
                         f"phase='{self._sync_phase}' ({now - self._sync_phase_since:.0f}s)")
                if remote > height and now - last_change >= 90 and now - last_dump >= 300:
                    log.error(f"[SYNC STALL] height {height} unchanged for {now - last_change:.0f}s while best "
                              f"peer is at {remote}. sync_in_progress={self.sync_in_progress}, "
                              f"phase='{self._sync_phase}' for {now - self._sync_phase_since:.0f}s")
                    dump_all_threads(log, "sync stall")
                    last_dump = now
            except Exception as e:
                log.exception(f"Sync watchdog error: {e}")
    
    # ======================== Message Handlers ========================
    
    def _handle_version(self, msg_type: int, payload: bytes, peer_key: str):
        data = MessageFactory.parse_version(payload)
        ip, port_str = peer_key.split(':')
        port = int(port_str)
        remote_height = data.get('height', 0)

        # Self-connection check: if the peer's nonce matches the one we
        # generate for our own VERSION messages, we connected to
        # ourselves (loopback, NAT hairpinning, or a seed listing our own
        # address). Drop it rather than treating ourselves as a peer.
        remote_nonce = data.get('nonce')
        if remote_nonce is not None and remote_nonce == self._nonce:
            log.info(f"[P2P] Detected self-connection to {peer_key} (matching nonce); disconnecting")
            self.peer_manager.disconnect_peer(peer_key)
            return

        if self.peer_manager.get_conn_info(peer_key).get("got_version"):
            self._misbehaving(peer_key, 1, "duplicate VERSION")
            return

        services = int(data.get('services', 0) or 0)
        user_agent = data.get('user_agent', '')
        log.info(f"[P2P] VERSION from {peer_key}: height={remote_height}, "
                 f"user_agent={user_agent!r}, services=0x{services:x}, protocol={data.get('version')}")
        self.peer_manager.set_conn_info(
            peer_key, version=data.get('version', 0), services=services,
            user_agent=user_agent, height=remote_height, got_version=True,
        )
        
        if self.peer_manager.get_conn_info(peer_key).get("inbound"):
            # `port` is the other side's random source port, not an address anyone can dial. Save the
            # port it LISTENS on (announced in VERSION) as the known peer instead.
            listen_port = (data.get('addr_from') or {}).get('port') or None
            real_key = self.peer_manager.register_inbound(ip, port, listen_port, remote_height)
            if real_key:
                # remembered for the sync code: this is where the blocks of this peer can be fetched
                self.peer_manager.set_conn_info(peer_key, listen_port=int(listen_port))
                log.debug(f"[P2P] Inbound {peer_key} listens on {real_key}; saved as a known peer")
        else:
            self.peer_manager.add_peer(ip, port)
            self.peer_manager.update_peer_height(ip, remote_height, port)

        # A peer (whoever connected to whom) that is ahead of us: start syncing now.
        if remote_height > self.blockchain.get_height():
            log.info(f"[SYNC] {peer_key} ({'inbound' if self.peer_manager.get_conn_info(peer_key).get('inbound') else 'outbound'}) "
                     f"is at height {remote_height}, we are at {self.blockchain.get_height()}")
            self._sync_wakeup.set()
        self._try_bind_identity(peer_key)

        sock = self.peer_manager.get_connection_socket(peer_key)
        if sock:
            try:
                self._send(peer_key, sock, MessageFactory.verack_message(), MSG_VERACK)
                log.debug(f"[P2P] Sent VERACK to {peer_key}")
            except Exception as e:
                log.warning(f"[P2P] Could not send VERACK to {peer_key}: {e!r}")
            # A node with a small address book asks every new outbound peer for addresses at once,
            # instead of waiting for the periodic round (this is how a fresh node fills its addrman).
            if (not self.peer_manager.get_conn_info(peer_key).get("inbound")
                    and self.peer_manager.get_peer_count() < 1000):
                self._send_to(peer_key, MessageFactory.getaddr_message(), MSG_GETADDR)
    
    # ---- node identity ---------------------------------------------------------------------------

    def _send_identity(self, peer_key: str, sock: socket.socket):
        try:
            self._send(peer_key, sock, MessageFactory.identity_message(self.peer_manager.identity.local_id),
                       MSG_IDENTITY)
        except Exception as e:
            log.debug(f"[P2P] Could not send IDENTITY to {peer_key}: {e!r}")

    def _handle_identity(self, msg_type: int, payload: bytes, peer_key: str):
        pm = self.peer_manager
        if pm.get_conn_info(peer_key).get("node_id"):
            self._misbehaving(peer_key, 1, "duplicate IDENTITY")
            return
        if len(payload) != NODE_ID_LEN:
            self._misbehaving(peer_key, 20, f"IDENTITY of {len(payload)} bytes")
            return
        if payload == pm.identity.local_id:
            log.info(f"[P2P] {peer_key} has our own node id (connected to ourselves); disconnecting")
            pm.disconnect_peer(peer_key)
            return
        node_id = payload.hex()
        if pm.identity.is_banned(node_id):
            log.info(f"[P2P] Refusing {peer_key}: its node id {node_id[:16]} is banned")
            pm.disconnect_peer(peer_key)
            return
        # The same node twice: either the old link of a node whose address changed (dead, replace it)
        # or two live links between the same two nodes (keep one). Decided in a helper thread, because
        # the old link has to be probed.
        for other in pm.get_connected_peers():
            if other != peer_key and pm.get_conn_info(other).get("node_id") == node_id:
                threading.Thread(target=self._resolve_duplicate, args=(peer_key, other, node_id),
                                 daemon=True, name="dup-identity").start()
                return
        pm.set_conn_info(peer_key, node_id=node_id)
        self._try_bind_identity(peer_key)

    def _resolve_duplicate(self, new_key: str, old_key: str, node_id: str):
        pm = self.peer_manager
        probe_at = time.time()
        self._send_to(old_key, MessageFactory.ping_message(
            self.blockchain.get_height() if self._peer_is_v2(old_key) else None), MSG_PING)
        alive = False
        deadline = probe_at + DUPLICATE_PROBE_SECONDS
        while self.running and time.time() < deadline:
            if old_key not in pm.get_connected_peers():
                break
            if pm.get_conn_info(old_key).get("last_recv", 0) >= probe_at:
                alive = True
                break
            time.sleep(0.2)
        if new_key not in pm.get_connected_peers():
            return
        if alive:
            # two live links with one node: both sides must keep the SAME one. Keep the link dialed by the
            # node with the smaller id (same dialer twice: keep the old one).
            local = pm.identity.local_id.hex()
            def dialer(k):
                return node_id if pm.get_conn_info(k).get("inbound") else local
            keep_new = dialer(new_key) != dialer(old_key) and dialer(new_key) < dialer(old_key)
            loser = old_key if keep_new else new_key
            log.info(f"[P2P] Node {node_id[:16]} has two live links ({old_key}, {new_key}); closing {loser}")
        else:
            loser, keep_new = old_key, True
            log.info(f"[P2P] Node {node_id[:16]} reconnected as {new_key}; its old link {old_key} is dead, closing it")
        pm.disconnect_peer(loser)
        if keep_new:
            pm.set_conn_info(new_key, node_id=node_id)
            self._try_bind_identity(new_key)

    def _try_bind_identity(self, peer_key: str):
        """
        Once BOTH the node id and the VERSION of a connection are known (they arrive in either order):
        connect the node id to this address. A node that comes back from a new address keeps its
        reliability score, its misbehaviour score, and its ban.
        """
        pm = self.peer_manager
        info = pm.get_conn_info(peer_key)
        node_id = info.get("node_id")
        if not node_id or not info.get("got_version") or info.get("identity_bound"):
            return
        pm.set_conn_info(peer_key, identity_bound=True)
        ip = peer_key.rsplit(":", 1)[0]
        if info.get("inbound"):
            lp = info.get("listen_port")
            dial_key = f"{ip}:{lp}" if lp else None
        else:
            dial_key, lp = peer_key, int(peer_key.rsplit(":", 1)[1])
        prev = pm.identity.touch(node_id, ip, lp, info.get("height", 0), info.get("user_agent", ""))
        pm.set_conn_info(peer_key, dial_key=dial_key)
        if prev and prev.get("last_ip") and prev["last_ip"] != ip:
            log.info(f"[P2P] Node {node_id[:16]} moved: {prev['last_ip']}:{prev.get('dial_port')} -> "
                     f"{dial_key or ip}. Its score and history stay with it.")
        pm.bind_identity(node_id, dial_key, prev)
        carried = int(pm.identity.misbehavior(node_id))
        if carried > 0:
            pm.banman.set_score(peer_key, carried)
            log.info(f"[P2P] Node {node_id[:16]} comes with ban score {carried}/{BAN_THRESHOLD}")

    def _handle_verack(self, msg_type: int, payload: bytes, peer_key: str):
        log.debug(f"[P2P] VERACK from {peer_key}")
    
    def _handle_getblocks(self, msg_type: int, payload: bytes, peer_key: str):
        if len(payload) < 4:
            return
        start_height = struct.unpack_from("<I", payload, 0)[0]
        ip = peer_key.rsplit(":", 1)[0]
        # Older nodes ask for every chunk on a NEW connection, so the limit is per IP, not per connection
        if not self.ratelimit.allow(ip, "getblocks"):
            log.warning(f"[P2P] GETBLOCKS from {peer_key} ignored: {ip} is asking too often")
            return
        log.info(f"[P2P] GETBLOCKS from {peer_key} for start_height={start_height}")
        
        blocks = self.blockchain.get_blocks_from_height(start_height, SYNC_BATCH)
        sock = self.peer_manager.get_connection_socket(peer_key)
        if sock:
            # `served_sync` marks the short-lived connection an OLD node opens just to fetch blocks (it
            # never sends VERSION). A real peer asking over its normal connection must stay a normal peer.
            if not self.peer_manager.get_conn_info(peer_key).get("got_version"):
                self.peer_manager.set_conn_info(peer_key, served_sync=True)
            for block in blocks:
                try:
                    self._send(peer_key, sock, MessageFactory.block_message(block.serialize()), MSG_BLOCK)
                except Exception as e:
                    log.warning(f"[P2P] Sending blocks to {peer_key} failed: {e!r}")
                    break
            log.info(f"[P2P] Sent {len(blocks)} blocks to {peer_key} (from height {start_height})")
    
    def _handle_block(self, msg_type: int, payload: bytes, peer_key: str):
        try:
            block, _ = parse_block_from_bytes(payload, 0)
            if self.blockchain.add_block(block, self.mempool):
                log.info(f"[P2P] Block {block.hash()} from {peer_key} added, height={self.blockchain.get_height()}")
                self._update_peer_height(peer_key, self.blockchain.get_height())   # it has at least this block
                self._orphans_after_block(block)
            else:
                log.debug(f"[P2P] Block {block.hash()} from {peer_key} not added: {self.blockchain.last_reject_reason}")
        except Exception as e:
            log.exception(f"[P2P] Block error from {peer_key}: {e}")
    
    def _handle_tx(self, msg_type: int, payload: bytes, peer_key: str):
        try:
            tx, _ = parse_tx_from_bytes(payload, 0)
        except Exception as e:
            log.warning(f"[P2P] Unparsable TX ({len(payload)} bytes) from {peer_key}: {e!r}")
            self._misbehaving(peer_key, 10, "unparsable transaction")
            return
        try:
            txid = tx.txid()
            self.relay.received(txid)
            self.relay.mark_known(peer_key, txid)       # the sender has it: never announce it back
            self.relay.counters["tx_received"] += 1
            if self.mempool.has_transaction(txid):
                return
            if txid in self.orphans:
                return
            success, error = self._accept_transaction(tx)
            if success:
                self.relay.counters["tx_added"] += 1
                log.info(f"[P2P] TX added: {txid}")
                self._announce_transaction(tx, exclude=peer_key, forwarded=True)   # step 4: pass it on
                self._process_orphans(txid, exclude=peer_key)                       # its children may be waiting
            elif self._is_orphan_reason(tx, error):
                self._hold_orphan(tx, peer_key)
            else:
                self.relay.reject(txid)
                log.info(f"[P2P] TX {txid} rejected: {error}")
        except Exception as e:
            log.exception(f"[P2P] TX error from {peer_key}: {e}")

    # ---- orphan transactions (a child that arrives before its parent) -----------------------------

    def _accept_transaction(self, tx: Transaction):
        latest = self.blockchain.get_latest_block()
        return self.mempool.add_transaction(
            tx, self.blockchain.utxo_set, self.blockchain.get_height(),
            current_block_time=int(latest.header.timestamp) if latest else None)

    def _is_orphan_reason(self, tx: Transaction, error: Optional[str]) -> bool:
        """True when `tx` was refused only because an input points at a transaction we do not have (yet): some
        parent is in neither the UTXO set nor the mempool and is not already confirmed (a confirmed parent whose
        output is gone means the output was SPENT: that is a double spend, not an orphan)."""
        if not error or not str(error).startswith("Missing UTXO"):
            return False
        for txin in tx.vin:
            if self.blockchain.utxo_set.get_utxo(txin.prev_txid, txin.vout):
                continue
            if self.mempool.has_transaction(txin.prev_txid):
                continue
            if self.blockchain.find_transaction(txin.prev_txid) is not None:
                return False
        return True

    def _hold_orphan(self, tx: Transaction, peer_key: str):
        """Keep the child and ask the peer that sent it for the parent(s) we are missing."""
        if not self.orphans.add(tx, peer_key):
            return
        log.info(f"[P2P] TX {tx.txid()} is an orphan (parent missing): kept, {len(self.orphans)} orphan(s) held")
        want = []
        for parent in self.orphans.missing_parents(tx):
            if self.mempool.has_transaction(parent):
                continue
            if self.blockchain.find_transaction(parent) is not None:
                continue
            if self.relay.want(parent):
                want.append(parent)
        if want:
            for parent in want:
                self.relay.requested(parent, peer_key)
            self._send_to(peer_key, MessageFactory.getdata_message([(INV_TX, h) for h in want[:GETDATA_BATCH]]),
                          MSG_GETDATA)

    def _process_orphans(self, parent_txid: str, exclude: Optional[str] = None):
        """`parent_txid` is now in the mempool: try the orphans that wait for it, and then theirs in turn."""
        self.orphans.expire()
        queue = [parent_txid]
        while queue:
            for orphan in self.orphans.children_of(queue.pop(0)):
                orphan_id = orphan.txid()
                if self.mempool.has_transaction(orphan_id):
                    self.orphans.remove(orphan_id)
                    continue
                success, error = self._accept_transaction(orphan)
                if success:
                    self.orphans.remove(orphan_id)
                    self.relay.counters["tx_added"] += 1
                    log.info(f"[P2P] Orphan TX {orphan_id} added after its parent arrived")
                    self._announce_transaction(orphan, exclude=exclude, forwarded=True)
                    queue.append(orphan_id)
                elif self._is_orphan_reason(orphan, error):
                    continue                      # still missing another parent: keep waiting
                else:
                    self.orphans.remove(orphan_id)
                    self.relay.reject(orphan_id)
                    log.info(f"[P2P] Orphan TX {orphan_id} dropped: {error}")

    def _orphans_after_block(self, block):
        """A block was connected: drop the orphans it confirms or conflicts with, retry the rest (a parent
        that is confirmed now is a parent that exists)."""
        if len(self.orphans) == 0:
            return
        self.orphans.erase_for_block(block.transactions)
        for txid in self.orphans.txids():
            orphan = self.orphans.get(txid)
            if orphan is None:
                continue
            success, error = self._accept_transaction(orphan)
            if success:
                self.orphans.remove(txid)
                log.info(f"[P2P] Orphan TX {txid} added after block {block.hash()}")
                self._announce_transaction(orphan, forwarded=True)
                self._process_orphans(txid)
            elif not self._is_orphan_reason(orphan, error):
                self.orphans.remove(txid)

    # ---- transaction relay: INV -> GETDATA -> TX ------------------------------------------------

    def _announce_transaction(self, tx: Transaction, exclude: Optional[str] = None, forwarded: bool = False):
        """
        Tell the peers about a transaction we have. P2P v2 peers get an INV (the txid) and ask for
        the transaction if they want it; older peers cannot, so they get the full TX as before.
        A peer that already knows the txid is skipped. `forwarded`: the transaction came from a peer
        (not from us) and is only passed on if this node's Relay TX service is on.
        """
        if forwarded and not (services_from_config(self.config) & SERVICE_RELAY_TX):
            return
        txid = tx.txid()
        raw = None
        for peer_key in self.peer_manager.get_connected_peers():
            if peer_key == exclude:
                continue
            info = self.peer_manager.get_conn_info(peer_key)
            if info.get("served_sync") or not info.get("got_version"):
                continue                                  # not a peer yet (or a block-download socket)
            if not self._peer_accepts(peer_key, SERVICE_RELAY_TX):
                log.debug(f"[P2P] Not relaying tx to {peer_key}: peer has Relay TX off")
                continue
            if self.relay.is_known(peer_key, txid):
                continue
            self.relay.mark_known(peer_key, txid)
            if self._peer_is_v2(peer_key):
                self._send_to(peer_key, MessageFactory.inv_message([(INV_TX, txid)]), MSG_INV)
            else:
                if raw is None:
                    raw = MessageFactory.tx_message(tx.serialize())
                self._send_to(peer_key, raw, MSG_TX)

    def _is_synced(self) -> bool:
        """Not downloading blocks and not behind the best peer we know."""
        if self.sync_in_progress:
            return False
        best = self._find_best_peer(quiet=True)
        return not best or best["height"] <= self.blockchain.get_height()

    def _handle_inv(self, msg_type: int, payload: bytes, peer_key: str):
        if not self.peer_manager.get_conn_info(peer_key).get("got_version"):
            self._misbehaving(peer_key, 10, "INV before VERSION")
            return
        try:
            items = MessageFactory.parse_inv(payload)
        except ValueError as e:
            self._misbehaving(peer_key, 20, f"malformed INV: {e}")
            return
        if not self.ratelimit.allow(peer_key, "inv", max(1, len(items))):
            self._misbehaving(peer_key, 10, "INV flood")
            return
        relay_on = bool(services_from_config(self.config) & SERVICE_RELAY_TX)
        synced = self._is_synced()        # while the chain is behind, transactions cannot be checked: skip them
        want_tx, want_blocks = [], []
        for kind, h in items:
            if kind == INV_TX:
                self.relay.mark_known(peer_key, h)
                self.relay.counters["inv_received"] += 1
                if not relay_on or not synced:
                    continue
                if self.mempool.has_transaction(h) or h in self.orphans or not self.relay.want(h):
                    continue
                want_tx.append(h)
            elif kind == INV_BLOCK and synced:
                if self.blockchain.get_block_by_hash(h) is None:
                    want_blocks.append(h)
        for i in range(0, len(want_tx), GETDATA_BATCH):
            batch = want_tx[i:i + GETDATA_BATCH]
            for h in batch:
                self.relay.requested(h, peer_key)
            self._send_to(peer_key, MessageFactory.getdata_message([(INV_TX, h) for h in batch]), MSG_GETDATA)
        if want_blocks:
            self._send_to(peer_key, MessageFactory.getdata_message([(INV_BLOCK, h) for h in want_blocks[:16]]),
                          MSG_GETDATA)
        if want_tx or want_blocks:
            log.debug(f"[P2P] INV from {peer_key}: {len(items)} item(s), asking for "
                      f"{len(want_tx)} tx and {len(want_blocks)} block(s)")

    def _handle_getdata(self, msg_type: int, payload: bytes, peer_key: str):
        if not self.peer_manager.get_conn_info(peer_key).get("got_version"):
            self._misbehaving(peer_key, 10, "GETDATA before VERSION")
            return
        try:
            items = MessageFactory.parse_inv(payload)
        except ValueError as e:
            self._misbehaving(peer_key, 20, f"malformed GETDATA: {e}")
            return
        if not self.ratelimit.allow(peer_key, "getdata", max(1, len(items))):
            log.warning(f"[P2P] GETDATA from {peer_key} ignored: asking for too much too fast")
            self._misbehaving(peer_key, 10, "GETDATA flood")
            return
        missing = []
        for kind, h in items:
            if kind == INV_TX:
                tx = self.mempool.get_transaction(h)
                if tx is None:
                    missing.append((kind, h))
                    continue
                self.relay.mark_known(peer_key, h)
                if not self._send_to(peer_key, MessageFactory.tx_message(tx.serialize()), MSG_TX):
                    return
            elif kind == INV_BLOCK:
                block = self.blockchain.get_block_by_hash(h)
                if block is None:
                    missing.append((kind, h))
                    continue
                if not self._send_to(peer_key, MessageFactory.block_message(block.serialize()), MSG_BLOCK):
                    return
        for i in range(0, len(missing), INV_BATCH):
            self._send_to(peer_key, MessageFactory.notfound_message(missing[i:i + INV_BATCH]), MSG_NOTFOUND)

    def _handle_notfound(self, msg_type: int, payload: bytes, peer_key: str):
        try:
            items = MessageFactory.parse_inv(payload)
        except ValueError as e:
            self._misbehaving(peer_key, 20, f"malformed NOTFOUND: {e}")
            return
        self.relay.not_found(peer_key, [h for kind, h in items if kind == INV_TX])

    def _handle_mempool(self, msg_type: int, payload: bytes, peer_key: str):
        """A peer asks for our mempool: answer with INV messages holding every txid (BIP35 style)."""
        if not (services_from_config(self.config) & SERVICE_MEMPOOL):
            return                                        # this node does not offer the service
        if not self.peer_manager.get_conn_info(peer_key).get("got_version"):
            self._misbehaving(peer_key, 10, "MEMPOOL before VERSION")
            return
        ip = peer_key.rsplit(":", 1)[0]
        if not self.ratelimit.allow(ip, "mempool"):
            log.info(f"[P2P] MEMPOOL from {peer_key} ignored: asked again too soon")
            return
        txids = [tx.txid() for tx in self.mempool.get_transactions()]
        for i in range(0, len(txids), INV_BATCH):
            batch = txids[i:i + INV_BATCH]
            for t in batch:
                self.relay.mark_known(peer_key, t)
            self._send_to(peer_key, MessageFactory.inv_message([(INV_TX, t) for t in batch]), MSG_INV)
        log.info(f"[P2P] MEMPOOL from {peer_key}: announced {len(txids)} transaction(s)")

    # ---- one-time mempool download after start-up --------------------------------------------

    def _mempool_peers(self) -> List[str]:
        """Connected peers that can answer a mempool request (P2P v2 + MEMPOOL service), best ping first."""
        out = []
        for k in self.peer_manager.get_connected_peers():
            info = self.peer_manager.get_conn_info(k)
            svc = int(info.get("services", 0) or 0)
            if (info.get("got_version") and not info.get("served_sync")
                    and has_service(svc, SERVICE_P2P_V2) and has_service(svc, SERVICE_MEMPOOL)):
                out.append(k)
        out.sort(key=lambda k: (self.peer_manager.get_ping(k) is None, self.peer_manager.get_ping(k) or 0))
        return out

    def request_mempool_from_peers(self) -> List[str]:
        """Ask up to MEMPOOL_SYNC_PEERS capable peers for their mempool. Returns the peers asked."""
        asked = []
        self.relay.clear_rejects()      # what was refused while the chain was behind may be fine now
        for k in self._mempool_peers()[:MEMPOOL_SYNC_PEERS]:
            if self._send_to(k, MessageFactory.mempool_message(), MSG_MEMPOOL):
                asked.append(k)
        return asked

    def _mempool_sync_loop(self):
        """
        Once, when the node is started: wait until headers and blocks are in sync with the peers, then
        ask them for their mempool lists (MEMPOOL -> INV), and fetch the transactions we do not have
        (GETDATA -> TX). After that nothing is requested again for the rest of the session: new
        transactions arrive by INV like any other.
        """
        stable = 0
        while self.running and not self._mempool_sync_done:
            time.sleep(self._mempool_poll)
            try:
                ready = (self.running and self.peer_manager.get_connected_count() > 0
                         and self.blockchain.get_height() >= 0 and self._is_synced()
                         and bool(self._mempool_peers()))
                stable = stable + 1 if ready else 0
                if stable >= self._mempool_stable_checks:
                    asked = self.request_mempool_from_peers()
                    if asked:
                        self._mempool_asked = asked
                        self._mempool_sync_done = True
                        log.info(f"[MEMPOOL] Chain is in sync (height {self.blockchain.get_height()}): "
                                 f"asked {len(asked)} peer(s) for their mempool: {asked}")
                    else:
                        stable = 0
            except Exception as e:
                log.exception(f"[MEMPOOL] sync loop error: {e}")

    def _handle_ping(self, msg_type: int, payload: bytes, peer_key: str):
        if self._peer_is_v2(peer_key):
            ts = MessageFactory.parse_ping(payload)
            h = MessageFactory.parse_ping_height(payload)
            if h is not None:
                self._update_peer_height(peer_key, h)
            if ts is not None:
                self._send_to(peer_key, MessageFactory.pong_message(ts, self.blockchain.get_height()), MSG_PONG)
                return
        # an older peer: echo the payload exactly as before
        self._send_to(peer_key, P2PMessage.pack(MSG_PONG, payload), MSG_PONG)

    def _update_peer_height(self, peer_key: str, height: int):
        """Record a peer's new height (only for a peer already known under this key)."""
        try:
            ip, port = peer_key.rsplit(":", 1)
            if peer_key in self.peer_manager.peers and int(height) >= 0:
                self.peer_manager.update_peer_height(ip, int(height), int(port))
                if int(height) > self.blockchain.get_height():
                    self._sync_wakeup.set()     # the peer is ahead (e.g. learned from a PING)
        except Exception:
            pass

    def _handle_pong(self, msg_type: int, payload: bytes, peer_key: str):
        sent_ts = MessageFactory.parse_ping(payload)
        if sent_ts:
            rtt = time.time() - sent_ts
            self.peer_manager.set_ping(peer_key, rtt)
            log.debug(f"[P2P] RTT to {peer_key}: {rtt*1000:.0f}ms")
        if self._peer_is_v2(peer_key):      # (an older peer echoes OUR ping: the height in it is ours)
            h = MessageFactory.parse_ping_height(payload)
            if h is not None:
                self._update_peer_height(peer_key, h)

    def _handle_getaddr(self, msg_type: int, payload: bytes, peer_key: str):
        # once per connection (a fresh connection per 10 minutes at most is the same budget)
        if not self.ratelimit.allow(peer_key, "getaddr"):
            self._misbehaving(peer_key, 5, "repeated GETADDR")
            return
        sample = self.peer_manager.get_addr_sample()
        if not sample:
            return
        if self._peer_is_v2(peer_key):
            entries = [{"ip": p["ip"], "port": p["port"], "time": p.get("last_seen", 0),
                        "services": p.get("services", 0)} for p in sample]
            ok = self._send_to(peer_key, MessageFactory.addr2_message(entries), MSG_ADDR2)
        else:
            ok = self._send_to(peer_key, MessageFactory.addr_message([(p["ip"], p["port"]) for p in sample]), MSG_ADDR)
        if ok:
            log.debug(f"[P2P] Sent {len(sample)} peer addresses to {peer_key}")

    def _handle_addr(self, msg_type: int, payload: bytes, peer_key: str):
        """Addresses without a timestamp (older nodes). Treated as 'seen a couple of hours ago'."""
        peers = MessageFactory.parse_addr(payload)[:250]
        src = peer_key.rsplit(":", 1)[0]
        now = int(time.time())
        added = sum(1 for ip, port in peers
                    if self.peer_manager.add_peer(ip, port, source=src, gossip=True, timestamp=now - 2 * 3600))
        if peers:
            log.debug(f"[P2P] Received {len(peers)} peer addresses from {peer_key} ({added} usable)")

    def _handle_addr2(self, msg_type: int, payload: bytes, peer_key: str):
        try:
            entries = MessageFactory.parse_addr2(payload)
        except ValueError as e:
            self._misbehaving(peer_key, 20, f"malformed ADDR2: {e}")
            return
        src = peer_key.rsplit(":", 1)[0]
        added = sum(1 for e in entries
                    if self.peer_manager.add_peer(e["ip"], e["port"], source=src, services=e["services"],
                                                  gossip=True, timestamp=e["time"]))
        if entries:
            log.debug(f"[P2P] Received {len(entries)} peer addresses from {peer_key} ({added} usable)")

    def broadcast_block(self, block: Block):
        block_msg = MessageFactory.block_message(block.serialize())
        for peer_key in self.peer_manager.get_connected_peers():
            if not self._peer_accepts(peer_key, SERVICE_RELAY_BLOCK):
                log.debug(f"[P2P] Not relaying block to {peer_key}: peer has Relay Block off")
                continue
            sock = self.peer_manager.get_connection_socket(peer_key)
            if sock:
                try:
                    self._send(peer_key, sock, block_msg, MSG_BLOCK)
                except Exception:
                    pass

    def broadcast_transaction(self, tx: Transaction):
        """A transaction of this node (wallet / RPC): announce it to every peer (INV, or TX for older peers)."""
        self._announce_transaction(tx)

