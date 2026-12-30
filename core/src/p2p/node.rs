// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Threads: one accept loop, one reader per connection (it owns that connection's [`Session`], so keep-alive and the handshake timeout run
//! there), one block-sync loop, one connection-maintenance loop (dials peers, asks the DNS seed when alone), one discovery loop (asks for
//! addresses, cleans the book), one mempool-sync loop and a flusher for the files.
//!
//! Locks: the chain (`NodeState`) is ONE mutex shared with the RPC server; everything else lives in the small mutexes of [`Inner`]. No code
//! holds the chain lock while it takes another lock, or while it writes to a socket.

use super::addrman::PeerRecord;
use super::book::PeerBook;
use super::messages::{self, Addr2Entry, InvItem};
use super::protocol::{
    msg_name, DIAL_PARALLELISM, DNS_RETRY_INTERVAL, GETDATA_BATCH, INV_BATCH, INV_BLOCK, INV_TX, MAX_DIAL_ATTEMPTS_PER_ROUND,
    MAX_INBOUND_PER_IP, MAX_PEER_CONNECTIONS, MEMPOOL_REQUEST_MIN_INTERVAL, MEMPOOL_SYNC_PEERS, MSG_ADDR, MSG_ADDR2, MSG_BLOCK,
    MSG_GETADDR, MSG_GETBLOCKS, MSG_GETDATA, MSG_INV, MSG_MEMPOOL, MSG_NOTFOUND, MSG_PING, MSG_TX, PEER_CONNECTION_TIMEOUT,
    PEER_DISCOVERY_INTERVAL, PEER_MAINTENANCE_INTERVAL, PEER_RECONNECT_INTERVAL, TARGET_PEER_CONNECTIONS, TX_REQUEST_TIMEOUT,
};
use super::registry::{Action, ConnId, Registry};
use super::relay::{OrphanPool, RelayState, Txid};
use super::session::{Direction, Out, Session, SessionConfig};
use super::util::{is_routable, key_ip, mono, netgroup, now, random_bytes, split_key, RateLimiter, Rng};
use crate::consensus::tx::{parse_tx, Transaction};
use crate::rpc::node_network as nn;
use crate::rpc::node_state::NodeState;
use crate::storage::metrics;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const SERVICE_NETWORK: u64 = 1;
pub const SERVICE_RELAY_TX: u64 = 1 << 2;
pub const SERVICE_RELAY_BLOCK: u64 = 1 << 3;
pub const SERVICE_MEMPOOL: u64 = 1 << 12;
pub const SERVICE_P2P_V2: u64 = 1 << 13;
/// Blocks a peer sends for one GETBLOCKS.
pub const SYNC_BATCH: usize = 50_000;
/// Blocks read from disk per step while answering GETBLOCKS; the chain lock is free between two steps.
const SERVE_CHUNK: usize = 500;
pub const MAX_FAILED_CHUNKS: u32 = 6;
/// A sync round that has at least this many blocks to fetch runs the storage layer in bulk mode (batched disk syncs).
pub const BULK_MIN_GAP: i64 = 64;
pub const DEFAULT_P2P_PORT: u16 = 10110;
pub const PROTECT_BY_PING: usize = 4;
pub const PROTECT_BY_AGE: usize = 4;
pub const DUPLICATE_PROBE_SECONDS: f64 = 6.0;

/// The settings the P2P node reads.
#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub p2p_port: u16,
    pub max_connections: usize,
    pub dns_seed_enabled: bool,
    pub dns_seed: String,
    pub services: u64,
    /// The `service_*` configuration keys that are switched off (for `getnetworkinfo`).
    pub services_off: Vec<String>,
    pub user_agent: String,
    pub data_dir: std::path::PathBuf,
    /// Accept inbound connections (a node with `max_connections` of 0 only dials out).
    pub listen: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn log(level: &str, msg: &str) {
    // never `println!`: it panics when the program has no console (a Windows GUI program)
    let _ = std::io::Write::write_fmt(&mut std::io::stdout(), format_args!("{} [{level}] {msg}\n", now() as i64));
}

fn h32(h: i64) -> i32 {
    i32::try_from(h).unwrap_or(i32::MAX)
}

struct Conn {
    id: ConnId,
    stream: Arc<Mutex<TcpStream>>,
    ctl: TcpStream,
}

/// The state shared by all the threads.
pub struct Inner {
    cfg: P2pConfig,
    pub chain: Arc<Mutex<NodeState>>,
    pub book: Mutex<PeerBook>,
    relay: Mutex<RelayState>,
    orphans: Mutex<OrphanPool>,
    limiter: Mutex<RateLimiter>,
    registry: Mutex<Registry>,
    conns: Mutex<BTreeMap<String, Conn>>,
    next_id: AtomicU64,
    running: AtomicBool,
    nonce: u64,
    node_id: [u8; 32],
    out_groups: Mutex<BTreeMap<String, String>>,
    wake: (Mutex<bool>, Condvar),
    sync_in_progress: AtomicBool,
    last_dns: Mutex<f64>,
    mempool_done: AtomicBool,
    mempool_asked: Mutex<BTreeMap<String, f64>>,
    phase: Mutex<(String, f64)>,
    rng: Mutex<Rng>,
}

/// The handle the program keeps.
#[derive(Clone)]
pub struct P2pNode {
    pub inner: Arc<Inner>,
}

impl P2pNode {
    #[must_use]
    pub fn new(cfg: P2pConfig, chain: Arc<Mutex<NodeState>>) -> Self {
        let book = PeerBook::open(Some(&cfg.data_dir), cfg.p2p_port);
        let node_id = book.identity.local_id;
        let mut nonce_bytes = [0_u8; 8];
        nonce_bytes.copy_from_slice(&random_bytes(8));
        let inner = Inner {
            registry: Mutex::new(Registry::new(node_id)),
            cfg,
            chain,
            book: Mutex::new(book),
            relay: Mutex::new(RelayState::new()),
            orphans: Mutex::new(OrphanPool::new()),
            limiter: Mutex::new(RateLimiter::new()),
            conns: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            running: AtomicBool::new(false),
            nonce: u64::from_le_bytes(nonce_bytes),
            node_id,
            out_groups: Mutex::new(BTreeMap::new()),
            wake: (Mutex::new(false), Condvar::new()),
            sync_in_progress: AtomicBool::new(false),
            last_dns: Mutex::new(0.0),
            mempool_done: AtomicBool::new(false),
            mempool_asked: Mutex::new(BTreeMap::new()),
            phase: Mutex::new(("starting".to_owned(), now())),
            rng: Mutex::new(Rng::new()),
        };
        Self { inner: Arc::new(inner) }
    }

    /// `start()`: the threads.
    pub fn start(&self) {
        let me = &self.inner;
        me.running.store(true, Ordering::SeqCst);
        let spawn = |name: &str, f: fn(&Arc<Inner>)| {
            let n = Arc::clone(me);
            let _ = std::thread::Builder::new().name(name.to_owned()).spawn(move || f(&n));
        };
        if me.cfg.listen {
            spawn("p2p-server", Inner::run_server);
        }
        spawn("p2p-bootstrap", Inner::bootstrap);
        spawn("p2p-sync", Inner::sync_loop);
        spawn("p2p-maintain", Inner::maintain_loop);
        spawn("p2p-discovery", Inner::discovery_loop);
        spawn("p2p-mempool-sync", Inner::mempool_sync_loop);
        spawn("p2p-flush", Inner::flush_loop);
        log("INFO", &format!("P2P node started on port {}", me.cfg.p2p_port));
    }

    /// `stop()`: close every socket and save the books.
    pub fn stop(&self) {
        let me = &self.inner;
        me.running.store(false, Ordering::SeqCst);
        me.wake_sync();
        let conns: Vec<TcpStream> = lock(&me.conns).values().filter_map(|c| c.ctl.try_clone().ok()).collect();
        for c in conns {
            let _ = c.shutdown(Shutdown::Both);
        }
        lock(&me.book).flush();
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    /// The connected peer keys.
    #[must_use]
    pub fn connected_keys(&self) -> Vec<String> {
        lock(&self.inner.book).connected.iter().cloned().collect()
    }

    /// `connect_to_peer(ip, port)`: dial now; whether the peer is connected when this returns.
    #[must_use]
    pub fn connect_peer(&self, ip: &str, port: u16) -> bool {
        self.inner.connect_to_peer(ip, port)
    }

    /// `disconnect_peer(key)`.
    pub fn disconnect_peer(&self, key: &str) {
        self.inner.close_conn(key);
    }

    #[must_use]
    pub fn sync_in_progress(&self) -> bool {
        self.inner.sync_in_progress.load(Ordering::SeqCst)
    }

    /// This is what `getblockchaininfo` reports as `headers` and what the progress of the synchronization is measured against.
    #[must_use]
    pub fn best_remote_height(&self) -> i64 {
        let b = lock(&self.inner.book);
        b.connected.iter().filter_map(|k| b.peers.get(k)).map(|r| r.height).max().unwrap_or(0).max(0)
    }

    /// Announce a transaction that was accepted locally (`send_raw_transaction` of the RPC).
    pub fn announce_transaction(&self, tx: &Transaction) {
        self.inner.announce_transaction(tx, None, false);
    }

    /// Announce a block that was accepted locally (`submit_block` of the RPC): INV to every peer that relays blocks.
    pub fn announce_block(&self, hash: [u8; 32]) {
        self.inner.announce_block(hash);
    }

    #[must_use]
    pub fn local_services(&self) -> u64 {
        self.inner.cfg.services
    }

    #[must_use]
    pub fn listen_port(&self) -> u16 {
        self.inner.cfg.p2p_port
    }

    /// Ask for the mempool of one peer now (used after startup and by tests).
    pub fn mempool_done(&self) -> bool {
        self.inner.mempool_done.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn mempool_asked_keys(&self) -> Vec<String> {
        lock(&self.inner.mempool_asked).keys().cloned().collect()
    }

    #[must_use]
    pub fn relay_counters(&self) -> Vec<(String, i64)> {
        let c = lock(&self.inner.relay).counters;
        vec![
            ("inv_received".to_owned(), i64::try_from(c.inv_received).unwrap_or(0)),
            ("requested".to_owned(), i64::try_from(c.requested).unwrap_or(0)),
            ("tx_received".to_owned(), i64::try_from(c.tx_received).unwrap_or(0)),
            ("tx_added".to_owned(), i64::try_from(c.tx_added).unwrap_or(0)),
        ]
    }

    #[must_use]
    pub fn inflight_for(&self, key: &str) -> Vec<String> {
        let _ = key;
        Vec::new()
    }

    /// The node id of this node (hex), for `getnetworkinfo`-style output.
    #[must_use]
    pub fn node_id_hex(&self) -> String {
        super::identity::hex(&self.inner.node_id)
    }
}

impl Inner {
    fn chain(&self) -> MutexGuard<'_, NodeState> {
        lock(&self.chain)
    }

    fn my_height(&self) -> i64 {
        self.chain().p2p_height()
    }

    fn running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn set_phase(&self, text: &str) {
        let mut p = lock(&self.phase);
        if p.0 != text {
            *p = (text.to_owned(), now());
        }
    }

    pub fn wake_sync(&self) {
        let (m, cv) = &self.wake;
        *lock(m) = true;
        cv.notify_all();
    }

    fn wait_wake(&self, secs: f64) {
        let (m, cv) = &self.wake;
        let mut g = lock(m);
        if !*g {
            g = cv
                .wait_timeout(g, Duration::from_secs_f64(secs))
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
        }
        *g = false;
    }

    fn sleep(&self, secs: f64) {
        let end = Instant::now() + Duration::from_secs_f64(secs);
        while self.running() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    // ------------------------------------------------------------------------------------------------------ sending

    fn send_raw(&self, key: &str, bytes: &[u8], msg_type: u8) -> bool {
        let stream = lock(&self.conns).get(key).map(|c| Arc::clone(&c.stream));
        let Some(stream) = stream else { return false };
        let ok = lock(&stream).write_all(bytes).is_ok();
        if ok {
            let mut b = lock(&self.book);
            b.record_bytes_sent(key, msg_name(msg_type).unwrap_or("unknown"), bytes.len());
            b.info_mut(key).last_send = now();
        }
        ok
    }

    fn close_conn(&self, key: &str) {
        let ctl = lock(&self.conns).get(key).and_then(|c| c.ctl.try_clone().ok());
        if let Some(s) = ctl {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    fn conn_by_id(&self, id: ConnId) -> Option<String> {
        lock(&self.conns).iter().find(|(_, c)| c.id == id).map(|(k, _)| k.clone())
    }

    fn peer_accepts(&self, key: &str, bit: u64) -> bool {
        let raw = lock(&self.book).get_conn_info(key).services;
        raw == 0 || raw & bit != 0
    }

    fn peer_is_v2(&self, key: &str) -> bool {
        lock(&self.book).get_conn_info(key).services & SERVICE_P2P_V2 != 0
    }

    // ------------------------------------------------------------------------------------------------ connections

    fn max_connections(&self) -> usize {
        self.cfg.max_connections.max(2)
    }

    fn target_outbound(&self) -> usize {
        (TARGET_PEER_CONNECTIONS as usize).min((self.max_connections() / 2).max(1))
    }

    fn max_inbound(&self) -> usize {
        self.max_connections().saturating_sub(self.target_outbound())
    }

    fn keys_where(&self, inbound: bool) -> Vec<String> {
        let b = lock(&self.book);
        b.connected.iter().filter(|k| b.get_conn_info(k).inbound == inbound).cloned().collect()
    }

    fn claim_outbound(&self, ip: &str, key: &str, manual: bool) -> bool {
        if manual || !is_routable(ip) {
            return true;
        }
        let g = netgroup(ip);
        let mut groups = lock(&self.out_groups);
        match groups.get(&g) {
            Some(holder) if holder != key => false,
            _ => {
                groups.insert(g, key.to_owned());
                true
            }
        }
    }

    fn release_outbound(&self, key: &str) {
        lock(&self.out_groups).retain(|_, k| k != key);
    }

    fn group_taken(&self, ip: &str) -> bool {
        is_routable(ip) && lock(&self.out_groups).contains_key(&netgroup(ip))
    }

    /// `select_inbound_to_evict`.
    fn select_inbound_to_evict(&self) -> Option<String> {
        struct Cand {
            key: String,
            group: String,
            ping: Option<f64>,
            since: f64,
        }
        let cands: Vec<Cand> = {
            let b = lock(&self.book);
            self.keys_where_locked(&b, true)
                .into_iter()
                .map(|k| Cand {
                    group: netgroup(key_ip(&k)),
                    ping: b.ping.get(&k).copied(),
                    since: b.get_conn_info(&k).connected_at,
                    key: k,
                })
                .collect()
        };
        if cands.is_empty() {
            return None;
        }
        let mut protected: BTreeSet<String> = BTreeSet::new();
        let mut by_ping: Vec<&Cand> = cands.iter().filter(|c| c.ping.is_some()).collect();
        by_ping.sort_by(|a, b| a.ping.partial_cmp(&b.ping).unwrap_or(std::cmp::Ordering::Equal));
        protected.extend(by_ping.iter().take(PROTECT_BY_PING).map(|c| c.key.clone()));
        let mut by_age: Vec<&Cand> = cands.iter().collect();
        by_age.sort_by(|a, b| a.since.partial_cmp(&b.since).unwrap_or(std::cmp::Ordering::Equal));
        protected.extend(by_age.iter().take(PROTECT_BY_AGE).map(|c| c.key.clone()));
        let rest: Vec<&Cand> = cands.iter().filter(|c| !protected.contains(&c.key)).collect();
        if rest.is_empty() {
            return None;
        }
        let mut groups: BTreeMap<&str, Vec<&Cand>> = BTreeMap::new();
        for c in &rest {
            groups.entry(c.group.as_str()).or_default().push(c);
        }
        let biggest = groups.values().max_by(|a, b| {
            let ka = (a.len(), a.iter().map(|c| c.since).fold(f64::MIN, f64::max));
            let kb = (b.len(), b.iter().map(|c| c.since).fold(f64::MIN, f64::max));
            ka.0.cmp(&kb.0).then(ka.1.partial_cmp(&kb.1).unwrap_or(std::cmp::Ordering::Equal))
        })?;
        biggest
            .iter()
            .max_by(|a, b| a.since.partial_cmp(&b.since).unwrap_or(std::cmp::Ordering::Equal))
            .map(|c| c.key.clone())
    }

    fn keys_where_locked(&self, b: &PeerBook, inbound: bool) -> Vec<String> {
        b.connected.iter().filter(|k| b.get_conn_info(k).inbound == inbound).cloned().collect()
    }

    /// `accept_inbound(ip)`.
    fn accept_inbound(&self, ip: &str) -> Result<(), String> {
        if lock(&self.book).banman.is_banned(ip) {
            return Err("address is banned".to_owned());
        }
        let inbound = self.keys_where(true);
        if inbound.iter().filter(|k| key_ip(k) == ip).count() >= MAX_INBOUND_PER_IP as usize {
            return Err(format!("already {MAX_INBOUND_PER_IP} inbound connections from this address"));
        }
        if inbound.len() >= self.max_inbound() {
            let Some(victim) = self.select_inbound_to_evict() else {
                return Err("inbound slots are full".to_owned());
            };
            log("INFO", &format!("[CONNMAN] inbound slots full ({}/{}): evicting {victim}", inbound.len(), self.max_inbound()));
            self.close_conn(&victim);
        }
        Ok(())
    }

    fn run_server(self: &Arc<Self>) {
        let listener = match TcpListener::bind(("0.0.0.0", self.cfg.p2p_port)) {
            Ok(l) => l,
            Err(e) => {
                log("ERROR", &format!("Failed to start P2P server on port {}: {e}", self.cfg.p2p_port));
                return;
            }
        };
        let _ = listener.set_nonblocking(true);
        while self.running() {
            match listener.accept() {
                Ok((stream, addr)) => {
                    let ip = addr.ip().to_string();
                    let port = addr.port();
                    if let Err(why) = self.accept_inbound(&ip) {
                        log("INFO", &format!("[P2P] Refused inbound connection from {ip}:{port}: {why}"));
                        continue;
                    }
                    let _ = stream.set_nonblocking(false);
                    let me = Arc::clone(self);
                    let _ = std::thread::Builder::new().name(format!("peer-in-{ip}:{port}")).spawn(move || me.run_connection(stream, ip, port, false));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => {
                    if self.running() {
                        log("ERROR", &format!("P2P server accept error: {e}"));
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
    }

    /// `connect_to_peer(ip, port)`.
    fn connect_to_peer(self: &Arc<Self>, ip: &str, port: u16) -> bool {
        let key = format!("{ip}:{port}");
        if lock(&self.book).banman.is_banned(ip) {
            return false;
        }
        let manual = lock(&self.book).added_nodes.contains(&key);
        if !self.claim_outbound(ip, &key, manual) {
            return false;
        }
        if !lock(&self.book).begin_dial(&key) {
            self.release_outbound(&key);
            return false;
        }
        let result = (|| -> Option<TcpStream> {
            let addr: SocketAddr = format!("{ip}:{port}").parse().ok().or_else(|| (ip, port).to_socket_addrs().ok()?.next())?;
            TcpStream::connect_timeout(&addr, Duration::from_secs(u64::from(PEER_CONNECTION_TIMEOUT))).ok()
        })();
        let ok = match result {
            Some(stream) => {
                let me = Arc::clone(self);
                let (ip2, key2) = (ip.to_owned(), key.clone());
                let spawned = std::thread::Builder::new().name(format!("peer-out-{key2}")).spawn(move || me.run_connection(stream, ip2, port, true));
                spawned.is_ok()
            }
            None => false,
        };
        if !ok {
            lock(&self.book).mark_failed(ip, port);
            self.release_outbound(&key);
        }
        lock(&self.book).end_dial(&key);
        if ok {
            // the connection thread registers itself; give it a moment so the caller sees "connected"
            for _ in 0..30 {
                if lock(&self.book).connected.contains(&key) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        ok
    }

    // ------------------------------------------------------------------------------------- one connection's thread

    fn session_config(&self) -> SessionConfig {
        let local = lock(&self.book).local_ip().to_owned();
        SessionConfig {
            nonce: self.nonce,
            node_id: self.node_id,
            services: self.cfg.services,
            user_agent: self.cfg.user_agent.clone(),
            listen_port: self.cfg.p2p_port,
            local_ip: messages::ip_to_16(&local),
        }
    }

    fn run_connection(self: &Arc<Self>, stream: TcpStream, ip: String, port: u16, outbound: bool) {
        let key = format!("{ip}:{port}");
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
        let (Ok(write_half), Ok(ctl)) = (stream.try_clone(), stream.try_clone()) else { return };
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let direction = if outbound { Direction::Outbound } else { Direction::Inbound };
        // register
        {
            let mut conns = lock(&self.conns);
            if conns.contains_key(&key) {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            conns.insert(key.clone(), Conn { id, stream: Arc::new(Mutex::new(write_half)), ctl });
        }
        lock(&self.registry).add_link(id, direction);
        {
            let mut b = lock(&self.book);
            b.mark_connected(&ip, port);
            let t = now();
            let info = b.info_mut(&key);
            info.inbound = !outbound;
            info.connected_at = t;
            info.last_recv = t;
            info.last_send = t;
            info.last_ping = t;
            info.conn_type = if outbound { "outbound-full-relay".to_owned() } else { "inbound".to_owned() };
        }
        log("INFO", &format!("[P2P] {} connection {key}", if outbound { "Outbound" } else { "Inbound" }));
        let mut session = Session::new(self.session_config(), direction, messages::ip_to_16(&ip), port, now(), mono());
        let mut close_reason: Option<String> = None;
        let height = h32(self.my_height());
        let outs = session.start(height, now());
        self.process_outs(&key, id, outbound, &mut session, outs, &mut close_reason);
        let mut reader = stream;
        let mut buf = vec![0_u8; 65_536];
        let mut last_data = Instant::now();
        while self.running() && close_reason.is_none() {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let outs = session.eof();
                    self.process_outs(&key, id, outbound, &mut session, outs, &mut close_reason);
                    close_reason.get_or_insert_with(|| "closed by peer".to_owned());
                }
                Ok(n) => {
                    last_data = Instant::now();
                    {
                        let mut b = lock(&self.book);
                        b.info_mut(&key).last_recv = now();
                    }
                    let (my_h, book_count) = (h32(self.my_height()), lock(&self.book).get_peer_count());
                    let ip_for_limit = ip.clone();
                    let me = Arc::clone(self);
                    let mut allow = move || lock(&me.limiter).allow(&ip_for_limit, "getblocks", 1.0);
                    let outs = session.receive(&buf[..n], my_h, book_count, now(), mono(), &mut allow);
                    {
                        let acts = lock(&self.registry).heard(id, now());
                        self.apply_actions(acts);
                    }
                    self.process_outs(&key, id, outbound, &mut session, outs, &mut close_reason);
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    let my_h = h32(self.my_height());
                    let acts = lock(&self.registry).tick(now());
                    self.apply_actions(acts);
                    let mut outs = session.keepalive(my_h, now());
                    if last_data.elapsed() >= Duration::from_secs(30) {
                        outs.extend(session.idle_timeout(my_h, now()));
                        last_data = Instant::now();
                    }
                    self.process_outs(&key, id, outbound, &mut session, outs, &mut close_reason);
                }
                Err(e) => {
                    close_reason = Some(format!("socket error: {e}"));
                }
            }
            if session.is_closed() && close_reason.is_none() {
                close_reason = Some("closed".to_owned());
            }
        }
        // ---- cleanup, whatever ended the connection
        let reason = close_reason.unwrap_or_else(|| "node stopping".to_owned());
        log("INFO", &format!("[P2P] Disconnected {key}: {reason}"));
        {
            let acts = lock(&self.registry).closed(id);
            self.apply_actions(acts);
        }
        self.release_outbound(&key);
        lock(&self.relay).drop_peer(&key);
        lock(&self.orphans).drop_peer(&key);
        lock(&self.limiter).forget(&key);
        {
            let mut b = lock(&self.book);
            b.remember_identity_score(&key);
            if outbound && session.info().got_version {
                // a good outbound peer stays in the book; a failed handshake is a failure
            } else if outbound {
                b.mark_failed(&ip, port);
            }
            b.ping.remove(&key);
            b.mark_disconnected(&ip, port);
        }
        lock(&self.conns).remove(&key);
        let _ = reader.shutdown(Shutdown::Both);
        self.wake_sync();
    }

    fn apply_actions(&self, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Probe { conn } => {
                    if let Some(k) = self.conn_by_id(conn) {
                        let h = if self.peer_is_v2(&k) { Some(h32(self.my_height())) } else { None };
                        let bytes = messages::ping_message(now(), h);
                        self.send_raw(&k, &bytes, MSG_PING);
                    }
                }
                Action::Close { conn, reason } => {
                    if let Some(k) = self.conn_by_id(conn) {
                        log("INFO", &format!("[P2P] closing {k}: {reason}"));
                        self.close_conn(&k);
                    }
                }
                Action::Bind { conn, node_id } => {
                    if let Some(k) = self.conn_by_id(conn) {
                        lock(&self.book).info_mut(&k).node_id = Some(super::identity::hex(&node_id));
                        self.try_bind_identity(&k);
                    }
                }
            }
        }
    }

    /// Carry out what the session reports.
    fn process_outs(self: &Arc<Self>, key: &str, id: ConnId, outbound: bool, session: &mut Session, outs: Vec<Out>, close: &mut Option<String>) {
        let ip = key_ip(key).to_owned();
        // blocks that arrive in one read are handed to the node together (their signatures are checked in parallel, `-par`)
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for out in outs {
            if !blocks.is_empty() && !matches!(&out, Out::Message { msg_type: MSG_BLOCK, .. }) {
                self.on_blocks(key, &mut blocks);
            }
            match out {
                Out::Send { msg_type, bytes } => {
                    if !self.send_raw(key, &bytes, msg_type) {
                        close.get_or_insert_with(|| "write failed".to_owned());
                    }
                }
                Out::Misbehave { score, reason } => {
                    log("WARNING", &format!("[P2P] Misbehaving {key}: +{score} ({reason})"));
                    self.node_misbehavior(key, f64::from(score), &reason);
                }
                Out::Ban => {
                    let closed = {
                        let mut b = lock(&self.book);
                        b.ban_address(&ip, None, "banned for misbehaviour", false).map(|(_, c)| c).unwrap_or_default()
                    };
                    for k in closed {
                        self.close_conn(&k);
                    }
                    close.get_or_insert_with(|| "banned".to_owned());
                }
                Out::Close { reason } => {
                    close.get_or_insert(reason);
                }
                Out::PeerVersion => self.on_version(key, outbound, session),
                Out::PeerHeight(h) => {
                    let known = {
                        let mut b = lock(&self.book);
                        let info = b.get_conn_info(key);
                        b.info_mut(key).height = i64::from(h);
                        match (&info.dial_key, split_key(key)) {
                            (Some(dk), _) => split_key(dk).map(|(i, p)| (i, p)),
                            (None, Some((i, p))) if !info.inbound => Some((i, p)),
                            _ => None,
                        }
                    };
                    if let Some((i, p)) = known {
                        lock(&self.book).update_peer_height(&i, i64::from(h), p);
                    }
                    if i64::from(h) > self.my_height() {
                        self.wake_sync();
                    }
                }
                Out::Rtt(r) => {
                    lock(&self.book).ping.insert(key.to_owned(), r);
                }
                Out::Identity(node_id) => {
                    let hexid = super::identity::hex(&node_id);
                    let banned = lock(&self.book).identity.is_banned(&hexid);
                    if banned {
                        log("INFO", &format!("[P2P] Refusing {key}: its node id {} is banned", &hexid[..16]));
                        close.get_or_insert_with(|| "node id is banned".to_owned());
                        continue;
                    }
                    let acts = lock(&self.registry).on_identity(id, node_id, false, now());
                    self.apply_actions(acts);
                }
                Out::SyncWanted => self.wake_sync(),
                Out::Message { msg_type, payload } => {
                    let name = msg_name(msg_type).unwrap_or("unknown");
                    lock(&self.book).record_bytes_recv(key, name, payload.len().saturating_add(9));
                    if msg_type == MSG_BLOCK {
                        blocks.push(payload);
                    } else {
                        self.handle_message(key, session, msg_type, &payload);
                    }
                }
            }
        }
        if !blocks.is_empty() {
            self.on_blocks(key, &mut blocks);
        }
    }

    fn on_version(&self, key: &str, outbound: bool, session: &Session) {
        let info = session.info();
        let height = i64::from(info.height.unwrap_or(0));
        let (ip, port) = split_key(key).unwrap_or_else(|| (key_ip(key).to_owned(), 0));
        {
            let mut b = lock(&self.book);
            let ci = b.info_mut(key);
            ci.version = info.version.unwrap_or(0);
            ci.services = info.services.unwrap_or(0);
            ci.user_agent = info.user_agent.clone().unwrap_or_default();
            ci.height = height;
            ci.got_version = true;
            if outbound {
                b.add_peer(&ip, i64::from(port), None, info.services.unwrap_or(0), false, None);
                b.update_peer_height(&ip, height, port);
            } else {
                let lp = info.listen_port.map(i64::from);
                if let Some(real) = b.register_inbound(&ip, port, lp, height) {
                    b.info_mut(key).listen_port = lp.and_then(|p| u16::try_from(p).ok());
                    let _ = real;
                }
            }
            if let Some(v) = info.version {
                let (i2, p2) = if outbound { (ip.clone(), port) } else { (ip.clone(), info.listen_port.unwrap_or(port)) };
                b.update_peer_version(&i2, v, p2);
            }
        }
        log(
            "INFO",
            &format!(
                "[P2P] VERSION from {key}: height={height}, user_agent={:?}, services=0x{:x}, protocol={}",
                info.user_agent.clone().unwrap_or_default(),
                info.services.unwrap_or(0),
                info.version.unwrap_or(0)
            ),
        );
        if height > self.my_height() {
            log("INFO", &format!("[SYNC] {key} is at height {height}, we are at {}", self.my_height()));
            self.wake_sync();
        }
        self.try_bind_identity(key);
    }

    fn try_bind_identity(&self, key: &str) {
        let mut b = lock(&self.book);
        let info = b.get_conn_info(key);
        let Some(node_id) = info.node_id.clone() else { return };
        if !info.got_version || info.identity_bound {
            return;
        }
        b.info_mut(key).identity_bound = true;
        let ip = key_ip(key).to_owned();
        let (dial_key, lp) = if info.inbound {
            match info.listen_port {
                Some(p) => (Some(format!("{ip}:{p}")), Some(p)),
                None => (None, None),
            }
        } else {
            let p = split_key(key).map(|(_, p)| p);
            (Some(key.to_owned()), p)
        };
        let prev = b.identity.touch(&node_id, &ip, lp, info.height, &info.user_agent);
        b.info_mut(key).dial_key = dial_key.clone();
        if let Some(p) = &prev {
            if p.last_ip.as_deref().is_some_and(|l| l != ip) {
                log("INFO", &format!("[P2P] Node {} moved: its score and history stay with it.", &node_id[..16.min(node_id.len())]));
            }
        }
        b.bind_identity(&node_id, dial_key.as_deref(), prev.as_ref());
        let carried = b.identity.misbehavior(&node_id) as u32;
        if carried > 0 {
            b.banman.set_score(key, carried);
        }
    }

    fn node_misbehavior(&self, key: &str, score: f64, reason: &str) {
        let ip = key_ip(key).to_owned();
        let to_close = {
            let mut b = lock(&self.book);
            let mut close = Vec::new();
            if b.banman.misbehaving(key, score as u32, reason) {
                close.push(key.to_owned());
            }
            if let Some(id) = b.get_conn_info(key).node_id {
                let total = b.identity.add_misbehavior(&id, score);
                if total >= f64::from(super::ban::BAN_THRESHOLD) {
                    b.identity.ban(&id, super::ban::DEFAULT_BAN_SECONDS, reason);
                    if let Ok((_, closed)) = b.ban_address(&ip, None, &format!("ban score {total:.0}: {reason}"), false) {
                        close.extend(closed);
                    }
                }
            } else if close.contains(&key.to_owned()) {
                if let Ok((_, closed)) = b.ban_address(&ip, None, reason, false) {
                    close.extend(closed);
                }
            }
            close
        };
        for k in to_close {
            self.close_conn(&k);
        }
    }
}

// ------------------------------------------------------------------------------------------------ message handlers

impl Inner {
    fn misbehaving(&self, key: &str, score: u32, reason: &str) {
        log("WARNING", &format!("[P2P] Misbehaving {key}: +{score} ({reason})"));
        self.node_misbehavior(key, f64::from(score), reason);
    }

    fn send_to(&self, key: &str, bytes: &[u8], msg_type: u8) -> bool {
        self.send_raw(key, bytes, msg_type)
    }

    fn got_version(&self, key: &str) -> bool {
        lock(&self.book).get_conn_info(key).got_version
    }

    fn handle_message(self: &Arc<Self>, key: &str, session: &Session, msg_type: u8, payload: &[u8]) {
        match msg_type {
            MSG_GETBLOCKS => self.on_getblocks(key, session, payload),
            super::protocol::MSG_GETHEADERS => self.on_getheaders(key, payload),
            MSG_BLOCK => self.on_block(key, payload),
            MSG_TX => self.on_tx(key, payload),
            MSG_INV => self.on_inv(key, payload),
            MSG_GETDATA => self.on_getdata(key, payload),
            MSG_NOTFOUND => self.on_notfound(key, payload),
            MSG_MEMPOOL => self.on_mempool(key),
            MSG_GETADDR => self.on_getaddr(key),
            MSG_ADDR => self.on_addr(key, payload),
            MSG_ADDR2 => self.on_addr2(key, payload),
            _ => {}
        }
    }

    /// Answer GETHEADERS with up to `MAX_HEADERS` headers of the active chain. This node does not ask for headers itself
    /// yet; the answer is here so that a later headers-first node can sync from it.
    fn on_getheaders(&self, key: &str, payload: &[u8]) {
        let Some((locator, stop)) = messages::parse_getheaders(payload) else { return };
        let headers = self.chain().p2p_headers_after(&locator, &stop, messages::MAX_HEADERS);
        self.send_to(key, &messages::headers_message(&headers), super::protocol::MSG_HEADERS);
    }

    fn on_getblocks(&self, key: &str, session: &Session, payload: &[u8]) {
        let Some(start) = payload.get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(u32::from_le_bytes) else { return };
        if session.served_sync() {
            lock(&self.book).info_mut(key).served_sync = true;
        }
        log("INFO", &format!("[P2P] GETBLOCKS from {key} for start_height={start}"));
        let mut sent: usize = 0;
        'serve: while sent < SYNC_BATCH && self.running() {
            let limit = SERVE_CHUNK.min(SYNC_BATCH - sent);
            // the chain lock is held for this statement only, not while the blocks go out
            let blocks = self.chain().p2p_blocks_from(u64::from(start).saturating_add(sent as u64), limit);
            for raw in &blocks {
                if !self.send_to(key, &messages::block_message(raw), MSG_BLOCK) {
                    log("WARNING", &format!("[P2P] Sending blocks to {key} failed"));
                    break 'serve;
                }
                sent += 1;
            }
            if blocks.len() < limit {
                break;
            }
        }
        log("INFO", &format!("[P2P] Sent {sent} blocks to {key} (from height {start})"));
    }

    /// Several blocks from one read of the socket. One block is handled as before; more are given to the node together.
    fn on_blocks(self: &Arc<Self>, key: &str, blocks: &mut Vec<Vec<u8>>) {
        let batch = std::mem::take(blocks);
        if batch.len() == 1 {
            if let Some(one) = batch.first() {
                self.on_block(key, one);
            }
            return;
        }
        let started = Instant::now();
        let results = {
            let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
            self.chain().p2p_submit_blocks(&refs)
        };
        metrics::note_submit_batch(started, batch.len() as u64);
        let mut added = 0_usize;
        let mut transactions = Vec::new();
        for result in results {
            match result {
                Ok(r) if r.added => {
                    added += 1;
                    transactions.push(r.transactions);
                }
                Ok(r) => log("DEBUG", &format!("[P2P] Block {} from {key} not added: {}", super::identity::hex(&r.hash), r.reason)),
                Err(e) => log("WARNING", &format!("[P2P] Block error from {key}: {e}")),
            }
        }
        if added > 0 {
            let height = self.my_height();
            if !self.sync_in_progress.load(Ordering::SeqCst) || height % 500 < i64::try_from(added).unwrap_or(0) {
                log("INFO", &format!("[P2P] {added} blocks from {key} added, height={height}"));
            }
            self.update_peer_height(key, height);
            for txs in &transactions {
                self.orphans_after_block(txs);
            }
        }
    }

    fn on_block(self: &Arc<Self>, key: &str, payload: &[u8]) {
        let started = Instant::now();
        let result = self.chain().p2p_submit_block(payload);
        metrics::note_submit(started);
        match result {
            Ok(r) if r.added => {
                let height = self.my_height();
                // one line per block makes a console the slowest part of a sync: while catching up, every 500th is enough
                if !self.sync_in_progress.load(Ordering::SeqCst) || height % 500 == 0 {
                    log("INFO", &format!("[P2P] Block {} from {key} added, height={height}", super::identity::hex(&r.hash)));
                }
                self.update_peer_height(key, height);
                self.orphans_after_block(&r.transactions);
            }
            Ok(r) => log("DEBUG", &format!("[P2P] Block {} from {key} not added: {}", super::identity::hex(&r.hash), r.reason)),
            Err(e) => log("WARNING", &format!("[P2P] Block error from {key}: {e}")),
        }
    }

    fn update_peer_height(&self, key: &str, height: i64) {
        let Some((ip, port)) = split_key(key) else { return };
        if height < 0 {
            return;
        }
        let known = lock(&self.book).peers.contains_key(key);
        if known {
            lock(&self.book).update_peer_height(&ip, height, port);
            if height > self.my_height() {
                self.wake_sync();
            }
        }
    }

    fn accept_transaction(&self, tx: &Transaction) -> Result<(), String> {
        self.chain().p2p_accept_transaction(tx, now() as i64)
    }

    fn is_orphan_reason(&self, tx: &Transaction, error: Option<&str>) -> bool {
        self.chain().p2p_is_orphan_reason(tx, error)
    }

    fn on_tx(self: &Arc<Self>, key: &str, payload: &[u8]) {
        let tx = match parse_tx(payload, 0) {
            Ok((tx, _)) => tx,
            Err(_) => {
                log("WARNING", &format!("[P2P] Unparsable TX ({} bytes) from {key}", payload.len()));
                self.misbehaving(key, 10, "unparsable transaction");
                return;
            }
        };
        let txid = tx.txid();
        {
            let mut r = lock(&self.relay);
            r.received(&txid);
            r.mark_known(key, txid);
            r.counters.tx_received += 1;
        }
        if self.chain().p2p_has_transaction(&txid) || lock(&self.orphans).contains(&txid) {
            return;
        }
        match self.accept_transaction(&tx) {
            Ok(()) => {
                lock(&self.relay).counters.tx_added += 1;
                log("INFO", &format!("[P2P] TX added: {}", super::identity::hex(&txid)));
                self.announce_transaction(&tx, Some(key), true);
                self.process_orphans(&txid, Some(key));
            }
            Err(e) => {
                if self.is_orphan_reason(&tx, Some(&e)) {
                    self.hold_orphan(&tx, key);
                } else {
                    lock(&self.relay).reject(txid, now());
                    log("INFO", &format!("[P2P] TX {} rejected: {e}", super::identity::hex(&txid)));
                }
            }
        }
    }

    fn hold_orphan(&self, tx: &Transaction, key: &str) {
        if !lock(&self.orphans).add(tx, Some(key), now()) {
            return;
        }
        let held = lock(&self.orphans).len();
        log("INFO", &format!("[P2P] TX {} is an orphan (parent missing): kept, {held} orphan(s) held", super::identity::hex(&tx.txid())));
        let mut want: Vec<Txid> = Vec::new();
        for parent in OrphanPool::missing_parents(tx) {
            {
                let mut c = self.chain();
                if c.p2p_has_transaction(&parent) || c.p2p_find_transaction(&parent) {
                    continue;
                }
            }
            if lock(&self.relay).want(&parent, now()) {
                want.push(parent);
            }
        }
        if want.is_empty() {
            return;
        }
        {
            let mut r = lock(&self.relay);
            for p in &want {
                r.requested(*p, key, now());
            }
        }
        let items: Vec<InvItem> = want.iter().take(GETDATA_BATCH).map(|h| (INV_TX, *h)).collect();
        self.send_to(key, &messages::getdata_message(&items), MSG_GETDATA);
    }

    fn process_orphans(&self, parent: &Txid, exclude: Option<&str>) {
        lock(&self.orphans).expire(now());
        let mut queue = vec![*parent];
        while !queue.is_empty() {
            let next = queue.remove(0);
            let children = lock(&self.orphans).children_of(&next);
            for orphan in children {
                let oid = orphan.txid();
                if self.chain().p2p_has_transaction(&oid) {
                    lock(&self.orphans).remove(&oid);
                    continue;
                }
                match self.accept_transaction(&orphan) {
                    Ok(()) => {
                        lock(&self.orphans).remove(&oid);
                        lock(&self.relay).counters.tx_added += 1;
                        log("INFO", &format!("[P2P] Orphan TX {} added after its parent arrived", super::identity::hex(&oid)));
                        self.announce_transaction(&orphan, exclude, true);
                        queue.push(oid);
                    }
                    Err(e) => {
                        if self.is_orphan_reason(&orphan, Some(&e)) {
                            continue;
                        }
                        lock(&self.orphans).remove(&oid);
                        lock(&self.relay).reject(oid, now());
                        log("INFO", &format!("[P2P] Orphan TX {} dropped: {e}", super::identity::hex(&oid)));
                    }
                }
            }
        }
    }

    fn orphans_after_block(&self, txs: &[Transaction]) {
        if lock(&self.orphans).is_empty() {
            return;
        }
        lock(&self.orphans).erase_for_block(txs);
        let ids = lock(&self.orphans).txids();
        for txid in ids {
            let Some(orphan) = lock(&self.orphans).get(&txid) else { continue };
            match self.accept_transaction(&orphan) {
                Ok(()) => {
                    lock(&self.orphans).remove(&txid);
                    log("INFO", &format!("[P2P] Orphan TX {} added after a block", super::identity::hex(&txid)));
                    self.announce_transaction(&orphan, None, true);
                    self.process_orphans(&txid, None);
                }
                Err(e) => {
                    if !self.is_orphan_reason(&orphan, Some(&e)) {
                        lock(&self.orphans).remove(&txid);
                    }
                }
            }
        }
    }

    pub fn announce_transaction(&self, tx: &Transaction, exclude: Option<&str>, forwarded: bool) {
        if forwarded && self.cfg.services & SERVICE_RELAY_TX == 0 {
            return;
        }
        let txid = tx.txid();
        let mut raw: Option<Vec<u8>> = None;
        let keys: Vec<String> = lock(&self.book).connected.iter().cloned().collect();
        for key in keys {
            if exclude == Some(key.as_str()) {
                continue;
            }
            let info = lock(&self.book).get_conn_info(&key);
            if info.served_sync || !info.got_version {
                continue;
            }
            if !self.peer_accepts(&key, SERVICE_RELAY_TX) || lock(&self.relay).is_known(&key, &txid) {
                continue;
            }
            lock(&self.relay).mark_known(&key, txid);
            if self.peer_is_v2(&key) {
                self.send_to(&key, &messages::inv_message(&[(INV_TX, txid)]), MSG_INV);
            } else {
                let bytes = raw.get_or_insert_with(|| messages::tx_message(&tx.serialize()));
                self.send_to(&key, bytes, MSG_TX);
            }
        }
    }

    /// `broadcast_block`: the BLOCK message to every peer that relays blocks.
    pub fn announce_block(&self, hash: [u8; 32]) {
        let Some(raw) = self.chain().p2p_block_bytes(&hash) else { return };
        let msg = messages::block_message(&raw);
        let keys: Vec<String> = lock(&self.book).connected.iter().cloned().collect();
        for key in keys {
            if self.peer_accepts(&key, SERVICE_RELAY_BLOCK) {
                self.send_to(&key, &msg, MSG_BLOCK);
            }
        }
    }

    fn is_synced(&self) -> bool {
        if self.sync_in_progress.load(Ordering::SeqCst) {
            return false;
        }
        match self.find_best_peer() {
            None => true,
            Some((_, h)) => h <= self.my_height(),
        }
    }

    fn on_inv(&self, key: &str, payload: &[u8]) {
        if !self.got_version(key) {
            self.misbehaving(key, 10, "INV before VERSION");
            return;
        }
        let items = match messages::parse_inv(payload) {
            Ok(i) => i,
            Err(e) => {
                self.misbehaving(key, 20, &format!("malformed INV: {e}"));
                return;
            }
        };
        if !lock(&self.limiter).allow(key, "inv", items.len().max(1) as f64) {
            self.misbehaving(key, 10, "INV flood");
            return;
        }
        let relay_on = self.cfg.services & SERVICE_RELAY_TX != 0;
        let synced = self.is_synced();
        let mut want_tx: Vec<Txid> = Vec::new();
        let mut want_blocks: Vec<[u8; 32]> = Vec::new();
        for (kind, h) in items {
            if kind == INV_TX {
                {
                    let mut r = lock(&self.relay);
                    r.mark_known(key, h);
                    r.counters.inv_received += 1;
                }
                if !relay_on || !synced {
                    continue;
                }
                if self.chain().p2p_has_transaction(&h) || lock(&self.orphans).contains(&h) || !lock(&self.relay).want(&h, now()) {
                    continue;
                }
                want_tx.push(h);
            } else if kind == INV_BLOCK && synced && !self.chain().p2p_has_block(&h) {
                want_blocks.push(h);
            }
        }
        for batch in want_tx.chunks(GETDATA_BATCH) {
            {
                let mut r = lock(&self.relay);
                for h in batch {
                    r.requested(*h, key, now());
                }
            }
            let items: Vec<InvItem> = batch.iter().map(|h| (INV_TX, *h)).collect();
            self.send_to(key, &messages::getdata_message(&items), MSG_GETDATA);
        }
        if !want_blocks.is_empty() {
            let items: Vec<InvItem> = want_blocks.iter().take(16).map(|h| (INV_BLOCK, *h)).collect();
            self.send_to(key, &messages::getdata_message(&items), MSG_GETDATA);
        }
    }

    fn on_getdata(&self, key: &str, payload: &[u8]) {
        if !self.got_version(key) {
            self.misbehaving(key, 10, "GETDATA before VERSION");
            return;
        }
        let items = match messages::parse_inv(payload) {
            Ok(i) => i,
            Err(e) => {
                self.misbehaving(key, 20, &format!("malformed GETDATA: {e}"));
                return;
            }
        };
        if !lock(&self.limiter).allow(key, "getdata", items.len().max(1) as f64) {
            log("WARNING", &format!("[P2P] GETDATA from {key} ignored: asking for too much too fast"));
            self.misbehaving(key, 10, "GETDATA flood");
            return;
        }
        let mut missing: Vec<InvItem> = Vec::new();
        for (kind, h) in items {
            if kind == INV_TX {
                let tx = self.chain().p2p_get_transaction(&h);
                let Some(tx) = tx else {
                    missing.push((kind, h));
                    continue;
                };
                lock(&self.relay).mark_known(key, h);
                if !self.send_to(key, &messages::tx_message(&tx.serialize()), MSG_TX) {
                    return;
                }
            } else if kind == INV_BLOCK {
                let raw = self.chain().p2p_block_bytes(&h);
                let Some(raw) = raw else {
                    missing.push((kind, h));
                    continue;
                };
                if !self.send_to(key, &messages::block_message(&raw), MSG_BLOCK) {
                    return;
                }
            }
        }
        for batch in missing.chunks(INV_BATCH) {
            self.send_to(key, &messages::notfound_message(batch), MSG_NOTFOUND);
        }
    }

    fn on_notfound(&self, key: &str, payload: &[u8]) {
        match messages::parse_inv(payload) {
            Ok(items) => {
                let ids: Vec<Txid> = items.into_iter().filter(|(k, _)| *k == INV_TX).map(|(_, h)| h).collect();
                lock(&self.relay).not_found(key, &ids);
            }
            Err(e) => self.misbehaving(key, 20, &format!("malformed NOTFOUND: {e}")),
        }
    }

    fn on_mempool(&self, key: &str) {
        if self.cfg.services & SERVICE_MEMPOOL == 0 {
            return;
        }
        if !self.got_version(key) {
            self.misbehaving(key, 10, "MEMPOOL before VERSION");
            return;
        }
        if !lock(&self.limiter).allow(key_ip(key), "mempool", 1.0) {
            log("INFO", &format!("[P2P] MEMPOOL from {key} ignored: asked again too soon"));
            return;
        }
        let txids = self.chain().p2p_mempool_txids(now() as i64);
        for batch in txids.chunks(INV_BATCH) {
            {
                let mut r = lock(&self.relay);
                for t in batch {
                    r.mark_known(key, *t);
                }
            }
            let items: Vec<InvItem> = batch.iter().map(|t| (INV_TX, *t)).collect();
            self.send_to(key, &messages::inv_message(&items), MSG_INV);
        }
        log("INFO", &format!("[P2P] MEMPOOL from {key}: announced {} transaction(s)", txids.len()));
    }

    fn on_getaddr(&self, key: &str) {
        if !lock(&self.limiter).allow(key, "getaddr", 1.0) {
            self.misbehaving(key, 5, "repeated GETADDR");
            return;
        }
        let sample: Vec<PeerRecord> = lock(&self.book).get_addr_sample();
        if sample.is_empty() {
            return;
        }
        if self.peer_is_v2(key) {
            let entries: Vec<Addr2Entry> = sample
                .iter()
                .map(|p| Addr2Entry {
                    time: u32::try_from(p.last_seen.max(0)).unwrap_or(0),
                    services: p.services,
                    ip: messages::ip_to_16(&p.ip),
                    port: p.port,
                })
                .collect();
            self.send_to(key, &messages::addr2_message(&entries), MSG_ADDR2);
        } else {
            let list: Vec<(&str, u16)> = sample.iter().map(|p| (p.ip.as_str(), p.port)).collect();
            self.send_to(key, &messages::addr_message(&list), MSG_ADDR);
        }
    }

    fn on_addr(&self, key: &str, payload: &[u8]) {
        let peers = messages::parse_addr(payload);
        let src = key_ip(key).to_owned();
        let t = now() as i64;
        let mut b = lock(&self.book);
        for (ip4, port) in peers.into_iter().take(250) {
            let ip = std::net::Ipv4Addr::from(ip4).to_string();
            b.add_peer(&ip, i64::from(port), Some(&src), 0, true, Some(t - 2 * 3600));
        }
    }

    fn on_addr2(&self, key: &str, payload: &[u8]) {
        let entries = match messages::parse_addr2(payload) {
            Ok(e) => e,
            Err(e) => {
                self.misbehaving(key, 20, &format!("malformed ADDR2: {e}"));
                return;
            }
        };
        let src = key_ip(key).to_owned();
        let mut b = lock(&self.book);
        for e in entries {
            let ip = match messages::ipv4_of(&e.ip) {
                Some(v4) => std::net::Ipv4Addr::from(v4).to_string(),
                None => std::net::Ipv6Addr::from(e.ip).to_string(),
            };
            b.add_peer(&ip, i64::from(e.port), Some(&src), e.services, true, Some(i64::from(e.time)));
        }
    }
}

// ------------------------------------------------------------------------------------------------------- the loops

impl Inner {
    fn find_best_peer(&self) -> Option<(String, i64)> {
        let b = lock(&self.book);
        let mut best: Option<(String, i64)> = None;
        let mut best_rank = (0_i64, false);
        for key in &b.connected {
            let Some(rec) = b.peers.get(key) else { continue };
            let info = b.get_conn_info(key);
            if info.services != 0 && info.services & SERVICE_NETWORK == 0 {
                continue;
            }
            let height = rec.height;
            let rank = (height, !info.inbound);
            if height > 0 && rank > best_rank {
                best_rank = rank;
                best = Some((key.clone(), height));
            }
        }
        best
    }

    fn sync_loop(self: &Arc<Self>) {
        self.sleep(0.5);
        log("INFO", "[SYNC] Sync loop started");
        while self.running() {
            if self.sync_in_progress.load(Ordering::SeqCst) {
                self.sleep(0.1);
                continue;
            }
            let Some((peer_key, remote)) = self.find_best_peer() else {
                self.set_phase("idle: no connected peer with a known height");
                self.wait_wake(0.5);
                continue;
            };
            let my = self.my_height();
            if remote <= my {
                self.set_phase("idle: up to date with best peer");
                self.wait_wake(1.0);
                continue;
            }
            log("INFO", &format!("[SYNC] >>> STARTING SYNC from height {my} to {remote} (peer {peer_key}) <<<"));
            self.sync_in_progress.store(true, Ordering::SeqCst);
            let started = Instant::now();
            let before = metrics::counters();
            let bulk = remote.saturating_sub(my) >= BULK_MIN_GAP;
            if bulk {
                if let Err(e) = self.chain().p2p_set_bulk(true) {
                    log("WARNING", &format!("[SYNC] bulk mode could not be switched on: {e}"));
                }
            }
            let result = self.sync_blocks(&peer_key, remote);
            if bulk {
                // runs the last barrier: everything connected in this round is durable before the round counts as finished
                if let Err(e) = self.chain().p2p_set_bulk(false) {
                    log("ERROR", &format!("[SYNC] the final flush of the round failed: {e}"));
                }
            }
            self.sync_in_progress.store(false, Ordering::SeqCst);
            let spent = metrics::counters().since(before);
            self.set_phase(&format!("idle: last sync round ended ({result})"));
            log(
                "INFO",
                &format!(
                    "[SYNC] Round finished: result={result}, {:.1}s, height {my} -> {} (target {remote}); block processing {:.1}s, fsync {} calls {:.1}s, {} barriers",
                    started.elapsed().as_secs_f64(),
                    self.my_height(),
                    spent.submit_ms() / 1000.0,
                    spent.sync_calls,
                    spent.sync_ms() / 1000.0,
                    spent.barriers
                ),
            );
            if result == "stalled" {
                log("ERROR", "[SYNC] Round aborted because no progress could be made; trying again in 500ms");
                self.sleep(0.5);
            } else {
                self.sleep(0.1);
            }
        }
    }

    fn sync_blocks(&self, peer_key: &str, target: i64) -> &'static str {
        let mut failed_rounds: u32 = 0;
        // how far below our own tip the next request starts: 0 until a request brings no progress (the peer may be on
        // another branch, so its blocks do not connect to our tip)
        let mut back: i64 = 0;
        let mut peer_key = peer_key.to_owned();
        while self.running() {
            let cur = self.my_height();
            if cur >= target {
                log("INFO", &format!("[SYNC] ========== SYNC COMPLETED ========== final height: {cur}"));
                return "complete";
            }
            if !lock(&self.book).connected.contains(&peer_key) {
                log("WARNING", &format!("[SYNC] {peer_key} disconnected during sync at height {cur}"));
                // go on over another link (two nodes often hold two, and one of them gets closed) without ending the round
                let mut next = None;
                for _ in 0..500 {
                    next = self.find_best_peer().filter(|(k, h)| *h > cur && lock(&self.book).connected.contains(k));
                    if next.is_some() || !self.running() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let Some((k, _)) = next else { return "stalled" };
                peer_key = k;
            }
            let start = u32::try_from((cur + 1 - back).max(1)).unwrap_or(u32::MAX);
            self.set_phase(&format!("asking {peer_key} for blocks from height {start}"));
            if !self.send_to(&peer_key, &messages::getblocks_message(start), MSG_GETBLOCKS) {
                log("WARNING", &format!("[SYNC] Could not send GETBLOCKS to {peer_key}"));
                std::thread::sleep(Duration::from_millis(50));
                if lock(&self.book).connected.contains(&peer_key) {
                    return "stalled";
                }
                continue;
            }
            let (burst_quiet, idle_limit) = (3.0, 15.0);
            let mut last_h = cur;
            let mut last_progress = Instant::now();
            while self.running() {
                // a short poll: a batch that has arrived is noticed at once
                std::thread::sleep(Duration::from_millis(10));
                let h = self.my_height();
                // record the progress BEFORE deciding to leave: a whole batch that arrived within one polling step must
                // count as progress, not as a silent peer (it used to be counted as a failed round with a growing sleep)
                if h != last_h {
                    last_h = h;
                    last_progress = Instant::now();
                    self.set_phase(&format!("receiving blocks over connection, height {h}/{target}"));
                }
                if h >= target || h - cur >= SYNC_BATCH as i64 {
                    break;
                }
                let quiet = last_progress.elapsed().as_secs_f64();
                if !lock(&self.book).connected.contains(&peer_key) {
                    break;
                }
                // an older node stops after 500 blocks: ask it for the next 500 without the long wait
                if h - cur == 500 && quiet > 0.3 {
                    break;
                }
                if (h > cur && quiet > burst_quiet) || quiet > idle_limit {
                    break;
                }
            }
            // end of a batch: whatever bulk mode still holds back becomes durable before the next request
            if let Err(e) = self.chain().p2p_flush() {
                log("ERROR", &format!("[SYNC] flushing the batch failed: {e}"));
            }
            if last_h > cur {
                failed_rounds = 0;
                back = 0;
            } else if lock(&self.book).connected.contains(&peer_key) {
                failed_rounds += 1;
                log("WARNING", &format!("[SYNC] No blocks from {peer_key} after GETBLOCKS {start} ({failed_rounds}/{MAX_FAILED_CHUNKS})"));
                back = if back == 0 { 10 } else { back.saturating_mul(10) };
                if failed_rounds >= MAX_FAILED_CHUNKS {
                    return "stalled";
                }
                self.sleep((0.2 * f64::from(2_u32.saturating_pow(failed_rounds))).min(5.0));
            }
        }
        "stopped"
    }

    // ---- DNS seed, dialing, maintenance

    fn query_dns_seed(&self) {
        *lock(&self.last_dns) = now();
        if !self.cfg.dns_seed_enabled || self.cfg.dns_seed.trim().is_empty() {
            log("INFO", "DNS seed is disabled in the settings");
            return;
        }
        let host = self.cfg.dns_seed.trim().to_owned();
        log("INFO", &format!("Querying DNS seed (A records): {host}"));
        let ips: BTreeSet<String> = match (host.as_str(), 0_u16).to_socket_addrs() {
            Ok(it) => it.filter(SocketAddr::is_ipv4).map(|a| a.ip().to_string()).collect(),
            Err(e) => {
                log("WARNING", &format!("DNS seed lookup failed: {e}"));
                return;
            }
        };
        log("INFO", &format!("DNS seed returned {} address(es)", ips.len()));
        let mut b = lock(&self.book);
        for ip in ips {
            b.add_peer(&ip, i64::from(DEFAULT_P2P_PORT), None, 0, false, None);
        }
    }

    fn dial_wave(&self, need: usize, budget: usize) -> Vec<PeerRecord> {
        let mut wave = Vec::new();
        let mut groups: BTreeSet<String> = BTreeSet::new();
        let limit = (DIAL_PARALLELISM as usize).min(need.max(1) * 2).min(budget);
        let candidates = lock(&self.book).get_dial_candidates(now());
        for p in candidates {
            if is_routable(&p.ip) {
                let g = netgroup(&p.ip);
                if groups.contains(&g) || self.group_taken(&p.ip) {
                    continue;
                }
                groups.insert(g);
            }
            wave.push(p);
            if wave.len() >= limit {
                break;
            }
        }
        wave
    }

    fn connect_round(self: &Arc<Self>) -> usize {
        let (mut made, mut attempts) = (0_usize, 0_usize);
        while self.running() && attempts < MAX_DIAL_ATTEMPTS_PER_ROUND as usize {
            let need = self.target_outbound().saturating_sub(self.keys_where(false).len());
            if need == 0 {
                break;
            }
            let wave = self.dial_wave(need, MAX_DIAL_ATTEMPTS_PER_ROUND as usize - attempts);
            if wave.is_empty() {
                break;
            }
            let results: Vec<bool> = std::thread::scope(|s| {
                let handles: Vec<_> = wave.iter().map(|p| s.spawn(move || self.connect_to_peer(&p.ip, p.port))).collect();
                handles.into_iter().map(|h| h.join().unwrap_or(false)).collect()
            });
            attempts += wave.len();
            made += results.iter().filter(|r| **r).count();
        }
        if attempts > 0 {
            log("INFO", &format!("Reconnect round: {attempts} attempt(s), {made} connected, {} peer(s) connected in total", lock(&self.book).connected.len()));
        }
        made
    }

    fn bootstrap(self: &Arc<Self>) {
        self.sleep(0.5);
        let known = lock(&self.book).get_dial_candidates(now()).len();
        if known > 0 {
            log("INFO", &format!("Found {known} known peers - connecting to them first"));
            self.connect_round();
            if !lock(&self.book).connected.is_empty() {
                return;
            }
            log("WARNING", "None of the known peers could be reached right now; they will be retried automatically. Asking the DNS seed as well.");
        }
        self.query_dns_seed();
        self.connect_round();
    }

    fn maintain_loop(self: &Arc<Self>) {
        self.sleep(2.0);
        while self.running() {
            if self.keys_where(false).len() < self.target_outbound() {
                self.connect_round();
                let alone = lock(&self.book).connected.is_empty();
                if alone && now() - *lock(&self.last_dns) > f64::from(DNS_RETRY_INTERVAL) {
                    self.query_dns_seed();
                }
            }
            let alone = lock(&self.book).connected.is_empty();
            self.sleep(f64::from(if alone { PEER_RECONNECT_INTERVAL } else { PEER_MAINTENANCE_INTERVAL }));
        }
    }

    fn discovery_loop(self: &Arc<Self>) {
        let mut last = 0.0_f64;
        while self.running() {
            let t = now();
            if t - last > f64::from(PEER_DISCOVERY_INTERVAL) {
                let keys: Vec<String> = lock(&self.book).connected.iter().cloned().collect();
                for key in keys {
                    if lock(&self.book).get_conn_info(&key).served_sync {
                        continue;
                    }
                    self.send_to(&key, &messages::getaddr_message(), MSG_GETADDR);
                }
                lock(&self.book).cleanup_dead_peers(30.0);
                last = t;
            }
            self.sleep(60.0);
        }
    }

    fn flush_loop(self: &Arc<Self>) {
        while self.running() {
            self.sleep(30.0);
            lock(&self.book).flush();
        }
        lock(&self.book).flush();
    }

    /// Connected peers that can answer a mempool request (P2P v2 + MEMPOOL service), best ping first.
    fn mempool_peers(&self) -> Vec<String> {
        let b = lock(&self.book);
        let mut v: Vec<String> = b
            .connected
            .iter()
            .filter(|k| {
                let i = b.get_conn_info(k);
                i.got_version && !i.served_sync && i.services & SERVICE_P2P_V2 != 0 && i.services & SERVICE_MEMPOOL != 0
            })
            .cloned()
            .collect();
        v.sort_by(|a, c| {
            let (pa, pc) = (b.ping.get(a).copied(), b.ping.get(c).copied());
            (pa.is_none(), pa.unwrap_or(0.0)).partial_cmp(&(pc.is_none(), pc.unwrap_or(0.0))).unwrap_or(std::cmp::Ordering::Equal)
        });
        v
    }

    fn mempool_sync_loop(self: &Arc<Self>) {
        let mut stable = 0_u32;
        while self.running() && !self.mempool_done.load(Ordering::SeqCst) {
            self.sleep(5.0);
            let ready = self.running()
                && !lock(&self.book).connected.is_empty()
                && self.my_height() >= 0
                && self.is_synced()
                && !self.mempool_peers().is_empty();
            stable = if ready { stable + 1 } else { 0 };
            if stable >= 3 {
                lock(&self.relay).clear_rejects();
                let mut asked = Vec::new();
                for k in self.mempool_peers().into_iter().take(MEMPOOL_SYNC_PEERS as usize) {
                    if self.send_to(&k, &messages::mempool_message(), MSG_MEMPOOL) {
                        lock(&self.mempool_asked).insert(k.clone(), now());
                        asked.push(k);
                    }
                }
                if asked.is_empty() {
                    stable = 0;
                } else {
                    self.mempool_done.store(true, Ordering::SeqCst);
                    log("INFO", &format!("[MEMPOOL] Chain is in sync (height {}): asked {} peer(s) for their mempool: {asked:?}", self.my_height(), asked.len()));
                }
            }
        }
        let _ = (MEMPOOL_REQUEST_MIN_INTERVAL, TX_REQUEST_TIMEOUT, MAX_PEER_CONNECTIONS, &self.rng);
    }
}

// ------------------------------------------------------------------------------------- views for the RPC commands

impl P2pNode {
    /// The data the network commands read (`getpeerinfo`, `getnetworkinfo`, ...), copied under the book's lock.
    #[must_use]
    pub fn peer_view(&self) -> nn::PeerView {
        let inner = &self.inner;
        let b = lock(&inner.book);
        let connected: Vec<nn::PeerConn> = b
            .connected
            .iter()
            .map(|key| {
                let ci = b.get_conn_info(key);
                let rec = b.peers.get(key);
                let t = b.traffic.get(key).cloned().unwrap_or_default();
                nn::PeerConn {
                    key: key.clone(),
                    info: nn::ConnInfo {
                        services: Some(ci.services),
                        user_agent: Some(ci.user_agent.clone()),
                        inbound: Some(ci.inbound),
                        conn_type: Some(ci.conn_type.clone()),
                        version: Some(i64::from(ci.version)),
                        height: Some(ci.height),
                        last_send: ci.last_send,
                        last_recv: ci.last_recv,
                        connected_at: ci.connected_at,
                    },
                    data: nn::PeerData {
                        services: rec.map(|r| r.services),
                        user_agent: None,
                        inbound: None,
                        version: rec.map(|r| i64::from(r.version)),
                        height: rec.map(|r| r.height),
                    },
                    ping_cache: b.ping.get(key).copied(),
                    ping: b.ping.get(key).copied(),
                    bytes_sent: i64::try_from(t.bytes_sent).unwrap_or(0),
                    bytes_recv: i64::try_from(t.bytes_recv).unwrap_or(0),
                    sent_per_msg: t.sent_per_msg.iter().map(|(k, v)| (k.clone(), i64::try_from(*v).unwrap_or(0))).collect(),
                    recv_per_msg: t.recv_per_msg.iter().map(|(k, v)| (k.clone(), i64::try_from(*v).unwrap_or(0))).collect(),
                    banscore: i64::from(b.banman.score(key)),
                    inflight: Vec::new(),
                }
            })
            .collect();
        let known: Vec<(String, i64)> = b.get_peers(100).into_iter().map(|p| (p.ip, i64::from(p.port))).collect();
        let (new, tried, total) = b.addrman.info();
        let counters: Vec<(String, i64)> = {
            let c = lock(&inner.relay).counters;
            vec![
                ("inv_received".to_owned(), i64::try_from(c.inv_received).unwrap_or(0)),
                ("requested".to_owned(), i64::try_from(c.requested).unwrap_or(0)),
                ("tx_received".to_owned(), i64::try_from(c.tx_received).unwrap_or(0)),
                ("tx_added".to_owned(), i64::try_from(c.tx_added).unwrap_or(0)),
            ]
        };
        nn::PeerView {
            connected,
            known,
            known_count: i64::try_from(b.get_peer_count()).unwrap_or(0),
            addrman: (i64::try_from(new).unwrap_or(0), i64::try_from(tried).unwrap_or(0), i64::try_from(total).unwrap_or(0)),
            added_nodes: b.added_nodes.iter().cloned().collect(),
            local_ip: b.local_ip().to_owned(),
            p2p_port: Some(i64::from(inner.cfg.p2p_port)),
            services_off: inner.cfg.services_off.clone(),
            prune_enabled: false,
            mempool_done: inner.mempool_done.load(Ordering::SeqCst),
            mempool_asked: lock(&inner.mempool_asked).keys().cloned().collect(),
            relay_counters: Some(counters),
            calls: Vec::new(),
            connector: None,
        }
    }

    /// Carry out what a network command asked for (`add_peer ip port`, `disconnect_peer key`, `connect_to_peer ...` is done by the connector).
    pub fn apply_calls(&self, calls: &[String]) {
        for c in calls {
            let parts: Vec<&str> = c.split_whitespace().collect();
            match parts.as_slice() {
                ["add_peer", ip, port] => {
                    if let Ok(p) = port.parse::<i64>() {
                        let mut b = lock(&self.inner.book);
                        b.add_peer(ip, p, None, 0, false, None);
                        b.added_nodes.insert(format!("{ip}:{p}"));
                    }
                }
                ["disconnect_peer", key] => {
                    lock(&self.inner.book).added_nodes.remove(*key);
                    self.inner.close_conn(key);
                }
                _ => {}
            }
        }
    }

    /// `connect_to_peer` for the `addnode` connector: whether connected, and the `PeerConn` of the new link.
    #[must_use]
    pub fn connect_for_rpc(&self, ip: &str, port: u16) -> Option<nn::PeerConn> {
        if !self.inner.connect_to_peer(ip, port) {
            return None;
        }
        let key = format!("{ip}:{port}");
        self.peer_view().connected.into_iter().find(|p| p.key == key)
    }
}
