// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Plain data and rules; no sockets and no threads. The connection table itself (the sockets) is owned by [`super::node::P2pNode`]; the
//! methods here that "disconnect" return the keys to close. Persistence: `peers.dat` (tab separated text, written atomically), next to
//! `banlist.json` and `identity.dat`.

use super::addrman::{AddrMan, PeerRecord, Records, Table, ADDR_MAX_COUNT, ADDR_MAX_PERCENT};
use super::ban::{BanMan, DEFAULT_BAN_SECONDS};
use super::identity::{hex, IdentityBook, IdentityRec};
use super::util::{is_routable, is_valid_ip, is_valid_port, key_ip, now, Rng};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const PEER_KEEP_AFTER_SUCCESS: f64 = 30.0 * 24.0 * 3600.0;
pub const DIAL_BACKOFF_BASE: f64 = 10.0;
pub const DIAL_BACKOFF_MAX: f64 = 600.0;

/// What a connection told us and what we know about it (`conn_info`).
#[derive(Debug, Clone, Default)]
pub struct ConnInfo {
    pub inbound: bool,
    pub connected_at: f64,
    pub last_recv: f64,
    pub last_send: f64,
    pub last_ping: f64,
    pub conn_type: String,
    pub version: i32,
    pub services: u64,
    pub user_agent: String,
    pub height: i64,
    pub got_version: bool,
    /// The node id (hex) announced by IDENTITY and accepted.
    pub node_id: Option<String>,
    pub identity_bound: bool,
    pub dial_key: Option<String>,
    pub listen_port: Option<u16>,
    pub served_sync: bool,
}

/// `traffic_stats[peer]`.
#[derive(Debug, Clone, Default)]
pub struct Traffic {
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub sent_per_msg: BTreeMap<String, u64>,
    pub recv_per_msg: BTreeMap<String, u64>,
}

/// `get_peer_stats()`.
#[derive(Debug, Clone, Default)]
pub struct PeerStats {
    pub total_peers: usize,
    pub connected_peers: usize,
    pub good_peers: usize,
    pub high_reliability: usize,
    pub medium_reliability: usize,
    pub low_reliability: usize,
    pub new: usize,
    pub tried: usize,
    pub banned: usize,
}

#[derive(Debug)]
pub struct PeerBook {
    dir: Option<PathBuf>,
    pub p2p_port: u16,
    pub peers: Records,
    pub connected: BTreeSet<String>,
    pub ping: BTreeMap<String, f64>,
    pub traffic: BTreeMap<String, Traffic>,
    pub conn_info: BTreeMap<String, ConnInfo>,
    last_attempt: BTreeMap<String, f64>,
    dialing: BTreeSet<String>,
    pub added_nodes: BTreeSet<String>,
    pub addrman: AddrMan,
    pub identity: IdentityBook,
    pub banman: BanMan,
    local_ip: String,
    dirty: bool,
}

fn local_ip_guess() -> String {
    // the address the operating system would use to reach the internet (nothing is sent)
    let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") else { return "127.0.0.1".to_owned() };
    if s.connect("10.254.254.254:1").is_err() {
        return "127.0.0.1".to_owned();
    }
    s.local_addr().map_or_else(|_| "127.0.0.1".to_owned(), |a| a.ip().to_string())
}

impl PeerBook {
    /// Opens the book in `dir` (`None`: memory only, for tests).
    #[must_use]
    pub fn open(dir: Option<&Path>, p2p_port: u16) -> Self {
        let mut me = Self {
            dir: dir.map(Path::to_path_buf),
            p2p_port,
            peers: Records::new(),
            connected: BTreeSet::new(),
            ping: BTreeMap::new(),
            traffic: BTreeMap::new(),
            conn_info: BTreeMap::new(),
            last_attempt: BTreeMap::new(),
            dialing: BTreeSet::new(),
            added_nodes: BTreeSet::new(),
            addrman: AddrMan::new(),
            identity: IdentityBook::new(dir.map(|d| d.join("identity.dat"))),
            banman: BanMan::new(dir.map(|d| d.join("banlist.json"))),
            local_ip: local_ip_guess(),
            dirty: false,
        };
        me.load();
        me
    }

    fn peers_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("peers.dat"))
    }

    fn load(&mut self) {
        let Some(p) = self.peers_path() else { return };
        let Ok(text) = std::fs::read_to_string(&p) else { return };
        for (n, line) in text.lines().enumerate() {
            if n == 0 {
                if let Some(k) = line.strip_prefix("addrman_key=").and_then(super::identity::unhex32) {
                    self.addrman.key = k;
                }
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 16 {
                continue;
            }
            let (Ok(port), true) = (f[2].parse::<u16>(), is_valid_ip(f[1])) else { continue };
            let rec = PeerRecord {
                ip: f[1].to_owned(),
                port,
                first_seen: f[3].parse().unwrap_or(0),
                last_seen: f[4].parse().unwrap_or(0),
                last_connected: f[5].parse().ok(),
                successful_connections: f[6].parse().unwrap_or(0),
                failed_connections: f[7].parse().unwrap_or(0),
                reliability_score: f[8].parse().unwrap_or(1.0),
                height: f[9].parse().unwrap_or(0),
                version: f[10].parse().unwrap_or(0),
                services: f[11].parse().unwrap_or(0),
                source: if f[12].is_empty() { None } else { Some(f[12].to_owned()) },
                last_try: f[13].parse().unwrap_or(0),
                attempts: f[14].parse().unwrap_or(0),
                last_success: f[15].parse().unwrap_or(0),
                ephemeral: false,
                table: None,
                bucket: None,
                slot: None,
            };
            self.peers.insert(f[0].to_owned(), rec);
        }
        let mut peers = std::mem::take(&mut self.peers);
        self.addrman.rebuild(&mut peers);
        self.peers = peers;
    }

    /// Writes `peers.dat` when something changed (called by the maintenance loop and at shutdown).
    pub fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let Some(p) = self.peers_path() else { return };
        let mut text = format!("addrman_key={}\n", hex(&self.addrman.key));
        for (k, r) in self.peers.iter().filter(|(_, r)| !r.ephemeral) {
            text.push_str(&format!(
                "{k}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                r.ip,
                r.port,
                r.first_seen,
                r.last_seen,
                r.last_connected.map_or(String::new(), |x| x.to_string()),
                r.successful_connections,
                r.failed_connections,
                r.reliability_score,
                r.height,
                r.version,
                r.services & 0x7FFF_FFFF_FFFF_FFFF,
                r.source.clone().unwrap_or_default(),
                r.last_try,
                r.attempts,
                r.last_success
            ));
        }
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let mut tmp = p.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &p);
        }
    }

    #[must_use]
    pub fn local_ip(&self) -> &str {
        &self.local_ip
    }

    /// Remember a dialable address (`add_peer`). `source`: the IP of the peer that told us; `gossip`: it came from ADDR / ADDR2.
    pub fn add_peer(&mut self, ip: &str, port: i64, source: Option<&str>, services: u64, gossip: bool, timestamp: Option<i64>) -> bool {
        if !is_valid_ip(ip) || !is_valid_port(port) {
            return false;
        }
        let port16 = u16::try_from(port).unwrap_or(0);
        if (ip == self.local_ip || ip == "127.0.0.1") && port16 == self.p2p_port {
            return false;
        }
        if gossip && (!is_routable(ip) || self.banman.is_banned(ip)) {
            return false;
        }
        let key = format!("{ip}:{port16}");
        let t = now() as i64;
        let mut seen = t;
        if gossip {
            if let Some(ts) = timestamp.filter(|x| *x != 0) {
                seen = ts.min(t);
                if t - seen > 30 * 24 * 3600 {
                    return false;
                }
            }
        }
        if let Some(rec) = self.peers.get_mut(&key) {
            rec.last_seen = if gossip { rec.last_seen.max(seen) } else { t };
            if services != 0 {
                rec.services = services;
            }
            self.dirty = true;
            return true;
        }
        let mut rec = PeerRecord::new(ip, port16, t);
        rec.services = services;
        rec.source = source.map(str::to_owned);
        rec.first_seen = seen;
        rec.last_seen = seen;
        self.peers.insert(key.clone(), rec);
        let mut peers = std::mem::take(&mut self.peers);
        self.addrman.add(&mut peers, &key, source);
        self.peers = peers;
        self.dirty = true;
        true
    }

    /// An inbound peer connected from `ip:conn_port`; its dialable address is `ip:listen_port`. Returns that key when it is usable.
    pub fn register_inbound(&mut self, ip: &str, conn_port: u16, listen_port: Option<i64>, height: i64) -> Option<String> {
        let conn_key = format!("{ip}:{conn_port}");
        let t = now() as i64;
        match self.peers.get_mut(&conn_key) {
            None => {
                let mut r = PeerRecord::new(ip, conn_port, t);
                r.last_connected = Some(t);
                r.height = height;
                r.ephemeral = true;
                self.peers.insert(conn_key, r);
            }
            Some(r) => {
                r.height = height;
                r.last_seen = t;
            }
        }
        let lp = listen_port.filter(|p| *p > 0 && *p < 65_536 && *p != i64::from(conn_port))?;
        if !self.add_peer(ip, lp, None, 0, false, None) {
            return None;
        }
        let lp16 = u16::try_from(lp).ok()?;
        self.update_peer_height(ip, height, lp16);
        Some(format!("{ip}:{lp16}"))
    }

    pub fn mark_connected(&mut self, ip: &str, port: u16) {
        let key = format!("{ip}:{port}");
        self.connected.insert(key.clone());
        let t = now() as i64;
        let mut good = false;
        if let Some(r) = self.peers.get_mut(&key) {
            r.last_seen = t;
            r.last_connected = Some(t);
            r.successful_connections = r.successful_connections.saturating_add(1);
            r.failed_connections = 0;
            r.reliability_score = (r.reliability_score + 0.05).min(2.0);
            good = !r.ephemeral;
            self.dirty = true;
        }
        if good {
            let mut peers = std::mem::take(&mut self.peers);
            self.addrman.good(&mut peers, &key);
            self.peers = peers;
        }
        self.last_attempt.remove(&key);
    }

    /// The connection is gone (the caller closes the socket).
    pub fn mark_disconnected(&mut self, ip: &str, port: u16) {
        let key = format!("{ip}:{port}");
        self.connected.remove(&key);
        self.conn_info.remove(&key);
        self.traffic.remove(&key);
        self.banman.forget(&key);
        if self.peers.get(&key).is_some_and(|r| r.ephemeral) {
            self.peers.remove(&key);
        }
    }

    pub fn mark_failed(&mut self, ip: &str, port: u16) {
        let key = format!("{ip}:{port}");
        let mut prune = false;
        if let Some(r) = self.peers.get_mut(&key) {
            r.failed_connections = r.failed_connections.saturating_add(1);
            r.reliability_score = (r.reliability_score - 0.1).max(0.0);
            self.dirty = true;
            if r.failed_connections > 10 && r.reliability_score < 0.2 {
                let last_ok = r.last_connected.unwrap_or(0) as f64;
                prune = now() - last_ok > PEER_KEEP_AFTER_SUCCESS;
            }
        }
        if prune {
            self.prune_peer(&key);
        }
    }

    fn age_score(r: &PeerRecord) -> f64 {
        if r.last_seen == 0 {
            return r.reliability_score;
        }
        let idle_hours = ((now() - r.last_seen as f64) / 3600.0).max(0.0);
        (r.reliability_score + 0.05 * idle_hours).min(2.0)
    }

    fn prune_peer(&mut self, key: &str) {
        if self.peers.contains_key(key) {
            let mut peers = std::mem::take(&mut self.peers);
            self.addrman.remove(&mut peers, key);
            peers.remove(key);
            self.peers = peers;
            self.dirty = true;
        }
    }

    pub fn update_peer_height(&mut self, ip: &str, height: i64, port: u16) {
        let key = format!("{ip}:{port}");
        if !self.peers.contains_key(&key) {
            self.add_peer(ip, i64::from(port), None, 0, false, None);
        }
        if let Some(r) = self.peers.get_mut(&key) {
            r.height = height;
        } else {
            let mut r = PeerRecord::new(ip, port, now() as i64);
            r.height = height;
            self.peers.insert(key, r);
        }
        self.dirty = true;
    }

    pub fn update_peer_version(&mut self, ip: &str, version: i32, port: u16) {
        if let Some(r) = self.peers.get_mut(&format!("{ip}:{port}")) {
            r.version = version;
            self.dirty = true;
        }
    }

    /// The connection info of `key`, created when missing.
    pub fn info_mut(&mut self, key: &str) -> &mut ConnInfo {
        self.conn_info.entry(key.to_owned()).or_default()
    }

    #[must_use]
    pub fn get_conn_info(&self, key: &str) -> ConnInfo {
        self.conn_info.get(key).cloned().unwrap_or_default()
    }

    /// Adds the traffic of `src` to `dst` (a sync connection folded into its peer).
    pub fn transfer_traffic(&mut self, src: &str, dst: &str) {
        if src == dst {
            return;
        }
        let Some(s) = self.traffic.get(src).cloned() else { return };
        let d = self.traffic.entry(dst.to_owned()).or_default();
        d.bytes_sent += s.bytes_sent;
        d.bytes_recv += s.bytes_recv;
        for (n, v) in s.sent_per_msg {
            *d.sent_per_msg.entry(n).or_insert(0) += v;
        }
        for (n, v) in s.recv_per_msg {
            *d.recv_per_msg.entry(n).or_insert(0) += v;
        }
    }

    fn worked_recently(r: &PeerRecord) -> bool {
        r.last_connected.is_some_and(|t| t != 0 && now() - t as f64 <= PEER_KEEP_AFTER_SUCCESS)
    }

    /// `get_peers(limit)`: the usable records, best score first.
    #[must_use]
    pub fn get_peers(&self, limit: usize) -> Vec<PeerRecord> {
        let mut good: Vec<PeerRecord> = self
            .peers
            .values()
            .filter(|p| !p.ephemeral && (p.failed_connections <= 10 || Self::worked_recently(p)))
            .cloned()
            .collect();
        good.sort_by(|a, b| Self::age_score(b).partial_cmp(&Self::age_score(a)).unwrap_or(std::cmp::Ordering::Equal));
        good.truncate(limit);
        good
    }

    /// EVERY saved peer this node may dial now, best first (not connected, not being dialed, not banned, outside the back-off window).
    pub fn get_dial_candidates(&mut self, t: f64) -> Vec<PeerRecord> {
        let keys: Vec<String> = self.peers.keys().cloned().collect();
        let mut out = Vec::new();
        for key in keys {
            let Some(p) = self.peers.get(&key).cloned() else { continue };
            if p.ephemeral || self.connected.contains(&key) || self.dialing.contains(&key) || self.banman.is_banned(&p.ip) {
                continue;
            }
            let fails = p.failed_connections;
            if fails > 0 {
                if let Some(last) = self.last_attempt.get(&key) {
                    let wait = (DIAL_BACKOFF_BASE * 2_f64.powi(i32::try_from(fails - 1).unwrap_or(30))).min(DIAL_BACKOFF_MAX);
                    if t - last < wait {
                        continue;
                    }
                }
            }
            out.push(p);
        }
        out.sort_by(|a, b| {
            let ka = (a.last_connected.is_some(), a.last_connected.unwrap_or(0));
            let kb = (b.last_connected.is_some(), b.last_connected.unwrap_or(0));
            kb.cmp(&ka).then(Self::age_score(b).partial_cmp(&Self::age_score(a)).unwrap_or(std::cmp::Ordering::Equal))
        });
        out
    }

    /// Reserve `key` for one outgoing attempt. False if it is connected or already being dialed.
    pub fn begin_dial(&mut self, key: &str) -> bool {
        if self.connected.contains(key) || self.dialing.contains(key) {
            return false;
        }
        self.dialing.insert(key.to_owned());
        self.last_attempt.insert(key.to_owned(), now());
        AddrMan::attempt(&mut self.peers, key);
        true
    }

    pub fn end_dial(&mut self, key: &str) {
        self.dialing.remove(key);
    }

    /// Ban an address or subnet; returns the banned network and the connections to close.
    ///
    /// # Errors
    pub fn ban_address(&mut self, address: &str, seconds: Option<f64>, reason: &str, absolute: bool) -> Result<(String, Vec<String>), String> {
        let net = self.banman.ban(address, seconds, reason, absolute)?;
        let closed = self.disconnect_banned();
        Ok((net, closed))
    }

    /// The live connections whose IP is banned now.
    pub fn disconnect_banned(&mut self) -> Vec<String> {
        let keys: Vec<String> = self.connected.iter().cloned().collect();
        keys.into_iter().filter(|k| self.banman.is_banned(key_ip(k))).collect()
    }

    /// # Errors
    pub fn unban_address(&mut self, address: &str) -> Result<bool, String> {
        let ok = self.banman.unban(address)?;
        if !address.contains('/') {
            self.identity.unban_by_ip(address.trim());
        }
        Ok(ok)
    }

    pub fn clear_bans(&mut self) -> usize {
        let n = self.banman.clear();
        self.identity.unban_all();
        n
    }

    /// Connect what is known about a node id to the address it is connected from now. True when the node has moved.
    pub fn bind_identity(&mut self, node_id: &str, dial_key: Option<&str>, prev: Option<&IdentityRec>) -> bool {
        let rec_ok = dial_key.is_some_and(|k| self.peers.get(k).is_some_and(|r| !r.ephemeral));
        let old_key = prev.and_then(|p| match (&p.last_ip, p.dial_port) {
            (Some(ip), Some(port)) => Some(format!("{ip}:{port}")),
            _ => None,
        });
        let moved = matches!((prev, dial_key, &old_key), (Some(_), Some(d), Some(o)) if o != d);
        if moved {
            if let (Some(d), Some(p)) = (dial_key, prev) {
                if rec_ok {
                    if let Some(r) = self.peers.get_mut(d) {
                        r.reliability_score = p.reliability.clamp(0.0, 2.0);
                        self.dirty = true;
                    }
                }
            }
            if let Some(o) = old_key {
                self.forget_address(&o);
            }
        } else if rec_ok {
            let score = dial_key.and_then(|d| self.peers.get(d)).map_or(1.0, |r| r.reliability_score);
            self.identity.set_reliability(node_id, score);
        }
        moved
    }

    /// Drop a known address (not one connected now, nor one the user added by hand).
    pub fn forget_address(&mut self, key: &str) -> bool {
        if self.connected.contains(key) || self.added_nodes.contains(key) {
            return false;
        }
        match self.peers.get(key) {
            Some(r) if !r.ephemeral => {
                self.prune_peer(key);
                true
            }
            _ => false,
        }
    }

    /// Save the reliability of a connection's node id (called when the connection closes).
    pub fn remember_identity_score(&mut self, conn_key: &str) {
        let Some(info) = self.conn_info.get(conn_key) else { return };
        let (Some(id), Some(dk)) = (info.node_id.clone(), info.dial_key.clone()) else { return };
        if let Some(r) = self.peers.get(&dk).filter(|r| !r.ephemeral) {
            let score = r.reliability_score;
            self.identity.set_reliability(&id, score);
        }
    }

    pub fn get_addr_sample(&mut self) -> Vec<PeerRecord> {
        self.addrman.get_addr(&self.peers, ADDR_MAX_COUNT, ADDR_MAX_PERCENT)
    }

    #[must_use]
    pub fn get_peer_count(&self) -> usize {
        self.peers.values().filter(|p| !p.ephemeral).count()
    }

    pub fn cleanup_dead_peers(&mut self, max_age_days: f64) {
        let t = now();
        let max_age = max_age_days * 24.0 * 3600.0;
        let old: Vec<String> = self.peers.iter().filter(|(_, p)| t - p.last_seen as f64 > max_age).map(|(k, _)| k.clone()).collect();
        for k in &old {
            self.prune_peer(k);
        }
        let mut peers = std::mem::take(&mut self.peers);
        self.addrman.cleanup(&mut peers);
        self.peers = peers;
    }

    pub fn stats(&mut self) -> PeerStats {
        let (new, tried, _) = self.addrman.info();
        let banned = self.banman.list().len();
        let score = |p: &PeerRecord| p.reliability_score;
        PeerStats {
            total_peers: self.get_peer_count(),
            connected_peers: self.connected.len(),
            good_peers: self.peers.values().filter(|p| score(p) > 0.5).count(),
            high_reliability: self.peers.values().filter(|p| score(p) > 0.8).count(),
            medium_reliability: self.peers.values().filter(|p| score(p) > 0.3 && score(p) <= 0.8).count(),
            low_reliability: self.peers.values().filter(|p| score(p) <= 0.3).count(),
            new,
            tried,
            banned,
        }
    }

    pub fn record_bytes_sent(&mut self, key: &str, name: &str, n: usize) {
        let t = self.traffic.entry(key.to_owned()).or_default();
        t.bytes_sent += n as u64;
        *t.sent_per_msg.entry(name.to_owned()).or_insert(0) += n as u64;
    }

    pub fn record_bytes_recv(&mut self, key: &str, name: &str, n: usize) {
        let t = self.traffic.entry(key.to_owned()).or_default();
        t.bytes_recv += n as u64;
        *t.recv_per_msg.entry(name.to_owned()).or_insert(0) += n as u64;
    }

    /// A random sample of dialable records (used to seed tests and `getaddr` fallbacks).
    pub fn random_peers(&self, count: usize, rng: &mut Rng) -> Vec<PeerRecord> {
        let mut v = self.get_peers(100);
        rng.shuffle(&mut v);
        v.truncate(count);
        v
    }

    /// `default ban time` re-export for callers.
    #[must_use]
    pub const fn default_ban_seconds() -> f64 {
        DEFAULT_BAN_SECONDS
    }

    /// Is this record in the `tried` table?
    #[must_use]
    pub fn is_tried(&self, key: &str) -> bool {
        self.peers.get(key).is_some_and(|r| r.table == Some(Table::Tried))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_peer_rules() {
        let mut b = PeerBook::open(None, 10110);
        assert!(b.add_peer("8.8.8.8", 10110, None, 0, false, None));
        assert!(!b.add_peer("nonsense", 10110, None, 0, false, None));
        assert!(!b.add_peer("8.8.4.4", 0, None, 0, false, None));
        assert!(!b.add_peer("127.0.0.1", 10110, None, 0, false, None), "ourselves");
        assert!(b.add_peer("127.0.0.1", 10999, None, 0, false, None), "typed by the user: kept");
        assert!(!b.add_peer("192.168.1.5", 10110, None, 0, true, Some(now() as i64)), "gossip must be routable");
        let old = now() as i64 - 40 * 24 * 3600;
        assert!(!b.add_peer("9.9.9.9", 10110, Some("1.1.1.1"), 0, true, Some(old)), "gossip not seen for a month");
        assert!(b.add_peer("9.9.9.9", 10110, Some("1.1.1.1"), 5, true, Some(now() as i64)));
        assert_eq!(b.peers["9.9.9.9:10110"].services, 5);
        assert_eq!(b.get_peer_count(), 3);
    }

    #[test]
    fn inbound_peers_are_remembered_by_their_listening_port() {
        let mut b = PeerBook::open(None, 10110);
        let real = b.register_inbound("8.8.8.8", 54321, Some(10110), 77);
        assert_eq!(real.as_deref(), Some("8.8.8.8:10110"));
        assert!(b.peers["8.8.8.8:54321"].ephemeral);
        assert!(!b.peers["8.8.8.8:10110"].ephemeral);
        assert_eq!(b.peers["8.8.8.8:10110"].height, 77);
        assert!(b.register_inbound("8.8.4.4", 5, None, 0).is_none());
        b.mark_connected("8.8.8.8", 54321);
        b.mark_disconnected("8.8.8.8", 54321);
        assert!(!b.peers.contains_key("8.8.8.8:54321"), "the connection-only entry goes with the connection");
    }

    #[test]
    fn dial_back_off_and_reservation() {
        let mut b = PeerBook::open(None, 10110);
        b.add_peer("8.8.8.8", 10110, None, 0, false, None);
        let t = now();
        assert_eq!(b.get_dial_candidates(t).len(), 1);
        assert!(b.begin_dial("8.8.8.8:10110"));
        assert!(!b.begin_dial("8.8.8.8:10110"));
        assert!(b.get_dial_candidates(t).is_empty(), "being dialed");
        b.end_dial("8.8.8.8:10110");
        b.mark_failed("8.8.8.8", 10110);
        assert!(b.get_dial_candidates(t).is_empty(), "inside the back-off window");
        assert_eq!(b.get_dial_candidates(t + 1000.0).len(), 1);
        b.mark_connected("8.8.8.8", 10110);
        assert!(b.get_dial_candidates(t + 1000.0).is_empty(), "connected");
        assert!(b.is_tried("8.8.8.8:10110"));
    }

    #[test]
    fn bans_close_live_connections_and_persist_peers() {
        let dir = std::env::temp_dir().join(format!("tcrs-book-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut b = PeerBook::open(Some(&dir), 10110);
        b.add_peer("8.8.8.8", 10110, None, 3, false, None);
        b.mark_connected("8.8.8.8", 10110);
        let (net, closed) = b.ban_address("8.8.8.8", Some(60.0), "test", false).unwrap();
        assert_eq!(net, "8.8.8.8");
        assert_eq!(closed, vec!["8.8.8.8:10110".to_owned()]);
        b.flush();
        let again = PeerBook::open(Some(&dir), 10110);
        assert_eq!(again.peers["8.8.8.8:10110"].services, 3);
        assert_eq!(again.addrman.key, b.addrman.key);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
