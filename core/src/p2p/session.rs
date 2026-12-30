// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Sans-IO: the caller moves bytes (`receive`), timer ticks (`idle_timeout`, `keepalive`) and the clock in, and
//! carries out the returned `Out` values. Nothing here reads a clock, opens a socket or spends a random number.
//!
//! Messages that were already in the read when the link closed are still handled.

use super::messages::{
    getaddr_message, identity_message, parse_ping, parse_ping_height, parse_version, ping_message,
    pong_message, verack_message, version_message, Ip16, VersionArgs,
};
use super::protocol::{
    rate_limit, HANDSHAKE_TIMEOUT, MSG_BLOCK, MSG_GETADDR, MSG_GETBLOCKS, MSG_IDENTITY, MSG_PING, MSG_PONG,
    MSG_VERACK, MSG_VERSION, NODE_ID_LEN, PING_INTERVAL, PROTOCOL_VERSION,
};
use super::wire::{pack, unpack_all};

pub const BAN_THRESHOLD: u32 = 100;
pub const SERVICE_P2P_V2: u64 = 1 << 13;
/// A node with fewer known addresses than this asks every new outbound peer for addresses at once.
pub const GETADDR_ADDRESS_BOOK_LIMIT: usize = 1000;

#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    rate: f64,
    tokens: f64,
    stamp: f64,
}

impl TokenBucket {
    #[must_use]
    pub const fn new(capacity: f64, rate: f64, now: f64) -> Self {
        Self {
            capacity,
            rate,
            tokens: capacity,
            stamp: now,
        }
    }

    /// `take(cost)`: refill, then pay if the bucket can.
    pub fn take(&mut self, cost: f64, now: f64) -> bool {
        let refilled = self.tokens + (now - self.stamp) * self.rate;
        self.tokens = if refilled < self.capacity {
            refilled
        } else {
            self.capacity
        };
        self.stamp = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Who opened the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// What this node announces about itself (constant for the life of the node).
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub nonce: u64,
    pub node_id: [u8; 32],
    pub services: u64,
    pub user_agent: String,
    /// The port this node listens on (`addr_from`).
    pub listen_port: u16,
    pub local_ip: Ip16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerInfo {
    pub got_version: bool,
    pub version: Option<i32>,
    pub services: Option<u64>,
    pub user_agent: Option<String>,
    pub height: Option<i32>,
    pub node_id: Option<[u8; 32]>,
    /// The port the peer says it listens on (`addr_from` of its VERSION).
    pub listen_port: Option<u16>,
}

/// An effect for the caller to carry out, or a fact for it to know.
#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    /// Write these bytes (one complete frame) to the peer.
    Send { msg_type: u8, bytes: Vec<u8> },
    /// The score of this connection went up (already counted in the session). The node-level score of the node id
    /// has to be raised by the caller.
    Misbehave { score: u32, reason: String },
    /// This connection reached `BAN_THRESHOLD`: ban the peer's address (24 h) and close every link from it.
    Ban,
    /// Close the connection.
    Close { reason: String },
    /// A VERSION was accepted; `info()` holds what it said.
    PeerVersion,
    /// The peer is at least at this height (a PING or PONG of a v2 peer carried it; never negative).
    PeerHeight(i32),
    /// The round trip time measured by a PONG, in seconds.
    Rtt(f64),
    /// The peer announced this node id (accepted on this connection; the caller checks bans and duplicates).
    Identity([u8; 32]),
    /// The peer is ahead of us: wake the block sync.
    SyncWanted,
    /// A message the session does not handle itself.
    Message { msg_type: u8, payload: Vec<u8> },
}

/// One connection.
#[derive(Debug)]
pub struct Session {
    cfg: SessionConfig,
    direction: Direction,
    peer_ip: Ip16,
    peer_port: u16,
    info: PeerInfo,
    buffer: Vec<u8>,
    msg_bucket: TokenBucket,
    score: u32,
    closed: bool,
    banned: bool,
    sync_wanted: bool,
    served_sync: bool,
    connected_at: f64,
    last_recv: f64,
    last_ping: f64,
    last_rtt: Option<f64>,
}

impl Session {
    /// A connection that has just been opened.
    #[must_use]
    pub fn new(
        cfg: SessionConfig,
        direction: Direction,
        peer_ip: Ip16,
        peer_port: u16,
        now: f64,
        mono: f64,
    ) -> Self {
        let (burst, refill) = rate_limit("msg").unwrap_or((3_000.0, 600.0));
        Self {
            cfg,
            direction,
            peer_ip,
            peer_port,
            info: PeerInfo::default(),
            buffer: Vec::new(),
            msg_bucket: TokenBucket::new(burst, refill, mono),
            score: 0,
            closed: false,
            banned: false,
            sync_wanted: false,
            served_sync: false,
            connected_at: now,
            last_recv: now,
            last_ping: 0.0,
            last_rtt: None,
        }
    }

    #[must_use]
    pub const fn info(&self) -> &PeerInfo {
        &self.info
    }
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
    #[must_use]
    pub const fn is_banned(&self) -> bool {
        self.banned
    }
    #[must_use]
    pub const fn score(&self) -> u32 {
        self.score
    }
    #[must_use]
    pub const fn sync_wanted(&self) -> bool {
        self.sync_wanted
    }
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.direction
    }
    #[must_use]
    pub const fn last_recv(&self) -> f64 {
        self.last_recv
    }
    #[must_use]
    pub const fn last_rtt(&self) -> Option<f64> {
        self.last_rtt
    }

    /// Whether this connection was marked as a block-fetch link of an old node.
    #[must_use]
    pub const fn served_sync(&self) -> bool {
        self.served_sync
    }

    /// A connection that only served blocks to an old node (it never sent VERSION): it is exempt from the handshake
    /// timeout and from keep-alive (`served_sync`).
    pub const fn mark_served_sync(&mut self) {
        self.served_sync = true;
    }

    pub fn set_score(&mut self, score: u32) {
        if score > self.score {
            self.score = score;
        }
    }

    fn peer_is_v2(&self) -> bool {
        let s = self.info.services.unwrap_or(0);
        s != 0 && s & SERVICE_P2P_V2 != 0
    }

    fn send(&self, out: &mut Vec<Out>, msg_type: u8, bytes: Vec<u8>) {
        if !self.closed {
            out.push(Out::Send { msg_type, bytes });
        }
    }

    fn version_bytes(&self, my_height: i32, timestamp: i64) -> Vec<u8> {
        let mut a = VersionArgs::new(my_height, &self.cfg.user_agent, self.cfg.nonce, timestamp);
        a.version = PROTOCOL_VERSION;
        a.services = self.cfg.services;
        a.addr_recv = (self.peer_ip, self.peer_port);
        a.addr_from = (self.cfg.local_ip, self.cfg.listen_port);
        version_message(&a)
    }

    /// What is sent when the connection opens, on either side: VERSION and IDENTITY.
    pub fn start(&mut self, my_height: i32, now: f64) -> Vec<Out> {
        let mut out = Vec::new();
        let ts = f64_to_i64(now);
        self.send(&mut out, MSG_VERSION, self.version_bytes(my_height, ts));
        self.send(&mut out, MSG_IDENTITY, identity_message(&self.cfg.node_id));
        out
    }

    fn misbehave(&mut self, out: &mut Vec<Out>, score: u32, reason: &str) {
        self.score = self.score.saturating_add(score);
        out.push(Out::Misbehave {
            score,
            reason: reason.to_string(),
        });
        if self.score >= BAN_THRESHOLD {
            self.banned = true;
            out.push(Out::Ban);
            self.close_link(out, "banned");
        }
    }

    /// `disconnect_peer`: the socket is closed now, the receive loop notices later. Messages that were already in the
    /// same read are still handled (without any send succeeding).
    fn close_link(&mut self, out: &mut Vec<Out>, reason: &str) {
        if !self.closed {
            self.closed = true;
            out.push(Out::Close {
                reason: reason.to_string(),
            });
        }
    }

    /// `recv` returned nothing: the peer closed the connection.
    pub fn eof(&mut self) -> Vec<Out> {
        let mut out = Vec::new();
        self.close_link(&mut out, "closed by peer");
        out
    }

    /// The bytes that came from the socket. `my_height` is our chain height, `address_book` the number of known
    /// addresses (`get_peer_count`), `now` the wall clock and `mono` the monotonic clock. `allow_getblocks` is the
    /// per-ADDRESS limiter of GETBLOCKS (it lives at node level because old nodes ask for every chunk on a new
    /// connection); it is asked once per GETBLOCKS of at least 4 bytes.
    pub fn receive(
        &mut self,
        data: &[u8],
        my_height: i32,
        address_book: usize,
        now: f64,
        mono: f64,
        allow_getblocks: &mut dyn FnMut() -> bool,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        if self.closed {
            return out;
        }
        self.buffer.extend_from_slice(data);
        let (messages, rest) = match unpack_all(&self.buffer) {
            Ok(v) => v,
            Err(e) => {
                // `OversizedMessage`: score 100 and the loop ends
                self.buffer.clear();
                self.misbehave(&mut out, 100, &e.to_string());
                self.close_link(&mut out, &format!("protocol violation: {e}"));
                return out;
            }
        };
        self.buffer = rest;
        self.last_recv = now;
        for (msg_type, payload) in messages {
            // A BLOCK message is the answer to a GETBLOCKS we sent and costs a proof of work check to refuse.
            let cost = if msg_type == MSG_BLOCK { 0.0 } else { 1.0 };
            if !self.msg_bucket.take(cost, mono) {
                self.misbehave(&mut out, 100, "message flood");
                self.close_link(&mut out, "message flood");
                return out;
            }
            self.handle(
                &mut out,
                msg_type,
                payload,
                (my_height, address_book, now),
                allow_getblocks,
            );
        }
        out
    }

    fn handle(
        &mut self,
        out: &mut Vec<Out>,
        msg_type: u8,
        payload: Vec<u8>,
        (my_height, address_book, now): (i32, usize, f64),
        allow_getblocks: &mut dyn FnMut() -> bool,
    ) {
        match msg_type {
            MSG_VERSION => self.on_version(out, &payload, my_height, address_book),
            MSG_VERACK => {}
            MSG_IDENTITY => self.on_identity(out, &payload),
            MSG_PING => self.on_ping(out, &payload, my_height),
            MSG_PONG => self.on_pong(out, &payload, now),
            MSG_GETBLOCKS => {
                // A connection that never sent VERSION is an old node fetching blocks (`served_sync`).
                if payload.len() >= 4 && allow_getblocks() && !self.closed {
                    if !self.info.got_version {
                        self.served_sync = true;
                    }
                    out.push(Out::Message { msg_type, payload });
                }
            }
            _ => out.push(Out::Message { msg_type, payload }),
        }
    }

    fn on_version(
        &mut self,
        out: &mut Vec<Out>,
        payload: &[u8],
        my_height: i32,
        address_book: usize,
    ) {
        let data = parse_version(payload);
        let remote_height = data.height.unwrap_or(0);
        // a matching nonce is a connection to ourselves
        if data.nonce.is_some_and(|n| n == self.cfg.nonce) {
            self.close_link(out, "connected to ourselves (same nonce)");
            return;
        }
        if self.info.got_version {
            self.misbehave(out, 1, "duplicate VERSION");
            return;
        }
        self.info.version = Some(data.version.unwrap_or(0));
        self.info.services = Some(data.services.unwrap_or(0));
        self.info.user_agent = Some(data.user_agent.unwrap_or_default());
        self.info.height = Some(remote_height);
        self.info.listen_port = data.addr_from.map(|a| a.port);
        self.info.got_version = true;
        out.push(Out::PeerVersion);
        if remote_height > my_height {
            self.sync_wanted = true;
            out.push(Out::SyncWanted);
        }
        self.send(out, MSG_VERACK, verack_message());
        if self.direction == Direction::Outbound && address_book < GETADDR_ADDRESS_BOOK_LIMIT {
            self.send(out, MSG_GETADDR, getaddr_message());
        }
    }

    fn on_identity(&mut self, out: &mut Vec<Out>, payload: &[u8]) {
        if self.info.node_id.is_some() {
            self.misbehave(out, 1, "duplicate IDENTITY");
            return;
        }
        let Ok(id) = <[u8; 32]>::try_from(payload) else {
            self.misbehave(out, 20, &format!("IDENTITY of {} bytes", payload.len()));
            return;
        };
        debug_assert_eq!(NODE_ID_LEN, 32);
        if id == self.cfg.node_id {
            self.close_link(out, "connected to ourselves (same node id)");
            return;
        }
        self.info.node_id = Some(id);
        out.push(Out::Identity(id));
    }

    fn peer_height_seen(out: &mut Vec<Out>, payload: &[u8]) {
        if let Some(h) = parse_ping_height(payload) {
            if h >= 0 {
                out.push(Out::PeerHeight(h));
            }
        }
    }

    fn on_ping(&mut self, out: &mut Vec<Out>, payload: &[u8], my_height: i32) {
        if self.peer_is_v2() {
            let ts = parse_ping(payload);
            Self::peer_height_seen(out, payload);
            if let Some(ts) = ts {
                let bytes = pong_message(ts, Some(my_height));
                self.send(out, MSG_PONG, bytes);
                return;
            }
        }
        // an older peer: the payload is echoed unchanged
        self.send(out, MSG_PONG, pack(MSG_PONG, payload));
    }

    fn on_pong(&mut self, out: &mut Vec<Out>, payload: &[u8], now: f64) {
        // `if sent_ts:` is false for 0.0 and true for NaN
        if let Some(ts) = parse_ping(payload) {
            if ts != 0.0 {
                let rtt = now - ts;
                self.last_rtt = Some(rtt);
                out.push(Out::Rtt(rtt));
            }
        }
        if self.peer_is_v2() {
            Self::peer_height_seen(out, payload);
        }
    }

    /// The 30 s socket timeout of the receive loop: a peer that never sent VERSION is dropped after
    /// `HANDSHAKE_TIMEOUT`, any other gets a keep-alive PING.
    pub fn idle_timeout(&mut self, my_height: i32, now: f64) -> Vec<Out> {
        let mut out = Vec::new();
        if self.closed {
            return out;
        }
        if !self.info.got_version
            && !self.served_sync
            && now - self.connected_at > f64::from(HANDSHAKE_TIMEOUT)
        {
            self.close_link(&mut out, &format!("no VERSION within {HANDSHAKE_TIMEOUT}s"));
            return out;
        }
        let h = self.peer_is_v2().then_some(my_height);
        self.send(&mut out, MSG_PING, ping_message(now, h));
        out
    }

    pub fn keepalive(&mut self, my_height: i32, now: f64) -> Vec<Out> {
        let mut out = Vec::new();
        if self.closed || self.served_sync || !self.info.got_version {
            return out;
        }
        if now - self.last_ping < f64::from(PING_INTERVAL) {
            return out;
        }
        self.last_ping = now;
        let h = self.peer_is_v2().then_some(my_height);
        self.send(&mut out, MSG_PING, ping_message(now, h));
        out
    }
}

fn f64_to_i64(x: f64) -> i64 {
    #[allow(clippy::cast_possible_truncation)]
    {
        x as i64
    }
}
