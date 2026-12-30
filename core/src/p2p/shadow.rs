// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Sans-IO like [`super::session`]: the caller (a socket loop, a test) moves bytes and the clock in and writes the bytes that
//! come out.
//!
//! What the shadow does with a message: BLOCK is parsed (the wire flavour) and submitted to the storage node, and the
//! outcome is recorded as a [`Verdict`] with the block hash; GETBLOCKS asked of us is answered by nobody (the shadow
//! serves nothing); INV, TX, ADDR and everything else is counted and dropped (nothing is relayed or stored).

use std::collections::BTreeMap;

use crate::consensus::block::{Block, ParserFlavor};
use crate::storage::fault::Faults;
use crate::storage::node::{StorageNode, SubmitOutcome};

use super::messages::getblocks_message;
use super::protocol::MSG_BLOCK;
use super::session::{Out, Session};

pub const SYNC_BATCH: u64 = 500;
/// Failed requests in a row before the round is given up (`MAX_FAILED_CHUNKS`).
pub const MAX_FAILED_CHUNKS: u32 = 6;
/// Seconds without progress after which a burst that did move the height is considered over (`BURST_QUIET`).
pub const BURST_QUIET: f64 = 10.0;
/// Seconds without any progress after which a request is considered lost (`IDLE_LIMIT`).
pub const IDLE_LIMIT: f64 = 60.0;

/// What the storage node (or the parser) said about one received block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerdictKind {
    /// The payload did not parse as a block.
    Unparsable,
    AlreadyKnown,
    Orphan,
    Rejected,
    SideBranch,
    Activated,
    /// The storage node failed (I/O or corruption): the shadow stops.
    StorageError,
}

impl VerdictKind {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unparsable => "unparsable",
            Self::AlreadyKnown => "already_known",
            Self::Orphan => "orphan",
            Self::Rejected => "rejected",
            Self::SideBranch => "side_branch",
            Self::Activated => "activated",
            Self::StorageError => "storage_error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub hash: Option<[u8; 32]>,
    /// The height of our tip BEFORE the block was judged.
    pub tip_height_before: u64,
    pub kind: VerdictKind,
    pub detail: String,
}

/// The state of the block sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncState {
    /// No peer height known yet, or the peer is not ahead.
    Idle,
    Syncing,
    /// Our height reached the peer's.
    Complete,
    /// `MAX_FAILED_CHUNKS` requests in a row brought nothing.
    Stalled,
}

#[derive(Debug, Clone, Copy)]
struct Request {
    /// The height when the request went out.
    height: u64,
    last_height: u64,
    last_progress: f64,
}

/// What the caller has to do after a call.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reaction {
    /// Write these bytes to the peer, in order.
    pub send: Vec<u8>,
    /// Close the connection.
    pub close: bool,
}

/// The shadow node.
pub struct Shadow {
    session: Session,
    node: StorageNode,
    verdicts: Vec<Verdict>,
    ignored: BTreeMap<u8, u64>,
    target: Option<u64>,
    request: Option<Request>,
    failed: u32,
    state: SyncState,
    requests_sent: u64,
    stopped: Option<String>,
}

fn height_i32(node: &StorageNode) -> i32 {
    node.tip()
        .map_or(0, |t| i32::try_from(t.height).unwrap_or(i32::MAX))
}

impl Shadow {
    #[must_use]
    pub fn new(session: Session, node: StorageNode) -> Self {
        Self {
            session,
            node,
            verdicts: Vec::new(),
            ignored: BTreeMap::new(),
            target: None,
            request: None,
            failed: 0,
            state: SyncState::Idle,
            requests_sent: 0,
            stopped: None,
        }
    }

    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.session
    }
    #[must_use]
    pub const fn node(&self) -> &StorageNode {
        &self.node
    }
    #[must_use]
    pub fn verdicts(&self) -> &[Verdict] {
        &self.verdicts
    }
    /// Messages that were dropped, by type.
    #[must_use]
    pub const fn ignored(&self) -> &BTreeMap<u8, u64> {
        &self.ignored
    }
    #[must_use]
    pub const fn state(&self) -> SyncState {
        self.state
    }
    #[must_use]
    pub const fn requests_sent(&self) -> u64 {
        self.requests_sent
    }
    /// Why the shadow stopped on its own (a storage error), if it did.
    #[must_use]
    pub fn stopped(&self) -> Option<&str> {
        self.stopped.as_deref()
    }
    #[must_use]
    pub const fn target(&self) -> Option<u64> {
        self.target
    }

    fn my_height(&self) -> u64 {
        self.node.tip().map_or(0, |t| t.height)
    }

    fn absorb(&mut self, outs: Vec<Out>, r: &mut Reaction) {
        for o in outs {
            match o {
                Out::Send { bytes, .. } => r.send.extend(bytes),
                Out::Close { .. } | Out::Ban => r.close = true,
                Out::PeerVersion => {
                    if let Some(h) = self.session.info().height {
                        self.raise_target(h);
                    }
                }
                Out::PeerHeight(h) => self.raise_target(h),
                Out::Message { msg_type, payload } => {
                    if msg_type == MSG_BLOCK {
                        self.on_block(&payload);
                    } else {
                        let c = self.ignored.entry(msg_type).or_insert(0);
                        *c = c.saturating_add(1);
                    }
                }
                Out::Misbehave { .. } | Out::Rtt(_) | Out::Identity(_) | Out::SyncWanted => {}
            }
        }
    }

    fn raise_target(&mut self, h: i32) {
        if let Ok(h) = u64::try_from(h) {
            if self.target.is_none_or(|t| h > t) {
                self.target = Some(h);
            }
        }
    }

    fn on_block(&mut self, payload: &[u8]) {
        let before = self.my_height();
        if self.stopped.is_some() {
            return;
        }
        let block = match Block::parse(payload, 0, ParserFlavor::Wire) {
            Ok((b, _)) => b,
            Err(e) => {
                self.verdicts.push(Verdict {
                    hash: None,
                    tip_height_before: before,
                    kind: VerdictKind::Unparsable,
                    detail: e.to_string(),
                });
                return;
            }
        };
        let hash = block.hash();
        let (kind, detail) = match self.node.submit_block(&block, payload, &Faults::none()) {
            Ok(SubmitOutcome::AlreadyKnown) => (VerdictKind::AlreadyKnown, String::new()),
            Ok(SubmitOutcome::Orphan) => (VerdictKind::Orphan, String::new()),
            Ok(SubmitOutcome::Rejected(why)) => (VerdictKind::Rejected, why),
            Ok(SubmitOutcome::SideBranch(_)) => (VerdictKind::SideBranch, String::new()),
            Ok(SubmitOutcome::Activated(_)) => (VerdictKind::Activated, String::new()),
            Err(e) => {
                let why = format!("{e:?}");
                self.stopped = Some(why.clone());
                (VerdictKind::StorageError, why)
            }
        };
        self.verdicts.push(Verdict {
            hash: Some(hash),
            tip_height_before: before,
            kind,
            detail,
        });
    }

    /// The first bytes of the connection (VERSION and IDENTITY).
    pub fn open(&mut self, now: f64) -> Reaction {
        let mut r = Reaction::default();
        let outs = self
            .session
            .start(i32::try_from(self.my_height()).unwrap_or(0), now);
        self.absorb(outs, &mut r);
        r
    }

    /// Bytes arrived from the peer.
    pub fn on_read(&mut self, data: &[u8], now: f64, mono: f64) -> Reaction {
        let mut r = Reaction::default();
        let h = height_i32(&self.node);
        // the shadow serves nobody: no GETBLOCKS is ever allowed
        let outs = self
            .session
            .receive(data, h, usize::MAX, now, mono, &mut || false);
        self.absorb(outs, &mut r);
        let more = self.poll_sync(now);
        r.send.extend(more);
        r
    }

    /// The peer closed the connection.
    pub fn on_eof(&mut self) -> Reaction {
        let mut r = Reaction::default();
        let outs = self.session.eof();
        self.absorb(outs, &mut r);
        r
    }

    /// The socket timed out or a timer ticked: handshake timeout, keep-alive PING and the sync decision.
    pub fn on_timer(&mut self, now: f64, socket_timed_out: bool) -> Reaction {
        let mut r = Reaction::default();
        let h = height_i32(&self.node);
        if socket_timed_out {
            let outs = self.session.idle_timeout(h, now);
            self.absorb(outs, &mut r);
        }
        let outs = self.session.keepalive(h, now);
        self.absorb(outs, &mut r);
        let more = self.poll_sync(now);
        r.send.extend(more);
        r
    }

    fn send_request(&mut self, now: f64) -> Vec<u8> {
        let cur = self.my_height();
        self.requests_sent = self.requests_sent.saturating_add(1);
        self.request = Some(Request {
            height: cur,
            last_height: cur,
            last_progress: now,
        });
        self.state = SyncState::Syncing;
        let start = u32::try_from(cur.saturating_add(1)).unwrap_or(u32::MAX);
        getblocks_message(start)
    }

    /// One pass of the sync loop: the bytes of a GETBLOCKS to send now, or none.
    pub fn poll_sync(&mut self, now: f64) -> Vec<u8> {
        if self.stopped.is_some() || self.session.is_closed() || self.state == SyncState::Stalled {
            return Vec::new();
        }
        let Some(target) = self.target else {
            return Vec::new();
        };
        let cur = self.my_height();
        if cur >= target {
            self.state = SyncState::Complete;
            self.request = None;
            return Vec::new();
        }
        let Some(mut req) = self.request else {
            return self.send_request(now);
        };
        if cur.saturating_sub(req.height) >= SYNC_BATCH {
            self.failed = 0;
            return self.send_request(now);
        }
        if cur != req.last_height {
            req.last_height = cur;
            req.last_progress = now;
            self.request = Some(req);
        }
        let quiet = now - req.last_progress;
        if (cur > req.height && quiet > BURST_QUIET) || quiet > IDLE_LIMIT {
            if cur > req.height {
                self.failed = 0;
            } else {
                self.failed = self.failed.saturating_add(1);
                if self.failed >= MAX_FAILED_CHUNKS {
                    self.state = SyncState::Stalled;
                    return Vec::new();
                }
            }
            return self.send_request(now);
        }
        Vec::new()
    }
}
