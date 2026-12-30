// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Node-level identity registry (P7-03b): which connections are open, which node id each one announced, and what
//! happens when the same node shows up twice.
//!
//! Sans-IO and deterministic: no thread, no sleep, no clock of its own. The caller feeds events (an IDENTITY was
//! accepted on a connection, data was heard from a connection, a connection closed, time passed) and carries out the
//! returned [`Action`]s (send a PING, close a link, bind an identity).
//!
//! The way they are reached is decided Bitcoin-Core style: a message-driven state machine with explicit deadlines instead of a
//! helper thread that sleeps, and at most ONE pending duplicate decision per node id; a further link of the same node that
//! arrives while a decision is pending is refused at once (Core refuses what it cannot place, it never queues racing
//! decisions).

use std::collections::BTreeMap;

use super::session::Direction;

/// Identifies one connection for the life of the process (the caller's choice).
pub type ConnId = u64;

/// Seconds the old link of a duplicate gets to answer the probe (`DUPLICATE_PROBE_SECONDS`).
pub const DUPLICATE_PROBE_SECONDS: f64 = 6.0;

/// What the caller has to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send a PING to this link: any data heard from it afterwards proves that it is alive.
    Probe { conn: ConnId },
    /// Close this link.
    Close { conn: ConnId, reason: String },
    Bind { conn: ConnId, node_id: [u8; 32] },
}

#[derive(Debug, Clone)]
struct Link {
    direction: Direction,
    node_id: Option<[u8; 32]>,
    bound: bool,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    new: ConnId,
    old: ConnId,
    started: f64,
    deadline: f64,
}

/// The connections of this node and their identities.
#[derive(Debug)]
pub struct Registry {
    local_id: [u8; 32],
    links: BTreeMap<ConnId, Link>,
    pending: BTreeMap<[u8; 32], Pending>,
}

impl Registry {
    #[must_use]
    pub const fn new(local_id: [u8; 32]) -> Self {
        Self {
            local_id,
            links: BTreeMap::new(),
            pending: BTreeMap::new(),
        }
    }

    /// A connection was opened.
    pub fn add_link(&mut self, conn: ConnId, direction: Direction) {
        self.links.insert(
            conn,
            Link {
                direction,
                node_id: None,
                bound: false,
            },
        );
    }

    /// A link that already holds a node id (restored state, tests). It is not "bound" until an identity is bound.
    pub fn add_link_with_id(&mut self, conn: ConnId, direction: Direction, node_id: [u8; 32]) {
        self.links.insert(
            conn,
            Link {
                direction,
                node_id: Some(node_id),
                bound: false,
            },
        );
    }

    #[must_use]
    pub fn is_open(&self, conn: ConnId) -> bool {
        self.links.contains_key(&conn)
    }

    /// The node id this link holds (set when an identity was accepted on it).
    #[must_use]
    pub fn node_id(&self, conn: ConnId) -> Option<[u8; 32]> {
        self.links.get(&conn).and_then(|l| l.node_id)
    }

    /// Whether the identity of this link was bound to its address.
    #[must_use]
    pub fn is_bound(&self, conn: ConnId) -> bool {
        self.links.get(&conn).is_some_and(|l| l.bound)
    }

    /// The open links, in ascending order.
    #[must_use]
    pub fn open_links(&self) -> Vec<ConnId> {
        self.links.keys().copied().collect()
    }

    /// The next time [`Registry::tick`] has something to decide, if any.
    #[must_use]
    pub fn next_deadline(&self) -> Option<f64> {
        self.pending.values().map(|p| p.deadline).reduce(f64::min)
    }

    fn accept(&mut self, conn: ConnId, node_id: [u8; 32], out: &mut Vec<Action>) {
        if let Some(l) = self.links.get_mut(&conn) {
            l.node_id = Some(node_id);
            l.bound = true;
            out.push(Action::Bind { conn, node_id });
        }
    }

    /// The session of `conn` accepted an IDENTITY (length and own-id checks are the session's). `banned`: the node id
    /// is banned (the ban book is the caller's).
    pub fn on_identity(
        &mut self,
        conn: ConnId,
        node_id: [u8; 32],
        banned: bool,
        now: f64,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        match self.links.get(&conn) {
            // an unknown link, or one that already holds an identity (the session scores the repeat): nothing to do
            None => return out,
            Some(l) if l.node_id.is_some() => return out,
            Some(_) => {}
        }
        if banned {
            out.push(Action::Close {
                conn,
                reason: "its node id is banned".to_string(),
            });
            return out;
        }
        let other = self
            .links
            .iter()
            .find(|(_, l)| l.node_id == Some(node_id))
            .map(|(k, _)| *k);
        let Some(old) = other else {
            self.accept(conn, node_id, &mut out);
            return out;
        };
        if self.pending.contains_key(&node_id) {
            // a decision about this node is already running: refuse the newcomer.
            out.push(Action::Close {
                conn,
                reason: "a duplicate of this node is already being decided".to_string(),
            });
            return out;
        }
        self.pending.insert(
            node_id,
            Pending {
                new: conn,
                old,
                started: now,
                deadline: now + DUPLICATE_PROBE_SECONDS,
            },
        );
        out.push(Action::Probe { conn: old });
        out
    }

    /// Data was heard from `conn` (any bytes).
    pub fn heard(&mut self, conn: ConnId, now: f64) -> Vec<Action> {
        let hit = self
            .pending
            .iter()
            .find(|(_, p)| p.old == conn && now >= p.started && now < p.deadline)
            .map(|(id, p)| (*id, *p));
        match hit {
            Some((id, p)) => self.decide(id, p, true),
            None => Vec::new(),
        }
    }

    /// Time passed: a probe whose window is over decides "dead".
    pub fn tick(&mut self, now: f64) -> Vec<Action> {
        let due: Vec<([u8; 32], Pending)> = self
            .pending
            .iter()
            .filter(|(_, p)| now >= p.deadline)
            .map(|(id, p)| (*id, *p))
            .collect();
        let mut out = Vec::new();
        for (id, p) in due {
            out.extend(self.decide(id, p, false));
        }
        out
    }

    /// `conn` is closed (by us or by the peer).
    pub fn closed(&mut self, conn: ConnId) -> Vec<Action> {
        self.links.remove(&conn);
        let hit = self
            .pending
            .iter()
            .find(|(_, p)| p.new == conn || p.old == conn)
            .map(|(id, p)| (*id, *p));
        let Some((id, p)) = hit else {
            return Vec::new();
        };
        if p.new == conn {
            // the newcomer is gone: nothing to decide, the old link stays as it is
            self.pending.remove(&id);
            return Vec::new();
        }
        // the old link is gone: it did not answer, the newcomer replaces it
        self.decide(id, p, false)
    }

    fn decide(&mut self, id: [u8; 32], p: Pending, alive: bool) -> Vec<Action> {
        self.pending.remove(&id);
        let mut out = Vec::new();
        let keep_new = if alive {
            // two live links of one node: both sides must keep the SAME one, the link dialed by the node with the
            // smaller id (the same dialer twice: keep the old one)
            let dialer = |c: ConnId| -> [u8; 32] {
                match self.links.get(&c).map(|l| l.direction) {
                    Some(Direction::Inbound) => id,
                    _ => self.local_id,
                }
            };
            let (dn, dold) = (dialer(p.new), dialer(p.old));
            dn != dold && dn < dold
        } else {
            true
        };
        let loser = if keep_new { p.old } else { p.new };
        if self.links.contains_key(&loser) {
            out.push(Action::Close {
                conn: loser,
                reason: if alive {
                    "the node has two live links".to_string()
                } else {
                    "the old link of the node is dead".to_string()
                },
            });
        }
        if keep_new {
            self.accept(p.new, id, &mut out);
        }
        out
    }
}
