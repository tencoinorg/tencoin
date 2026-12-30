// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Pure bookkeeping: nothing here validates a transaction.

use super::protocol::TX_REQUEST_TIMEOUT;
use crate::consensus::tx::Transaction;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Txid = [u8; 32];

pub const KNOWN_PER_PEER: usize = 50_000;
pub const REJECT_MEMORY: f64 = 10.0 * 60.0;
pub const REJECT_MAX: usize = 20_000;

#[derive(Debug, Default, Clone, Copy)]
pub struct RelayCounters {
    pub inv_received: u64,
    pub requested: u64,
    pub tx_received: u64,
    pub tx_added: u64,
}

#[derive(Debug, Default)]
pub struct RelayState {
    known: BTreeMap<String, (BTreeSet<Txid>, VecDeque<Txid>)>,
    inflight: BTreeMap<Txid, (String, f64)>,
    rejected: BTreeMap<Txid, f64>,
    reject_order: VecDeque<Txid>,
    pub counters: RelayCounters,
}

impl RelayState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_known(&mut self, peer: &str, txid: Txid) {
        let (set, order) = self.known.entry(peer.to_owned()).or_default();
        if set.insert(txid) {
            order.push_back(txid);
        } else {
            order.retain(|t| *t != txid);
            order.push_back(txid);
        }
        while order.len() > KNOWN_PER_PEER {
            if let Some(old) = order.pop_front() {
                set.remove(&old);
            }
        }
    }

    #[must_use]
    pub fn is_known(&self, peer: &str, txid: &Txid) -> bool {
        self.known.get(peer).is_some_and(|(s, _)| s.contains(txid))
    }

    /// Should we ask for `txid` now (not recently rejected, not already requested)?
    pub fn want(&mut self, txid: &Txid, now: f64) -> bool {
        if let Some(t) = self.rejected.get(txid).copied() {
            if now - t < REJECT_MEMORY {
                return false;
            }
            self.rejected.remove(txid);
            self.reject_order.retain(|x| x != txid);
        }
        if let Some((_, at)) = self.inflight.get(txid) {
            if now - at < f64::from(TX_REQUEST_TIMEOUT) {
                return false;
            }
        }
        true
    }

    pub fn requested(&mut self, txid: Txid, peer: &str, now: f64) {
        self.inflight.insert(txid, (peer.to_owned(), now));
        self.counters.requested += 1;
    }

    pub fn received(&mut self, txid: &Txid) {
        self.inflight.remove(txid);
    }

    pub fn not_found(&mut self, peer: &str, txids: &[Txid]) {
        for t in txids {
            if self.inflight.get(t).is_some_and(|(p, _)| p == peer) {
                self.inflight.remove(t);
            }
        }
    }

    pub fn reject(&mut self, txid: Txid, now: f64) {
        if self.rejected.insert(txid, now).is_none() {
            self.reject_order.push_back(txid);
        }
        while self.rejected.len() > REJECT_MAX {
            if let Some(old) = self.reject_order.pop_front() {
                self.rejected.remove(&old);
            }
        }
    }

    pub fn clear_rejects(&mut self) {
        self.rejected.clear();
        self.reject_order.clear();
    }

    /// Forget a disconnected peer; what it was asked for may be requested from someone else.
    pub fn drop_peer(&mut self, peer: &str) {
        self.known.remove(peer);
        self.inflight.retain(|_, (p, _)| p != peer);
    }
}

pub const MAX_ORPHAN_TXS: usize = 100;
pub const MAX_ORPHAN_TX_BYTES: usize = 100_000;
pub const ORPHAN_TX_EXPIRY_SECONDS: f64 = 20.0 * 60.0;

#[derive(Debug, Clone)]
struct Orphan {
    tx: Transaction,
    peer: Option<String>,
    at: f64,
}

/// A small, BOUNDED pool of transactions whose parent is missing.
#[derive(Debug, Default)]
pub struct OrphanPool {
    orphans: BTreeMap<Txid, Orphan>,
    order: VecDeque<Txid>,
    by_parent: BTreeMap<Txid, BTreeSet<Txid>>,
}

impl OrphanPool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.orphans.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.orphans.is_empty()
    }

    #[must_use]
    pub fn contains(&self, txid: &Txid) -> bool {
        self.orphans.contains_key(txid)
    }

    #[must_use]
    pub fn txids(&self) -> Vec<Txid> {
        self.order.iter().copied().collect()
    }

    #[must_use]
    pub fn get(&self, txid: &Txid) -> Option<Transaction> {
        self.orphans.get(txid).map(|o| o.tx.clone())
    }

    /// Keep `tx`; false when it is already here or too big.
    pub fn add(&mut self, tx: &Transaction, peer: Option<&str>, now: f64) -> bool {
        let txid = tx.txid();
        if tx.serialize().len() > MAX_ORPHAN_TX_BYTES || self.orphans.contains_key(&txid) {
            return false;
        }
        self.expire(now);
        while self.orphans.len() >= MAX_ORPHAN_TXS {
            let Some(oldest) = self.order.front().copied() else { break };
            self.remove(&oldest);
        }
        self.orphans.insert(txid, Orphan { tx: tx.clone(), peer: peer.map(str::to_owned), at: now });
        self.order.push_back(txid);
        for i in &tx.vin {
            self.by_parent.entry(i.prev_txid).or_default().insert(txid);
        }
        true
    }

    pub fn remove(&mut self, txid: &Txid) -> bool {
        let Some(o) = self.orphans.remove(txid) else { return false };
        self.order.retain(|t| t != txid);
        for i in &o.tx.vin {
            if let Some(s) = self.by_parent.get_mut(&i.prev_txid) {
                s.remove(txid);
                if s.is_empty() {
                    self.by_parent.remove(&i.prev_txid);
                }
            }
        }
        true
    }

    /// The orphans that spend an output of `parent` (they stay until the caller removes them), in txid order.
    #[must_use]
    pub fn children_of(&self, parent: &Txid) -> Vec<Transaction> {
        self.by_parent
            .get(parent)
            .map(|s| s.iter().filter_map(|t| self.orphans.get(t).map(|o| o.tx.clone())).collect())
            .unwrap_or_default()
    }

    /// The distinct parent txids of `tx`, in input order.
    #[must_use]
    pub fn missing_parents(tx: &Transaction) -> Vec<Txid> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for i in &tx.vin {
            if seen.insert(i.prev_txid) {
                out.push(i.prev_txid);
            }
        }
        out
    }

    pub fn expire(&mut self, now: f64) -> usize {
        let old: Vec<Txid> = self.orphans.iter().filter(|(_, o)| now - o.at > ORPHAN_TX_EXPIRY_SECONDS).map(|(t, _)| *t).collect();
        for t in &old {
            self.remove(t);
        }
        old.len()
    }

    pub fn drop_peer(&mut self, peer: &str) -> usize {
        let gone: Vec<Txid> = self.orphans.iter().filter(|(_, o)| o.peer.as_deref() == Some(peer)).map(|(t, _)| *t).collect();
        for t in &gone {
            self.remove(t);
        }
        gone.len()
    }

    /// A block was connected: orphans it contains, or that spend an outpoint it spends, leave the pool.
    pub fn erase_for_block(&mut self, txs: &[Transaction]) -> usize {
        let mut ids = BTreeSet::new();
        let mut spent = BTreeSet::new();
        for tx in txs {
            ids.insert(tx.txid());
            if !tx.is_coinbase() {
                for i in &tx.vin {
                    spent.insert((i.prev_txid, i.vout));
                }
            }
        }
        let mut doomed: BTreeSet<Txid> = ids.into_iter().filter(|t| self.orphans.contains_key(t)).collect();
        for (t, o) in &self.orphans {
            if o.tx.vin.iter().any(|i| spent.contains(&(i.prev_txid, i.vout))) {
                doomed.insert(*t);
            }
        }
        for t in &doomed {
            self.remove(t);
        }
        doomed.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_known_inflight_and_rejected() {
        let mut r = RelayState::new();
        let t = [7_u8; 32];
        assert!(!r.is_known("a:1", &t));
        r.mark_known("a:1", t);
        assert!(r.is_known("a:1", &t));
        assert!(r.want(&t, 100.0));
        r.requested(t, "a:1", 100.0);
        assert!(!r.want(&t, 110.0));
        assert!(r.want(&t, 100.0 + f64::from(TX_REQUEST_TIMEOUT) + 1.0));
        r.not_found("a:1", &[t]);
        assert!(r.want(&t, 110.0));
        r.reject(t, 100.0);
        assert!(!r.want(&t, 200.0));
        assert!(r.want(&t, 100.0 + REJECT_MEMORY + 1.0));
        r.reject(t, 100.0);
        r.clear_rejects();
        assert!(r.want(&t, 101.0));
        r.drop_peer("a:1");
        assert!(!r.is_known("a:1", &t));
    }

    #[test]
    fn known_per_peer_is_bounded() {
        let mut r = RelayState::new();
        for i in 0..(KNOWN_PER_PEER + 10) {
            let mut t = [0_u8; 32];
            t[..8].copy_from_slice(&(i as u64).to_le_bytes());
            r.mark_known("p:1", t);
        }
        assert!(!r.is_known("p:1", &[0_u8; 32]));
        let mut last = [0_u8; 32];
        last[..8].copy_from_slice(&((KNOWN_PER_PEER + 9) as u64).to_le_bytes());
        assert!(r.is_known("p:1", &last));
    }
}
