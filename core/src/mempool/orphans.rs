// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The pool only holds; whatever leaves it goes through `Mempool::add_transaction`.

use std::collections::{BTreeMap, BTreeSet};

use crate::consensus::tx::Transaction;
use crate::consensus::validation::Outpoint;

use super::pool::Txid;
use super::{MAX_ORPHAN_TXS, MAX_ORPHAN_TX_BYTES, ORPHAN_TX_EXPIRY_SECONDS};

#[derive(Debug, Clone)]
struct Entry {
    tx: Transaction,
    peer: Option<String>,
    added_at: f64,
    order: u64,
}

/// The orphan pool.
#[derive(Debug, Clone)]
pub struct OrphanPool {
    max_txs: usize,
    max_tx_bytes: usize,
    expiry_seconds: i64,
    entries: BTreeMap<Txid, Entry>,
    order: BTreeMap<u64, Txid>,
    by_parent: BTreeMap<Txid, BTreeSet<Txid>>,
    next_order: u64,
}

impl Default for OrphanPool {
    fn default() -> Self {
        Self::new(
            MAX_ORPHAN_TXS,
            MAX_ORPHAN_TX_BYTES,
            ORPHAN_TX_EXPIRY_SECONDS,
        )
    }
}

impl OrphanPool {
    /// `OrphanPool(max_txs, max_tx_bytes, expiry_seconds)`.
    #[must_use]
    pub fn new(max_txs: usize, max_tx_bytes: usize, expiry_seconds: i64) -> Self {
        Self {
            max_txs,
            max_tx_bytes,
            expiry_seconds,
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            by_parent: BTreeMap::new(),
            next_order: 0,
        }
    }

    /// `len`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `txid in pool`.
    #[must_use]
    pub fn contains(&self, txid: &Txid) -> bool {
        self.entries.contains_key(txid)
    }

    /// `txids()`: oldest first.
    #[must_use]
    pub fn txids(&self) -> Vec<Txid> {
        self.order.values().copied().collect()
    }

    /// `get`.
    #[must_use]
    pub fn get(&self, txid: &Txid) -> Option<&Transaction> {
        self.entries.get(txid).map(|e| &e.tx)
    }

    /// `add(tx, peer_key, now)`: `false` when it is already here or too big.
    pub fn add(&mut self, tx: &Transaction, peer: Option<&str>, now: f64) -> bool {
        let txid = tx.txid();
        if tx.serialize().len() > self.max_tx_bytes {
            return false;
        }
        if self.entries.contains_key(&txid) {
            return false;
        }
        self.expire(now);
        while self.entries.len() >= self.max_txs {
            let Some(oldest) = self.order.values().next().copied() else {
                break;
            };
            self.remove_inner(&oldest);
        }
        let n = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        self.entries.insert(
            txid,
            Entry {
                tx: tx.clone(),
                peer: peer.map(str::to_string),
                added_at: now,
                order: n,
            },
        );
        self.order.insert(n, txid);
        for txin in &tx.vin {
            self.by_parent
                .entry(txin.prev_txid)
                .or_default()
                .insert(txid);
        }
        true
    }

    fn remove_inner(&mut self, txid: &Txid) -> bool {
        let Some(entry) = self.entries.remove(txid) else {
            return false;
        };
        self.order.remove(&entry.order);
        for txin in &entry.tx.vin {
            if let Some(spenders) = self.by_parent.get_mut(&txin.prev_txid) {
                spenders.remove(txid);
                if spenders.is_empty() {
                    self.by_parent.remove(&txin.prev_txid);
                }
            }
        }
        true
    }

    /// `remove`.
    pub fn remove(&mut self, txid: &Txid) -> bool {
        self.remove_inner(txid)
    }

    /// `children_of(parent)`: the orphans that spend an output of `parent`, sorted by txid (they stay until removed).
    #[must_use]
    pub fn children_of(&self, parent: &Txid) -> Vec<Transaction> {
        self.by_parent
            .get(parent)
            .into_iter()
            .flatten()
            .filter_map(|t| self.entries.get(t).map(|e| e.tx.clone()))
            .collect()
    }

    /// `missing_parents(tx)`: the distinct parent txids, in input order.
    #[must_use]
    pub fn missing_parents(tx: &Transaction) -> Vec<Txid> {
        let mut seen: BTreeSet<Txid> = BTreeSet::new();
        let mut out = Vec::new();
        for txin in &tx.vin {
            if seen.insert(txin.prev_txid) {
                out.push(txin.prev_txid);
            }
        }
        out
    }

    /// `expire(now)`: how many were dropped.
    #[allow(clippy::arithmetic_side_effects, clippy::cast_precision_loss)]
    pub fn expire(&mut self, now: f64) -> usize {
        let expiry = self.expiry_seconds as f64;
        let old: Vec<Txid> = self
            .entries
            .iter()
            .filter(|(_, e)| now - e.added_at > expiry)
            .map(|(t, _)| *t)
            .collect();
        for t in &old {
            self.remove_inner(t);
        }
        old.len()
    }

    /// `drop_peer(peer_key)`: how many were dropped.
    pub fn drop_peer(&mut self, peer: &str) -> usize {
        let gone: Vec<Txid> = self
            .entries
            .iter()
            .filter(|(_, e)| e.peer.as_deref() == Some(peer))
            .map(|(t, _)| *t)
            .collect();
        for t in &gone {
            self.remove_inner(t);
        }
        gone.len()
    }

    /// `erase_for_block(block_transactions)`: orphans that the block contains, or that spend an outpoint it spends.
    pub fn erase_for_block(&mut self, block_transactions: &[Transaction]) -> usize {
        let mut txids: BTreeSet<Txid> = BTreeSet::new();
        let mut spent: BTreeSet<Outpoint> = BTreeSet::new();
        for tx in block_transactions {
            txids.insert(tx.txid());
            if !tx.is_coinbase() {
                for i in &tx.vin {
                    spent.insert((i.prev_txid, i.vout));
                }
            }
        }
        let mut doomed: BTreeSet<Txid> = txids
            .into_iter()
            .filter(|t| self.entries.contains_key(t))
            .collect();
        for (t, e) in &self.entries {
            if e.tx
                .vin
                .iter()
                .any(|i| spent.contains(&(i.prev_txid, i.vout)))
            {
                doomed.insert(*t);
            }
        }
        for t in &doomed {
            self.remove_inner(t);
        }
        doomed.len()
    }
}
