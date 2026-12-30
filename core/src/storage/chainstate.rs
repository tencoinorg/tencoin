// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! *  connect: transactions in block order; for a transaction that is not a coinbase, every input removes its coin and the undo
//!   record keeps the removed coin (or "missing": a validated block never spends a missing coin, but the record stays
//!   complete); then every output is inserted, REPLACING a coin with the same outpoint silently. A coin created and spent in
//!   the same block therefore leaves no trace. A coin is a coinbase coin when ITS transaction is (not only the first one of the
//!   block).
//! *  disconnect: transactions newest first; the outputs of the transaction are removed, then (non-coinbase) its inputs newest
//!   first restore the coins of the undo record. The replaced coin of a duplicate outpoint is NOT restored (the undo record
//!   does not hold it). The undo record must match the block's inputs entry by entry, otherwise nothing changes.
//!
//! Ordered maps only: iteration order is the digest order.

use super::codec::Outpoint;
use crate::consensus::block::Block;
use crate::consensus::spend::Spent;
use crate::consensus::validation::{Coin, CoinView};
use std::collections::BTreeMap;

/// The best block the chainstate describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipInfo {
    pub height: u64,
    pub hash: [u8; 32],
}

/// What a connect or a disconnect changed, as a NET effect: after it, each `removed` outpoint is absent and each `set`
/// outpoint holds the given coin. Applying it twice gives the same state (the journal relies on that).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delta {
    pub removed: Vec<Outpoint>,
    pub set: Vec<(Outpoint, Coin)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Undo {
    pub spent: Vec<(Outpoint, Option<Coin>)>,
}

/// Why a block could not be disconnected. Nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectError {
    /// The undo record has a different number of entries than the block has inputs.
    CountMismatch { undo: usize, inputs: usize },
    /// Entry `index` of the undo record is not the outpoint the input spends.
    EntryMismatch { index: usize },
}

impl std::fmt::Display for DisconnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CountMismatch { undo, inputs } => write!(
                f,
                "undo data has {undo} entries, the block spends {inputs} outputs"
            ),
            Self::EntryMismatch { index } => {
                write!(
                    f,
                    "undo data entry {index} does not match the block's inputs"
                )
            }
        }
    }
}
impl std::error::Error for DisconnectError {}

/// The UTXO set (ordered) and its tip.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chainstate {
    coins: BTreeMap<Outpoint, Coin>,
    tip: Option<TipInfo>,
}

/// A mutation session that remembers what each touched outpoint held before the first change.
struct Session<'a> {
    coins: &'a mut BTreeMap<Outpoint, Coin>,
    before: BTreeMap<Outpoint, Option<Coin>>,
}

impl Session<'_> {
    fn touch(&mut self, o: &Outpoint) {
        if !self.before.contains_key(o) {
            self.before.insert(*o, self.coins.get(o).cloned());
        }
    }
    fn remove(&mut self, o: &Outpoint) -> Option<Coin> {
        self.touch(o);
        self.coins.remove(o)
    }
    fn insert(&mut self, o: Outpoint, c: Coin) {
        self.touch(&o);
        self.coins.insert(o, c);
    }
    fn finish(self) -> Delta {
        let mut d = Delta::default();
        for (o, before) in self.before {
            let after = self.coins.get(&o);
            if after == before.as_ref() {
                continue;
            }
            match after {
                Some(c) => d.set.push((o, c.clone())),
                None => d.removed.push(o),
            }
        }
        d
    }
}

impl Chainstate {
    /// An empty chainstate (no tip).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The tip, if any block was connected.
    #[must_use]
    pub fn tip(&self) -> Option<TipInfo> {
        self.tip
    }

    /// Number of coins.
    #[must_use]
    pub fn len(&self) -> usize {
        self.coins.len()
    }

    /// No coins.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.coins.is_empty()
    }

    /// The coins in outpoint order.
    pub fn iter(&self) -> impl Iterator<Item = (&Outpoint, &Coin)> {
        self.coins.iter()
    }

    /// One coin.
    #[must_use]
    pub fn get(&self, o: &Outpoint) -> Option<&Coin> {
        self.coins.get(o)
    }

    /// Replace the whole state (loading a snapshot).
    pub fn load(&mut self, coins: BTreeMap<Outpoint, Coin>, tip: Option<TipInfo>) {
        self.coins = coins;
        // a snapshot written before the genesis rule may still hold the genesis coin
        self.coins.retain(|_, c| c.height != 0);
        self.tip = tip;
    }

    /// Apply a [`Delta`] and set the tip (journal replay). Idempotent.
    pub fn apply_delta(&mut self, d: &Delta, tip: Option<TipInfo>) {
        for o in &d.removed {
            self.coins.remove(o);
        }
        for (o, c) in d.set.iter().filter(|(_, c)| c.height != 0) {
            self.coins.insert(*o, c.clone());
        }
        self.tip = tip;
    }

    /// Connect `block` at `height` (no validation). The genesis block (height 0) creates no coins. Returns the undo record and the net delta; the tip becomes the block.
    pub fn connect(&mut self, block: &Block, height: u64) -> (Undo, Delta) {
        let mut undo = Undo::default();
        let mut s = Session {
            coins: &mut self.coins,
            before: BTreeMap::new(),
        };
        for tx in &block.transactions {
            let is_cb = tx.is_coinbase();
            if !is_cb {
                for txin in &tx.vin {
                    let o = (txin.prev_txid, txin.vout);
                    let raw = s.remove(&o);
                    undo.spent.push((o, raw));
                }
            }
            // As in Bitcoin, the outputs of the genesis block never enter the UTXO set: they cannot be spent.
            if height == 0 {
                continue;
            }
            let txid = tx.txid();
            for (n, out) in tx.vout.iter().enumerate() {
                let vout = u32::try_from(n).unwrap_or(u32::MAX);
                s.insert(
                    (txid, vout),
                    Coin {
                        spent: Spent {
                            script_pubkey: out.script_pubkey.clone(),
                            value: out.value,
                            condition: out.condition.clone(),
                        },
                        height,
                        is_coinbase: is_cb,
                    },
                );
            }
        }
        let delta = s.finish();
        self.tip = Some(TipInfo {
            height,
            hash: block.hash(),
        });
        (undo, delta)
    }

    /// Disconnect `block` (the current tip, at `height`) with its undo record. The tip becomes its parent at `height - 1`
    /// (`None` below height 0 is not possible: the caller never disconnects the genesis).
    ///
    /// # Errors
    /// [`DisconnectError`]; the state is unchanged then.
    pub fn disconnect(
        &mut self,
        block: &Block,
        height: u64,
        undo: &Undo,
    ) -> Result<Delta, DisconnectError> {
        let inputs: Vec<Outpoint> = block
            .transactions
            .iter()
            .filter(|t| !t.is_coinbase())
            .flat_map(|t| t.vin.iter().map(|i| (i.prev_txid, i.vout)))
            .collect();
        if inputs.len() != undo.spent.len() {
            return Err(DisconnectError::CountMismatch {
                undo: undo.spent.len(),
                inputs: inputs.len(),
            });
        }
        for (index, (want, (got, _))) in inputs.iter().zip(undo.spent.iter()).enumerate() {
            if want != got {
                return Err(DisconnectError::EntryMismatch { index });
            }
        }
        let mut s = Session {
            coins: &mut self.coins,
            before: BTreeMap::new(),
        };
        let mut idx = undo.spent.len();
        for tx in block.transactions.iter().rev() {
            let txid = tx.txid();
            for n in 0..tx.vout.len() {
                s.remove(&(txid, u32::try_from(n).unwrap_or(u32::MAX)));
            }
            if !tx.is_coinbase() {
                for _ in tx.vin.iter().rev() {
                    idx = idx.saturating_sub(1);
                    if let Some((o, Some(coin))) = undo.spent.get(idx) {
                        s.insert(*o, coin.clone());
                    }
                }
            }
        }
        let delta = s.finish();
        self.tip = height.checked_sub(1).map(|h| TipInfo {
            height: h,
            hash: block.header.prev_block_hash,
        });
        Ok(delta)
    }
}

impl CoinView for Chainstate {
    fn coin(&self, txid: &[u8; 32], vout: u32) -> Option<Coin> {
        self.coins.get(&(*txid, vout)).cloned()
    }
}

#[cfg(test)]
mod genesis_tests {
    use super::*;
    use crate::consensus::genesis::canonical_genesis;

    #[test]
    fn the_genesis_outputs_never_become_coins() {
        let (genesis, _) = canonical_genesis().expect("genesis");
        let mut state = Chainstate::new();
        let (undo, delta) = state.connect(&genesis, 0);
        assert_eq!(state.iter().count(), 0);
        assert!(delta.set.is_empty() && undo.spent.is_empty());
        let txid = genesis.transactions[0].txid();
        assert!(state.get(&(txid, 0)).is_none());
    }
}
