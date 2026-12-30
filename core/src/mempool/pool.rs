// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Persistence (`mempool.db`), printing and the wall clock are outside this module: the clock is an argument, nothing is printed.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use crate::consensus::params::OP_RETURN_MAX_SIZE;
use crate::consensus::script::verify_input_signature;
use crate::consensus::spend::{
    resolve_c4_spend_path, validate_c4_spend, validate_c5_spend, validate_conditional_spend,
    validate_hashlock_spend, Path, SpendContext, Spent,
};
use crate::consensus::tmsg::dust_limit_for_tx;
use crate::consensus::tx::{Condition, Transaction};
use crate::consensus::validation::{Coin, CoinView, Outpoint};

use super::policy::{check_c4_output_policy, check_c5_output_policy};
use super::{
    hex, ratio_f64, MAX_MEMPOOL_ANCESTORS, MAX_MEMPOOL_DESCENDANTS, MAX_MEMPOOL_SIZE_MB,
    MAX_MEMPOOL_TX_COUNT, MEMPOOL_COINBASE_MATURITY, MEMPOOL_EXPIRY_SECONDS, MIN_RELAY_FEE,
};

pub type Txid = [u8; 32];

/// What `remove_for_block` reports (`{'confirmed', 'conflicting', 'invalid'}` plus `'expired_c4'` when step 4 ran).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRemoval {
    pub confirmed: usize,
    pub conflicting: usize,
    pub invalid: usize,
    pub expired_c4: Option<usize>,
}

/// What `add_disconnected_transactions` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackReport {
    pub readded: usize,
    pub dropped: usize,
    pub already: usize,
    pub removed: usize,
}

/// What `get_mempool_info` reports (the numbers; `max_size_mb`, `max_tx_count`, `mempool_min_fee`, `expiry_hours` are constants).
#[derive(Debug, Clone, PartialEq)]
pub struct MempoolInfo {
    pub size: usize,
    pub bytes: usize,
    pub usage_percent: f64,
    pub total_fees: i128,
    pub min_fee: i128,
    pub max_fee: i128,
    pub avg_fee: f64,
    pub total_received: u64,
    pub total_rejected: u64,
    pub total_expired: u64,
}

/// The mempool.
#[derive(Debug, Clone)]
pub struct Mempool {
    transactions: BTreeMap<Txid, Transaction>,
    added_at: BTreeMap<Txid, i64>,
    fee_cache: BTreeMap<Txid, i128>,
    spent_by: BTreeMap<Outpoint, BTreeSet<Txid>>,
    seq: BTreeMap<Txid, u64>,
    by_seq: BTreeMap<u64, Txid>,
    next_seq: u64,
    max_count: usize,
    max_size_mb: usize,
    total_bytes: usize,
    pub total_received: u64,
    pub total_rejected: u64,
    pub total_expired: u64,
}

fn clamp_height(h: i64) -> u64 {
    u64::try_from(h.max(0)).unwrap_or(0)
}

fn size_of(tx: &Transaction) -> usize {
    tx.serialize().len()
}

impl Default for Mempool {
    fn default() -> Self {
        Self::with_limits(MAX_MEMPOOL_TX_COUNT, MAX_MEMPOOL_SIZE_MB)
    }
}

impl Mempool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Policy knobs for tests; the node uses [`Self::new`].
    #[must_use]
    pub fn with_limits(max_count: usize, max_size_mb: usize) -> Self {
        Self {
            transactions: BTreeMap::new(),
            added_at: BTreeMap::new(),
            fee_cache: BTreeMap::new(),
            spent_by: BTreeMap::new(),
            seq: BTreeMap::new(),
            by_seq: BTreeMap::new(),
            next_seq: 0,
            max_count,
            max_size_mb,
            total_bytes: 0,
            total_received: 0,
            total_rejected: 0,
            total_expired: 0,
        }
    }

    // ------------------------------------------------------------------------------------------ indexes

    fn index_tx(&mut self, tx: &Transaction, txid: Txid) {
        for txin in &tx.vin {
            self.spent_by
                .entry((txin.prev_txid, txin.vout))
                .or_default()
                .insert(txid);
        }
    }

    fn unindex_tx(&mut self, tx: &Transaction, txid: &Txid) {
        for txin in &tx.vin {
            let key = (txin.prev_txid, txin.vout);
            if let Some(spenders) = self.spent_by.get_mut(&key) {
                spenders.remove(txid);
                if spenders.is_empty() {
                    self.spent_by.remove(&key);
                }
            }
        }
    }

    /// `spent_inputs`: every outpoint a mempool transaction spends.
    #[must_use]
    pub fn spent_inputs(&self) -> BTreeSet<Outpoint> {
        self.spent_by.keys().copied().collect()
    }

    // ------------------------------------------------------------------------------------------ chained spending helpers

    /// The second value is `from_mempool`.
    fn input_coin(
        &self,
        prev_txid: &Txid,
        vout: u32,
        coins: &dyn CoinView,
        next_height: i64,
    ) -> Option<(Coin, bool)> {
        if let Some(c) = coins.coin(prev_txid, vout) {
            return Some((c, false));
        }
        let parent = self.transactions.get(prev_txid)?;
        let out = parent.vout.get(usize::try_from(vout).ok()?)?;
        Some((
            Coin {
                spent: Spent {
                    script_pubkey: out.script_pubkey.clone(),
                    value: out.value,
                    condition: out.condition.clone(),
                },
                height: clamp_height(next_height),
                is_coinbase: false,
            },
            true,
        ))
    }

    fn check_chain_limits(&self, parent_ids: &BTreeSet<Txid>) -> Option<String> {
        if parent_ids.is_empty() {
            return None;
        }
        let mut ancestors: BTreeSet<Txid> = parent_ids.clone();
        ancestors.extend(self.ancestors_of(parent_ids.iter().copied()));
        if ancestors.len().saturating_add(1) > MAX_MEMPOOL_ANCESTORS {
            return Some(format!(
                "Too many unconfirmed ancestors ({} including itself, limit {MAX_MEMPOOL_ANCESTORS})",
                ancestors.len().saturating_add(1)
            ));
        }
        let children = self.children_map();
        for ancestor in &ancestors {
            let d = self
                .descendants_with(std::iter::once(*ancestor), &children)
                .len();
            if d.saturating_add(2) > MAX_MEMPOOL_DESCENDANTS {
                return Some(format!(
                    "Too many unconfirmed descendants of {} (limit {MAX_MEMPOOL_DESCENDANTS} including itself)",
                    hex(ancestor)
                ));
            }
        }
        None
    }

    // ------------------------------------------------------------------------------------------ acceptance

    fn calculate_fee(&self, tx: &Transaction, coins: &dyn CoinView) -> Option<i128> {
        if tx.is_coinbase() {
            return Some(0);
        }
        let mut input_sum: i128 = 0;
        for txin in &tx.vin {
            let value = if let Some(c) = coins.coin(&txin.prev_txid, txin.vout) {
                c.spent.value
            } else {
                let parent = self.transactions.get(&txin.prev_txid)?;
                parent.vout.get(usize::try_from(txin.vout).ok()?)?.value
            };
            input_sum = input_sum.saturating_add(i128::from(value));
        }
        let output_sum: i128 = tx
            .vout
            .iter()
            .fold(0_i128, |a, o| a.saturating_add(i128::from(o.value)));
        Some(input_sum.saturating_sub(output_sum))
    }

    /// `Ok(fee)`: `fee` is `None` without a coin view or when it can not be computed.
    #[allow(clippy::too_many_lines)]
    fn check_inner(
        &mut self,
        tx: &Transaction,
        txid: &Txid,
        coins: Option<&dyn CoinView>,
        height: i64,
        block_time: Option<u64>,
        count_rejections: bool,
    ) -> Result<Option<i128>, String> {
        if self.transactions.contains_key(txid) {
            return Err("Already in mempool".to_string());
        }
        // such a transaction can never be put in a block
        if tx.vin.is_empty() {
            return Err("Transaction has no inputs".to_string());
        }
        if tx.vout.is_empty() {
            return Err("Transaction has no outputs".to_string());
        }
        if self.transactions.len() >= self.max_count {
            if count_rejections {
                self.total_rejected = self.total_rejected.saturating_add(1);
            }
            return Err(format!(
                "Mempool full (max {} transactions)",
                self.max_count
            ));
        }
        let tx_size = size_of(tx);
        if self.total_bytes.saturating_add(tx_size) > self.max_size_mb.saturating_mul(1024 * 1024) {
            if count_rejections {
                self.total_rejected = self.total_rejected.saturating_add(1);
            }
            return Err(format!(
                "Mempool size limit reached ({} MB)",
                self.max_size_mb
            ));
        }

        // dust and OP_RETURN size: a mempool transaction will be mined in the next block
        let next_height = if height >= 0 {
            Some(clamp_height(height.saturating_add(1)))
        } else {
            None
        };
        let dust_limit = dust_limit_for_tx(tx, next_height);
        for (idx, out) in tx.vout.iter().enumerate() {
            if out.is_op_return() {
                let data_size = out.script_pubkey.len().saturating_sub(1);
                if data_size > OP_RETURN_MAX_SIZE {
                    return Err(format!("OP_RETURN output {idx} exceeds max size"));
                }
                continue;
            }
            if out.value < dust_limit {
                return Err(format!(
                    "Output {idx} value {} below dust limit {dust_limit}",
                    out.value
                ));
            }
        }

        // duplicate inputs
        let mut seen: BTreeSet<Outpoint> = BTreeSet::new();
        for txin in &tx.vin {
            let key = (txin.prev_txid, txin.vout);
            if !seen.insert(key) {
                return Err(format!("Duplicate input {}:{}", hex(&key.0), key.1));
            }
        }

        // double spend against the mempool (first seen wins, no replace-by-fee)
        for txin in &tx.vin {
            if let Some(spenders) = self.spent_by.get(&(txin.prev_txid, txin.vout)) {
                if let Some(first) = spenders.iter().next() {
                    return Err(format!(
                        "Double spend of {}:{} (already spent by mempool transaction {})",
                        hex(&txin.prev_txid),
                        txin.vout,
                        hex(first)
                    ));
                }
            }
        }

        if tx.vin.iter().any(|i| i.prev_txid == *txid) {
            return Err("Transaction spends its own output".to_string());
        }

        let fee = coins.and_then(|c| self.calculate_fee(tx, c));
        if let Some(f) = fee {
            if f < MIN_RELAY_FEE {
                return Err(format!("Fee {f} below minimum {MIN_RELAY_FEE}"));
            }
        }

        let mut parent_ids: BTreeSet<Txid> = BTreeSet::new();
        if let Some(coins) = coins {
            for (idx, txin) in tx.vin.iter().enumerate() {
                let Some((coin, from_mempool)) =
                    self.input_coin(&txin.prev_txid, txin.vout, coins, height.saturating_add(1))
                else {
                    return Err(format!(
                        "Missing UTXO {}:{}",
                        hex(&txin.prev_txid),
                        txin.vout
                    ));
                };
                if from_mempool {
                    parent_ids.insert(txin.prev_txid);
                }

                if coin.is_coinbase && height >= 0 {
                    let confirmations = i128::from(height)
                        .saturating_sub(i128::from(coin.height))
                        .saturating_add(1);
                    if confirmations < MEMPOOL_COINBASE_MATURITY {
                        return Err("Immature coinbase input (need 100 confirmations)".to_string());
                    }
                }

                let (sig_script, sig_hashlock) =
                    self.spend_rules(tx, idx, &coin.spent, height, block_time)?;

                let verdict = verify_input_signature(
                    tx,
                    idx,
                    &coin.spent.signature_view(),
                    sig_script.as_deref(),
                    sig_hashlock,
                )
                .map_err(str::to_string)?;
                if !verdict.ok {
                    return Err(verdict.reason.unwrap_or_default());
                }
                if let Some(input) = tx.vin.get(idx) {
                    let view = coin.spent.signature_view();
                    let script = sig_script.as_deref().unwrap_or(&view.script_pubkey);
                    let hashlock = sig_hashlock.unwrap_or_else(|| matches!(view.condition_flag, 0xc2 | 0xc3));
                    crate::consensus::strict::check_strict(input, script, hashlock).map_err(|why| format!("Input {idx}: {why}"))?;
                }
            }
        }

        if coins.is_none() {
            parent_ids = tx
                .vin
                .iter()
                .filter(|i| self.transactions.contains_key(&i.prev_txid))
                .map(|i| i.prev_txid)
                .collect();
        }
        if let Some(too_long) = self.check_chain_limits(&parent_ids) {
            return Err(too_long);
        }

        if height >= 0 {
            let nh = clamp_height(height.saturating_add(1));
            let bt = block_time.unwrap_or(0);
            for (out_idx, out) in tx.vout.iter().enumerate() {
                if let Err(why) = check_c4_output_policy(out, nh, bt) {
                    return Err(format!(
                        "Output {out_idx} rejected by C4 output policy: {why}"
                    ));
                }
                if let Err(why) = check_c5_output_policy(out, nh, bt) {
                    return Err(format!(
                        "Output {out_idx} rejected by C5 output policy: {why}"
                    ));
                }
            }
        }
        Ok(fee)
    }

    /// Returns the script that must sign and whether the unlocking data carries a preimage.
    #[allow(clippy::type_complexity)]
    fn spend_rules(
        &self,
        tx: &Transaction,
        idx: usize,
        spent: &Spent,
        height: i64,
        block_time: Option<u64>,
    ) -> Result<(Option<Vec<u8>>, Option<bool>), String> {
        let index_err = |e: &'static str| e.to_string();
        if spent.condition.flag() < 0xC0 {
            return Ok((None, None));
        }
        let ctx = match block_time {
            Some(t) if height >= 0 => Some(SpendContext::candidate(clamp_height(height), t)),
            _ => None,
        };
        if let Some(c) = &ctx {
            validate_conditional_spend(&spent.condition, c.height, c.block_time)?;
        }
        match &spent.condition {
            Condition::HashLock { secret_hash }
            | Condition::TimeLockHashLock { secret_hash, .. } => {
                validate_hashlock_spend(tx, idx, &spent.script_pubkey, secret_hash)
                    .map_err(index_err)??;
                Ok((None, None))
            }
            Condition::HashLockExpiry { secret_hash, .. } | Condition::Full { secret_hash, .. } => {
                let is_c5 = matches!(spent.condition, Condition::Full { .. });
                if let Some(c) = &ctx {
                    let v = if is_c5 {
                        validate_c5_spend(tx, idx, spent, c)
                    } else {
                        validate_c4_spend(tx, idx, spent, c)
                    }
                    .map_err(index_err)?;
                    if !v.ok {
                        return Err(v.reason);
                    }
                    Ok((v.verify_script, Some(v.is_hashlock)))
                } else {
                    // no chain context: the time rule can not be checked, but the path (and so which owner signs) still can
                    let label = if is_c5 { "C5" } else { "C4" };
                    let path =
                        resolve_c4_spend_path(tx, idx, &spent.script_pubkey, secret_hash, label)
                            .map_err(index_err)??;
                    match path {
                        Path::Redeem(_) => Ok((Some(spent.script_pubkey.clone()), Some(true))),
                        Path::Refund => {
                            let refund = match &spent.condition {
                                Condition::HashLockExpiry { refund_script, .. }
                                | Condition::Full { refund_script, .. } => refund_script.clone(),
                                _ => Vec::new(),
                            };
                            Ok((Some(refund), Some(false)))
                        }
                    }
                }
            }
            Condition::None | Condition::TimeLock { .. } => Ok((None, None)),
        }
    }

    /// `check_transaction` (testmempoolaccept): the same rules as [`Self::add_transaction`], nothing is added and no statistic
    /// changes. `Ok(fee)` when it would be accepted. `height = -1` and `block_time = None` mean "no chain context".
    ///
    /// # Errors
    pub fn check_transaction(
        &mut self,
        tx: &Transaction,
        coins: Option<&dyn CoinView>,
        height: i64,
        block_time: Option<u64>,
    ) -> Result<Option<i128>, String> {
        let txid = tx.txid();
        self.check_inner(tx, &txid, coins, height, block_time, false)
    }

    /// `add_transaction(tx, utxo_set, blockchain_height, current_block_time)`; `now` is `utc_now_ts()`.
    ///
    /// # Errors
    pub fn add_transaction(
        &mut self,
        tx: &Transaction,
        coins: Option<&dyn CoinView>,
        height: i64,
        block_time: Option<u64>,
        now: i64,
    ) -> Result<(), String> {
        let txid = tx.txid();
        let fee = self.check_inner(tx, &txid, coins, height, block_time, true)?;
        self.total_bytes = self.total_bytes.saturating_add(size_of(tx));
        self.transactions.insert(txid, tx.clone());
        self.added_at.insert(txid, now);
        if let Some(f) = fee {
            self.fee_cache.insert(txid, f);
        }
        let n = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.seq.insert(txid, n);
        self.by_seq.insert(n, txid);
        self.index_tx(tx, txid);
        self.total_received = self.total_received.saturating_add(1);
        Ok(())
    }

    /// The dry run of `test_mempool_accept`: put `tx` among the pool's transactions and its spends into the conflict index (and
    /// nothing else: no size, fee, arrival or order), so that a later transaction of the same package can spend it. `false`
    /// when a transaction with this id is already there.
    pub fn stage_dry_run(&mut self, tx: &Transaction) -> bool {
        let txid = tx.txid();
        if self.transactions.contains_key(&txid) {
            return false;
        }
        self.transactions.insert(txid, tx.clone());
        self.index_tx(tx, txid);
        true
    }

    /// Undo [`Self::stage_dry_run`].
    pub fn unstage_dry_run(&mut self, txid: &Txid) {
        if let Some(tx) = self.transactions.remove(txid) {
            self.unindex_tx(&tx, txid);
        }
    }

    /// `remove_transaction`: `true` when it was in the pool.
    pub fn remove_transaction(&mut self, txid: &Txid) -> bool {
        let Some(tx) = self.transactions.remove(txid) else {
            return false;
        };
        self.unindex_tx(&tx, txid);
        self.total_bytes = self.total_bytes.saturating_sub(size_of(&tx));
        self.added_at.remove(txid);
        self.fee_cache.remove(txid);
        if let Some(n) = self.seq.remove(txid) {
            self.by_seq.remove(&n);
        }
        true
    }

    // ------------------------------------------------------------------------------------------ graph

    #[must_use]
    pub fn children_map(&self) -> BTreeMap<Txid, BTreeSet<Txid>> {
        let mut children: BTreeMap<Txid, BTreeSet<Txid>> = BTreeMap::new();
        for (txid, tx) in &self.transactions {
            for txin in &tx.vin {
                children.entry(txin.prev_txid).or_default().insert(*txid);
            }
        }
        children
    }

    /// `parents_of`: the mempool transactions whose outputs `txid` spends directly.
    #[must_use]
    pub fn parents_of(&self, txid: &Txid) -> BTreeSet<Txid> {
        self.transactions
            .get(txid)
            .map_or_else(BTreeSet::new, |tx| {
                tx.vin
                    .iter()
                    .filter(|i| self.transactions.contains_key(&i.prev_txid))
                    .map(|i| i.prev_txid)
                    .collect()
            })
    }

    /// `ancestors_of(txids)`: every mempool transaction one of `txids` spends from, directly or through others; the given
    /// ids themselves are not included.
    #[must_use]
    pub fn ancestors_of(&self, txids: impl IntoIterator<Item = Txid>) -> BTreeSet<Txid> {
        let given: BTreeSet<Txid> = txids.into_iter().collect();
        let mut found: BTreeSet<Txid> = BTreeSet::new();
        let mut todo: Vec<Txid> = given.iter().copied().collect();
        while let Some(t) = todo.pop() {
            let Some(tx) = self.transactions.get(&t) else {
                continue;
            };
            for txin in &tx.vin {
                let parent = txin.prev_txid;
                if self.transactions.contains_key(&parent) && !found.contains(&parent) {
                    found.insert(parent);
                    todo.push(parent);
                }
            }
        }
        found.difference(&given).copied().collect()
    }

    fn descendants_with(
        &self,
        txids: impl IntoIterator<Item = Txid>,
        children: &BTreeMap<Txid, BTreeSet<Txid>>,
    ) -> BTreeSet<Txid> {
        let given: BTreeSet<Txid> = txids.into_iter().collect();
        let mut found: BTreeSet<Txid> = BTreeSet::new();
        let mut todo: Vec<Txid> = given.iter().copied().collect();
        while let Some(t) = todo.pop() {
            if let Some(cs) = children.get(&t) {
                for c in cs {
                    if found.insert(*c) {
                        todo.push(*c);
                    }
                }
            }
        }
        found.difference(&given).copied().collect()
    }

    /// `descendants_of(txids)`: every mempool transaction that spends (directly or through others) an output of one of `txids`.
    #[must_use]
    pub fn descendants_of(&self, txids: impl IntoIterator<Item = Txid>) -> BTreeSet<Txid> {
        let children = self.children_map();
        self.descendants_with(txids, &children)
    }

    /// `remove_with_descendants`: how many were removed.
    pub fn remove_with_descendants(&mut self, txids: impl IntoIterator<Item = Txid>) -> usize {
        let given: BTreeSet<Txid> = txids.into_iter().collect();
        let mut everything = self.descendants_of(given.iter().copied());
        everything.extend(given);
        everything
            .iter()
            .filter(|t| self.remove_transaction(t))
            .count()
    }

    /// `remove_transactions(txids)`.
    pub fn remove_transactions(&mut self, txids: &[Txid]) -> usize {
        self.remove_with_descendants(txids.iter().copied())
    }

    // ------------------------------------------------------------------------------------------ block connected / disconnected

    /// `remove_for_block(block_transactions, utxo_set, next_height, tip_time)`.
    pub fn remove_for_block(
        &mut self,
        block_transactions: &[Transaction],
        coins: Option<&dyn CoinView>,
        next_height: Option<u64>,
        tip_time: Option<u64>,
    ) -> BlockRemoval {
        let mut block_txids: BTreeSet<Txid> = BTreeSet::new();
        let mut spent_in_block: BTreeSet<Outpoint> = BTreeSet::new();
        for tx in block_transactions {
            block_txids.insert(tx.txid());
            if !tx.is_coinbase() {
                for txin in &tx.vin {
                    spent_in_block.insert((txin.prev_txid, txin.vout));
                }
            }
        }
        let mut conflicting: BTreeSet<Txid> = BTreeSet::new();
        for key in &spent_in_block {
            if let Some(spenders) = self.spent_by.get(key) {
                for s in spenders {
                    if !block_txids.contains(s) {
                        conflicting.insert(*s);
                    }
                }
            }
        }
        let mut doomed = self.descendants_of(conflicting.iter().copied());
        doomed.extend(conflicting);
        for t in &block_txids {
            doomed.remove(t);
        }
        let confirmed = block_txids
            .iter()
            .filter(|t| self.remove_transaction(t))
            .count();
        let conflicting_removed = doomed.iter().filter(|t| self.remove_transaction(t)).count();
        let invalid = coins.map_or(0, |c| self.revalidate(c));
        let mut expired_c4 = None;
        if let (Some(c), Some(nh), Some(tt)) = (coins, next_height, tip_time) {
            expired_c4 = Some(self.revalidate_c4(c, nh, tt));
        }
        BlockRemoval {
            confirmed,
            conflicting: conflicting_removed,
            invalid,
            expired_c4,
        }
    }

    /// `add_disconnected_transactions(blocks, utxo_set, tip_height, tip_time)`: `blocks` OLDEST FIRST, the state AFTER the rollback.
    pub fn add_disconnected_transactions(
        &mut self,
        blocks: &[&[Transaction]],
        coins: &dyn CoinView,
        tip_height: i64,
        tip_time: u64,
        now: i64,
    ) -> RollbackReport {
        let (mut readded, mut dropped, mut already) = (0_usize, 0_usize, 0_usize);
        for block in blocks {
            for tx in *block {
                if tx.is_coinbase() {
                    continue;
                }
                if self.transactions.contains_key(&tx.txid()) {
                    already = already.saturating_add(1);
                    continue;
                }
                match self.add_transaction(tx, Some(coins), tip_height, Some(tip_time), now) {
                    Ok(()) => readded = readded.saturating_add(1),
                    Err(_) => dropped = dropped.saturating_add(1),
                }
            }
        }
        let removed = self.revalidate_after_rollback(coins, tip_height, tip_time);
        RollbackReport {
            readded,
            dropped,
            already,
            removed,
        }
    }

    fn revalidate_after_rollback(
        &mut self,
        coins: &dyn CoinView,
        tip_height: i64,
        tip_time: u64,
    ) -> usize {
        let mut bad: Vec<Txid> = Vec::new();
        for (txid, tx) in &self.transactions {
            for txin in &tx.vin {
                let Some((coin, _)) = self.input_coin(
                    &txin.prev_txid,
                    txin.vout,
                    coins,
                    tip_height.saturating_add(1),
                ) else {
                    continue; // missing inputs are handled by revalidate() below
                };
                if coin.is_coinbase {
                    let confirmations = i128::from(tip_height)
                        .saturating_sub(i128::from(coin.height))
                        .saturating_add(1);
                    if confirmations < MEMPOOL_COINBASE_MATURITY {
                        bad.push(*txid);
                        break;
                    }
                }
                if coin.spent.condition.flag() >= 0xC0
                    && validate_conditional_spend(
                        &coin.spent.condition,
                        clamp_height(tip_height),
                        tip_time,
                    )
                    .is_err()
                {
                    bad.push(*txid);
                    break;
                }
            }
        }
        let mut removed = 0_usize;
        if !bad.is_empty() {
            removed = removed.saturating_add(self.remove_with_descendants(bad));
        }
        removed = removed.saturating_add(self.revalidate(coins));
        removed = removed.saturating_add(self.revalidate_c4(
            coins,
            clamp_height(tip_height.saturating_add(1)),
            tip_time,
        ));
        removed
    }

    fn c4_spends_valid(
        &self,
        tx: &Transaction,
        coins: &dyn CoinView,
        next_height: u64,
        tip_time: u64,
    ) -> bool {
        let ctx = SpendContext {
            height: next_height.saturating_sub(1),
            c45_height: next_height,
            block_time: tip_time,
        };
        for (idx, txin) in tx.vin.iter().enumerate() {
            let Some((coin, _)) = self.input_coin(
                &txin.prev_txid,
                txin.vout,
                coins,
                i64::try_from(next_height).unwrap_or(i64::MAX),
            ) else {
                continue;
            };
            let verdict = match coin.spent.condition {
                Condition::HashLockExpiry { .. } => validate_c4_spend(tx, idx, &coin.spent, &ctx),
                Condition::Full { .. } => validate_c5_spend(tx, idx, &coin.spent, &ctx),
                _ => continue,
            };
            if !verdict.is_ok_and(|v| v.ok) {
                return false;
            }
        }
        true
    }

    /// `revalidate_c4`: remove (with descendants) the transactions that spend a C4 / C5 output on a closed window.
    pub fn revalidate_c4(
        &mut self,
        coins: &dyn CoinView,
        next_height: u64,
        tip_time: u64,
    ) -> usize {
        let bad: Vec<Txid> = self
            .transactions
            .iter()
            .filter(|(_, tx)| !self.c4_spends_valid(tx, coins, next_height, tip_time))
            .map(|(t, _)| *t)
            .collect();
        if bad.is_empty() {
            0
        } else {
            self.remove_with_descendants(bad)
        }
    }

    /// `revalidate`: remove every transaction one of whose inputs can no longer be found, until stable.
    pub fn revalidate(&mut self, coins: &dyn CoinView) -> usize {
        let mut removed = 0_usize;
        loop {
            let mut bad: Vec<Txid> = Vec::new();
            for (txid, tx) in &self.transactions {
                for txin in &tx.vin {
                    if coins.coin(&txin.prev_txid, txin.vout).is_some() {
                        continue;
                    }
                    let ok = self
                        .transactions
                        .get(&txin.prev_txid)
                        .and_then(|p| p.vout.get(usize::try_from(txin.vout).ok()?))
                        .is_some();
                    if !ok {
                        bad.push(*txid);
                        break;
                    }
                }
            }
            if bad.is_empty() {
                return removed;
            }
            removed = removed.saturating_add(self.remove_with_descendants(bad));
        }
    }

    // ------------------------------------------------------------------------------------------ queries

    /// `get_transaction`.
    #[must_use]
    pub fn get_transaction(&self, txid: &Txid) -> Option<&Transaction> {
        self.transactions.get(txid)
    }

    /// `has_transaction`.
    #[must_use]
    pub fn has_transaction(&self, txid: &Txid) -> bool {
        self.transactions.contains_key(txid)
    }

    /// `count`.
    #[must_use]
    pub fn count(&self) -> usize {
        self.transactions.len()
    }

    #[must_use]
    pub fn txids_in_order(&self) -> Vec<Txid> {
        self.by_seq.values().copied().collect()
    }

    /// The cached fees (`fee_cache`).
    #[must_use]
    pub fn fees(&self) -> &BTreeMap<Txid, i128> {
        &self.fee_cache
    }

    /// The arrival times (`added_at`).
    #[must_use]
    pub fn arrivals(&self) -> &BTreeMap<Txid, i64> {
        &self.added_at
    }

    /// Which mempool transactions spend each outpoint (`spent_by`).
    #[must_use]
    pub fn spent_by(&self) -> &BTreeMap<Outpoint, BTreeSet<Txid>> {
        &self.spent_by
    }

    /// `added_at` of a transaction.
    #[must_use]
    pub fn added_at(&self, txid: &Txid) -> Option<i64> {
        self.added_at.get(txid).copied()
    }

    /// `get_fee_for_transaction`.
    #[must_use]
    pub fn get_fee_for_transaction(&self, txid: &Txid) -> Option<i128> {
        self.fee_cache.get(txid).copied()
    }

    pub fn clean_expired(&mut self, now: i64) {
        let expired: Vec<Txid> = self
            .added_at
            .iter()
            .filter(|(_, at)| now.saturating_sub(**at) > MEMPOOL_EXPIRY_SECONDS)
            .map(|(t, _)| *t)
            .collect();
        if expired.is_empty() {
            return;
        }
        let removed = self.remove_with_descendants(expired);
        self.total_expired = self
            .total_expired
            .saturating_add(u64::try_from(removed).unwrap_or(0));
    }

    /// `get_transactions` (cleans expired first), in insertion order.
    pub fn get_transactions(&mut self, now: i64) -> Vec<Transaction> {
        self.clean_expired(now);
        self.by_seq
            .values()
            .filter_map(|t| self.transactions.get(t).cloned())
            .collect()
    }

    /// `get_transactions_sorted_by_fee(limit)`: by the transaction's OWN fee rate, highest first; ties keep insertion order.
    pub fn get_transactions_sorted_by_fee(&mut self, limit: usize, now: i64) -> Vec<Transaction> {
        self.clean_expired(now);
        let mut list: Vec<(f64, &Transaction)> = Vec::new();
        for t in self.by_seq.values() {
            if let Some(tx) = self.transactions.get(t) {
                let fee = self.fee_cache.get(t).copied().unwrap_or(0);
                let size = size_of(tx).max(1);
                list.push((ratio_signed(fee, u128::try_from(size).unwrap_or(1)), tx));
            }
        }
        list.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(Ordering::Equal));
        list.into_iter()
            .take(limit)
            .map(|(_, t)| t.clone())
            .collect()
    }

    /// `get_mempool_info`.
    pub fn get_mempool_info(&mut self, now: i64) -> MempoolInfo {
        self.clean_expired(now);
        let total_size = self.total_bytes;
        let fees: Vec<i128> = self.fee_cache.values().copied().collect();
        let total_fees: i128 = fees.iter().fold(0_i128, |a, f| a.saturating_add(*f));
        let cap = self.max_size_mb.saturating_mul(1024 * 1024);
        MempoolInfo {
            size: self.transactions.len(),
            bytes: total_size,
            usage_percent: ratio_f64(
                u128::try_from(total_size).unwrap_or(0),
                u128::try_from(cap).unwrap_or(1),
            ) * 100.0,
            total_fees,
            min_fee: fees.iter().copied().min().unwrap_or(0),
            max_fee: fees.iter().copied().max().unwrap_or(0),
            avg_fee: if fees.is_empty() {
                0.0
            } else {
                ratio_signed(total_fees, u128::try_from(fees.len()).unwrap_or(1))
            },
            total_received: self.total_received,
            total_rejected: self.total_rejected,
            total_expired: self.total_expired,
        }
    }

    /// `clear`: how many were removed.
    pub fn clear(&mut self) -> usize {
        let all: Vec<Txid> = self.transactions.keys().copied().collect();
        all.iter().filter(|t| self.remove_transaction(t)).count()
    }

    // ------------------------------------------------------------------------------------------ block assembly

    /// `get_block_candidates(utxo_set, next_height, tip_time, limit)`: the transactions for the next block, parents before
    /// children, ranked by package fee rate (child pays for parent), closed C4 / C5 windows left out with their descendants.
    pub fn get_block_candidates(
        &mut self,
        coins: &dyn CoinView,
        next_height: u64,
        tip_time: u64,
        limit: usize,
        now: i64,
    ) -> Vec<Transaction> {
        self.clean_expired(now);
        let txs = &self.transactions;

        let mut bad: BTreeSet<Txid> = txs
            .iter()
            .filter(|(_, tx)| !self.c4_spends_valid(tx, coins, next_height, tip_time))
            .map(|(t, _)| *t)
            .collect();
        if !bad.is_empty() {
            let more = self.descendants_of(bad.iter().copied());
            bad.extend(more);
        }
        let eligible: Vec<Txid> = txs.keys().filter(|t| !bad.contains(*t)).copied().collect();

        let mut parents: BTreeMap<Txid, Vec<Txid>> = BTreeMap::new();
        let mut sizes: BTreeMap<Txid, u128> = BTreeMap::new();
        let mut fees: BTreeMap<Txid, i128> = BTreeMap::new();
        for t in &eligible {
            let Some(tx) = txs.get(t) else { continue };
            let ps: BTreeSet<Txid> = tx
                .vin
                .iter()
                .filter(|i| txs.contains_key(&i.prev_txid) && i.prev_txid != *t)
                .map(|i| i.prev_txid)
                .collect();
            parents.insert(*t, ps.into_iter().collect());
            sizes.insert(*t, u128::try_from(size_of(tx).max(1)).unwrap_or(1));
            fees.insert(*t, self.fee_cache.get(t).copied().unwrap_or(0).max(0));
        }
        let mut children: BTreeMap<Txid, Vec<Txid>> = BTreeMap::new();
        for t in &eligible {
            if let Some(ps) = parents.get(t) {
                for p in ps {
                    children.entry(*p).or_default().push(*t);
                }
            }
        }

        let mut selected: Vec<Txid> = Vec::new();
        let mut selected_set: BTreeSet<Txid> = BTreeSet::new();

        // the not yet selected ancestors of `t` and `t` itself, parents first (post-order DFS)
        let package = |t: Txid, selected_set: &BTreeSet<Txid>| -> Vec<Txid> {
            let mut order: Vec<Txid> = Vec::new();
            let mut seen: BTreeSet<Txid> = BTreeSet::new();
            seen.insert(t);
            let mut stack: Vec<(Txid, usize)> = vec![(t, 0)];
            while let Some((node, pos)) = stack.last().copied() {
                let ps: &[Txid] = parents.get(&node).map_or(&[], Vec::as_slice);
                let mut advanced = false;
                let mut p_idx = pos;
                while let Some(p) = ps.get(p_idx).copied() {
                    p_idx = p_idx.saturating_add(1);
                    if !selected_set.contains(&p) && !seen.contains(&p) {
                        seen.insert(p);
                        if let Some(top) = stack.last_mut() {
                            top.1 = p_idx;
                        }
                        stack.push((p, 0));
                        advanced = true;
                        break;
                    }
                }
                if !advanced {
                    stack.pop();
                    order.push(node);
                }
            }
            order
        };

        let entry = |t: Txid, ver: u64, selected_set: &BTreeSet<Txid>| -> Cand {
            let pkg = package(t, selected_set);
            let fee_sum = pkg.iter().fold(0_i128, |a, p| {
                a.saturating_add(fees.get(p).copied().unwrap_or(0))
            });
            let size_sum = pkg.iter().fold(0_u128, |a, p| {
                a.saturating_add(sizes.get(p).copied().unwrap_or(1))
            });
            Cand {
                neg_rate: -ratio_signed(fee_sum, size_sum),
                count: pkg.len(),
                txid: t,
                ver,
            }
        };

        let mut version: BTreeMap<Txid, u64> = eligible.iter().map(|t| (*t, 0)).collect();
        let mut heap: BinaryHeap<std::cmp::Reverse<Cand>> = eligible
            .iter()
            .map(|t| std::cmp::Reverse(entry(*t, 0, &selected_set)))
            .collect();
        while selected.len() < limit {
            let Some(std::cmp::Reverse(c)) = heap.pop() else {
                break;
            };
            if selected_set.contains(&c.txid) || version.get(&c.txid).copied() != Some(c.ver) {
                continue;
            }
            let pkg = package(c.txid, &selected_set);
            if selected.len().saturating_add(pkg.len()) > limit {
                continue;
            }
            for m in &pkg {
                if selected_set.insert(*m) {
                    selected.push(*m);
                }
            }
            let mut touched: BTreeSet<Txid> = BTreeSet::new();
            let mut todo: Vec<Txid> = pkg.clone();
            while let Some(t) = todo.pop() {
                if let Some(cs) = children.get(&t) {
                    for ch in cs {
                        if !selected_set.contains(ch) && touched.insert(*ch) {
                            todo.push(*ch);
                        }
                    }
                }
            }
            for ch in &touched {
                let v = version.entry(*ch).or_insert(0);
                *v = v.saturating_add(1);
                let vv = *v;
                heap.push(std::cmp::Reverse(entry(*ch, vv, &selected_set)));
            }
        }
        selected
            .iter()
            .filter_map(|t| txs.get(t).cloned())
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
struct Cand {
    neg_rate: f64,
    count: usize,
    txid: Txid,
    ver: u64,
}

impl PartialEq for Cand {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Cand {}
impl PartialOrd for Cand {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Cand {
    fn cmp(&self, other: &Self) -> Ordering {
        self.neg_rate
            .partial_cmp(&other.neg_rate)
            .unwrap_or(Ordering::Equal)
            .then(self.count.cmp(&other.count))
            .then(self.txid.cmp(&other.txid))
            .then(self.ver.cmp(&other.ver))
    }
}

fn ratio_signed(num: i128, den: u128) -> f64 {
    if num < 0 {
        -ratio_f64(num.unsigned_abs(), den)
    } else {
        ratio_f64(num.unsigned_abs(), den)
    }
}
