// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use crate::consensus::params::TENOS_PER_TEC;
use crate::consensus::tx::Transaction;

use super::pool::{Mempool, Txid};
use super::{ratio_f64, MIN_RELAY_FEE};

fn ratio_signed(num: i128, den: u128) -> f64 {
    if num < 0 {
        -ratio_f64(num.unsigned_abs(), den)
    } else {
        ratio_f64(num.unsigned_abs(), den)
    }
}

#[allow(clippy::cast_precision_loss)]
const TENOS_F: f64 = TENOS_PER_TEC as f64;

// ------------------------------------------------------------------------------------------------ FeeCalculator

/// `FeeCalculator.LOW_PRIORITY_RATE`
pub const LOW_PRIORITY_RATE: i128 = 1;
/// `FeeCalculator.NORMAL_PRIORITY_RATE`
pub const NORMAL_PRIORITY_RATE: i128 = 5;
/// `FeeCalculator.HIGH_PRIORITY_RATE`
pub const HIGH_PRIORITY_RATE: i128 = 20;

/// `calculate_minimum_fee(tx_size)`
#[must_use]
pub fn calculate_minimum_fee(tx_size: i128) -> i128 {
    MIN_RELAY_FEE.max(tx_size.saturating_mul(LOW_PRIORITY_RATE))
}

/// `calculate_recommended_fee(tx_size, priority)`: an unknown priority is "normal".
#[must_use]
pub fn calculate_recommended_fee(tx_size: i128, priority: &str) -> i128 {
    let rate = match priority {
        "low" => LOW_PRIORITY_RATE,
        "high" => HIGH_PRIORITY_RATE,
        _ => NORMAL_PRIORITY_RATE,
    };
    tx_size.saturating_mul(rate)
}

/// `calculate_fee_rate(fee, tx_size)` (Teno per byte; `0` for a zero size).
#[must_use]
pub fn calculate_fee_rate(fee: i128, tx_size: u128) -> f64 {
    if tx_size == 0 {
        0.0
    } else {
        ratio_signed(fee, tx_size)
    }
}

/// `format_fee(fee)`: `"{fee / TENOS_PER_TEC:.8f} TEC"`.
#[must_use]
pub fn format_fee(fee: i128) -> String {
    format!("{:.8} TEC", ratio_signed(fee, u128::from(TENOS_PER_TEC)))
}

/// `is_fee_sufficient(fee, tx_size)`
#[must_use]
pub fn is_fee_sufficient(fee: i128, tx_size: i128) -> bool {
    fee >= calculate_minimum_fee(tx_size)
}

// ------------------------------------------------------------------------------------------------ FeeEstimator (mempool)

fn own_rates(pool: &mut Mempool, now: i64) -> Vec<f64> {
    let txs = pool.get_transactions_sorted_by_fee(1000, now);
    let mut rates = Vec::new();
    for tx in &txs {
        if let Some(fee) = pool.get_fee_for_transaction(&tx.txid()) {
            let size = tx.serialize().len().max(1);
            rates.push(ratio_signed(fee, u128::try_from(size).unwrap_or(1)));
        }
    }
    rates
}

/// A non-negative whole `f64` as an index (saturating).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn f64_to_index(x: f64) -> usize {
    if x.is_nan() || x <= 0.0 {
        0
    } else {
        x as usize
    }
}

#[allow(clippy::arithmetic_side_effects, clippy::cast_precision_loss)]
pub fn estimate_fee(pool: &mut Mempool, blocks: i64, now: i64) -> f64 {
    let min_fee = ratio_signed(MIN_RELAY_FEE, u128::from(TENOS_PER_TEC));
    let mut rates = own_rates(pool, now);
    if rates.is_empty() {
        return min_fee;
    }
    rates.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    let percentile = if blocks <= 2 {
        0.9
    } else if blocks <= 6 {
        0.75
    } else {
        0.5
    };
    let raw = (rates.len() as f64 * percentile).trunc();
    let idx = f64_to_index(raw).min(rates.len().saturating_sub(1));
    let rate = rates.get(idx).copied().unwrap_or(0.0);
    (rate * 1000.0) / TENOS_F
}

/// What `estimate_smart_fee` reports.
#[derive(Debug, Clone, PartialEq)]
pub struct SmartFee {
    pub feerate: f64,
    pub blocks: i64,
    pub confidence: f64,
    pub mempool_size: usize,
}

#[allow(clippy::arithmetic_side_effects, clippy::cast_precision_loss)]
pub fn estimate_smart_fee(pool: &mut Mempool, blocks: i64, now: i64) -> SmartFee {
    let feerate = estimate_fee(pool, blocks, now);
    let mempool_size = pool.count();
    let confidence = 0.95_f64.min(0.5 + (mempool_size as f64 / 10000.0));
    SmartFee {
        feerate,
        blocks,
        confidence,
        mempool_size,
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn get_fee_histogram(pool: &mut Mempool, max_buckets: u32, now: i64) -> Vec<(f64, u64)> {
    let txs = pool.get_transactions_sorted_by_fee(1000, now);
    if txs.is_empty() {
        return Vec::new();
    }
    let mut rates: Vec<f64> = Vec::new();
    for tx in &txs {
        if let Some(fee) = pool.get_fee_for_transaction(&tx.txid()) {
            let size = tx.serialize().len().max(1);
            let r = ratio_signed(fee, u128::try_from(size).unwrap_or(1));
            rates.push(r * 1000.0 / TENOS_F);
        }
    }
    if rates.is_empty() {
        return Vec::new();
    }
    let min_rate = rates.iter().copied().fold(f64::INFINITY, f64::min);
    let max_rate = rates.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if max_rate == min_rate {
        return vec![(min_rate, rates.len() as u64)];
    }
    let bucket_size = (max_rate - min_rate) / f64::from(max_buckets);
    let mut buckets: Vec<(f64, u64)> = Vec::new();
    for rate in &rates {
        let bucket_index = ((rate - min_rate) / bucket_size).trunc();
        let key = min_rate + (bucket_index + 0.5) * bucket_size;
        match buckets.iter_mut().find(|(k, _)| *k == key) {
            Some(b) => b.1 = b.1.saturating_add(1),
            None => buckets.push((key, 1)),
        }
    }
    buckets.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    buckets
}

#[must_use]
pub fn get_minimum_relay_fee() -> f64 {
    ratio_signed(MIN_RELAY_FEE, u128::from(TENOS_PER_TEC)) * 1000.0
}

// ------------------------------------------------------------------------------------------------ from the chain

/// `FEE_ESTIMATE_BLOCKS`
pub const FEE_ESTIMATE_BLOCKS: i64 = 10;
/// `FEE_ESTIMATE_MAX_BLOCKS`
pub const FEE_ESTIMATE_MAX_BLOCKS: i64 = 100;
/// `FEE_ESTIMATE_MAX_LOOKBACK`
pub const FEE_ESTIMATE_MAX_LOOKBACK: i64 = 1000;

/// `-((-a) // b)` for a positive `b`.
fn ceil_div(a: i128, b: i128) -> i128 {
    let neg = a.saturating_neg();
    neg.div_euclid(b).saturating_neg()
}

/// `minimum_feerate_per_kb()`
#[must_use]
pub fn minimum_feerate_per_kb() -> i128 {
    LOW_PRIORITY_RATE.saturating_mul(1000)
}

/// `fallback_feerate_per_kb()`
#[must_use]
pub fn fallback_feerate_per_kb() -> i128 {
    NORMAL_PRIORITY_RATE.saturating_mul(1000)
}

/// `fee_levels_per_kb(normal)`: `(low, normal, high)`, Teno per 1000 bytes.
#[must_use]
pub fn fee_levels_per_kb(normal_per_kb: i128) -> (i128, i128, i128) {
    let floor = minimum_feerate_per_kb();
    let normal = normal_per_kb.max(floor);
    let low = ceil_div(normal.saturating_mul(3), 4).max(floor);
    let high = ceil_div(normal.saturating_mul(3), 2).max(normal);
    (low, normal, high)
}

/// The result of `estimate_fee_from_chain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeEstimate {
    pub feerate_per_kb: i128,
    pub blocks_requested: i64,
    pub blocks_used: i64,
    pub blocks_scanned: i64,
    pub txs: u64,
    pub total_fee: i128,
    pub total_size: u128,
    pub skipped_txs: u64,
    pub fallback: bool,
    pub height: i64,
}

impl FeeEstimate {
    /// `levels_per_kb`: `(low, normal, high)`.
    #[must_use]
    pub fn levels_per_kb(&self) -> (i128, i128, i128) {
        fee_levels_per_kb(self.feerate_per_kb)
    }
}

/// What `estimate_fee_from_chain` reads of the chain.
pub trait FeeChain {
    /// `get_height()` (`-1` for an empty chain).
    fn height(&self) -> i64;
    /// `get_block_at_height(h)`: the transactions of the block, coinbase first.
    fn block_transactions(&self, height: i64) -> Option<Vec<Transaction>>;
    /// `find_transaction(txid)`: the transaction (anywhere in the chain).
    fn find_transaction(&self, txid: &Txid) -> Option<Transaction>;
}

fn confirmed_tx_fee(chain: &dyn FeeChain, tx: &Transaction) -> Option<i128> {
    let mut total_in: i128 = 0;
    for txin in &tx.vin {
        let parent = chain.find_transaction(&txin.prev_txid)?;
        let out = parent.vout.get(usize::try_from(txin.vout).ok()?)?;
        total_in = total_in.saturating_add(i128::from(out.value));
    }
    let out_sum = tx
        .vout
        .iter()
        .fold(0_i128, |a, o| a.saturating_add(i128::from(o.value)));
    Some(total_in.saturating_sub(out_sum))
}

/// `estimate_fee_from_chain(blockchain, nblocks)`.
///
/// # Errors
/// `"nblocks must be between 1 and 100"`.
pub fn estimate_fee_from_chain(chain: &dyn FeeChain, nblocks: i64) -> Result<FeeEstimate, String> {
    if !(1..=FEE_ESTIMATE_MAX_BLOCKS).contains(&nblocks) {
        return Err(format!(
            "nblocks must be between 1 and {FEE_ESTIMATE_MAX_BLOCKS}"
        ));
    }
    let height = chain.height();
    let (mut total_fee, mut total_size) = (0_i128, 0_u128);
    let (mut txs, mut used, mut scanned, mut skipped) = (0_u64, 0_i64, 0_i64, 0_u64);
    let lowest = height
        .saturating_sub(FEE_ESTIMATE_MAX_LOOKBACK)
        .saturating_add(1)
        .max(0);
    let mut h = height;
    while h >= lowest && used < nblocks {
        let block = chain.block_transactions(h);
        h = h.saturating_sub(1);
        let Some(block) = block else { continue };
        scanned = scanned.saturating_add(1);
        let (mut block_fee, mut block_size, mut block_txs) = (0_i128, 0_u128, 0_u64);
        for tx in &block {
            if tx.is_coinbase() {
                continue;
            }
            match confirmed_tx_fee(chain, tx) {
                Some(fee) if fee >= 0 => {
                    block_fee = block_fee.saturating_add(fee);
                    block_size = block_size
                        .saturating_add(u128::try_from(tx.serialize().len()).unwrap_or(0));
                    block_txs = block_txs.saturating_add(1);
                }
                _ => skipped = skipped.saturating_add(1),
            }
        }
        if block_txs == 0 {
            continue;
        }
        total_fee = total_fee.saturating_add(block_fee);
        total_size = total_size.saturating_add(block_size);
        txs = txs.saturating_add(block_txs);
        used = used.saturating_add(1);
    }
    let (per_kb, fallback) = if used == 0 || total_size == 0 {
        (fallback_feerate_per_kb(), true)
    } else {
        let num = total_fee.saturating_mul(1000);
        let den = i128::try_from(total_size).unwrap_or(i128::MAX);
        (ceil_div(num, den).max(minimum_feerate_per_kb()), false)
    };
    Ok(FeeEstimate {
        feerate_per_kb: per_kb,
        blocks_requested: nblocks,
        blocks_used: used,
        blocks_scanned: scanned,
        txs,
        total_fee,
        total_size,
        skipped_txs: skipped,
        fallback,
        height,
    })
}

/// `recommended_rates_per_kb(blockchain, nblocks)`: `(low, normal, high)`; without a chain the default stands in for Normal.
///
/// # Errors
/// As [`estimate_fee_from_chain`].
pub fn recommended_rates_per_kb(
    chain: Option<&dyn FeeChain>,
    nblocks: i64,
) -> Result<(i128, i128, i128), String> {
    match chain {
        None => Ok(fee_levels_per_kb(fallback_feerate_per_kb())),
        Some(c) => Ok(estimate_fee_from_chain(c, nblocks)?.levels_per_kb()),
    }
}
