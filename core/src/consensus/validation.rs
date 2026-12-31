// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The mainnet constants are used directly.
//!
//! No `HashMap` (ordered maps only), checked arithmetic, no panics: anything unexpected is a [`Rejection`], never "valid".

use super::strict::{check_strict, STRICT_RULES_ACTIVATION_HEIGHT};
use std::collections::{BTreeMap, BTreeSet};

use num_bigint::BigUint;

use super::block::{Block, BlockHeader};
use super::guard::witness_committed;
use super::difficulty::{check_chain_difficulty, meets_minimum_difficulty};
use super::merkle::merkle_root;
use super::params::{
    BITCOIN_RETARGET_HEIGHT, COINBASE_MATURITY, GENESIS_HASH, MIN_DIFFICULTY_HEIGHT,
    OP_RETURN_MAX_SIZE, PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT,
};
use super::pow::bits_to_target;
use super::retarget::{bitcoin_style_bits, retarget_window};
use super::reward::block_reward;
use super::script::verify_input_signature;
use super::sigcheck::DeferredCheck;
use super::spend::{check_spend_path, SpendContext, Spent};
use super::tmsg::dust_limit_for_tx;
use super::tx::{Transaction, TxOut};

const OP_RETURN: u8 = 0x6a;

/// An outpoint, txid in display order.
pub type Outpoint = ([u8; 32], u32);

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn outpoint_text(txid: &[u8; 32], vout: u32) -> String {
    format!("{}:{vout}", hex_of(txid))
}

// ------------------------------------------------------------------------------------------------------------- state views

/// A coin of the UTXO set: the output (what the spending rules read) and the two facts the set keeps about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coin {
    pub spent: Spent,
    /// Height of the block that created the coin.
    pub height: u64,
    pub is_coinbase: bool,
}

pub trait CoinView {
    fn coin(&self, txid: &[u8; 32], vout: u32) -> Option<Coin>;
}

/// What the retarget reads of an ancestor block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderInfo {
    pub timestamp: u32,
    pub bits: u32,
}

/// `get_block_at_height(h)` of the chain, reduced to the two header fields `required_bits` uses. `None` when the chain does not
/// have that block.
pub trait HeaderView {
    fn header_at(&self, height: u64) -> Option<HeaderInfo>;
}

/// The parent of the block (`prev_block` of the historical form).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentInfo {
    pub hash: [u8; 32],
    pub timestamp: u32,
    pub bits: u32,
}

// ------------------------------------------------------------------------------------------------------------- rejections

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRejection {
    /// `OP_RETURN output {index} exceeds max size: {size} > 1024`.
    OpReturnTooLarge { index: usize, size: usize },
    /// `Output {index} value {value} below dust limit {limit} (height {height})`.
    BelowDust {
        index: usize,
        value: u64,
        limit: u64,
        height: u64,
    },
}

impl PolicyRejection {
    /// The exact text.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::OpReturnTooLarge { index, size } => {
                format!("OP_RETURN output {index} exceeds max size: {size} > {OP_RETURN_MAX_SIZE}")
            }
            Self::BelowDust {
                index,
                value,
                limit,
                height,
            } => format!("Output {index} value {value} below dust limit {limit} (height {height})"),
        }
    }
}

/// Why a transaction is invalid in block context (`validate_transaction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxRejection {
    Coinbase,
    NoInputs,
    NoOutputs,
    DuplicateInput(Outpoint),
    DoubleSpendInBlock(Outpoint),
    SameBlockCoinbase,
    MissingUtxo(Outpoint),
    Spend(String),
    ImmatureCoinbase,
    Policy(PolicyRejection),
    OutputsExceedInputs,
    /// `validate_block` turns it into `Exception during validation: {class}: {message}`.
    Exception {
        class: String,
        message: String,
    },
}

impl TxRejection {
    /// The exact text (for [`Self::Exception`]: `{class}: {message}`).
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Coinbase => "Coinbase transaction not allowed outside block context".to_string(),
            Self::NoInputs => "No inputs".to_string(),
            Self::NoOutputs => "No outputs".to_string(),
            Self::DuplicateInput((t, v)) => {
                format!(
                    "Duplicate input {} in the same transaction",
                    outpoint_text(t, *v)
                )
            }
            Self::DoubleSpendInBlock((t, v)) => {
                format!("Double spend of {} inside the block", outpoint_text(t, *v))
            }
            Self::SameBlockCoinbase => "Cannot spend coinbase from same block".to_string(),
            Self::MissingUtxo((t, v)) => format!("Missing UTXO {}", outpoint_text(t, *v)),
            Self::Spend(reason) => reason.clone(),
            Self::ImmatureCoinbase => {
                format!("Spending immature coinbase (need {COINBASE_MATURITY} confirmations)")
            }
            Self::Policy(p) => p.message(),
            Self::OutputsExceedInputs => "Outputs exceed inputs".to_string(),
            Self::Exception { class, message } => format!("{class}: {message}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    NoTransactions,
    ParentUnavailable,
    NotCanonicalGenesis,
    GenesisPrevNotZero,
    CannotReplaceGenesis,
    WrongParent {
        block_prev: [u8; 32],
        tip_height: u64,
        tip_hash: [u8; 32],
    },
    TimestampNotIncreasing {
        timestamp: u32,
        parent_timestamp: u32,
    },
    PowNotMet {
        hash: [u8; 32],
        bits: u32,
    },
    BitsMismatch {
        bits: u32,
        required: u32,
        height: u64,
    },
    DifficultyBelowMinimum {
        bits: u32,
    },
    FirstNotCoinbase,
    CoinbaseAt(usize),
    DuplicateTransaction,
    BadMerkleRoot {
        expected: [u8; 32],
    },
    ParentAfterChild {
        txid: [u8; 32],
        index: usize,
        parent: [u8; 32],
        parent_index: usize,
    },
    Tx {
        txid: [u8; 32],
        index: usize,
        reason: TxRejection,
    },
    CoinbaseTooHigh {
        value: u128,
        allowed: u128,
    },
    Policy(PolicyRejection),
    /// An exception (class, message), reported as `Exception during validation: {class}: {message}`.
    Exception {
        class: String,
        message: String,
    },
}

impl Rejection {
    /// The exact text.
    #[must_use]
    pub fn message(&self, difficulty_text: &dyn Fn(u32) -> String) -> String {
        match self {
            Self::NoTransactions => "Block has no transactions".to_string(),
            Self::ParentUnavailable => "Parent block not available".to_string(),
            Self::NotCanonicalGenesis => "First block must be the canonical genesis".to_string(),
            Self::GenesisPrevNotZero => "Genesis prev hash must be zero".to_string(),
            Self::CannotReplaceGenesis => "Cannot replace canonical genesis".to_string(),
            Self::WrongParent {
                block_prev,
                tip_height,
                tip_hash,
            } => format!(
                "Invalid previous block hash: block.prev={} but our tip (height {tip_height}) is {}",
                hex_of(block_prev),
                hex_of(tip_hash)
            ),
            Self::TimestampNotIncreasing {
                timestamp,
                parent_timestamp,
            } => format!(
                "Block timestamp must be greater than previous block ({timestamp} <= {parent_timestamp})"
            ),
            Self::PowNotMet { hash, bits } => format!(
                "Block hash does not meet difficulty target (hash={}, bits=0x{bits:08x})",
                hex_of(hash)
            ),
            Self::BitsMismatch {
                bits,
                required,
                height,
            } => format!(
                "Block bits 0x{bits:08x} does not match the required difficulty 0x{required:08x} for height {height} \
                 (Bitcoin-style retarget, enforced from height {BITCOIN_RETARGET_HEIGHT})"
            ),
            Self::DifficultyBelowMinimum { bits } => format!(
                "Difficulty {} (bits=0x{bits:08x}) below minimum 2.0 (enforced from height {MIN_DIFFICULTY_HEIGHT})",
                difficulty_text(*bits)
            ),
            Self::FirstNotCoinbase => "First transaction is not coinbase".to_string(),
            Self::CoinbaseAt(i) => format!("Coinbase transaction found at position {i}"),
            Self::DuplicateTransaction => "Block contains a duplicate transaction".to_string(),
            Self::BadMerkleRoot { expected } => {
                format!("Invalid merkle root (expected {})", hex_of(expected))
            }
            Self::ParentAfterChild {
                txid,
                index,
                parent,
                parent_index,
            } => format!(
                "Transaction {} (index {index}) spends an output of transaction {} (index {parent_index}), which does not come \
                 before it in the block: a parent must come before its child",
                hex_of(txid),
                hex_of(parent)
            ),
            Self::Tx {
                txid,
                index,
                reason,
            } => format!(
                "Transaction {} (index {index}) invalid: {}",
                hex_of(txid),
                reason.message()
            ),
            Self::CoinbaseTooHigh { value, allowed } => {
                format!("Coinbase reward {value} exceeds allowed {allowed}")
            }
            Self::Policy(p) => p.message(),
            Self::Exception { class, message } => {
                format!("Exception during validation: {class}: {message}")
            }
        }
    }
}

/// Unreachable from block validation (the loop only passes valid indexes); kept so that the case is an exception, never a
/// verdict "valid".
fn index_error() -> (String, String) {
    (
        "IndexError".to_string(),
        "list index out of range".to_string(),
    )
}

// ------------------------------------------------------------------------------------------------------------- output policy

/// The first failing output, in order, is reported.
///
/// An output whose script starts with `OP_RETURN` is checked for size only and then SKIPPED; its size counts the push header
/// (`len - 1`).
///
/// # Errors
pub fn check_outputs_policy(tx: &Transaction, height: u64) -> Result<(), PolicyRejection> {
    let dust_limit = dust_limit_for_tx(tx, Some(height));
    for (index, out) in tx.vout.iter().enumerate() {
        if out.script_pubkey.first() == Some(&OP_RETURN) {
            let size = out.script_pubkey.len().saturating_sub(1);
            if size > OP_RETURN_MAX_SIZE {
                return Err(PolicyRejection::OpReturnTooLarge { index, size });
            }
            continue;
        }
        if out.value < dust_limit {
            return Err(PolicyRejection::BelowDust {
                index,
                value: out.value,
                limit: dust_limit,
                height,
            });
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------------- transactions

/// The clock of a block and the state a transaction of it is judged against.
pub struct BlockTxEnv<'a> {
    pub coins: &'a dyn CoinView,
    /// Height of the block that holds the transaction.
    pub height: u64,
    /// Timestamp of that block.
    pub block_time: u64,
    /// The transactions of the block IN FRONT of the one being checked (the coinbase included), by txid.
    pub earlier: &'a BTreeMap<[u8; 32], &'a Transaction>,
}

/// What a valid transaction contributes to the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxAccepted {
    pub input_sum: u128,
    pub output_sum: u128,
}

fn spent_from_output(out: &TxOut) -> Spent {
    Spent {
        script_pubkey: out.script_pubkey.clone(),
        value: out.value,
        condition: out.condition.clone(),
    }
}

fn sum_values(vout: &[TxOut]) -> Option<u128> {
    vout.iter()
        .try_fold(0_u128, |acc, o| acc.checked_add(u128::from(o.value)))
}

fn exception(class_message: (String, String)) -> TxRejection {
    TxRejection::Exception {
        class: class_message.0,
        message: class_message.1,
    }
}

/// `validate_transaction(tx, utxo_set, None, height, block_time, spent_in_block=..., block_outputs=...)`: the block-context form.
/// On success the transaction's outpoints are added to `spent_in_block`; on failure the set is left as it was.
///
/// `outputs <= inputs`.
///
/// # Errors
/// [`TxRejection`].
pub fn validate_transaction(
    tx: &Transaction,
    env: &BlockTxEnv<'_>,
    spent_in_block: &mut BTreeSet<Outpoint>,
) -> Result<TxAccepted, TxRejection> {
    validate_transaction_inner(tx, env, spent_in_block, None)
}

/// [`validate_transaction`] with an optional queue: when it is given, the signature check of each input is NOT run but put in the
/// queue (to be run by a [`SigPool`](super::sigcheck::SigPool)); every other rule is checked exactly as before.
fn validate_transaction_inner(
    tx: &Transaction,
    env: &BlockTxEnv<'_>,
    spent_in_block: &mut BTreeSet<Outpoint>,
    mut defer: Option<&mut Vec<DeferredCheck>>,
) -> Result<TxAccepted, TxRejection> {
    if tx.is_coinbase() {
        return Err(TxRejection::Coinbase);
    }
    if tx.vin.is_empty() {
        return Err(TxRejection::NoInputs);
    }
    if tx.vout.is_empty() {
        return Err(TxRejection::NoOutputs);
    }
    let outpoints: Vec<Outpoint> = tx.vin.iter().map(|i| (i.prev_txid, i.vout)).collect();
    let mut counts: BTreeMap<&Outpoint, usize> = BTreeMap::new();
    for op in &outpoints {
        let c = counts.entry(op).or_insert(0);
        *c = c.saturating_add(1);
    }
    if let Some(dup) = outpoints
        .iter()
        .find(|op| counts.get(op).is_some_and(|&c| c > 1))
    {
        return Err(TxRejection::DuplicateInput(*dup));
    }
    for op in &outpoints {
        if spent_in_block.contains(op) {
            return Err(TxRejection::DoubleSpendInBlock(*op));
        }
    }

    let ctx = SpendContext::in_block(env.height, env.block_time);
    let mut input_sum: u128 = 0;
    for (idx, txin) in tx.vin.iter().enumerate() {
        let mut coin = env.coins.coin(&txin.prev_txid, txin.vout);
        if coin.is_none() {
            if let Some(prev_tx) = env.earlier.get(&txin.prev_txid) {
                if prev_tx.is_coinbase() {
                    return Err(TxRejection::SameBlockCoinbase);
                }
                let wanted = usize::try_from(txin.vout).ok();
                if let Some(out) = wanted.and_then(|n| prev_tx.vout.get(n)) {
                    coin = Some(Coin {
                        spent: spent_from_output(out),
                        height: env.height,
                        is_coinbase: false,
                    });
                }
            }
        }
        let Some(coin) = coin else {
            return Err(TxRejection::MissingUtxo((txin.prev_txid, txin.vout)));
        };

        let path = match check_spend_path(tx, idx, &coin.spent, &ctx) {
            Err(_) => return Err(exception(index_error())),
            Ok(Err(reason)) => return Err(TxRejection::Spend(reason)),
            Ok(Ok(p)) => p,
        };

        if coin.is_coinbase {
            // `confirmations = current_height - utxo_height + 1 < COINBASE_MATURITY`.
            let confirmations = i128::from(env.height)
                .checked_sub(i128::from(coin.height))
                .and_then(|d| d.checked_add(1))
                .unwrap_or(i128::MIN);
            if confirmations < i128::from(COINBASE_MATURITY) {
                return Err(TxRejection::ImmatureCoinbase);
            }
        }

        if env.height >= STRICT_RULES_ACTIVATION_HEIGHT {
            let view = coin.spent.signature_view();
            let script = path.sig_script.as_deref().unwrap_or(&view.script_pubkey);
            let hashlock = path.sig_hashlock.unwrap_or_else(|| matches!(view.condition_flag, 0xc2 | 0xc3));
            if let Err(why) = check_strict(txin, script, hashlock) {
                return Err(TxRejection::Spend(format!("Input {idx}: {why}")));
            }
        }

        if let Some(queue) = defer.as_mut() {
            queue.push(DeferredCheck {
                tx: tx.clone(),
                input_index: idx,
                spent: coin.spent.signature_view(),
                script_override: path.sig_script.clone(),
                hashlock_override: path.sig_hashlock,
            });
        } else {
            match verify_input_signature(
                tx,
                idx,
                &coin.spent.signature_view(),
                path.sig_script.as_deref(),
                path.sig_hashlock,
            ) {
                Err(_) => return Err(exception(index_error())),
                Ok(v) if !v.ok => {
                    return Err(TxRejection::Spend(v.reason.unwrap_or_default()));
                }
                Ok(_) => {}
            }
        }
        input_sum = input_sum
            .checked_add(u128::from(coin.spent.value))
            .ok_or_else(|| TxRejection::Exception {
                class: "OverflowError".to_string(),
                message: "input sum".to_string(),
            })?;
    }

    check_outputs_policy(tx, env.height).map_err(TxRejection::Policy)?;

    let output_sum = sum_values(&tx.vout).ok_or_else(|| TxRejection::Exception {
        class: "OverflowError".to_string(),
        message: "output sum".to_string(),
    })?;
    if output_sum > input_sum {
        return Err(TxRejection::OutputsExceedInputs);
    }
    spent_in_block.extend(outpoints);
    Ok(TxAccepted {
        input_sum,
        output_sum,
    })
}

// ------------------------------------------------------------------------------------------------------------- blocks

/// What a valid block adds up to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidBlock {
    /// `sum(inputs) - sum(outputs)` over the non-coinbase transactions (always `>= 0` for a valid block).
    pub total_fees: u128,
}

/// The bits a block at `height` (>= `BITCOIN_RETARGET_HEIGHT`) must have, or `Ok(None)` when the chain does not hold the window
/// blocks. `Err` only if the compact form of the new target does not fit 32 bits, which the powLimit cap makes impossible (see
/// `retarget::bitcoin_style_bits`).
fn required_bits_at(
    headers: &dyn HeaderView,
    height: u64,
    parent_bits: u32,
) -> Result<Option<u32>, Rejection> {
    let Some((first, last)) = retarget_window(height) else {
        return Ok(Some(parent_bits));
    };
    let (Some(start), Some(end)) = (headers.header_at(first), headers.header_at(last)) else {
        return Ok(None);
    };
    match bitcoin_style_bits(start.timestamp, end.timestamp, end.bits) {
        Some(bits) => Ok(Some(bits)),
        None => Err(Rejection::Exception {
            class: "ValueError".to_string(),
            message: "retarget does not fit 32 bits".to_string(),
        }),
    }
}

/// `coins` is the UTXO set BEFORE the block; `headers` serves the two window blocks of a retarget; `parent` is `None` only for
/// height 0.
///
/// # Errors
pub fn validate_block(
    block: &Block,
    coins: &dyn CoinView,
    headers: &dyn HeaderView,
    height: u64,
    parent: Option<&ParentInfo>,
) -> Result<ValidBlock, Rejection> {
    validate_block_inner(block, coins, headers, height, parent, &|header, target| header.meets_target(target), None, true)
}

/// [`validate_block`] with the proof-of-work predicate supplied by the caller. **For tests only**: the real predicate is
/// `BlockHeader::meets_target` (what [`validate_block`] passes).
///
/// # Errors
/// As [`validate_block`].
pub fn validate_block_with_pow(
    block: &Block,
    coins: &dyn CoinView,
    headers: &dyn HeaderView,
    height: u64,
    parent: Option<&ParentInfo>,
    pow_ok: &dyn Fn(&BlockHeader, &BigUint) -> bool,
) -> Result<ValidBlock, Rejection> {
    validate_block_inner(block, coins, headers, height, parent, pow_ok, None, false)
}

/// [`validate_block`] without running the signature checks: they are returned (in the order the inline validator would have run them)
/// for a [`SigPool`](super::sigcheck::SigPool) to run. The block is valid when this returns `Ok` AND every returned check verifies.
/// When this returns `Err`, that rejection is not necessarily the one the inline validator reports (a failing signature earlier in
/// the block would have been reported first): the caller that needs the exact reason runs [`validate_block`] on the block.
///
/// # Errors
/// [`Rejection`] for the rules other than the signatures.
pub fn validate_block_deferred(
    block: &Block,
    coins: &dyn CoinView,
    headers: &dyn HeaderView,
    height: u64,
    parent: Option<&ParentInfo>,
) -> Result<(ValidBlock, Vec<DeferredCheck>), Rejection> {
    let mut checks = Vec::new();
    let valid = validate_block_inner(block, coins, headers, height, parent, &|header, target| header.meets_target(target), Some(&mut checks), true)?;
    Ok((valid, checks))
}

/// [`validate_block_deferred`] with the proof-of-work predicate supplied by the caller. **For tests only**, like
/// [`validate_block_with_pow`].
///
/// # Errors
/// As [`validate_block_deferred`].
pub fn validate_block_deferred_with_pow(
    block: &Block,
    coins: &dyn CoinView,
    headers: &dyn HeaderView,
    height: u64,
    parent: Option<&ParentInfo>,
    pow_ok: &dyn Fn(&BlockHeader, &BigUint) -> bool,
) -> Result<(ValidBlock, Vec<DeferredCheck>), Rejection> {
    let mut checks = Vec::new();
    let valid = validate_block_inner(block, coins, headers, height, parent, pow_ok, Some(&mut checks), false)?;
    Ok((valid, checks))
}

#[allow(clippy::too_many_arguments)]
fn validate_block_inner(
    block: &Block,
    coins: &dyn CoinView,
    headers: &dyn HeaderView,
    height: u64,
    parent: Option<&ParentInfo>,
    pow_ok: &dyn Fn(&BlockHeader, &BigUint) -> bool,
    mut defer: Option<&mut Vec<DeferredCheck>>,
    main_chain: bool,
) -> Result<ValidBlock, Rejection> {
    let Some(coinbase) = block.transactions.first() else {
        return Err(Rejection::NoTransactions);
    };
    let has_parent = height > 0;
    let block_hash = block.header.hash();
    let genesis = hex_of(&block_hash) == GENESIS_HASH;
    let mut parent_info: Option<&ParentInfo> = None;
    if has_parent {
        let Some(p) = parent else {
            return Err(Rejection::ParentUnavailable);
        };
        parent_info = Some(p);
    }
    match parent_info {
        None => {
            if !genesis {
                return Err(Rejection::NotCanonicalGenesis);
            }
            if block.header.prev_block_hash != [0_u8; 32] {
                return Err(Rejection::GenesisPrevNotZero);
            }
        }
        Some(p) => {
            if genesis {
                return Err(Rejection::CannotReplaceGenesis);
            }
            if block.header.prev_block_hash != p.hash {
                return Err(Rejection::WrongParent {
                    block_prev: block.header.prev_block_hash,
                    tip_height: height.saturating_sub(1),
                    tip_hash: p.hash,
                });
            }
            if block.header.timestamp <= p.timestamp {
                return Err(Rejection::TimestampNotIncreasing {
                    timestamp: block.header.timestamp,
                    parent_timestamp: p.timestamp,
                });
            }
        }
    }

    let target = bits_to_target(block.header.bits);
    if !pow_ok(&block.header, &target) {
        return Err(Rejection::PowNotMet {
            hash: block_hash,
            bits: block.header.bits,
        });
    }

    if main_chain {
        let header_at = |h: u64| headers.header_at(h).map(|i| (i.timestamp, i.bits));
        if let Err(message) = check_chain_difficulty(height, &hex_of(&block_hash), block.header.bits, &header_at) {
            return Err(Rejection::Exception { class: "Difficulty".to_string(), message });
        }
    }

    if !main_chain && height >= BITCOIN_RETARGET_HEIGHT {
        // Heights >= 20160 always have a parent (height > 0), so `parent_info` is Some here.
        let parent_bits = parent_info.map_or(block.header.bits, |p| p.bits);
        if let Some(required) = required_bits_at(headers, height, parent_bits)? {
            if block.header.bits != required {
                return Err(Rejection::BitsMismatch {
                    bits: block.header.bits,
                    required,
                    height,
                });
            }
        }
    }

    if !main_chain && height >= MIN_DIFFICULTY_HEIGHT && !meets_minimum_difficulty(block.header.bits) {
        return Err(Rejection::DifficultyBelowMinimum {
            bits: block.header.bits,
        });
    }

    if !coinbase.is_coinbase() {
        return Err(Rejection::FirstNotCoinbase);
    }
    for (i, tx) in block.transactions.iter().enumerate().skip(1) {
        if tx.is_coinbase() {
            return Err(Rejection::CoinbaseAt(i));
        }
    }

    let txids: Vec<[u8; 32]> = block.transactions.iter().map(Transaction::txid).collect();
    let distinct: BTreeSet<&[u8; 32]> = txids.iter().collect();
    if distinct.len() != txids.len() {
        return Err(Rejection::DuplicateTransaction);
    }

    // no output may replace an unspent one with the same outpoint (BIP-30): a disconnect could not bring the old coin back
    if height >= STRICT_RULES_ACTIVATION_HEIGHT {
        for (tx, txid) in block.transactions.iter().zip(txids.iter()) {
            if (0..tx.vout.len()).any(|n| u32::try_from(n).is_ok_and(|n| coins.coin(txid, n).is_some())) {
                return Err(Rejection::DuplicateTransaction);
            }
        }
    }

    let calculated = merkle_root(&txids);
    if calculated != block.header.merkle_root {
        return Err(Rejection::BadMerkleRoot {
            expected: calculated,
        });
    }

    // Parent / child inside the block. `position` is where every transaction sits; `earlier` holds the transactions in front of
    // the one being checked, the coinbase included. Below the activation height the whole block is the lookup set; the mainnet
    // height is 0, so that branch is never taken.
    if main_chain && !witness_committed(block, height) {
        return Err(Rejection::Exception {
            class: "WitnessCommitment".to_string(),
            message: "the witness commitment is missing or wrong".to_string(),
        });
    }
    let enforce_order = height
        .checked_sub(PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT)
        .is_some();
    let position: BTreeMap<[u8; 32], usize> =
        txids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let mut earlier: BTreeMap<[u8; 32], &Transaction> = BTreeMap::new();
    if enforce_order {
        if let Some(first_id) = txids.first() {
            earlier.insert(*first_id, coinbase);
        }
    } else {
        for (id, tx) in txids.iter().zip(block.transactions.iter()) {
            earlier.insert(*id, tx);
        }
    }

    let block_time = u64::from(block.header.timestamp);
    let mut spent_in_block: BTreeSet<Outpoint> = BTreeSet::new();
    let mut total_fees: u128 = 0;
    for (index, (tx, txid)) in block
        .transactions
        .iter()
        .zip(txids.iter())
        .enumerate()
        .skip(1)
    {
        if enforce_order {
            for txin in &tx.vin {
                if let Some(&parent_index) = position.get(&txin.prev_txid) {
                    if parent_index >= index {
                        return Err(Rejection::ParentAfterChild {
                            txid: *txid,
                            index,
                            parent: txin.prev_txid,
                            parent_index,
                        });
                    }
                }
            }
        }
        let env = BlockTxEnv {
            coins,
            height,
            block_time,
            earlier: &earlier,
        };
        let accepted = match validate_transaction_inner(tx, &env, &mut spent_in_block, defer.as_deref_mut()) {
            Ok(a) => a,
            Err(TxRejection::Exception { class, message }) => {
                return Err(Rejection::Exception { class, message });
            }
            Err(reason) => {
                return Err(Rejection::Tx {
                    txid: *txid,
                    index,
                    reason,
                });
            }
        };
        let fee = accepted.input_sum.saturating_sub(accepted.output_sum);
        total_fees = total_fees
            .checked_add(fee)
            .ok_or_else(|| Rejection::Exception {
                class: "OverflowError".to_string(),
                message: "total fees".to_string(),
            })?;
        if enforce_order {
            earlier.insert(*txid, tx);
        }
    }

    let coinbase_value = sum_values(&coinbase.vout).ok_or_else(|| Rejection::Exception {
        class: "OverflowError".to_string(),
        message: "coinbase value".to_string(),
    })?;
    let allowed = u128::from(block_reward(height))
        .checked_add(total_fees)
        .ok_or_else(|| Rejection::Exception {
            class: "OverflowError".to_string(),
            message: "allowed reward".to_string(),
        })?;
    if coinbase_value > allowed {
        return Err(Rejection::CoinbaseTooHigh {
            value: coinbase_value,
            allowed,
        });
    }

    for tx in &block.transactions {
        check_outputs_policy(tx, height).map_err(Rejection::Policy)?;
    }

    Ok(ValidBlock { total_fees })
}
