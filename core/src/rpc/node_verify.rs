// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Here the view is a [`Chainstate`]: the live coins created before the range, plus the coins the range spends that the live
//! set no longer holds (found in the block that created them), then every block of the range is connected on it. A healthy
//! chain ends with a view equal to the live set.
//!
//! The node of this crate keeps its blocks in one place and answers one call at a time, so the phases that exist only because
//! blocks can arrive while it runs (the snapshot, the late blocks, the lock) collapse into one pass.
use super::{NodeState, Row};
use crate::consensus::block::Block;
use crate::consensus::genesis::genesis_hash;
use crate::consensus::hash::sha256;
use crate::consensus::merkle::merkle_root;
use crate::consensus::params::{HASHLOCK_MAX_PREIMAGE_SIZE, HASHLOCK_MIN_PREIMAGE_SIZE};
use crate::consensus::pow::bits_to_target;
use crate::consensus::script::{verify_input_signature, SpentOutput};
use crate::consensus::spend::{extract_c4_redeem_candidate, find_hashlock_preimage};
use crate::consensus::tx::{parse_tx, Condition, TimeMode, Transaction};
use crate::consensus::validation::{
    validate_block, Coin, CoinView, HeaderInfo, HeaderView, ParentInfo,
};
use crate::difficulty_display::{difficulty_from_bits, float_text};
use crate::rpc::build::{hex_of, jbool, jint, jopt_str, ju64, obj};
use crate::rpc::dispatch::RpcFailure;
use crate::rpc::json::JsonValue;
use crate::rpc::valops::int_of;
use crate::storage::chainstate::Chainstate;
use crate::storage::codec::Outpoint;
use crate::storage::undo::decode_undo;
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive};
use std::collections::{BTreeMap, BTreeSet};

type Args<'a> = &'a [(Option<&'static str>, JsonValue)];

const MIN_CHECKLEVEL: i64 = 0;
const MAX_CHECKLEVEL: i64 = 4;

fn arg_at<'a>(args: Args<'a>, i: usize) -> &'a JsonValue {
    args.get(i).map_or(&JsonValue::Null, |(_, v)| v)
}

fn validate_verify_args(
    checklevel: &JsonValue,
    nblocks: &JsonValue,
) -> Result<(BigInt, BigInt), RpcFailure> {
    fn as_int(value: &JsonValue, name: &str) -> Result<BigInt, RpcFailure> {
        let must = || RpcFailure::value(&format!("{name} must be an integer"));
        match value {
            JsonValue::Bool(_) => Err(must()),
            JsonValue::Float(f) if !(f.is_finite() && f.fract() == 0.0) => Err(must()),
            other => match int_of(other) {
                Ok(n) => Ok(n),
                Err(RpcFailure::Value(_)) => Err(must()),
                Err(RpcFailure::Other { class, .. }) if class == "TypeError" => Err(must()),
                Err(e) => Err(e),
            },
        }
    }
    let level = as_int(checklevel, "checklevel")?;
    let count = as_int(nblocks, "nblocks")?;
    if level < BigInt::from(MIN_CHECKLEVEL) || level > BigInt::from(MAX_CHECKLEVEL) {
        return Err(RpcFailure::value(&format!(
            "checklevel must be between {MIN_CHECKLEVEL} and {MAX_CHECKLEVEL} (got {level})"
        )));
    }
    if count.is_negative() {
        return Err(RpcFailure::value(&format!(
            "nblocks must be 0 (the whole chain) or a positive number of blocks (got {count})"
        )));
    }
    Ok((level, count))
}

/// `VerifyResult`.
struct Report {
    ok: bool,
    checklevel: i64,
    checked: u64,
    start_height: u64,
    tip_height: u64,
    error_height: Option<u64>,
    reason: Option<String>,
    full_chain: bool,
    note: Option<String>,
    /// Insertion order is the order of the keys in the answer.
    conditional: Vec<(String, u64)>,
}

impl Report {
    fn fail(mut self, height: Option<u64>, reason: String) -> Self {
        self.ok = false;
        self.error_height = height;
        self.reason = Some(reason);
        self
    }

    fn verbose(&self) -> JsonValue {
        obj(vec![
            ("checklevel", jint(self.checklevel)),
            ("checked", ju64(self.checked)),
            ("start_height", ju64(self.start_height)),
            ("tip_height", ju64(self.tip_height)),
            (
                "error_height",
                self.error_height.map_or(JsonValue::Null, ju64),
            ),
            ("reason", jopt_str(self.reason.clone())),
            ("full_chain", jbool(self.full_chain)),
            ("note", jopt_str(self.note.clone())),
            (
                "conditional",
                obj(self
                    .conditional
                    .iter()
                    .map(|(k, v)| (k.as_str(), ju64(*v)))
                    .collect()),
            ),
            ("valid", jbool(self.ok)),
        ])
    }
}

/// The retarget window of `validate_block`: the two header fields it reads of an ancestor.
struct RowHeaders<'a>(&'a [Row]);

impl HeaderView for RowHeaders<'_> {
    fn header_at(&self, height: u64) -> Option<HeaderInfo> {
        let r = self.0.get(usize::try_from(height).ok()?)?;
        Some(HeaderInfo {
            timestamp: r.timestamp,
            bits: r.bits,
        })
    }
}

fn difficulty_text(bits: u32) -> String {
    float_text(difficulty_from_bits(bits))
}

// ------------------------------------------------------------------------------------------------- conditional audit

fn flag_name(c: &Condition) -> Option<&'static str> {
    match c {
        Condition::None => None,
        Condition::TimeLock { .. } => Some("C1"),
        Condition::HashLock { .. } => Some("C2"),
        Condition::TimeLockHashLock { .. } => Some("C3"),
        Condition::HashLockExpiry { .. } => Some("C4"),
        Condition::Full { .. } => Some("C5"),
    }
}

fn bump(stats: &mut Vec<(String, u64)>, key: String) {
    if let Some(slot) = stats.iter_mut().find(|(k, _)| *k == key) {
        slot.1 += 1;
    } else {
        stats.push((key, 1));
    }
}

fn clock(mode: TimeMode, height: u64, block_time: u64) -> u64 {
    match mode {
        TimeMode::Height => height,
        TimeMode::Timestamp => block_time,
    }
}

fn unit_of(mode: TimeMode) -> &'static str {
    match mode {
        TimeMode::Height => "height",
        TimeMode::Timestamp => "timestamp",
    }
}

/// A typed [`Condition`] cannot hold an unknown flag, a bad `time_mode` or a secret hash that is not 32 bytes; what is left to
/// check is the refund script and the C5 window.
fn audit_output(txid: &[u8; 32], idx: usize, c: &Condition) -> Option<String> {
    let name = flag_name(c)?;
    let where_ = format!("output {}:{idx}", hex_of(txid));
    match c {
        Condition::HashLockExpiry { refund_script, .. } if refund_script.is_empty() => {
            Some(format!("{where_} ({name}) has no refund script"))
        }
        Condition::Full {
            lock_time,
            expiry_time,
            refund_script,
            ..
        } => {
            if refund_script.is_empty() {
                Some(format!("{where_} ({name}) has no refund script"))
            } else if lock_time > expiry_time {
                Some(format!(
                    "{where_} (C5) has lock_time {lock_time} after expiry_time {expiry_time} (empty redeem window)"
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn audit_round_trip(tx: &Transaction) -> Option<String> {
    if !tx.vout.iter().any(|o| o.is_conditional()) {
        return None;
    }
    let txid = hex_of(&tx.txid());
    let again = match parse_tx(&tx.serialize(), 0) {
        Ok((t, _)) => t,
        Err(e) => {
            return Some(format!(
                "transaction {txid} does not survive serialize/parse (ValueError: {})",
                e.message()
            ))
        }
    };
    if again.vout.len() != tx.vout.len() {
        return Some(format!(
            "transaction {txid} changes its output count on the wire"
        ));
    }
    for (i, (a, b)) in tx.vout.iter().zip(again.vout.iter()).enumerate() {
        if a != b {
            return Some(format!("output {txid}:{i} changes a field on the wire"));
        }
    }
    None
}

fn sig_verdict(
    tx: &Transaction,
    idx: usize,
    utxo: &SpentOutput,
    script: Option<&[u8]>,
    hashlock: Option<bool>,
) -> Result<(), String> {
    match verify_input_signature(tx, idx, utxo, script, hashlock) {
        Ok(v) if v.ok => Ok(()),
        Ok(v) => Err(v.reason.unwrap_or_default()),
        Err(e) => Err(e.to_string()),
    }
}

fn preimage_matches(
    tx: &Transaction,
    idx: usize,
    spk: &[u8],
    secret_hash: &[u8; 32],
) -> Result<(), String> {
    let pre = match find_hashlock_preimage(tx, idx, spk) {
        Ok(Ok(p)) => p,
        Ok(Err(why)) => return Err(why.to_string()),
        Err(e) => return Err(e.to_string()),
    };
    if !(HASHLOCK_MIN_PREIMAGE_SIZE..=HASHLOCK_MAX_PREIMAGE_SIZE).contains(&pre.len()) {
        return Err(format!(
            "preimage of {} bytes is outside {HASHLOCK_MIN_PREIMAGE_SIZE}..{HASHLOCK_MAX_PREIMAGE_SIZE}",
            pre.len()
        ));
    }
    if sha256(&pre) != *secret_hash {
        return Err("SHA-256(preimage) is not the secret_hash".to_string());
    }
    Ok(())
}

fn audit_input(
    tx: &Transaction,
    idx: usize,
    coin: &Coin,
    height: u64,
    block_time: u64,
    stats: &mut Vec<(String, u64)>,
) -> Option<String> {
    let name = flag_name(&coin.spent.condition)?;
    let txin = tx.vin.get(idx)?;
    let r = format!(
        "input {idx} of {} (spends {}:{})",
        hex_of(&tx.txid()),
        hex_of(&txin.prev_txid),
        txin.vout
    );
    let spk = coin.spent.script_pubkey.as_slice();
    let view = coin.spent.signature_view();
    match &coin.spent.condition {
        Condition::None => None,
        Condition::TimeLock {
            time_mode,
            lock_time,
        } => {
            let now = clock(*time_mode, height, block_time);
            if now < *lock_time {
                return Some(format!(
                    "{r}: {name} spent too early ({} {now} < lock_time {lock_time})",
                    unit_of(*time_mode)
                ));
            }
            if let Err(why) = sig_verdict(tx, idx, &view, None, None) {
                return Some(format!("{r}: {name} signature: {why}"));
            }
            bump(stats, format!("{name} spends"));
            None
        }
        Condition::HashLock { secret_hash } => {
            if let Err(why) = preimage_matches(tx, idx, spk, secret_hash) {
                return Some(format!("{r}: {name} hash lock not opened ({why})"));
            }
            if let Err(why) = sig_verdict(tx, idx, &view, None, None) {
                return Some(format!("{r}: {name} signature: {why}"));
            }
            bump(stats, format!("{name} spends"));
            None
        }
        Condition::TimeLockHashLock {
            time_mode,
            lock_time,
            secret_hash,
        } => {
            let now = clock(*time_mode, height, block_time);
            if now < *lock_time {
                return Some(format!(
                    "{r}: {name} spent too early ({} {now} < lock_time {lock_time})",
                    unit_of(*time_mode)
                ));
            }
            if let Err(why) = preimage_matches(tx, idx, spk, secret_hash) {
                return Some(format!("{r}: {name} hash lock not opened ({why})"));
            }
            if let Err(why) = sig_verdict(tx, idx, &view, None, None) {
                return Some(format!("{r}: {name} signature: {why}"));
            }
            bump(stats, format!("{name} spends"));
            None
        }
        Condition::HashLockExpiry {
            secret_hash,
            time_mode,
            expiry_time,
            refund_script,
        } => audit_two_owner_input(
            tx,
            idx,
            &r,
            name,
            &view,
            (*time_mode, None, *expiry_time),
            secret_hash,
            refund_script,
            (height, block_time),
            stats,
        ),
        Condition::Full {
            time_mode,
            lock_time,
            secret_hash,
            expiry_time,
            refund_script,
        } => {
            if lock_time > expiry_time {
                return Some(format!(
                    "{r}: C5 output has no usable window ({lock_time}..{expiry_time})"
                ));
            }
            audit_two_owner_input(
                tx,
                idx,
                &r,
                name,
                &view,
                (*time_mode, Some(*lock_time), *expiry_time),
                secret_hash,
                refund_script,
                (height, block_time),
                stats,
            )
        }
    }
}

/// `window` is `(time_mode, start, expiry)`; `start` is `None` for C4.
#[allow(clippy::too_many_arguments)]
fn audit_two_owner_input(
    tx: &Transaction,
    idx: usize,
    r: &str,
    name: &str,
    view: &SpentOutput,
    window: (TimeMode, Option<u64>, u64),
    secret_hash: &[u8; 32],
    refund_script: &[u8],
    clock_of_block: (u64, u64),
    stats: &mut Vec<(String, u64)>,
) -> Option<String> {
    let (mode, start, expiry) = window;
    if refund_script.is_empty() {
        return Some(format!(
            "{r}: {name} output is malformed (secret_hash / refund_script)"
        ));
    }
    let unit = unit_of(mode);
    let now = clock(mode, clock_of_block.0, clock_of_block.1);
    let owner = view.script_pubkey.as_slice();
    let cand = extract_c4_redeem_candidate(tx, idx, owner).ok().flatten();
    let redeem = cand.as_ref().is_some_and(|c| sha256(c) == *secret_hash);
    if redeem {
        let n = cand.as_ref().map_or(0, Vec::len);
        if !(HASHLOCK_MIN_PREIMAGE_SIZE..=HASHLOCK_MAX_PREIMAGE_SIZE).contains(&n) {
            return Some(format!(
                "{r}: {name} preimage of {n} bytes is outside {HASHLOCK_MIN_PREIMAGE_SIZE}..{HASHLOCK_MAX_PREIMAGE_SIZE}"
            ));
        }
    }
    if let Some(s) = start {
        if now < s {
            return Some(format!(
                "{r}: C5 spent while still LOCKED ({unit} {now} < lock_time {s}); {} attempt",
                if redeem { "redeem" } else { "refund" }
            ));
        }
    }
    let (script, path): (&[u8], &str) = if redeem {
        if now > expiry {
            return Some(format!(
                "{r}: {name} REDEEM after the expiry ({unit} {now} > expiry {expiry}; the expiry itself is the last redeem {unit})"
            ));
        }
        (owner, "redeem")
    } else {
        if now <= expiry {
            return Some(format!(
                "{r}: {name} REFUND before the expiry has passed ({unit} {now} <= expiry {expiry}; refund opens at {})",
                u128::from(expiry) + 1
            ));
        }
        (refund_script, "refund")
    };
    if let Err(why) = sig_verdict(tx, idx, view, Some(script), Some(path == "redeem")) {
        return Some(format!(
            "{r}: {name} {} is not signed by the {path} owner: {why}",
            path.to_uppercase()
        ));
    }
    bump(stats, format!("{name} {path}"));
    None
}

fn audit_block(
    block: &Block,
    height: u64,
    view: &Chainstate,
    stats: &mut Vec<(String, u64)>,
) -> Option<String> {
    let block_time = u64::from(block.header.timestamp);
    let mut in_block: BTreeMap<[u8; 32], &Transaction> = BTreeMap::new();
    for (tx_index, tx) in block.transactions.iter().enumerate() {
        let txid = tx.txid();
        for (i, out) in tx.vout.iter().enumerate() {
            if let Some(why) = audit_output(&txid, i, &out.condition) {
                return Some(why);
            }
            if let Some(name) = flag_name(&out.condition) {
                bump(stats, format!("{name} outputs"));
            }
        }
        if let Some(why) = audit_round_trip(tx) {
            return Some(why);
        }
        if tx_index > 0 && !tx.is_coinbase() {
            for (idx, txin) in tx.vin.iter().enumerate() {
                let key: Outpoint = (txin.prev_txid, txin.vout);
                let mut coin = view.coin(&key.0, key.1);
                if coin.is_none() {
                    if let Some(prev) = in_block.get(&txin.prev_txid) {
                        if let Some(out) = usize::try_from(txin.vout)
                            .ok()
                            .and_then(|v| prev.vout.get(v))
                        {
                            coin = Some(coin_of(out, height, prev.is_coinbase()));
                        }
                    }
                }
                let Some(coin) = coin else {
                    return Some(format!(
                        "input {idx} of {} spends {}:{}, which does not exist",
                        hex_of(&txid),
                        hex_of(&txin.prev_txid),
                        txin.vout
                    ));
                };
                if let Some(why) = audit_input(tx, idx, &coin, height, block_time, stats) {
                    return Some(why);
                }
            }
        }
        in_block.insert(txid, tx);
    }
    None
}

fn coin_of(out: &crate::consensus::tx::TxOut, height: u64, is_coinbase: bool) -> Coin {
    Coin {
        spent: crate::consensus::spend::Spent {
            script_pubkey: out.script_pubkey.clone(),
            value: out.value,
            condition: out.condition.clone(),
        },
        height,
        is_coinbase,
    }
}

// ------------------------------------------------------------------------------------------------- comparison texts

fn bytes_repr(b: &[u8]) -> String {
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut s = String::from("b");
    s.push(quote);
    for &x in b {
        match x {
            b'\\' => s.push_str("\\\\"),
            b'\t' => s.push_str("\\t"),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            x if char::from(x) == quote => {
                s.push('\\');
                s.push(char::from(x));
            }
            0x20..=0x7e => s.push(char::from(x)),
            x => s.push_str(&format!("\\x{x:02x}")),
        }
    }
    s.push(quote);
    s
}

type Fields<'a> = (
    u8,
    Option<TimeMode>,
    Option<u64>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<u64>,
);

fn compared_fields(c: &Coin) -> Vec<(&'static str, String)> {
    let (flag, mode, lock, secret, refund, expiry): Fields<'_> = match &c.spent.condition {
        Condition::None => (0, None, None, None, None, None),
        Condition::TimeLock {
            time_mode,
            lock_time,
        } => (0xC1, Some(*time_mode), Some(*lock_time), None, None, None),
        Condition::HashLock { secret_hash } => {
            (0xC2, None, None, Some(secret_hash.as_slice()), None, None)
        }
        Condition::TimeLockHashLock {
            time_mode,
            lock_time,
            secret_hash,
        } => (
            0xC3,
            Some(*time_mode),
            Some(*lock_time),
            Some(secret_hash.as_slice()),
            None,
            None,
        ),
        Condition::HashLockExpiry {
            secret_hash,
            time_mode,
            expiry_time,
            refund_script,
        } => (
            0xC4,
            Some(*time_mode),
            Some(*expiry_time),
            Some(secret_hash.as_slice()),
            Some(refund_script.as_slice()),
            None,
        ),
        Condition::Full {
            time_mode,
            lock_time,
            secret_hash,
            expiry_time,
            refund_script,
        } => (
            0xC5,
            Some(*time_mode),
            Some(*lock_time),
            Some(secret_hash.as_slice()),
            Some(refund_script.as_slice()),
            Some(*expiry_time),
        ),
    };
    let opt_int = |v: Option<u64>| v.map_or("None".to_string(), |n| n.to_string());
    let opt_bytes = |v: Option<&[u8]>| v.map_or("None".to_string(), bytes_repr);
    vec![
        ("value", c.spent.value.to_string()),
        (
            "script_pubkey",
            format!("'{}'", hex_of(&c.spent.script_pubkey)),
        ),
        ("height", c.height.to_string()),
        (
            "is_coinbase",
            if c.is_coinbase { "True" } else { "False" }.to_string(),
        ),
        ("condition_flag", flag.to_string()),
        ("time_mode", opt_int(mode.map(|m| u64::from(m.byte())))),
        ("lock_time", opt_int(lock)),
        ("secret_hash", opt_bytes(secret)),
        ("refund_script", opt_bytes(refund)),
        ("expiry_time", opt_int(expiry)),
    ]
}

fn disagreement(key: &Outpoint, live: &Coin, expected: &Coin) -> String {
    let a = compared_fields(live);
    let b = compared_fields(expected);
    for ((name, x), (_, y)) in a.iter().zip(b.iter()) {
        if x != y {
            return format!(
                "UTXO set disagrees with the chain for output {}:{}: {name} is {x}, the block says {y}",
                hex_of(&key.0),
                key.1
            );
        }
    }
    format!(
        "UTXO set disagrees with the chain for output {}:{}",
        hex_of(&key.0),
        key.1
    )
}

// ------------------------------------------------------------------------------------------------- the command

impl NodeState {
    /// `verify_chain(checklevel, nblocks, verbose)` of the RPC layer.
    pub(super) fn verify_chain(&mut self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let raw_level = arg_at(args, 0);
        let raw_count = arg_at(args, 1);
        let level_in = if matches!(raw_level, JsonValue::Null) {
            JsonValue::Int(BigInt::from(3))
        } else {
            raw_level.clone()
        };
        let count_in = if matches!(raw_count, JsonValue::Null) {
            JsonValue::Int(BigInt::from(6))
        } else {
            raw_count.clone()
        };
        let verbose = matches!(arg_at(args, 2), JsonValue::Bool(true));
        let (level, count) = validate_verify_args(&level_in, &count_in)?;
        let level = level.to_i64().unwrap_or(0);
        let report = self.verify_chain_detailed(level, &count)?;
        if verbose {
            return Ok(report.verbose());
        }
        if report.ok {
            return Ok(JsonValue::Bool(true));
        }
        Ok(obj(vec![
            ("valid", JsonValue::Bool(false)),
            (
                "error_height",
                report.error_height.map_or(JsonValue::Null, ju64),
            ),
            ("reason", jopt_str(report.reason)),
        ]))
    }

    fn verify_chain_detailed(
        &mut self,
        level: i64,
        nblocks: &BigInt,
    ) -> Result<Report, RpcFailure> {
        let total_blocks = self.hashes.len();
        let tip = i64::try_from(total_blocks).unwrap_or(i64::MAX) - 1;
        let note = (level >= 4 && nblocks.is_positive())
            .then(|| "level 4 always checks the whole chain; nblocks was ignored".to_string());
        let start: u64 = if !nblocks.is_positive() || level >= 4 {
            0
        } else {
            let wanted = BigInt::from(tip) - nblocks + BigInt::from(1);
            wanted.to_u64().unwrap_or(0)
        };
        let report = Report {
            ok: false,
            checklevel: level,
            checked: 0,
            start_height: start,
            tip_height: u64::try_from(tip.max(0)).unwrap_or(0),
            error_height: None,
            reason: None,
            full_chain: start == 0,
            note,
            conditional: Vec::new(),
        };
        if total_blocks == 0 {
            return Ok(report.fail(None, "the chain is empty".to_string()));
        }
        let genesis_ok = self.hashes.first().copied() == genesis_hash();
        if !genesis_ok {
            return Ok(report.fail(Some(0), "block 0 is not the canonical genesis".to_string()));
        }
        let tip_u = u64::try_from(tip).unwrap_or(0);
        let mut report = report;
        let mut blocks: Vec<Block> = Vec::new();
        for h in start..=tip_u {
            let hash = *self
                .hashes
                .get(usize::try_from(h).unwrap_or(usize::MAX))
                .ok_or_else(|| RpcFailure::value("chain index out of range"))?;
            blocks.push(self.read_block(&hash)?);
        }

        // ---- the replay view (levels 3 and 4): see the module documentation
        let mut view = Chainstate::new();
        if level >= 3 {
            self.ensure_tx_index()?;
            let mut base: BTreeMap<Outpoint, Coin> = self
                .node
                .chainstate()
                .iter()
                .filter(|(_, c)| c.height < start)
                .map(|(o, c)| (*o, c.clone()))
                .collect();
            if start > 0 {
                let range_txids: BTreeSet<[u8; 32]> = blocks
                    .iter()
                    .flat_map(|b| b.transactions.iter().map(Transaction::txid))
                    .collect();
                let index = self.tx_index.clone().unwrap_or_default();
                for b in &blocks {
                    for tx in b.transactions.iter().filter(|t| !t.is_coinbase()) {
                        for txin in &tx.vin {
                            let key: Outpoint = (txin.prev_txid, txin.vout);
                            if base.contains_key(&key) || range_txids.contains(&key.0) {
                                continue;
                            }
                            let Some(&(ch, pos)) = index.get(&key.0) else {
                                continue;
                            };
                            // the genesis outputs are not coins
                            if ch == 0 || ch >= start {
                                continue;
                            }
                            let hash = *self
                                .hashes
                                .get(usize::try_from(ch).unwrap_or(usize::MAX))
                                .ok_or_else(|| RpcFailure::value("chain index out of range"))?;
                            let creator = self.read_block(&hash)?;
                            if let Some(t) = creator.transactions.get(pos) {
                                if let Some(out) =
                                    usize::try_from(key.1).ok().and_then(|v| t.vout.get(v))
                                {
                                    base.insert(key, coin_of(out, ch, t.is_coinbase()));
                                }
                            }
                        }
                    }
                }
            }
            view.load(base, None);
        }
        let mut stats: Vec<(String, u64)> = Vec::new();
        let mut spent_by_range: BTreeMap<Outpoint, u64> = BTreeMap::new();
        let headers = RowHeaders(&self.rows);

        for (offset, block) in blocks.iter().enumerate() {
            let h = start + u64::try_from(offset).unwrap_or(0);
            let hi = usize::try_from(h).unwrap_or(usize::MAX);
            report.checked = h - start + 1;
            if let Some(why) = self.check_block_structure(level, h, block) {
                return Ok(report.fail(Some(h), why));
            }
            if level >= 2 && h > 0 {
                let hash = self.hashes.get(hi).copied().unwrap_or([0_u8; 32]);
                let undo = self
                    .node
                    .blocks()
                    .read_undo(&hash)
                    .ok()
                    .flatten()
                    .and_then(|p| decode_undo(&p).ok());
                let Some(undo) = undo else {
                    return Ok(report.fail(Some(h), "no undo data recorded for this block".into()));
                };
                for (o, _) in &undo.spent {
                    if self.node.chainstate().get(o).is_some() {
                        return Ok(report.fail(
                            Some(h),
                            format!(
                                "output {}:{} was spent by this block but is still unspent in the UTXO set",
                                hex_of(&o.0),
                                o.1
                            ),
                        ));
                    }
                }
            }
            if level >= 3 {
                if h > 0 {
                    let parent = ParentInfo {
                        hash: self.hashes.get(hi - 1).copied().unwrap_or([0_u8; 32]),
                        timestamp: self.rows.get(hi - 1).map_or(0, |r| r.timestamp),
                        bits: self.rows.get(hi - 1).map_or(0, |r| r.bits),
                    };
                    if let Err(rej) = validate_block(block, &view, &headers, h, Some(&parent)) {
                        return Ok(report.fail(
                            Some(h),
                            format!(
                                "block fails full validation: {}",
                                rej.message(&difficulty_text)
                            ),
                        ));
                    }
                    if let Some(why) = audit_block(block, h, &view, &mut stats) {
                        return Ok(report.fail(Some(h), format!("conditional audit: {why}")));
                    }
                }
                for tx in block.transactions.iter().filter(|t| !t.is_coinbase()) {
                    for txin in &tx.vin {
                        spent_by_range
                            .entry((txin.prev_txid, txin.vout))
                            .or_insert(h);
                    }
                }
                view.connect(block, h);
            }
        }

        if level >= 3 {
            if let Some((height, why)) =
                self.compare_with_live(&view, start, &spent_by_range, &blocks)
            {
                return Ok(report.fail(Some(height), why));
            }
        }
        if level >= 4 {
            let live_count = self.node.chainstate().len();
            if live_count != view.len() {
                let extra = if live_count > view.len() {
                    " (outputs nobody created)"
                } else {
                    " (outputs missing)"
                };
                return Ok(report.fail(
                    Some(tip_u),
                    format!(
                        "the UTXO set holds {live_count} outputs but the chain produces {}{extra}",
                        view.len()
                    ),
                ));
            }
            let live_value: u128 = self
                .node
                .chainstate()
                .iter()
                .map(|(_, c)| u128::from(c.spent.value))
                .sum();
            let want: u128 = view.iter().map(|(_, c)| u128::from(c.spent.value)).sum();
            if live_value != want {
                return Ok(report.fail(
                    Some(tip_u),
                    format!(
                        "the UTXO set is worth {live_value} Tenos but the chain produces {want}"
                    ),
                ));
            }
        }
        report.checked = tip_u - start + 1;
        report.full_chain = start == 0;
        report.conditional = stats;
        report.ok = true;
        report.reason = None;
        report.error_height = None;
        Ok(report)
    }

    /// Levels 0 and 1 of `check_block` for the block at `h`.
    fn check_block_structure(&self, level: i64, h: u64, block: &Block) -> Option<String> {
        if level < 1 {
            return None;
        }
        let hi = usize::try_from(h).unwrap_or(usize::MAX);
        let hash = block.hash();
        if h == 0 {
            if Some(hash) != genesis_hash() {
                return Some("block 0 is not the canonical genesis".to_string());
            }
        } else {
            let prev_hash = self.hashes.get(hi - 1).copied().unwrap_or([0_u8; 32]);
            if block.header.prev_block_hash != prev_hash {
                return Some(format!(
                    "previous block hash does not match block {} ({} != {})",
                    h - 1,
                    hex_of(&block.header.prev_block_hash),
                    hex_of(&prev_hash)
                ));
            }
            let prev_ts = self.rows.get(hi - 1).map_or(0, |r| r.timestamp);
            if block.header.timestamp <= prev_ts {
                return Some(format!(
                    "timestamp {} is not after the previous block's {prev_ts}",
                    block.header.timestamp
                ));
            }
        }
        if !block
            .header
            .meets_target(&bits_to_target(block.header.bits))
        {
            return Some(format!(
                "block hash does not meet its difficulty target (bits=0x{:08x})",
                block.header.bits
            ));
        }
        if h > 0 {
            let ids: Vec<[u8; 32]> = block.transactions.iter().map(Transaction::txid).collect();
            let merkle = merkle_root(&ids);
            if merkle != block.header.merkle_root {
                return Some(format!(
                    "merkle root mismatch (computed {}, header says {})",
                    hex_of(&merkle),
                    hex_of(&block.header.merkle_root)
                ));
            }
        }
        if !block
            .transactions
            .first()
            .is_some_and(Transaction::is_coinbase)
        {
            return Some("the first transaction is not a coinbase".to_string());
        }
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (t_idx, tx) in block.transactions.iter().enumerate() {
            let txid = tx.txid();
            if !seen.insert(txid) {
                return Some(format!("duplicate transaction {}", hex_of(&txid)));
            }
            if tx.vin.is_empty() || tx.vout.is_empty() {
                return Some(format!(
                    "transaction {} has no inputs or no outputs",
                    hex_of(&txid)
                ));
            }
            if t_idx > 0 && tx.is_coinbase() {
                return Some(format!(
                    "transaction {} (index {t_idx}) is a second coinbase",
                    hex_of(&txid)
                ));
            }
        }
        None
    }

    fn compare_with_live(
        &self,
        view: &Chainstate,
        start: u64,
        spent: &BTreeMap<Outpoint, u64>,
        blocks: &[Block],
    ) -> Option<(u64, String)> {
        let live = self.node.chainstate();
        let mut created: Vec<(&Outpoint, &Coin)> =
            view.iter().filter(|(_, c)| c.height >= start).collect();
        created.sort_by_key(|(o, c)| (c.height, **o));
        let mut missing: Vec<(u64, String)> = Vec::new();
        for (key, expected) in &created {
            match live.get(key) {
                None => missing.push((
                    expected.height,
                    format!(
                        "UTXO set is missing output {}:{} created by this block and never spent",
                        hex_of(&key.0),
                        key.1
                    ),
                )),
                Some(l) if l != *expected => {
                    return Some((expected.height, disagreement(key, l, expected)));
                }
                Some(_) => {}
            }
        }
        let mut spent_sorted: Vec<(&Outpoint, &u64)> = spent.iter().collect();
        spent_sorted.sort_by_key(|(o, h)| (**h, **o));
        for (key, h) in spent_sorted {
            if live.get(key).is_some() {
                return Some((
                    *h,
                    format!(
                        "output {}:{} was spent by this block but is still in the UTXO set",
                        hex_of(&key.0),
                        key.1
                    ),
                ));
            }
        }
        // the tip can still be disconnected: it has undo data and its outputs are intact
        let tip_now = u64::try_from(self.hashes.len())
            .unwrap_or(0)
            .saturating_sub(1);
        if tip_now > 0 {
            let tip_hash = self.hashes.last().copied().unwrap_or([0_u8; 32]);
            let has_undo = self
                .node
                .blocks()
                .read_undo(&tip_hash)
                .ok()
                .flatten()
                .and_then(|p| decode_undo(&p).ok())
                .is_some();
            if !has_undo {
                return Some((
                    tip_now,
                    "no undo data recorded for the tip block".to_string(),
                ));
            }
            if let Some(tip_block) = blocks.last() {
                let spent_by_tip: BTreeSet<Outpoint> = tip_block
                    .transactions
                    .iter()
                    .filter(|t| !t.is_coinbase())
                    .flat_map(|t| t.vin.iter().map(|i| (i.prev_txid, i.vout)))
                    .collect();
                for tx in &tip_block.transactions {
                    let txid = tx.txid();
                    for (n, out) in tx.vout.iter().enumerate() {
                        let key: Outpoint = (txid, u32::try_from(n).unwrap_or(u32::MAX));
                        if spent_by_tip.contains(&key) {
                            continue;
                        }
                        let Some(l) = live.get(&key) else {
                            return Some((
                                tip_now,
                                format!(
                                    "output {}:{} created by the tip block is missing from the UTXO set",
                                    hex_of(&key.0),
                                    key.1
                                ),
                            ));
                        };
                        if l.spent.value != out.value || l.spent.script_pubkey != out.script_pubkey
                        {
                            return Some((
                                tip_now,
                                format!(
                                    "output {}:{} created by the tip block differs from the recorded one",
                                    hex_of(&key.0),
                                    key.1
                                ),
                            ));
                        }
                    }
                }
            }
        }
        missing.into_iter().next()
    }
}
