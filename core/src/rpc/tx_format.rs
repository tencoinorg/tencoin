// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The C4 / C5 spend path and the place of a preimage are not worked out again here: the consensus functions of
//! `consensus::spend` are called, so what is shown can never differ from what the node validates.
use super::build::{jbool, jhex, ji128, jint, jopt_str, jstr, ju64, obj, push};
use super::json::JsonValue;
use super::script_decode::{
    describe_script, describe_script_sig, legacy_address, script_address, unlock_layout,
};
use crate::consensus::expiry::redeem_open;
use crate::consensus::hash::sha256;
use crate::consensus::params::{HASHLOCK_MAX_PREIMAGE_SIZE, HASHLOCK_MIN_PREIMAGE_SIZE};
use crate::consensus::spend::{
    find_hashlock_preimage, resolve_c4_spend_path, revealed_secret, Path, Spent,
};
use crate::consensus::tmsg::{is_tmsg_tx, tmsg_info, tmsg_summary};
use crate::consensus::tx::{Condition, TimeMode, Transaction, TxOut};

/// `MAX_VERBOSITY`.
pub const MAX_VERBOSITY: i64 = 3;

/// `is_unspent(txid, n)`: `None` = not known.
pub type UnspentFn<'a> = &'a dyn Fn(&str, u32) -> Option<bool>;

/// What a chain-aware level (3) needs to know about the chain (`DecodeContext`).
pub struct DecodeContext<'a> {
    /// The transaction (confirmed or in the mempool) with this txid (display hex), if any.
    pub find_tx: &'a dyn Fn(&str) -> Option<Transaction>,
    /// Is the output unspent? `None` = not known.
    pub is_unspent: Option<UnspentFn<'a>>,
    /// Height of the next block (tip + 1).
    pub next_height: u64,
    /// Timestamp of the tip block.
    pub tip_time: u64,
}

fn lock_mode(mode: TimeMode) -> &'static str {
    match mode {
        TimeMode::Height => "block_height",
        TimeMode::Timestamp => "timestamp",
    }
}

#[must_use]
pub fn utc_text(ts: u64) -> Option<String> {
    const MAX: u64 = if cfg!(windows) {
        32_535_266_399
    } else {
        253_402_300_799
    };
    if ts > MAX {
        return None;
    }
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    ))
}

fn flag_text(flag: u8) -> String {
    format!("0x{flag:02x}")
}

fn preimage_size() -> JsonValue {
    obj(vec![
        ("min", ju64(HASHLOCK_MIN_PREIMAGE_SIZE as u64)),
        ("max", ju64(HASHLOCK_MAX_PREIMAGE_SIZE as u64)),
    ])
}

fn layout(s: &[u8]) -> JsonValue {
    unlock_layout(s).map_or(JsonValue::Null, jstr)
}

fn refund_address(refund: &[u8]) -> JsonValue {
    if refund.is_empty() {
        JsonValue::Null
    } else {
        jopt_str(legacy_address(refund))
    }
}

fn add_datetime(cond: &mut JsonValue, mode: TimeMode, lock_time: u64) {
    if mode == TimeMode::Timestamp && lock_time != 0 {
        if let Some(t) = utc_text(lock_time) {
            push(cond, "datetime", jstr(&t));
        }
    }
}

fn condition_v1(out: &TxOut) -> Option<JsonValue> {
    let flag = flag_text(out.condition_flag());
    match &out.condition {
        Condition::None => None,
        Condition::TimeLock {
            time_mode,
            lock_time,
        } => {
            let mut c = obj(vec![
                ("type", jstr("timelock")),
                ("lock_type", jstr("timelock")),
                ("flag", jstr(&flag)),
                ("lock_mode", jstr(lock_mode(*time_mode))),
                ("lock_time", ju64(*lock_time)),
                ("requires_preimage", jbool(false)),
            ]);
            add_datetime(&mut c, *time_mode, *lock_time);
            Some(c)
        }
        Condition::HashLock { secret_hash } => Some(obj(vec![
            ("type", jstr("hashlock")),
            ("lock_type", jstr("hashlock")),
            ("flag", jstr(&flag)),
            ("secret_hash", jhex(secret_hash)),
            ("requires_preimage", jbool(true)),
        ])),
        Condition::TimeLockHashLock {
            time_mode,
            lock_time,
            secret_hash,
        } => {
            let mut c = obj(vec![
                ("type", jstr("timelock_hashlock")),
                ("lock_type", jstr("timelock_hashlock")),
                ("flag", jstr(&flag)),
                ("lock_mode", jstr(lock_mode(*time_mode))),
                ("lock_time", ju64(*lock_time)),
                ("secret_hash", jhex(secret_hash)),
                ("requires_preimage", jbool(true)),
            ]);
            add_datetime(&mut c, *time_mode, *lock_time);
            Some(c)
        }
        Condition::HashLockExpiry {
            secret_hash,
            time_mode,
            expiry_time,
            refund_script,
        } => {
            let mut c = obj(vec![
                ("type", jstr("hashlock_expiry_refund")),
                ("lock_type", jstr("hashlock_expiry_refund")),
                ("flag", jstr(&flag)),
                ("secret_hash", jhex(secret_hash)),
                ("expiry_mode", jstr(lock_mode(*time_mode))),
                ("expiry_time", ju64(*expiry_time)),
                ("lock_mode", jstr(lock_mode(*time_mode))),
                ("lock_time", ju64(*expiry_time)),
                (
                    "redeem_address",
                    jopt_str(legacy_address(&out.script_pubkey)),
                ),
                ("refund_address", refund_address(refund_script)),
                ("refund_script", jhex(refund_script)),
                ("requires_preimage", jbool(true)),
            ]);
            add_datetime(&mut c, *time_mode, *expiry_time);
            Some(c)
        }
        Condition::Full {
            time_mode,
            lock_time,
            secret_hash,
            expiry_time,
            refund_script,
        } => {
            let mut c = obj(vec![
                ("type", jstr("timelock_hashlock_expiry_refund")),
                ("lock_type", jstr("timelock_hashlock_expiry_refund")),
                ("flag", jstr(&flag)),
                ("secret_hash", jhex(secret_hash)),
                ("lock_mode", jstr(lock_mode(*time_mode))),
                ("lock_time", ju64(*lock_time)),
                ("expiry_mode", jstr(lock_mode(*time_mode))),
                ("expiry_time", ju64(*expiry_time)),
                (
                    "redeem_address",
                    jopt_str(legacy_address(&out.script_pubkey)),
                ),
                ("refund_address", refund_address(refund_script)),
                ("refund_script", jhex(refund_script)),
                ("requires_preimage", jbool(true)),
            ]);
            if *time_mode == TimeMode::Timestamp {
                for (key, value) in [
                    ("lock_datetime", *lock_time),
                    ("expiry_datetime", *expiry_time),
                ] {
                    if value != 0 {
                        if let Some(t) = utc_text(value) {
                            push(&mut c, key, jstr(&t));
                        }
                    }
                }
            }
            Some(c)
        }
    }
}

fn cond_get<'a>(c: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    if let JsonValue::Dict(d) = c {
        let k = super::build::cps(key);
        d.iter().find(|(n, _)| *n == k).map(|(_, v)| v)
    } else {
        None
    }
}

/// `script_address(spk) or cond.get(key)`.
fn owner_address(spk: &[u8], cond: &JsonValue, key: &str) -> JsonValue {
    match script_address(spk) {
        Some(a) if !a.is_empty() => jstr(&a),
        _ => cond_get(cond, key).cloned().unwrap_or(JsonValue::Null),
    }
}

/// `redeem_address` / `refund_address` of verbosity 2 (`refund` is `None` without a refund script).
fn owners(redeem_spk: &[u8], refund: &[u8], cond: &JsonValue) -> JsonValue {
    let redeem_address = owner_address(redeem_spk, cond, "redeem_address");
    let refund_address = if refund.is_empty() {
        JsonValue::Null
    } else {
        owner_address(refund, cond, "refund_address")
    };
    JsonValue::List(vec![
        obj(vec![("role", jstr("redeem")), ("address", redeem_address)]),
        obj(vec![("role", jstr("refund")), ("address", refund_address)]),
    ])
}

fn describe_refund(refund: &[u8]) -> JsonValue {
    if refund.is_empty() {
        JsonValue::Null
    } else {
        describe_script(refund)
    }
}

fn extend_condition_v2(cond: &mut JsonValue, out: &TxOut) {
    match &out.condition {
        Condition::None => {}
        Condition::TimeLock { .. } => push(cond, "spendable_when", jstr("current >= lock_time")),
        Condition::HashLock { .. } => {
            push(cond, "hash_algo", jstr("sha256"));
            push(cond, "preimage_size", preimage_size());
            push(cond, "unlock_layout", layout(&out.script_pubkey));
        }
        Condition::TimeLockHashLock { .. } => {
            push(
                cond,
                "spendable_when",
                jstr("current >= lock_time AND preimage"),
            );
            push(cond, "hash_algo", jstr("sha256"));
            push(cond, "preimage_size", preimage_size());
            push(cond, "unlock_layout", layout(&out.script_pubkey));
        }
        Condition::HashLockExpiry {
            time_mode,
            expiry_time,
            refund_script,
            ..
        } => {
            let own = owners(&out.script_pubkey, refund_script, cond);
            push(
                cond,
                "redeem_scriptPubKey",
                describe_script(&out.script_pubkey),
            );
            push(cond, "refund_scriptPubKey", describe_refund(refund_script));
            push(
                cond,
                "paths",
                obj(vec![
                    (
                        "redeem",
                        obj(vec![
                            ("owner", jstr("redeem")),
                            ("valid_when", jstr("current <= expiry_time")),
                            ("needs_preimage", jbool(true)),
                            ("unlock_layout", layout(&out.script_pubkey)),
                        ]),
                    ),
                    (
                        "refund",
                        obj(vec![
                            ("owner", jstr("refund")),
                            ("valid_when", jstr("current > expiry_time")),
                            ("needs_preimage", jbool(false)),
                        ]),
                    ),
                ]),
            );
            push(cond, "preimage_size", preimage_size());
            if *time_mode == TimeMode::Timestamp && *expiry_time != 0 {
                if let Some(t) = utc_text(*expiry_time) {
                    push(cond, "expiry_datetime", jstr(&t));
                }
            }
            push(cond, "owners", own);
        }
        Condition::Full { refund_script, .. } => {
            let own = owners(&out.script_pubkey, refund_script, cond);
            push(
                cond,
                "redeem_scriptPubKey",
                describe_script(&out.script_pubkey),
            );
            push(cond, "refund_scriptPubKey", describe_refund(refund_script));
            push(
                cond,
                "paths",
                obj(vec![
                    (
                        "locked",
                        obj(vec![
                            ("owner", JsonValue::Null),
                            ("valid_when", jstr("current < lock_time")),
                            ("needs_preimage", jbool(false)),
                            ("spendable", jbool(false)),
                        ]),
                    ),
                    (
                        "redeem",
                        obj(vec![
                            ("owner", jstr("redeem")),
                            ("valid_when", jstr("lock_time <= current <= expiry_time")),
                            ("needs_preimage", jbool(true)),
                            ("unlock_layout", layout(&out.script_pubkey)),
                        ]),
                    ),
                    (
                        "refund",
                        obj(vec![
                            ("owner", jstr("refund")),
                            ("valid_when", jstr("current > expiry_time")),
                            ("needs_preimage", jbool(false)),
                        ]),
                    ),
                ]),
            );
            push(cond, "hash_algo", jstr("sha256"));
            push(cond, "preimage_size", preimage_size());
            push(cond, "owners", own);
        }
    }
}

/// `build_condition`: the `condition` object of one output (`null` for a standard output).
#[must_use]
pub fn build_condition(out: &TxOut, verbosity: i64) -> JsonValue {
    match condition_v1(out) {
        Some(mut c) => {
            if verbosity >= 2 {
                extend_condition_v2(&mut c, out);
            }
            c
        }
        None => JsonValue::Null,
    }
}

fn spent_of(out: &TxOut) -> Spent {
    Spent {
        script_pubkey: out.script_pubkey.clone(),
        value: out.value,
        condition: out.condition.clone(),
    }
}

fn remaining(mode: TimeMode, target: i128, ctx: &DecodeContext) -> JsonValue {
    match mode {
        TimeMode::Height => obj(vec![
            ("unit", jstr("blocks")),
            (
                "value",
                ji128((target - i128::from(ctx.next_height)).max(0)),
            ),
        ]),
        TimeMode::Timestamp => obj(vec![
            ("unit", jstr("seconds")),
            ("value", ji128((target - i128::from(ctx.tip_time)).max(0))),
        ]),
    }
}

fn path_name(p: &Result<Path, String>) -> (&'static str, Option<Vec<u8>>, Option<String>) {
    match p {
        Ok(Path::Redeem(pre)) => ("redeem", Some(pre.clone()), None),
        Ok(Path::Refund) => ("refund", None, None),
        Err(reason) => ("invalid", None, Some(reason.clone())),
    }
}

/// `build_spend`: how input `index` of `tx` spends the C2..C5 output `prev`; `None` for any other kind of output.
#[must_use]
pub fn build_spend(tx: &Transaction, index: usize, prev: &TxOut) -> Option<JsonValue> {
    let spk = &prev.script_pubkey;
    let (c4_like, label, secret_hash) = match &prev.condition {
        Condition::HashLockExpiry { secret_hash, .. } => {
            (Some("hashlock_expiry_refund"), "C4", secret_hash)
        }
        Condition::Full { secret_hash, .. } => {
            (Some("timelock_hashlock_expiry_refund"), "C5", secret_hash)
        }
        Condition::HashLock { secret_hash } => (None, "", secret_hash),
        Condition::TimeLockHashLock { secret_hash, .. } => (None, "", secret_hash),
        _ => return None,
    };
    if let Some(ctype) = c4_like {
        let resolved = resolve_c4_spend_path(tx, index, spk, secret_hash, label).ok()?;
        let (path, preimage, reason) = path_name(&resolved);
        let mut spend = obj(vec![
            ("condition_type", jstr(ctype)),
            ("path", jstr(path)),
            (
                "preimage",
                preimage.as_deref().map_or(JsonValue::Null, jhex),
            ),
            ("preimage_sha256_matches", jbool(path == "redeem")),
        ]);
        if let Some(r) = reason {
            if !r.is_empty() {
                push(&mut spend, "reason", jstr(&r));
            }
        }
        return Some(spend);
    }
    let found = find_hashlock_preimage(tx, index, spk).ok()?;
    let (preimage, reason) = match found {
        Ok(p) => (Some(p), None),
        Err(r) => (None, Some(r)),
    };
    let ctype = if matches!(prev.condition, Condition::HashLock { .. }) {
        "hashlock"
    } else {
        "timelock_hashlock"
    };
    let matches = preimage
        .as_ref()
        .is_some_and(|p| !p.is_empty() && sha256(p) == *secret_hash);
    let mut spend = obj(vec![
        ("condition_type", jstr(ctype)),
        (
            "preimage",
            preimage.as_deref().map_or(JsonValue::Null, jhex),
        ),
        ("preimage_sha256_matches", jbool(matches)),
    ]);
    if let Some(r) = reason {
        if !r.is_empty() {
            push(&mut spend, "reason", jstr(r));
        }
    }
    Some(spend)
}

fn current_for(mode: TimeMode, ctx: &DecodeContext) -> u64 {
    match mode {
        TimeMode::Height => ctx.next_height,
        TimeMode::Timestamp => ctx.tip_time,
    }
}

/// `build_state`: `vout[].state`.
fn build_state(txid: &str, n: u32, out: &TxOut, ctx: &DecodeContext) -> JsonValue {
    if out.is_op_return() {
        return obj(vec![
            ("unspent", jbool(false)),
            ("unspendable", jbool(true)),
        ]);
    }
    let unspent = ctx.is_unspent.and_then(|f| f(txid, n));
    let mut state = obj(vec![("unspent", unspent.map_or(JsonValue::Null, jbool))]);
    if unspent != Some(true) {
        return state;
    }
    match &out.condition {
        Condition::TimeLock {
            time_mode,
            lock_time,
        }
        | Condition::TimeLockHashLock {
            time_mode,
            lock_time,
            ..
        } => {
            let locked = current_for(*time_mode, ctx) < *lock_time;
            push(&mut state, "locked", jbool(locked));
            if locked {
                push(
                    &mut state,
                    "unlocks_in",
                    remaining(*time_mode, i128::from(*lock_time), ctx),
                );
            }
        }
        Condition::HashLockExpiry {
            time_mode,
            expiry_time,
            ..
        } => {
            let open = redeem_open(current_for(*time_mode, ctx), *expiry_time);
            push(
                &mut state,
                "active_path",
                jstr(if open { "redeem" } else { "refund" }),
            );
            if open {
                push(
                    &mut state,
                    "refund_opens_in",
                    remaining(*time_mode, i128::from(*expiry_time) + 1, ctx),
                );
            }
        }
        Condition::Full {
            time_mode,
            lock_time,
            expiry_time,
            ..
        } => {
            let current = current_for(*time_mode, ctx);
            let zone = if current < *lock_time {
                "locked"
            } else if redeem_open(current, *expiry_time) {
                "redeem"
            } else {
                "refund"
            };
            push(&mut state, "active_path", jstr(zone));
            if zone == "locked" {
                push(
                    &mut state,
                    "unlocks_in",
                    remaining(*time_mode, i128::from(*lock_time), ctx),
                );
            }
            if zone == "locked" || zone == "redeem" {
                push(
                    &mut state,
                    "refund_opens_in",
                    remaining(*time_mode, i128::from(*expiry_time) + 1, ctx),
                );
            }
        }
        Condition::None | Condition::HashLock { .. } => {}
    }
    state
}

/// `build_vin_list`.
#[must_use]
pub fn build_vin_list(tx: &Transaction, verbosity: i64, ctx: Option<&DecodeContext>) -> JsonValue {
    let coinbase = tx.is_coinbase();
    let mut result = Vec::with_capacity(tx.vin.len());
    for (index, inp) in tx.vin.iter().enumerate() {
        let mut prev_out: Option<TxOut> = None;
        if let (Some(c), false) = (ctx, coinbase) {
            if let Some(parent) = (c.find_tx)(&super::build::hex_of(&inp.prev_txid)) {
                prev_out = parent.vout.get(inp.vout as usize).cloned();
            }
        }
        let script_sig = if verbosity >= 2 {
            describe_script_sig(&inp.script_sig)
        } else {
            jhex(&inp.script_sig)
        };
        let mut entry = obj(vec![
            ("txid", jstr(&super::build::hex_of(&inp.prev_txid))),
            ("vout", ju64(u64::from(inp.vout))),
            ("scriptSig", script_sig),
        ]);
        if let Some(prev) = &prev_out {
            if let Ok(Some(secret)) = revealed_secret(tx, index, &spent_of(prev)) {
                push(&mut entry, "secret", jstr(&secret));
            }
        }
        push(&mut entry, "sequence", ju64(u64::from(inp.sequence)));
        if coinbase {
            push(&mut entry, "coinbase", jhex(&inp.script_sig));
        }
        if !inp.witness.is_empty() {
            push(
                &mut entry,
                "txinwitness",
                JsonValue::List(inp.witness.iter().map(|w| jhex(w)).collect()),
            );
        }
        if verbosity >= 3 {
            if let Some(prev) = &prev_out {
                push(
                    &mut entry,
                    "prevout",
                    obj(vec![
                        ("value", ju64(prev.value)),
                        ("scriptPubKey", describe_script(&prev.script_pubkey)),
                        ("condition", build_condition(prev, 2)),
                    ]),
                );
                if let Some(spend) = build_spend(tx, index, prev) {
                    push(&mut entry, "spend", spend);
                }
            }
        }
        result.push(entry);
    }
    JsonValue::List(result)
}

fn tmsg_info_value(script: &[u8]) -> Option<JsonValue> {
    tmsg_info(script).map(|i| {
        obj(vec![
            (
                "version",
                i.version.map_or(JsonValue::Null, |v| jint(i64::from(v))),
            ),
            ("payload_size", ju64(i.payload_size as u64)),
            ("payload", jhex(&i.payload)),
        ])
    })
}

/// `build_vout_list`.
#[must_use]
pub fn build_vout_list(
    tx: &Transaction,
    verbosity: i64,
    ctx: Option<&DecodeContext>,
    include_state: bool,
) -> JsonValue {
    let tmsg_tx = is_tmsg_tx(tx);
    let txid = if include_state && ctx.is_some() {
        Some(super::build::hex_of(&tx.txid()))
    } else {
        None
    };
    let mut result = Vec::with_capacity(tx.vout.len());
    for (idx, out) in tx.vout.iter().enumerate() {
        let spk = if verbosity >= 2 {
            describe_script(&out.script_pubkey)
        } else {
            jhex(&out.script_pubkey)
        };
        let mut entry = obj(vec![
            ("value", ju64(out.value)),
            ("n", ju64(idx as u64)),
            ("scriptPubKey", spk),
            ("condition", build_condition(out, verbosity)),
        ]);
        if tmsg_tx {
            if let Some(info) = tmsg_info_value(&out.script_pubkey) {
                push(&mut entry, "tmsg", info);
            }
        }
        if verbosity >= 3 {
            if let (Some(t), Some(c)) = (&txid, ctx) {
                push(&mut entry, "state", build_state(t, idx as u32, out, c));
            }
        }
        result.push(entry);
    }
    JsonValue::List(result)
}

/// `tx_to_dict`: one transaction as JSON at `verbosity` 1..3. `ctx` is needed for level 3; `include_state` adds `vout[].state`.
#[must_use]
pub fn tx_to_dict(
    tx: &Transaction,
    include_hex: bool,
    verbosity: i64,
    ctx: Option<&DecodeContext>,
    include_state: bool,
) -> JsonValue {
    let raw = tx.serialize();
    let mut result = obj(vec![
        ("txid", jstr(&super::build::hex_of(&tx.txid()))),
        ("version", ju64(u64::from(tx.version))),
        ("locktime", ju64(u64::from(tx.locktime))),
        ("size", ju64(raw.len() as u64)),
        ("has_witness", jbool(tx.has_witness)),
        ("vin", build_vin_list(tx, verbosity, ctx)),
        ("vout", build_vout_list(tx, verbosity, ctx, include_state)),
    ]);
    if include_hex {
        push(&mut result, "hex", jhex(&raw));
    }
    let summary = tmsg_summary(tx);
    push(&mut result, "is_tmsg", jbool(summary.is_some()));
    if let Some(s) = summary {
        push(
            &mut result,
            "tmsg",
            obj(vec![
                ("vout", ju64(s.vout as u64)),
                (
                    "version",
                    s.version.map_or(JsonValue::Null, |v| jint(i64::from(v))),
                ),
                ("payload_size", ju64(s.payload_size as u64)),
                ("dust_limit", ju64(s.dust_limit)),
            ]),
        );
    }
    result
}

/// `conditional_output_counts`: how many C1..C5 outputs the transactions create.
#[must_use]
pub fn conditional_output_counts(txs: &[Transaction]) -> JsonValue {
    let mut c = [0_u64; 5];
    for tx in txs {
        for out in &tx.vout {
            let i = match out.condition {
                Condition::TimeLock { .. } => 0,
                Condition::HashLock { .. } => 1,
                Condition::TimeLockHashLock { .. } => 2,
                Condition::HashLockExpiry { .. } => 3,
                Condition::Full { .. } => 4,
                Condition::None => continue,
            };
            c[i] += 1;
        }
    }
    obj(vec![
        ("c1", ju64(c[0])),
        ("c2", ju64(c[1])),
        ("c3", ju64(c[2])),
        ("c4", ju64(c[3])),
        ("c5", ju64(c[4])),
    ])
}
