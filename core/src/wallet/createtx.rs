// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A transaction description file ([`super::txfile`]) is turned into an UNSIGNED transaction with a full report (section 6.8 of
//! the specification). It never signs and never broadcasts; the only things it may write are a reserved change address and,
//! when the file carries the secrets of hash-locked outputs, those secrets in the wallet's `.tcs`.
//!
//! The node (tip, UTXO set, fee estimate, mempool-spent coins) is passed in as [`CreateTxEnv`]; the random secret source as a closure.
//! Coin selection and the unsigned build are `wallet/send.rs`.

use super::cf_table::CF;
use super::hashlock::HashLock;
use super::hd_db::{wallet_utxos, UtxoSource, WalletUtxo};
use super::locks::PATH_REDEEM;
use super::payload::{get, get_str, jint, jstr, truthy};
use super::privkey::{can_sign, has_seed, imported_keys_of};
use super::textutil::{bytes_fromhex, strip};
use super::secret_engine::generate_secret;
use super::send::{build_unsigned_multi_transaction, dummy_signed_size, format_fee_rate, preimage_lens, recommended_fee_rates, script_of, MultiBuild, Rate, SendFailure, HIGH_FEE_WARNING_MULTIPLE};
use super::tcb::{open_tcb, AddressRow, DbError};
use super::tcs::TcsStore;
use super::timelock::{format_utc_minutes, TimeLock};
use super::txfile::{parse_file, FeeSpec, OutputSpec, TxFilePlan, SECRET_TYPES};
use crate::consensus::address::{is_text_space, Network};
use crate::consensus::tx::TxOut;
use crate::mempool::policy::{check_c4_output_policy, check_c5_output_policy};
use crate::rpc::json::{JsonValue, Utext};
use crate::rpc::script_decode::extract_address_from_script;
use num_bigint::BigInt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const USAGE: &str = "createtransaction \"<file.txt | file.json>\"";
const COND_HASHLOCK: u8 = 0xC2;
const COND_TIMELOCK_HASHLOCK: u8 = 0xC3;
const NO_WALLET: &str = "createtransaction: no wallet is open. Open one first (File > Wallet > Open Wallet).";

/// An exception of `createtransaction`: `CreateTxError` (a message ready to show) or the class of whatever else escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTxFailure {
    pub class: String,
    pub message: String,
}

fn cte(message: impl Into<String>) -> CreateTxFailure {
    CreateTxFailure { class: "CreateTxError".to_owned(), message: message.into() }
}

impl From<SendFailure> for CreateTxFailure {
    fn from(e: SendFailure) -> Self {
        Self { class: e.class, message: e.message }
    }
}
impl From<DbError> for CreateTxFailure {
    fn from(e: DbError) -> Self {
        Self { class: e.class, message: e.message }
    }
}
impl From<rusqlite::Error> for CreateTxFailure {
    fn from(e: rusqlite::Error) -> Self {
        Self::from(DbError::from(e))
    }
}
/// The text of a failed `wallet_utxos` (a database error of the wallet file).
impl From<String> for CreateTxFailure {
    fn from(e: String) -> Self {
        Self { class: "DatabaseError".to_owned(), message: e }
    }
}

/// What the command reads from the node.
pub struct CreateTxEnv<'a> {
    /// `chain_reference(blockchain)`: the tip height and the time of the tip block.
    pub height: i64,
    pub block_time: i64,
    pub utxo_set: &'a dyn UtxoSource,
    /// `recommended_rates_per_kb(blockchain)`: (low, normal, high) in Teno per 1000 bytes.
    pub fee_levels_per_kb: (i128, i128, i128),
    pub mempool_spent: BTreeSet<(String, u32)>,
}

// ------------------------------------------------------------------------------------------------------- the command line

/// `strip_invisible(text)`: without invisible formatting characters (Unicode category `Cf`).
#[must_use]
pub fn strip_invisible(text: &str) -> String {
    text.chars().filter(|c| !is_cf(u32::from(*c))).collect()
}

fn is_cf(cp: u32) -> bool {
    CF.binary_search_by(|(a, b)| {
        if cp < *a {
            std::cmp::Ordering::Greater
        } else if cp > *b {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

fn ci_eq(pattern: char, c: char) -> bool {
    match pattern {
        'i' => matches!(c, 'i' | 'I' | '\u{131}' | '\u{130}'),
        's' => matches!(c, 's' | 'S' | '\u{17f}'),
        p => c == p || c == p.to_ascii_uppercase(),
    }
}

/// `parse_console_path(line)`: the path of the raw console line `createtransaction <path>`, taken literally (one pair of matching quotes
/// removed, invisible characters dropped).
///
/// # Errors
/// `CreateTxError` for a missing path or unmatched quotes.
pub fn parse_console_path(line: &str) -> Result<String, CreateTxFailure> {
    let stripped = strip_invisible(line);
    let text = strip(&stripped);
    let word: Vec<char> = "createtransaction".chars().collect();
    let chars: Vec<char> = text.chars().collect();
    let mut rest_start = 0;
    if chars.len() >= word.len() && word.iter().zip(chars.iter()).all(|(p, c)| ci_eq(*p, *c)) {
        let after = word.len();
        if after == chars.len() {
            rest_start = after;
        } else if is_text_space(chars[after]) {
            let mut e = after;
            while e < chars.len() && is_text_space(chars[e]) {
                e += 1;
            }
            rest_start = e;
        }
    }
    let rest_all: String = chars[rest_start..].iter().collect();
    let rest = strip(&rest_all);
    if rest.is_empty() {
        return Err(cte(format!("Usage: {USAGE}")));
    }
    let first = rest.chars().next().unwrap_or(' ');
    if first == '"' || first == '\'' {
        let n = rest.chars().count();
        if n < 2 || rest.chars().last() != Some(first) {
            return Err(cte(format!("The quotes around the path do not match.\n\nUsage: {USAGE}")));
        }
        let inner: String = rest.chars().skip(1).take(n - 2).collect();
        let inner = strip(&inner);
        if inner.is_empty() {
            return Err(cte(format!("Usage: {USAGE}")));
        }
        return Ok(inner.to_owned());
    }
    Ok(rest.to_owned())
}

// ------------------------------------------------------------------------------------------------------------------ outputs

fn amount_u64(spec: &OutputSpec) -> Result<u64, CreateTxFailure> {
    u64::try_from(&spec.amount_tenos).map_err(|_| CreateTxFailure { class: "OverflowError".to_owned(), message: "amount too large for this program".to_owned() })
}

fn hash_of(spec: &OutputSpec) -> Option<[u8; 32]> {
    let text = spec.secret_hash.as_ref()?;
    bytes_fromhex(text).ok()?.try_into().ok()
}

fn u64_of(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// `build_txout(spec, tip_height, tip_time)`: the output of one spec, with the checks the Send tab and the `create*output` RPCs apply.
///
/// # Errors
pub fn build_txout(spec: &OutputSpec, tip_height: i64, tip_time: i64) -> Result<TxOut, CreateTxFailure> {
    use crate::consensus::tx::{Condition, TimeMode};
    let Some(script) = script_of(&spec.to, &Network::MAINNET) else {
        return Err(cte(format!("{}: could not resolve a valid script for {}", spec.where_(Some("to")), spec.to)));
    };
    let amount = amount_u64(spec)?;
    let kind = spec.otype.as_str();
    if kind == "payment" {
        return Ok(TxOut::standard(amount, script));
    }
    let secret_hash = hash_of(spec).unwrap_or([0; 32]);
    let (mode, tmode) = match spec.time_mode.as_deref() {
        Some("height") => (Some(1_i64), TimeMode::Height),
        Some("timestamp") => (Some(2_i64), TimeMode::Timestamp),
        _ => (None, TimeMode::Height),
    };
    let lock_field = spec.lock_field.as_deref().unwrap_or("lock_time");
    let where_ = spec.where_(Some(lock_field));
    let lock_time = spec.lock_time.unwrap_or(0);
    let wrap = |c: Condition| TxOut::with_condition(amount, script.clone(), c).map_err(|e| CreateTxFailure::from(SendFailure::from(e)));

    match kind {
        "hashlock" => wrap(Condition::HashLock { secret_hash }),
        "timelock" | "conditional" => {
            let check = match mode {
                Some(m) => TimeLock::new(u8::try_from(m).unwrap_or(0), lock_time).and_then(|t| t.check_in_future(tip_height, tip_time)),
                None => Err(super::timelock::TimelockError("time_mode must be 0x01 (height) or 0x02 (timestamp), got None".to_owned())),
            };
            if let Err(e) = check {
                return Err(cte(format!("{where_}: lock time is not in the future ({})", e.0)));
            }
            if kind == "timelock" {
                wrap(Condition::TimeLock { time_mode: tmode, lock_time: u64_of(lock_time) })
            } else {
                wrap(Condition::TimeLockHashLock { time_mode: tmode, lock_time: u64_of(lock_time), secret_hash })
            }
        }
        "hashlock_expiry" => {
            if mode == Some(1) {
                if lock_time <= tip_height + 1 {
                    return Err(cte(format!(
                        "{where_}: expiry time is not in the future (the expiry height must be greater than the next block, {}; otherwise the receiver could never redeem the coins)",
                        tip_height + 1
                    )));
                }
            } else if lock_time <= tip_time {
                return Err(cte(format!("{where_}: expiry time is not in the future (it must be later than the latest block's time)")));
            }
            let refund = spec.refund_address.clone().unwrap_or_default();
            let Some(refund_script) = script_of(&refund, &Network::MAINNET) else {
                return Err(cte(format!("{}: could not resolve a valid script for {refund}", spec.where_(Some("refund_address")))));
            };
            let out = wrap(Condition::HashLockExpiry { secret_hash, time_mode: tmode, expiry_time: u64_of(lock_time), refund_script })?;
            check_c4_output_policy(&out, u64_of(tip_height + 1), u64_of(tip_time)).map_err(|why| cte(format!("{}: {why}", spec.where_(None))))?;
            Ok(out)
        }
        "timelock_hashlock_expiry" => {
            let expiry = spec.expiry_time.unwrap_or(0);
            let expiry_where = spec.where_(Some("expiry_time"));
            if mode == Some(1) {
                if expiry < tip_height + 1 {
                    return Err(cte(format!(
                        "{expiry_where}: expiry time is not in the future (the expiry height must be the next block, {}, or later; otherwise the receiver could never redeem the coins)",
                        tip_height + 1
                    )));
                }
            } else if expiry <= tip_time {
                return Err(cte(format!("{expiry_where}: expiry time is not in the future (it must be later than the latest block's time)")));
            }
            let refund = spec.refund_address.clone().unwrap_or_default();
            let Some(refund_script) = script_of(&refund, &Network::MAINNET) else {
                return Err(cte(format!("{}: could not resolve a valid script for {refund}", spec.where_(Some("refund_address")))));
            };
            let out = wrap(Condition::Full { time_mode: tmode, lock_time: u64_of(lock_time), secret_hash, expiry_time: u64_of(expiry), refund_script })?;
            check_c5_output_policy(&out, u64_of(tip_height + 1), u64_of(tip_time)).map_err(|why| cte(format!("{}: {why}", spec.where_(None))))?;
            Ok(out)
        }
        other => Err(cte(format!("{}: unknown output type '{other}'", spec.where_(None)))),
    }
}

// ----------------------------------------------------------------------------------------------- refund labels and sources

fn label_of(r: &AddressRow) -> String {
    super::textutil::casefold(strip(&r.label))
}

/// `resolve_refund_labels(plan, rows)`: a refund address written as `label:<name>` becomes the one address of the open wallet carrying it.
///
/// # Errors
/// A label that names no address, or several.
pub fn resolve_refund_labels(plan: &mut TxFilePlan, rows: &[AddressRow]) -> Result<(), CreateTxFailure> {
    for spec in &mut plan.outputs {
        let Some(name) = spec.refund_label.clone() else {
            continue;
        };
        let where_ = spec.where_(Some("refund_address"));
        let wanted = super::textutil::casefold(strip(&name));
        let mut found: Vec<String> = Vec::new();
        for r in rows {
            if label_of(r) == wanted && !found.contains(&r.address) {
                found.push(r.address.clone());
            }
        }
        if found.is_empty() {
            return Err(cte(format!("{where_}: no address with label \"{name}\" in the open wallet")));
        }
        if found.len() > 1 {
            return Err(cte(format!(
                "{where_}: the label \"{name}\" belongs to {} addresses ({}); the refund address must be exactly one address, so write address:<addr> or give the label to one address only",
                found.len(),
                found.join(", ")
            )));
        }
        spec.refund_address = Some(found.remove(0));
    }
    Ok(())
}

/// `resolve_sources(plan, rows)`: `None` for `auto`, else `{address: tag}` of every wallet address the named sources allow.
///
/// # Errors
/// An address that is not in the open wallet, or a label that names none.
pub fn resolve_sources(plan: &TxFilePlan, rows: &[AddressRow]) -> Result<Option<BTreeMap<String, String>>, CreateTxFailure> {
    let Some(sources) = &plan.sources else {
        return Ok(None);
    };
    let mut allowed: BTreeMap<String, String> = BTreeMap::new();
    for (n, src) in sources.iter().enumerate() {
        let where_ = if plan.format == "txt" { "from".to_owned() } else { format!("$.funding.sources[{n}]") };
        if src.kind == "address" {
            if !rows.iter().any(|r| r.address == src.value) {
                return Err(cte(format!("{where_}: address {} is not in the open wallet", src.value)));
            }
            allowed.entry(src.value.clone()).or_insert_with(|| format!("address:{}", src.value));
        } else {
            let wanted = super::textutil::casefold(strip(&src.value));
            let matches: Vec<&AddressRow> = rows.iter().filter(|r| label_of(r) == wanted).collect();
            if matches.is_empty() {
                return Err(cte(format!("{where_}: no address with label \"{}\" in the open wallet", src.value)));
            }
            for r in matches {
                allowed.entry(r.address.clone()).or_insert_with(|| format!("label:{}", src.value));
            }
        }
    }
    Ok(Some(allowed))
}

// -------------------------------------------------------------------------------------------------------------------- secrets

/// One secret the node knows (`resolve_secrets`).
#[derive(Debug, Clone)]
pub struct FoundSecret {
    pub output_index: usize,
    pub otype: String,
    pub secret: String,
    pub secret_hash: String,
    pub source: &'static str,
    pub saved: bool,
}

/// `resolve_secrets(plan)`: gives every hash-locked output its `secret_hash`. Returns the secrets the node knows and the indexes of the
/// outputs that were given only a hash.
///
/// # Errors
/// A secret that cannot be turned into a preimage (raw exception).
pub fn resolve_secrets(plan: &mut TxFilePlan, _choose: &mut dyn FnMut(usize) -> usize) -> Result<(Vec<FoundSecret>, Vec<usize>), CreateTxFailure> {
    let mut found = Vec::new();
    let mut hash_only = Vec::new();
    for spec in &mut plan.outputs {
        if !SECRET_TYPES.contains(&spec.otype.as_str()) {
            continue;
        }
        if spec.secret_hash.is_some() {
            hash_only.push(spec.index);
            continue;
        }
        let (text, source) = if spec.generate_secret {
            (generate_secret().map_err(|m| CreateTxFailure { class: "OSError".to_owned(), message: m })?, "generated")
        } else { (spec.secret.clone().unwrap_or_default(), "provided") };
        let lock = HashLock::from_text(&text).map_err(|e| CreateTxFailure { class: "HashlockError".to_owned(), message: e.0 })?;
        let hash = super::payload::to_hex(&lock.secret_hash());
        spec.secret_hash = Some(hash.clone());
        found.push(FoundSecret { output_index: spec.index, otype: spec.otype.clone(), secret: lock.secret_text(), secret_hash: hash, source, saved: false });
    }
    Ok((found, hash_only))
}

fn expiry_text(spec: &OutputSpec) -> String {
    let value = if spec.otype == "timelock_hashlock_expiry" { spec.expiry_time } else { spec.lock_time }.unwrap_or(0);
    if spec.time_mode.as_deref() == Some("height") {
        return format!("block height {value}");
    }
    match format_utc_minutes(i128::from(value)) {
        Some(when) => format!("timestamp {value} ({when})"),
        None => format!("timestamp {value}"),
    }
}

fn not_saved_message(spec: &OutputSpec, why: &str) -> String {
    let head = format!("Output {}: its secret was not saved ({why}). Back it up securely.", spec.index);
    if spec.otype == "hashlock_expiry" || spec.otype == "timelock_hashlock_expiry" {
        return format!(
            "{head} If it is lost, the receiver cannot redeem this output; the coins can only be reclaimed by the owner of the refund address ({}) once the expiry is reached ({}), and that needs the private key of that address.",
            spec.refund_address.clone().unwrap_or_default(),
            expiry_text(spec)
        );
    }
    format!("{head} If it is lost, this output can never be spent: it has no refund path.")
}

fn tcs_path_of(wallet: &JsonValue) -> Option<std::path::PathBuf> {
    if !truthy(wallet) {
        return None;
    }
    if let Some(p) = get(wallet, "_tcs_path").filter(|v| truthy(v)) {
        return super::payload::get_str(wallet, "_tcs_path").filter(|_| matches!(p, JsonValue::Str(_))).map(std::path::PathBuf::from);
    }
    get_str(wallet, "_tcb_path").filter(|p| !p.is_empty()).map(|p| Path::new(&p).with_extension("tcs"))
}

/// `save_secrets(wallet, secrets, txid)`: `(saved, reason)`; a failure is a report, never an exception.
fn save_secrets(wallet: &JsonValue, found: &[FoundSecret], txid: Option<&str>) -> (bool, String) {
    let Some(txid) = txid else {
        return (
            false,
            "the transaction ID is not final yet: this transaction has inputs that are not native SegWit, so signing changes its ID and the secret could not be filed under the right one".to_owned(),
        );
    };
    let Some(path) = tcs_path_of(wallet) else {
        return (false, "the secrets file could not be written: this wallet has no secrets file".to_owned());
    };
    let entries: Vec<(u64, String)> = found.iter().map(|f| (u64::try_from(f.output_index).unwrap_or(0), f.secret.clone())).collect();
    match TcsStore::new(&path).add_entry(txid, &entries, None) {
        Ok(()) => (true, String::new()),
        Err(e) => (false, format!("the secrets file could not be written: {}", e.0)),
    }
}

// ------------------------------------------------------------------------------------------------------------------ readiness

/// `signing_issues(wallet, utxos)`: why this wallet could NOT sign an input right now, `[(index, issue)]`.
fn signing_issues(wallet: &JsonValue, utxos: &[WalletUtxo]) -> Result<Vec<(usize, String)>, CreateTxFailure> {
    let mut issues = Vec::new();
    let keys: Vec<Option<String>> = imported_keys_of(wallet).iter().map(|e| Some(e.address.clone())).collect();
    let cannot_sign = get(wallet, "is_watch_only").is_some_and(truthy) || !can_sign(wallet);
    for (i, u) in utxos.iter().enumerate() {
        let flag = u.prev.condition_flag;
        if cannot_sign {
            issues.push((i, "this wallet has no private keys (watch-only); sign with an explicit key".to_owned()));
            continue;
        }
        let Some(row) = &u.wallet_address else {
            issues.push((i, "no wallet address owns this input".to_owned()));
            continue;
        };
        if row.chain == super::hd_wallet::CHAIN_IMPORTED {
            if !keys.iter().any(|k| k.as_deref() == Some(row.address.as_str())) {
                issues.push((i, format!("the private key of {} is not in the wallet file", row.address)));
                continue;
            }
        } else if !has_seed(wallet) {
            issues.push((i, "this wallet has no seed to derive the key of this address from".to_owned()));
            continue;
        }
        let role = u.c4_role.map(super::locks::Role::name);
        if (flag == 0xC4 || flag == 0xC5) && role != Some(PATH_REDEEM) && role != Some("refund") {
            issues.push((i, "the path to spend this refund-lock / full-lock coin on is not decided".to_owned()));
            continue;
        }
        let needs_secret = flag == COND_HASHLOCK || flag == COND_TIMELOCK_HASHLOCK || role == Some(PATH_REDEEM);
        if needs_secret && !u.prev.preimage.as_ref().is_some_and(|p| !p.is_empty()) {
            issues.push((i, format!("the secret for hash-locked coin {}:{} is missing; enter it first (File > UTXOs)", u.prev.txid_hex(), u.prev.vout)));
        }
    }
    Ok(issues)
}

// ---------------------------------------------------------------------------------------------------------------- the build

fn kind_of(flag: u8) -> &'static str {
    match flag {
        0xC1 => "timelock",
        0xC2 => "hashlock",
        0xC3 => "conditional",
        0xC4 => "hashlock_expiry",
        0xC5 => "timelock_hashlock_expiry",
        _ => "plain",
    }
}

fn big(v: i128) -> JsonValue {
    JsonValue::Int(BigInt::from(v))
}

fn jbool(b: bool) -> JsonValue {
    JsonValue::Bool(b)
}

fn key(k: &str) -> Utext {
    k.chars().map(u32::from).collect()
}

fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Dict(pairs.into_iter().map(|(k, v)| (key(k), v)).collect())
}

fn opt_str(s: Option<&str>) -> JsonValue {
    s.map_or(JsonValue::Null, jstr)
}

fn output_dict(index: usize, spec: &OutputSpec) -> JsonValue {
    let mut d: Vec<(&str, JsonValue)> = vec![("index", jint(i64::try_from(index).unwrap_or(0))), ("role", jstr("payment")), ("type", jstr(&spec.otype)), ("address", jstr(&spec.to))];
    if let Some(r) = &spec.refund_address {
        d.push(("refund_address", jstr(r)));
    }
    if let Some(r) = &spec.refund_label {
        d.push(("refund_label", jstr(r)));
    }
    d.push(("amount_tenos", JsonValue::Int(spec.amount_tenos.clone())));
    if let Some(h) = &spec.secret_hash {
        d.push(("secret_hash", jstr(h)));
    }
    if let Some(m) = &spec.time_mode {
        d.push(("time_mode", jstr(m)));
    }
    if let Some(t) = spec.lock_time {
        d.push((spec.lock_field.as_deref().unwrap_or("lock_time"), jint(t)));
    }
    if let Some(t) = spec.expiry_time {
        // a key that already exists keeps its position and takes the new value
        if let Some(slot) = d.iter_mut().find(|(k, _)| *k == "expiry_time") {
            slot.1 = jint(t);
        } else {
            d.push(("expiry_time", jint(t)));
        }
    }
    d.push(("description", jstr(&spec.description)));
    obj(d)
}

fn rate_cmp_greater(a: &Rate, b: &Rate, mult: i128) -> bool {
    // a > b * mult  <=>  a.num * b.den > b.num * mult * a.den  (denominators are positive)
    BigInt::from(a.num) * BigInt::from(b.den) > BigInt::from(b.num) * BigInt::from(mult) * BigInt::from(a.den)
}

/// `create_transaction(plan, source_file, wallet, blockchain, mempool)`: the response of section 6.8 for an already parsed file.
///
/// # Errors
/// [`CreateTxFailure`]: `CreateTxError` for every problem with a message ready to show, or the class of a raw exception.
#[allow(clippy::too_many_lines)]
pub fn create_transaction(plan: &TxFilePlan, source_file: &str, wallet: &JsonValue, env: Option<&CreateTxEnv<'_>>, choose: &mut dyn FnMut(usize) -> usize) -> Result<JsonValue, CreateTxFailure> {
    let tcb_path = get_str(wallet, "_tcb_path").filter(|p| !p.is_empty());
    let Some(tcb_path) = tcb_path.filter(|_| truthy(wallet)) else {
        return Err(cte(NO_WALLET));
    };
    let Some(env) = env else {
        return Err(cte("createtransaction: the node is not running (it needs the chain and the UTXO set)."));
    };
    let (height, block_time) = (env.height, env.block_time);
    let mut plan = plan.clone();

    // ---- 1. validate everything that does not need the wallet database to be written
    if plan.outputs.iter().any(|s| s.refund_label.is_some()) {
        let c = open_tcb(Path::new(&tcb_path))?;
        let rows = c.list_addresses(None, None);
        c.close();
        resolve_refund_labels(&mut plan, &rows?)?;
    }
    let (mut secrets_found, hash_only) = resolve_secrets(&mut plan, choose)?;
    let outputs: Vec<TxOut> = plan.outputs.iter().map(|s| build_txout(s, height, block_time)).collect::<Result<_, _>>()?;

    let mut change_address: Option<String> = None;
    let mut notes: Vec<String> = Vec::new();
    let conn = open_tcb(Path::new(&tcb_path))?;
    let built = (|| -> Result<_, CreateTxFailure> {
        let rows = conn.list_addresses(None, None)?;
        let wallet_addresses: BTreeSet<&str> = rows.iter().map(|r| r.address.as_str()).collect();
        let allowed = resolve_sources(&plan, &rows)?;
        for spec in &plan.outputs {
            if (spec.otype == "hashlock_expiry" || spec.otype == "timelock_hashlock_expiry") && !spec.refund_address.as_deref().is_some_and(|a| wallet_addresses.contains(a)) {
                notes.push(format!(
                    "output {}: the refund address {} is not in this wallet, so this wallet cannot reclaim the coins after the expiry; that needs the private key of that address",
                    spec.index,
                    spec.refund_address.clone().unwrap_or_else(|| "None".to_owned())
                ));
            }
        }
        if plan.change != "auto" {
            if script_of(&plan.change, &Network::MAINNET).is_none() {
                return Err(cte(format!("change: {} is not a valid Tencoin address", plan.change)));
            }
            change_address = Some(plan.change.clone());
            if !wallet_addresses.contains(plan.change.as_str()) {
                notes.push("change address is not in this wallet".to_owned());
            }
        }

        // ---- 2. fee
        let (mut fee_rate, mut fixed_fee) = (None, None);
        let (low, normal, high) = recommended_fee_rates(env.fee_levels_per_kb);
        let _ = low;
        match &plan.fee {
            FeeSpec::Fixed(n) => {
                fixed_fee = Some(i128::try_from(n).map_err(|_| CreateTxFailure { class: "OverflowError".to_owned(), message: "fixed fee too large for this program".to_owned() })?);
            }
            FeeSpec::Rate(r) => {
                fee_rate = Some(*r);
                if rate_cmp_greater(r, &high, HIGH_FEE_WARNING_MULTIPLE) {
                    return Err(cte(format!(
                        "fee: the rate {} Teno/byte is more than {HIGH_FEE_WARNING_MULTIPLE} times the \"high\" rate ({} Teno/byte), which looks like a typing mistake. A file has no confirmation dialog, so it is refused; use a lower rate or fee=fixed:<tenos>.",
                        format_fee_rate(r),
                        format_fee_rate(&high)
                    )));
                }
            }
            FeeSpec::Auto => fee_rate = Some(normal),
        }

        // ---- 3. coins, selection, the unsigned transaction
        let utxos = wallet_utxos(&conn, env.utxo_set)?;
        let existing_change: BTreeSet<String> = conn.list_addresses(Some("p2wpkh"), Some(super::hd_wallet::CHAIN_INTERNAL))?.into_iter().map(|r| r.address).collect();
        let args = MultiBuild {
            outputs: outputs.clone(),
            height,
            block_time,
            fee_rate,
            fixed_fee,
            allowed_owners: allowed.clone(),
            excluded: env.mempool_spent.clone(),
            change_address: change_address.as_deref(),
        };
        match build_unsigned_multi_transaction(&conn, &utxos, &args, &Network::MAINNET) {
            Ok(b) => Ok((b, existing_change, rows.clone(), allowed.is_some())),
            Err(e) if e.class == "InsufficientFundsError" => {
                let w = if allowed.is_none() { "" } else { " from the funding sources named in the file (no other address was used)" };
                Err(cte(format!("Insufficient funds{w}: {}", e.message)))
            }
            Err(e) if matches!(e.class.as_str(), "TooManyInputsError" | "SendError" | "TimelockError") => Err(cte(e.message)),
            Err(e) => Err(e.into()),
        }
    })();
    conn.close();
    let (built, existing_change, _rows, _has_sources) = built?;
    let (tx, selection, change_row) = (built.tx, built.selection, built.change_row);

    // ---- 4. the report
    let payments: i128 = plan.outputs.iter().map(|s| i128::try_from(&s.amount_tenos).unwrap_or(i128::MAX)).sum();
    let total_in: i128 = selection.utxos.iter().map(|u| i128::from(u.prev.value)).sum();
    let has_change = selection.change > 0;
    let change_value = if has_change { i128::from(tx.vout.last().map_or(0, |o| o.value)) } else { 0 };
    let fee = total_in - payments - change_value;
    if fee < 0 || total_in != payments + change_value + fee || tx.vout.len() != outputs.len() + usize::from(has_change) {
        return Err(cte("createtransaction: internal error, the amounts of the transaction do not add up; nothing was returned"));
    }
    if selection.fee > fee {
        return Err(cte("createtransaction: internal error, the fee is below the selected fee; nothing was returned"));
    }
    let addr_types: Vec<String> = selection.utxos.iter().map(|u| u.wallet_address.as_ref().map_or("p2wpkh", |r| r.addr_type.as_str()).to_owned()).collect();
    let plens = preimage_lens(&selection.utxos);
    let signed_size = dummy_signed_size(&mut tx.clone(), &addr_types, &plens);
    let unsigned_raw = tx.serialize();
    let all_native = addr_types.iter().all(|t| t == "p2wpkh");

    let issues = signing_issues(wallet, &selection.utxos)?;
    let issue_idx: BTreeSet<usize> = issues.iter().map(|(i, _)| *i).collect();

    let mut inputs = Vec::new();
    for (i, u) in selection.utxos.iter().enumerate() {
        let row = u.wallet_address.as_ref();
        let tag = u.from_source.clone().unwrap_or_else(|| "auto".to_owned());
        let mut owner_script = u.prev.script_pubkey.clone();
        if (u.prev.condition_flag == 0xC4 || u.prev.condition_flag == 0xC5) && u.c4_role.map(super::locks::Role::name) == Some("refund") {
            owner_script = u.prev.refund_script.clone().unwrap_or_default();
        }
        let address = extract_address_from_script(&owner_script).or_else(|| row.map(|r| r.address.clone()));
        inputs.push(obj(vec![
            ("index", jint(i64::try_from(i).unwrap_or(0))),
            ("txid", jstr(&u.prev.txid_hex())),
            ("vout", jint(i64::from(u.prev.vout))),
            ("address", opt_str(address.as_deref())),
            ("address_type", opt_str(row.map(|r| r.addr_type.as_str()))),
            ("amount_tenos", big(i128::from(u.prev.value))),
            ("kind", jstr(kind_of(u.prev.condition_flag))),
            ("source", jstr(tag.split(':').next().unwrap_or(""))),
            ("label", jstr(row.map_or("", |r| r.label.as_str()))),
            ("signable", jbool(!issue_idx.contains(&i))),
        ]));
    }

    let mut out_list: Vec<JsonValue> = plan.outputs.iter().enumerate().map(|(i, s)| output_dict(i, s)).collect();
    let mut change_addr_text: Option<String> = None;
    if has_change {
        change_addr_text = tx.vout.last().and_then(|o| extract_address_from_script(&o.script_pubkey));
        out_list.push(obj(vec![
            ("index", jint(i64::try_from(out_list.len()).unwrap_or(0))),
            ("role", jstr("change")),
            ("type", jstr("payment")),
            ("address", opt_str(change_addr_text.as_deref())),
            ("amount_tenos", big(change_value)),
            ("description", jstr("")),
        ]));
        if change_address.is_none() {
            if let Some(r) = &change_row {
                if existing_change.contains(&r.address) {
                    notes.push("the change goes to an unused internal address of this wallet that was already there (it is reused until it has been used on-chain, so building does not use up address indexes)".to_owned());
                } else {
                    notes.push("a new internal change address was created for this transaction".to_owned());
                }
            }
        }
    }
    if plan.outputs.iter().any(|s| !s.description.is_empty()) {
        notes.push("descriptions are shown in this answer only: they are not part of the transaction and this wallet does not store them".to_owned());
    }
    let unsigned_txid = super::payload::to_hex(&tx.txid());

    // ---- 5. secrets: save them (or not) and report
    let mut warnings: Vec<JsonValue> = Vec::new();
    if !secrets_found.is_empty() {
        let (saved, reason) = if plan.secrets_save == Some(false) {
            (false, "secrets_save=false".to_owned())
        } else {
            save_secrets(wallet, &secrets_found, if all_native { Some(unsigned_txid.as_str()) } else { None })
        };
        for item in &mut secrets_found {
            item.saved = saved;
            if !saved {
                let spec = plan.outputs.iter().find(|s| s.index == item.output_index);
                warnings.push(obj(vec![
                    ("code", jstr("SECRET_NOT_SAVED")),
                    ("output_index", jint(i64::try_from(item.output_index).unwrap_or(0))),
                    ("reason", jstr(&reason)),
                    ("message", jstr(&spec.map(|s| not_saved_message(s, &reason)).unwrap_or_default())),
                ]));
            }
        }
        if saved {
            let name = tcs_path_of(wallet).and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_else(|| "the wallet".to_owned());
            let idx = secrets_found.iter().map(|i| i.output_index.to_string()).collect::<Vec<_>>().join(", ");
            notes.push(format!(
                "the secret of output(s) {idx} was saved under the transaction ID {unsigned_txid} in {name} (not encrypted; File > My Secrets). The transaction is not sent yet: if you never send it, delete the secret there"
            ));
        }
    }
    if plan.secrets_save == Some(true) {
        for idx in &hash_only {
            notes.push(format!("output {idx}: secrets_save has no effect here: only the secret hash was given, so the node does not know the secret and there is nothing to save"));
        }
    }

    let rate = Rate::new(fee, i128::try_from(signed_size).unwrap_or(i128::MAX)).unwrap_or(Rate::int(0));
    let transaction = obj(vec![
        ("hex", jstr(&super::payload::to_hex(&unsigned_raw))),
        ("unsigned_txid", jstr(&unsigned_txid)),
        ("txid", if all_native { jstr(&unsigned_txid) } else { JsonValue::Null }),
        ("txid_is_final", jbool(all_native)),
        ("size_unsigned_bytes", jint(i64::try_from(unsigned_raw.len()).unwrap_or(0))),
        ("estimated_signed_size_bytes", jint(i64::try_from(signed_size).unwrap_or(0))),
        ("fee_tenos", big(fee)),
        ("fee_rate_tenos_per_byte", jstr(&format_fee_rate(&rate))),
        ("total_input_tenos", big(total_in)),
        ("total_output_tenos", big(payments)),
        ("change_tenos", big(change_value)),
        ("change_address", opt_str(change_addr_text.as_deref())),
        ("inputs", JsonValue::List(inputs)),
        ("outputs", JsonValue::List(out_list)),
    ]);
    let issues_json = JsonValue::List(issues.iter().map(|(i, t)| obj(vec![("index", jint(i64::try_from(*i).unwrap_or(0))), ("issue", jstr(t))])).collect());
    let mut resp: Vec<(&str, JsonValue)> = vec![
        ("success", jbool(true)),
        ("status", jstr("unsigned")),
        ("ready_to_sign", jbool(issues.is_empty())),
        ("source_file", jstr(source_file)),
        ("format", jstr(&plan.format)),
        ("network", jstr("main")),
        ("transaction", transaction),
        ("signing_issues", issues_json),
    ];
    if !secrets_found.is_empty() {
        let items = secrets_found
            .iter()
            .map(|s| {
                obj(vec![
                    ("output_index", jint(i64::try_from(s.output_index).unwrap_or(0))),
                    ("type", jstr(&s.otype)),
                    ("secret", jstr(&s.secret)),
                    ("secret_hash", jstr(&s.secret_hash)),
                    ("source", jstr(s.source)),
                    ("saved", jbool(s.saved)),
                ])
            })
            .collect();
        resp.push(("secrets", JsonValue::List(items)));
        resp.push(("warnings", JsonValue::List(warnings)));
    }
    resp.push(("notes", JsonValue::List(notes.iter().map(|n| jstr(n)).collect())));
    resp.push(("next_step", jstr("signrawtransaction \"<hex>\" adaptive")));
    Ok(obj(resp))
}

/// `run(line_or_path, wallet, blockchain, mempool, is_command_line)`: the whole command for the console: the raw line (or a bare path) ->
/// file -> plan -> the response. Every problem, whatever its stage, is a `CreateTxError` message.
///
/// # Errors
/// The message of a `CreateTxError`.
pub fn run(line_or_path: &str, wallet: &JsonValue, env: Option<&CreateTxEnv<'_>>, is_command_line: bool, choose: &mut dyn FnMut(usize) -> usize) -> Result<JsonValue, String> {
    let path = if is_command_line { parse_console_path(line_or_path).map_err(|e| e.message)? } else { strip(&strip_invisible(line_or_path)).to_owned() };
    if !truthy(wallet) || !get(wallet, "_tcb_path").is_some_and(truthy) {
        return Err(NO_WALLET.to_owned());
    }
    let (plan, absolute) = parse_file(&path).map_err(|e| e.text())?;
    match create_transaction(&plan, &absolute.to_string_lossy(), wallet, env, choose) {
        Ok(v) => Ok(v),
        Err(e) if e.class == "CreateTxError" => Err(e.message),
        Err(e) => Err(format!("createtransaction failed: {}", e.message)),
    }
}
