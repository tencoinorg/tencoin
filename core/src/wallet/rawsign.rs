// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Signing itself is [`super::signing::sign_input`]; every signature is checked with [`super::signing::verify_signed_input`], the very
//! code a send runs before it broadcasts. Nothing here broadcasts. Key material is never logged, never put in a message and dropped as
//! soon as the input is signed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::hd_wallet::{AddrRow, KeyRing, CHAIN_IMPORTED};
use super::locks::{
    c4_open_path, c5_open_zone, has_valid_expiry_part, has_valid_full_part, is_timelocked, preimage_matches, refund_wallet_path, PrevOut, Role, Zone, PATH_REDEEM,
    PATH_REFUND, REFUND_FLAGS, SECRET_FLAGS,
};
use super::payload::{from_hex, to_hex};
use super::privkey::{can_sign, derive_address, parse_private_key, signing_secret, ParsedPrivateKey};
use super::textutil::casefold;
use super::signing::{sign_input, verify_signed_input};
use super::tcb::Tcb;
use crate::consensus::address::{validate_address, AddressKind, Network, Validation};
use crate::consensus::descriptors::{p2pk_address, pubkey_from_p2pk_script};
use crate::consensus::params::{
    COINBASE_MATURITY, COND_FLAG_FULL, COND_FLAG_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, TIMELOCK_MODE_HEIGHT,
};
use crate::consensus::tx::{parse_tx, Transaction};
use crate::rpc::script_decode::extract_address_from_script;

pub const NO_KEYS_MESSAGE: &str = "no private keys given (labels, addresses and \"adaptive\" are available only in the GUI console, which can see the open wallet)";
pub const NO_WALLET_MESSAGE: &str = "no wallet is open; give a private key";
pub const WATCH_ONLY_MESSAGE: &str = "this wallet has no private keys (watch-only); use an explicit private key";
const MAX_ECHO: usize = 40;

/// `SignerError`: the signers argument (or the transaction hex) cannot be used; the text is ready to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerError(pub String);

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignerError {}

fn serr<T>(m: impl Into<String>) -> Result<T, SignerError> {
    Err(SignerError(m.into()))
}

fn kind_by_flag(flag: u8) -> Option<&'static str> {
    match flag {
        0 => Some("plain"),
        COND_FLAG_TIMELOCK => Some("timelock"),
        COND_FLAG_HASHLOCK => Some("hashlock"),
        COND_FLAG_TIMELOCK_HASHLOCK => Some("conditional"),
        COND_FLAG_HASHLOCK_EXPIRY => Some("hashlock_expiry"),
        COND_FLAG_FULL => Some("timelock_hashlock_expiry"),
        _ => None,
    }
}

/// `parse_signers`: `null` / `""` / `[]` -> `[]`; a string or a list of strings -> the stripped, non-empty, de-duplicated items.
///
/// # Errors
/// [`SignerError`] for anything else.
pub fn parse_signers(signers: &Value) -> Result<Vec<String>, SignerError> {
    let list: Vec<&Value> = match signers {
        Value::Null => return Ok(Vec::new()),
        Value::String(_) => vec![signers],
        Value::Array(a) => a.iter().collect(),
        _ => return serr("signers must be a string or a list of strings"),
    };
    let mut out: Vec<String> = Vec::new();
    for item in list {
        let Some(s) = item.as_str() else { return serr("every signer must be a string") };
        let s = super::textutil::strip(s).to_owned();
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

fn shown(item: &str, number: usize) -> String {
    if item.chars().count() <= MAX_ECHO {
        format!("\"{item}\"")
    } else {
        format!("signer #{number}")
    }
}

fn split_prefix(item: &str) -> (Option<&'static str>, String) {
    let low = item.to_lowercase();
    for p in ["label:", "address:", "privkey:"] {
        if low.starts_with(p) {
            let rest: String = item.chars().skip(p.chars().count()).collect();
            return (Some(&p[..p.len() - 1]), super::textutil::strip(&rest).to_owned());
        }
    }
    (None, item.to_owned())
}

/// One classified signer.
#[derive(Debug)]
pub enum Signer {
    Adaptive,
    Label(String),
    Address(String),
    PrivKey(ParsedPrivateKey),
}

/// `info["address"]` of a valid address (the descriptor text for a p2pk key).
fn canonical_address(text: &str, net: &Network) -> Option<String> {
    match validate_address(text, net) {
        Validation::Valid(d) if d.kind == AddressKind::P2pk => Some(p2pk_address(&d.program)),
        Validation::Valid(_) => Some(text.to_owned()),
        _ => None,
    }
}

/// `classify_items`. Bare strings are resolved in the order: adaptive, a valid address, a private key, a label of the open wallet.
///
/// # Errors
/// [`SignerError`].
pub fn classify_items(items: &[String], label_exists: Option<&dyn Fn(&str) -> bool>, net: &Network) -> Result<Vec<Signer>, SignerError> {
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let n = i + 1;
        let (prefix, rest) = split_prefix(item);
        match prefix {
            Some("label") => {
                if rest.is_empty() {
                    return serr(format!("signer #{n}: label: needs a label name"));
                }
                out.push(Signer::Label(rest));
            }
            Some("address") => match canonical_address(&rest, net) {
                Some(a) => out.push(Signer::Address(a)),
                None => return serr(format!("signer #{n}: address: needs a valid address")),
            },
            Some(_) => out.push(Signer::PrivKey(parse_private_key(&rest).map_err(|e| SignerError(format!("signer #{n}: {e}")))?)),
            None => {
                if item.to_lowercase() == "adaptive" {
                    out.push(Signer::Adaptive);
                } else if let Some(a) = canonical_address(item, net) {
                    out.push(Signer::Address(a));
                } else if let Ok(k) = parse_private_key(item) {
                    out.push(Signer::PrivKey(k));
                } else if label_exists.is_some_and(|f| f(item)) {
                    out.push(Signer::Label(item.clone()));
                } else {
                    return serr(format!("{} is not an address, a private key, a label of the open wallet, or \"adaptive\"", shown(item, n)));
                }
            }
        }
    }
    if out.iter().any(|s| matches!(s, Signer::Adaptive)) && out.len() > 1 {
        return serr("\"adaptive\" cannot be combined with other signers");
    }
    Ok(out)
}

/// Who may sign what, and with which secret.
#[derive(Default)]
pub struct SignPlan {
    /// Seed and / or imported keys.
    pub secret: Option<KeyRing>,
    /// scriptPubKey hex -> the address row we MAY sign for.
    pub allowed: BTreeMap<String, AddrRow>,
    /// scriptPubKey hex -> every row we can name an owner by.
    pub known: BTreeMap<String, AddrRow>,
    /// address -> `adaptive` | `label:<n>` | `address:<a>` | `privkey`.
    pub tags: BTreeMap<String, String>,
    /// explicit key number -> scripts it can own.
    pub key_scripts: BTreeMap<usize, BTreeSet<String>>,
    /// The wallet's `.tcb`, for saved secrets (`None`: no wallet).
    pub tcb_path: Option<PathBuf>,
}

impl SignPlan {
    pub fn drop_secrets(&mut self) {
        self.secret = None;
    }
}

fn key_rows(parsed: &ParsedPrivateKey, net: &Network) -> Result<Vec<(AddrRow, [u8; 32])>, SignerError> {
    let forms: Vec<(&str, bool)> = if parsed.source == "hex" {
        vec![("p2pkh", true), ("p2sh", true), ("p2wpkh", true), ("p2pkh", false), ("p2pk", true), ("p2pk", false)]
    } else if parsed.compressed {
        vec![("p2pkh", true), ("p2sh", true), ("p2wpkh", true), ("p2pk", true)]
    } else {
        vec![("p2pkh", false), ("p2pk", false)]
    };
    let mut rows = Vec::new();
    for (addr_type, compressed) in forms {
        let variant = ParsedPrivateKey { key: parsed.key, compressed, source: parsed.source, explicit: parsed.explicit };
        let (address, script, _pub) = derive_address(&variant, addr_type, net).map_err(|e| SignerError(e.0))?;
        rows.push((AddrRow { addr_type: addr_type.to_owned(), chain: CHAIN_IMPORTED, idx: 0, address, script_pubkey: script, label: String::new(), used: true }, parsed.key));
    }
    Ok(rows)
}

fn add_explicit_keys(plan: &mut SignPlan, keys: &[ParsedPrivateKey], imported: &mut BTreeMap<String, super::secret::Secret32>, net: &Network) -> Result<(), SignerError> {
    for (i, parsed) in keys.iter().enumerate() {
        let number = i + 1;
        plan.key_scripts.insert(number, BTreeSet::new());
        for (row, key) in key_rows(parsed, net)? {
            let spk = to_hex(&row.script_pubkey);
            plan.allowed.insert(spk.clone(), row.clone());
            plan.known.insert(spk.clone(), row.clone());
            plan.tags.insert(row.address.clone(), "privkey".to_owned());
            if let Some(s) = plan.key_scripts.get_mut(&number) {
                s.insert(spk);
            }
            imported.insert(row.address.clone(), super::secret::Secret32::new(key));
        }
    }
    Ok(())
}

/// The node RPC's plan: explicit private keys only.
///
/// # Errors
/// [`SignerError`].
pub fn plan_from_keys(items: &[String], net: &Network) -> Result<SignPlan, SignerError> {
    if items.is_empty() {
        return serr(NO_KEYS_MESSAGE);
    }
    let mut keys = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let n = i + 1;
        let (prefix, rest) = split_prefix(item);
        if matches!(prefix, Some("label" | "address")) || item.to_lowercase() == "adaptive" || canonical_address(item, net).is_some() {
            return serr(format!(
                "signer #{n} is not a private key. Labels, addresses and \"adaptive\" are available only in the GUI console, which can see the open wallet; here give private keys (WIF or 64 hex digits)"
            ));
        }
        let text = if prefix == Some("privkey") { rest } else { item.clone() };
        keys.push(parse_private_key(&text).map_err(|e| SignerError(format!("signer #{n} is not a usable private key: {e}")))?);
    }
    let mut plan = SignPlan::default();
    let mut imported = BTreeMap::new();
    add_explicit_keys(&mut plan, &keys, &mut imported, net)?;
    plan.secret = Some(KeyRing::new(None, imported));
    Ok(plan)
}

/// The console's plan. No items = adaptive. Items that name the wallet need an open, signing wallet; explicit keys work with or without.
///
/// # Errors
/// [`SignerError`].
pub fn plan_from_wallet(wallet: Option<&Value>, items: &[String], net: &Network) -> Result<SignPlan, SignerError> {
    let tcb_path = wallet.and_then(|w| w.get("_tcb_path")).and_then(Value::as_str).filter(|p| !p.is_empty()).map(PathBuf::from);
    let rows: Vec<AddrRow> = match &tcb_path {
        Some(p) => Tcb::open(p)
            .and_then(|t| t.list_addresses(None, None))
            .map_err(|e| SignerError(e.to_string()))?
            .iter()
            .filter_map(super::tcb::AddressRow::to_addr_row)
            .collect(),
        None => Vec::new(),
    };
    let mut by_label: BTreeMap<String, Vec<&AddrRow>> = BTreeMap::new();
    for r in &rows {
        let key = casefold(super::textutil::strip(&r.label));
        if !key.is_empty() {
            by_label.entry(key).or_default().push(r);
        }
    }
    let default_items = vec!["adaptive".to_owned()];
    let items = if items.is_empty() { &default_items[..] } else { items };
    let exists = |t: &str| by_label.contains_key(&casefold(super::textutil::strip(t)));
    let classified = classify_items(items, Some(&exists), net)?;
    let uses_wallet = classified.iter().any(|s| matches!(s, Signer::Adaptive | Signer::Label(_) | Signer::Address(_)));

    let mut plan = SignPlan::default();
    let mut imported: BTreeMap<String, super::secret::Secret32> = BTreeMap::new();
    let mut seed = None;
    if uses_wallet {
        let Some(w) = wallet.filter(|_| tcb_path.is_some()) else { return serr(NO_WALLET_MESSAGE) };
        let pj = super::payload::from_serde(w);
        if super::payload::get(&pj, "is_watch_only").is_some_and(super::payload::truthy) || !can_sign(&pj) {
            return serr(WATCH_ONLY_MESSAGE);
        }
        if let Some(mut ring) = signing_secret(&pj) {
            seed = ring.seed.take();
            imported = std::mem::take(&mut ring.imported);
        }
        plan.tcb_path = tcb_path.clone();
        for r in &rows {
            plan.known.insert(to_hex(&r.script_pubkey), r.clone());
        }
    } else if tcb_path.is_some() {
        plan.tcb_path = tcb_path.clone(); // saved secrets are still the wallet's to offer
    }
    let by_address: BTreeMap<&str, &AddrRow> = rows.iter().map(|r| (r.address.as_str(), r)).collect();
    let mut keys: Vec<ParsedPrivateKey> = Vec::new();
    for s in classified {
        match s {
            Signer::Adaptive => {
                for r in &rows {
                    plan.allowed.insert(to_hex(&r.script_pubkey), r.clone());
                    plan.tags.entry(r.address.clone()).or_insert_with(|| "adaptive".to_owned());
                }
            }
            Signer::Label(name) => {
                let Some(matches) = by_label.get(&casefold(super::textutil::strip(&name))) else {
                    return serr(format!("no address with label \"{name}\" in the open wallet"));
                };
                for r in matches {
                    plan.allowed.insert(to_hex(&r.script_pubkey), (*r).clone());
                    plan.tags.entry(r.address.clone()).or_insert_with(|| format!("label:{}", super::textutil::strip(&name)));
                }
            }
            Signer::Address(a) => {
                let Some(r) = by_address.get(a.as_str()) else { return serr(format!("address {a} is not in the open wallet")) };
                plan.allowed.insert(to_hex(&r.script_pubkey), (*r).clone());
                plan.tags.entry(r.address.clone()).or_insert_with(|| format!("address:{a}"));
            }
            Signer::PrivKey(k) => keys.push(k),
        }
    }
    add_explicit_keys(&mut plan, &keys, &mut imported, net)?;
    plan.secret = (!imported.is_empty() || seed.is_some()).then(|| KeyRing::new(seed, imported));
    Ok(plan)
}

/// Where a previous output can be found: `(prevout, unconfirmed)`.
pub type PrevoutLookup<'a> = &'a dyn Fn(&[u8; 32], u32) -> (Option<PrevOut>, bool);

fn script_shape(s: &[u8]) -> Option<&'static str> {
    if s.len() == 25 && s[..3] == [0x76, 0xa9, 0x14] && s[23..] == [0x88, 0xac] {
        return Some("p2pkh");
    }
    if s.len() == 23 && s[..2] == [0xa9, 0x14] && s[22] == 0x87 {
        return Some("p2sh");
    }
    if s.len() == 22 && s[..2] == [0x00, 0x14] {
        return Some("p2wpkh");
    }
    pubkey_from_p2pk_script(s).map(|_| "p2pk")
}

fn decode_tx(tx_hex: &str) -> Result<Transaction, SignerError> {
    let text = super::textutil::strip(tx_hex);
    if text.is_empty() {
        return serr("empty transaction hex");
    }
    let Ok(raw) = from_hex(text) else { return serr("the transaction is not valid hex") };
    let (tx, offset) = parse_tx(&raw, 0).map_err(|e| SignerError(format!("cannot decode the transaction: {}", e.message())))?;
    if offset != raw.len() {
        return serr("cannot decode the transaction: extra bytes after the end of the transaction");
    }
    if tx.vin.is_empty() {
        return serr("the transaction has no inputs");
    }
    let mut seen = BTreeSet::new();
    for i in &tx.vin {
        if !seen.insert((i.prev_txid, i.vout)) {
            return serr(format!("the transaction spends {}:{} twice", to_hex(&i.prev_txid), i.vout));
        }
    }
    Ok(tx)
}

fn lock_text(u: &PrevOut) -> String {
    format!("{} {}", if u.time_mode == Some(TIMELOCK_MODE_HEIGHT) { "height" } else { "timestamp" }, u.lock_time.map_or_else(|| "None".to_owned(), |v| v.to_string()))
}

fn attach_one(conn: &Tcb, u: &mut PrevOut) {
    if !SECRET_FLAGS.contains(&u.condition_flag) {
        return;
    }
    if let Ok(secrets) = conn.get_utxo_secrets() {
        if let Some((_, pre)) = secrets.into_iter().find(|((t, v), _)| *t == u.txid_hex() && *v == i64::from(u.vout)) {
            if preimage_matches(&pre, u.secret_hash.as_ref()) {
                u.preimage = Some(pre);
            }
        }
    }
}

/// Signs every input of `tx_hex` that `plan` covers and returns `{hex, complete, txid, size, total_inputs, signed_inputs, inputs, errors,
/// warnings}`. Inputs already carrying a correct signature are left alone, so several passes can be made. Per-input problems are reported
/// in the result, never raised. Never broadcasts.
///
/// # Errors
/// [`SignerError`] for a transaction that cannot be decoded.
#[allow(clippy::too_many_lines)]
pub fn sign_raw(tx_hex: &str, plan: &SignPlan, lookup: PrevoutLookup<'_>, chain_ctx: (i64, i64)) -> Result<Value, SignerError> {
    let (height, block_time) = chain_ctx;
    let mut tx = decode_tx(tx_hex)?;
    let mut inputs: Vec<serde_json::Map<String, Value>> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let conn = plan.tcb_path.as_deref().map(Path::new).and_then(|p| Tcb::open(p).ok());
    let mut matched: BTreeSet<String> = BTreeSet::new();
    let next = height + 1;

    for i in 0..tx.vin.len() {
        let (prev_txid, vout, script_sig_hex, sequence) = {
            let t = &tx.vin[i];
            (t.prev_txid, t.vout, to_hex(&t.script_sig), t.sequence)
        };
        let txid_hex = to_hex(&prev_txid);
        let mut entry = serde_json::Map::new();
        entry.insert("index".into(), json!(i));
        entry.insert("txid".into(), json!(txid_hex));
        entry.insert("vout".into(), json!(vout));
        let mut fail = |entry: &mut serde_json::Map<String, Value>, status: &str, message: String| {
            entry.insert("status".into(), json!(status));
            errors.push(json!({"index": i, "txid": txid_hex, "vout": vout, "scriptSig": script_sig_hex, "sequence": sequence, "error": message}));
        };
        let (prevout, unconfirmed) = lookup(&prev_txid, vout);
        let Some(mut u) = prevout else {
            for k in ["amount_tenos", "address", "address_type", "kind"] {
                entry.insert(k.into(), Value::Null);
            }
            fail(&mut entry, "missing_prevout", format!("previous output {txid_hex}:{vout} not found (unknown or already spent)"));
            inputs.push(entry);
            continue;
        };
        if unconfirmed {
            warnings.push(format!("input {i} spends an unconfirmed output"));
        }
        let flag = u.condition_flag;
        let spk_hex = to_hex(&u.script_pubkey);
        entry.insert("amount_tenos".into(), json!(u.value));
        let Some(kind) = kind_by_flag(flag) else {
            entry.insert("kind".into(), Value::Null);
            entry.insert("address".into(), Value::Null);
            entry.insert("address_type".into(), Value::Null);
            fail(&mut entry, "unsupported_script", format!("input {i}: unknown conditional output type 0x{flag:02x}"));
            inputs.push(entry);
            continue;
        };
        entry.insert("kind".into(), json!(kind));

        // already signed (by an earlier pass, or by somebody else)? Leave it alone: a correct signature counts whoever made it.
        if !tx.vin[i].script_sig.is_empty() || !tx.vin[i].witness.is_empty() {
            let role_hint = None;
            if verify_signed_input(&tx, i, &u, role_hint).0 {
                entry.insert("address".into(), extract_address_from_script(&u.script_pubkey).map_or(Value::Null, Value::from));
                entry.insert("address_type".into(), script_shape(&u.script_pubkey).map_or(Value::Null, Value::from));
                entry.insert("status".into(), json!("already_signed"));
                inputs.push(entry);
                continue;
            }
        }

        // who owns it, and with which path
        let mut owner_row: Option<AddrRow> = None;
        let mut role: Option<Role> = None;
        let owner_script: Vec<u8>;
        if REFUND_FLAGS.contains(&flag) {
            let is_full = flag == COND_FLAG_FULL;
            let valid = if is_full { has_valid_full_part(&u) } else { has_valid_expiry_part(&u) };
            if !valid {
                entry.insert("address".into(), Value::Null);
                entry.insert("address_type".into(), Value::Null);
                fail(&mut entry, "unsupported_script", format!("input {i}: malformed {}-lock output", if is_full { "full" } else { "refund" }));
                inputs.push(entry);
                continue;
            }
            let rs = u.refund_script.clone().unwrap_or_default();
            let rs_hex = to_hex(&rs);
            let redeem_row = plan.allowed.get(&spk_hex).cloned();
            let refund_row = plan.allowed.get(&rs_hex).cloned();
            for s in [&spk_hex, &rs_hex] {
                if plan.known.contains_key(s) || plan.allowed.contains_key(s) {
                    matched.insert(s.clone());
                }
            }
            let (open_is_refund, locked_c5) = if is_full {
                let z = c5_open_zone(&u, height, block_time);
                (z == Zone::Refund, z == Zone::Locked)
            } else {
                (c4_open_path(&u, height, block_time) == PATH_REFUND, false)
            };
            let open_script = if open_is_refund { rs.clone() } else { u.script_pubkey.clone() };
            let open_address = extract_address_from_script(&open_script);
            entry.insert("address".into(), open_address.clone().map_or(Value::Null, Value::from));
            role = refund_wallet_path(&u, height, block_time, redeem_row.is_some(), refund_row.is_some());
            if locked_c5 {
                role = if redeem_row.is_some() {
                    Some(Role::Redeem)
                } else if refund_row.is_some() {
                    Some(Role::Refund)
                } else {
                    None
                };
                warnings.push(format!("input {i} is a full-lock coin that is still LOCKED until {}; the node will reject this transaction until then", lock_text(&u)));
            }
            let Some(r) = role else {
                let owner_known = plan.known.get(if open_is_refund { &rs_hex } else { &spk_hex });
                entry.insert("address_type".into(), owner_known.map_or(Value::Null, |k| json!(k.addr_type)));
                let what = if is_full { "full" } else { "refund" };
                let shown_addr = open_address.unwrap_or_else(|| "None".to_owned());
                let path = if open_is_refund { PATH_REFUND } else { PATH_REDEEM };
                if owner_known.is_some() {
                    fail(&mut entry, "not_covered", format!("{what}-lock coin: the open path belongs to {shown_addr}, which is not covered by the given signer(s)"));
                } else {
                    fail(&mut entry, "not_ours", format!("{what}-lock coin: the path that is open now ({path}) belongs to {shown_addr}, which is not an address of this wallet or key set"));
                }
                inputs.push(entry);
                continue;
            };
            owner_row = if r == Role::Redeem { redeem_row } else { refund_row };
            owner_script = if r == Role::Redeem { u.script_pubkey.clone() } else { rs };
        } else {
            owner_script = u.script_pubkey.clone();
            entry.insert("address".into(), extract_address_from_script(&owner_script).map_or(Value::Null, Value::from));
            if plan.known.contains_key(&spk_hex) || plan.allowed.contains_key(&spk_hex) {
                matched.insert(spk_hex.clone());
            }
        }
        let Some(shape) = script_shape(&owner_script) else {
            entry.insert("address_type".into(), Value::Null);
            fail(&mut entry, "unsupported_script", format!("input {i}: this wallet can sign only p2pkh, p2pk, p2sh-p2wpkh and p2wpkh outputs; this script is something else"));
            inputs.push(entry);
            continue;
        };
        entry.insert("address_type".into(), json!(shape));
        if owner_row.is_none() {
            owner_row = plan.allowed.get(&spk_hex).cloned();
            if owner_row.is_none() {
                if let Some(k) = plan.known.get(&spk_hex) {
                    fail(&mut entry, "not_covered", format!("input {i} belongs to {}, which is not covered by the given signer(s)", k.address));
                } else {
                    fail(&mut entry, "not_ours", format!("input {i}: no given key or wallet address owns this output"));
                }
                inputs.push(entry);
                continue;
            }
        }
        let Some(owner) = owner_row else { continue };

        // the secret of a hash lock
        let needs_secret = flag == COND_FLAG_HASHLOCK || flag == COND_FLAG_TIMELOCK_HASHLOCK || role == Some(Role::Redeem);
        if needs_secret {
            if let Some(c) = &conn {
                attach_one(c, &mut u);
            }
            if u.preimage.as_ref().is_none_or(Vec::is_empty) {
                let where_ = if conn.is_some() { "" } else { " (saved secrets are available only in the GUI console)" };
                fail(&mut entry, "missing_secret", format!("the secret for hash-locked coin {txid_hex}:{vout} is missing; enter it first (File > UTXOs){where_}"));
                inputs.push(entry);
                continue;
            }
        }
        // locks are warned about, never refused
        if (flag == COND_FLAG_TIMELOCK || flag == COND_FLAG_TIMELOCK_HASHLOCK) && is_timelocked(&u, height, block_time) {
            warnings.push(format!("input {i} is time-locked until {}; the node will reject the transaction until then", lock_text(&u)));
        }
        if u.is_coinbase {
            if let Some(h) = u.height {
                if next - i64::try_from(h).unwrap_or(0) < i64::try_from(COINBASE_MATURITY).unwrap_or(100) {
                    warnings.push(format!("input {i} spends a coinbase output that is not mature yet; the node will reject the transaction until it is"));
                }
            }
        }
        // sign (restore the input if signing fails)
        let snapshot = (tx.vin[i].script_sig.clone(), tx.vin[i].witness.clone(), tx.has_witness);
        tx.vin[i].script_sig = Vec::new();
        tx.vin[i].witness = Vec::new();
        let key = plan.secret.as_ref().map(|k| k.private_key_for(&owner));
        let signed = match key {
            Some(Ok(k)) => sign_input(&mut tx, i, &u, role, &owner, k.as_ref()).map_err(|e| e.0),
            Some(Err(e)) => Err(e.0),
            None => Err("no secret is available to sign with".to_owned()),
        };
        if let Err(e) = signed {
            tx.vin[i].script_sig = snapshot.0;
            tx.vin[i].witness = snapshot.1;
            tx.has_witness = snapshot.2;
            fail(&mut entry, "failed", e);
            inputs.push(entry);
            continue;
        }
        tx.has_witness = tx.vin.iter().any(|t| !t.witness.is_empty());
        let (ok, reason) = verify_signed_input(&tx, i, &u, role);
        if !ok {
            tx.vin[i].script_sig = snapshot.0;
            tx.vin[i].witness = snapshot.1;
            tx.has_witness = tx.vin.iter().any(|t| !t.witness.is_empty());
            fail(&mut entry, "failed", reason);
            inputs.push(entry);
            continue;
        }
        entry.insert("status".into(), json!("signed"));
        entry.insert("signed_with".into(), json!(plan.tags.get(&owner.address).cloned().unwrap_or_else(|| "privkey".to_owned())));
        inputs.push(entry);
    }
    tx.has_witness = tx.vin.iter().any(|t| !t.witness.is_empty());
    for (number, scripts) in &plan.key_scripts {
        if scripts.is_disjoint(&matched) {
            warnings.push(format!("key #{number} does not match any input"));
        }
    }
    const FIELDS: [&str; 9] = ["index", "txid", "vout", "amount_tenos", "address", "address_type", "kind", "status", "signed_with"];
    let inputs_json: Vec<Value> = inputs
        .iter()
        .map(|e| {
            let mut m = serde_json::Map::new();
            for k in FIELDS {
                if let Some(v) = e.get(k) {
                    m.insert(k.to_owned(), v.clone());
                }
            }
            Value::Object(m)
        })
        .collect();
    let done = inputs_json.iter().filter(|e| matches!(e.get("status").and_then(Value::as_str), Some("signed" | "already_signed"))).count();
    let complete = done == tx.vin.len() && errors.is_empty();
    let raw = tx.serialize();
    Ok(json!({
        "hex": to_hex(&raw),
        "complete": complete,
        "txid": to_hex(&tx.txid()),
        "size": raw.len(),
        "total_inputs": tx.vin.len(),
        "signed_inputs": done,
        "inputs": inputs_json,
        "errors": errors,
        "warnings": warnings,
    }))
}

/// # Errors
/// [`SignerError`].
pub fn run_console(wallet: Option<&Value>, tx_hex: &str, signers: &Value, lookup: PrevoutLookup<'_>, chain_ctx: (i64, i64), net: &Network) -> Result<Value, SignerError> {
    let items = parse_signers(signers)?;
    let mut plan = plan_from_wallet(wallet, &items, net)?;
    let r = sign_raw(tx_hex, &plan, lookup, chain_ctx);
    plan.drop_secrets();
    r
}
