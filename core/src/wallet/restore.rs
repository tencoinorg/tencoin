// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Two entry points, both ending in a complete, ready-to-use wallet (`<data_dir>/wallets/<n>.tcw` + `.tcb` + `.tcm` + `.tcs` +
//! `.tch`) that is returned already opened.
//!
//! * [`restore_from_file`]: a `.tcw` (+ optionally its `.tcb`) and the wallet password;
//! * [`restore_from_mnemonic`]: the 24-word recovery phrase, a name and a NEW password.
//!
//! A `.tcb` that has to be rebuilt is rebuilt by the node's `scanhdaccount` (gap limit 200, doubled while the node cut a scan short, up to
//! [`MAX_GAP_LIMIT`]); only the addresses the node reports `active` are stored, flagged used, and the restored receive addresses are
//! labelled `1, 2, 3 ...` in the order found. The `.tcw` is written LAST, so a failure or a cancel leaves nothing behind.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::bip32::ExtendedPrivateKey;
use super::bip39::{mnemonic_to_entropy, mnemonic_to_seed};
use super::hd::{pubkey_to_address_for_type, ExtendedPublicKey};
use super::hd_db::{sync_wallet, wallet_utxos, UtxoSource};
use super::hd_wallet::{self, account_path, ADDR_TYPES, CHAIN_EXTERNAL, CHAIN_INTERNAL};
use super::history::adopt_backup;
use super::imported::ImportError;
use super::manager::{
    build_hd_payload, ensure_tcs, list_wallets, open_wallet, side_path, unique_path, validate_name, wallets_dir, TCB_EXTENSION, TCH_EXTENSION, TCM_EXTENSION,
    TCS_EXTENSION, WALLET_EXTENSION,
};
use super::payload::{from_hex, from_serde};
use super::privkey::{self, is_non_hd};
use super::tcb::Tcb;
use super::tcm::Tcm;
use super::tcw::{load_wallet, save_wallet, verify_password_strength};
use crate::consensus::address::Network;
use crate::consensus::params::TENOS_PER_TEC;

pub const RESTORE_GAP_LIMIT: u32 = 200;
/// The node's own maximum for `scanhdaccount`.
pub const MAX_GAP_LIMIT: u32 = 1000;
/// The order the scan (and the 1, 2, 3 ... labels) follow.
pub const SCAN_ORDER: [&str; 3] = ["p2pkh", "p2sh", "p2wpkh"];

#[must_use]
pub fn type_name(t: &str) -> &'static str {
    match t {
        "p2pkh" => "p2pkh (Legacy)",
        "p2sh" => "p2sh (P2SH-SegWit)",
        "p2wpkh" => "p2wpkh (Native SegWit)",
        _ => "",
    }
}

pub type RestoreError = ImportError;
pub type ProgressFn<'a> = Option<&'a dyn Fn(&str)>;
pub type CancelFn<'a> = Option<&'a dyn Fn() -> bool>;
/// `(xpub, address type, account, gap limit)` -> the object `scanhdaccount` returns.
pub type ScanFn<'a> = &'a dyn Fn(&str, &str, u32, u32) -> Value;

/// What a restore returns.
#[derive(Debug, Clone, PartialEq)]
pub struct RestoreResult {
    pub name: String,
    pub tcw_path: PathBuf,
    pub tcb_path: PathBuf,
    pub wallet: Value,
    pub scanned: bool,
    pub gap_limit: u32,
    /// `{type: (receive, change)}`.
    pub per_type: BTreeMap<String, (usize, usize)>,
    pub labelled: usize,
    pub utxo_count: usize,
    pub utxo_value: u64,
    pub tcb_renamed: bool,
}

impl RestoreResult {
    #[must_use]
    pub fn describe(&self) -> String {
        let mut lines = vec![format!("Wallet \"{}\" was restored.", self.name)];
        if self.scanned {
            lines.push(format!("The address file (.tcb) was rebuilt by scanning the blockchain (gap limit {}); only addresses that were really used were restored.", self.gap_limit));
        } else {
            lines.push(format!("The address file (.tcb) you selected was imported{}", if self.tcb_renamed { format!(" and renamed to match the wallet ({}.tcb).", self.name) } else { ".".to_owned() }));
        }
        for t in SCAN_ORDER {
            if let Some((r, c)) = self.per_type.get(t) {
                lines.push(format!("  {}: {r} receive, {c} change address(es)", type_name(t)));
            }
        }
        if self.labelled > 0 {
            lines.push(format!("The {} restored receive address(es) were labelled 1 to {}; right-click a label in the Receive tab to edit or delete it.", self.labelled, self.labelled));
        }
        lines.push(format!("UTXOs found: {} totalling {:.8} TEC.", self.utxo_count, self.utxo_value as f64 / TENOS_PER_TEC as f64));
        lines.join("\n")
    }
}

fn rmsg<T>(m: impl Into<String>) -> Result<T, RestoreError> {
    Err(ImportError::Message(m.into()))
}

fn dberr(e: impl std::fmt::Display) -> RestoreError {
    ImportError::Message(e.to_string())
}

pub fn say(progress: ProgressFn<'_>, text: &str) {
    if let Some(p) = progress {
        p(text);
    }
}

/// # Errors
/// [`ImportError::Cancelled`] when the user cancelled.
pub fn check_cancel(cancel: CancelFn<'_>) -> Result<(), RestoreError> {
    if cancel.is_some_and(|c| c()) {
        return Err(ImportError::Cancelled);
    }
    Ok(())
}

/// Lower-case, one space between words (people paste phrases with line breaks and extra spaces).
#[must_use]
pub fn normalize_mnemonic(text: &str) -> String {
    text.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ")
}

/// # Errors
/// The message.
pub fn check_gap_limit(gap: i64) -> Result<u32, RestoreError> {
    if !(1..=i64::from(MAX_GAP_LIMIT)).contains(&gap) {
        return rmsg(format!("The gap limit must be between 1 and {MAX_GAP_LIMIT}."));
    }
    Ok(u32::try_from(gap).unwrap_or(RESTORE_GAP_LIMIT))
}

/// The three account xpubs a wallet with this seed has (what the `.tcb` stores).
///
/// # Errors
/// A derivation error.
pub fn expected_xpubs(seed: &[u8], account: u32) -> Result<BTreeMap<String, String>, RestoreError> {
    let root = ExtendedPrivateKey::from_seed(seed).map_err(|e| dberr(e.0))?;
    let mut out = BTreeMap::new();
    for t in ADDR_TYPES {
        let path = account_path(t, account).map_err(dberr)?;
        let x = root.derive_path(&path).and_then(|n| n.to_xpub()).map_err(|e| dberr(e.0))?;
        out.insert(t.to_owned(), x);
    }
    Ok(out)
}

fn sanitize_stem(stem: &str) -> String {
    let cleaned: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-') { c } else { '_' }).collect();
    let cleaned = super::textutil::strip(&cleaned);
    if cleaned.is_empty() { "Restored Wallet".to_owned() } else { cleaned.to_owned() }
}

fn find_wallet_with_xpub(data_dir: &Path, p2wpkh_xpub: &str) -> Option<String> {
    let dir = wallets_dir(data_dir).ok()?;
    for name in list_wallets(data_dir).ok()? {
        let path = side_path(&dir.join(format!("{name}{WALLET_EXTENSION}")), TCB_EXTENSION);
        if !path.exists() {
            continue;
        }
        if let Ok(tcb) = Tcb::open(&path) {
            if let Ok(rows) = tcb.get_account_xpub_rows() {
                if rows.iter().any(|(t, x, _)| t == "p2wpkh" && x == p2wpkh_xpub) {
                    return Some(name);
                }
            }
        }
    }
    None
}

fn refuse_duplicate(data_dir: &Path, seed: &[u8]) -> Result<(), RestoreError> {
    let x = expected_xpubs(seed, 0)?;
    if let Some(existing) = find_wallet_with_xpub(data_dir, x.get("p2wpkh").map_or("", String::as_str)) {
        return rmsg(format!("This wallet is already in your wallets folder, as \"{existing}\". Open it with File > Wallet > Open Wallet instead of restoring it again."));
    }
    Ok(())
}

fn validate_mnemonic(m: &str) -> Result<(), RestoreError> {
    mnemonic_to_entropy(m).map(|_| ()).map_err(|e| ImportError::Message(format!("The recovery phrase is not valid: {e}.")))
}

fn seed_from_payload(payload: &Value) -> Result<Vec<u8>, RestoreError> {
    if payload.get("is_watch_only").and_then(Value::as_bool).unwrap_or(false) {
        return rmsg("This is a watch-only wallet file: it has no recovery phrase, so it cannot be restored here.");
    }
    if let Some(h) = payload.get("seed_hex").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return from_hex(h).or_else(|_| rmsg("The wallet file contains a damaged seed."));
    }
    let m = normalize_mnemonic(payload.get("mnemonic").and_then(Value::as_str).unwrap_or(""));
    if !m.is_empty() {
        validate_mnemonic(&m)?;
        return Ok(mnemonic_to_seed(&m, ""));
    }
    rmsg("This wallet file has no recovery phrase or seed (an imported key?), so it cannot be restored here.")
}

fn remove_sqlite_files(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        let _ = fs::remove_file(PathBuf::from(s));
    }
}

/// Copies the user's `.tcb` to `dest` (named after the wallet) after checking that it is a `.tcb` of THIS wallet. The user's file is not
/// touched: it (and its `-wal` / `-shm`, which can hold recent changes) is first copied to a temporary folder.
fn import_tcb(source: &Path, dest: &Path, seed: &[u8]) -> Result<(), RestoreError> {
    if !source.is_file() {
        return rmsg(format!("The .tcb file was not found:\n{}", source.display()));
    }
    let expected = expected_xpubs(seed, 0)?;
    let tmp = std::env::temp_dir().join(format!("tencoin-tcb-import-{}-{}", std::process::id(), super::textutil::now_secs()));
    fs::create_dir_all(&tmp).map_err(dberr)?;
    let result = (|| -> Result<(), RestoreError> {
        let local = tmp.join("source.tcb");
        fs::copy(source, &local).map_err(dberr)?;
        for suffix in ["-wal", "-shm"] {
            let mut s = source.as_os_str().to_owned();
            s.push(suffix);
            let side = PathBuf::from(s);
            if side.is_file() {
                let mut d = local.as_os_str().to_owned();
                d.push(suffix);
                fs::copy(&side, PathBuf::from(d)).map_err(dberr)?;
            }
        }
        let bad = || ImportError::Message("The selected file is not a valid Tencoin wallet .tcb file.".to_owned());
        let conn = rusqlite::Connection::open(&local).map_err(|_| bad())?;
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table'")
            .and_then(|mut st| st.query_map([], |r| r.get::<_, String>(0)).and_then(Iterator::collect))
            .map_err(|_| bad())?;
        if !(tables.iter().any(|t| t == "addresses") && tables.iter().any(|t| t == "account_xpubs")) {
            return rmsg("The selected file is not a Tencoin wallet .tcb file.");
        }
        let stored: Vec<(String, String)> = conn
            .prepare("SELECT addr_type, xpub FROM account_xpubs")
            .and_then(|mut st| st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).and_then(Iterator::collect))
            .map_err(|_| bad())?;
        for (t, x) in &stored {
            if expected.get(t).is_some_and(|e| e != x) {
                return rmsg("The selected .tcb file belongs to a different wallet (its keys do not match the wallet's recovery phrase). Choose the .tcb of this wallet, or leave it empty to rebuild it automatically.");
            }
        }
        // a consistent copy of the whole database (journal included) into the final place
        let dest_sql = dest.to_string_lossy().replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{dest_sql}'")).map_err(|_| bad())?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

fn count_stored(tcb: &Tcb) -> Result<BTreeMap<String, (usize, usize)>, RestoreError> {
    let mut out = BTreeMap::new();
    for t in SCAN_ORDER {
        let rows = tcb.list_addresses(Some(t), None).map_err(dberr)?;
        if !rows.is_empty() {
            out.insert(t.to_owned(), (rows.iter().filter(|r| r.chain == CHAIN_EXTERNAL).count(), rows.iter().filter(|r| r.chain == CHAIN_INTERNAL).count()));
        }
    }
    Ok(out)
}

/// True if a `scanhdaccount` answer did not end the way a finished scan does: a finished chain scan always ends with `gap_limit` unused
/// addresses after the last active one.
#[must_use]
pub fn scan_was_cut_short(result: &Value, gap_limit: u32) -> bool {
    for key in ["receive", "change"] {
        let Some(chain) = result.get(key) else { continue };
        let Some(addresses) = chain.get("addresses").and_then(Value::as_array).filter(|a| !a.is_empty()) else { continue };
        let last_active = chain.get("last_active_index").and_then(Value::as_i64).unwrap_or(-1);
        let last_is_active = addresses.last().and_then(|a| a.get("active")).and_then(Value::as_bool).unwrap_or(false);
        let after = i64::try_from(addresses.len()).unwrap_or(i64::MAX) - 1 - last_active;
        if last_is_active || after < i64::from(gap_limit) {
            return true;
        }
    }
    false
}

/// One address type: scan, doubling the gap limit while the node cut the scan short. `(answer, gap used)`.
///
/// # Errors
/// The message.
pub fn scan_type(scan_fn: ScanFn<'_>, xpub: &str, addr_type: &str, account: u32, gap_limit: u32, progress: ProgressFn<'_>, cancel: CancelFn<'_>) -> Result<(Value, u32), RestoreError> {
    let mut gap = gap_limit;
    loop {
        check_cancel(cancel)?;
        say(progress, &format!("Scanning {} addresses (gap limit {gap}) ...", type_name(addr_type)));
        let result = scan_fn(xpub, addr_type, account, gap);
        check_cancel(cancel)?;
        if !result.is_object() || result.get("error").is_some_and(|e| !e.is_null()) {
            let reason = if result.is_object() { result.get("error").map_or_else(String::new, |e| e.as_str().map_or_else(|| e.to_string(), str::to_owned)) } else { "no answer".to_owned() };
            return rmsg(format!("The scan of {addr_type} addresses failed: {reason}"));
        }
        if gap < MAX_GAP_LIMIT && scan_was_cut_short(&result, gap) {
            gap = (gap * 2).min(MAX_GAP_LIMIT);
            continue;
        }
        return Ok((result, gap));
    }
}

/// Stores the ACTIVE addresses of one chain from a `scanhdaccount` `receive` / `change` result under their real index, flagged used. Every
/// address is derived again from the stored xpub and must equal the node's. Receive addresses are labelled `first_label, first_label+1 ...`.
fn store_chain(tcb: &Tcb, addr_type: &str, chain: i64, result: &Value, first_label: usize, net: &Network) -> Result<(Vec<(String, String)>, usize), RestoreError> {
    let mut labelled = Vec::new();
    let mut stored = 0;
    let mut label_no = first_label;
    let key = hd_wallet::chain_key(tcb, addr_type, chain).map_err(dberr)?;
    for entry in result.get("addresses").and_then(Value::as_array).into_iter().flatten() {
        if !entry.get("active").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let idx = entry.get("index").and_then(Value::as_i64).unwrap_or(0);
        let (address, script) = hd_wallet::address_at(&key, addr_type, idx, net).map_err(dberr)?;
        if entry.get("address").and_then(Value::as_str) != Some(address.as_str()) {
            return rmsg(format!("The node's scan answer does not match the keys of this wallet ({addr_type}, chain {chain}, index {idx}). Nothing was restored."));
        }
        let mut label = String::new();
        if chain == CHAIN_EXTERNAL {
            label = label_no.to_string();
            label_no += 1;
            labelled.push((label.clone(), address.clone()));
        }
        tcb.add_address(addr_type, chain, idx, &address, &super::payload::to_hex(&script), &label, true).map_err(dberr)?;
        stored += 1;
    }
    Ok((labelled, stored))
}

/// Rebuilds the address tables of an empty `.tcb`: xpubs, then the p2pkh -> p2sh -> p2wpkh scans. Returns `(per type, labelled, gap used)`.
///
/// # Errors
/// [`RestoreError`].
pub fn scan_and_store(tcb: &Tcb, seed: &[u8], scan_fn: ScanFn<'_>, gap_limit: u32, progress: ProgressFn<'_>, cancel: CancelFn<'_>, net: &Network) -> Result<(BTreeMap<String, (usize, usize)>, usize, u32), RestoreError> {
    let xpubs: BTreeMap<String, String> = hd_wallet::ensure_account_xpubs(tcb, seed, 0).map_err(dberr)?.into_iter().collect();
    let mut summary = BTreeMap::new();
    let mut labelled: Vec<(String, String)> = Vec::new();
    let mut gap_used = gap_limit;
    for t in SCAN_ORDER {
        let Some(x) = xpubs.get(t) else { continue };
        let (result, gap) = scan_type(scan_fn, x, t, 0, gap_limit, progress, cancel)?;
        gap_used = gap_used.max(gap);
        let (got, _) = store_chain(tcb, t, CHAIN_EXTERNAL, result.get("receive").unwrap_or(&Value::Null), labelled.len() + 1, net)?;
        let (_, change_count) = store_chain(tcb, t, CHAIN_INTERNAL, result.get("change").unwrap_or(&Value::Null), 1, net)?;
        say(progress, &format!("{}: {} receive and {change_count} change address(es) found.", type_name(t), got.len()));
        summary.insert(t.to_owned(), (got.len(), change_count));
        labelled.extend(got);
    }
    // show the labelled addresses in the Receive tab's "Recent requests", 1 first
    for (label, address) in labelled.iter().rev() {
        tcb.add_request(address, label, None, "").map_err(dberr)?;
    }
    Ok((summary, labelled.len(), gap_used))
}

/// A file a restore may have written next to the `.tcw`.
struct Targets {
    tcw: PathBuf,
    tcb: PathBuf,
    tcm: PathBuf,
    tcs: PathBuf,
    tch: PathBuf,
}

impl Targets {
    fn of(tcw: &Path) -> Self {
        Self { tcw: tcw.to_path_buf(), tcb: side_path(tcw, TCB_EXTENSION), tcm: side_path(tcw, TCM_EXTENSION), tcs: side_path(tcw, TCS_EXTENSION), tch: side_path(tcw, TCH_EXTENSION) }
    }

    fn cleanup(&self, tcw_written: bool) {
        remove_sqlite_files(&self.tcb);
        remove_sqlite_files(&self.tcm);
        remove_sqlite_files(&self.tch);
        let _ = fs::remove_file(&self.tcs);
        if tcw_written {
            let _ = fs::remove_file(&self.tcw);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_wallet(
    data_dir: &Path,
    net: &Network,
    tcw_path: &Path,
    seed: &[u8],
    password: &str,
    write_tcw: &dyn Fn() -> Result<(), RestoreError>,
    scan_fn: Option<ScanFn<'_>>,
    src: &dyn UtxoSource,
    gap_limit: u32,
    tcb_source: Option<&Path>,
    progress: ProgressFn<'_>,
    cancel: CancelFn<'_>,
) -> Result<RestoreResult, RestoreError> {
    let t = Targets::of(tcw_path);
    let mut tcw_written = false;
    let mut gap = gap_limit;
    let built = (|| -> Result<(Value, bool, BTreeMap<String, (usize, usize)>, usize, usize, u64, bool), RestoreError> {
        let (per_type, labelled, utxos, scanned, renamed);
        if let Some(source) = tcb_source {
            say(progress, "Checking the selected .tcb file ...");
            import_tcb(source, &t.tcb, seed)?;
            let tcb = Tcb::open(&t.tcb).map_err(dberr)?;
            hd_wallet::ensure_account_xpubs(&tcb, seed, 0).map_err(dberr)?;
            sync_wallet(&tcb, src).map_err(dberr)?;
            per_type = count_stored(&tcb)?;
            labelled = tcb.list_addresses(None, Some(CHAIN_EXTERNAL)).map_err(dberr)?.iter().filter(|r| !super::textutil::strip(&r.label).is_empty()).count();
            check_cancel(cancel)?;
            say(progress, "Fetching the wallet's UTXOs ...");
            utxos = wallet_utxos(&tcb, src).map_err(dberr)?;
            scanned = false;
            renamed = source.file_stem() != tcw_path.file_stem();
        } else {
            let Some(scan_fn) = scan_fn else { return rmsg("The node is not running, so the wallet cannot be scanned.") };
            let tcb = Tcb::create(&t.tcb).map_err(dberr)?;
            tcb.begin().map_err(dberr)?;
            let r = scan_and_store(&tcb, seed, scan_fn, gap_limit, progress, cancel, net);
            let (pt, lab, g) = match r {
                Ok(v) => {
                    tcb.commit().map_err(dberr)?;
                    v
                }
                Err(e) => {
                    let _ = tcb.rollback();
                    return Err(e);
                }
            };
            gap = g;
            per_type = pt;
            labelled = lab;
            check_cancel(cancel)?;
            say(progress, "Fetching the wallet's UTXOs ...");
            utxos = wallet_utxos(&tcb, src).map_err(dberr)?;
            scanned = true;
            renamed = false;
        }
        check_cancel(cancel)?;
        // the other wallet files, so the wallet is complete
        drop(Tcm::create(&t.tcm).map_err(dberr)?);
        ensure_tcs(&t.tcs).map_err(|e| ImportError::Message(e.to_string()))?;
        say(progress, "Saving the wallet file ...");
        write_tcw()?; // LAST: the wallet exists once its .tcw does
        tcw_written = true;
        let stem = tcw_path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let wallet = open_wallet(data_dir, &stem, password)?;
        let value: u64 = utxos.iter().map(|u| u.prev.value).sum();
        Ok((wallet, scanned, per_type, labelled, utxos.len(), value, renamed))
    })();
    match built {
        Ok((wallet, scanned, per_type, labelled, count, value, renamed)) => Ok(RestoreResult {
            name: tcw_path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
            tcw_path: t.tcw,
            tcb_path: t.tcb,
            wallet,
            scanned,
            gap_limit: gap,
            per_type,
            labelled,
            utxo_count: count,
            utxo_value: value,
            tcb_renamed: renamed,
        }),
        Err(e) => {
            t.cleanup(tcw_written);
            Err(e)
        }
    }
}

/// Restores a wallet from its `.tcw` (+ its `.tcb` if the user still has it). The restored wallet keeps the `.tcw`'s file name (made safe,
/// numbered `_1`, `_2` ... if taken) and its `.tcb` gets exactly the same name.
///
/// # Errors
/// [`ImportError::Tcw`] (wrong password / not a usable `.tcw`), [`ImportError::Message`], [`ImportError::Cancelled`].
#[allow(clippy::too_many_arguments)]
pub fn restore_from_file(
    data_dir: &Path,
    net: &Network,
    tcw_source: &Path,
    password: &str,
    scan_fn: Option<ScanFn<'_>>,
    src: &dyn UtxoSource,
    tcb_source: Option<&Path>,
    gap_limit: i64,
    progress: ProgressFn<'_>,
    cancel: CancelFn<'_>,
) -> Result<RestoreResult, RestoreError> {
    let gap_limit = check_gap_limit(gap_limit)?;
    if !tcw_source.is_file() {
        return rmsg(format!("The wallet file was not found:\n{}", tcw_source.display()));
    }
    say(progress, "Decrypting the wallet file ...");
    let payload = load_wallet(tcw_source, password)?; // a wrong password stops here
    if is_non_hd(&from_serde(&payload)) {
        return restore_key_wallet_from_file(data_dir, net, tcw_source, password, &payload, src, tcb_source, progress, cancel);
    }
    let seed = seed_from_payload(&payload)?;
    refuse_duplicate(data_dir, &seed)?;
    let stem = tcw_source.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let tcw_path = unique_path(&wallets_dir(data_dir)?, &validate_name(&sanitize_stem(&stem))?);
    let tch_path = side_path(&tcw_path, TCH_EXTENSION);
    let write_tcw = || -> Result<(), RestoreError> {
        let mut tmp = tcw_path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        fs::copy(tcw_source, &tmp).map_err(dberr)?; // the file as it was: same encryption, same password
        fs::rename(&tmp, &tcw_path).map_err(dberr)?;
        // the history (and the user's comments) that was backed up with it; an unusable backup is ignored
        if adopt_backup(tcw_source, &tch_path).is_err() {
            remove_sqlite_files(&tch_path);
        }
        Ok(())
    };
    build_wallet(data_dir, net, &tcw_path, &seed, password, &write_tcw, scan_fn, src, gap_limit, tcb_source, progress, cancel)
}

/// Restores a wallet from its recovery phrase. `password` is the (new) password the wallet file will be encrypted with. Always rebuilds
/// the `.tcb` by scanning.
///
/// # Errors
/// [`RestoreError`].
#[allow(clippy::too_many_arguments)]
pub fn restore_from_mnemonic(
    data_dir: &Path,
    net: &Network,
    name: &str,
    password: &str,
    mnemonic: &str,
    scan_fn: Option<ScanFn<'_>>,
    src: &dyn UtxoSource,
    gap_limit: i64,
    progress: ProgressFn<'_>,
    cancel: CancelFn<'_>,
) -> Result<RestoreResult, RestoreError> {
    let gap_limit = check_gap_limit(gap_limit)?;
    let name = validate_name(name)?;
    verify_password_strength(password).map_err(ImportError::Message)?;
    let mnemonic = normalize_mnemonic(mnemonic);
    if mnemonic.is_empty() {
        return rmsg("Enter the recovery phrase.");
    }
    validate_mnemonic(&mnemonic)?;
    let seed = mnemonic_to_seed(&mnemonic, "");
    refuse_duplicate(data_dir, &seed)?;
    let tcw_path = unique_path(&wallets_dir(data_dir)?, &name);
    let write_tcw = || -> Result<(), RestoreError> {
        // The placeholder address inside the file is index 0 of the native-SegWit chain; computing it reserves nothing.
        let x = expected_xpubs(&seed, 0)?;
        let xpub = x.get("p2wpkh").cloned().unwrap_or_default();
        let node = ExtendedPublicKey::from_xpub(&xpub).and_then(|n| n.ckd_pub(0)).and_then(|n| n.ckd_pub(0)).map_err(|e| dberr(e.0))?;
        let first = pubkey_to_address_for_type(&node.pubkey, "p2wpkh", net).map_err(|e| dberr(e.0))?;
        save_wallet(&tcw_path, &build_hd_payload(&mnemonic, &seed, &first), password)?;
        Ok(())
    };
    build_wallet(data_dir, net, &tcw_path, &seed, password, &write_tcw, scan_fn, src, gap_limit, None, progress, cancel)
}

/// `restore_key_wallet_from_file`: a `.tcw` of a wallet made from private key(s) (no seed, no scan): the file is copied and its `.tcb` is
/// rebuilt from the keys it holds (or the supplied `.tcb` is imported when it already carries those addresses).
///
/// # Errors
/// [`RestoreError`].
#[allow(clippy::too_many_arguments)]
pub fn restore_key_wallet_from_file(
    data_dir: &Path,
    net: &Network,
    tcw_source: &Path,
    password: &str,
    payload: &Value,
    src: &dyn UtxoSource,
    tcb_source: Option<&Path>,
    progress: ProgressFn<'_>,
    cancel: CancelFn<'_>,
) -> Result<RestoreResult, RestoreError> {
    let pj = from_serde(payload);
    let keys = privkey::imported_keys_of(&pj);
    if keys.is_empty() {
        return rmsg("This wallet file holds no private key to restore from.");
    }
    for k in &keys {
        if let Some(existing) = find_wallet_with_address(data_dir, &k.address) {
            return rmsg(format!("This key's address is already in your wallets folder, as \"{existing}\". Open it with File > Wallet > Open Wallet instead of restoring it again."));
        }
    }
    let stem = tcw_source.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let tcw_path = unique_path(&wallets_dir(data_dir)?, &validate_name(&sanitize_stem(&stem))?);
    let t = Targets::of(&tcw_path);
    let mut tcw_written = false;
    let built = (|| -> Result<(Value, usize, u64), RestoreError> {
        check_cancel(cancel)?;
        if let Some(s) = tcb_source {
            say(progress, "Checking the selected .tcb file ...");
            if !s.is_file() {
                return rmsg(format!("The .tcb file was not found:\n{}", s.display()));
            }
            fs::copy(s, &t.tcb).map_err(dberr)?;
        } else {
            let tcb = Tcb::create(&t.tcb).map_err(dberr)?;
            say(progress, "Rebuilding the address file from the keys ...");
            privkey::ensure_imported_addresses(&tcb, &pj, net)?;
        }
        let tcb = Tcb::open(&t.tcb).map_err(dberr)?;
        let utxos = wallet_utxos(&tcb, src).map_err(dberr)?;
        drop(Tcm::create(&t.tcm).map_err(dberr)?);
        ensure_tcs(&t.tcs).map_err(|e| ImportError::Message(e.to_string()))?;
        say(progress, "Saving the wallet file ...");
        let mut tmp = tcw_path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        fs::copy(tcw_source, &tmp).map_err(dberr)?;
        fs::rename(&tmp, &tcw_path).map_err(dberr)?;
        tcw_written = true;
        let _ = adopt_backup(tcw_source, &t.tch);
        let wallet = open_wallet(data_dir, &stem_of(&tcw_path), password)?;
        Ok((wallet, utxos.len(), utxos.iter().map(|u| u.prev.value).sum()))
    })();
    match built {
        Ok((wallet, count, value)) => Ok(RestoreResult {
            name: stem_of(&tcw_path),
            tcw_path: t.tcw,
            tcb_path: t.tcb,
            wallet,
            scanned: false,
            gap_limit: RESTORE_GAP_LIMIT,
            per_type: BTreeMap::new(),
            labelled: 0,
            utxo_count: count,
            utxo_value: value,
            tcb_renamed: false,
        }),
        Err(e) => {
            t.cleanup(tcw_written);
            Err(e)
        }
    }
}

fn stem_of(p: &Path) -> String {
    p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

fn find_wallet_with_address(data_dir: &Path, address: &str) -> Option<String> {
    let dir = wallets_dir(data_dir).ok()?;
    for name in list_wallets(data_dir).ok()? {
        let p = side_path(&dir.join(format!("{name}{WALLET_EXTENSION}")), TCB_EXTENSION);
        if let Ok(t) = Tcb::open(&p) {
            if matches!(t.get_address_row(address), Ok(Some(_))) {
                return Some(name);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mnemonic_and_gap() {
        assert_eq!(normalize_mnemonic("  Abandon  ABOUT\nzoo "), "abandon about zoo");
        assert_eq!(check_gap_limit(200).unwrap(), 200);
        assert!(check_gap_limit(0).is_err() && check_gap_limit(1001).is_err());
        assert_eq!(sanitize_stem("a/b:c"), "a_b_c");
        assert_eq!(sanitize_stem("///"), "___");
        assert_eq!(sanitize_stem("  "), "Restored Wallet");
    }

    #[test]
    fn cut_short_rule() {
        let full = |n: usize, last: i64| json!({"receive": {"addresses": (0..n).map(|i| json!({"index": i, "active": i64::try_from(i).unwrap() == last})).collect::<Vec<_>>(), "last_active_index": last}});
        assert!(!scan_was_cut_short(&full(203, 2), 200));
        assert!(scan_was_cut_short(&full(150, 2), 200));
        assert!(scan_was_cut_short(&full(3, 2), 200));
        assert!(!scan_was_cut_short(&json!({"receive": {"addresses": []}}), 200));
    }
}
