// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{json, Value};

use super::bip39::{generate_mnemonic, mnemonic_to_seed};
use super::hd_wallet::{ensure_account_xpubs, peek_address, CHAIN_EXTERNAL};
use super::schemas::{TCH_SCHEMA, TCM_SCHEMA};
use super::tcb::Tcb;
use super::tcw::{load_wallet, save_wallet, verify_password_strength, TcwError};
use crate::consensus::address::Network;

/// `WALLET_EXTENSION`.
pub const WALLET_EXTENSION: &str = ".tcw";
/// `TCB_EXTENSION`.
pub const TCB_EXTENSION: &str = ".tcb";
/// `TCM_EXTENSION`.
pub const TCM_EXTENSION: &str = ".tcm";
/// `TCS_EXTENSION`.
pub const TCS_EXTENSION: &str = ".tcs";
/// `TCH_EXTENSION`.
pub const TCH_EXTENSION: &str = ".tch";
/// `DERIVATION_PATH` stored in the payload.
pub const DERIVATION_PATH: &str = "m/84'/5353'/0'/0/0";
/// `MNEMONIC_STRENGTH_BITS`: a 24 word mnemonic.
pub const MNEMONIC_STRENGTH_BITS: usize = 256;

/// `WalletManagerError`, plus the errors under it.
#[derive(Debug)]
pub enum ManagerError {
    Message(String),
    /// The `.tcw` container.
    Tcw(TcwError),
    /// A SQLite error.
    Db(String),
    /// A file system error.
    Io(std::io::Error),
}

impl std::fmt::Display for ManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Message(m) | Self::Db(m) => f.write_str(m),
            Self::Tcw(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ManagerError {}

impl From<std::io::Error> for ManagerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<TcwError> for ManagerError {
    fn from(e: TcwError) -> Self {
        Self::Tcw(e)
    }
}

impl From<rusqlite::Error> for ManagerError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e.to_string())
    }
}

fn msg<T>(m: impl Into<String>) -> Result<T, ManagerError> {
    Err(ManagerError::Message(m.into()))
}

/// `wallets_dir`: `<data_dir>/wallets`, created when missing.
///
/// # Errors
/// A file system error.
pub fn wallets_dir(data_dir: &Path) -> Result<PathBuf, ManagerError> {
    let d = data_dir.join("wallets");
    fs::create_dir_all(&d)?;
    Ok(d)
}

/// `list_wallets`: the names (without `.tcw`), sorted A to Z.
///
/// # Errors
/// A file system error.
pub fn list_wallets(data_dir: &Path) -> Result<Vec<String>, ManagerError> {
    let mut names: Vec<String> = fs::read_dir(wallets_dir(data_dir)?)?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let p = e.path();
            (p.extension().and_then(|x| x.to_str()) == Some("tcw")).then(|| p.file_stem().map(|s| s.to_string_lossy().into_owned())).flatten()
        })
        .collect();
    names.sort();
    Ok(names)
}

/// # Errors
/// An empty name or one with a character outside letters, digits, space, `-`, `_` and `.`.
pub fn validate_name(name: &str) -> Result<String, ManagerError> {
    let name = name.trim();
    if name.is_empty() {
        return msg("Wallet name cannot be empty");
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-')) {
        return msg("Wallet name can only contain letters, numbers, spaces, '-', '_' and '.'");
    }
    Ok(name.to_owned())
}

fn free(dir: &Path, stem: &str) -> bool {
    [WALLET_EXTENSION, TCB_EXTENSION, TCM_EXTENSION, TCS_EXTENSION, TCH_EXTENSION].iter().all(|e| !dir.join(format!("{stem}{e}")).exists())
}

#[must_use]
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    if free(dir, name) {
        return dir.join(format!("{name}{WALLET_EXTENSION}"));
    }
    let mut n = 1;
    while !free(dir, &format!("{name}_{n}")) {
        n += 1;
    }
    dir.join(format!("{name}_{n}{WALLET_EXTENSION}"))
}

/// The path of a wallet's side file.
#[must_use]
pub fn side_path(tcw: &Path, ext: &str) -> PathBuf {
    tcw.with_extension(ext.trim_start_matches('.'))
}

fn remove_sqlite_files(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        let _ = fs::remove_file(PathBuf::from(s));
    }
}

fn open_sqlite(path: &Path, schema: &str) -> Result<Connection, ManagerError> {
    let c = Connection::open(path)?;
    let _mode: String = c.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    c.execute_batch(schema)?;
    Ok(c)
}

/// `ensure_tcs`: an empty `.tcs` when there is none (an existing file is never touched).
///
/// # Errors
/// A file system error.
pub fn ensure_tcs(path: &Path) -> Result<(), ManagerError> {
    if path.exists() {
        return Ok(());
    }
    let doc = serde_json::to_string_pretty(&json!({"format": "TCS", "version": 1, "entries": []})).map_err(|e| ManagerError::Db(e.to_string()))?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, doc.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// `build_hd_payload`: the secret payload stored (encrypted) in the `.tcw`.
#[must_use]
pub fn build_hd_payload(mnemonic: &str, seed: &[u8], first_address: &str) -> Value {
    json!({
        "format": "TCW", "version": 1, "wallet_type": "hd", "mnemonic": mnemonic,
        "seed_hex": seed.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "imported_xprv": null, "raw_private_key_hex": null, "imported_xpub": null,
        "address": first_address, "public_key": "", "derivation_path": DERIVATION_PATH,
        "account_index": 0, "change_index": 0, "address_index": 0, "is_watch_only": false
    })
}

/// What `create_wallet` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedWallet {
    /// The `.tcw` path.
    pub path: PathBuf,
    /// The wallet name (file stem).
    pub name: String,
    /// The 24 word mnemonic: show it to the user once.
    pub mnemonic: String,
    /// The seed in hex.
    pub seed_hex: String,
}

/// `create_wallet`: a fresh 24 word mnemonic, the five files, and no address reserved yet.
///
/// # Errors
/// A bad name, a password under eight characters, or a file system or database error (nothing is left behind).
pub fn create_wallet(data_dir: &Path, name: &str, password: &str, net: &Network) -> Result<CreatedWallet, ManagerError> {
    let name = validate_name(name)?;
    verify_password_strength(password).map_err(ManagerError::Message)?;
    let mnemonic = generate_mnemonic(MNEMONIC_STRENGTH_BITS).map_err(|e| ManagerError::Message(format!("{e:?}")))?;
    let seed = mnemonic_to_seed(&mnemonic, "");
    create_wallet_from(data_dir, &name, password, &mnemonic, &seed, net)
}

/// The part of creating a wallet that does not depend on where the mnemonic came from (also used by a restore).
///
/// # Errors
/// As [`create_wallet`].
pub fn create_wallet_from(data_dir: &Path, name: &str, password: &str, mnemonic: &str, seed: &[u8], net: &Network) -> Result<CreatedWallet, ManagerError> {
    let dir = wallets_dir(data_dir)?;
    let path = unique_path(&dir, name);
    let tcb_path = side_path(&path, TCB_EXTENSION);
    let first = {
        let tcb = Tcb::create(&tcb_path).map_err(ManagerError::from)?;
        let r = ensure_account_xpubs(&tcb, seed, 0).and_then(|_| peek_address(&tcb, "p2wpkh", CHAIN_EXTERNAL, 0, net));
        match r {
            Ok((a, _)) => a,
            Err(e) => {
                drop(tcb);
                remove_sqlite_files(&tcb_path);
                return msg(e);
            }
        }
    };
    let tcm_path = side_path(&path, TCM_EXTENSION);
    let tcs_path = side_path(&path, TCS_EXTENSION);
    let tch_path = side_path(&path, TCH_EXTENSION);
    let payload = build_hd_payload(mnemonic, seed, &first);
    let made = (|| -> Result<(), ManagerError> {
        drop(open_sqlite(&tcm_path, TCM_SCHEMA)?);
        ensure_tcs(&tcs_path)?;
        drop(open_sqlite(&tch_path, TCH_SCHEMA)?);
        save_wallet(&path, &payload, password)?;
        Ok(())
    })();
    if let Err(e) = made {
        remove_sqlite_files(&tcb_path);
        remove_sqlite_files(&tcm_path);
        remove_sqlite_files(&tch_path);
        let _ = fs::remove_file(&tcs_path);
        return Err(e);
    }
    Ok(CreatedWallet { name: path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), path, mnemonic: mnemonic.to_owned(), seed_hex: seed.iter().map(|b| format!("{b:02x}")).collect() })
}

/// # Errors
/// A missing wallet, a wrong password, a damaged file.
pub fn open_wallet(data_dir: &Path, name: &str, password: &str) -> Result<Value, ManagerError> {
    let path = wallets_dir(data_dir)?.join(format!("{name}{WALLET_EXTENSION}"));
    if !path.exists() {
        return msg(format!("Wallet '{name}' not found"));
    }
    let mut payload = load_wallet(&path, password)?;
    let tcb_path = side_path(&path, TCB_EXTENSION);
    let tcb = if tcb_path.exists() { Tcb::open(&tcb_path)? } else { Tcb::create(&tcb_path)? };
    if let Some(seed_hex) = payload.get("seed_hex").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let seed = (0..seed_hex.len()).step_by(2).map(|i| u8::from_str_radix(&seed_hex[i..i + 2], 16)).collect::<Result<Vec<u8>, _>>().map_err(|e| ManagerError::Message(format!("seed_hex: {e}")))?;
        ensure_account_xpubs(&tcb, &seed, 0).map_err(ManagerError::Message)?;
    }
    if payload.get("imported_keys").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) {
        super::privkey::ensure_imported_addresses(&tcb, &super::payload::from_serde(&payload), &Network::MAINNET).map_err(|e| ManagerError::Message(e.to_string()))?;
    }
    drop(tcb);
    let tcm_path = side_path(&path, TCM_EXTENSION);
    let tcs_path = side_path(&path, TCS_EXTENSION);
    let tch_path = side_path(&path, TCH_EXTENSION);
    drop(open_sqlite(&tcm_path, TCM_SCHEMA)?);
    ensure_tcs(&tcs_path)?;
    drop(open_sqlite(&tch_path, TCH_SCHEMA)?);
    if let Value::Object(m) = &mut payload {
        m.insert("_path".into(), json!(path.to_string_lossy()));
        m.insert("_name".into(), json!(name));
        m.insert("_tcb_path".into(), json!(tcb_path.to_string_lossy()));
        m.insert("_tcm_path".into(), json!(tcm_path.to_string_lossy()));
        m.insert("_tcs_path".into(), json!(tcs_path.to_string_lossy()));
        m.insert("_tch_path".into(), json!(tch_path.to_string_lossy()));
    }
    Ok(payload)
}
