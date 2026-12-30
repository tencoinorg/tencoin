// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! 1. [`restore_from_private_key`]: a NEW, non-HD wallet (`<name>.tcw` + `.tcb` + `.tcm` + `.tcs` + `.tch`) made from one key. It has
//!    no seed, no new addresses, and change returns to the address the coins came from.
//! 2. [`import_private_key`] (`importprivkey "<key>" "<type>" "<label>" "<compressed|uncompressed>"`): the key is added to the OPEN
//!    wallet. Saving is done so that the old file is given up only once the new one is proven good: the new `.tcw` is written beside the
//!    old one (`.new`) and read back; the old one is copied to `.bak`; the new one replaces it and is read back again from its final
//!    place; the `.tcb` gets the address; only then is `.bak` deleted. If anything fails before that the previous `.tcw` (and `.tcb`) are
//!    put back and the key is not in the wallet at all.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::hd_db::{wallet_utxos, UtxoSource};
use super::manager::{
    list_wallets, open_wallet, side_path, unique_path, validate_name, wallets_dir, ManagerError, TCB_EXTENSION, TCH_EXTENSION, TCM_EXTENSION, TCS_EXTENSION,
    WALLET_EXTENSION,
};
use super::payload::{from_serde, to_hex, to_serde};
use super::privkey::{self, KeyEntry, PrivateKeyError};
use super::tcb::Tcb;
use super::tcm::Tcm;
use super::tcs::ensure_tcs;
use super::tcw::{load_wallet, save_wallet, verify_password_strength, TcwError};
use crate::consensus::address::Network;
use crate::consensus::params::TENOS_PER_TEC;

/// Everything `import_private_key` / `restore_from_private_key` can fail with. The text is meant for the user.
#[derive(Debug)]
pub enum ImportError {
    Key(PrivateKeyError),
    /// `TCWAuthError` and the other `.tcw` errors.
    Tcw(TcwError),
    /// `KeyImportError` / `RestoreError`.
    Message(String),
    /// The user cancelled (`RestoreCancelled`).
    Cancelled,
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key(e) => write!(f, "{e}"),
            Self::Tcw(e) => write!(f, "{e}"),
            Self::Message(m) => f.write_str(m),
            Self::Cancelled => f.write_str("Cancelled."),
        }
    }
}

impl std::error::Error for ImportError {}

impl From<PrivateKeyError> for ImportError {
    fn from(e: PrivateKeyError) -> Self {
        Self::Key(e)
    }
}

impl From<TcwError> for ImportError {
    fn from(e: TcwError) -> Self {
        Self::Tcw(e)
    }
}

impl From<ManagerError> for ImportError {
    fn from(e: ManagerError) -> Self {
        match e {
            ManagerError::Tcw(t) => Self::Tcw(t),
            other => Self::Message(other.to_string()),
        }
    }
}

fn imsg<T>(m: impl Into<String>) -> Result<T, ImportError> {
    Err(ImportError::Message(m.into()))
}

fn dberr(e: impl std::fmt::Display) -> ImportError {
    ImportError::Message(e.to_string())
}

/// What `restore_from_private_key` returns (also what `restore_key_wallet_from_file` will return).
#[derive(Debug, Clone, PartialEq)]
pub struct KeyRestoreResult {
    pub name: String,
    pub tcw_path: PathBuf,
    pub tcb_path: PathBuf,
    pub wallet: Value,
    pub address: String,
    pub addr_type: String,
    pub key_format: String,
    pub utxo_count: usize,
    pub utxo_value: u64,
    pub scanned: bool,
    pub from_file: bool,
}

impl KeyRestoreResult {
    #[must_use]
    pub fn describe(&self) -> String {
        let headline = if self.from_file {
            format!("Wallet \"{}\" was restored from its file.", self.name)
        } else {
            format!("Wallet \"{}\" was created from the private key ({}).", self.name, self.key_format)
        };
        let address_line = if self.addr_type == "p2pk" {
            format!("Public key (pay-to-public-key, no address format): {}", self.address)
        } else {
            format!("Address: {}", self.address)
        };
        [
            headline,
            format!("Type: {}", privkey::type_name(&self.addr_type)),
            address_line,
            "This wallet is not an HD wallet: it has this one address only, and whatever is left over by a payment returns to the address it came from.".to_owned(),
            format!("UTXOs found: {} totalling {:.8} TEC.", self.utxo_count, self.utxo_value as f64 / TENOS_PER_TEC as f64),
            "A private key has no recovery phrase: keep the key (or a backup of the wallet file) safe.".to_owned(),
        ]
        .join("\n")
    }
}

/// What `import_private_key` returns.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportKeyResult {
    pub address: String,
    pub addr_type: String,
    pub label: String,
    pub key_format: String,
    /// The updated, decrypted payload (replaces the GUI's current wallet).
    pub wallet: Value,
    pub utxo_count: usize,
    pub utxo_value: u64,
    pub compressed: bool,
    pub public_key: String,
}

impl ImportKeyResult {
    /// The reply of the `importprivkey` console command.
    #[must_use]
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "success": true,
            "address": self.address,
            "type": self.addr_type,
            "label": self.label,
            "key_format": self.key_format,
            "compressed": self.compressed,
            "public_key": self.public_key,
            "utxos": self.utxo_count,
            "balance": self.utxo_value as f64 / TENOS_PER_TEC as f64,
            "saved_in": self.wallet.get("_path").cloned().unwrap_or(Value::Null),
        })
    }
}

fn remove_sqlite_files(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        let _ = fs::remove_file(PathBuf::from(s));
    }
}

fn unlink_quiet(path: &Path) {
    let _ = fs::remove_file(path);
}

fn find_wallet_with_address(data_dir: &Path, address: &str) -> Option<String> {
    let dir = wallets_dir(data_dir).ok()?;
    for name in list_wallets(data_dir).ok()? {
        let tcb_path = side_path(&dir.join(format!("{name}{WALLET_EXTENSION}")), TCB_EXTENSION);
        if !tcb_path.exists() {
            continue;
        }
        if let Ok(tcb) = Tcb::open(&tcb_path) {
            if matches!(tcb.get_address_row(address), Ok(Some(_))) {
                return Some(name);
            }
        }
    }
    None
}

fn holds_key(payload: &Value, address: &str, key_hex: &str) -> bool {
    privkey::imported_keys_of(&from_serde(payload)).iter().any(|e| e.address == address && e.private_key_hex == key_hex)
}

/// Everything that was in the old payload is still there, unchanged (the new key is extra).
fn same_secrets(old: &Value, new: &Value) -> bool {
    if let Some(o) = old.as_object() {
        for (field, value) in o {
            if field != "imported_keys" && new.get(field) != Some(value) {
                return false;
            }
        }
    }
    let new_keys = privkey::imported_keys_of(&from_serde(new));
    privkey::imported_keys_of(&from_serde(old)).iter().all(|e| new_keys.iter().any(|n| n == e))
}

fn utxo_stats(tcb: &Tcb, src: Option<&dyn UtxoSource>, only_address: Option<&str>) -> Result<(usize, u64), ImportError> {
    let Some(src) = src else { return Ok((0, 0)) };
    let utxos = wallet_utxos(tcb, src).map_err(dberr)?;
    let mine: Vec<_> = utxos.iter().filter(|u| only_address.map_or(true, |a| u.wallet_address.as_ref().is_some_and(|r| r.address == a))).collect();
    Ok((mine.len(), mine.iter().map(|u| u.prev.value).sum()))
}

/// Creates a new non-HD wallet from one private key. `password` is the (new) password the wallet file is encrypted with. On any
/// failure nothing is left in the wallets folder.
///
/// # Errors
/// [`ImportError`] with a message ready to show.
#[allow(clippy::too_many_arguments)]
pub fn restore_from_private_key(
    data_dir: &Path,
    net: &Network,
    name: &str,
    password: &str,
    key_text: &str,
    addr_type: &str,
    src: Option<&dyn UtxoSource>,
    progress: Option<&dyn Fn(&str)>,
    cancel: Option<&dyn Fn() -> bool>,
    compressed: Option<bool>,
) -> Result<KeyRestoreResult, ImportError> {
    let say = |t: &str| {
        if let Some(p) = progress {
            p(t);
        }
    };
    let check_cancel = || -> Result<(), ImportError> {
        if cancel.is_some_and(|c| c()) {
            Err(ImportError::Cancelled)
        } else {
            Ok(())
        }
    };
    let name = validate_name(name)?;
    verify_password_strength(password).map_err(ImportError::Message)?;
    let parsed = privkey::apply_compression(privkey::parse_private_key(key_text)?, compressed)?;
    let addr_type = privkey::normalize_import_type(Some(addr_type))?;
    let (address, _script, pubkey) = privkey::derive_address(&parsed, addr_type, net)?;

    if let Some(existing) = find_wallet_with_address(data_dir, &address) {
        return imsg(format!(
            "This key's address is already in your wallets folder, as \"{existing}\". Open it with File > Wallet > Open Wallet instead of restoring it again."
        ));
    }
    check_cancel()?;
    let dir = wallets_dir(data_dir)?;
    let tcw_path = unique_path(&dir, &name);
    let (tcb_path, tcm_path, tcs_path, tch_path) = (
        side_path(&tcw_path, TCB_EXTENSION),
        side_path(&tcw_path, TCM_EXTENSION),
        side_path(&tcw_path, TCS_EXTENSION),
        side_path(&tcw_path, TCH_EXTENSION),
    );
    let stem = tcw_path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    // The wallet's label: the name the user gave it (it is also what shows in Recent requests).
    let entry = privkey::make_key_entry(&parsed, addr_type, &address, &stem);
    let payload = to_serde(&privkey::build_imported_payload(&entry, &to_hex(&pubkey)));
    let mut tcw_written = false;

    let built = (|| -> Result<(Value, usize, u64), ImportError> {
        say("Creating the wallet files ...");
        let (count, value) = {
            let tcb = Tcb::create(&tcb_path).map_err(dberr)?;
            privkey::add_imported_address(&tcb, &entry, net)?;
            say("Looking up the coins of this address ...");
            utxo_stats(&tcb, src, None)?
        };
        drop(Tcm::create(&tcm_path).map_err(dberr)?);
        ensure_tcs(&tcs_path).map_err(dberr)?;
        check_cancel()?;
        say("Saving the wallet file ...");
        save_wallet(&tcw_path, &payload, password)?; // LAST: the wallet exists once its .tcw does
        tcw_written = true;
        let wallet = open_wallet(data_dir, &stem, password)?; // reads it back with the password
        if !holds_key(&wallet, &address, &to_hex(&parsed.key)) {
            return imsg("The wallet file was written but the key could not be read back from it.");
        }
        Ok((wallet, count, value))
    })();
    match built {
        Ok((wallet, utxo_count, utxo_value)) => Ok(KeyRestoreResult {
            name: stem,
            tcw_path,
            tcb_path,
            wallet,
            address,
            addr_type: addr_type.to_owned(),
            key_format: parsed.description(),
            utxo_count,
            utxo_value,
            scanned: false,
            from_file: false,
        }),
        Err(e) => {
            remove_sqlite_files(&tcb_path);
            remove_sqlite_files(&tcm_path);
            remove_sqlite_files(&tch_path);
            unlink_quiet(&tcs_path);
            if tcw_written {
                unlink_quiet(&tcw_path);
            }
            Err(e)
        }
    }
}

/// Adds a private key (WIF or hex) to the wallet `wallet_name` and saves it in its `.tcw`, as the module note describes. `password` is
/// the wallet's password. `compressed` is the public-key form for a hex key; a WIF key carries its own and a different request for it is
/// refused. `before_replace` is a test hook that runs after the new file has been verified and before it takes the old one's place.
///
/// # Errors
/// [`ImportError::Key`] (bad key / type), [`ImportError::Tcw`] (wrong password) or [`ImportError::Message`].
#[allow(clippy::too_many_arguments)]
pub fn import_private_key(
    data_dir: &Path,
    net: &Network,
    wallet_name: &str,
    password: &str,
    key_text: &str,
    addr_type: Option<&str>,
    label: &str,
    src: Option<&dyn UtxoSource>,
    before_replace: Option<&dyn Fn()>,
    compressed: Option<bool>,
) -> Result<ImportKeyResult, ImportError> {
    let parsed = privkey::apply_compression(privkey::parse_private_key(key_text)?, compressed)?;
    let addr_type = privkey::normalize_import_type(addr_type)?;
    let (address, _script, pubkey) = privkey::derive_address(&parsed, addr_type, net)?;
    let label = label.trim().to_owned();
    let key_hex = to_hex(&parsed.key);

    let tcw_path = wallets_dir(data_dir)?.join(format!("{wallet_name}{WALLET_EXTENSION}"));
    if !tcw_path.is_file() {
        return imsg(format!("The wallet file of \"{wallet_name}\" was not found."));
    }
    let tcb_path = side_path(&tcw_path, TCB_EXTENSION);

    let old = load_wallet(&tcw_path, password)?; // TCWAuthError on a wrong password
    if old.get("is_watch_only").is_some_and(|v| v.as_bool().unwrap_or(false)) {
        return imsg("This is a watch-only wallet: it cannot hold private keys.");
    }
    // The address must be new to this wallet (imported before, or already one of its HD addresses).
    let old_keys = privkey::imported_keys_of(&from_serde(&old));
    if old_keys.iter().any(|e| e.address == address) {
        return imsg(format!("This key is already in the wallet (address {address})."));
    }
    if tcb_path.exists() {
        let tcb = Tcb::open(&tcb_path).map_err(dberr)?;
        if let Some(row) = tcb.get_address_row(&address).map_err(dberr)? {
            let lab = if row.label.is_empty() { String::new() } else { format!(" (label \"{}\")", row.label) };
            return imsg(format!("The address {address} already belongs to this wallet{lab}, so there is nothing to import."));
        }
    }

    let entry: KeyEntry = privkey::make_key_entry(&parsed, addr_type, &address, &label);
    let mut new = old.clone();
    let mut keys: Vec<Value> = old_keys.iter().map(|e| to_serde(&e.to_json())).collect();
    keys.push(to_serde(&entry.to_json()));
    if let Some(m) = new.as_object_mut() {
        m.insert("imported_keys".into(), Value::Array(keys));
    }

    let mut new_os = tcw_path.as_os_str().to_owned();
    new_os.push(".new");
    let new_path = PathBuf::from(new_os);
    let mut bak_os = tcw_path.as_os_str().to_owned();
    bak_os.push(".bak");
    let bak_path = PathBuf::from(bak_os);
    let mut replaced = false;
    let mut tcb_added = false;

    let done = (|| -> Result<(Value, usize, u64), ImportError> {
        // 1. write the new version beside the old one and prove it can be read back
        unlink_quiet(&new_path);
        save_wallet(&new_path, &new, password)?;
        let check = load_wallet(&new_path, password)?;
        if !(holds_key(&check, &address, &key_hex) && same_secrets(&old, &check)) {
            return imsg("The new wallet file did not read back correctly; the wallet was not changed.");
        }
        if let Some(hook) = before_replace {
            hook();
        }
        // 2. keep the previous version until the new one is proven in its final place
        fs::copy(&tcw_path, &bak_path).map_err(dberr)?;
        // 3. swap, then read it back from where it now is
        fs::rename(&new_path, &tcw_path).map_err(dberr)?;
        replaced = true;
        let final_payload = load_wallet(&tcw_path, password)?;
        if !(holds_key(&final_payload, &address, &key_hex) && same_secrets(&old, &final_payload)) {
            return imsg("The saved wallet file did not read back correctly; the previous version was put back.");
        }
        // 4. the address (+ label) into the .tcb
        let tcb = if tcb_path.exists() { Tcb::open(&tcb_path) } else { Tcb::create(&tcb_path) }.map_err(dberr)?;
        tcb_added = privkey::add_imported_address(&tcb, &entry, net)?;
        let (count, value) = utxo_stats(&tcb, src, Some(&address))?;
        Ok((final_payload, count, value))
    })();

    let (final_payload, utxo_count, utxo_value) = match done {
        Ok(v) => v,
        Err(e) => {
            // Put everything back as it was: the key is then not in the wallet at all.
            if replaced && bak_path.exists() {
                let _ = fs::rename(&bak_path, &tcw_path);
            }
            if tcb_added {
                if let Ok(tcb) = Tcb::open(&tcb_path) {
                    let _ = tcb.remove_address(&address);
                    let _ = tcb.delete_requests_for_address(&address);
                }
            }
            unlink_quiet(&new_path);
            return Err(e);
        }
    };
    // 5. all proven: now (and only now) the previous version goes
    unlink_quiet(&bak_path);

    let mut wallet = final_payload;
    if let Some(m) = wallet.as_object_mut() {
        let s = |p: &Path| Value::String(p.to_string_lossy().into_owned());
        m.insert("_path".into(), s(&tcw_path));
        m.insert("_name".into(), Value::String(wallet_name.to_owned()));
        m.insert("_tcb_path".into(), s(&tcb_path));
        m.insert("_tcm_path".into(), s(&side_path(&tcw_path, TCM_EXTENSION)));
        m.insert("_tcs_path".into(), s(&side_path(&tcw_path, TCS_EXTENSION)));
        m.insert("_tch_path".into(), s(&side_path(&tcw_path, TCH_EXTENSION)));
    }
    Ok(ImportKeyResult {
        address,
        addr_type: addr_type.to_owned(),
        label,
        key_format: parsed.description(),
        wallet,
        utxo_count,
        utxo_value,
        compressed: parsed.compressed,
        public_key: to_hex(&pubkey),
    })
}
