// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A wallet is several files in `<data_dir>/wallets/`, all named after it: `.tcw` (the encrypted seed / keys), `.tcb` (public
//! bookkeeping), `.tcm` (TMSG messages), `.tch` (history), `.tcs` (saved hash-lock secrets), plus SQLite side files and
//! leftovers.
//!
//! Nothing is destructive until it has been proven safe: [`change_password`] writes the whole wallet into a NEW file under the new
//! password, proves that it holds exactly what the old one held (and no longer opens with the old password), keeps the old file until the
//! new one has been read back from its final place, and only then deletes it. [`rename_wallet`] renames every file; if one rename fails
//! those already done are undone. [`delete_wallet`] removes every file (the caller asks for the typed confirmation first, see
//! [`delete_confirmation_text`]). None of these may run on a wallet something else is using.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use super::imported::ImportError;
use super::manager::{validate_name, wallets_dir, TCB_EXTENSION, TCH_EXTENSION, TCM_EXTENSION, TCS_EXTENSION, WALLET_EXTENSION};
use super::tcs::TcsStore;
use super::tcw::{load_wallet, save_wallet, verify_password_strength, TcwError};

/// Rename / delete retries (Windows: an antivirus or indexer can hold a file briefly).
const ATTEMPTS: u32 = 6;
const RETRY_WAIT_MS: u64 = 250;

pub type WalletAdminError = ImportError;

fn amsg<T>(m: impl Into<String>) -> Result<T, WalletAdminError> {
    Err(ImportError::Message(m.into()))
}

/// What may follow `<name>` in the name of one of the wallet's files.
fn is_related_suffix(s: &str) -> bool {
    let simple = [".tcw", ".tcw.new", ".tcw.bak", ".tcw.tmp", ".tcb", ".tcb-wal", ".tcb-shm", ".tcm", ".tcm-wal", ".tcm-shm", ".tch", ".tch-wal", ".tch-shm", ".tcs", ".tcs.tmp"];
    if simple.contains(&s) {
        return true;
    }
    let Some(rest) = s.strip_prefix(".tcs.corrupt-") else { return false };
    let mut parts = rest.splitn(2, '-');
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    match (parts.next(), parts.next()) {
        (Some(a), None) => digits(a),
        (Some(a), Some(b)) => digits(a) && digits(b),
        _ => false,
    }
}

/// Every file of the wallet `name` that exists right now (main files, SQLite side files, leftovers).
///
/// # Errors
/// A file system error.
pub fn wallet_files(data_dir: &Path, name: &str) -> Result<Vec<PathBuf>, WalletAdminError> {
    let dir = wallets_dir(data_dir)?;
    let mut found: Vec<PathBuf> = Vec::new();
    for e in fs::read_dir(&dir).map_err(|e| ImportError::Message(e.to_string()))?.filter_map(Result::ok) {
        let fname = e.file_name().to_string_lossy().into_owned();
        if !e.path().is_file() || !fname.starts_with(name) {
            continue;
        }
        if is_related_suffix(&fname[name.len()..]) {
            found.push(e.path());
        }
    }
    found.sort();
    Ok(found)
}

fn stems_in_use(data_dir: &Path) -> Result<BTreeSet<String>, WalletAdminError> {
    let mut stems = BTreeSet::new();
    for e in fs::read_dir(wallets_dir(data_dir)?).map_err(|e| ImportError::Message(e.to_string()))?.filter_map(Result::ok) {
        let n = e.file_name().to_string_lossy().into_owned();
        for ext in [WALLET_EXTENSION, TCB_EXTENSION, TCM_EXTENSION, TCS_EXTENSION, TCH_EXTENSION] {
            if n.ends_with(ext) && e.path().is_file() {
                stems.insert(super::textutil::casefold(&n[..n.len() - ext.len()]));
            }
        }
    }
    Ok(stems)
}

/// What the user must type, exactly, to delete wallet `name`: `DELETE_<name>`.
#[must_use]
pub fn delete_confirmation_text(name: &str) -> String {
    format!("DELETE_{name}")
}

fn retry<T>(what: &str, mut action: impl FnMut() -> std::io::Result<T>) -> Result<T, WalletAdminError> {
    let mut last = None;
    for _ in 0..ATTEMPTS {
        match action() {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ImportError::Message("FileNotFound".to_owned())),
            Err(e) => {
                last = Some(e);
                sleep(Duration::from_millis(RETRY_WAIT_MS));
            }
        }
    }
    amsg(format!("{what} failed: {}", last.map_or_else(String::new, |e| e.to_string())))
}

fn unlink_quiet(p: &Path) {
    let _ = fs::remove_file(p);
}

/// Folds a SQLite file's `-wal` into the file itself, so the file stands alone (best effort).
fn checkpoint(path: &Path) {
    if !path.is_file() {
        return;
    }
    if let Ok(conn) = rusqlite::Connection::open(path) {
        let _ = conn.busy_timeout(Duration::from_secs(5));
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }
}

fn tcw_of(data_dir: &Path, name: &str) -> Result<PathBuf, WalletAdminError> {
    Ok(wallets_dir(data_dir)?.join(format!("{name}{WALLET_EXTENSION}")))
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Re-encrypts wallet `name` under `new_password`. In every failure case the wallet file is exactly as it was.
///
/// # Errors
/// [`ImportError::Tcw`] (`Auth`) if the old password is wrong, [`ImportError::Message`] for a weak new password or anything else.
pub fn change_password(data_dir: &Path, name: &str, old_password: &str, new_password: &str) -> Result<(), WalletAdminError> {
    let tcw = tcw_of(data_dir, name)?;
    if !tcw.is_file() {
        return amsg(format!("The wallet file of \"{name}\" was not found."));
    }
    if old_password.is_empty() {
        return Err(ImportError::Tcw(TcwError::Auth("Enter the wallet's current password.".to_owned())));
    }
    verify_password_strength(new_password).map_err(ImportError::Message)?;
    if new_password == old_password {
        return amsg("The new password is the same as the current one.");
    }
    let old = load_wallet(&tcw, old_password)?; // 1. decrypt the current file (Auth if wrong)
    let new_path = with_suffix(&tcw, ".new");
    let bak_path = with_suffix(&tcw, ".bak");
    let mut replaced = false;
    let result = (|| -> Result<(), WalletAdminError> {
        // 2. everything into a new file, under the new password
        unlink_quiet(&new_path);
        save_wallet(&new_path, &old, new_password)?;
        // 3. prove it: same content, opens with the new password, no longer opens with the old one
        if load_wallet(&new_path, new_password)? != old {
            return amsg("The new wallet file did not read back correctly; the wallet was not changed.");
        }
        match load_wallet(&new_path, old_password) {
            Err(TcwError::Auth(_)) => {}
            _ => return amsg("The new wallet file still opens with the old password; the wallet was not changed."),
        }
        // 4. keep the old file until the new one is proven in its final place, then swap
        fs::copy(&tcw, &bak_path).map_err(|e| ImportError::Message(e.to_string()))?;
        fs::rename(&new_path, &tcw).map_err(|e| ImportError::Message(e.to_string()))?;
        replaced = true;
        if load_wallet(&tcw, new_password)? != old {
            return amsg("The saved wallet file did not read back correctly; the previous file was put back.");
        }
        Ok(())
    })();
    if let Err(e) = result {
        if replaced && bak_path.exists() {
            let _ = fs::rename(&bak_path, &tcw);
        }
        unlink_quiet(&new_path);
        if !replaced {
            unlink_quiet(&bak_path);
        }
        return Err(e);
    }
    // 5. all proven: only now does the old file go
    unlink_quiet(&bak_path);
    Ok(())
}

/// Renames wallet `old_name` to `new_name`: its `.tcw`, `.tcb`, `.tcm`, `.tcs` and `.tch` (and any side files) all get the new name. Returns
/// the new name (surrounding spaces removed).
///
/// # Errors
/// [`WalletAdminError`] if the name is bad or taken, or a file could not be renamed (everything already renamed is put back first).
pub fn rename_wallet(data_dir: &Path, old_name: &str, new_name: &str) -> Result<String, WalletAdminError> {
    let new_name = validate_name(new_name)?;
    if new_name == old_name {
        return amsg("That is already the name of this wallet.");
    }
    if !tcw_of(data_dir, old_name)?.is_file() {
        return amsg(format!("The wallet file of \"{old_name}\" was not found."));
    }
    let case_only = super::textutil::casefold(&new_name) == super::textutil::casefold(old_name);
    if !case_only && stems_in_use(data_dir)?.contains(&super::textutil::casefold(&new_name)) {
        return amsg(format!("A wallet named \"{new_name}\" already exists."));
    }
    if !case_only && !wallet_files(data_dir, &new_name)?.is_empty() {
        return amsg(format!("Files named \"{new_name}\" already exist in the wallets folder."));
    }
    let dir = wallets_dir(data_dir)?;
    for ext in [TCB_EXTENSION, TCM_EXTENSION, TCH_EXTENSION] {
        checkpoint(&dir.join(format!("{old_name}{ext}"))); // SQLite files stand alone before they move
    }
    let store = TcsStore::new(dir.join(format!("{old_name}{TCS_EXTENSION}")));
    let mut done: Vec<(PathBuf, PathBuf)> = Vec::new();
    let sources = wallet_files(data_dir, old_name)?;
    let moved: Result<(), WalletAdminError> = store.with_lock(|| {
        for src in &sources {
            let fname = src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let dst = dir.join(format!("{new_name}{}", &fname[old_name.len()..]));
            if let Err(e) = retry(&format!("Renaming {fname}"), || fs::rename(src, &dst)) {
                for (s, d) in done.iter().rev() {
                    let _ = fs::rename(d, s);
                }
                return Err(e);
            }
            done.push((src.clone(), dst));
        }
        Ok(())
    });
    moved?;
    // make sure: the new files are there, the old ones are not (a case-only rename keeps the "same" file on a case-insensitive disk)
    let mut problems = done.iter().filter(|(_, d)| !d.is_file()).count();
    problems += done.iter().filter(|(s, d)| !(cfg!(windows) && s.to_string_lossy().to_lowercase() == d.to_string_lossy().to_lowercase()) && s != d && s.exists() && !case_only).count();
    if problems > 0 || !tcw_of(data_dir, &new_name)?.is_file() {
        for (s, d) in done.iter().rev() {
            let _ = fs::rename(d, s);
        }
        return amsg("The wallet could not be renamed completely; its files were put back.");
    }
    Ok(new_name)
}

/// Deletes every file of wallet `name`. Returns the names of the files removed. This cannot be undone; the GUI makes the user type
/// [`delete_confirmation_text`] first.
///
/// # Errors
/// [`WalletAdminError`] if some file could not be removed (the others are gone by then).
pub fn delete_wallet(data_dir: &Path, name: &str) -> Result<Vec<String>, WalletAdminError> {
    let dir = wallets_dir(data_dir)?;
    if !tcw_of(data_dir, name)?.is_file() && wallet_files(data_dir, name)?.is_empty() {
        return amsg(format!("The wallet \"{name}\" was not found."));
    }
    let store = TcsStore::new(dir.join(format!("{name}{TCS_EXTENSION}")));
    let files = wallet_files(data_dir, name)?;
    let (removed, failed) = store.with_lock(|| {
        let (mut removed, mut failed) = (Vec::new(), Vec::new());
        for p in &files {
            let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            match retry(&format!("Deleting {n}"), || fs::remove_file(p)) {
                Ok(()) => removed.push(n),
                Err(ImportError::Message(m)) if m == "FileNotFound" => removed.push(n),
                Err(e) => failed.push(e.to_string()),
            }
        }
        (removed, failed)
    });
    let left: Vec<String> = wallet_files(data_dir, name)?.iter().filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).collect();
    if !failed.is_empty() || !left.is_empty() {
        let list = if left.is_empty() { failed.join(", ") } else { left.join(", ") };
        return amsg(format!("Some files of the wallet could not be deleted: {list}. Close any program that is using them and try again."));
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn related_files() {
        for s in [".tcw", ".tcw.bak", ".tcb-wal", ".tch-shm", ".tcs", ".tcs.corrupt-1700000000", ".tcs.corrupt-1700000000-2"] {
            assert!(is_related_suffix(s), "{s}");
        }
        for s in [".tcw.old", ".tcs.corrupt-", ".tcs.corrupt-x", ".txt", "_1.tcw", ""] {
            assert!(!is_related_suffix(s), "{s}");
        }
        assert_eq!(delete_confirmation_text("1"), "DELETE_1");
    }
}
