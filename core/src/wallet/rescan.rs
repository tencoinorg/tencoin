// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The account xpubs come from the `.tcb` itself, so the wallet does not have to be unlocked.
//!
//! For p2pkh, then p2sh, then p2wpkh the node's `scanhdaccount` runs (gap limit 200, doubled while a scan was cut short, up to
//! [`MAX_GAP_LIMIT`]). Every address the node reports `active` is MERGED into the `.tcb`: one that is already there is left exactly as it
//! is (label and payment requests stay) and only flagged used; a new one is added under its real index, flagged used, without a label.
//! Nothing is ever deleted or overwritten. All answers are collected first and merged in ONE short transaction at the end, so a cancel or
//! an error before that point changes nothing.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use super::hd_db::{wallet_utxos, UtxoSource};
use super::hd_wallet::{self, CHAIN_EXTERNAL, CHAIN_INTERNAL};
use super::imported::ImportError;
use super::restore::{check_cancel, check_gap_limit, say, scan_type, type_name, CancelFn, ProgressFn, ScanFn, MAX_GAP_LIMIT, RESTORE_GAP_LIMIT, SCAN_ORDER};
use super::tcb::Tcb;
use crate::consensus::address::Network;
use crate::consensus::params::TENOS_PER_TEC;

pub type RescanError = ImportError;

fn rmsg<T>(m: impl Into<String>) -> Result<T, RescanError> {
    Err(ImportError::Message(m.into()))
}

fn dberr(e: impl std::fmt::Display) -> RescanError {
    ImportError::Message(e.to_string())
}

/// What a rescan found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescanResult {
    pub gap_limit: u32,
    /// `{type: (receive_new, change_new, marked_used)}`.
    pub per_type: BTreeMap<String, (usize, usize, usize)>,
    pub new_addresses: usize,
    pub marked_used: usize,
    pub utxo_count: usize,
    /// Teno, over every UTXO of the wallet after the rescan.
    pub utxo_value: u64,
    /// UTXOs the wallet could not see before the rescan.
    pub new_utxo_count: usize,
    pub new_utxo_value: u64,
}

impl RescanResult {
    #[must_use]
    pub fn describe(&self) -> String {
        let mut lines = vec![format!("Rescan finished (gap limit {}).", self.gap_limit)];
        if self.new_addresses > 0 {
            lines.push(format!("{} new address(es) found on the blockchain and added to the wallet:", self.new_addresses));
        } else {
            lines.push("No new addresses were found: the wallet already knew every address that was used.".to_owned());
        }
        for t in SCAN_ORDER {
            if let Some((r, c, _)) = self.per_type.get(t) {
                if *r > 0 || *c > 0 {
                    lines.push(format!("  {}: {r} receive, {c} change", type_name(t)));
                }
            }
        }
        if self.marked_used > 0 {
            lines.push(format!("{} known address(es) were flagged as used.", self.marked_used));
        }
        let tec = |v: u64| v as f64 / TENOS_PER_TEC as f64;
        lines.push(format!("UTXOs: {} totalling {:.8} TEC ({} new, {:.8} TEC).", self.utxo_count, tec(self.utxo_value), self.new_utxo_count, tec(self.new_utxo_value)));
        lines.join("\n")
    }
}

/// Merges the ACTIVE addresses of one `scanhdaccount` `receive` / `change` result into the `.tcb` (no commit). Each address is derived
/// again from the stored xpub and must equal the one the node reported. Returns `(new, marked_used)`.
///
/// # Errors
/// [`RescanError`] when the node's answer does not match this wallet's keys.
pub fn merge_active_addresses(tcb: &Tcb, addr_type: &str, chain: i64, result: &Value, net: &Network) -> Result<(usize, usize), RescanError> {
    let (mut new, mut marked) = (0, 0);
    let key = hd_wallet::chain_key(tcb, addr_type, chain).map_err(dberr)?;
    for entry in result.get("addresses").and_then(Value::as_array).into_iter().flatten() {
        if !entry.get("active").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let idx = entry.get("index").and_then(Value::as_i64).unwrap_or(0);
        let (address, script) = hd_wallet::address_at(&key, addr_type, idx, net).map_err(dberr)?;
        if entry.get("address").and_then(Value::as_str) != Some(address.as_str()) {
            return rmsg(format!("The node's scan answer does not match the keys of this wallet ({addr_type}, chain {chain}, index {idx}). Nothing was changed."));
        }
        if let Some(existing) = tcb.get_address_row(&address).map_err(dberr)? {
            if !existing.used {
                tcb.mark_address_used(&address).map_err(dberr)?;
                marked += 1;
            }
            continue; // label, requests, everything else stays as it is
        }
        tcb.add_address(addr_type, chain, idx, &address, &super::payload::to_hex(&script), "", true).map_err(dberr)?;
        new += 1;
    }
    Ok((new, marked))
}

/// Rescans the wallet whose `.tcb` is at `tcb_path` and merges what the blockchain shows into it. The `.tcb` is opened here (not passed
/// in) so this can run in a worker thread. In every error case, and on cancel, the `.tcb` is unchanged.
///
/// # Errors
/// [`RescanError`] / [`ImportError::Cancelled`].
pub fn rescan_wallet(tcb_path: &Path, net: &Network, scan_fn: Option<ScanFn<'_>>, src: &dyn UtxoSource, gap_limit: i64, progress: ProgressFn<'_>, cancel: CancelFn<'_>) -> Result<RescanResult, RescanError> {
    let gap_limit = check_gap_limit(gap_limit.max(0).min(i64::from(MAX_GAP_LIMIT) + 1))?;
    let Some(scan_fn) = scan_fn else { return rmsg("The node is not running, so the wallet cannot be scanned.") };

    let (xpubs, before): (Vec<(String, String, i64)>, BTreeMap<(String, u32), u64>) = {
        let tcb = Tcb::open(tcb_path).map_err(dberr)?;
        let xpubs = tcb.get_account_xpub_rows().map_err(dberr)?;
        let before = wallet_utxos(&tcb, src).map_err(dberr)?.into_iter().map(|u| ((u.prev.txid_hex(), u.prev.vout), u.prev.value)).collect();
        (xpubs, before)
    };
    if !SCAN_ORDER.iter().any(|t| xpubs.iter().any(|(ty, _, _)| ty == t)) {
        return rmsg("This wallet has no HD tree to scan: it was made from private key(s), and the coins of their addresses are read straight from the blockchain data, so a rescan is not needed.");
    }
    let mut answers: Vec<(&str, Value)> = Vec::new();
    let mut gap_used = gap_limit;
    for t in SCAN_ORDER {
        let Some((_, xpub, account)) = xpubs.iter().find(|(ty, _, _)| ty == t) else { continue };
        let (result, gap) = scan_type(scan_fn, xpub, t, u32::try_from(*account).unwrap_or(0), gap_limit, progress, cancel)?;
        gap_used = gap_used.max(gap);
        answers.push((t, result));
    }
    check_cancel(cancel)?;

    say(progress, "Adding the addresses that were found ...");
    let mut out = RescanResult { gap_limit: gap_used, per_type: BTreeMap::new(), new_addresses: 0, marked_used: 0, utxo_count: 0, utxo_value: 0, new_utxo_count: 0, new_utxo_value: 0 };
    let tcb = Tcb::open(tcb_path).map_err(dberr)?;
    tcb.begin().map_err(dberr)?;
    let merged = (|| -> Result<(), RescanError> {
        for (t, result) in &answers {
            let (rn, rm) = merge_active_addresses(&tcb, t, CHAIN_EXTERNAL, result.get("receive").unwrap_or(&Value::Null), net)?;
            let (cn, cm) = merge_active_addresses(&tcb, t, CHAIN_INTERNAL, result.get("change").unwrap_or(&Value::Null), net)?;
            out.per_type.insert((*t).to_owned(), (rn, cn, rm + cm));
            out.new_addresses += rn + cn;
            out.marked_used += rm + cm;
        }
        check_cancel(cancel)?;
        Ok(())
    })();
    match merged {
        Ok(()) => tcb.commit().map_err(dberr)?,
        Err(e) => {
            let _ = tcb.rollback();
            return Err(e);
        }
    }
    say(progress, "Fetching the wallet's UTXOs ...");
    let after: BTreeMap<(String, u32), u64> = wallet_utxos(&tcb, src).map_err(dberr)?.into_iter().map(|u| ((u.prev.txid_hex(), u.prev.vout), u.prev.value)).collect();
    out.utxo_count = after.len();
    out.utxo_value = after.values().sum();
    let fresh: Vec<u64> = after.iter().filter(|(k, _)| !before.contains_key(*k)).map(|(_, v)| *v).collect();
    out.new_utxo_count = fresh.len();
    out.new_utxo_value = fresh.iter().sum();
    let _ = RESTORE_GAP_LIMIT;
    Ok(out)
}
