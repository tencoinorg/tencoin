// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Every UTXO of the open wallet becomes one [`UtxoRow`]. "Available" / "Locked" are exactly the Available / Locked of the
//! Overview balances.

use super::hd_db::WalletUtxo;
use super::hashlock::check_secret_for_utxo;
use super::locks::{c4_open_path, c4_wallet_path, c5_open_zone, c5_wallet_path, has_usable_preimage, has_valid_expiry_part, has_valid_full_part, is_timelocked, utxo_kind, Role, Zone, KIND_FULL, KIND_HASHLOCK, KIND_HASHLOCK_EXPIRY, KIND_NORMAL, KIND_TIMELOCK, KIND_TIMELOCK_HASHLOCK, KIND_UNKNOWN, PATH_REDEEM, PATH_REFUND};
use super::payload::to_hex;
use super::tcb::Tcb;
use super::timelock::{format_remaining, format_utc, has_valid_time_part, is_matured_timelock};
use crate::consensus::params::{COINBASE_MATURITY, TENOS_PER_TEC, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP};
use crate::rpc::script_decode::extract_address_from_script;

pub const STATUS_AVAILABLE: &str = "available";
pub const STATUS_LOCKED: &str = "locked";
pub const STATUS_IMMATURE: &str = "immature";

#[must_use]
pub fn kind_label(kind: &str) -> &'static str {
    match kind {
        KIND_NORMAL => "Normal",
        KIND_TIMELOCK => "Time lock",
        KIND_HASHLOCK => "Hash lock",
        KIND_TIMELOCK_HASHLOCK => "Dual Lock",
        KIND_HASHLOCK_EXPIRY => "Refund Lock",
        KIND_FULL => "Full Lock",
        _ => "Unknown conditional",
    }
}

/// One row of the UTXOs dialog.
#[derive(Debug, Clone, PartialEq)]
pub struct UtxoRow {
    pub txid: String,
    pub vout: u32,
    /// Teno.
    pub value: u64,
    pub kind: &'static str,
    pub kind_label: &'static str,
    pub status: &'static str,
    pub status_text: String,
    /// Lock details: the height / date, or the secret hash.
    pub detail: String,
    pub address: String,
    pub confirmations: u64,
    /// A hash lock without a saved secret: show the Spend button.
    pub needs_secret: bool,
    pub utxo: WalletUtxo,
}

impl UtxoRow {
    #[must_use]
    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }

    #[must_use]
    pub fn amount_text(&self) -> String {
        format!("{:.8}", self.value as f64 / TENOS_PER_TEC as f64)
    }
}

fn plural(n: i64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn timelock_detail(u: &WalletUtxo) -> String {
    match (u.prev.lock_time, u.prev.time_mode) {
        (Some(l), Some(TIMELOCK_MODE_HEIGHT)) => format!("unlock at block height {l}"),
        (Some(l), Some(TIMELOCK_MODE_TIMESTAMP)) => format!("unlock at {}", format_utc(i64::try_from(l).unwrap_or(i64::MAX))),
        _ => "invalid time lock data".to_owned(),
    }
}

fn lock_i64(u: &WalletUtxo) -> i64 {
    i64::try_from(u.prev.lock_time.unwrap_or(0)).unwrap_or(i64::MAX)
}

fn timelock_status(u: &WalletUtxo, height: i64, block_time: i64) -> String {
    let l = lock_i64(u);
    if u.prev.time_mode == Some(TIMELOCK_MODE_HEIGHT) {
        let n = l - height;
        return format!("Locked until block {l} ({n} block{} to go)", plural(n));
    }
    format!("Locked until {} (in {})", format_utc(l), format_remaining(block_time, l))
}

fn at_height(u: &WalletUtxo) -> bool {
    u.prev.time_mode == Some(TIMELOCK_MODE_HEIGHT)
}

fn instant_text(u: &WalletUtxo, value: u64) -> String {
    if at_height(u) { format!("block {value}") } else { format_utc(i64::try_from(value).unwrap_or(i64::MAX)) }
}

fn wait_text(u: &WalletUtxo, target: i64, height: i64, block_time: i64) -> String {
    if at_height(u) {
        let n = target - height;
        return if n > 0 { format!("{n} block{} to go", plural(n)) } else { "next block".to_owned() };
    }
    format!("in {}", format_remaining(block_time, target))
}

fn owner_addresses(u: &WalletUtxo) -> (String, String) {
    let q = || "?".to_owned();
    let redeem = u.redeem_wallet_address.as_ref().map(|r| r.address.clone()).or_else(|| extract_address_from_script(&u.prev.script_pubkey)).unwrap_or_else(q);
    let refund = u
        .refund_wallet_address
        .as_ref()
        .map(|r| r.address.clone())
        .or_else(|| u.prev.refund_script.as_deref().and_then(extract_address_from_script))
        .unwrap_or_else(q);
    (redeem, refund)
}

fn hash_hex(u: &WalletUtxo) -> String {
    u.prev.secret_hash.map_or_else(String::new, |h| to_hex(&h))
}

/// `(detail, status, status_text, needs_secret)` of a refund-lock (C4) coin.
fn refund_lock_view(u: &WalletUtxo, height: i64, block_time: i64) -> (String, &'static str, String, bool) {
    if !has_valid_expiry_part(&u.prev) {
        return ("invalid refund lock data".into(), STATUS_LOCKED, "Invalid refund lock (cannot be spent)".into(), false);
    }
    let (redeem, refund) = owner_addresses(u);
    let expiry = instant_text(u, u.prev.lock_time.unwrap_or(0));
    let detail = format!("redeem: {redeem} up to {expiry} (needs the secret); refund: {refund} after {expiry}; SHA-256 of the secret: {}", hash_hex(u));
    let open = c4_open_path(&u.prev, height, block_time);
    let mine = c4_wallet_path(&u.prev, u.ownership(), height, block_time);
    match mine {
        Some(Role::Refund) => (detail, STATUS_AVAILABLE, format!("Available - refundable (expired after {expiry})"), false),
        Some(Role::Redeem) => {
            if has_usable_preimage(&u.prev) {
                (detail, STATUS_AVAILABLE, format!("Available - redeemable until {expiry} (secret saved)"), false)
            } else {
                (detail, STATUS_LOCKED, format!("Locked - secret needed (redeem up to {expiry})"), true)
            }
        }
        None if open == PATH_REDEEM => {
            let wait = if at_height(u) {
                let n = lock_i64(u) + 1 - height;
                if n > 0 { format!("{n} block{} to go", plural(n)) } else { "next block".to_owned() }
            } else {
                format!("in {}", format_remaining(block_time, lock_i64(u)))
            };
            (detail, STATUS_LOCKED, format!("Locked - refundable after {expiry} ({wait})"), false)
        }
        None => (detail, STATUS_LOCKED, format!("Expired after {expiry} - only the refund owner can spend it now"), false),
    }
}

/// `(detail, status, status_text, needs_secret)` of a full-lock (C5) coin: LOCKED -> REDEEM -> REFUND.
fn full_lock_view(u: &WalletUtxo, height: i64, block_time: i64) -> (String, &'static str, String, bool) {
    if !has_valid_full_part(&u.prev) {
        return ("invalid full lock data".into(), STATUS_LOCKED, "Invalid full lock (cannot be spent)".into(), false);
    }
    let (redeem, refund) = owner_addresses(u);
    let lock_txt = instant_text(u, u.prev.lock_time.unwrap_or(0));
    let expiry_val = u.prev.expiry_time.unwrap_or(0);
    let expiry_txt = instant_text(u, expiry_val);
    let detail = format!(
        "locked until {lock_txt}; redeem: {redeem} from {lock_txt} up to {expiry_txt} (needs the secret); refund: {refund} after {expiry_txt}; SHA-256 of the secret: {}",
        hash_hex(u)
    );
    let zone = c5_open_zone(&u.prev, height, block_time);
    let mine = c5_wallet_path(&u.prev, u.ownership(), height, block_time);
    let have = has_usable_preimage(&u.prev);
    if zone == Zone::Locked {
        let mut text = format!("Locked until {lock_txt} ({})", wait_text(u, lock_i64(u), height, block_time));
        let owns_redeem = u.redeem_wallet_address.is_some();
        if owns_redeem {
            text.push_str(if have { " - secret saved" } else { " - secret needed" });
        }
        return (detail, STATUS_LOCKED, text, owns_redeem && !have);
    }
    match mine {
        Some(Role::Refund) => (detail, STATUS_AVAILABLE, format!("Available - refundable (expired after {expiry_txt})"), false),
        Some(Role::Redeem) if have => (detail, STATUS_AVAILABLE, format!("Available - redeemable until {expiry_txt} (secret saved)"), false),
        Some(Role::Redeem) => (detail, STATUS_LOCKED, format!("Locked - secret needed (redeem up to {expiry_txt})"), true),
        None if zone == Zone::Redeem => {
            let wait = wait_text(u, i64::try_from(expiry_val).unwrap_or(i64::MAX).saturating_add(1), height, block_time);
            (detail, STATUS_LOCKED, format!("Locked - refundable after {expiry_txt} ({wait})"), false)
        }
        None => (detail, STATUS_LOCKED, format!("Expired after {expiry_txt} - only the refund owner can spend it now"), false),
    }
}

/// One [`UtxoRow`] for one UTXO, judged against the chain tip (`height`, tip block time).
#[must_use]
pub fn describe(u: &WalletUtxo, height: i64, block_time: i64) -> UtxoRow {
    let kind = utxo_kind(&u.prev);
    let address = u.wallet_address.as_ref().map(|r| r.address.clone()).unwrap_or_default();
    let tf = u.prev.time_fields();
    let (mut detail, mut status, mut status_text, mut needs_secret) = (String::new(), STATUS_AVAILABLE, "Available".to_owned(), false);
    match kind {
        KIND_TIMELOCK => {
            detail = timelock_detail(u);
            if is_timelocked(&u.prev, height, block_time) {
                status = STATUS_LOCKED;
                status_text = timelock_status(u, height, block_time);
            } else if !is_matured_timelock(&tf, height, block_time) {
                status = STATUS_LOCKED;
                status_text = "Invalid time lock (cannot be spent)".into();
            } else {
                status_text = "Available (lock reached)".into();
            }
        }
        KIND_HASHLOCK => {
            let sh = u.prev.secret_hash;
            detail = sh.map_or_else(|| "invalid hash lock data".into(), |h| format!("SHA-256 of the secret: {}", to_hex(&h)));
            if sh.is_none() {
                status = STATUS_LOCKED;
                status_text = "Invalid hash lock (cannot be spent)".into();
            } else if has_usable_preimage(&u.prev) {
                status_text = "Available (secret saved)".into();
            } else {
                status = STATUS_LOCKED;
                status_text = "Locked - secret needed".into();
                needs_secret = true;
            }
        }
        KIND_TIMELOCK_HASHLOCK => {
            let sh = u.prev.secret_hash;
            detail = format!("{}{}", timelock_detail(u), sh.map_or_else(|| "; invalid hash lock data".to_owned(), |h| format!("; SHA-256 of the secret: {}", to_hex(&h))));
            if sh.is_none() || !has_valid_time_part(&tf) {
                status = STATUS_LOCKED;
                status_text = "Invalid dual lock (cannot be spent)".into();
            } else {
                let time_pending = is_timelocked(&u.prev, height, block_time);
                let have = has_usable_preimage(&u.prev);
                needs_secret = !have;
                if time_pending {
                    status = STATUS_LOCKED;
                    status_text = timelock_status(u, height, block_time);
                    status_text.push_str(if have { " - secret saved" } else { " - secret needed" });
                } else if !have {
                    status = STATUS_LOCKED;
                    status_text = "Locked - secret needed (time lock reached)".into();
                } else {
                    status_text = "Available (lock reached, secret saved)".into();
                }
            }
        }
        KIND_HASHLOCK_EXPIRY => (detail, status, status_text, needs_secret) = refund_lock_view(u, height, block_time),
        KIND_FULL => (detail, status, status_text, needs_secret) = full_lock_view(u, height, block_time),
        KIND_UNKNOWN => {
            detail = format!("condition flag 0x{:02x}", u.prev.condition_flag);
            status = STATUS_LOCKED;
            status_text = "Locked - unknown condition".into();
        }
        _ => {}
    }
    let confirmations = u.prev.height.map_or(0, |h| u64::try_from(height + 1).unwrap_or(0).saturating_sub(h));
    if !u.mature {
        status = STATUS_IMMATURE;
        status_text = format!("Immature (needs {COINBASE_MATURITY} confirmations, has {confirmations})");
        needs_secret = false;
    }
    UtxoRow {
        txid: u.prev.txid_hex(),
        vout: u.prev.vout,
        value: u.prev.value,
        kind,
        kind_label: kind_label(kind),
        status,
        status_text,
        detail,
        address,
        confirmations,
        needs_secret,
        utxo: u.clone(),
    }
}

/// All rows: hash locks that still need a secret first, then the rest by amount (largest first).
#[must_use]
pub fn build_rows(utxos: &[WalletUtxo], height: i64, block_time: i64) -> Vec<UtxoRow> {
    let mut rows: Vec<UtxoRow> = utxos.iter().map(|u| describe(u, height, block_time)).collect();
    rows.sort_by(|a, b| (!a.needs_secret, std::cmp::Reverse(a.value), &a.txid, a.vout).cmp(&(!b.needs_secret, std::cmp::Reverse(b.value), &b.txid, b.vout)));
    rows
}

/// The Spend button of a hash-locked coin: checks that SHA-256 of the secret equals the coin's secret hash and, if it does, saves the
/// secret in this wallet's `.tcb` next to that UTXO and returns it.
///
/// # Errors
/// The message (nothing is saved).
pub fn enter_secret(tcb: &Tcb, u: &WalletUtxo, secret_text: &str) -> Result<Vec<u8>, String> {
    let preimage = check_secret_for_utxo(secret_text, &u.prev).map_err(|e| e.0)?;
    let hash = u.prev.secret_hash.map(|h| to_hex(&h)).unwrap_or_default();
    tcb.save_utxo_secret(&u.prev.txid_hex(), i64::from(u.prev.vout), &hash, &preimage).map_err(|e| e.to_string())?;
    Ok(preimage)
}

/// Teno per status, matching the Overview: `(available, locked, immature)`.
#[must_use]
pub fn totals(rows: &[UtxoRow]) -> (u64, u64, u64) {
    let sum = |s: &str| rows.iter().filter(|r| r.status == s).map(|r| r.value).sum();
    (sum(STATUS_AVAILABLE), sum(STATUS_LOCKED), sum(STATUS_IMMATURE))
}

#[allow(dead_code)]
const _: (&str, &str) = (PATH_REDEEM, PATH_REFUND);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::params::COND_FLAG_HASHLOCK;
    use crate::wallet::locks::PrevOut;

    fn coin(flag: u8) -> WalletUtxo {
        WalletUtxo {
            prev: PrevOut { txid: [1; 32], vout: 0, value: 700, script_pubkey: vec![0], condition_flag: flag, time_mode: None, lock_time: None, secret_hash: Some(crate::consensus::hash::sha256(b"x")), refund_script: None, expiry_time: None, is_coinbase: false, height: Some(10), preimage: None },
            mature: true,
            wallet_address: None,
            redeem_wallet_address: None,
            refund_wallet_address: None,
            c4_role: None,
            from_source: None,
        }
    }

    #[test]
    fn hash_lock_rows() {
        let mut u = coin(COND_FLAG_HASHLOCK);
        let r = describe(&u, 20, 0);
        assert_eq!((r.status, r.needs_secret, r.status_text.as_str()), (STATUS_LOCKED, true, "Locked - secret needed"));
        u.prev.preimage = Some(b"x".to_vec());
        let r = describe(&u, 20, 0);
        assert_eq!((r.status, r.needs_secret), (STATUS_AVAILABLE, false));
        assert_eq!(r.confirmations, 11);
        let mut imm = coin(0);
        imm.mature = false;
        assert_eq!(describe(&imm, 20, 0).status, STATUS_IMMATURE);
        let rows = build_rows(&[coin(0), coin(COND_FLAG_HASHLOCK)], 20, 0);
        assert!(rows[0].needs_secret);
        assert_eq!(totals(&rows), (700, 700, 0));
    }
}
