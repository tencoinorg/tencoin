// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The node's UTXO set is reached through [`UtxoSource`].
//!
//! A used-but-fully-spent address is therefore not flagged by `sync_wallet` (restore/rescan scan the blocks instead).

use std::collections::{BTreeMap, HashSet};

use super::hd_wallet::{AddressRow, CHAIN_EXTERNAL};
use super::locks::{has_usable_preimage, is_locked_utxo, preimage_matches, Ownership, PrevOut, Role, REFUND_FLAGS, SECRET_FLAGS};
use super::tcb::Tcb;
use crate::consensus::params::COINBASE_MATURITY;
use crate::consensus::tx::{Condition, TimeMode};
use crate::consensus::validation::Coin;
use crate::rpc::json::JsonValue;
use crate::storage::chainstate::Chainstate;

/// What the wallet asks of the node's UTXO set.
pub trait UtxoSource {
    /// Every unspent coin whose scriptPubKey or (C4 / C5) refund script is in `scripts`.
    fn unspent_by_scripts(&self, scripts: &HashSet<Vec<u8>>) -> Vec<(PrevOut, bool)>;
    /// Has this script appeared on chain (see the module note).
    fn is_script_active(&self, script: &[u8]) -> bool;
    /// `(tip height, tip block time)`.
    fn tip_context(&self) -> (i64, i64);
}

#[must_use]
pub fn prev_out_from_coin(txid: [u8; 32], vout: u32, coin: &Coin) -> PrevOut {
    let mode = |m: &TimeMode| Some(m.byte());
    let (flag, time_mode, lock_time, secret_hash, refund_script, expiry_time) = match &coin.spent.condition {
        Condition::None => (0, None, None, None, None, None),
        Condition::TimeLock { time_mode, lock_time } => (crate::consensus::params::COND_FLAG_TIMELOCK, mode(time_mode), Some(*lock_time), None, None, None),
        Condition::HashLock { secret_hash } => (crate::consensus::params::COND_FLAG_HASHLOCK, None, None, Some(*secret_hash), None, None),
        Condition::TimeLockHashLock { time_mode, lock_time, secret_hash } => {
            (crate::consensus::params::COND_FLAG_TIMELOCK_HASHLOCK, mode(time_mode), Some(*lock_time), Some(*secret_hash), None, None)
        }
        Condition::HashLockExpiry { secret_hash, time_mode, expiry_time, refund_script } => {
            (crate::consensus::params::COND_FLAG_HASHLOCK_EXPIRY, mode(time_mode), Some(*expiry_time), Some(*secret_hash), Some(refund_script.clone()), None)
        }
        Condition::Full { time_mode, lock_time, secret_hash, expiry_time, refund_script } => (
            crate::consensus::params::COND_FLAG_FULL,
            mode(time_mode),
            Some(*lock_time),
            Some(*secret_hash),
            Some(refund_script.clone()),
            Some(*expiry_time),
        ),
    };
    PrevOut {
        txid,
        vout,
        value: coin.spent.value,
        script_pubkey: coin.spent.script_pubkey.clone(),
        condition_flag: flag,
        time_mode,
        lock_time,
        secret_hash,
        refund_script,
        expiry_time,
        is_coinbase: coin.is_coinbase,
        height: Some(coin.height),
        preimage: None,
    }
}

impl UtxoSource for Chainstate {
    fn unspent_by_scripts(&self, scripts: &HashSet<Vec<u8>>) -> Vec<(PrevOut, bool)> {
        let tip = self.tip().map_or(-1, |t| i64::try_from(t.height).unwrap_or(i64::MAX));
        let mut out = Vec::new();
        for ((txid, vout), coin) in self.iter() {
            let mine = scripts.contains(&coin.spent.script_pubkey)
                || match &coin.spent.condition {
                    Condition::HashLockExpiry { refund_script, .. } | Condition::Full { refund_script, .. } => scripts.contains(refund_script),
                    _ => false,
                };
            if !mine {
                continue;
            }
            let mature = !(coin.is_coinbase && tip >= 0 && tip - i64::try_from(coin.height).unwrap_or(0) + 1 < i64::try_from(COINBASE_MATURITY).unwrap_or(100));
            out.push((prev_out_from_coin(*txid, *vout, coin), mature));
        }
        out
    }

    fn is_script_active(&self, script: &[u8]) -> bool {
        self.iter().any(|(_, c)| c.spent.script_pubkey == script)
    }

    fn tip_context(&self) -> (i64, i64) {
        (self.tip().map_or(-1, |t| i64::try_from(t.height).unwrap_or(i64::MAX)), 0)
    }
}

/// A coin of the wallet with the address rows that make it the wallet's (`wallet_utxos`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletUtxo {
    pub prev: PrevOut,
    pub mature: bool,
    /// The row of "the" owner for display and signing.
    pub wallet_address: Option<AddressRow>,
    /// C4 / C5: the wallet's row for the redeem owner / the refund owner.
    pub redeem_wallet_address: Option<AddressRow>,
    pub refund_wallet_address: Option<AddressRow>,
    /// C4 / C5: the path this spend takes (set by `send::resolve_c4_inputs`).
    pub c4_role: Option<Role>,
    /// Which funding source of a transaction file selected this coin (`createtransaction`); `None` otherwise.
    pub from_source: Option<String>,
}

impl WalletUtxo {
    #[must_use]
    pub fn ownership(&self) -> Ownership {
        Ownership { redeem: self.redeem_wallet_address.is_some(), refund: self.refund_wallet_address.is_some() }
    }
}

pub type WalletDbError = super::db::DbError;

#[must_use]
pub fn quoted_value(text: &str) -> String {
    crate::rpc::textfmt::quoted_value(&JsonValue::Str(super::payload::textfmt(text))).unwrap_or_else(|_| format!("'{text}'"))
}

/// # Errors
/// A [`WalletDbError`] (the text for an unknown type).
pub fn get_or_create_next_address(tcb: &Tcb, addr_type: &str, chain: i64, label: &str, net: &crate::consensus::address::Network) -> Result<Option<AddressRow>, WalletDbError> {
    super::hd_wallet::get_or_create_next_address(tcb, addr_type, chain, label, net)
        .map(Some)
        .map_err(|m| WalletDbError::new(if m.starts_with("Unknown address type") { "ValueError" } else { "DatabaseError" }, m))
}

fn db(e: super::tcb::TcbError) -> String {
    e.to_string()
}

fn hex_of(b: &[u8]) -> String {
    super::payload::to_hex(b)
}

/// `attach_preimages`: the saved secret goes into each hash-locked coin, only when it really is that coin's secret.
///
/// # Errors
/// A database error.
pub fn attach_preimages(tcb: &Tcb, utxos: &mut [WalletUtxo]) -> Result<(), String> {
    let secrets: BTreeMap<(String, i64), Vec<u8>> = tcb.get_utxo_secrets().map_err(db)?.into_iter().collect();
    if secrets.is_empty() {
        return Ok(());
    }
    for u in utxos {
        if !SECRET_FLAGS.contains(&u.prev.condition_flag) {
            continue;
        }
        if let Some(pre) = secrets.get(&(u.prev.txid_hex(), i64::from(u.prev.vout))) {
            if preimage_matches(pre, u.prev.secret_hash.as_ref()) {
                u.prev.preimage = Some(pre.clone());
            }
        }
    }
    Ok(())
}

/// `annotate_c4_owners`.
pub fn annotate_c4_owners(utxos: &mut [WalletUtxo], addr_rows: &BTreeMap<String, AddressRow>) {
    for u in utxos {
        if !REFUND_FLAGS.contains(&u.prev.condition_flag) {
            continue;
        }
        let redeem = addr_rows.get(&hex_of(&u.prev.script_pubkey)).cloned();
        let refund = u.prev.refund_script.as_ref().and_then(|r| addr_rows.get(&hex_of(r)).cloned());
        u.wallet_address = redeem.clone().or_else(|| refund.clone());
        u.redeem_wallet_address = redeem;
        u.refund_wallet_address = refund;
    }
}

fn rows_by_script(tcb: &Tcb) -> Result<BTreeMap<String, AddressRow>, String> {
    Ok(tcb.list_addresses(None, None).map_err(db)?.into_iter().map(|r| (r.script_pubkey.clone(), r)).collect())
}

/// Every UTXO belonging to this wallet, each annotated with its own address row and, for hash-locked coins whose secret the user has
/// entered, its preimage.
///
/// # Errors
/// A database error.
pub fn wallet_utxos(tcb: &Tcb, src: &dyn UtxoSource) -> Result<Vec<WalletUtxo>, String> {
    let rows = rows_by_script(tcb)?;
    let scripts: HashSet<Vec<u8>> = rows.keys().filter_map(|h| super::payload::from_hex(h).ok()).collect();
    let mut utxos: Vec<WalletUtxo> = src
        .unspent_by_scripts(&scripts)
        .into_iter()
        .map(|(prev, mature)| {
            let wallet_address = rows.get(&hex_of(&prev.script_pubkey)).cloned();
            WalletUtxo { prev, mature, wallet_address, redeem_wallet_address: None, refund_wallet_address: None, c4_role: None, from_source: None }
        })
        .collect();
    annotate_c4_owners(&mut utxos, &rows);
    attach_preimages(tcb, &mut utxos)?;
    Ok(utxos)
}

/// Flags every already-derived address as used once it has appeared on-chain; returns how many were newly flagged.
///
/// # Errors
/// A database error.
pub fn sync_wallet(tcb: &Tcb, src: &dyn UtxoSource) -> Result<usize, String> {
    let mut found = 0;
    for row in tcb.list_addresses(None, None).map_err(db)? {
        if row.used {
            continue;
        }
        let Ok(script) = super::payload::from_hex(&row.script_pubkey) else { continue };
        if src.is_script_active(&script) {
            tcb.mark_address_used(&row.address).map_err(db)?;
            found += 1;
        }
    }
    Ok(found)
}

/// `wallet_balance`: every mature coin the wallet owns (time-locked ones included).
///
/// # Errors
/// A database error.
pub fn wallet_balance(tcb: &Tcb, src: &dyn UtxoSource) -> Result<u64, String> {
    Ok(wallet_utxos(tcb, src)?.iter().filter(|u| u.mature).map(|u| u.prev.value).sum())
}

/// `(available, locked)` in Teno; immature coinbase outputs are in neither.
///
/// # Errors
/// A database error.
pub fn wallet_balances(tcb: &Tcb, src: &dyn UtxoSource, current_height: i64, current_block_time: i64) -> Result<(u64, u64), String> {
    let (mut available, mut locked) = (0_u64, 0_u64);
    for u in wallet_utxos(tcb, src)? {
        if !u.mature {
            continue;
        }
        if is_locked_utxo(&u.prev, u.ownership(), current_height, current_block_time) {
            locked += u.prev.value;
        } else {
            available += u.prev.value;
        }
    }
    Ok((available, locked))
}

/// Does the coin carry a saved secret that opens it (C2 / the hash part of C3 / the redeem path of C4 and C5)?
#[must_use]
pub fn has_secret(u: &WalletUtxo) -> bool {
    has_usable_preimage(&u.prev)
}

/// An address of this wallet a C4 refund can go back to: the most recent unused receiving address, native SegWit first.
///
/// # Errors
/// A database error.
pub fn default_refund_address(tcb: &Tcb) -> Result<Option<String>, String> {
    for t in ["p2wpkh", "p2pkh", "p2sh"] {
        let rows = tcb.list_addresses(Some(t), Some(CHAIN_EXTERNAL)).map_err(db)?;
        if let Some(r) = rows.into_iter().filter(|r| !r.used).max_by_key(|r| r.idx) {
            return Ok(Some(r.address));
        }
    }
    Ok(None)
}

/// The receiving addresses a refund can go back to: unused first (native SegWit first, newest first), then the used ones.
///
/// # Errors
/// A database error.
pub fn refund_address_choices(tcb: &Tcb) -> Result<Vec<AddressRow>, String> {
    let rank = |t: &str| match t {
        "p2wpkh" => 0,
        "p2pkh" => 1,
        "p2sh" => 2,
        _ => 9,
    };
    let mut rows = tcb.list_addresses(None, Some(CHAIN_EXTERNAL)).map_err(db)?;
    rows.sort_by_key(|r| (r.used, rank(&r.addr_type), -r.idx));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::spend::Spent;

    struct Fake(Vec<(PrevOut, bool)>);
    impl UtxoSource for Fake {
        fn unspent_by_scripts(&self, scripts: &HashSet<Vec<u8>>) -> Vec<(PrevOut, bool)> {
            self.0.iter().filter(|(p, _)| scripts.contains(&p.script_pubkey)).cloned().collect()
        }
        fn is_script_active(&self, script: &[u8]) -> bool {
            self.0.iter().any(|(p, _)| p.script_pubkey == script)
        }
        fn tip_context(&self) -> (i64, i64) {
            (0, 0)
        }
    }

    #[test]
    fn coin_conversion() {
        let coin = Coin {
            spent: Spent { script_pubkey: vec![1, 2], value: 5, condition: Condition::HashLockExpiry { secret_hash: [9; 32], time_mode: TimeMode::Height, expiry_time: 77, refund_script: vec![3] } },
            height: 4,
            is_coinbase: false,
        };
        let p = prev_out_from_coin([1; 32], 2, &coin);
        assert_eq!((p.condition_flag, p.lock_time, p.expiry_time), (crate::consensus::params::COND_FLAG_HASHLOCK_EXPIRY, Some(77), None));
        assert_eq!(p.refund_script, Some(vec![3]));
        let _ = Fake(vec![]);
    }
}
