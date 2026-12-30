// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Available: confirmed coins of the open wallet that can be spent right now. Pending: unconfirmed coins in the mempool that pay to the
//! OPEN wallet only (what a wallet pays back to itself is change, not income). Locked: confirmed coins the wallet cannot spend yet.
//! Total: the three added.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use super::hd_db::{wallet_balances as db_wallet_balances, UtxoSource};
use super::manager::{list_wallets, side_path, wallets_dir, TCB_EXTENSION, WALLET_EXTENSION};
use super::payload::from_hex;
use super::tcb::Tcb;
use crate::consensus::tx::{Condition, Transaction};

fn scripts_of_tcb(path: &Path) -> Option<HashSet<Vec<u8>>> {
    let tcb = Tcb::open(path).ok()?;
    Some(tcb.get_all_script_pubkeys().ok()?.iter().filter_map(|h| from_hex(h).ok()).collect())
}

/// One set of scriptPubKeys per wallet in `<data_dir>/wallets` (an unreadable wallet is skipped).
#[must_use]
pub fn wallet_script_groups(data_dir: &Path) -> Vec<HashSet<Vec<u8>>> {
    let (Ok(names), Ok(dir)) = (list_wallets(data_dir), wallets_dir(data_dir)) else { return Vec::new() };
    names
        .iter()
        .filter_map(|n| {
            let p = side_path(&dir.join(format!("{n}{WALLET_EXTENSION}")), TCB_EXTENSION);
            p.exists().then(|| scripts_of_tcb(&p)).flatten()
        })
        .collect()
}

/// Every scriptPubKey of ONE wallet (empty when its `.tcb` is unreadable).
#[must_use]
pub fn wallet_scripts(tcb_path: Option<&Path>) -> HashSet<Vec<u8>> {
    tcb_path.and_then(scripts_of_tcb).unwrap_or_default()
}

/// Every scriptPubKey of every wallet in the data directory (each counted once).
#[must_use]
pub fn all_wallet_scripts(data_dir: &Path) -> HashSet<Vec<u8>> {
    wallet_script_groups(data_dir).into_iter().flatten().collect()
}

/// Teno paid to `scripts` by the given (unconfirmed) transactions. With `groups` and `input_script` (the scriptPubKey of the confirmed
/// output an input spends, `None` if unknown) the outputs a wallet pays back to itself are not counted.
#[must_use]
pub fn pending_in_mempool(
    transactions: &[Transaction],
    scripts: &HashSet<Vec<u8>>,
    groups: Option<&[HashSet<Vec<u8>>]>,
    input_script: Option<&dyn Fn(&[u8; 32], u32) -> Option<Vec<u8>>>,
) -> u64 {
    if scripts.is_empty() {
        return 0;
    }
    let by_txid: BTreeMap<[u8; 32], &Transaction> = if input_script.is_some() { transactions.iter().map(|t| (t.txid(), t)).collect() } else { BTreeMap::new() };
    let spent_script = |txid: &[u8; 32], vout: u32| -> Option<Vec<u8>> {
        let s = input_script.and_then(|f| f(txid, vout));
        s.or_else(|| by_txid.get(txid).and_then(|p| p.vout.get(usize::try_from(vout).ok()?)).map(|o| o.script_pubkey.clone()))
    };
    let mut total = 0_u64;
    for tx in transactions {
        let mut funding: Vec<usize> = Vec::new();
        if let (Some(groups), Some(_)) = (groups, input_script) {
            let spent: Vec<Vec<u8>> = tx.vin.iter().filter_map(|i| spent_script(&i.prev_txid, i.vout)).collect();
            funding = groups.iter().enumerate().filter(|(_, g)| spent.iter().any(|s| g.contains(s))).map(|(i, _)| i).collect();
        }
        for out in &tx.vout {
            // the owners of an output: its script and, for C4 / C5, the refund script too
            let mut owners: Vec<&Vec<u8>> = vec![&out.script_pubkey];
            if let Condition::HashLockExpiry { refund_script, .. } | Condition::Full { refund_script, .. } = &out.condition {
                if !refund_script.is_empty() {
                    owners.push(refund_script);
                }
            }
            let mine: Vec<&Vec<u8>> = owners.into_iter().filter(|s| scripts.contains(*s)).collect();
            if mine.is_empty() {
                continue;
            }
            if let Some(groups) = groups {
                if funding.iter().any(|i| mine.iter().any(|s| groups[*i].contains(*s))) {
                    continue; // paid back to a wallet that funded this very transaction
                }
            }
            total += out.value;
        }
    }
    total
}

/// `(available, locked)` in Teno for the open wallet; `(0, 0)` with no wallet open.
///
/// # Errors
/// A database error.
pub fn wallet_balances(tcb_path: Option<&Path>, src: &dyn UtxoSource, height: i64, block_time: i64) -> Result<(u64, u64), String> {
    let Some(p) = tcb_path else { return Ok((0, 0)) };
    let tcb = Tcb::open(p).map_err(|e| e.to_string())?;
    db_wallet_balances(&tcb, src, height, block_time)
}

/// `(available, pending, locked, total)` in Teno, all for the OPEN wallet.
///
/// # Errors
/// A database error.
pub fn overview_balances(
    tcb_path: Option<&Path>,
    src: &dyn UtxoSource,
    mempool: &[Transaction],
    input_script: Option<&dyn Fn(&[u8; 32], u32) -> Option<Vec<u8>>>,
    height: i64,
    block_time: i64,
) -> Result<(u64, u64, u64, u64), String> {
    let (available, locked) = wallet_balances(tcb_path, src, height, block_time)?;
    let scripts = wallet_scripts(tcb_path);
    let groups = [scripts.clone()];
    let pending = pending_in_mempool(mempool, &scripts, (!scripts.is_empty()).then_some(&groups[..]), input_script);
    Ok((available, pending, locked, available + pending + locked))
}

/// The `.tcb` path of a wallet's `.tcw`.
#[must_use]
pub fn tcb_path_of(tcw: &Path) -> PathBuf {
    side_path(tcw, TCB_EXTENSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::tx::{TxIn, TxOut};

    fn tx(spends: ([u8; 32], u32), outs: Vec<(u64, Vec<u8>)>) -> Transaction {
        Transaction {
            version: 1,
            vin: vec![TxIn { prev_txid: spends.0, vout: spends.1, script_sig: vec![], sequence: 0, witness: vec![] }],
            vout: outs.into_iter().map(|(value, script_pubkey)| TxOut { value, script_pubkey, condition: Condition::None }).collect(),
            locktime: 0,
            has_witness: false,
        }
    }

    #[test]
    fn change_is_not_pending() {
        let mine: HashSet<Vec<u8>> = [vec![1_u8], vec![2]].into_iter().collect();
        let groups = [mine.clone()];
        let t = tx(([9; 32], 0), vec![(500, vec![7]), (300, vec![2])]);
        let spends_mine = |_: &[u8; 32], _: u32| Some(vec![1_u8]);
        assert_eq!(pending_in_mempool(&[t.clone()], &mine, Some(&groups), Some(&spends_mine)), 0);
        assert_eq!(pending_in_mempool(&[t.clone()], &mine, None, None), 300);
        let spends_other = |_: &[u8; 32], _: u32| Some(vec![99_u8]);
        assert_eq!(pending_in_mempool(&[t], &mine, Some(&groups), Some(&spends_other)), 300);
    }
}
