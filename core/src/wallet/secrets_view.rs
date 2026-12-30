// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Pending: the transaction is in the mempool, not in a block yet. Locked: confirmed and still unspent. Spent: confirmed and gone from the
//! UTXO set (the watcher removes the secret). Not on chain: neither in a block nor in the mempool (the user may delete it). Mismatch: the
//! saved secret does not hash to the output's secret hash (or the output is not a hash lock at all).

use super::locks::{preimage_matches, SECRET_FLAGS};
use super::secret_watcher::{output_state, ChainView, OutputState};
use super::tcs::SecretRow;
use crate::consensus::params::TENOS_PER_TEC;
use crate::consensus::tx::{Condition, Transaction};

pub const STATUS_PENDING: &str = "pending";
pub const STATUS_LOCKED: &str = "locked";
pub const STATUS_SPENT: &str = "spent";
pub const STATUS_NOT_ON_CHAIN: &str = "not_on_chain";
pub const STATUS_MISMATCH: &str = "mismatch";

pub const EMPTY_TEXT: &str = "No saved secrets. Secrets are saved when you send a hash-locked transaction with \"Save Secret\" turned on.";

#[must_use]
pub fn status_text(status: &str) -> &'static str {
    match status {
        STATUS_PENDING => "Pending",
        STATUS_LOCKED => "Locked",
        STATUS_SPENT => "Spent",
        STATUS_NOT_ON_CHAIN => "Not on chain",
        _ => "Mismatch",
    }
}

/// One row of the My Secrets dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretViewRow {
    pub txid: String,
    pub vout: u64,
    pub secret: String,
    pub created_at: i64,
    /// The locked output's value in Teno, when the chain / mempool knows it.
    pub value: Option<u64>,
    pub status: &'static str,
}

impl SecretViewRow {
    #[must_use]
    pub fn status_text(&self) -> &'static str {
        status_text(self.status)
    }

    #[must_use]
    pub fn amount_text(&self) -> String {
        self.value.map_or_else(String::new, |v| format!("{:.8}", v as f64 / TENOS_PER_TEC as f64))
    }

    #[must_use]
    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }
}

/// What the mempool offers.
pub trait MempoolView {
    fn get_transaction(&self, txid: &str) -> Option<Transaction>;
}

/// True if `secret_text` (ends stripped, UTF-8) hashes to `secret_hash`.
fn matches(secret_text: &str, secret_hash: Option<&[u8; 32]>) -> bool {
    preimage_matches(super::textutil::strip(secret_text).as_bytes(), secret_hash)
}

fn condition_hash(c: &Condition) -> Option<[u8; 32]> {
    match c {
        Condition::HashLock { secret_hash } | Condition::TimeLockHashLock { secret_hash, .. } | Condition::HashLockExpiry { secret_hash, .. } | Condition::Full { secret_hash, .. } => Some(*secret_hash),
        _ => None,
    }
}

/// `(status, value)` of one saved secret.
#[must_use]
pub fn row_status(chain: &dyn ChainView, mempool: Option<&dyn MempoolView>, saved: &SecretRow) -> (&'static str, Option<u64>) {
    let vout = u32::try_from(saved.vout).unwrap_or(u32::MAX);
    let (state, utxo) = output_state(chain, &saved.txid, vout);
    match state {
        OutputState::Unspent => {
            let Some(u) = utxo else { return (STATUS_MISMATCH, None) };
            let ok = SECRET_FLAGS.contains(&u.condition_flag) && matches(&saved.secret, u.secret_hash.as_ref());
            (if ok { STATUS_LOCKED } else { STATUS_MISMATCH }, Some(u.value))
        }
        OutputState::Spent => (STATUS_SPENT, None),
        OutputState::Unconfirmed => {
            let Some(tx) = mempool.and_then(|m| m.get_transaction(&saved.txid)) else { return (STATUS_NOT_ON_CHAIN, None) };
            let Some(out) = usize::try_from(saved.vout).ok().and_then(|i| tx.vout.get(i)) else { return (STATUS_MISMATCH, None) };
            let hash = condition_hash(&out.condition);
            let ok = hash.is_some() && matches(&saved.secret, hash.as_ref());
            (if ok { STATUS_PENDING } else { STATUS_MISMATCH }, Some(out.value))
        }
        OutputState::Unknown => (STATUS_MISMATCH, None),
    }
}

/// One row per saved secret, in the order given (`TcsStore::list_entries`: newest first).
#[must_use]
pub fn build_rows(saved_rows: &[SecretRow], chain: &dyn ChainView, mempool: Option<&dyn MempoolView>) -> Vec<SecretViewRow> {
    saved_rows
        .iter()
        .map(|s| {
            let (status, value) = row_status(chain, mempool, s);
            SecretViewRow { txid: s.txid.clone(), vout: s.vout, secret: s.secret.clone(), created_at: s.created_at, value, status }
        })
        .collect()
}
