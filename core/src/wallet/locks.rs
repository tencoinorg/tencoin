// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::timelock::{is_timelocked as time_is_locked, TimeFields};
use crate::consensus::expiry::{redeem_open, refund_open};
use crate::consensus::hash::sha256;
use crate::consensus::params::{
    COND_FLAG_FULL, COND_FLAG_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, HASHLOCK_MAX_PREIMAGE_SIZE,
    HASHLOCK_MIN_PREIMAGE_SIZE, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
};

/// Outputs that carry a hash lock: C2 and C3.
pub const HASH_PART_FLAGS: [u8; 2] = [COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK];
/// Outputs with TWO owners and two spend paths: C4 and C5.
pub const REFUND_FLAGS: [u8; 2] = [COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL];
/// Outputs whose redeem needs a preimage the wallet may have saved.
pub const SECRET_FLAGS: [u8; 4] = [COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL];

pub const KIND_NORMAL: &str = "normal";
pub const KIND_TIMELOCK: &str = "timelock";
pub const KIND_HASHLOCK: &str = "hashlock";
pub const KIND_TIMELOCK_HASHLOCK: &str = "timelock_hashlock";
pub const KIND_HASHLOCK_EXPIRY: &str = "hashlock_expiry_refund";
pub const KIND_FULL: &str = "timelock_hashlock_expiry_refund";
pub const KIND_UNKNOWN: &str = "unknown";

pub const PATH_REDEEM: &str = "redeem";
pub const PATH_REFUND: &str = "refund";

/// Which of the two owners of a C4 / C5 coin the wallet plays (`u["c4_role"]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Redeem,
    Refund,
}

impl Role {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Redeem => PATH_REDEEM,
            Self::Refund => PATH_REFUND,
        }
    }
}

/// The zone a C5 spend falls in if it is mined in the NEXT block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zone {
    Locked,
    Redeem,
    Refund,
}

/// A previous output as the wallet knows it (the object row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevOut {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
    pub script_pubkey: Vec<u8>,
    pub condition_flag: u8,
    pub time_mode: Option<u8>,
    /// `lock_time` of C1 / C3 / C5, the expiry of C4.
    pub lock_time: Option<u64>,
    pub secret_hash: Option<[u8; 32]>,
    pub refund_script: Option<Vec<u8>>,
    /// The expiry of C5.
    pub expiry_time: Option<u64>,
    pub is_coinbase: bool,
    pub height: Option<u64>,
    /// A saved preimage.
    pub preimage: Option<Vec<u8>>,
}

impl PrevOut {
    #[must_use]
    pub fn txid_hex(&self) -> String {
        self.txid.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[must_use]
    pub fn time_fields(&self) -> TimeFields {
        TimeFields { condition_flag: self.condition_flag, time_mode: self.time_mode, lock_time: self.lock_time.and_then(|v| i64::try_from(v).ok()) }
    }
}

/// Does the wallet own the redeem / refund address of a two-owner coin (`redeem_wallet_address` / `refund_wallet_address`)?
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ownership {
    pub redeem: bool,
    pub refund: bool,
}

#[must_use]
pub fn is_refund_flag(flag: u8) -> bool {
    REFUND_FLAGS.contains(&flag)
}

/// `is_timelocked` for a [`PrevOut`] (C1, or the time part of C3).
#[must_use]
pub fn is_timelocked(p: &PrevOut, height: i64, block_time: i64) -> bool {
    time_is_locked(&p.time_fields(), height, block_time)
}

#[must_use]
pub fn utxo_kind(p: &PrevOut) -> &'static str {
    match p.condition_flag {
        0 => KIND_NORMAL,
        COND_FLAG_TIMELOCK => KIND_TIMELOCK,
        COND_FLAG_HASHLOCK => KIND_HASHLOCK,
        COND_FLAG_TIMELOCK_HASHLOCK => KIND_TIMELOCK_HASHLOCK,
        COND_FLAG_HASHLOCK_EXPIRY => KIND_HASHLOCK_EXPIRY,
        COND_FLAG_FULL => KIND_FULL,
        _ => KIND_UNKNOWN,
    }
}

#[must_use]
pub fn preimage_matches(preimage: &[u8], secret_hash: Option<&[u8; 32]>) -> bool {
    let Some(h) = secret_hash else { return false };
    if !(HASHLOCK_MIN_PREIMAGE_SIZE..=HASHLOCK_MAX_PREIMAGE_SIZE).contains(&preimage.len()) {
        return false;
    }
    let d = sha256(preimage);
    d.iter().zip(h.iter()).fold(0_u8, |a, (x, y)| a | (x ^ y)) == 0
}

/// True when the UTXO carries a saved preimage whose SHA-256 is its secret_hash.
#[must_use]
pub fn has_usable_preimage(p: &PrevOut) -> bool {
    p.preimage.as_deref().is_some_and(|pre| preimage_matches(pre, p.secret_hash.as_ref()))
}

fn mode_ok(m: Option<u8>) -> bool {
    matches!(m, Some(TIMELOCK_MODE_HEIGHT | TIMELOCK_MODE_TIMESTAMP))
}

/// A C4 UTXO with a usable expiry, a 32-byte secret_hash and a refund script.
#[must_use]
pub fn has_valid_expiry_part(p: &PrevOut) -> bool {
    p.lock_time.is_some() && mode_ok(p.time_mode) && p.secret_hash.is_some() && p.refund_script.as_ref().is_some_and(|r| !r.is_empty())
}

fn current_for(mode: Option<u8>, height: i64, block_time: i64) -> i128 {
    if mode == Some(TIMELOCK_MODE_HEIGHT) {
        i128::from(height) + 1
    } else {
        i128::from(block_time)
    }
}

fn redeem_open_i(current: i128, expiry: u64) -> bool {
    match (u64::try_from(current), u64::try_from(expiry)) {
        (Ok(c), Ok(e)) => redeem_open(c, e),
        _ => current < 0, // a negative clock is before any expiry
    }
}

/// The path a C4 spend takes if it is mined in the NEXT block.
#[must_use]
pub fn c4_open_path(p: &PrevOut, height: i64, block_time: i64) -> &'static str {
    let Some(expiry) = p.lock_time else { return PATH_REFUND };
    let cur = current_for(p.time_mode, height, block_time);
    if redeem_open_i(cur, expiry) {
        PATH_REDEEM
    } else {
        PATH_REFUND
    }
}

#[must_use]
pub fn c4_wallet_path(p: &PrevOut, own: Ownership, height: i64, block_time: i64) -> Option<Role> {
    if !has_valid_expiry_part(p) {
        return None;
    }
    match (c4_open_path(p, height, block_time), own) {
        (PATH_REDEEM, Ownership { redeem: true, .. }) => Some(Role::Redeem),
        (PATH_REFUND, Ownership { refund: true, .. }) => Some(Role::Refund),
        _ => None,
    }
}

/// A C5 UTXO with a usable shared clock, `lock_time <= expiry_time`, a 32-byte secret_hash and a refund script.
#[must_use]
pub fn has_valid_full_part(p: &PrevOut) -> bool {
    let (Some(l), Some(e)) = (p.lock_time, p.expiry_time) else { return false };
    l <= e && mode_ok(p.time_mode) && p.secret_hash.is_some() && p.refund_script.as_ref().is_some_and(|r| !r.is_empty())
}

/// The zone a C5 spend falls in if it is mined in the NEXT block.
#[must_use]
pub fn c5_open_zone(p: &PrevOut, height: i64, block_time: i64) -> Zone {
    let (Some(lock), Some(expiry)) = (p.lock_time, p.expiry_time) else { return Zone::Locked };
    let cur = current_for(p.time_mode, height, block_time);
    if cur < i128::from(lock) {
        return Zone::Locked;
    }
    if redeem_open_i(cur, expiry) {
        Zone::Redeem
    } else {
        Zone::Refund
    }
}

#[must_use]
pub fn c5_wallet_path(p: &PrevOut, own: Ownership, height: i64, block_time: i64) -> Option<Role> {
    if !has_valid_full_part(p) {
        return None;
    }
    match (c5_open_zone(p, height, block_time), own) {
        (Zone::Redeem, Ownership { redeem: true, .. }) => Some(Role::Redeem),
        (Zone::Refund, Ownership { refund: true, .. }) => Some(Role::Refund),
        _ => None,
    }
}

/// The path this wallet can play for a two-owner coin (C4 or C5) right now.
#[must_use]
pub fn refund_wallet_path(p: &PrevOut, height: i64, block_time: i64, redeem_owned: bool, refund_owned: bool) -> Option<Role> {
    let own = Ownership { redeem: redeem_owned, refund: refund_owned };
    match p.condition_flag {
        COND_FLAG_FULL => c5_wallet_path(p, own, height, block_time),
        COND_FLAG_HASHLOCK_EXPIRY => c4_wallet_path(p, own, height, block_time),
        _ => None,
    }
}

/// True for coins that are in the wallet but cannot be spent right now (what the Overview shows as "Locked").
#[must_use]
pub fn is_locked_utxo(p: &PrevOut, own: Ownership, height: i64, block_time: i64) -> bool {
    match utxo_kind(p) {
        KIND_NORMAL => false,
        KIND_TIMELOCK => is_timelocked(p, height, block_time),
        KIND_HASHLOCK => !has_usable_preimage(p),
        KIND_TIMELOCK_HASHLOCK => {
            if !super::timelock::has_valid_time_part(&p.time_fields()) {
                return true;
            }
            is_timelocked(p, height, block_time) || !has_usable_preimage(p)
        }
        KIND_HASHLOCK_EXPIRY | KIND_FULL => match refund_wallet_path(p, height, block_time, own.redeem, own.refund) {
            Some(Role::Refund) => false,
            Some(Role::Redeem) => !has_usable_preimage(p),
            None => true,
        },
        _ => true,
    }
}

/// `refund_open` re-exported for the callers that need the complement without importing the consensus module.
#[must_use]
pub fn refund_is_open(current: u64, expiry: u64) -> bool {
    refund_open(current, expiry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(flag: u8) -> PrevOut {
        PrevOut {
            txid: [1; 32],
            vout: 0,
            value: 1000,
            script_pubkey: vec![0],
            condition_flag: flag,
            time_mode: Some(1),
            lock_time: None,
            secret_hash: Some(sha256(b"s3cret")),
            refund_script: Some(vec![1]),
            expiry_time: None,
            is_coinbase: false,
            height: None,
            preimage: None,
        }
    }

    #[test]
    fn c2_unlocks_with_preimage() {
        let mut p = base(COND_FLAG_HASHLOCK);
        assert!(is_locked_utxo(&p, Ownership::default(), 0, 0));
        p.preimage = Some(b"s3cret".to_vec());
        assert!(!is_locked_utxo(&p, Ownership::default(), 0, 0));
        p.preimage = Some(b"wrong".to_vec());
        assert!(is_locked_utxo(&p, Ownership::default(), 0, 0));
    }

    #[test]
    fn c4_boundary_is_inclusive() {
        let mut p = base(COND_FLAG_HASHLOCK_EXPIRY);
        p.lock_time = Some(100);
        // next block = tip + 1: tip 99 -> block 100 == expiry -> still redeem
        assert_eq!(c4_open_path(&p, 99, 0), PATH_REDEEM);
        assert_eq!(c4_open_path(&p, 100, 0), PATH_REFUND);
        let own = Ownership { redeem: true, refund: true };
        assert_eq!(c4_wallet_path(&p, own, 100, 0), Some(Role::Refund));
        assert!(!is_locked_utxo(&p, own, 100, 0));
        assert!(is_locked_utxo(&p, Ownership::default(), 100, 0));
    }

    #[test]
    fn c5_zones() {
        let mut p = base(COND_FLAG_FULL);
        p.lock_time = Some(10);
        p.expiry_time = Some(20);
        assert_eq!(c5_open_zone(&p, 8, 0), Zone::Locked);
        assert_eq!(c5_open_zone(&p, 9, 0), Zone::Redeem);
        assert_eq!(c5_open_zone(&p, 19, 0), Zone::Redeem);
        assert_eq!(c5_open_zone(&p, 20, 0), Zone::Refund);
    }
}
