// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! MEMPOOL-ONLY standardness checks for newly created C4 / C5 outputs. Never a consensus rule: a block holding such an
//! output stays valid (the consensus layer judges a C4 / C5 output only when it is spent).

use crate::consensus::descriptors::pubkey_from_p2pk_script;
use crate::consensus::tx::{Condition, TimeMode, TxOut};

/// `LOCKTIME_THRESHOLD`: lock values below it are heights, at or above it timestamps.
pub const LOCKTIME_THRESHOLD: u64 = 500_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    P2pk,
    P2pkh,
    P2sh,
    P2wpkh,
    P2wsh,
}

#[must_use]
pub fn classify_owner_script(script: &[u8]) -> Option<OwnerKind> {
    if script.is_empty() {
        return None;
    }
    let n = script.len();
    if pubkey_from_p2pk_script(script).is_some() {
        return Some(OwnerKind::P2pk);
    }
    let at = |i: usize| script.get(i).copied();
    if n == 25
        && at(0) == Some(0x76)
        && at(1) == Some(0xa9)
        && at(2) == Some(0x14)
        && at(23) == Some(0x88)
        && at(24) == Some(0xac)
    {
        return Some(OwnerKind::P2pkh);
    }
    if n == 23 && at(0) == Some(0xa9) && at(1) == Some(0x14) && at(22) == Some(0x87) {
        return Some(OwnerKind::P2sh);
    }
    if n == 22 && at(0) == Some(0x00) && at(1) == Some(0x14) {
        return Some(OwnerKind::P2wpkh);
    }
    if n == 34 && at(0) == Some(0x00) && at(1) == Some(0x20) {
        return Some(OwnerKind::P2wsh);
    }
    None
}

fn redeem_owner_ok(script: &[u8]) -> bool {
    classify_owner_script(script).is_some()
}

/// # Errors
/// The reason text.
pub fn check_c4_output_policy(
    out: &TxOut,
    next_height: u64,
    last_block_time: u64,
) -> Result<(), String> {
    let Condition::HashLockExpiry {
        time_mode,
        expiry_time,
        refund_script,
        ..
    } = &out.condition
    else {
        return Ok(());
    };
    if !redeem_owner_ok(&out.script_pubkey) {
        return Err("C4 redeem owner must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH (other script types cannot carry the preimage; a P2WSH owner carries it as the second-to-last witness item)".to_string());
    }
    if !redeem_owner_ok(refund_script) {
        return Err("C4 refund_script must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH".to_string());
    }
    // the secret hash of a parsed output is always 32 bytes
    match time_mode {
        TimeMode::Height => {
            if *expiry_time >= LOCKTIME_THRESHOLD {
                return Err(
                    "C4 expiry looks like a timestamp but time_mode is block height".to_string(),
                );
            }
            if *expiry_time < next_height {
                return Err(format!(
                    "C4 expiry height {expiry_time} is already past (next block is {next_height}; the expiry is the last block where REDEEM is valid)"
                ));
            }
        }
        TimeMode::Timestamp => {
            if *expiry_time < LOCKTIME_THRESHOLD {
                return Err(
                    "C4 expiry looks like a block height but time_mode is timestamp".to_string(),
                );
            }
            if *expiry_time <= last_block_time {
                return Err("C4 expiry timestamp is not in the future".to_string());
            }
        }
    }
    Ok(())
}

/// # Errors
/// The reason text.
pub fn check_c5_output_policy(
    out: &TxOut,
    next_height: u64,
    last_block_time: u64,
) -> Result<(), String> {
    let Condition::Full {
        time_mode,
        lock_time,
        expiry_time,
        refund_script,
        ..
    } = &out.condition
    else {
        return Ok(());
    };
    if !redeem_owner_ok(&out.script_pubkey) {
        return Err("C5 redeem owner must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH (other script types cannot carry the preimage)".to_string());
    }
    if !redeem_owner_ok(refund_script) {
        return Err("C5 refund_script must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH".to_string());
    }
    if lock_time > expiry_time {
        return Err("C5 lock_time must not be after expiry_time".to_string());
    }
    match time_mode {
        TimeMode::Height => {
            if *lock_time >= LOCKTIME_THRESHOLD || *expiry_time >= LOCKTIME_THRESHOLD {
                return Err(
                    "C5 lock/expiry looks like a timestamp but time_mode is block height"
                        .to_string(),
                );
            }
            if *expiry_time < next_height {
                return Err(format!(
                    "C5 expiry height {expiry_time} is already past (next block is {next_height}; the expiry is the last block where REDEEM is valid)"
                ));
            }
        }
        TimeMode::Timestamp => {
            if *lock_time < LOCKTIME_THRESHOLD || *expiry_time < LOCKTIME_THRESHOLD {
                return Err(
                    "C5 lock/expiry looks like a block height but time_mode is timestamp"
                        .to_string(),
                );
            }
            if *expiry_time <= last_block_time {
                return Err("C5 expiry timestamp is not in the future".to_string());
            }
        }
    }
    Ok(())
}
