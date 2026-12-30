// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A TMSG transaction has an `OP_RETURN` output whose data payload starts with the ASCII bytes `TMSG`.
//!
//! Behaviours copied exactly from `op_return_payload` (they are not what a push parser would do):
//! * A script that is empty, or whose first byte is not `OP_RETURN`, has no payload (`None`).
//! * A bare `OP_RETURN` has the empty payload.
//! *  Opcode `1..=0x4B` is a direct push, `0x4C` / `0x4D` / `0x4E` are `PUSHDATA1/2/4` with a 1/2/4-byte little-endian length.
//! * `PUSHDATA1` needs 3 bytes in the script, `PUSHDATA2` 4, `PUSHDATA4` 6; with fewer, the script falls through to the
//!   non-standard branch, as does opcode `0` and any opcode above `0x4E`.
//! * The non-standard branch returns everything after the `OP_RETURN` byte, INCLUDING the byte at index 1 (`spk[1:]`).

use super::params::{DUST_LIMIT, DUST_LIMIT_HEIGHT, OP_RETURN, TMSG_DUST_LIMIT, TMSG_MAGIC};
use super::tx::Transaction;

fn slice_clamped(spk: &[u8], start: usize, len: usize) -> &[u8] {
    let from = start.min(spk.len());
    let to = start.saturating_add(len).min(spk.len());
    spk.get(from..to).unwrap_or(&[])
}

/// A little-endian length of `n` bytes at `spk[2..2 + n]`; `None` when the script is shorter.
fn le_len(spk: &[u8], n: usize) -> Option<usize> {
    let bytes = spk.get(2..2_usize.checked_add(n)?)?;
    let mut v: u64 = 0;
    for (i, b) in bytes.iter().enumerate() {
        v |= u64::from(*b).checked_shl(u32::try_from(i.checked_mul(8)?).ok()?)?;
    }
    Some(usize::try_from(v).unwrap_or(usize::MAX))
}

/// `op_return_payload`: the data pushed by an `OP_RETURN` script, `None` when the script is not an `OP_RETURN`.
#[must_use]
pub fn op_return_payload(script_pubkey: &[u8]) -> Option<&[u8]> {
    if script_pubkey.first() != Some(&OP_RETURN) {
        return None;
    }
    let Some(op) = script_pubkey.get(1).copied() else {
        return Some(&[]); // a bare OP_RETURN
    };
    let n = script_pubkey.len();
    match op {
        1..=0x4b => Some(slice_clamped(script_pubkey, 2, usize::from(op))),
        0x4c if n >= 3 => {
            let len = le_len(script_pubkey, 1)?;
            Some(slice_clamped(script_pubkey, 3, len))
        }
        0x4d if n >= 4 => {
            let len = le_len(script_pubkey, 2)?;
            Some(slice_clamped(script_pubkey, 4, len))
        }
        0x4e if n >= 6 => {
            let len = le_len(script_pubkey, 4)?;
            Some(slice_clamped(script_pubkey, 6, len))
        }
        _ => Some(script_pubkey.get(1..).unwrap_or(&[])),
    }
}

/// `is_tmsg_script`: an `OP_RETURN` payload that starts with `TMSG`.
#[must_use]
pub fn is_tmsg_script(script_pubkey: &[u8]) -> bool {
    op_return_payload(script_pubkey).is_some_and(|p| p.starts_with(&TMSG_MAGIC))
}

/// `is_tmsg_tx`: a non-coinbase transaction with at least one TMSG output.
#[must_use]
pub fn is_tmsg_tx(tx: &Transaction) -> bool {
    !tx.is_coinbase() && tx.vout.iter().any(|o| is_tmsg_script(&o.script_pubkey))
}

/// `dust_limit_for_tx(tx, height)`: `0` below `DUST_LIMIT_HEIGHT`; otherwise 1 Teno for a TMSG transaction and `DUST_LIMIT` for any
/// other. `height = None` means "current rules" (the dust minimum applies).
#[must_use]
pub fn dust_limit_for_tx(tx: &Transaction, height: Option<u64>) -> u64 {
    if height.is_some_and(|h| h < DUST_LIMIT_HEIGHT) {
        return 0;
    }
    if is_tmsg_tx(tx) {
        TMSG_DUST_LIMIT
    } else {
        DUST_LIMIT
    }
}

/// What `tmsg_info` reports about a TMSG output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmsgInfo {
    /// The byte after the magic, if there is one.
    pub version: Option<u8>,
    pub payload_size: usize,
    pub payload: Vec<u8>,
}

/// `tmsg_info`: `None` unless the script is a TMSG `OP_RETURN`.
#[must_use]
pub fn tmsg_info(script_pubkey: &[u8]) -> Option<TmsgInfo> {
    let payload = op_return_payload(script_pubkey)?;
    if !payload.starts_with(&TMSG_MAGIC) {
        return None;
    }
    Some(TmsgInfo {
        version: payload.get(TMSG_MAGIC.len()).copied(),
        payload_size: payload.len(),
        payload: payload.to_vec(),
    })
}

/// What `tmsg_summary` reports about a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmsgSummary {
    pub vout: usize,
    pub version: Option<u8>,
    pub payload_size: usize,
    pub dust_limit: u64,
}

/// `tmsg_summary`: the first TMSG output of a TMSG transaction, `None` for any other transaction.
#[must_use]
pub fn tmsg_summary(tx: &Transaction) -> Option<TmsgSummary> {
    if !is_tmsg_tx(tx) {
        return None;
    }
    tx.vout.iter().enumerate().find_map(|(n, o)| {
        tmsg_info(&o.script_pubkey).map(|i| TmsgSummary {
            vout: n,
            version: i.version,
            payload_size: i.payload_size,
            dust_limit: TMSG_DUST_LIMIT,
        })
    })
}
