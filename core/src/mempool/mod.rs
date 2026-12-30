// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Everything here is POLICY: a different rule never makes a block invalid. The consensus functions it calls are those of
//! `consensus::` (spend rules, signature check, dust rule).
//!
//! The pool is pure in-memory state with the clock and the chain passed in (no wall clock, no I/O, no database): the
//! persistence of `mempool.db` is a separate decision and is not part of this module.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

pub mod fee;
pub mod orphans;
pub mod policy;
pub mod pool;

/// `MAX_MEMPOOL_SIZE_MB`
pub const MAX_MEMPOOL_SIZE_MB: usize = 300;
/// `MAX_MEMPOOL_TX_COUNT`
pub const MAX_MEMPOOL_TX_COUNT: usize = 50_000;
/// `MIN_RELAY_FEE` (Teno)
pub const MIN_RELAY_FEE: i128 = 0;
/// `MEMPOOL_EXPIRY_SECONDS`
pub const MEMPOOL_EXPIRY_SECONDS: i64 = 72 * 3600;
/// `MAX_MEMPOOL_ANCESTORS`
pub const MAX_MEMPOOL_ANCESTORS: usize = 25;
/// `MAX_MEMPOOL_DESCENDANTS`
pub const MAX_MEMPOOL_DESCENDANTS: usize = 25;
/// `MAX_ORPHAN_TXS`
pub const MAX_ORPHAN_TXS: usize = 100;
/// `MAX_ORPHAN_TX_BYTES`
pub const MAX_ORPHAN_TX_BYTES: usize = 100_000;
/// `ORPHAN_TX_EXPIRY_SECONDS`
pub const ORPHAN_TX_EXPIRY_SECONDS: i64 = 20 * 60;
pub const MEMPOOL_COINBASE_MATURITY: i128 = 100;

#[must_use]
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `den` must not be zero (every caller divides by `max(1, ..)` or a count it has checked).
///
/// Both operands below 2^53 (every fee, size and count of this node) take the exact IEEE division. Larger operands take a
/// 64-bit quotient with a sticky bit, converted once (correct rounding); a denominator of 2^64 or more is not used by any caller
/// and falls back to the plain float division.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn ratio_f64(num: u128, den: u128) -> f64 {
    const EXACT: u128 = 1 << 53;
    if den == 0 || num == 0 {
        return 0.0;
    }
    if num < EXACT && den < EXACT {
        return num as f64 / den as f64;
    }
    let nb = i64::from(128_u32.saturating_sub(num.leading_zeros()));
    let db = i64::from(128_u32.saturating_sub(den.leading_zeros()));
    if db > 64 {
        return num as f64 / den as f64;
    }
    // s: shift so that the quotient has 64 or 65 bits
    let s = 64_i64.saturating_sub(nb).saturating_add(db);
    let shifted = if s >= 0 {
        u32::try_from(s)
            .ok()
            .and_then(|k| num.checked_shl(k))
            .map(|n| (n, den))
    } else {
        u32::try_from(s.saturating_neg())
            .ok()
            .and_then(|k| den.checked_shl(k))
            .map(|d| (num, d))
    };
    let Some((n2, d2)) = shifted else {
        return num as f64 / den as f64;
    };
    let (Some(mut q), Some(r)) = (n2.checked_div(d2), n2.checked_rem(d2)) else {
        return 0.0;
    };
    let mut sticky = r != 0;
    let mut exp = s.saturating_neg();
    if q >> 64 != 0 {
        sticky = sticky || q & 1 != 0;
        q >>= 1;
        exp = exp.saturating_add(1);
    }
    let mut q64 = u64::try_from(q).unwrap_or(u64::MAX);
    if sticky {
        q64 |= 1;
    }
    q64 as f64 * 2.0_f64.powi(i32::try_from(exp).unwrap_or(0))
}
