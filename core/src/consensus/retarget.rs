// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The owner's request to change the activation height or the limit is NOT implemented here: it is a consensus change that is
//! documented in `RETARGET_REQUEST_ANALYSIS.md` and waits for a decision and for mainnet data.
//!
//! All arithmetic is exact integer arithmetic (`BigUint` for the target), no floating point.

use num_bigint::BigUint;
use num_traits::CheckedDiv;

use super::params::{
    BITCOIN_RETARGET_FACTOR, BLOCK_TIME_TARGET_NEW, DIFFICULTY_ADJUSTMENT_INTERVAL,
    POW_BITS_INITIAL,
};
use super::pow::{bits_to_target, target_to_bits_u32};

const fn mul_or_zero(a: u64, b: u64) -> u64 {
    match a.checked_mul(b) {
        Some(v) => v,
        None => 0,
    }
}

/// `expected_time = DIFFICULTY_ADJUSTMENT_INTERVAL * BLOCK_TIME_TARGET_NEW` (604,800 seconds).
pub const EXPECTED_TIMESPAN: u64 =
    mul_or_zero(DIFFICULTY_ADJUSTMENT_INTERVAL, BLOCK_TIME_TARGET_NEW);

/// `min_time = expected_time // BITCOIN_RETARGET_FACTOR`.
const MIN_TIMESPAN: u64 = match EXPECTED_TIMESPAN.checked_div(BITCOIN_RETARGET_FACTOR) {
    Some(v) => v,
    None => 0,
};

/// `max_time = expected_time * BITCOIN_RETARGET_FACTOR`.
const MAX_TIMESPAN: u64 = mul_or_zero(EXPECTED_TIMESPAN, BITCOIN_RETARGET_FACTOR);

/// * `actual = end_ts - start_ts` (may be negative), clamped to `[expected/4, expected*4]`;
/// * `new_target = bits_to_target(base_bits) * actual // expected` (integer, floor);
/// * `new_target` is capped at `bits_to_target(POW_BITS_INITIAL)` (difficulty 2, not Bitcoin's limit);
/// * result `target_to_bits(new_target)`.
///
/// Returns `None` only if the compact form does not fit 32 bits. That cannot happen, because the target is capped at
/// `0x7fff80 << 200`, whose compact size is 28; it is reported instead of being hidden.
#[must_use]
pub fn bitcoin_style_bits(start_ts: u32, end_ts: u32, base_bits: u32) -> Option<u32> {
    let actual = i128::from(end_ts).saturating_sub(i128::from(start_ts));
    let clamped = actual
        .max(i128::from(MIN_TIMESPAN))
        .min(i128::from(MAX_TIMESPAN));
    let actual_u = u64::try_from(clamped).unwrap_or(MIN_TIMESPAN);
    let old_target = bits_to_target(base_bits);
    let scaled = old_target * BigUint::from(actual_u);
    let mut new_target = scaled.checked_div(&BigUint::from(EXPECTED_TIMESPAN))?;
    let max_target = bits_to_target(POW_BITS_INITIAL);
    if new_target > max_target {
        new_target = max_target;
    }
    target_to_bits_u32(&new_target)
}

/// The heights of the two blocks whose timestamps feed the retarget of the block at `height`, or `None` when `height`
/// is not a period boundary (`height % 2016 != 0`: the required bits are then the parent's bits). `(first, last)` is
/// `(height - 2016, height - 1)`. Height 0 (genesis, a constant) has no window.
#[must_use]
pub fn retarget_window(height: u64) -> Option<(u64, u64)> {
    if height == 0 || height.checked_rem(DIFFICULTY_ADJUSTMENT_INTERVAL)? != 0 {
        return None;
    }
    Some((
        height.checked_sub(DIFFICULTY_ADJUSTMENT_INTERVAL)?,
        height.checked_sub(1)?,
    ))
}

/// `required_bits(height, prev_bits)`: inside a period the parent's bits, at a boundary the retarget of the window. Height 0 is
/// outside the domain and returns `None`.
#[must_use]
pub fn required_bits(height: u64, prev_bits: u32, window: Option<(u32, u32, u32)>) -> Option<u32> {
    if height == 0 {
        return None;
    }
    match retarget_window(height) {
        None => Some(prev_bits),
        Some(_) => {
            let (start_ts, end_ts, end_bits) = window?;
            bitcoin_style_bits(start_ts, end_ts, end_bits)
        }
    }
}
