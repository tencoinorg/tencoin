// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The caller checks the height; this module answers the target question.
//!
//! Rule here (owner decision 2026-10-27, option B in `R8_EXCEPTIONS.md`): **accept iff `target != 0` and
//! `MIN_DIFFICULTY_NUMERATOR * target <= unit`**, where `target = bits_to_target(bits)` and `unit = bits_to_target(DIFFICULTY_1_BITS)`.
//! No float is used in the consensus module.
//!
//! What is established, and what is not:
//! *  The input of the rule is the `u32` `bits` field of a block header.
//!   * The two rules are NOT equal for integer targets that no `bits` value produces (`t = unit/2 + 1`). Such a target cannot
//!     reach this function, which takes a `u32`.

use super::params::{DIFFICULTY_1_BITS, MIN_DIFFICULTY_NUMERATOR};
use super::pow::bits_to_target;
use num_bigint::BigUint;
use num_traits::Zero;

#[must_use]
pub fn meets_minimum_difficulty(bits: u32) -> bool {
    let target = bits_to_target(bits);
    if target.is_zero() {
        return false;
    }
    let unit = bits_to_target(DIFFICULTY_1_BITS);
    target * BigUint::from(MIN_DIFFICULTY_NUMERATOR) <= unit
}

// ------------------------------------------------------------------------------------------------------ main chain rules (1.0.0)

/// The easiest target a block may have: difficulty 1, as in Bitcoin.
pub const POW_LIMIT_BITS: u32 = 0x1d00_ffff;

/// From this height on a block must be at least as hard as the automatic retarget asks. It is the first retarget height after
/// the last historical block that was easier than the formula (heights 6048 to 12095 were mined faster than every 5 minutes at
/// difficulty 1).
pub const RETARGET_ENFORCED_HEIGHT: u64 = 12_096;

/// Blocks 4 to 8 of the chain were mined below difficulty 1 (`bits` 0x1d0fffff). Exactly these blocks are accepted at their
/// heights, whatever the difficulty rules say.
pub const PINNED_BLOCKS: [(u64, &str); 5] = [
    (4, "00000008372f9a6a361c8f77aa0e54f0646247ba13817f2d238294008faed283"),
    (5, "00000007bbd856722c95a68aa68f9decbd602a8f64fc84f51ff1532b5f4cbdc3"),
    (6, "00000003b9eea67c87bd1490b9f31aa36147c9b8e4d31fab79404e6e20493f15"),
    (7, "0000000f09009005261475f304619e1c9e87761dc5446533b0be847b2df7036c"),
    (8, "0000000b19573bd44c1c17c73aa7085df38353175eae37db0e053db30d7d4bbc"),
];

/// The compact target a block at `height` must reach: the same for all blocks of a 2016 block period, computed from the period
/// before it. `header_at` gives `(timestamp, bits)` of an earlier block of the same chain; `None` when one is missing.
///
/// `new target = average target of the previous period * its duration / (2016 * 5 minutes)`, the duration limited to a quarter
/// and four times the expected one, never easier than difficulty 1. With every block at the required difficulty the average is
/// that difficulty (Bitcoin's rule); taking the average keeps a single unusually hard block from deciding the next period.
#[must_use]
pub fn chain_required_bits(height: u64, header_at: &dyn Fn(u64) -> Option<(u32, u32)>) -> Option<u32> {
    let interval = super::params::DIFFICULTY_ADJUSTMENT_INTERVAL;
    let boundary = height - height % interval;
    if boundary == 0 {
        return Some(POW_LIMIT_BITS);
    }
    let first = boundary - interval;
    let mut sum = BigUint::zero();
    for h in first..boundary {
        sum += bits_to_target(header_at(h)?.1);
    }
    let expected = interval * super::params::BLOCK_TIME_TARGET_NEW;
    let span = i64::from(header_at(boundary - 1)?.0) - i64::from(header_at(first)?.0);
    let span = u64::try_from(span).unwrap_or(0).clamp(expected / 4, expected * 4);
    let target = (sum / BigUint::from(interval) * BigUint::from(span) / BigUint::from(expected)).min(bits_to_target(POW_LIMIT_BITS));
    super::pow::target_to_bits_u32(&target)
}

/// The difficulty rules of the main chain for one block.
///
/// # Errors
/// Why the block is refused.
pub fn check_chain_difficulty(height: u64, block_hash_hex: &str, bits: u32, header_at: &dyn Fn(u64) -> Option<(u32, u32)>) -> Result<(), String> {
    if height == 0 {
        return Ok(());
    }
    if let Some((_, pinned)) = PINNED_BLOCKS.iter().find(|(h, _)| *h == height) {
        return if block_hash_hex == *pinned { Ok(()) } else { Err(format!("Only block {pinned} is valid at height {height}")) };
    }
    let target = bits_to_target(bits);
    if target.is_zero() || target > bits_to_target(POW_LIMIT_BITS) {
        return Err(format!("Difficulty (bits=0x{bits:08x}) is below the minimum of 1"));
    }
    if height >= RETARGET_ENFORCED_HEIGHT {
        if let Some(required) = chain_required_bits(height, header_at) {
            if target > bits_to_target(required) {
                return Err(format!("Difficulty (bits=0x{bits:08x}) is below the required bits=0x{required:08x} at height {height}"));
            }
        }
    }
    Ok(())
}
