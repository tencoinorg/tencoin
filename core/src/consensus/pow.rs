// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! With a 32-bit `bits` the exponent is 0..=255, so a target can reach `0xffffff << 8 * 252` (2040 bits). `target_to_bits` is a
//! literal port function, not Bitcoin's `GetCompact`.
//!
//! Domain: `bits` is a `u32` (a header field).

use num_bigint::BigUint;
use num_traits::{CheckedDiv, One, Zero};

/// `bits_to_target`: `exponent = bits >> 24`, `mantissa = bits & 0xffffff`;
/// `exponent <= 3`: `mantissa >> 8*(3-exponent)`, else `mantissa << 8*(exponent-3)`.
#[must_use]
pub fn bits_to_target(bits: u32) -> BigUint {
    let exponent = bits.checked_shr(24).unwrap_or(0);
    let mantissa = bits & 0x00ff_ffff;
    if exponent <= 3 {
        let shift = 3_u32.saturating_sub(exponent).saturating_mul(8);
        BigUint::from(mantissa.checked_shr(shift).unwrap_or(0))
    } else {
        let shift = exponent.saturating_sub(3).saturating_mul(8);
        // `shift` is at most 8 * 252 = 2016, so the conversion cannot fail.
        BigUint::from(mantissa) << usize::try_from(shift).unwrap_or(0)
    }
}

/// `target_to_bits`, a literal port.
///
/// * `0 -> 0`.
/// * `size` = number of bytes of the target. `size > 3`: the mantissa is the first 3 bytes (big endian);
///   otherwise the target's own bytes, right-padded with zero bytes to 3 bytes.
/// * If `mantissa & 0x800000`: `mantissa >>= 8; size += 1`. Result: `(size << 24) | mantissa`.
#[must_use]
pub fn target_to_bits(target: &BigUint) -> BigUint {
    if target.is_zero() {
        return BigUint::zero();
    }
    let bytes = target.to_bytes_be();
    let size = bytes.len();
    let mut mantissa: u32 = 0;
    for i in 0..3_usize {
        mantissa = (mantissa << 8) | u32::from(bytes.get(i).copied().unwrap_or(0));
    }
    let mut size_out = BigUint::from(size);
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        size_out += BigUint::one();
    }
    (size_out << 24_usize) | BigUint::from(mantissa)
}

/// Like [`target_to_bits`] but `None` when the result does not fit a header's `u32` `bits`.
#[must_use]
pub fn target_to_bits_u32(target: &BigUint) -> Option<u32> {
    u32::try_from(target_to_bits(target)).ok()
}

/// `work_from_bits`: `(1 << 256) // (target + 1)`. Up to `2**256` (for `target == 0`), so 257 bits.
#[must_use]
pub fn work_from_bits(bits: u32) -> BigUint {
    let target = bits_to_target(bits);
    let denominator = target + BigUint::one();
    // `denominator >= 1`, so the division is always defined; `unwrap_or_default` only satisfies the lint.
    (BigUint::one() << 256_usize)
        .checked_div(&denominator)
        .unwrap_or_default()
}
