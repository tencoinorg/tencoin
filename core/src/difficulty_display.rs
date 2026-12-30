// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! **This module is NOT part of the consensus module** (`src/consensus/`, rule R8: no float there). Nothing that decides
//! whether a block is valid may call it. The consensus verdict is the integer rule in
//! `consensus::difficulty::meets_minimum_difficulty` (owner decision 2026-10-27, option B of `R8_EXCEPTIONS.md`). What is kept
//! here, and why:
//!
//! A direct `as f64` conversion of both operands would round twice, so [`ratio_to_f64`] divides exactly in big integers and
//! rounds once. IEEE-754 binary64 addition and comparison are exactly specified in Rust, so the values are deterministic.

use crate::consensus::params::{DIFFICULTY_1_BITS, MIN_DIFFICULTY_NUMERATOR};
use crate::consensus::pow::bits_to_target;
use num_bigint::BigUint;
use num_traits::{CheckedDiv, Zero};

pub const MIN_DIFFICULTY_SLACK: f64 = 1e-12;

/// `MIN_DIFFICULTY` as a binary64 (`2.0`). Display and cross-check only.
pub const MIN_DIFFICULTY_F64: f64 = 2.0;

const MANTISSA_BITS: i64 = 53;
const MIN_NORMAL_EXP: i64 = -1022;
const MAX_EXP: i64 = 1023;

/// The binary64 nearest to `n / d` (ties to even), computed from the exact quotient. `n == 0` gives `0.0`. Results below the
/// smallest subnormal round to `0.0`.
#[must_use]
pub fn ratio_to_f64(n: &BigUint, d: &BigUint) -> Option<f64> {
    if d.is_zero() {
        return None;
    }
    if n.is_zero() {
        return Some(0.0);
    }
    let n_bits = i64::try_from(n.bits()).ok()?;
    let d_bits = i64::try_from(d.bits()).ok()?;
    // The quotient lies in (2**(k-1), 2**(k+1)). Scale so that the integer quotient `q` has 55..=57 bits:
    // at least two bits more than a binary64 mantissa, so one rounding step is enough.
    let k = n_bits.checked_sub(d_bits)?;
    let s = 56_i64.checked_sub(k)?;
    let (num, den) = if s >= 0 {
        (n << usize::try_from(s).ok()?, d.clone())
    } else {
        (n.clone(), d << usize::try_from(s.checked_neg()?).ok()?)
    };
    let q = num.checked_div(&den)?;
    let sticky = (&q * &den) != num; // the remainder is not zero
    let l = i64::try_from(q.bits()).ok()?;
    // exponent of the leading bit of the true quotient: 2**e2 <= n/d < 2**(e2+1)
    let e2 = l.checked_sub(1)?.checked_sub(s)?;
    // number of mantissa bits that exist at this exponent (53 for normal numbers, fewer for subnormals)
    let precision = if e2 >= MIN_NORMAL_EXP {
        MANTISSA_BITS
    } else {
        MANTISSA_BITS.checked_add(e2.checked_sub(MIN_NORMAL_EXP)?)?
    };
    if precision < 0 {
        return Some(0.0); // below half of the smallest subnormal
    }
    let drop = usize::try_from(l.checked_sub(precision)?).ok()?; // >= 2
    let kept = &q >> drop;
    let low = &q - (&kept << drop);
    let half = BigUint::from(1_u8) << drop.checked_sub(1)?;
    let round_up = low > half || (low == half && (sticky || kept.bit(0)));
    let rounded = if round_up {
        kept + BigUint::from(1_u8)
    } else {
        kept
    };
    let mut m = u64::try_from(rounded).ok()?; // at most 2**53
    if e2 >= MIN_NORMAL_EXP {
        let mut exp = e2;
        if m >= 1_u64 << 53 {
            // rounding carried into a new power of two
            m >>= 1;
            exp = exp.checked_add(1)?;
        }
        if exp > MAX_EXP {
            return None;
        }
        let biased = u64::try_from(exp.checked_add(MAX_EXP)?).ok()?;
        let frac = m & ((1_u64 << 52) - 1);
        Some(f64::from_bits((biased << 52) | frac))
    } else {
        // subnormal: the value is m * 2**-1074, and m == 2**52 is exactly the smallest normal number
        Some(f64::from_bits(m))
    }
}

/// `difficulty_from_bits`: `unit / target`, `0.0` if `target <= 0`.
#[must_use]
pub fn difficulty_from_bits(bits: u32) -> f64 {
    let unit = bits_to_target(DIFFICULTY_1_BITS);
    let target = bits_to_target(bits);
    if target.is_zero() {
        return 0.0;
    }
    ratio_to_f64(&unit, &target).unwrap_or(0.0)
}

#[must_use]
pub fn meets_minimum_difficulty_float(bits: u32) -> bool {
    // The difficulty is never NaN, so `>=` is exactly `not <`.
    difficulty_from_bits(bits) + MIN_DIFFICULTY_SLACK >= MIN_DIFFICULTY_F64
}

/// The integer minimum used by the consensus rule, as the same number (guards that the two forms use the same `2`).
#[must_use]
pub fn min_difficulty_numerator_as_f64() -> f64 {
    f64::from(u32::try_from(MIN_DIFFICULTY_NUMERATOR).unwrap_or(u32::MAX))
}

/// The shortest decimal digit string (no trailing zeros) that reads back as the positive finite `ax`, with its scientific
/// exponent (`value = d.ddd * 10^exp`).
fn shortest_digits(ax: f64) -> (String, i32) {
    let reads_back = |digits: u128, e10: i32, p: usize| -> bool {
        let shift = i32::try_from(p).unwrap_or(0);
        format!("{digits}e{}", e10.saturating_sub(shift))
            .parse::<f64>()
            .is_ok_and(|back| back == ax)
    };
    for p in 0..=17_usize {
        let t = format!("{ax:.p$e}");
        let (mantissa, exp_text) = t.split_once('e').unwrap_or((t.as_str(), "0"));
        let e10: i32 = exp_text.parse().unwrap_or(0);
        let d_text: String = mantissa.chars().filter(char::is_ascii_digit).collect();
        let Ok(d) = d_text.parse::<u128>() else {
            continue;
        };
        let lowest = 10_u128.pow(u32::try_from(p).unwrap_or(0));
        let highest = lowest.saturating_mul(10).saturating_sub(1);
        let chosen = [Some(d), d.checked_add(1), d.checked_sub(1)]
            .into_iter()
            .flatten()
            .filter(|c| (lowest..=highest).contains(c))
            .find(|c| reads_back(*c, e10, p));
        if let Some(c) = chosen {
            let text = c.to_string();
            let trimmed = text.trim_end_matches('0');
            let digits = if trimmed.is_empty() { "0" } else { trimmed };
            return (digits.to_string(), e10);
        }
    }
    let t = format!("{ax:e}");
    let (mantissa, exp_text) = t.split_once('e').unwrap_or((t.as_str(), "0"));
    (
        mantissa.chars().filter(char::is_ascii_digit).collect(),
        exp_text.parse().unwrap_or(0),
    )
}

#[must_use]
pub fn float_text(x: f64) -> String {
    if x.is_nan() {
        return "nan".to_string();
    }
    if x.is_infinite() {
        return if x < 0.0 { "-inf" } else { "inf" }.to_string();
    }
    let negative = x.is_sign_negative();
    let sign = if negative { "-" } else { "" };
    if x == 0.0 {
        return format!("{sign}0.0");
    }
    let (digits, exp) = shortest_digits(x.abs());
    let body = if (-4..16).contains(&exp) {
        if exp >= 0 {
            let int_len = usize::try_from(exp).unwrap_or(0).saturating_add(1);
            let padded = if digits.len() < int_len {
                format!(
                    "{digits}{}",
                    "0".repeat(int_len.saturating_sub(digits.len()))
                )
            } else {
                digits.clone()
            };
            let (int_part, frac_part) = padded.split_at(int_len);
            let frac = if frac_part.is_empty() { "0" } else { frac_part };
            format!("{int_part}.{frac}")
        } else {
            let zeros = usize::try_from(exp.unsigned_abs())
                .unwrap_or(0)
                .saturating_sub(1);
            format!("0.{}{digits}", "0".repeat(zeros))
        }
    } else {
        let (first, rest) = digits.split_at(1.min(digits.len()));
        let mant = if rest.is_empty() {
            first.to_string()
        } else {
            format!("{first}.{rest}")
        };
        let esign = if exp < 0 { '-' } else { '+' };
        format!("{mant}e{esign}{:02}", exp.unsigned_abs())
    };
    format!("{sign}{body}")
}
