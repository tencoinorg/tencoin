// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::sync::atomic::{AtomicUsize, Ordering};

/// `(name, suffix, Teno per unit, decimals)`.
pub const UNITS: [(&str, &str, u64, usize); 4] = [("TEC", "TEC", 100_000_000, 8), ("mTEC", "mTEC", 100_000, 5), ("uTEC (bits)", "uTEC", 100, 2), ("Teno", "Teno", 1, 0)];

static CURRENT: AtomicUsize = AtomicUsize::new(0);

pub fn set_unit(name: &str) {
    let t = name.trim().to_lowercase();
    let idx = UNITS.iter().position(|u| u.0.to_lowercase() == t || u.1.to_lowercase() == t).unwrap_or(0);
    CURRENT.store(idx, Ordering::Relaxed);
}

#[must_use]
pub fn current_name() -> &'static str {
    UNITS[CURRENT.load(Ordering::Relaxed)].0
}

#[must_use]
pub fn suffix() -> &'static str {
    UNITS[CURRENT.load(Ordering::Relaxed)].1
}

#[must_use]
pub fn per_unit() -> u64 {
    UNITS[CURRENT.load(Ordering::Relaxed)].2
}

#[must_use]
pub fn decimals() -> usize {
    UNITS[CURRENT.load(Ordering::Relaxed)].3
}

/// `1,234.50000000 TEC`: exact integer arithmetic, thousands separators in the whole part.
#[must_use]
pub fn format_amount(teno: i128) -> String {
    format!("{} {}", format_plain(teno), suffix())
}

#[must_use]
pub fn format_plain(teno: i128) -> String {
    let per = i128::from(per_unit());
    let dec = decimals();
    let neg = teno < 0;
    let a = teno.unsigned_abs();
    let whole = a / per.unsigned_abs();
    let frac = a % per.unsigned_abs();
    let digits = whole.to_string();
    let mut grouped = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(c);
    }
    let sign = if neg { "-" } else { "" };
    if dec == 0 {
        format!("{sign}{grouped}")
    } else {
        format!("{sign}{grouped}.{frac:0dec$}")
    }
}

/// Text typed in the current unit -> Teno (exact); `None` when it is not a number or has too many decimals.
#[must_use]
pub fn parse_amount(text: &str) -> Option<u64> {
    let t = text.trim().replace(',', "");
    if t.is_empty() {
        return None;
    }
    let (whole, frac) = t.split_once('.').unwrap_or((&t, ""));
    if !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) || frac.len() > decimals() || (whole.is_empty() && frac.is_empty()) {
        return None;
    }
    let whole_v: u64 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
    let mut frac_padded = frac.to_owned();
    while frac_padded.len() < decimals() {
        frac_padded.push('0');
    }
    let frac_v: u64 = if frac_padded.is_empty() { 0 } else { frac_padded.parse().ok()? };
    whole_v.checked_mul(per_unit())?.checked_add(frac_v)
}
