// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! `expiry` is the LAST height or timestamp at which the REDEEM path is still valid (inclusive); the REFUND path
//! opens at the very next one. For every `current` exactly one of the two holds. `current` is the height
//! (time mode 0x01) or the block timestamp (0x02) of the block that holds the spend.

/// REDEEM is valid while `current <= expiry`.
#[must_use]
pub const fn redeem_open(current: u64, expiry: u64) -> bool {
    current <= expiry
}

/// REFUND is valid from `expiry + 1` on: `current > expiry`.
#[must_use]
pub const fn refund_open(current: u64, expiry: u64) -> bool {
    current > expiry
}
