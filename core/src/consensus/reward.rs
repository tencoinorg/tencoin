// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A height outside every era pays 0. That is `INITIAL_BLOCK_REWARD >> k`, and 0 from era 33 on (`5_000_000_000 >> 32 == 1`,
//! `>> 33 == 0`). Domain: non-negative heights (`u64`).

use super::params::{HALVING_INTERVAL, INITIAL_BLOCK_REWARD};

/// Block subsidy in Teno at `height` (fees are not included).
#[must_use]
pub fn block_reward(height: u64) -> u64 {
    let era = height.checked_div(HALVING_INTERVAL).unwrap_or(0);
    u32::try_from(era)
        .ok()
        .and_then(|e| INITIAL_BLOCK_REWARD.checked_shr(e))
        .unwrap_or(0)
}
