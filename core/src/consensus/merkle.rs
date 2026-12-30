// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! * No leaves: 32 zero bytes (`"0" * 64`).
//! *  An odd level duplicates its last element. One leaf: the root is that leaf. There is no check for the duplicate-subtree
//!   mutation (CVE-2012-2459 style).
//! *  Domain: 32-byte hashes.

use super::hash::sha256d;

fn reversed(h: &[u8; 32]) -> [u8; 32] {
    let mut r = *h;
    r.reverse();
    r
}

/// Merkle root of `txids` (display order in, display order out).
#[must_use]
pub fn merkle_root(txids: &[[u8; 32]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = txids.iter().map(reversed).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let (left, right) = match pair {
                [l, r] => (l, r),
                [l] => (l, l),
                _ => break,
            };
            let mut joined = [0_u8; 64];
            let (a, b) = joined.split_at_mut(32);
            a.copy_from_slice(left);
            b.copy_from_slice(right);
            next.push(sha256d(&joined));
        }
        level = next;
    }
    level.first().map_or([0_u8; 32], reversed)
}
