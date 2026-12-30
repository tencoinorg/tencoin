// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The `BTreeMap` order IS that order.

use super::chainstate::Chainstate;
use super::codec::Outpoint;
use crate::consensus::hash::sha256;
use crate::consensus::tx::Condition;
use crate::consensus::validation::Coin;

/// CompactSize (the transaction format varint), shortest form.
fn compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xFD {
        out.push(u8::try_from(n).unwrap_or(0));
    } else if n <= 0xFFFF {
        out.push(0xFD);
        out.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
    } else if n <= 0xFFFF_FFFF {
        out.push(0xFE);
        out.extend_from_slice(&u32::try_from(n).unwrap_or(0).to_le_bytes());
    } else {
        out.push(0xFF);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// The digest record of one coin.
pub fn push_record(buf: &mut Vec<u8>, o: &Outpoint, c: &Coin) {
    buf.extend_from_slice(&o.0);
    buf.extend_from_slice(&o.1.to_le_bytes());
    buf.extend_from_slice(&c.spent.value.to_le_bytes());
    buf.extend_from_slice(&u32::try_from(c.height).unwrap_or(u32::MAX).to_le_bytes());
    buf.push(u8::from(c.is_coinbase));
    compact_size(
        buf,
        u64::try_from(c.spent.script_pubkey.len()).unwrap_or(u64::MAX),
    );
    buf.extend_from_slice(&c.spent.script_pubkey);
    let (flag, mode, lock, secret, refund, expiry): (u8, u8, u64, [u8; 32], &[u8], u64) =
        match &c.spent.condition {
            Condition::None => (0, 0, 0, [0; 32], &[], 0),
            Condition::TimeLock {
                time_mode,
                lock_time,
            } => (0xc1, time_mode.byte(), *lock_time, [0; 32], &[], 0),
            Condition::HashLock { secret_hash } => (0xc2, 0, 0, *secret_hash, &[], 0),
            Condition::TimeLockHashLock {
                time_mode,
                lock_time,
                secret_hash,
            } => (0xc3, time_mode.byte(), *lock_time, *secret_hash, &[], 0),
            Condition::HashLockExpiry {
                secret_hash,
                time_mode,
                expiry_time,
                refund_script,
            } => (
                0xc4,
                time_mode.byte(),
                *expiry_time,
                *secret_hash,
                refund_script.as_slice(),
                0,
            ),
            Condition::Full {
                time_mode,
                lock_time,
                secret_hash,
                expiry_time,
                refund_script,
            } => (
                0xc5,
                time_mode.byte(),
                *lock_time,
                *secret_hash,
                refund_script.as_slice(),
                *expiry_time,
            ),
        };
    buf.push(flag);
    if flag != 0 {
        buf.push(mode);
        buf.extend_from_slice(&lock.to_le_bytes());
        buf.extend_from_slice(&secret);
        compact_size(buf, u64::try_from(refund.len()).unwrap_or(u64::MAX));
        buf.extend_from_slice(refund);
        buf.extend_from_slice(&expiry.to_le_bytes());
    }
}

/// The digest of a set of coins that iterates in (txid, vout) order.
#[must_use]
pub fn digest_of<'a>(
    coins: impl Iterator<Item = (&'a Outpoint, &'a Coin)>,
) -> ([u8; 32], usize, u128) {
    let mut buf = Vec::new();
    let mut n = 0_usize;
    let mut total: u128 = 0;
    for (o, c) in coins {
        push_record(&mut buf, o, c);
        n = n.saturating_add(1);
        total = total.saturating_add(u128::from(c.spent.value));
    }
    (sha256(&buf), n, total)
}

/// The digest of a chainstate: (digest, number of coins, total value).
#[must_use]
pub fn chainstate_digest(s: &Chainstate) -> ([u8; 32], usize, u128) {
    digest_of(s.iter())
}
