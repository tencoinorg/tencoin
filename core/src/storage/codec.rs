// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The node's OWN storage encoding of a coin and the LEB128 varint it uses.
//!
//! Tag `0` standard (no fields); `1` C1 `u8 time_mode, varint lock`; `2` C2 `secret(32)`; `3` C3 `u8 mode, varint lock,
//! secret(32)`; The decoder is strict: a varint must be shortest-form, a `time_mode` must be 1 or 2, a flag byte must be 0..=1,
//! and no byte may follow the coin. Anything else is an error, so decoding is the exact inverse of encoding (round trip in both
//! directions).

use crate::consensus::spend::Spent;
use crate::consensus::tx::{Condition, TimeMode};
use crate::consensus::validation::Coin;

/// Why a stored value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// The bytes end inside a value.
    Truncated,
    /// A varint longer than 10 bytes or above `u64::MAX`.
    VarintTooLong,
    /// A varint that is not in shortest form.
    NonCanonical,
    /// Bytes after the value.
    TrailingBytes,
    /// An unknown condition tag.
    BadTag(u8),
    /// A `time_mode` other than 1 or 2.
    BadTimeMode(u8),
    /// A flag byte other than 0 or 1.
    BadFlag(u8),
    /// A length that does not fit memory.
    BadLength,
}

impl std::fmt::Display for CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for CodecError {}

pub fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(u8::try_from(n & 0x7F).unwrap_or(0) | 0x80);
        n >>= 7;
    }
    out.push(u8::try_from(n).unwrap_or(0));
}

/// Read a LEB128 varint at `pos`; returns the value and the position after it. Shortest form only.
///
/// # Errors
/// [`CodecError`].
pub fn get_varint(buf: &[u8], pos: usize) -> Result<(u64, usize), CodecError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut at = pos;
    loop {
        let b = *buf.get(at).ok_or(CodecError::Truncated)?;
        at = at.checked_add(1).ok_or(CodecError::Truncated)?;
        let low = u64::from(b & 0x7F);
        if shift >= 64 || (shift == 63 && low > 1) {
            return Err(CodecError::VarintTooLong);
        }
        result |= low << shift;
        if b & 0x80 == 0 {
            if b == 0 && shift != 0 {
                return Err(CodecError::NonCanonical);
            }
            return Ok((result, at));
        }
        shift = shift.checked_add(7).ok_or(CodecError::VarintTooLong)?;
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_varint(out, u64::try_from(b.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(b);
}

/// Append the v1 encoding of `coin`.
pub fn encode_coin(out: &mut Vec<u8>, coin: &Coin) {
    put_varint(out, coin.height);
    out.push(u8::from(coin.is_coinbase));
    put_varint(out, coin.spent.value);
    put_bytes(out, &coin.spent.script_pubkey);
    match &coin.spent.condition {
        Condition::None => out.push(0),
        Condition::TimeLock {
            time_mode,
            lock_time,
        } => {
            out.push(1);
            out.push(time_mode.byte());
            put_varint(out, *lock_time);
        }
        Condition::HashLock { secret_hash } => {
            out.push(2);
            out.extend_from_slice(secret_hash);
        }
        Condition::TimeLockHashLock {
            time_mode,
            lock_time,
            secret_hash,
        } => {
            out.push(3);
            out.push(time_mode.byte());
            put_varint(out, *lock_time);
            out.extend_from_slice(secret_hash);
        }
        Condition::HashLockExpiry {
            secret_hash,
            time_mode,
            expiry_time,
            refund_script,
        } => {
            out.push(4);
            out.extend_from_slice(secret_hash);
            out.push(time_mode.byte());
            put_varint(out, *expiry_time);
            put_bytes(out, refund_script);
        }
        Condition::Full {
            time_mode,
            lock_time,
            secret_hash,
            expiry_time,
            refund_script,
        } => {
            out.push(5);
            out.push(time_mode.byte());
            put_varint(out, *lock_time);
            out.extend_from_slice(secret_hash);
            put_varint(out, *expiry_time);
            put_bytes(out, refund_script);
        }
    }
}

/// The v1 encoding of `coin`.
#[must_use]
pub fn coin_bytes(coin: &Coin) -> Vec<u8> {
    let mut v = Vec::new();
    encode_coin(&mut v, coin);
    v
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, CodecError> {
        let (v, next) = get_varint(self.buf, self.pos)?;
        self.pos = next;
        Ok(v)
    }
    fn byte(&mut self) -> Result<u8, CodecError> {
        let b = *self.buf.get(self.pos).ok_or(CodecError::Truncated)?;
        self.pos = self.pos.checked_add(1).ok_or(CodecError::Truncated)?;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(CodecError::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let n = usize::try_from(self.varint()?).map_err(|_| CodecError::BadLength)?;
        Ok(self.take(n)?.to_vec())
    }
    fn secret(&mut self) -> Result<[u8; 32], CodecError> {
        let mut a = [0_u8; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(a)
    }
    fn mode(&mut self) -> Result<TimeMode, CodecError> {
        let b = self.byte()?;
        TimeMode::from_byte(b).ok_or(CodecError::BadTimeMode(b))
    }
}

fn decode_coin_at(r: &mut Reader<'_>) -> Result<Coin, CodecError> {
    let height = r.varint()?;
    let is_coinbase = match r.byte()? {
        0 => false,
        1 => true,
        b => return Err(CodecError::BadFlag(b)),
    };
    let value = r.varint()?;
    let script_pubkey = r.bytes()?;
    let condition = match r.byte()? {
        0 => Condition::None,
        1 => Condition::TimeLock {
            time_mode: r.mode()?,
            lock_time: r.varint()?,
        },
        2 => Condition::HashLock {
            secret_hash: r.secret()?,
        },
        3 => Condition::TimeLockHashLock {
            time_mode: r.mode()?,
            lock_time: r.varint()?,
            secret_hash: r.secret()?,
        },
        4 => Condition::HashLockExpiry {
            secret_hash: r.secret()?,
            time_mode: r.mode()?,
            expiry_time: r.varint()?,
            refund_script: r.bytes()?,
        },
        5 => Condition::Full {
            time_mode: r.mode()?,
            lock_time: r.varint()?,
            secret_hash: r.secret()?,
            expiry_time: r.varint()?,
            refund_script: r.bytes()?,
        },
        t => return Err(CodecError::BadTag(t)),
    };
    Ok(Coin {
        spent: Spent {
            script_pubkey,
            value,
            condition,
        },
        height,
        is_coinbase,
    })
}

/// Decode one coin that fills `buf` exactly.
///
/// # Errors
/// [`CodecError`].
pub fn decode_coin(buf: &[u8]) -> Result<Coin, CodecError> {
    let mut r = Reader { buf, pos: 0 };
    let c = decode_coin_at(&mut r)?;
    if r.pos != buf.len() {
        return Err(CodecError::TrailingBytes);
    }
    Ok(c)
}

/// An outpoint: the txid in display order and the output index.
pub type Outpoint = ([u8; 32], u32);

/// Append `txid(32) | varint(vout)`.
pub fn put_outpoint(out: &mut Vec<u8>, o: &Outpoint) {
    out.extend_from_slice(&o.0);
    put_varint(out, u64::from(o.1));
}

/// Read an outpoint at `pos`.
///
/// # Errors
/// [`CodecError`].
pub fn get_outpoint(buf: &[u8], pos: usize) -> Result<(Outpoint, usize), CodecError> {
    let end = pos.checked_add(32).ok_or(CodecError::Truncated)?;
    let mut txid = [0_u8; 32];
    txid.copy_from_slice(buf.get(pos..end).ok_or(CodecError::Truncated)?);
    let (vout, next) = get_varint(buf, end)?;
    let vout = u32::try_from(vout).map_err(|_| CodecError::BadLength)?;
    Ok(((txid, vout), next))
}

/// A length-prefixed byte string at `pos`.
///
/// # Errors
/// [`CodecError`].
pub fn get_bytes(buf: &[u8], pos: usize) -> Result<(&[u8], usize), CodecError> {
    let (n, at) = get_varint(buf, pos)?;
    let n = usize::try_from(n).map_err(|_| CodecError::BadLength)?;
    let end = at.checked_add(n).ok_or(CodecError::Truncated)?;
    Ok((buf.get(at..end).ok_or(CodecError::Truncated)?, end))
}

/// Append a length-prefixed byte string.
pub fn put_len_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_bytes(out, b);
}
