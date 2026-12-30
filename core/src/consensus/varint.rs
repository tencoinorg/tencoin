// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! * `encode` always writes the canonical (shortest) form.
//! *  `decode` is **lenient**: `FD 19 00` decodes to 25 like `19` does. Only a missing or truncated encoding is an error. The
//!   decoded value is not required to be minimal; callers that need the canonical form get it by re-serializing (this is why
//!   `txid` is computed from the re-serialized transaction).
//! *  Domain: `u64` values and `usize` offsets.

use super::error::ConsensusError;

/// Canonical encoding of `value`.
#[must_use]
pub fn encode(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    encode_into(&mut out, value);
    out
}

/// Appends the canonical encoding of `value` to `out`.
pub fn encode_into(out: &mut Vec<u8>, value: u64) {
    if let Ok(small) = u8::try_from(value) {
        if small < 0xfd {
            out.push(small);
            return;
        }
    }
    if let Ok(v) = u16::try_from(value) {
        out.push(0xfd);
        out.extend_from_slice(&v.to_le_bytes());
    } else if let Ok(v) = u32::try_from(value) {
        out.push(0xfe);
        out.extend_from_slice(&v.to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

/// Reads `N` bytes at `start`, or `None` when the buffer is too short.
fn take<const N: usize>(buf: &[u8], start: usize) -> Option<[u8; N]> {
    let end = start.checked_add(N)?;
    let bytes = buf.get(start..end)?;
    <[u8; N]>::try_from(bytes).ok()
}

/// Decodes the varint at `off`. Returns `(value, offset after the varint)`.
///
/// # Errors
pub fn decode(buf: &[u8], off: usize) -> Result<(u64, usize), ConsensusError> {
    let first = *buf.get(off).ok_or(ConsensusError::VarintOffsetOutOfRange)?;
    // `checked_add` keeps the lint (and the proof) simple.
    let body = off
        .checked_add(1)
        .ok_or(ConsensusError::VarintOffsetOutOfRange)?;
    let truncated = ConsensusError::VarintTruncated;
    match first {
        0..=0xfc => Ok((u64::from(first), body)),
        0xfd => {
            let b = take::<2>(buf, body).ok_or(truncated)?;
            Ok((
                u64::from(u16::from_le_bytes(b)),
                body.checked_add(2).ok_or(truncated)?,
            ))
        }
        0xfe => {
            let b = take::<4>(buf, body).ok_or(truncated)?;
            Ok((
                u64::from(u32::from_le_bytes(b)),
                body.checked_add(4).ok_or(truncated)?,
            ))
        }
        0xff => {
            let b = take::<8>(buf, body).ok_or(truncated)?;
            Ok((u64::from_le_bytes(b), body.checked_add(8).ok_or(truncated)?))
        }
    }
}
