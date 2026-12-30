// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! In a `revNNNNN.dat` file a record is `magic(4) | size(4, LE) | payload | sha256d(block_hash | payload)`; the checksum binds
//! the payload to its block.

use super::blockfile::{MAGIC, RECORD_HEADER_SIZE};
use super::chainstate::Undo;
use super::codec::{
    coin_bytes, decode_coin, get_bytes, get_outpoint, get_varint, put_len_bytes, put_outpoint,
    put_varint, CodecError,
};
use crate::consensus::hash::sha256d;

/// The payload of an undo record.
#[must_use]
pub fn encode_undo(u: &Undo) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, u64::try_from(u.spent.len()).unwrap_or(u64::MAX));
    for (o, coin) in &u.spent {
        put_outpoint(&mut out, o);
        match coin {
            Some(c) => put_len_bytes(&mut out, &coin_bytes(c)),
            None => put_len_bytes(&mut out, &[]),
        }
    }
    out
}

/// Strict inverse of [`encode_undo`]: truncation, trailing bytes and a damaged coin are errors.
///
/// # Errors
/// [`CodecError`].
pub fn decode_undo(payload: &[u8]) -> Result<Undo, CodecError> {
    let (count, mut at) = get_varint(payload, 0)?;
    let mut spent = Vec::new();
    for _ in 0..count {
        let (o, next) = get_outpoint(payload, at)?;
        let (raw, next) = get_bytes(payload, next)?;
        at = next;
        let coin = if raw.is_empty() {
            None
        } else {
            Some(decode_coin(raw)?)
        };
        spent.push((o, coin));
    }
    if at != payload.len() {
        return Err(CodecError::TrailingBytes);
    }
    Ok(Undo { spent })
}

/// The whole record as it is written to a `rev` file.
#[must_use]
pub fn undo_record(block_hash: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    v.extend_from_slice(payload);
    v.extend_from_slice(&checksum(block_hash, payload));
    v
}

/// `sha256d(block_hash | payload)`.
#[must_use]
pub fn checksum(block_hash: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(payload.len().saturating_add(32));
    buf.extend_from_slice(block_hash);
    buf.extend_from_slice(payload);
    sha256d(&buf)
}

/// Why an undo record on disk is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoRecordError {
    /// No record header (magic) at the position.
    NoHeader,
    /// The size field is absurd.
    AbsurdSize,
    /// The record is cut short.
    CutShort,
    /// The checksum does not match.
    BadChecksum,
}

/// The payload of the record that starts at `pos` of `data` (`read_undo`), checked against its checksum.
///
/// # Errors
/// [`UndoRecordError`].
pub fn read_undo_record<'a>(
    data: &'a [u8],
    pos: usize,
    block_hash: &[u8; 32],
    max_size: usize,
) -> Result<&'a [u8], UndoRecordError> {
    let head = data
        .get(pos..pos.saturating_add(RECORD_HEADER_SIZE))
        .ok_or(UndoRecordError::NoHeader)?;
    let (m, s) = head.split_at(4);
    if m != MAGIC {
        return Err(UndoRecordError::NoHeader);
    }
    let size = s
        .try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| UndoRecordError::NoHeader)?;
    let size = usize::try_from(size).map_err(|_| UndoRecordError::AbsurdSize)?;
    if size > max_size {
        return Err(UndoRecordError::AbsurdSize);
    }
    let body_start = pos.saturating_add(RECORD_HEADER_SIZE);
    let body = data
        .get(body_start..body_start.saturating_add(size).saturating_add(32))
        .ok_or(UndoRecordError::CutShort)?;
    let (payload, sum) = body.split_at(size);
    if sum != checksum(block_hash, payload) {
        return Err(UndoRecordError::BadChecksum);
    }
    Ok(payload)
}
