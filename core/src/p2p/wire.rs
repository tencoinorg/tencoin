// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Frame: `magic u32 LE | type u8 | length u32 LE | sha256d(payload)[..4] | payload` (13-byte header).
//!
//! `unpack_all` is what the node's receive loop actually calls, and it differs from `unpack` in one way that matters: it stops
//! at the first step that yields no message and does NOT apply the offset `unpack` returned. A wrong magic or a bad checksum
//! therefore never advances the buffer.

use super::protocol::{max_payload, TENCOIN_MAGIC};
use crate::consensus::hash::sha256d;
use core::fmt;

/// Size of the frame header.
pub const HEADER_SIZE: usize = 13;

/// `OversizedMessage`: the header announced more than the type allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OversizedMessage {
    pub msg_type: u8,
    pub size: u32,
}

impl fmt::Display for OversizedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match super::protocol::msg_name(self.msg_type) {
            Some(name) => write!(f, "{name}")?,
            None => write!(f, "{}", self.msg_type)?,
        }
        write!(f, " payload of {} bytes exceeds the limit", self.size)
    }
}

impl core::error::Error for OversizedMessage {}

/// Result of one `unpack` step: `message` is `None` for "incomplete" and for the two "skip" cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub message: Option<(u8, Vec<u8>)>,
    pub new_offset: usize,
}

/// One frame ready to send.
#[must_use]
pub fn pack(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_SIZE.saturating_add(payload.len()));
    out.extend_from_slice(&TENCOIN_MAGIC.to_le_bytes());
    out.push(msg_type);
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&checksum(payload));
    out.extend_from_slice(payload);
    out
}

fn checksum(payload: &[u8]) -> [u8; 4] {
    let h = sha256d(payload);
    [
        h.first().copied().unwrap_or(0),
        h.get(1).copied().unwrap_or(0),
        h.get(2).copied().unwrap_or(0),
        h.get(3).copied().unwrap_or(0),
    ]
}

/// `P2PMessage.unpack(data, offset)`.
///
/// # Errors
/// `OversizedMessage` when the declared length is above the cap of the type (raised before the checksum is looked at).
pub fn unpack(data: &[u8], offset: usize) -> Result<Step, OversizedMessage> {
    let incomplete = Step {
        message: None,
        new_offset: offset,
    };
    let Some(header_end) = offset.checked_add(HEADER_SIZE) else {
        return Ok(incomplete);
    };
    let Some(header) = data.get(offset..header_end) else {
        return Ok(incomplete);
    };
    let magic = u32::from_le_bytes(arr4(header, 0));
    if magic != TENCOIN_MAGIC {
        return Ok(Step {
            message: None,
            new_offset: offset.saturating_add(1),
        });
    }
    let msg_type = header.get(4).copied().unwrap_or(0);
    let payload_len = u32::from_le_bytes(arr4(header, 5));
    let want = arr4(header, 9);
    if payload_len > max_payload(msg_type) {
        return Err(OversizedMessage {
            msg_type,
            size: payload_len,
        });
    }
    let Ok(len) = usize::try_from(payload_len) else {
        return Ok(incomplete);
    };
    let Some(total_end) = header_end.checked_add(len) else {
        return Ok(incomplete);
    };
    let Some(payload) = data.get(header_end..total_end) else {
        return Ok(incomplete); // not fully buffered
    };
    if checksum(payload) != want {
        // bad checksum: skip the header only, not the payload
        return Ok(Step {
            message: None,
            new_offset: header_end,
        });
    }
    Ok(Step {
        message: Some((msg_type, payload.to_vec())),
        new_offset: total_end,
    })
}

fn arr4(b: &[u8], at: usize) -> [u8; 4] {
    let mut out = [0_u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = at
            .checked_add(i)
            .and_then(|k| b.get(k))
            .copied()
            .unwrap_or(0);
    }
    out
}

/// The result of `unpack_all`: the complete messages (type, payload) and the bytes that are left over.
pub type Unpacked = (Vec<(u8, Vec<u8>)>, Vec<u8>);

/// `P2PMessage.unpack_all(data)`: the complete messages at the front of `data` and the rest.
/// Stops at the first step without a message and returns everything from the offset reached so far, unchanged
/// (see the module text: the offset a skip step returned is not applied).
///
/// # Errors
pub fn unpack_all(data: &[u8]) -> Result<Unpacked, OversizedMessage> {
    let mut messages = Vec::new();
    let mut offset = 0_usize;
    while offset < data.len() {
        let step = unpack(data, offset)?;
        match step.message {
            Some(m) => {
                messages.push(m);
                offset = step.new_offset;
            }
            None => break,
        }
    }
    Ok((messages, data.get(offset..).unwrap_or(&[]).to_vec()))
}
