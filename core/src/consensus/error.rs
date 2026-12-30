// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The only error type of the primitives.

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsensusError {
    VarintOffsetOutOfRange,
    VarintTruncated,
}

impl ConsensusError {
    #[must_use]
    pub const fn error_kind(&self) -> &'static str {
        match self {
            Self::VarintOffsetOutOfRange | Self::VarintTruncated => "ValueError",
        }
    }
}

impl fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VarintOffsetOutOfRange => f.write_str("varint offset out of range"),
            Self::VarintTruncated => f.write_str("varint truncated"),
        }
    }
}

impl core::error::Error for ConsensusError {}
