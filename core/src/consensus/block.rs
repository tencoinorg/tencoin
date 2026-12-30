// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! *  The header is 80 bytes: `version u32 | prev_hash 32 | merkle_root 32 | timestamp u32 | bits u32 | nonce u32`, all
//!   integers little-endian and unsigned.
//! * Block hash = `sha256d(header)`, byte-reversed (display order). The proof-of-work test compares that value, read as a big
//!   endian integer, with a target (`<=`).
//! *  The block parser reads the header, a varint transaction count and that many transactions with the transaction parser; it
//!   returns the end offset and does not require the buffer to end there. A count is never used to allocate.
//! *  They are identical except for the text of the truncated-header error: `block header truncated` against `Block header
//!   truncated`. [`ParserFlavor`] picks the text.

use num_bigint::BigUint;

use super::hash::sha256d;
use super::pow::bits_to_target;
use super::tx::{parse_tx, Transaction, TxError};
use super::varint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserFlavor {
    /// Error text `block header truncated`.
    Wire,
    /// Error text `Block header truncated`.
    Storage,
}

/// Why a header or a block did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockError {
    /// Fewer than 80 bytes from the offset on.
    HeaderTruncated(ParserFlavor),
    Tx(TxError),
}

impl BlockError {
    #[must_use]
    pub const fn error_kind(&self) -> &'static str {
        "ValueError"
    }

    /// The exact exception text.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::HeaderTruncated(ParserFlavor::Wire) => "block header truncated".to_string(),
            Self::HeaderTruncated(ParserFlavor::Storage) => "Block header truncated".to_string(),
            Self::Tx(e) => e.message(),
        }
    }
}

impl core::fmt::Display for BlockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message())
    }
}

impl core::error::Error for BlockError {}

impl From<TxError> for BlockError {
    fn from(e: TxError) -> Self {
        Self::Tx(e)
    }
}

/// The 80-byte block header. `prev_block_hash` and `merkle_root` are in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub prev_block_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub timestamp: u32,
    pub bits: u32,
    pub nonce: u32,
}

/// A block: a header and its transactions, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

fn reversed(mut h: [u8; 32]) -> [u8; 32] {
    h.reverse();
    h
}

impl BlockHeader {
    /// `serialize()`: the 80 header bytes.
    #[must_use]
    pub fn serialize(&self) -> [u8; 80] {
        let mut out = [0_u8; 80];
        let mut v = Vec::with_capacity(80);
        v.extend_from_slice(&self.version.to_le_bytes());
        v.extend(self.prev_block_hash.iter().rev());
        v.extend(self.merkle_root.iter().rev());
        v.extend_from_slice(&self.timestamp.to_le_bytes());
        v.extend_from_slice(&self.bits.to_le_bytes());
        v.extend_from_slice(&self.nonce.to_le_bytes());
        for (slot, b) in out.iter_mut().zip(v) {
            *slot = b;
        }
        out
    }

    /// `hash_bytes()`: the raw `sha256d` of the header (NOT reversed).
    #[must_use]
    pub fn hash_bytes(&self) -> [u8; 32] {
        sha256d(&self.serialize())
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        reversed(self.hash_bytes())
    }

    #[must_use]
    pub fn meets_target(&self, target: &BigUint) -> bool {
        BigUint::from_bytes_be(&self.hash()) <= *target
    }

    #[must_use]
    pub fn meets_own_target(&self) -> bool {
        self.meets_target(&bits_to_target(self.bits))
    }

    /// # Errors
    /// [`BlockError::HeaderTruncated`] when fewer than 80 bytes remain.
    pub fn parse(
        buf: &[u8],
        off: usize,
        flavor: ParserFlavor,
    ) -> Result<(Self, usize), BlockError> {
        let err = BlockError::HeaderTruncated(flavor);
        let end = off.checked_add(80).ok_or(err)?;
        let raw = buf.get(off..end).ok_or(err)?;
        let field = |from: usize, len: usize| raw.get(from..from.saturating_add(len)).ok_or(err);
        let u32_at = |from: usize| -> Result<u32, BlockError> {
            <[u8; 4]>::try_from(field(from, 4)?)
                .map(u32::from_le_bytes)
                .map_err(|_| err)
        };
        let h32 = |from: usize| -> Result<[u8; 32], BlockError> {
            <[u8; 32]>::try_from(field(from, 32)?)
                .map(reversed)
                .map_err(|_| err)
        };
        Ok((
            Self {
                version: u32_at(0)?,
                prev_block_hash: h32(4)?,
                merkle_root: h32(36)?,
                timestamp: u32_at(68)?,
                bits: u32_at(72)?,
                nonce: u32_at(76)?,
            },
            end,
        ))
    }
}

impl Block {
    /// `hash()`: the header hash in display order.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        self.header.hash()
    }

    /// `serialize()`: header, canonical varint count, each transaction (`Transaction::serialize`, witness if flagged).
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.header.serialize());
        varint::encode_into(
            &mut out,
            u64::try_from(self.transactions.len()).unwrap_or(u64::MAX),
        );
        for t in &self.transactions {
            out.extend_from_slice(&t.serialize());
        }
        out
    }

    /// `get_coinbase_transaction()`: the first transaction, if any (no check that it is a coinbase).
    #[must_use]
    pub fn coinbase_transaction(&self) -> Option<&Transaction> {
        self.transactions.first()
    }

    /// `is_coinbase_only()`: exactly one transaction.
    #[must_use]
    pub fn is_coinbase_only(&self) -> bool {
        self.transactions.len() == 1
    }

    /// Returns the block and the offset after it; later bytes are ignored.
    ///
    /// # Errors
    pub fn parse(
        buf: &[u8],
        off: usize,
        flavor: ParserFlavor,
    ) -> Result<(Self, usize), BlockError> {
        let (header, next) = BlockHeader::parse(buf, off, flavor)?;
        let (count, mut at) = varint::decode(buf, next).map_err(TxError::from)?;
        let mut transactions = Vec::new();
        for _ in 0..count {
            let (t, end) = parse_tx(buf, at)?;
            transactions.push(t);
            at = end;
        }
        Ok((
            Self {
                header,
                transactions,
            },
            at,
        ))
    }
}
