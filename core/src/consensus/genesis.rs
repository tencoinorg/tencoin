// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The canonical mainnet genesis block, built from the constants in [`super::params`].
//!
//! The header's merkle field is the string `GENESIS_MERKLE` byte-reversed, i.e. the digest the coinbase transaction really has
//! in display order; nothing here "fixes" it. The block is the same block that is the first record of every `blk00000.dat` of
//! the chain.

use super::block::{Block, ParserFlavor};
use super::params::{
    GENESIS_BITS, GENESIS_COINBASE_TX_HEX, GENESIS_HASH, GENESIS_MERKLE, GENESIS_NONCE,
    GENESIS_TIMESTAMP, GENESIS_VERSION,
};

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(core::str::from_utf8(c).ok()?, 16).ok())
        .collect()
}

/// The serialized genesis block (80-byte header, count 1, the coinbase transaction), or `None` if the constants are broken.
#[must_use]
pub fn genesis_raw() -> Option<Vec<u8>> {
    let mut merkle = unhex(GENESIS_MERKLE)?;
    merkle.reverse();
    let tx = unhex(GENESIS_COINBASE_TX_HEX)?;
    let mut raw = Vec::with_capacity(tx.len().saturating_add(81));
    raw.extend_from_slice(&GENESIS_VERSION.to_le_bytes());
    raw.extend_from_slice(&[0_u8; 32]); // GENESIS_PREV_HASH is 64 zeros
    raw.extend_from_slice(&merkle);
    raw.extend_from_slice(&GENESIS_TIMESTAMP.to_le_bytes());
    raw.extend_from_slice(&GENESIS_BITS.to_le_bytes());
    raw.extend_from_slice(&GENESIS_NONCE.to_le_bytes());
    raw.push(1); // one transaction
    raw.extend_from_slice(&tx);
    Some(raw)
}

/// The canonical genesis hash in display order (`GENESIS_HASH` decoded).
#[must_use]
pub fn genesis_hash() -> Option<[u8; 32]> {
    unhex(GENESIS_HASH)?.try_into().ok()
}

/// The canonical genesis block and its serialization. `None` when the block built from the constants does not hash to
/// `GENESIS_HASH`.
#[must_use]
pub fn canonical_genesis() -> Option<(Block, Vec<u8>)> {
    let raw = genesis_raw()?;
    let (block, used) = Block::parse(&raw, 0, ParserFlavor::Wire).ok()?;
    if used != raw.len() || Some(block.hash()) != genesis_hash() {
        return None;
    }
    Some((block, raw))
}
