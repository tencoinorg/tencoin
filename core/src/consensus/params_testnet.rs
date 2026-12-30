// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Tencoin **testnet** parameters, as far as the owner has given them.
//!
//! `tests/known_answers_owner_supplied.rs` checks that they are consistent with each other (hash, txid, merkle root, target,
//! proof of work).
//!
//! **Not defined yet** (the owner has not given them, so nothing is invented): network magic, default ports, DNS seeds, WIF and
//! xpub/xprv version bytes, datadir sub-directory, difficulty and retarget rules, maturity, and the mining or relay policy of
//! the testnet. The testnet is off by default and is switched on by hand, like Bitcoin Core's `-testnet` (owner decision; the
//! switch itself belongs to the node, not here).

/// P2PKH version byte (addresses start with `t`).
pub const TESTNET_P2PKH_VERSION: u8 = 0x7F;
/// P2SH version byte.
pub const TESTNET_P2SH_VERSION: u8 = 0x01;
/// Bech32 human-readable part.
pub const TESTNET_HRP: &str = "tt";

/// Genesis header fields.
pub const TESTNET_GENESIS_VERSION: u32 = 1;
pub const TESTNET_GENESIS_TIMESTAMP: u32 = 1_792_911_307;
pub const TESTNET_GENESIS_BITS: u32 = 0x1c33_3300;
pub const TESTNET_GENESIS_NONCE: u32 = 602_059_974;
/// Block hash and coinbase txid / merkle root in display order (byte-reversed `sha256d`).
pub const TESTNET_GENESIS_HASH: &str =
    "00000000145989f070231c6dca2ee46e61efc23e44f32a9dcf97e789019a8c88";
pub const TESTNET_GENESIS_MERKLE: &str =
    "a86b409efbd43417dc5d2357f7f925789eb26a93803b78b216463f02008c3725";
/// Target of `TESTNET_GENESIS_BITS`, 64 hex digits.
pub const TESTNET_GENESIS_TARGET: &str =
    "0000000033330000000000000000000000000000000000000000000000000000";
/// The 80 raw header bytes and the 127 raw coinbase transaction bytes, hex.
pub const TESTNET_GENESIS_HEADER_HEX: &str = "01000000000000000000000000000000000000000000000000000000000000000000000025378c00023f4616b2783b80936ab29e7825f9f757235ddc1734d4fb9e406ba8cba7dd6a0033331cc6b4e223";
pub const TESTNET_GENESIS_COINBASE_TX_HEX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff2a54656e636f696e207072657365727665732076616c756520667265656c7920e2809420546573746e6574ffffffff0100f2052a010000001976a914bfd1da16e7210a0f9d4dff741176b3326b57d1a788ac00000000";
/// Coinbase script text (UTF-8, contains an em dash) and the single output.
pub const TESTNET_GENESIS_COINBASE_MESSAGE: &str =
    "Tencoin preserves value freely \u{2014} Testnet";
pub const TESTNET_GENESIS_REWARD_TENOS: u64 = 5_000_000_000;
pub const TESTNET_GENESIS_MINER_HASH160: &str = "bfd1da16e7210a0f9d4dff741176b3326b57d1a7";
/// The miner address the owner gave (P2PKH, version `0x7F`).
pub const TESTNET_GENESIS_MINER_ADDRESS: &str = "tQQrWCQcey9YwTJRnjHFymUrvpnnjwAw4i";
