// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Chain parameters and protocol constants, in one module.
//!
//! Only constants that a consensus or address rule reads are here; GUI, file-name, mempool-policy and peer-management constants
//! belong to the later phases that use them.

// ---- units, supply, rewards ----

/// `TENOS_PER_TEC`
pub const TENOS_PER_TEC: u64 = 100_000_000;
/// `INITIAL_BLOCK_REWARD`
pub const INITIAL_BLOCK_REWARD: u64 = 5_000_000_000;
/// `MAX_SUPPLY`
pub const MAX_SUPPLY: u64 = 1_000_000_000_000_000;
/// `HALVING_INTERVAL`
pub const HALVING_INTERVAL: u64 = 100_000;
/// `COINBASE_MATURITY`
pub const COINBASE_MATURITY: u64 = 100;

// ---- proof of work and difficulty ----

/// `BLOCK_TIME_TARGET_OLD`
pub const BLOCK_TIME_TARGET_OLD: u64 = 120;
/// `BLOCK_TIME_TARGET_NEW`
pub const BLOCK_TIME_TARGET_NEW: u64 = 300;
/// `DIFFICULTY_ADJUSTMENT_INTERVAL`
pub const DIFFICULTY_ADJUSTMENT_INTERVAL: u64 = 2016;
/// `DIFFICULTY_START_BLOCK`
pub const DIFFICULTY_START_BLOCK: u64 = 12_096;
/// `BITCOIN_RETARGET_HEIGHT`
pub const BITCOIN_RETARGET_HEIGHT: u64 = 20_160;
/// `BITCOIN_RETARGET_FACTOR`
pub const BITCOIN_RETARGET_FACTOR: u64 = 4;
/// `MIN_DIFFICULTY_HEIGHT`
pub const MIN_DIFFICULTY_HEIGHT: u64 = 14_000;
/// `MAX_DIFFICULTY_ADJUSTMENT_FACTOR`
pub const MAX_DIFFICULTY_ADJUSTMENT_FACTOR: u64 = 2;
/// `MIN_DIFFICULTY_ADJUSTMENT_FACTOR`
pub const MIN_DIFFICULTY_ADJUSTMENT_FACTOR: u64 = 2;
/// `MEDIAN_TIME_SPAN`
pub const MEDIAN_TIME_SPAN: u64 = 11;
/// `POW_BITS_INITIAL`
pub const POW_BITS_INITIAL: u32 = 0x1c7fff80;
/// `DIFFICULTY_1_BITS`
pub const DIFFICULTY_1_BITS: u32 = 0x1cffff00;
/// `MIN_DIFFICULTY` as an integer.
pub const MIN_DIFFICULTY_NUMERATOR: u64 = 2;

// ---- output policy and conditional outputs ----

/// `DUST_LIMIT`
pub const DUST_LIMIT: u64 = 546;
/// `DUST_LIMIT_HEIGHT`
pub const DUST_LIMIT_HEIGHT: u64 = 20_000;
/// `TMSG_DUST_LIMIT`
pub const TMSG_DUST_LIMIT: u64 = 1;
/// `TMSG_FEE_RATE`
pub const TMSG_FEE_RATE: u64 = 655;
/// `TMSG_MIN_AMOUNT`
pub const TMSG_MIN_AMOUNT: u64 = 1;
/// `PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT`
pub const PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT: u64 = 0;
/// `MAX_LOCK_TIME`
pub const MAX_LOCK_TIME: u64 = 9_223_372_036_854_775_807;
/// `LOCKTIME_THRESHOLD`
pub const LOCKTIME_THRESHOLD: u64 = 500_000_000;
/// `OP_RETURN_MAX_SIZE`
pub const OP_RETURN_MAX_SIZE: usize = 1024;
/// `TMSG_PAYLOAD_OVERHEAD`
pub const TMSG_PAYLOAD_OVERHEAD: usize = 66;
/// `TMSG_PUSH_HEADER_MAX`
pub const TMSG_PUSH_HEADER_MAX: usize = 3;
/// `TMSG_MAX_MESSAGE_BYTES`
pub const TMSG_MAX_MESSAGE_BYTES: usize = 955;
/// `HASHLOCK_MAX_PREIMAGE_SIZE`
pub const HASHLOCK_MAX_PREIMAGE_SIZE: usize = 64;
/// `HASHLOCK_MIN_PREIMAGE_SIZE`
pub const HASHLOCK_MIN_PREIMAGE_SIZE: usize = 1;
/// `TMSG_VERSION`
pub const TMSG_VERSION: u8 = 1;
/// `TMSG_MAGIC` (ASCII `TMSG`)
pub const TMSG_MAGIC: [u8; 4] = *b"TMSG";
/// `OP_RETURN`
pub const OP_RETURN: u8 = 0x6a;
/// `COND_FLAG_TIMELOCK`
pub const COND_FLAG_TIMELOCK: u8 = 0xc1;
/// `COND_FLAG_HASHLOCK`
pub const COND_FLAG_HASHLOCK: u8 = 0xc2;
/// `COND_FLAG_TIMELOCK_HASHLOCK`
pub const COND_FLAG_TIMELOCK_HASHLOCK: u8 = 0xc3;
/// `COND_FLAG_HASHLOCK_EXPIRY`
pub const COND_FLAG_HASHLOCK_EXPIRY: u8 = 0xc4;
/// `COND_FLAG_FULL`
pub const COND_FLAG_FULL: u8 = 0xc5;
/// `TIMELOCK_MODE_RESERVED`
pub const TIMELOCK_MODE_RESERVED: u8 = 0x00;
/// `TIMELOCK_MODE_HEIGHT`
pub const TIMELOCK_MODE_HEIGHT: u8 = 0x01;
/// `TIMELOCK_MODE_TIMESTAMP`
pub const TIMELOCK_MODE_TIMESTAMP: u8 = 0x02;
/// `STD_SCRIPT_AMBIGUOUS_MIN`
pub const STD_SCRIPT_AMBIGUOUS_MIN: u8 = 0xc1;
/// `STD_SCRIPT_AMBIGUOUS_MAX`
pub const STD_SCRIPT_AMBIGUOUS_MAX: u8 = 0xcf;

// ---- network and addresses ----

/// `TENCOIN_MAGIC` (on the wire a little-endian u32: bytes `0a 0d 0e 10`)
pub const TENCOIN_MAGIC: u32 = 0x100e0d0a;
/// `PROTOCOL_VERSION`
pub const PROTOCOL_VERSION: u32 = 2;
/// `DEFAULT_P2P_PORT`
pub const DEFAULT_P2P_PORT: u16 = 10_110;
/// `DEFAULT_RPC_PORT`
pub const DEFAULT_RPC_PORT: u16 = 10_111;
/// `COIN_TYPE`
pub const COIN_TYPE: u32 = 5353;
/// `HRP` (Bech32 human-readable part)
pub const HRP: &str = "tc";
pub const P2PKH_VERSION: u8 = 0x41;
/// `P2SH_VERSION` (addresses start with `M`)
pub const P2SH_VERSION: u8 = 0x32;
/// `WIF_VERSION`
pub const WIF_VERSION: u8 = 0x80;
/// `XPUB_VERSION_BYTES`
pub const XPUB_VERSION_BYTES: [u8; 4] = [0x04, 0x88, 0xb2, 0x1e];
/// `XPRV_VERSION_BYTES`
pub const XPRV_VERSION_BYTES: [u8; 4] = [0x04, 0x88, 0xad, 0xe4];

// ---- genesis (never changes) ----

/// `GENESIS_VERSION`
pub const GENESIS_VERSION: u32 = 1;
/// `GENESIS_TIMESTAMP`
pub const GENESIS_TIMESTAMP: u32 = 1_767_245_028;
/// `GENESIS_BITS`
pub const GENESIS_BITS: u32 = 0x1c0fffff;
/// `GENESIS_NONCE`
pub const GENESIS_NONCE: u32 = 882_666_256;
/// `GENESIS_HASH` (display order: the byte-reverse of the raw `sha256d` header hash)
pub const GENESIS_HASH: &str = "00000000076ee8d3147b9dda517f16d616ec44961f0c814460dcbfa47b3cc1cf";
/// It equals the raw `sha256d` digest of the coinbase transaction in digest byte order. A normal block would carry the txid
/// string instead (`9062...`, the byte-reverse of the digest), so the serialized genesis header holds the digest REVERSED
/// (`9062...` bytes) where the standard rule puts the digest itself.
pub const GENESIS_MERKLE: &str = "97ac878f8d024fd6c361a4cb8f40006708500dcc2859fd7eaf827f4f0ef06290";
/// `GENESIS_PREV_HASH`
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const GENESIS_COINBASE_TX_HEX: &str =
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5b005468652054696d65732030312f4a616e2f323032362057686572652062616e6b732063686172676520746f20636865636b2062616c616e6365732c2054656e436f696e207072657365727665732076616c756520667265656c79ffffffff0100f2052a01000000160014318c6365a4e97b685f9750836cee4f2969c5be9000000000";

pub const GENESIS_TXID: &str = "97ac878f8d024fd6c361a4cb8f40006708500dcc2859fd7eaf827f4f0ef06290";
pub const GENESIS_COINBASE_TX_HASH_INTERNAL: &str =
    "9062f00e4f7f82af7efd5928cc0d50086700408fcba461c3d64f028d8f87ac97";
