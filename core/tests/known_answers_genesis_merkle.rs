// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Pinned regression for the genesis merkle byte order (Q-31), checked independently of the reference code.
//!
//! The expected strings are the ones in the owner's specification note of 2026-10-25 (raw header hex and the RPC
//! `merkleroot` string); the digest is computed here from the coinbase transaction bytes with `sha256d`.
//! If a future refactor "fixes" the genesis header to match the normal rule, these tests fail.
mod common;
use common::*;
use tencoin_core::consensus::{hash, merkle, params};

/// The genesis coinbase transaction bytes, copied from `GENESIS_COINBASE_TX_HEX` of the reference (`utils/constants.py`).
/// Its `sha256d` is checked below against the txid in the owner's note, so a wrong copy would fail.
const GENESIS_COINBASE_TX_HEX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5b005468652054696d65732030312f4a616e2f323032362057686572652062616e6b732063686172676520746f20636865636b2062616c616e6365732c2054656e436f696e207072657365727665732076616c756520667265656c79ffffffff0100f2052a01000000160014318c6365a4e97b685f9750836cee4f2969c5be9000000000";
/// The raw 80-byte genesis header exactly as the owner's note gives it.
const GENESIS_RAW_HEADER: &str = "0100000000000000000000000000000000000000000000000000000000000000000000009062f00e4f7f82af7efd5928cc0d50086700408fcba461c3d64f028d8f87ac97e4045669ffff0f1c106b9c34";
/// The RPC `merkleroot` of the genesis block (the owner's note).
const GENESIS_RPC_MERKLEROOT: &str =
    "97ac878f8d024fd6c361a4cb8f40006708500dcc2859fd7eaf827f4f0ef06290";
/// The coinbase transaction's `txid` as the node prints it (`Transaction.txid()`).
const GENESIS_NODE_TXID: &str = "9062f00e4f7f82af7efd5928cc0d50086700408fcba461c3d64f028d8f87ac97";
/// Block 1's raw header and RPC merkleroot (owner's note).
const BLOCK1_RAW_HEADER: &str = "01000000cfc13c7ba4bfdc6044810c1f9644ec16d6167f51da9d7b14d3e86e0700000000d017a7a3be1cacf718227e861e7f803f2e897075667de5a410937ab4aecea9dfbb7b5769ffff001d42c43656";
const BLOCK1_RPC_MERKLEROOT: &str =
    "dfa9ceaeb47a9310a4e57d667570892e3f807f1e867e2218f7ac1cbea3a717d0";

fn rev(mut v: Vec<u8>) -> Vec<u8> {
    v.reverse();
    v
}

#[test]
fn genesis_raw_header_digest_and_rpc_order_are_consistent_and_the_header_holds_the_reversed_digest()
{
    let raw = unhex(GENESIS_RAW_HEADER);
    assert_eq!(raw.len(), 80);
    // 1. the digest, computed from the coinbase transaction bytes (not from any constant of the reference)
    let tx = unhex(GENESIS_COINBASE_TX_HEX);
    let digest = hash::sha256d(&tx).to_vec();
    assert_eq!(
        hex(&digest),
        GENESIS_RPC_MERKLEROOT,
        "raw sha256d digest of the coinbase tx"
    );
    // 2. the txid as the node prints it is the digest reversed
    assert_eq!(hex(&rev(digest.clone())), GENESIS_NODE_TXID);
    // 3. the raw header bytes 36..68 are the REVERSED digest (the standard rule would put the digest itself)
    let field = raw.get(36..68).expect("merkle field").to_vec();
    assert_eq!(hex(&field), GENESIS_NODE_TXID);
    assert_ne!(
        field, digest,
        "the genesis header does NOT hold the digest: this is the quirk"
    );
    assert_eq!(field, rev(digest.clone()));
    // 4. the node's RPC rule (byte-reverse the header field for display) therefore prints the digest
    assert_eq!(hex(&rev(field.clone())), GENESIS_RPC_MERKLEROOT);
    // 5. merkleroot (RPC) differs from the txid (the only block where that holds for a one-transaction block)
    assert_ne!(GENESIS_RPC_MERKLEROOT, GENESIS_NODE_TXID);
    // 6. the exact raw header is what the constants serialize to, and it hashes to the genesis hash
    let mut built = Vec::new();
    built.extend_from_slice(&params::GENESIS_VERSION.to_le_bytes());
    built.extend_from_slice(&rev(unhex(params::GENESIS_PREV_HASH)));
    built.extend_from_slice(&rev(unhex(params::GENESIS_MERKLE)));
    built.extend_from_slice(&params::GENESIS_TIMESTAMP.to_le_bytes());
    built.extend_from_slice(&params::GENESIS_BITS.to_le_bytes());
    built.extend_from_slice(&params::GENESIS_NONCE.to_le_bytes());
    assert_eq!(hex(&built), GENESIS_RAW_HEADER);
    assert_eq!(
        hex(&rev(hash::sha256d(&raw).to_vec())),
        params::GENESIS_HASH
    );
}

#[test]
fn the_normal_merkle_rule_would_not_accept_the_genesis_header_so_genesis_must_stay_pinned_by_its_hash(
) {
    // What the normal rule computes for the genesis block: the merkle string of the single txid. The reference compares
    // this string with `header.merkle_root` for every block above height 0 and skips it for height 0.
    let txid: [u8; 32] = unhex(GENESIS_NODE_TXID).try_into().expect("32 bytes");
    let computed = hex(&merkle::merkle_root(&[txid]));
    assert_eq!(
        computed, GENESIS_NODE_TXID,
        "merkle_root of one leaf is the leaf: no genesis special case in the function"
    );
    // the header's merkle string (RPC merkleroot) is a different value, so the normal check `computed == header` fails
    assert_ne!(computed, params::GENESIS_MERKLE);
    // and what it would take to satisfy the normal rule is the reverse of the header's bytes
    assert_eq!(rev(unhex(&computed)), unhex(params::GENESIS_MERKLE));
}

#[test]
fn block_1_header_field_is_the_reversed_rpc_string_and_that_is_all_that_can_be_checked_without_its_transaction(
) {
    let raw = unhex(BLOCK1_RAW_HEADER);
    assert_eq!(raw.len(), 80);
    let field = raw.get(36..68).expect("merkle field").to_vec();
    assert_eq!(hex(&rev(field)), BLOCK1_RPC_MERKLEROOT);
    // previous-block field: genesis hash reversed
    assert_eq!(
        hex(&rev(raw.get(4..36).expect("prev").to_vec())),
        params::GENESIS_HASH
    );
    // NOT verified here: that this field equals the digest of block 1's coinbase transaction. The transaction bytes of
    // block 1 were not supplied; "merkleroot == txid for a one-transaction block" is the owner's statement.
}
