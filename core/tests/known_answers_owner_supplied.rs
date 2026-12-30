// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Known answers from data the OWNER supplied on 2026-10-25. Not observed network data and not produced by the
//! reference: they are checked only for internal consistency (hashes, merkle root, target, proof of work), so a
//! typo in the supplied data or a bug in the Rust primitives shows up here.
//!
//! * the testnet genesis (OQ-07), standard serialization;
//! * the mainnet genesis header and the mainnet block 1 header, exactly as written in the owner's retarget note
//!   (a hex string split over several lines; the lines are concatenated).
mod common;
use common::*;
use num_bigint::BigUint;
use tencoin_core::consensus::params_testnet as tn;
use tencoin_core::consensus::{hash, merkle, params, pow};
use tencoin_core::difficulty_display as difficulty;

fn rev(mut b: Vec<u8>) -> Vec<u8> {
    b.reverse();
    b
}

fn arr32(b: &[u8]) -> [u8; 32] {
    b.try_into().expect("32 bytes")
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn meets(hash_display: &str, bits: u32) -> bool {
    BigUint::parse_bytes(hash_display.as_bytes(), 16).expect("hex") <= pow::bits_to_target(bits)
}

#[test]
fn testnet_genesis_header_hash_txid_merkle_and_proof_of_work_are_consistent() {
    let header = unhex(tn::TESTNET_GENESIS_HEADER_HEX);
    let tx = unhex(tn::TESTNET_GENESIS_COINBASE_TX_HEX);
    assert_eq!((header.len(), tx.len()), (80, 127));
    // header fields
    assert_eq!(le32(&header, 0), tn::TESTNET_GENESIS_VERSION);
    assert_eq!(&header[4..36], &[0_u8; 32]);
    assert_eq!(le32(&header, 68), tn::TESTNET_GENESIS_TIMESTAMP);
    assert_eq!(le32(&header, 72), tn::TESTNET_GENESIS_BITS);
    assert_eq!(le32(&header, 76), tn::TESTNET_GENESIS_NONCE);
    // txid and merkle root: the standard rule (header field = sha256d(tx) in internal order, display = reversed)
    let txid = hash::sha256d(&tx);
    assert_eq!(hex(&rev(txid.to_vec())), tn::TESTNET_GENESIS_MERKLE);
    assert_eq!(&header[36..68], &txid);
    let root = merkle::merkle_root(&[arr32(&rev(txid.to_vec()))]);
    assert_eq!(hex(&root), tn::TESTNET_GENESIS_MERKLE);
    // block hash
    let h = hash::sha256d(&header);
    assert_eq!(hex(&rev(h.to_vec())), tn::TESTNET_GENESIS_HASH);
    // target and proof of work
    let target = pow::bits_to_target(tn::TESTNET_GENESIS_BITS);
    assert_eq!(format!("{target:0>64x}"), tn::TESTNET_GENESIS_TARGET);
    assert!(meets(tn::TESTNET_GENESIS_HASH, tn::TESTNET_GENESIS_BITS));
    // the compact form round-trips
    assert_eq!(
        pow::target_to_bits_u32(&target),
        Some(tn::TESTNET_GENESIS_BITS)
    );
}

#[test]
fn testnet_genesis_coinbase_transaction_layout_and_miner_script() {
    let tx = unhex(tn::TESTNET_GENESIS_COINBASE_TX_HEX);
    let msg = tn::TESTNET_GENESIS_COINBASE_MESSAGE.as_bytes();
    assert_eq!(msg.len(), 0x2a); // the scriptSig length byte is 0x2a and holds exactly the message
                                 // version(4) | vin count 01 | prev 32x00 | index ffffffff | script len | script | sequence ffffffff
    assert_eq!(le32(&tx, 0), 1);
    assert_eq!(tx[4], 1);
    assert_eq!(&tx[5..37], &[0_u8; 32]);
    assert_eq!(&tx[37..41], &[0xff; 4]);
    assert_eq!(usize::from(tx[41]), msg.len());
    assert_eq!(&tx[42..42 + msg.len()], msg);
    let after = 42 + msg.len();
    assert_eq!(&tx[after..after + 4], &[0xff; 4]);
    // one output: value (8 bytes LE), script length 0x19, OP_DUP OP_HASH160 PUSH20 <hash160> OP_EQUALVERIFY OP_CHECKSIG
    assert_eq!(tx[after + 4], 1);
    let value = u64::from_le_bytes(tx[after + 5..after + 13].try_into().expect("8 bytes"));
    assert_eq!(value, tn::TESTNET_GENESIS_REWARD_TENOS);
    assert_eq!(
        value,
        params::INITIAL_BLOCK_REWARD,
        "the testnet genesis pays the normal first reward"
    );
    assert_eq!(tx[after + 13], 0x19);
    let spk = &tx[after + 14..after + 14 + 25];
    assert_eq!(&spk[..3], &[0x76, 0xa9, 0x14]);
    assert_eq!(hex(&spk[3..23]), tn::TESTNET_GENESIS_MINER_HASH160);
    assert_eq!(&spk[23..], &[0x88, 0xac]);
    assert_eq!(&tx[after + 39..], &[0_u8; 4]); // lock_time, and nothing after it
                                               // the block as the owner gave it: header | tx count 01 | tx (208 bytes)
    let mut block = unhex(tn::TESTNET_GENESIS_HEADER_HEX);
    block.push(1);
    block.extend_from_slice(&tx);
    assert_eq!(block.len(), 208);
}

#[test]
fn testnet_address_parameters_are_the_ones_the_owner_gave() {
    assert_eq!(tn::TESTNET_P2PKH_VERSION, 0x7f);
    assert_eq!(tn::TESTNET_P2SH_VERSION, 0x01);
    assert_eq!(tn::TESTNET_HRP, "tt");
    // they differ from mainnet, so a testnet address can never be mistaken for a mainnet one
    assert_ne!(tn::TESTNET_P2PKH_VERSION, params::P2PKH_VERSION);
    assert_ne!(tn::TESTNET_P2SH_VERSION, params::P2SH_VERSION);
    assert_ne!(tn::TESTNET_HRP, params::HRP);
    assert!(tn::TESTNET_GENESIS_MINER_ADDRESS.starts_with('t'));
    // Base58Check of version||hash160 is checked by the Python evidence run (MIGRATION_STATUS.md); Rust gets it with P1-07.
}

// Mainnet headers, exactly as the owner wrote them in the retarget note (lines concatenated).
const MAINNET_GENESIS_LINES: [&str; 4] = [
    "01000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "9062f00e4f7f82af7efd5928cc0d50086700408fcba461c3d64f028d8f87ac97",
    "e4045669ffff0f1c106b9c34",
];
const MAINNET_BLOCK1_LINES: [&str; 4] = [
    "01000000",
    "cfc13c7ba4bfdc6044810c1f9644ec16d6167f51da9d7b14d3e86e0700000000",
    "d017a7a3be1cacf718227e861e7f803f2e897075667de5a410937ab4aecea9dfb",
    "b7b5769ffff001d42c43656",
];
const MAINNET_BLOCK1_MERKLE_DISPLAY: &str =
    "dfa9ceaeb47a9310a4e57d667570892e3f807f1e867e2218f7ac1cbea3a717d0";

#[test]
fn mainnet_genesis_header_from_the_owner_note_equals_the_reference_constants_and_hashes_to_the_genesis_hash(
) {
    let header = unhex(&MAINNET_GENESIS_LINES.concat());
    assert_eq!(header.len(), 80);
    let h = hash::sha256d(&header);
    assert_eq!(hex(&rev(h.to_vec())), params::GENESIS_HASH);
    assert_eq!(le32(&header, 0), params::GENESIS_VERSION);
    assert_eq!(le32(&header, 68), params::GENESIS_TIMESTAMP);
    assert_eq!(le32(&header, 72), params::GENESIS_BITS);
    assert_eq!(le32(&header, 76), params::GENESIS_NONCE);
    // Byte order (Q-31, verified independently in tests/known_answers_genesis_merkle.rs): the raw sha256d digest D of the
    // coinbase transaction is `97ac...`; the genesis header holds the digest REVERSED (`9062...`, the node's txid string),
    // where a normal block holds D itself. RPC `merkleroot` (reverse of the header bytes) is therefore D, not the txid.
    assert_eq!(
        hex(&header[36..68]),
        hex(&rev(unhex(params::GENESIS_MERKLE)))
    );
    assert_ne!(hex(&header[36..68]), params::GENESIS_MERKLE);
    assert_eq!(
        hex(&header[36..68]),
        params::GENESIS_COINBASE_TX_HASH_INTERNAL
    );
}

#[test]
fn mainnet_block_1_header_from_the_owner_note_is_standard_and_links_to_the_genesis() {
    // The note's lines are pieces of one 160-digit hex string: concatenate them (do not treat line 3 as a 64-digit field).
    let all = MAINNET_BLOCK1_LINES.concat();
    assert_eq!(all.len(), 160);
    let header = unhex(&all);
    assert_eq!(header.len(), 80);
    assert_eq!(le32(&header, 0), 1);
    // previous hash: the genesis hash, byte-reversed
    assert_eq!(hex(&rev(header[4..36].to_vec())), params::GENESIS_HASH);
    // merkle field: the byte-reverse of the displayed merkle string (the standard rule; no genesis-style exception)
    assert_eq!(
        hex(&header[36..68]),
        hex(&rev(unhex(MAINNET_BLOCK1_MERKLE_DISPLAY)))
    );
    // time, bits, nonce
    assert_eq!(le32(&header, 68), 1_767_340_987);
    assert_eq!(le32(&header, 72), 0x1d00_ffff);
    assert_eq!(le32(&header, 76), 1_446_429_762);
    // proof of work: the hash computed from these bytes meets the block's own target (not an independently observed hash)
    let h = hex(&rev(hash::sha256d(&header).to_vec()));
    assert!(h.starts_with("00000000"), "{h}");
    assert!(meets(&h, 0x1d00_ffff));
}

#[test]
fn difficulty_values_and_next_block_hash_from_the_owner_rpc_output() {
    // Owner-supplied `getblockheader` output (typed from node output, not independently observed).
    assert_eq!(
        difficulty::difficulty_from_bits(0x1c0f_ffff),
        15.999771117945784
    );
    assert_eq!(difficulty::difficulty_from_bits(0x1d00_ffff), 1.0);
    // The hash computed from the block 1 header bytes. The owner's genesis `nextblockhash` (typed from node output) starts
    // with 0000000053e8c956 and ends with c7b7; the full computed value is pinned here as a known answer.
    let header = unhex(&MAINNET_BLOCK1_LINES.concat());
    let h = hex(&rev(hash::sha256d(&header).to_vec()));
    assert_eq!(
        h,
        "0000000053e8c95632182038cd6ee9714dced5e53af8a488c2f2abcbc6e9c7b7"
    );
    assert!(
        h.starts_with("0000000053e8c956") && h.ends_with("c7b7"),
        "{h}"
    );
}
