// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Synthetic blocks for the chain-selection tests (P5-07): valid blocks (proof of work met, merkle root, coinbase at most the
//! reward plus fees) with a very low difficulty, so that competing branches can be mined in a moment. The heights used stay
//! far below `MIN_DIFFICULTY_HEIGHT` and `BITCOIN_RETARGET_HEIGHT`, where the rules do not look at the bits of a block (the
//! work of a block is still `work_from_bits(bits)`, so branches of different weight are easy to build). These blocks are
//! TEST DATA, not network data.
#![allow(dead_code)]
use std::path::Path;
use tencoin_core::consensus::block::{Block, BlockHeader, ParserFlavor};
use tencoin_core::consensus::merkle::merkle_root;
use tencoin_core::consensus::pow::bits_to_target;
use tencoin_core::consensus::reward::block_reward;
use tencoin_core::consensus::tx::{Transaction, TxIn, TxOut};
use tencoin_core::storage::blockfile::BlockFile;

/// Work 2 per block (half of all hashes qualify).
pub const EASY: u32 = 0x207f_ffff;
/// Work about 2048 per block.
pub const MID: u32 = 0x2000_ffff;
/// Work about 524,288 per block.
pub const HARD: u32 = 0x1f00_ffff;

/// The real mainnet genesis block (from the supplied file) and its serialization.
pub fn genesis_block() -> (Block, Vec<u8>) {
    let f = BlockFile::open(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mainnet_data/blk00000.dat"
    )))
    .expect("blk00000.dat");
    let raw = f.payload(0).expect("payload").to_vec();
    let (b, _) = Block::parse(&raw, 0, ParserFlavor::Storage).expect("parse");
    (b, raw)
}

pub fn coinbase(height: u64, tag: u32, value: u64, script: Vec<u8>) -> Transaction {
    let mut sig = height.to_le_bytes().to_vec();
    sig.extend_from_slice(&tag.to_le_bytes());
    Transaction {
        version: 1,
        vin: vec![TxIn {
            prev_txid: [0; 32],
            vout: 0xffff_ffff,
            script_sig: sig,
            sequence: 0xffff_ffff,
            witness: vec![],
        }],
        vout: vec![TxOut::standard(value, script)],
        locktime: 0,
        has_witness: false,
    }
}

/// A script that pays nobody in particular (a P2PKH shape with a hash made from `n`).
pub fn script_for(n: u32) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    let mut h = [0_u8; 20];
    h[..4].copy_from_slice(&n.to_le_bytes());
    s.extend_from_slice(&h);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

/// Mine a block on top of `prev` (height `height`) with the given extra transactions. `tag` makes sibling blocks differ.
#[allow(clippy::too_many_arguments)]
pub fn mine_with(
    prev: &[u8; 32],
    height: u64,
    ts: u32,
    bits: u32,
    tag: u32,
    cb_script: Vec<u8>,
    cb_value: u64,
    extra: Vec<Transaction>,
) -> (Block, Vec<u8>) {
    let mut txs = vec![coinbase(height, tag, cb_value, cb_script)];
    txs.extend(extra);
    let txids: Vec<[u8; 32]> = txs.iter().map(Transaction::txid).collect();
    let mut header = BlockHeader {
        version: 1,
        prev_block_hash: *prev,
        merkle_root: merkle_root(&txids),
        timestamp: ts,
        bits,
        nonce: 0,
    };
    let target = bits_to_target(bits);
    while !header.meets_target(&target) {
        header.nonce += 1;
    }
    let block = Block {
        header,
        transactions: txs,
    };
    let raw = block.serialize();
    (block, raw)
}

/// A valid coinbase-only block.
pub fn mine(prev: &[u8; 32], height: u64, ts: u32, bits: u32, tag: u32) -> (Block, Vec<u8>) {
    mine_with(
        prev,
        height,
        ts,
        bits,
        tag,
        script_for(tag ^ u32::try_from(height).unwrap_or(0)),
        block_reward(height),
        vec![],
    )
}

/// `n` blocks on top of `prev` (whose height is `prev_height` and timestamp `prev_ts`), all with `bits`; `tag` separates branches.
pub fn branch(
    prev: &[u8; 32],
    prev_height: u64,
    prev_ts: u32,
    n: usize,
    bits: u32,
    tag: u32,
) -> Vec<(Block, Vec<u8>)> {
    let mut out: Vec<(Block, Vec<u8>)> = Vec::new();
    let (mut p, mut ts) = (*prev, prev_ts);
    for i in 0..n {
        ts += 1 + u32::try_from(i % 3).unwrap_or(0);
        let h = prev_height + 1 + i as u64;
        let b = mine(&p, h, ts, bits, tag);
        p = b.0.hash();
        out.push(b);
    }
    out
}
