// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Bulk mode of the storage node (batched disk syncs for the initial block download): the result is the chain the per-block
//! mode gives, a node that is dropped without a barrier (what a crash leaves in the files) reopens consistent and carries on,
//! and a barrier makes the batch durable.
use std::path::{Path, PathBuf};
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::storage::blockfile::{BlockFile, MAX_BLOCKFILE_SIZE};
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::fault::Faults;
use tencoin_core::storage::node::{StorageNode, BULK_BATCH_BLOCKS};

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tcrs-bulk-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn real(n: usize) -> Vec<(Block, Vec<u8>)> {
    let f = BlockFile::open(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/mainnet_data/blk00000.dat"))).expect("blk00000.dat");
    (0..n.min(f.records().len()))
        .map(|i| {
            let raw = f.payload(i).expect("payload").to_vec();
            (Block::parse(&raw, 0, ParserFlavor::Storage).expect("parse").0, raw)
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest_of(cs: &Chainstate) -> String {
    hex(&chainstate_digest(cs).0)
}

fn replay_digest(node: &StorageNode) -> String {
    let mut cs = Chainstate::new();
    for (h, hash) in node.active().iter().enumerate() {
        let b = node.blocks().read_block(hash).expect("read");
        let _ = cs.connect(&b, h as u64);
    }
    digest_of(&cs)
}

fn feed(node: &mut StorageNode, blocks: &[(Block, Vec<u8>)], range: std::ops::Range<usize>) {
    for (b, raw) in blocks.iter().take(range.end).skip(range.start) {
        node.connect_block(b, raw, &Faults::none()).expect("connect");
    }
}

#[test]
fn bulk_mode_gives_the_same_chain_as_the_per_block_mode() {
    let blocks = real(1500);
    assert!(blocks.len() > 600, "the real chain file is needed");
    let a = tmp("same-durable");
    let (mut durable, _) = StorageNode::open_canonical(&a, MAX_BLOCKFILE_SIZE).expect("open");
    feed(&mut durable, &blocks, 1..blocks.len());
    let b = tmp("same-bulk");
    let (mut bulk, _) = StorageNode::open_canonical(&b, MAX_BLOCKFILE_SIZE).expect("open");
    bulk.set_bulk(true).expect("bulk on");
    feed(&mut bulk, &blocks, 1..blocks.len());
    bulk.set_bulk(false).expect("bulk off");
    assert_eq!(durable.active(), bulk.active());
    assert_eq!(digest_of(durable.chainstate()), digest_of(bulk.chainstate()));
    // and what is on disk after the barrier is the same chain
    drop(bulk);
    let (reopened, _) = StorageNode::open_canonical(&b, MAX_BLOCKFILE_SIZE).expect("reopen");
    assert_eq!(reopened.active(), durable.active());
    assert_eq!(digest_of(reopened.chainstate()), digest_of(durable.chainstate()));
}

#[test]
fn a_node_dropped_without_a_barrier_reopens_consistent_and_carries_on() {
    let blocks = real(1200);
    assert!(blocks.len() > 700, "the real chain file is needed");
    let dir = tmp("crash");
    let batch = BULK_BATCH_BLOCKS as usize;
    {
        let (mut node, _) = StorageNode::open_canonical(&dir, MAX_BLOCKFILE_SIZE).expect("open");
        node.set_bulk(true).expect("bulk on");
        // a whole number of batches (each ended by its barrier) plus a part of one that is never flushed
        feed(&mut node, &blocks, 1..(2 * batch + 40));
        // dropped here: the held-back index frames and journal frames of the last 40 blocks are lost, as in a crash
    }
    let (mut node, _) = StorageNode::open_canonical(&dir, MAX_BLOCKFILE_SIZE).expect("reopen after the crash");
    let height = node.active().len();
    assert!(height >= 2 * batch, "the flushed batches must have survived, got {height}");
    assert!(height <= 2 * batch + 41);
    assert_eq!(digest_of(node.chainstate()), replay_digest(&node), "chainstate != replay of the active chain");
    // carry on from where the node is, to the end, and compare with a node that never crashed
    feed(&mut node, &blocks, height..blocks.len());
    let ref_dir = tmp("crash-reference");
    let (mut reference, _) = StorageNode::open_canonical(&ref_dir, MAX_BLOCKFILE_SIZE).expect("open");
    feed(&mut reference, &blocks, 1..blocks.len());
    assert_eq!(node.active(), reference.active());
    assert_eq!(digest_of(node.chainstate()), digest_of(reference.chainstate()));
}

#[test]
fn a_barrier_makes_the_batch_durable() {
    let blocks = real(600);
    assert!(blocks.len() > 300, "the real chain file is needed");
    let dir = tmp("barrier");
    {
        let (mut node, _) = StorageNode::open_canonical(&dir, MAX_BLOCKFILE_SIZE).expect("open");
        node.set_bulk(true).expect("bulk on");
        feed(&mut node, &blocks, 1..300);
        node.barrier().expect("barrier");
        // dropped without turning bulk mode off: the barrier alone must have made everything durable
    }
    let (node, _) = StorageNode::open_canonical(&dir, MAX_BLOCKFILE_SIZE).expect("reopen");
    assert_eq!(node.active().len(), 300);
    assert_eq!(digest_of(node.chainstate()), replay_digest(&node));
}
