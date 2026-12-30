// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P5-04: reindex. The owner's real `blk00000.dat` (16,248 blocks) is imported into a fresh data directory and the result is
//! the golden UTXO digest of the reference node; a messy source (duplicates, garbage, orphans, a longer branch with less work,
//! a torn tail) gives the best chain; reindex in place; an interrupted reindex starts over; a Python data directory is refused.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::hash::sha256;
use tencoin_core::consensus::params::GENESIS_HASH;
use tencoin_core::storage::blockfile::{BlockFile, MAX_BLOCKFILE_SIZE};
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::fault::{FaultAction, Faults};
use tencoin_core::storage::node::{NodeError, StorageNode};
use tencoin_core::storage::reindex::{reindex, ReindexError};

const SMALL: usize = 256 * 1024;
const REAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/mainnet_data");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn genesis() -> [u8; 32] {
    let mut g = [0_u8; 32];
    for (i, c) in g.iter_mut().enumerate() {
        *c = u8::from_str_radix(&GENESIS_HASH[i * 2..i * 2 + 2], 16).expect("hex");
    }
    g
}
fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tcrs-ri-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}
fn real(n: usize) -> Vec<(Block, Vec<u8>)> {
    let f = BlockFile::open(&Path::new(REAL).join("blk00000.dat")).expect("blk00000.dat");
    (0..n.min(f.records().len()))
        .map(|i| {
            let raw = f.payload(i).expect("payload").to_vec();
            (
                Block::parse(&raw, 0, ParserFlavor::Storage)
                    .expect("parse")
                    .0,
                raw,
            )
        })
        .collect()
}
fn golden() -> BTreeMap<u64, String> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/ci/chain_data.json"))
        .expect("json");
    let v: serde_json::Value = serde_json::from_str(&text).expect("json");
    v["utxo_digests"]
        .as_object()
        .expect("d")
        .iter()
        .map(|(k, d)| (k.parse().expect("h"), d.as_str().expect("s").to_string()))
        .collect()
}
fn digest_hex(cs: &Chainstate) -> String {
    hex(&chainstate_digest(cs).0)
}
fn rec(raw: &[u8]) -> Vec<u8> {
    let mut v = vec![0x0a, 0x0d, 0x0e, 0x10];
    v.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    v.extend_from_slice(raw);
    v
}
fn replay(blocks: &[(Block, Vec<u8>)]) -> String {
    let mut cs = Chainstate::new();
    for (h, (b, _)) in blocks.iter().enumerate() {
        let _ = cs.connect(b, h as u64);
    }
    digest_hex(&cs)
}
/// A copy of `b` with the easiest target and a nonce that meets it, on top of `prev`.
fn easy_fork(b: &Block, prev: [u8; 32]) -> (Block, Vec<u8>) {
    let mut f = b.clone();
    f.header.prev_block_hash = prev;
    f.header.bits = 0x207f_ffff;
    f.header.nonce = 0;
    while !f.header.meets_own_target() {
        f.header.nonce += 1;
    }
    let raw = f.serialize();
    (f, raw)
}

#[test]
fn the_real_chain_reindexes_to_the_golden_digest_and_the_source_is_untouched() {
    let src = Path::new(REAL);
    let before = sha256(&std::fs::read(src.join("blk00000.dat")).expect("read"));
    let dir = tmp("real");
    let t = std::time::Instant::now();
    let (node, rep) = reindex(
        &dir,
        &[src.to_path_buf()],
        MAX_BLOCKFILE_SIZE,
        genesis(),
        &Faults::none(),
    )
    .expect("reindex");
    println!("reindex of the real chain: {rep:?} in {:?}", t.elapsed());
    assert_eq!(rep.chain_len, 16_248);
    assert_eq!(rep.dropped, 0);
    assert_eq!(node.tip().expect("tip").height, 16_247);
    let gold = golden();
    let tip_digest = digest_hex(node.chainstate());
    assert_eq!(tip_digest, gold[&16_247], "the UTXO digest at the tip");
    assert_eq!(node.chainstate().len(), 10_761);
    drop(node);
    assert_eq!(
        sha256(&std::fs::read(src.join("blk00000.dat")).expect("read")),
        before,
        "the source must be read only"
    );
    assert!(!dir.join("rust-reindex.pending").exists());
    // reopening needs no replay
    let (node, orep) = StorageNode::open(&dir, MAX_BLOCKFILE_SIZE, genesis()).expect("open");
    assert_eq!(
        (orep.rolled_forward, orep.rolled_back, orep.rebuilt),
        (0, 0, false)
    );
    assert_eq!(digest_hex(node.chainstate()), tip_digest);
    // disconnecting to a golden height reproduces its digest (P5-05 on the real chain, through the store)
    drop(node);
    let (mut node, _) = StorageNode::open(&dir, MAX_BLOCKFILE_SIZE, genesis()).expect("open");
    while node.tip().expect("t").height > 16_000 {
        node.disconnect_tip(&Faults::none()).expect("disc");
    }
    assert_eq!(digest_hex(node.chainstate()), gold[&16_000]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_messy_source_gives_the_branch_with_the_most_work() {
    let blocks = real(40);
    let src = tmp("messy-src");
    let mut data: Vec<u8> = Vec::new();
    for (_, raw) in blocks.iter().take(29) {
        data.extend(rec(raw));
    }
    data.extend(rec(&blocks[5].1)); // a duplicate
    data.extend(std::iter::repeat_n(0_u8, 100)); // preallocation
    data.extend_from_slice(b"garbage garbage"); // junk
                                                // a longer branch with far less work off block 28 (heights 29, 30, 31) against the real 29, 30
    let (f1, r1) = easy_fork(&blocks[29].0, blocks[28].0.hash());
    let (f2, r2) = easy_fork(&blocks[30].0, f1.hash());
    let (f3, r3) = easy_fork(&blocks[31].0, f2.hash());
    let _ = f3;
    for r in [&r1, &r2, &r3] {
        data.extend(rec(r));
    }
    data.extend(rec(&blocks[29].1));
    data.extend(rec(&blocks[30].1));
    data.extend(rec(&blocks[35].1)); // an orphan: its parents are not in the file
    let mut trailing = blocks[32].1.clone();
    trailing.push(0x00); // a record that holds a block and one byte more: not a block that parsed completely
    data.extend(rec(&trailing));
    let mut damaged = blocks[3].1.clone();
    damaged[40] ^= 0x01; // a block whose merkle root does not match: structurally invalid, never found
    data.extend(rec(&damaged));
    let mut torn = rec(&blocks[31].1);
    torn.truncate(torn.len() / 2);
    data.extend(torn);
    std::fs::write(src.join("blk00000.dat"), &data).expect("w");
    let dir = tmp("messy");
    let (node, rep) = reindex(
        &dir,
        std::slice::from_ref(&src),
        SMALL,
        genesis(),
        &Faults::none(),
    )
    .expect("reindex");
    assert_eq!(rep.chain_len, 31, "{rep:?}");
    assert_eq!(rep.found, 29 + 3 + 2 + 1, "{rep:?}");
    assert_eq!(rep.dropped, 3 + 1, "{rep:?}"); // the three fork blocks and the orphan
    let want: Vec<[u8; 32]> = blocks.iter().take(31).map(|(b, _)| b.hash()).collect();
    assert_eq!(
        node.active(),
        want.as_slice(),
        "the real chain wins on work although the fork is longer"
    );
    assert_eq!(digest_hex(node.chainstate()), replay(&blocks[..31]));
    // the fork blocks are not in the new store
    assert!(node.blocks().get(&f1.hash()).is_none());
    let _ = std::fs::remove_dir_all(&src);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reindex_in_place_and_an_interrupted_reindex_starts_over() {
    let blocks = real(60);
    let want = replay(&blocks);
    // a node with 60 blocks whose block index is lost
    let dir = tmp("inplace");
    {
        let (mut n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
        for (b, raw) in &blocks {
            n.connect_block(b, raw, &Faults::none()).expect("c");
        }
    }
    std::fs::remove_file(dir.join("blocks/rust-index.log")).expect("rm");
    let err = StorageNode::open(&dir, SMALL, genesis())
        .err()
        .expect("needs reindex");
    assert!(err.to_string().contains("reindex needed"), "{err}");
    // interrupted at every point; each time the directory says so and the next run finishes
    let points = [
        ("reindex_after_marker", 1),
        ("reindex_after_move", 1),
        ("reindex_after_wipe", 1),
        ("reindex_after_scan", 1),
        ("block_mid_write", 7),
        ("put_index_mid_write", 20),
        ("reindex_after_blocks", 1),
    ];
    for (p, nth) in points {
        let r = reindex(
            &dir,
            &[],
            SMALL,
            genesis(),
            &Faults::at(p, nth, FaultAction::Error),
        );
        assert!(
            matches!(r, Err(ReindexError::Node(NodeError::Store(_)))),
            "{p}: {:?}",
            r.err()
        );
        assert!(
            matches!(
                StorageNode::open(&dir, SMALL, genesis()),
                Err(NodeError::ReindexPending)
            ),
            "{p}"
        );
    }
    let (node, rep) = reindex(&dir, &[], SMALL, genesis(), &Faults::none()).expect("final");
    assert_eq!(rep.chain_len, 60);
    assert_eq!(digest_hex(node.chainstate()), want);
    assert!(
        !dir.join("reindex-source").exists(),
        "the moved copy is removed after success"
    );
    drop(node);
    let (node, orep) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
    assert_eq!((orep.rolled_forward, orep.rebuilt), (0, false));
    assert_eq!(digest_hex(node.chainstate()), want);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_python_data_directory_is_refused_and_left_alone() {
    let dir = tmp("pyref");
    std::fs::create_dir_all(dir.join("blocks/index")).expect("mk");
    std::fs::write(dir.join("blocks/index/CURRENT"), b"MANIFEST-000001\n").expect("w");
    let blk = std::fs::read(Path::new(REAL).join("blk00000.dat")).expect("blk");
    std::fs::write(dir.join("blocks/blk00000.dat"), &blk).expect("w");
    let r = reindex(&dir, &[], SMALL, genesis(), &Faults::none());
    assert!(matches!(r, Err(ReindexError::Refused(_))));
    let r = reindex(
        &dir,
        &[PathBuf::from(REAL)],
        SMALL,
        genesis(),
        &Faults::none(),
    );
    assert!(matches!(r, Err(ReindexError::Refused(_))));
    assert_eq!(
        std::fs::read(dir.join("blocks/blk00000.dat")).expect("r"),
        blk
    );
    assert!(dir.join("blocks/index/CURRENT").exists());
    assert!(!dir.join("rust-reindex.pending").exists());
    // block files in a target that is not ours, no Python index: refused for an external source too
    let dir2 = tmp("foreign");
    std::fs::create_dir_all(dir2.join("blocks")).expect("mk");
    std::fs::write(dir2.join("blocks/blk00000.dat"), &blk).expect("w");
    let r = reindex(
        &dir2,
        &[PathBuf::from(REAL)],
        SMALL,
        genesis(),
        &Faults::none(),
    );
    assert!(matches!(r, Err(ReindexError::Refused(_))));
    assert_eq!(
        std::fs::read(dir2.join("blocks/blk00000.dat")).expect("r"),
        blk
    );
    // no chain in the source
    let empty = tmp("nochain");
    std::fs::write(empty.join("blk00000.dat"), rec(&real(3)[2].1)).expect("w");
    let dir3 = tmp("nochain-d");
    assert!(matches!(
        reindex(
            &dir3,
            std::slice::from_ref(&empty),
            SMALL,
            genesis(),
            &Faults::none()
        ),
        Err(ReindexError::NoChain)
    ));
    for d in [dir, dir2, empty, dir3] {
        let _ = std::fs::remove_dir_all(d);
    }
}
