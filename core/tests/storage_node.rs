// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P5-03 / P5-05 / P5-06 (in-process): the storage node on the real chain. Connect and disconnect against the golden UTXO
//! digests, reopen without replay, and the crash property: after a fault at ANY write point, reopening gives a node whose
//! chainstate is exactly the replay of its active chain, and which can carry on to the full result.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::params::GENESIS_HASH;
use tencoin_core::storage::blockfile::BlockFile;
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::fault::{FaultAction, Faults};
use tencoin_core::storage::node::{NodeError, StorageNode};

const SMALL: usize = 256 * 1024;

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
    let p = std::env::temp_dir().join(format!("tcrs-node-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}
fn real(n: usize) -> Vec<(Block, Vec<u8>)> {
    let f = BlockFile::open(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mainnet_data/blk00000.dat"
    )))
    .expect("blk00000.dat");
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
/// The digest of the chainstate that replaying `active` from the genesis gives.
fn replay_digest(node: &StorageNode) -> String {
    let mut cs = Chainstate::new();
    for (h, hash) in node.active().iter().enumerate() {
        let b = node.blocks().read_block(hash).expect("read");
        let _ = cs.connect(&b, h as u64);
    }
    digest_hex(&cs)
}
fn assert_consistent(node: &StorageNode, what: &str) {
    assert_eq!(
        digest_hex(node.chainstate()),
        replay_digest(node),
        "{what}: chainstate != replay of the active chain"
    );
    // the undo of every block the chainstate stands on is durable (written BEFORE the chainstate commit)
    if let Some(t) = node.chainstate().tip() {
        for hash in node.active().iter().take(t.height as usize + 1) {
            let e = node.blocks().get(hash).expect("indexed");
            assert!(
                e.have_undo(),
                "{what}: a block under the chainstate tip has no undo"
            );
            assert!(
                node.blocks().read_undo(hash).expect("readable").is_some(),
                "{what}"
            );
        }
    }
    match node.tip() {
        Some(t) => {
            assert_eq!(node.chainstate().tip(), Some(t), "{what}: tip");
            assert_eq!(node.active().len() as u64, t.height + 1);
        }
        None => assert!(node.chainstate().is_empty(), "{what}"),
    }
}
fn feed(
    node: &mut StorageNode,
    blocks: &[(Block, Vec<u8>)],
    from: usize,
    f: &Faults,
) -> Result<(), NodeError> {
    for (b, raw) in blocks.iter().skip(from) {
        node.connect_block(b, raw, f)?;
    }
    Ok(())
}

#[test]
fn connect_reopen_disconnect_and_reconnect_match_the_golden_digests() {
    let dir = tmp("golden");
    let blocks = real(1001);
    let gold = golden();
    {
        let (mut n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
        assert_eq!(rep.rolled_forward, 0);
        feed(&mut n, &blocks, 0, &Faults::none()).expect("feed");
        assert_eq!(digest_hex(n.chainstate()), gold[&1000]);
    }
    let (mut n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("reopen");
    assert_eq!(
        (rep.rolled_forward, rep.rolled_back, rep.rebuilt),
        (0, 0, false)
    );
    assert_eq!(n.tip().expect("tip").height, 1000);
    assert_eq!(digest_hex(n.chainstate()), gold[&1000]);
    // disconnect 500 blocks, reopen: the index remembers
    for _ in 0..500 {
        n.disconnect_tip(&Faults::none()).expect("disc");
    }
    let mid = digest_hex(n.chainstate());
    drop(n);
    let (mut n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("reopen2");
    assert_eq!((rep.rolled_forward, rep.rolled_back), (0, 0));
    assert_eq!(n.tip().expect("tip").height, 500);
    assert_eq!(digest_hex(n.chainstate()), mid);
    assert_consistent(&n, "after 500 disconnects");
    // all the way down: the genesis digest, and nothing below
    while n.tip().expect("t").height > 0 {
        n.disconnect_tip(&Faults::none()).expect("disc");
    }
    assert_eq!(digest_hex(n.chainstate()), gold[&0]);
    assert!(matches!(
        n.disconnect_tip(&Faults::none()),
        Err(NodeError::NothingToDisconnect)
    ));
    // connect N, disconnect N, connect N again: the same result
    feed(&mut n, &blocks, 1, &Faults::none()).expect("again");
    assert_eq!(digest_hex(n.chainstate()), gold[&1000]);
    // a block that does not extend the tip is refused
    assert!(matches!(
        n.connect_block(&blocks[5].0, &blocks[5].1, &Faults::none()),
        Err(NodeError::NotOnTip)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

const POINTS: [&str; 17] = [
    "block_before_write",
    "block_mid_write",
    "block_after_write",
    "block_after_sync",
    "put_index_mid_write",
    "put_index_after_write",
    "undo_before_write",
    "undo_mid_write",
    "undo_after_write",
    "undo_after_sync",
    "journal_before_write",
    "journal_mid_write",
    "journal_after_write",
    "journal_after_sync",
    "snapshot_before_rename",
    "snapshot_after_rename",
    "journal_reset_before_rename",
];

/// Crash while connecting: every point, every arrival among the first blocks.
#[test]
fn crash_while_connecting_recovers_to_a_consistent_node_that_can_finish() {
    let blocks = real(6);
    let full = {
        let mut cs = Chainstate::new();
        for (h, (b, _)) in blocks.iter().enumerate() {
            let _ = cs.connect(b, h as u64);
        }
        digest_hex(&cs)
    };
    let (mut cases, mut fired) = (0, 0);
    let mut fired_at: BTreeMap<&str, usize> = BTreeMap::new();
    for (pi, p) in POINTS.iter().enumerate() {
        for nth in 1..=7_u64 {
            let dir = tmp(&format!("cc{pi}-{nth}"));
            let r = {
                let (mut n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
                // a checkpoint between blocks so that the snapshot points are reached too
                let f = Faults::at(p, nth, FaultAction::Error);
                let r1 = feed(&mut n, &blocks[..3], 0, &f);
                r1.and_then(|()| n.checkpoint(&f))
                    .and_then(|()| feed(&mut n, &blocks, 3, &f))
            };
            fired += usize::from(r.is_err());
            *fired_at.entry(p).or_insert(0) += usize::from(r.is_err());
            let (mut n, _) = StorageNode::open(&dir, SMALL, genesis())
                .unwrap_or_else(|e| panic!("{p}#{nth}: reopen: {e}"));
            assert_consistent(&n, &format!("{p}#{nth}"));
            let have = n.tip().map_or(0, |t| t.height as usize + 1);
            assert!(have <= blocks.len());
            feed(&mut n, &blocks, have, &Faults::none())
                .unwrap_or_else(|e| panic!("{p}#{nth}: finish: {e}"));
            assert_eq!(digest_hex(n.chainstate()), full, "{p}#{nth}: final digest");
            drop(n);
            let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("final reopen");
            assert_eq!(
                (rep.rolled_forward, rep.rolled_back, rep.rebuilt),
                (0, 0, false),
                "{p}#{nth}"
            );
            assert_eq!(digest_hex(n.chainstate()), full);
            cases += 1;
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    println!("crash_while_connecting: {cases} cases, {fired} faults fired");
    for p in POINTS {
        assert!(
            fired_at.get(p).copied().unwrap_or(0) >= 1,
            "the point {p} never fired"
        );
    }
}

/// Crash while disconnecting.
#[test]
fn crash_while_disconnecting_recovers_to_a_consistent_node() {
    let blocks = real(8);
    let mut fired = 0;
    for (pi, p) in [
        "journal_before_write",
        "journal_mid_write",
        "journal_after_write",
        "journal_after_sync",
        "put_index_mid_write",
        "put_index_after_write",
    ]
    .iter()
    .enumerate()
    {
        for nth in 1..=3_u64 {
            let dir = tmp(&format!("cd{pi}-{nth}"));
            {
                let (mut n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
                feed(&mut n, &blocks, 0, &Faults::none()).expect("feed");
                let f = Faults::at(p, nth, FaultAction::Error);
                for _ in 0..3 {
                    if n.disconnect_tip(&f).is_err() {
                        fired += 1;
                        break;
                    }
                }
            }
            let (mut n, _) = StorageNode::open(&dir, SMALL, genesis())
                .unwrap_or_else(|e| panic!("{p}#{nth}: {e}"));
            assert_consistent(&n, &format!("{p}#{nth}"));
            let h = n.tip().expect("tip").height as usize;
            assert!((4..=7).contains(&h), "{p}#{nth}: height {h}");
            feed(&mut n, &blocks, h + 1, &Faults::none()).expect("finish");
            assert_consistent(&n, "finished");
            assert_eq!(n.tip().expect("t").height, 7);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    assert!(fired >= 14, "{fired}");
}

/// A copy of `b` on top of `prev` with the easiest target, a nonce that meets it and the given timestamp.
fn easy_block(b: &Block, prev: [u8; 32], timestamp: u32) -> (Block, Vec<u8>) {
    let mut f = b.clone();
    f.header.prev_block_hash = prev;
    f.header.timestamp = timestamp;
    f.header.bits = 0x207f_ffff;
    f.header.nonce = 0;
    while !f.header.meets_own_target() {
        f.header.nonce += 1;
    }
    let raw = f.serialize();
    (f, raw)
}

/// `_load_from_index`: the chain is cut where a timestamp does not increase, and the chainstate that had applied the cut
/// blocks is rolled back.
#[test]
fn a_non_increasing_timestamp_cuts_the_chain_at_load() {
    let blocks = real(8);
    let dir = tmp("ts");
    {
        let (mut n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
        feed(&mut n, &blocks[..6], 0, &Faults::none()).expect("feed");
        let ts = blocks[5].0.header.timestamp;
        let (bad, raw) = easy_block(&blocks[6].0, blocks[5].0.hash(), ts); // equal to its parent's: not increasing
        n.connect_block(&bad, &raw, &Faults::none())
            .expect("the node does not judge timestamps");
        assert_eq!(n.tip().expect("t").height, 6);
    }
    let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("reopen");
    assert_eq!(n.tip().expect("t").height, 5, "{rep:?}");
    assert_eq!(rep.forgotten, 1);
    assert_eq!(rep.rolled_back, 1);
    assert_consistent(&n, "cut");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn damaged_chainstate_or_missing_undo_is_rebuilt_from_the_blocks() {
    let blocks = real(40);
    let dir = tmp("rebuild");
    let want = {
        let (mut n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
        feed(&mut n, &blocks, 0, &Faults::none()).expect("feed");
        n.checkpoint(&Faults::none()).expect("cp");
        digest_hex(n.chainstate())
    };
    // 1. a damaged snapshot
    let snap = dir.join("chainstate/rust-chainstate.snapshot");
    let mut d = std::fs::read(&snap).expect("snap");
    let mid = d.len() / 2;
    d[mid] ^= 0xff;
    std::fs::write(&snap, &d).expect("w");
    let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("open damaged");
    assert!(rep.rebuilt && rep.rolled_forward == 40, "{rep:?}");
    assert_eq!(digest_hex(n.chainstate()), want);
    drop(n);
    // 2. no chainstate at all
    std::fs::remove_dir_all(dir.join("chainstate")).expect("rm");
    let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("open none");
    assert_eq!(rep.rolled_forward, 40);
    assert_eq!(digest_hex(n.chainstate()), want);
    drop(n);
    let _ = std::fs::remove_dir_all(&dir);
}

fn copy_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).expect("mk");
    for e in std::fs::read_dir(from).expect("rd").flatten() {
        std::fs::copy(e.path(), to.join(e.file_name())).expect("cp");
    }
}

/// A chainstate that stands on blocks the chosen chain no longer contains: rolled back with undo; with the undo gone, rebuilt.
#[test]
fn chainstate_ahead_of_the_chain_is_rolled_back_or_rebuilt() {
    let blocks = real(40);
    let dir = tmp("ahead");
    let saved = tmp("ahead-saved");
    {
        let (mut n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
        feed(&mut n, &blocks, 0, &Faults::none()).expect("feed");
    }
    copy_dir(&dir.join("chainstate"), &saved);
    let want30 = {
        let (mut n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
        for _ in 0..10 {
            n.disconnect_tip(&Faults::none()).expect("disc");
        }
        digest_hex(n.chainstate())
    };
    // the chainstate of 40 blocks next to an index that says 30
    copy_dir(&saved, &dir.join("chainstate"));
    let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("open ahead");
    assert_eq!(
        (rep.rolled_back, rep.rolled_forward, rep.rebuilt),
        (10, 0, false),
        "{rep:?}"
    );
    assert_eq!(digest_hex(n.chainstate()), want30);
    assert_consistent(&n, "rolled back");
    drop(n);
    // the same, with the undo files gone: rebuilt from the blocks
    copy_dir(&saved, &dir.join("chainstate"));
    for e in std::fs::read_dir(dir.join("blocks")).expect("rd").flatten() {
        if e.file_name().to_string_lossy().starts_with("rev") {
            std::fs::remove_file(e.path()).expect("rm");
        }
    }
    let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("open no undo");
    assert!(rep.rebuilt, "{rep:?}");
    assert_eq!(digest_hex(n.chainstate()), want30);
    assert_consistent(&n, "rebuilt");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&saved);
}

#[test]
fn directories_that_are_not_ours_are_refused_untouched() {
    // Python index next to blk files
    let dir = tmp("py");
    std::fs::create_dir_all(dir.join("blocks/index")).expect("mk");
    std::fs::write(dir.join("blocks/index/CURRENT"), b"MANIFEST-000001\n").expect("w");
    std::fs::write(dir.join("blocks/blk00000.dat"), b"data that is not ours").expect("w");
    let err = StorageNode::open(&dir, SMALL, genesis())
        .err()
        .expect("refused");
    assert!(err.to_string().contains("legacy LevelDB"), "{err}");
    assert_eq!(
        std::fs::read(dir.join("blocks/blk00000.dat")).expect("r"),
        b"data that is not ours"
    );
    assert!(!dir.join("blocks/rust-index.log").exists());
    // blk files without any index: a reindex is needed, nothing is cut
    let dir2 = tmp("noidx");
    std::fs::create_dir_all(dir2.join("blocks")).expect("mk");
    let blk = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mainnet_data/blk00000.dat"
    ))
    .expect("blk");
    std::fs::write(dir2.join("blocks/blk00000.dat"), &blk).expect("w");
    let err = StorageNode::open(&dir2, SMALL, genesis())
        .err()
        .expect("refused");
    assert!(err.to_string().contains("reindex"), "{err}");
    assert_eq!(
        std::fs::read(dir2.join("blocks/blk00000.dat")).expect("r"),
        blk
    );
    assert!(!dir2.join("blocks/rust-index.log").exists());
    // a Python chainstate
    let dir3 = tmp("pycs");
    std::fs::create_dir_all(dir3.join("chainstate")).expect("mk");
    std::fs::write(dir3.join("chainstate/CURRENT"), b"MANIFEST-000001\n").expect("w");
    let err = StorageNode::open(&dir3, SMALL, genesis())
        .err()
        .expect("refused");
    assert!(err.to_string().contains("legacy LevelDB"), "{err}");
    for d in [dir, dir2, dir3] {
        let _ = std::fs::remove_dir_all(d);
    }
}
