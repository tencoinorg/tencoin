// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P5-06: the process is killed FOR REAL (`abort()` at a write point, in a child process, `examples/storage_crash.rs`), the
//! directory is reopened, and the node must be consistent (its chainstate is exactly the replay of its active chain), carry on
//! to the same final digest, and a killed reindex must start over to the golden result. A process kill is not a power cut: see
//! the example's text.
use std::path::{Path, PathBuf};
use std::process::Command;
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::params::GENESIS_HASH;
use tencoin_core::storage::blockfile::BlockFile;
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::fault::Faults;
use tencoin_core::storage::node::{NodeError, StorageNode};

const SMALL: usize = 256 * 1024;
const REAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/mainnet_data/blk00000.dat");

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
    let p = std::env::temp_dir().join(format!("tcrs-kill-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}
fn helper() -> PathBuf {
    let exe = std::env::current_exe().expect("exe");
    let dir = exe.parent().and_then(Path::parent).expect("target dir");
    let p = dir.join("examples").join("storage_crash");
    if !p.exists() {
        // `cargo test --test ...` does not build examples; build the helper in the profile of this test binary
        let release = dir.file_name().is_some_and(|n| n == "release");
        let mut c = Command::new("cargo");
        c.args(["build", "--locked", "--example", "storage_crash"])
            .current_dir(env!("CARGO_MANIFEST_DIR"));
        if release {
            c.arg("--release");
        }
        let st = c.status().expect("cargo build of the helper");
        assert!(st.success(), "building the helper failed");
    }
    assert!(p.exists(), "the helper is missing: {}", p.display());
    p
}
fn run(args: &[&str], fault: Option<&str>) -> std::process::ExitStatus {
    let mut c = Command::new(helper());
    c.args(args);
    match fault {
        Some(f) => c.env("TENCOIN_FAULT", f),
        None => c.env_remove("TENCOIN_FAULT"),
    };
    c.status().expect("spawn")
}
fn real(n: usize) -> Vec<Block> {
    let f = BlockFile::open(Path::new(REAL)).expect("blk");
    (0..n)
        .map(|i| {
            Block::parse(f.payload(i).expect("p"), 0, ParserFlavor::Storage)
                .expect("b")
                .0
        })
        .collect()
}
fn replay_digest(blocks: &[Block]) -> String {
    let mut cs = Chainstate::new();
    for (h, b) in blocks.iter().enumerate() {
        let _ = cs.connect(b, h as u64);
    }
    hex(&chainstate_digest(&cs).0)
}
fn assert_consistent(node: &StorageNode, what: &str) {
    let mut cs = Chainstate::new();
    for (h, hash) in node.active().iter().enumerate() {
        let b = node.blocks().read_block(hash).expect("read");
        let _ = cs.connect(&b, h as u64);
    }
    assert_eq!(
        hex(&chainstate_digest(node.chainstate()).0),
        hex(&chainstate_digest(&cs).0),
        "{what}"
    );
}

#[test]
fn killed_while_connecting_then_reopened() {
    let count = 12;
    let full = replay_digest(&real(count));
    let points = [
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
    ];
    let (mut killed, mut total) = (0, 0);
    for (pi, p) in points.iter().enumerate() {
        for nth in [1_u64, 2, 5, 9, 12] {
            let dir = tmp(&format!("c{pi}-{nth}"));
            let st = run(
                &[
                    "connect",
                    dir.to_str().expect("p"),
                    REAL,
                    &count.to_string(),
                ],
                Some(&format!("{p}:{nth}")),
            );
            total += 1;
            if !st.success() {
                killed += 1;
            }
            let (n, _) = StorageNode::open(&dir, SMALL, genesis())
                .unwrap_or_else(|e| panic!("{p}#{nth}: {e}"));
            assert_consistent(&n, &format!("{p}#{nth}"));
            // the rest is done by a normal run of the same helper (it resumes after the tip)
            drop(n);
            let st = run(
                &[
                    "connect",
                    dir.to_str().expect("p"),
                    REAL,
                    &count.to_string(),
                ],
                None,
            );
            assert!(st.success(), "{p}#{nth}: resume failed");
            let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("final");
            assert_eq!(
                (rep.rolled_forward, rep.rolled_back, rep.rebuilt),
                (0, 0, false),
                "{p}#{nth}"
            );
            assert_eq!(hex(&chainstate_digest(n.chainstate()).0), full, "{p}#{nth}");
            assert_eq!(n.tip().expect("t").height as usize, count - 1);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    println!("killed_while_connecting: {total} runs, {killed} processes killed by abort");
    assert!(killed >= 60, "{killed}");
}

#[test]
fn killed_while_disconnecting_then_reopened() {
    let blocks = real(10);
    let mut killed = 0;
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
        for nth in [1_u64, 2, 3] {
            let dir = tmp(&format!("d{pi}-{nth}"));
            // the faults apply to the whole run, so connect first without, then disconnect with
            assert!(run(&["connect", dir.to_str().expect("p"), REAL, "10"], None).success());
            let st = run(
                &["disconnect", dir.to_str().expect("p"), REAL, "10", "3"],
                Some(&format!("{p}:{nth}")),
            );
            killed += usize::from(!st.success());
            let (n, _) = StorageNode::open(&dir, SMALL, genesis())
                .unwrap_or_else(|e| panic!("{p}#{nth}: {e}"));
            assert_consistent(&n, &format!("{p}#{nth}"));
            let h = n.tip().expect("t").height as usize;
            assert!((6..=9).contains(&h), "{p}#{nth}: {h}");
            assert_eq!(
                hex(&chainstate_digest(n.chainstate()).0),
                replay_digest(&blocks[..=h]),
                "{p}#{nth}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    assert!(killed >= 14, "{killed}");
}

#[test]
fn killed_reindex_starts_over_and_reaches_the_same_result() {
    let blocks = real(300);
    let want = replay_digest(&blocks);
    // a source directory with the first 300 blocks of the real file
    let f = BlockFile::open(Path::new(REAL)).expect("blk");
    let mut data = Vec::new();
    for i in 0..300 {
        let raw = f.payload(i).expect("p");
        data.extend_from_slice(&[0x0a, 0x0d, 0x0e, 0x10]);
        data.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        data.extend_from_slice(raw);
    }
    let src = tmp("rk-src");
    std::fs::write(src.join("blk00000.dat"), &data).expect("w");
    let mut killed = 0;
    for (p, nth) in [
        ("reindex_after_marker", 1_u64),
        ("reindex_after_wipe", 1),
        ("reindex_after_scan", 1),
        ("block_mid_write", 3),
        ("block_after_write", 150),
        ("put_index_after_write", 290),
        ("reindex_after_blocks", 1),
    ] {
        let dir = tmp(&format!("rk-{p}-{nth}"));
        let st = run(
            &[
                "reindex",
                dir.to_str().expect("p"),
                src.to_str().expect("s"),
            ],
            Some(&format!("{p}:{nth}")),
        );
        killed += usize::from(!st.success());
        if dir.join("rust-reindex.pending").exists() {
            assert!(
                matches!(
                    StorageNode::open(&dir, SMALL, genesis()),
                    Err(NodeError::ReindexPending)
                ),
                "{p}"
            );
        }
        assert!(
            run(
                &[
                    "reindex",
                    dir.to_str().expect("p"),
                    src.to_str().expect("s")
                ],
                None
            )
            .success(),
            "{p}: rerun"
        );
        let (n, _) = StorageNode::open(&dir, SMALL, genesis()).expect("open");
        assert_eq!(hex(&chainstate_digest(n.chainstate()).0), want, "{p}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert_eq!(
        std::fs::read(src.join("blk00000.dat")).expect("r"),
        data,
        "the source stays as it was"
    );
    assert!(killed >= 6, "{killed}");
    let _ = Faults::none();
    let _ = std::fs::remove_dir_all(&src);
}
