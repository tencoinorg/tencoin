// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P7-04: the pacing rules of the shadow's block sync (`_sync_blocks` of the reference) and the "relay nothing" rule,
//! with a stopped clock and real blocks, no socket. The reference's loop runs on threads and `time.sleep`, so its
//! pacing cannot be compared byte for byte; the rules are read from `p2p_node.py` (`SYNC_BATCH`, `BURST_QUIET`,
//! `IDLE_LIMIT`, `MAX_FAILED_CHUNKS`) and checked here at their exact boundaries. The interop test
//! (`shadow_interop.rs`) runs the same code against the real reference node.

use std::path::{Path, PathBuf};

use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::params::GENESIS_HASH;
use tencoin_core::p2p::messages::ping_message;
use tencoin_core::p2p::messages::{
    block_message, getblocks_message, ip_to_16, version_message, VersionArgs,
};
use tencoin_core::p2p::protocol::{MSG_GETBLOCKS, MSG_INV, MSG_TX};
use tencoin_core::p2p::session::{Direction, Session, SessionConfig, SERVICE_P2P_V2};
use tencoin_core::p2p::shadow::{
    Reaction, Shadow, SyncState, VerdictKind, BURST_QUIET, IDLE_LIMIT, MAX_FAILED_CHUNKS,
    SYNC_BATCH,
};
use tencoin_core::p2p::wire::pack;
use tencoin_core::storage::blockfile::BlockFile;
use tencoin_core::storage::node::StorageNode;

const T0: f64 = 1_800_000_000.0;

fn genesis_hash() -> [u8; 32] {
    let mut g = [0_u8; 32];
    for (i, c) in g.iter_mut().enumerate() {
        *c = u8::from_str_radix(&GENESIS_HASH[i * 2..i * 2 + 2], 16).expect("hex");
    }
    g
}

fn real(n: usize) -> Vec<(Block, Vec<u8>)> {
    let f = BlockFile::open(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mainnet_data/blk00000.dat"
    )))
    .expect("blk00000.dat");
    (0..n)
        .map(|i| {
            let raw = f.payload(i).expect("payload").to_vec();
            let (b, _) = Block::parse(&raw, 0, ParserFlavor::Storage).expect("parse");
            (b, raw)
        })
        .collect()
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tcrs-shadowlogic-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// A shadow whose peer announced `peer_height`, and the blocks `0..=peer_height` of the real chain.
fn setup(name: &str, peer_height: i32) -> (Shadow, Vec<(Block, Vec<u8>)>, PathBuf) {
    setup_with(name, peer_height, 0)
}

fn setup_with(
    name: &str,
    peer_height: i32,
    services: u64,
) -> (Shadow, Vec<(Block, Vec<u8>)>, PathBuf) {
    let blocks = real(usize::try_from(peer_height).expect("h") + 1);
    let dir = tmp(name);
    // the node defines the genesis itself; the real blocks only feed the sync
    let (node, _) = StorageNode::open_canonical(&dir, 64 * 1024 * 1024).expect("open");
    assert_eq!(
        node.tip().map(|t| t.hash),
        Some(genesis_hash()),
        "the built-in genesis is the first block of the real chain"
    );
    let cfg = SessionConfig {
        nonce: 1,
        node_id: [7; 32],
        services: 0,
        user_agent: "/t/".to_string(),
        listen_port: 0,
        local_ip: ip_to_16("127.0.0.1"),
    };
    let session = Session::new(
        cfg,
        Direction::Outbound,
        ip_to_16("127.0.0.1"),
        10110,
        T0,
        0.0,
    );
    let mut shadow = Shadow::new(session, node);
    let _ = shadow.open(T0);
    let mut args = VersionArgs::new(peer_height, "/ref/", 2, 1_700_000_000);
    args.services = services;
    let r = shadow.on_read(&version_message(&args), T0, 0.0);
    // the first request goes out with the first read that told the peer's height: GETBLOCKS(1)
    assert!(
        r.send.ends_with(&getblocks_message(1)),
        "no GETBLOCKS(1) after VERSION"
    );
    assert_eq!(
        shadow.target(),
        Some(u64::try_from(peer_height).expect("h"))
    );
    (shadow, blocks, dir)
}

fn asked(r: &Reaction, start: u32) -> bool {
    r.send.ends_with(&getblocks_message(start))
}

fn feed(
    shadow: &mut Shadow,
    blocks: &[(Block, Vec<u8>)],
    from: usize,
    to: usize,
    now: f64,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (_, raw) in &blocks[from..to] {
        bytes.extend(block_message(raw));
    }
    shadow.on_read(&bytes, now, now - T0).send
}

#[test]
fn a_silent_peer_gets_a_new_request_after_the_idle_limit_and_stalls_after_six() {
    let (mut s, _b, dir) = setup("idle", 50);
    let mut now = T0;
    let mut failures = 0;
    // before IDLE_LIMIT (strictly greater is needed): nothing
    assert!(!asked(&s.on_timer(now + IDLE_LIMIT, false), 1));
    for _ in 0..MAX_FAILED_CHUNKS - 1 {
        now += IDLE_LIMIT + 0.5;
        let r = s.on_timer(now, false);
        assert!(asked(&r, 1), "a lost request is asked again");
        failures += 1;
        assert_eq!(s.state(), SyncState::Syncing);
    }
    assert_eq!(failures, MAX_FAILED_CHUNKS - 1);
    now += IDLE_LIMIT + 0.5;
    assert!(!asked(&s.on_timer(now, false), 1));
    assert_eq!(s.state(), SyncState::Stalled);
    // a stalled round stays stalled
    assert!(!asked(&s.on_timer(now + 1_000.0, false), 1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_burst_that_moved_the_height_is_over_after_the_quiet_time_and_the_next_chunk_is_asked() {
    let (mut s, blocks, dir) = setup("burst", 50);
    let r = feed(&mut s, &blocks, 1, 11, T0 + 1.0);
    assert!(r.is_empty(), "ten blocks of fifty: the burst may go on");
    assert_eq!(s.node().tip().expect("tip").height, 10);
    // BURST_QUIET after the last progress: exactly at the limit nothing, just after it the next request
    assert!(!asked(&s.on_timer(T0 + 1.0 + BURST_QUIET, false), 11));
    let r = s.on_timer(T0 + 1.0 + BURST_QUIET + 0.1, false);
    assert_eq!(
        r.send,
        getblocks_message(11),
        "the next request starts above our tip"
    );
    // that burst moved the height, so a failure counter is not running
    let r = s.on_timer(T0 + 2.0 + 2.0 * BURST_QUIET + 0.2, false);
    assert!(
        r.send.is_empty(),
        "the second request has had no progress: only IDLE_LIMIT ends it"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_whole_batch_is_followed_by_the_next_request_at_once_and_the_sync_completes() {
    let n = usize::try_from(SYNC_BATCH).expect("n") + 20;
    let (mut s, blocks, dir) = setup("batch", i32::try_from(n).expect("n"));
    // one block short of a batch: no new request
    let r = feed(
        &mut s,
        &blocks,
        1,
        usize::try_from(SYNC_BATCH).expect("n"),
        T0 + 1.0,
    );
    assert!(
        r.is_empty(),
        "{} blocks are not a whole batch",
        SYNC_BATCH - 1
    );
    // the batch-th block: the next request at once
    let r = feed(
        &mut s,
        &blocks,
        usize::try_from(SYNC_BATCH).expect("n"),
        usize::try_from(SYNC_BATCH).expect("n") + 1,
        T0 + 1.1,
    );
    assert_eq!(
        r,
        getblocks_message(u32::try_from(SYNC_BATCH).expect("n") + 1)
    );
    let r = feed(
        &mut s,
        &blocks,
        usize::try_from(SYNC_BATCH).expect("n") + 1,
        n + 1,
        T0 + 1.2,
    );
    assert!(r.is_empty());
    assert_eq!(s.state(), SyncState::Complete);
    assert!(s
        .verdicts()
        .iter()
        .all(|v| v.kind == VerdictKind::Activated));
    assert_eq!(s.verdicts().len(), n);
    assert_eq!(s.requests_sent(), 2);
    // done: later ticks send nothing
    assert!(!asked(&s.on_timer(T0 + 1_000.0, true), n as u32 + 1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_bad_block_is_judged_logged_and_nothing_is_relayed() {
    let (mut s, blocks, dir) = setup("bad", 5);
    // block 3 before block 1: its parent is unknown
    let r = feed(&mut s, &blocks, 3, 4, T0 + 1.0);
    assert!(r.is_empty());
    // a block with a damaged payload
    let mut raw = blocks[1].1.clone();
    raw.truncate(raw.len() / 2);
    let r = s.on_read(&block_message(&raw), T0 + 1.1, 1.1);
    assert!(r.send.is_empty());
    // a block whose proof of work is destroyed (the nonce bytes are the last four of the 80-byte header)
    let mut forged = blocks[1].1.clone();
    forged[79] ^= 0xff;
    let r = s.on_read(&block_message(&forged), T0 + 1.2, 1.2);
    assert!(r.send.is_empty());
    // the good one
    let _ = feed(&mut s, &blocks, 1, 2, T0 + 1.3);
    // an INV and a TX are counted and dropped: nothing goes out
    let r = s.on_read(&pack(MSG_INV, &[0]), T0 + 1.4, 1.4);
    assert!(r.send.is_empty());
    let r = s.on_read(&pack(MSG_TX, &[1, 2, 3]), T0 + 1.5, 1.5);
    assert!(r.send.is_empty());
    let kinds: Vec<_> = s.verdicts().iter().map(|v| v.kind).collect();
    assert_eq!(
        kinds,
        vec![
            VerdictKind::Orphan,
            VerdictKind::Unparsable,
            VerdictKind::Rejected,
            VerdictKind::Activated
        ]
    );
    assert!(s.verdicts()[0].hash.is_some() && s.verdicts()[1].hash.is_none());
    assert_eq!(s.ignored().get(&MSG_INV), Some(&1));
    assert_eq!(s.ignored().get(&MSG_TX), Some(&1));
    assert_eq!(s.node().tip().expect("tip").height, 1);
    // a peer that asks us for blocks is not served
    let r = s.on_read(&getblocks_message(1), T0 + 1.6, 1.6);
    assert!(r.send.is_empty());
    assert!(
        s.ignored().get(&MSG_GETBLOCKS).is_none(),
        "the shadow serves nobody, the request is not even passed on"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_v2_peer_can_raise_the_target_height_but_never_lower_it() {
    let (mut s, _b, dir) = setup_with("target", 50, SERVICE_P2P_V2);
    assert_eq!(s.target(), Some(50));
    let _ = s.on_read(&ping_message(1.0, Some(80)), T0 + 1.0, 1.0);
    assert_eq!(
        s.target(),
        Some(80),
        "a PING with a higher height raises the target"
    );
    let _ = s.on_read(&ping_message(2.0, Some(60)), T0 + 2.0, 2.0);
    assert_eq!(s.target(), Some(80), "a lower height never lowers it");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_failure_count_starts_again_after_a_whole_batch() {
    let n = usize::try_from(SYNC_BATCH).expect("n") + 40;
    let (mut s, blocks, dir) = setup("reset", i32::try_from(n).expect("n"));
    let mut now = T0;
    for _ in 0..MAX_FAILED_CHUNKS - 1 {
        now += IDLE_LIMIT + 0.5;
        assert!(asked(&s.on_timer(now, false), 1));
    }
    // a whole batch arrives at last: the counter is cleared
    let b = usize::try_from(SYNC_BATCH).expect("n");
    let r = feed(&mut s, &blocks, 1, b + 1, now + 1.0);
    assert!(r.ends_with(&getblocks_message(u32::try_from(b).expect("n") + 1)));
    now += 1.0;
    for _ in 0..MAX_FAILED_CHUNKS - 1 {
        now += IDLE_LIMIT + 0.5;
        assert!(
            asked(&s.on_timer(now, false), u32::try_from(b).expect("n") + 1),
            "the failures before the batch must not count any more"
        );
    }
    assert_eq!(s.state(), SyncState::Syncing);
    let _ = std::fs::remove_dir_all(&dir);
}
