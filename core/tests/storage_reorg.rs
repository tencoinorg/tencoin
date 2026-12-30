// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Live chain selection by the most accumulated work (`StorageNode::submit_block`).
//!
//! The blocks are synthetic test data (valid blocks at a tiny difficulty, `tests/common/synth.rs`) on top of the
//! mainnet genesis. Pass criteria: the tip is the chain of most work (not the longest), ties keep the tip, the
//! chainstate always equals the replay of the active chain, an invalid block never becomes active, a restart gives
//! the same answer, and a failure at any write point leaves a consistent node that reaches the same result.
mod common;
use common::hex;
use common::synth::*;
use std::path::{Path, PathBuf};
use tencoin_core::consensus::block::Block;
use tencoin_core::consensus::params::GENESIS_HASH;
use tencoin_core::consensus::reward::block_reward;
use tencoin_core::storage::blockstore::{STATUS_FAILED, STATUS_UNVERIFIED};
use tencoin_core::storage::chainselect::best_chain;
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::fault::{FaultAction, Faults};
use tencoin_core::storage::node::{StorageNode, SubmitOutcome};

const SMALL: usize = 256 * 1024;

fn genesis() -> [u8; 32] {
    let mut g = [0_u8; 32];
    for (i, c) in g.iter_mut().enumerate() {
        *c = u8::from_str_radix(&GENESIS_HASH[i * 2..i * 2 + 2], 16).expect("hex");
    }
    g
}
fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tcrs-reorg-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for e in std::fs::read_dir(from).expect("read_dir") {
        let e = e.expect("entry");
        let dest = to.join(e.file_name());
        if e.file_type().expect("type").is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            std::fs::copy(e.path(), dest).expect("copy");
        }
    }
}
fn digest(cs: &Chainstate) -> String {
    hex(&chainstate_digest(cs).0)
}
fn replay_active(node: &StorageNode) -> String {
    let mut cs = Chainstate::new();
    for (h, hash) in node.active().iter().enumerate() {
        let b = node.blocks().read_block(hash).expect("read");
        let _ = cs.connect(&b, h as u64);
    }
    digest(&cs)
}
fn assert_consistent(node: &StorageNode, what: &str) {
    assert_eq!(
        digest(node.chainstate()),
        replay_active(node),
        "{what}: chainstate != replay of the active chain"
    );
    let t = node.tip().expect("tip");
    assert_eq!(t.hash, *node.active().last().expect("last"), "{what}");
    assert_eq!(t.height as usize, node.active().len() - 1, "{what}");
}
/// A node on `dir` with only the genesis connected.
fn start(dir: &Path) -> StorageNode {
    let (mut n, _) = StorageNode::open(dir, SMALL, genesis()).expect("open");
    let (g, raw) = genesis_block();
    n.connect_block(&g, &raw, &Faults::none()).expect("genesis");
    n
}
fn reopen(dir: &Path) -> StorageNode {
    StorageNode::open(dir, SMALL, genesis()).expect("reopen").0
}
fn sub(n: &mut StorageNode, b: &(Block, Vec<u8>)) -> SubmitOutcome {
    n.submit_block(&b.0, &b.1, &Faults::none()).expect("submit")
}
fn gts() -> u32 {
    genesis_block().0.header.timestamp
}
fn hashes(v: &[(Block, Vec<u8>)]) -> Vec<[u8; 32]> {
    v.iter().map(|b| b.0.hash()).collect()
}
fn activated(o: SubmitOutcome) -> tencoin_core::storage::node::ReorgReport {
    match o {
        SubmitOutcome::Activated(r) => r,
        other => panic!("expected Activated, got {other:?}"),
    }
}
fn side(o: SubmitOutcome) -> tencoin_core::storage::node::ReorgReport {
    match o {
        SubmitOutcome::SideBranch(r) => r,
        other => panic!("expected SideBranch, got {other:?}"),
    }
}
fn path_of(prefix: &[[u8; 32]], tail: &[(Block, Vec<u8>)]) -> Vec<[u8; 32]> {
    let mut v = prefix.to_vec();
    v.extend(hashes(tail));
    v
}

#[test]
fn extensions_are_validated_and_bad_blocks_are_not_stored() {
    let dir = tmp("ext");
    let mut n = start(&dir);
    let g = genesis();
    let chain = branch(&g, 0, gts(), 3, EASY, 1);
    for b in &chain {
        let r = activated(sub(&mut n, b));
        assert_eq!(
            (r.connected.clone(), r.disconnected.len(), r.tip_changed),
            (vec![b.0.hash()], 0, true)
        );
    }
    assert_eq!(n.active(), path_of(&[g], &chain).as_slice());
    assert_consistent(&n, "extended");
    // known block
    assert_eq!(sub(&mut n, &chain[1]), SubmitOutcome::AlreadyKnown);
    // orphan: nothing stored
    let orphan = mine(&[7; 32], 9, gts() + 100, EASY, 5);
    assert_eq!(sub(&mut n, &orphan), SubmitOutcome::Orphan);
    assert!(n.blocks().get(&orphan.0.hash()).is_none());
    // timestamp not above the parent's
    let tip = chain[2].0.hash();
    let late = mine(&tip, 4, chain[2].0.header.timestamp, EASY, 6);
    assert!(
        matches!(sub(&mut n, &late), SubmitOutcome::Rejected(m) if m == "the timestamp is not above the parent's")
    );
    // the same on a side branch (the parent is not the tip): refused before anything is stored
    let late_side = mine(&chain[0].0.hash(), 2, chain[0].0.header.timestamp, EASY, 66);
    assert!(
        matches!(sub(&mut n, &late_side), SubmitOutcome::Rejected(m) if m == "the timestamp is not above the parent's")
    );
    assert!(n.blocks().get(&late_side.0.hash()).is_none());
    // proof of work not met
    let mut weak = mine(&tip, 4, chain[2].0.header.timestamp + 1, HARD, 7);
    while weak.0.header.meets_own_target() {
        weak.0.header.nonce += 1;
    }
    weak.1 = weak.0.serialize();
    assert!(matches!(sub(&mut n, &weak), SubmitOutcome::Rejected(m) if m.contains("structurally")));
    // valid structure, coinbase above the reward: rejected by the consensus rules, not stored
    let rich = mine_with(
        &tip,
        4,
        chain[2].0.header.timestamp + 1,
        EASY,
        8,
        script_for(8),
        block_reward(4) + 1,
        vec![],
    );
    let r = sub(&mut n, &rich);
    assert!(
        matches!(&r, SubmitOutcome::Rejected(m) if m.contains("CoinbaseTooHigh")),
        "{r:?}"
    );
    for b in [&orphan, &late, &weak, &rich] {
        assert!(
            n.blocks().get(&b.0.hash()).is_none(),
            "a rejected block must not be stored"
        );
    }
    assert_eq!(n.tip().expect("t").height, 3);
    assert_consistent(&n, "after the rejections");
}

#[test]
fn a_branch_with_less_work_is_kept_aside_and_ignored_at_load() {
    let dir = tmp("less");
    let mut n = start(&dir);
    let g = genesis();
    let a = branch(&g, 0, gts(), 3, MID, 1);
    for b in &a {
        activated(sub(&mut n, b));
    }
    // four easy blocks weigh less than three mid blocks
    let b = branch(&g, 0, gts(), 4, EASY, 2);
    for blk in &b {
        let r = side(sub(&mut n, blk));
        assert!(r.connected.is_empty() && r.disconnected.is_empty() && r.failed.is_empty());
        assert!(!r.tip_changed);
    }
    assert_eq!(n.active(), path_of(&[g], &a).as_slice());
    for blk in &b {
        let e = n.blocks().get(&blk.0.hash()).expect("stored");
        assert!(e.status & STATUS_UNVERIFIED != 0 && e.have_data());
    }
    assert_consistent(&n, "with a side branch");
    drop(n);
    let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("reopen");
    assert_eq!(n.active(), path_of(&[g], &a).as_slice());
    assert_eq!(
        (
            rep.rolled_back,
            rep.rolled_forward,
            rep.forgotten,
            rep.rebuilt
        ),
        (0, 0, 0, false)
    );
    assert!(
        n.blocks().get(&b[3].0.hash()).is_some(),
        "the side branch survives a restart"
    );
}

#[test]
fn equal_work_keeps_the_current_tip_also_when_the_other_hash_sorts_first() {
    let dir = tmp("tie");
    let mut n = start(&dir);
    let g = genesis();
    let a1 = mine(&g, 1, gts() + 1, EASY, 1);
    // a sibling whose hash sorts BEFORE a1's: the reference load rule (first in index order) would pick it
    let mut tag = 100;
    let b1 = loop {
        let b = mine(&g, 1, gts() + 1, EASY, tag);
        if b.0.hash() < a1.0.hash() {
            break b;
        }
        tag += 1;
    };
    activated(sub(&mut n, &a1));
    let r = side(sub(&mut n, &b1));
    assert!(!r.tip_changed);
    assert_eq!(n.tip().expect("t").hash, a1.0.hash());
    // what the plain reference rule says about the same index
    let plain = best_chain(&g, n.blocks().entries()).expect("chain");
    assert_eq!(
        plain.last(),
        Some(&b1.0.hash()),
        "the test must have a tie that the plain rule resolves the other way"
    );
    // a restart keeps the tip too
    drop(n);
    let mut n = reopen(&dir);
    assert_eq!(n.tip().expect("t").hash, a1.0.hash());
    // one more block on the other branch decides it
    let b2 = branch(&b1.0.hash(), 1, b1.0.header.timestamp, 1, EASY, 3);
    let r = activated(sub(&mut n, &b2[0]));
    assert_eq!(
        (r.disconnected, r.connected),
        (vec![a1.0.hash()], vec![b1.0.hash(), b2[0].0.hash()])
    );
    assert_consistent(&n, "after the tie was broken");
}

#[test]
fn more_work_beats_more_blocks_and_restart_agrees() {
    let dir = tmp("heavy");
    let mut n = start(&dir);
    let g = genesis();
    let a = branch(&g, 0, gts(), 3, MID, 1);
    for b in &a {
        activated(sub(&mut n, b));
    }
    let before = digest(n.chainstate());
    let heavy = branch(&g, 0, gts(), 1, HARD, 2);
    let r = activated(sub(&mut n, &heavy[0]));
    assert_eq!(
        r.disconnected,
        vec![a[2].0.hash(), a[1].0.hash(), a[0].0.hash()]
    );
    assert_eq!(r.connected, hashes(&heavy));
    assert!(r.failed.is_empty() && r.tip_changed);
    assert_eq!(n.active(), path_of(&[g], &heavy).as_slice());
    assert_ne!(digest(n.chainstate()), before);
    assert_consistent(&n, "after the reorganization");
    // the displaced blocks are kept and are NOT marked rolled back, so a later switch back stays possible
    assert!(
        n.blocks().get(&a[0].0.hash()).expect("kept").status
            & tencoin_core::storage::blockstore::STATUS_DISCONNECTED
            == 0
    );
    drop(n);
    let (n, rep) = StorageNode::open(&dir, SMALL, genesis()).expect("reopen");
    assert_eq!(n.active(), path_of(&[g], &heavy).as_slice());
    assert_eq!(
        (rep.rolled_back, rep.rolled_forward, rep.rebuilt),
        (0, 0, false)
    );
    assert_consistent(&n, "after the restart");
}

#[test]
fn an_invalid_block_on_a_heavier_branch_never_becomes_active() {
    let dir = tmp("invalid");
    let mut n = start(&dir);
    let g = genesis();
    let p = branch(&g, 0, gts(), 2, EASY, 1);
    for b in &p {
        activated(sub(&mut n, b));
    }
    let p2 = p[1].0.clone();
    let a3 = mine(&p2.hash(), 3, p2.header.timestamp + 1, EASY, 21);
    activated(sub(&mut n, &a3));
    let b3 = mine(&p2.hash(), 3, p2.header.timestamp + 1, EASY, 22);
    // heavy, structurally valid, but pays more than the reward
    let b4 = mine_with(
        &b3.0.hash(),
        4,
        b3.0.header.timestamp + 1,
        HARD,
        23,
        script_for(23),
        block_reward(4) + 1,
        vec![],
    );
    let b5 = mine(&b4.0.hash(), 5, b4.0.header.timestamp + 1, EASY, 24);
    side(sub(&mut n, &b3)); // equal work: stays
    let r = side(sub(&mut n, &b4));
    assert_eq!(r.failed.len(), 1);
    assert_eq!(r.failed[0].0, b4.0.hash());
    assert!(r.failed[0].1.contains("CoinbaseTooHigh"), "{:?}", r.failed);
    assert!(!r.tip_changed);
    assert_eq!(n.tip().expect("t").hash, a3.0.hash());
    assert!(n.blocks().get(&b4.0.hash()).expect("b4").status & STATUS_FAILED != 0);
    assert_consistent(&n, "after the failed branch");
    // a child of a failed block, and the failed block itself, are refused from now on
    assert!(matches!(sub(&mut n, &b5), SubmitOutcome::Rejected(m) if m.contains("parent")));
    assert!(matches!(sub(&mut n, &b4), SubmitOutcome::Rejected(_)));
    drop(n);
    let n = reopen(&dir);
    assert_eq!(n.tip().expect("t").hash, a3.0.hash());
    assert!(n.blocks().get(&b4.0.hash()).expect("b4").status & STATUS_FAILED != 0);
    assert_consistent(&n, "restart");
}

#[test]
fn a_valid_prefix_of_a_branch_with_an_invalid_block_can_still_win() {
    // branch B: b3 (hard, valid), b4 (invalid): the node ends on b3, which has more work than the old tip a3
    let dir = tmp("prefix");
    let mut n = start(&dir);
    let g = genesis();
    let p = branch(&g, 0, gts(), 2, EASY, 1);
    for b in &p {
        activated(sub(&mut n, b));
    }
    let p2 = p[1].0.clone();
    let a3 = mine(&p2.hash(), 3, p2.header.timestamp + 1, EASY, 31);
    activated(sub(&mut n, &a3));
    let b3 = mine(&p2.hash(), 3, p2.header.timestamp + 1, MID, 32);
    let b4 = mine_with(
        &b3.0.hash(),
        4,
        b3.0.header.timestamp + 1,
        EASY,
        33,
        script_for(33),
        block_reward(4) + 1,
        vec![],
    );
    // b4 first: its parent is unknown (orphan), b3 then wins on work, b4 is then judged on its own
    assert_eq!(sub(&mut n, &b4), SubmitOutcome::Orphan);
    let r = activated(sub(&mut n, &b3));
    assert_eq!(
        (r.disconnected, r.connected),
        (vec![a3.0.hash()], vec![b3.0.hash()])
    );
    let r = sub(&mut n, &b4);
    assert!(
        matches!(r, SubmitOutcome::Rejected(ref m) if m.contains("CoinbaseTooHigh")),
        "{r:?}"
    );
    assert_eq!(n.tip().expect("t").hash, b3.0.hash());
    assert_consistent(&n, "on b3");
}

fn points() -> [&'static str; 17] {
    [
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
    ]
}

/// The scenario of the crash tests: genesis + p1 p2 + a3 a4 (easy, active) and a heavy side block b3 on p2.
pub struct Scenario {
    pub base: PathBuf,
    pub stored: Vec<(Block, Vec<u8>)>,
    pub a_tip: [u8; 32],
    pub b_tip: [u8; 32],
    pub b_path: Vec<[u8; 32]>,
    pub b_digest: String,
}
pub fn scenario(name: &str) -> (Scenario, (Block, Vec<u8>)) {
    let base = tmp(name);
    let mut n = start(&base);
    let g = genesis();
    let p = branch(&g, 0, gts(), 2, EASY, 1);
    let p2 = p[1].0.clone();
    let a = branch(&p2.hash(), 2, p2.header.timestamp, 2, EASY, 41);
    for b in p.iter().chain(a.iter()) {
        activated(sub(&mut n, b));
    }
    let heavy = branch(&p2.hash(), 2, p2.header.timestamp, 1, HARD, 42);
    let mut want = Chainstate::new();
    let (gb, _) = genesis_block();
    let _ = want.connect(&gb, 0);
    for (h, b) in p.iter().chain(heavy.iter()).enumerate() {
        let _ = want.connect(&b.0, h as u64 + 1);
    }
    let a_tip = a[1].0.hash();
    let b_tip = heavy[0].0.hash();
    let b_path = path_of(&[g], &[p.clone(), heavy.clone()].concat());
    drop(n);
    let mut all = p;
    all.extend(a);
    (
        Scenario {
            base,
            stored: all,
            a_tip,
            b_tip,
            b_path,
            b_digest: digest(&want),
        },
        heavy[0].clone(),
    )
}

#[test]
fn a_failure_at_any_write_point_of_a_reorganization_leaves_a_consistent_node() {
    let (sc, heavy) = scenario("crash-base");
    // sanity: without a fault the reorganization reaches the expected chain and digest
    {
        let d = tmp("crash-clean");
        copy_dir(&sc.base, &d);
        let mut n = reopen(&d);
        assert_eq!(n.tip().expect("t").hash, sc.a_tip);
        let r = activated(sub(&mut n, &heavy));
        assert_eq!(r.disconnected.len(), 2);
        assert_eq!(n.active(), sc.b_path.as_slice());
        assert_eq!(digest(n.chainstate()), sc.b_digest);
    }
    let (mut fired, mut ended_old, mut ended_new) = (0, 0, 0);
    let mut fired_at: Vec<(&str, u32)> = Vec::new();
    for (pi, point) in points().iter().enumerate() {
        for nth in 1..=6_u64 {
            let d = tmp(&format!("crash-{pi}-{nth}"));
            copy_dir(&sc.base, &d);
            let mut n = reopen(&d);
            let faults = Faults::at(point, nth, FaultAction::Error);
            let res = n.submit_block(&heavy.0, &heavy.1, &faults);
            drop(n);
            if res.is_err() {
                fired += 1;
                match fired_at.iter_mut().find(|(p, _)| p == point) {
                    Some(x) => x.1 += 1,
                    None => fired_at.push((point, 1)),
                }
            }
            let mut n = StorageNode::open(&d, SMALL, genesis())
                .unwrap_or_else(|e| panic!("{point}#{nth}: reopen failed: {e}"));
            let n_ref = &n.0;
            assert_consistent(n_ref, &format!("{point}#{nth} after the crash"));
            // the undo record of a connected block is written BEFORE the chainstate is committed: no active block lacks one
            for h in n_ref.active() {
                assert!(
                    n_ref.has_readable_undo(h),
                    "{point}#{nth}: the active block {} has no readable undo record",
                    hex(h)
                );
            }
            let tip = n_ref.tip().expect("t").hash;
            assert!(
                tip == sc.a_tip || tip == sc.b_tip,
                "{point}#{nth}: unexpected tip {}",
                hex(&tip)
            );
            if tip == sc.a_tip {
                ended_old += 1;
            } else {
                ended_new += 1;
            }
            // finish: the block is submitted again (a no-op if it is stored) and the pending branch is activated
            let again =
                n.0.submit_block(&heavy.0, &heavy.1, &Faults::none())
                    .expect("resubmit");
            assert!(
                matches!(
                    again,
                    SubmitOutcome::Activated(_) | SubmitOutcome::AlreadyKnown
                ),
                "{point}#{nth}: {again:?}"
            );
            n.0.activate_best_chain(&Faults::none()).expect("activate");
            assert_eq!(n.0.active(), sc.b_path.as_slice(), "{point}#{nth}");
            assert_eq!(digest(n.0.chainstate()), sc.b_digest, "{point}#{nth}");
            assert_consistent(&n.0, &format!("{point}#{nth} final"));
            let _ = std::fs::remove_dir_all(&d);
        }
    }
    println!("reorganization faults: {fired} fired, {ended_old} ended on the old tip, {ended_new} on the new tip; {fired_at:?}");
    // every write point of the block, index, undo and journal writes is reached by a reorganization
    for p in points()
        .iter()
        .filter(|p| !p.starts_with("snapshot") && !p.contains("reset"))
    {
        assert!(
            fired_at.iter().any(|(q, _)| q == p),
            "the point {p} was never reached"
        );
    }
    assert!(fired >= 25, "{fired}");
    assert!(
        ended_old > 0 && ended_new > 0,
        "both outcomes must occur: {ended_old} {ended_new}"
    );
}

/// A crash right after a side block was stored (before it was validated) must not make a restart adopt it, valid or not.
#[test]
fn a_stored_but_unvalidated_branch_is_not_adopted_at_open() {
    for invalid in [false, true] {
        let d = tmp(&format!("unvalidated-{invalid}"));
        let mut n = start(&d);
        let g = genesis();
        let p = branch(&g, 0, gts(), 2, EASY, 1);
        for b in &p {
            activated(sub(&mut n, b));
        }
        let p2 = p[1].0.clone();
        let a3 = mine(&p2.hash(), 3, p2.header.timestamp + 1, EASY, 51);
        activated(sub(&mut n, &a3));
        let value = block_reward(3) + u64::from(invalid);
        let heavy = mine_with(
            &p2.hash(),
            3,
            p2.header.timestamp + 1,
            HARD,
            52,
            script_for(52),
            value,
            vec![],
        );
        // the first index frame of this call is the one that stores the block; the fault fires right after it
        let f = Faults::at("put_index_after_write", 1, FaultAction::Error);
        assert!(n.submit_block(&heavy.0, &heavy.1, &f).is_err());
        drop(n);
        let (mut n, rep) = StorageNode::open(&d, SMALL, genesis()).expect("reopen");
        assert_eq!(
            n.tip().expect("t").hash,
            a3.0.hash(),
            "invalid={invalid}: the unvalidated block must not be adopted"
        );
        assert_eq!((rep.rolled_back, rep.rolled_forward), (0, 0));
        let e = n
            .blocks()
            .get(&heavy.0.hash())
            .expect("the block was stored");
        assert!(e.status & STATUS_UNVERIFIED != 0);
        assert_consistent(&n, "after the reopen");
        // the pending branch is judged when the node activates it
        let out = n.activate_best_chain(&Faults::none()).expect("activate");
        if invalid {
            let r = side(out);
            assert_eq!(r.failed.len(), 1);
            assert_eq!(n.tip().expect("t").hash, a3.0.hash());
        } else {
            let r = activated(out);
            assert_eq!(r.connected, vec![heavy.0.hash()]);
            assert_eq!(n.tip().expect("t").hash, heavy.0.hash());
        }
        assert_consistent(&n, "after the activation");
    }
}

/// A crash in the middle of a reorganization can leave the chainstate on a validated prefix of the new branch whose work is
/// EQUAL to the old chain's. The restart must stay where the chainstate is (one rule, no flipping), not roll back to the
/// old chain because its hash sorts first.
#[test]
fn a_restart_keeps_the_chainstate_tip_when_chains_have_equal_work() {
    let d = tmp("tie-at-load");
    let mut n = start(&d);
    let g = genesis();
    let a3 = mine(&g, 1, gts() + 1, MID, 1);
    // b3 has the same work as a3, and sorts AFTER it, so that the plain rule (first in index order) would pick a3
    let mut tag = 200;
    let b3 = loop {
        let b = mine(&g, 1, gts() + 1, MID, tag);
        if b.0.hash() > a3.0.hash() {
            break b;
        }
        tag += 1;
    };
    let b4 = mine(&b3.0.hash(), 2, b3.0.header.timestamp + 1, EASY, 3);
    activated(sub(&mut n, &a3));
    side(sub(&mut n, &b3)); // equal work: stored, not active
                            // b4 makes the branch heavier. Frames of this call: store b4 (1), clear b3's flag (2), b3's undo (3), clear b4's flag (4):
                            // the fault tears the fourth, so the chainstate is on b3, with b4 stored but not validated
    let f = Faults::at("put_index_mid_write", 4, FaultAction::Error);
    assert!(n.submit_block(&b4.0, &b4.1, &f).is_err());
    drop(n);
    let (mut n, rep) = StorageNode::open(&d, SMALL, genesis()).expect("reopen");
    assert_eq!(
        n.tip().expect("t").hash,
        b3.0.hash(),
        "the node must stay on the chainstate's tip"
    );
    assert_eq!(
        (rep.rolled_back, rep.rolled_forward, rep.rebuilt),
        (0, 0, false)
    );
    assert_consistent(&n, "after the reopen");
    // finishing the activation reaches b4
    let r = activated(n.activate_best_chain(&Faults::none()).expect("activate"));
    assert_eq!(r.connected, vec![b4.0.hash()]);
    assert_consistent(&n, "after the activation");
}

fn helper() -> PathBuf {
    let exe = std::env::current_exe().expect("exe");
    let dir = exe.parent().and_then(Path::parent).expect("target dir");
    let p = dir.join("examples").join("storage_crash");
    {
        // `cargo test --test ...` does not build examples (and a stale one may exist): build the helper in the profile of this
        // test binary (a no-op when it is current)
        let release = dir.file_name().is_some_and(|n| n == "release");
        let mut c = std::process::Command::new("cargo");
        c.args(["build", "--locked", "--example", "storage_crash"])
            .current_dir(env!("CARGO_MANIFEST_DIR"));
        if release {
            c.arg("--release");
        }
        assert!(c.status().expect("cargo build of the helper").success());
    }
    assert!(p.exists(), "the helper is missing: {}", p.display());
    p
}

/// The process is killed for real (abort at a write point) while it reorganizes; the directory is reopened and finished.
#[test]
fn a_process_killed_inside_a_reorganization_recovers() {
    let (sc, heavy) = scenario("kill-base");
    let file = std::env::temp_dir().join(format!("tcrs-reorg-{}-heavy.hex", std::process::id()));
    std::fs::write(&file, format!("{}\n", hex(&heavy.1))).expect("write");
    let (mut killed, mut total, mut old, mut new) = (0, 0, 0, 0);
    for (pi, point) in points().iter().enumerate() {
        for nth in [1_u64, 2, 3] {
            let d = tmp(&format!("kill-{pi}-{nth}"));
            copy_dir(&sc.base, &d);
            let st = std::process::Command::new(helper())
                .args(["submit", d.to_str().expect("p"), file.to_str().expect("f")])
                .env("TENCOIN_FAULT", format!("{point}:{nth}"))
                .status()
                .expect("spawn");
            total += 1;
            killed += i32::from(!st.success());
            let n = reopen(&d);
            assert_consistent(&n, &format!("{point}#{nth} after the kill"));
            let tip = n.tip().expect("t").hash;
            assert!(tip == sc.a_tip || tip == sc.b_tip, "{point}#{nth}");
            if tip == sc.a_tip {
                old += 1;
            } else {
                new += 1;
            }
            drop(n);
            // a normal run of the helper finishes the job (submits the block again, activates)
            let st = std::process::Command::new(helper())
                .args(["submit", d.to_str().expect("p"), file.to_str().expect("f")])
                .env_remove("TENCOIN_FAULT")
                .status()
                .expect("spawn");
            assert!(st.success(), "{point}#{nth}: the finishing run failed");
            let n = reopen(&d);
            assert_eq!(n.active(), sc.b_path.as_slice(), "{point}#{nth}");
            assert_eq!(digest(n.chainstate()), sc.b_digest, "{point}#{nth}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }
    println!("reorganization kills: {total} runs, {killed} processes killed, {old} reopened on the old tip, {new} on the new tip");
    assert!(killed >= 25, "{killed}");
    assert!(old > 0 && new > 0);
}
