// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P5-03 / P5-06 (chainstate part): the snapshot + journal store survives every injected stop, every torn tail, every flipped byte.
//! The blocks are the first part of the owner's real `blk00000.dat`; "the right state after k steps" is computed independently
//! by an in-memory `Chainstate` that never touches the disk.
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::storage::blockfile::BlockFile;
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::chainstate_store::{ChainstateStore, StoreError};
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::fault::{FaultAction, Faults};

const N: usize = 1200;

fn blocks() -> Vec<Block> {
    let f = BlockFile::open(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mainnet_data/blk00000.dat"
    )))
    .expect("read");
    (0..N)
        .map(|i| {
            Block::parse(f.payload(i).expect("payload"), 0, ParserFlavor::Storage)
                .expect("parses")
                .0
        })
        .collect()
}

/// digests[k] = digest of the state after k blocks (k = 0: empty).
struct Model {
    digests: Vec<[u8; 32]>,
}

fn model(bl: &[Block]) -> Model {
    let mut cs = Chainstate::new();
    let mut digests = vec![chainstate_digest(&cs).0];
    for (h, b) in bl.iter().enumerate() {
        let _ = cs.connect(b, h as u64);
        digests.push(chainstate_digest(&cs).0);
    }
    Model { digests }
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("tencoin_cs_{}_{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Connect block `k` (0-based) on the store: mutate the memory state, then make it durable.
fn step(st: &mut ChainstateStore, bl: &[Block], k: usize, f: &Faults) -> Result<(), StoreError> {
    let (_u, delta) = st.state_mut().connect(&bl[k], k as u64);
    let tip = st.state().tip();
    st.commit(&delta, tip, f)
}

#[test]
fn a_store_reopens_to_exactly_what_was_committed() {
    let bl = blocks();
    let m = model(&bl);
    let dir = tmpdir("reopen");
    let mut st = ChainstateStore::open(&dir).expect("open");
    for k in 0..N {
        step(&mut st, &bl, k, &Faults::none()).expect("commit");
        if k == 300 || k == 777 {
            st.checkpoint(&Faults::none()).expect("checkpoint");
        }
        if k % 150 == 149 {
            drop(st);
            st = ChainstateStore::open(&dir).expect("reopen");
            assert_eq!(
                chainstate_digest(st.state()).0,
                m.digests[k + 1],
                "after {} blocks",
                k + 1
            );
            assert_eq!(st.seq() as usize, k + 1);
        }
    }
    assert_eq!(st.recovery().bytes_truncated, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn every_fault_point_leaves_the_state_before_or_after_the_step() {
    let bl = blocks();
    let m = model(&bl);
    let points = [
        "journal_before_write",
        "journal_mid_write",
        "journal_after_write",
        "journal_after_sync",
    ];
    let mut cases = 0;
    for (pi, point) in points.iter().enumerate() {
        for at in [0_usize, 1, 2, 150, 600, 1199] {
            let dir = tmpdir(&format!("fault_{pi}_{at}"));
            let mut st = ChainstateStore::open(&dir).expect("open");
            let mut failed_at = None;
            for k in 0..N {
                // the fault is armed for exactly step `at`
                let f = if k == at {
                    Faults::at(point, 1, FaultAction::Error)
                } else {
                    Faults::none()
                };
                if step(&mut st, &bl, k, &f).is_err() {
                    failed_at = Some(k);
                    break;
                }
                if k == 100 {
                    st.checkpoint(&Faults::none()).expect("checkpoint");
                }
                if k == at {
                    break;
                }
            }
            drop(st); // the process "dies": nothing else is written
            let failed = failed_at.expect("the fault fired");
            assert_eq!(failed, at);
            let st = ChainstateStore::open(&dir).expect("recover");
            let d = chainstate_digest(st.state()).0;
            // the step is atomic: not applied (before), or whole (after), never in between
            let before = m.digests[at];
            let after = m.digests[at + 1];
            assert!(
                d == before || d == after,
                "{point} at step {at}: neither before nor after"
            );
            if *point == "journal_before_write" || *point == "journal_mid_write" {
                assert_eq!(d, before, "{point}: the step must not survive");
            }
            if *point == "journal_after_sync" {
                assert_eq!(d, after, "a synced step must survive");
            }
            // the recovered store carries on and reaches the right end
            let mut st = st;
            let resume = if d == after { at + 1 } else { at };
            assert_eq!(st.seq() as usize, resume);
            for k in resume..N {
                step(&mut st, &bl, k, &Faults::none()).expect("resume");
            }
            assert_eq!(chainstate_digest(st.state()).0, m.digests[N]);
            drop(st);
            let st = ChainstateStore::open(&dir).expect("reopen");
            assert_eq!(chainstate_digest(st.state()).0, m.digests[N]);
            let _ = std::fs::remove_dir_all(&dir);
            cases += 1;
        }
    }
    println!("fault cases: {cases}");
}

#[test]
fn checkpoint_faults_never_lose_or_repeat_a_step() {
    let bl = blocks();
    let m = model(&bl);
    for point in [
        "snapshot_before_rename",
        "snapshot_after_rename",
        "journal_reset_before_rename",
    ] {
        let dir = tmpdir(point);
        let mut st = ChainstateStore::open(&dir).expect("open");
        for k in 0..400 {
            step(&mut st, &bl, k, &Faults::none()).expect("commit");
        }
        st.checkpoint(&Faults::none()).expect("first checkpoint");
        for k in 400..500 {
            step(&mut st, &bl, k, &Faults::none()).expect("commit");
        }
        assert!(st
            .checkpoint(&Faults::at(point, 1, FaultAction::Error))
            .is_err());
        drop(st);
        let mut st = ChainstateStore::open(&dir).expect("recover");
        assert_eq!(chainstate_digest(st.state()).0, m.digests[500], "{point}");
        assert_eq!(st.seq(), 500);
        for k in 500..N {
            step(&mut st, &bl, k, &Faults::none()).expect("resume");
        }
        drop(st);
        let st = ChainstateStore::open(&dir).expect("reopen");
        assert_eq!(chainstate_digest(st.state()).0, m.digests[N], "{point}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_cut_or_damaged_journal_recovers_to_a_prefix_of_the_history() {
    let bl = blocks();
    let m = model(&bl);
    let dir = tmpdir("damage");
    let mut st = ChainstateStore::open(&dir).expect("open");
    for k in 0..N {
        step(&mut st, &bl, k, &Faults::none()).expect("commit");
    }
    drop(st);
    let jpath = dir.join("rust-chainstate.journal");
    let original = std::fs::read(&jpath).expect("journal");
    let mut x = 0x9E37_79B9_u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut cases = 0;
    for round in 0..60 {
        let mut damaged = original.clone();
        let truncated_only = round % 2 == 0;
        let cut = 12 + (next() as usize) % (original.len() - 12);
        if truncated_only {
            damaged.truncate(cut);
        } else {
            let i = 12 + (next() as usize) % (original.len() - 12);
            damaged[i] ^= 1 << (next() % 8);
        }
        std::fs::write(&jpath, &damaged).expect("write");
        let st = ChainstateStore::open(&dir).expect("recovers");
        let k = st.seq() as usize;
        assert!(k <= N);
        assert_eq!(
            chainstate_digest(st.state()).0,
            m.digests[k],
            "prefix of {k} steps (round {round})"
        );
        let tip = st.state().tip().map(|t| t.height as usize + 1).unwrap_or(0);
        assert_eq!(tip, k);
        if truncated_only {
            assert!(k < N || cut >= original.len());
        } else {
            assert!(
                k < N,
                "a flipped byte inside the journal must cost at least the step it hit"
            );
        }
        // the file was cut back to the valid part
        let after = std::fs::read(&jpath).expect("journal");
        assert!(after.len() <= damaged.len());
        cases += 1;
    }
    println!("damage cases: {cases}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_damaged_snapshot_and_a_python_database_are_refused() {
    let bl = blocks();
    let dir = tmpdir("snapshot");
    let mut st = ChainstateStore::open(&dir).expect("open");
    for k in 0..50 {
        step(&mut st, &bl, k, &Faults::none()).expect("commit");
    }
    st.checkpoint(&Faults::none()).expect("checkpoint");
    drop(st);
    let spath = dir.join("rust-chainstate.snapshot");
    let mut b = std::fs::read(&spath).expect("snapshot");
    let mid = b.len() / 2;
    b[mid] ^= 0x40;
    std::fs::write(&spath, &b).expect("write");
    assert!(matches!(
        ChainstateStore::open(&dir),
        Err(StoreError::Corrupt(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);

    let py = tmpdir("leveldb");
    std::fs::create_dir_all(&py).expect("mkdir");
    std::fs::write(py.join("CURRENT"), b"MANIFEST-000001\n").expect("write");
    assert!(matches!(
        ChainstateStore::open(&py),
        Err(StoreError::LegacyDatabase)
    ));
    assert!(
        py.join("CURRENT").exists(),
        "nothing of the legacy database is touched"
    );
    let _ = std::fs::remove_dir_all(&py);
}
