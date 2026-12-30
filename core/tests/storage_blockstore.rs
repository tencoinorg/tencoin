// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P5-03: the block store (blk/rev files and the node's own block index) on the real chain: round trip with file roll-over,
//! reopen, torn and damaged tails, adoption of complete unindexed blocks, and fault injection at every write point.
use std::path::{Path, PathBuf};
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::storage::blockfile::BlockFile;
use tencoin_core::storage::blockstore::{
    structurally_valid, BlockStore, STATUS_DISCONNECTED, STATUS_HAVE_UNDO,
};
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::fault::{FaultAction, Faults};
use tencoin_core::storage::undo::{decode_undo, encode_undo, read_undo_record};

const SMALL: usize = 64 * 1024;

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tcrs-bs-{}-{name}", std::process::id()));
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
            let (b, used) = Block::parse(&raw, 0, ParserFlavor::Storage).expect("parse");
            assert_eq!(used, raw.len());
            (b, raw)
        })
        .collect()
}

fn fill(
    store: &mut BlockStore,
    blocks: &[(Block, Vec<u8>)],
    faults: &Faults,
) -> Result<(), String> {
    let mut cs = Chainstate::new();
    for (h, (b, raw)) in blocks.iter().enumerate() {
        let h = h as u64;
        store
            .write_block(b, raw, h, faults)
            .map_err(|e| e.to_string())?;
        let (undo, _d) = cs.connect(b, h);
        store
            .write_undo(&b.hash(), &encode_undo(&undo), faults)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[test]
fn real_chain_round_trip_with_rollover_and_reopen() {
    let dir = tmp("roundtrip");
    let blocks = real(400);
    {
        let (mut s, rep) = BlockStore::open(&dir, SMALL).expect("open");
        assert_eq!(rep.entries, 0);
        fill(&mut s, &blocks, &Faults::none()).expect("fill");
        let files = s.entries().map(|e| e.file).max().expect("some");
        assert!(files >= 1, "the small limit must force a roll-over");
    }
    let (s, rep) = BlockStore::open(&dir, SMALL).expect("reopen");
    assert_eq!(
        (
            rep.adopted,
            rep.blk_bytes_cut,
            rep.rev_bytes_cut,
            rep.index_bytes_cut
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(s.entries().count(), 400);
    let mut cs = Chainstate::new();
    for (h, (b, raw)) in blocks.iter().enumerate() {
        let e = s.get(&b.hash()).expect("indexed");
        assert_eq!(e.height, h as u64);
        assert_eq!(&s.read_raw_block(e).expect("raw"), raw);
        assert_eq!(s.read_block(&b.hash()).expect("block"), *b);
        assert_eq!(e.header, b.header.serialize());
        let payload = s.read_undo(&b.hash()).expect("undo").expect("has undo");
        let (u, _d) = cs.connect(b, h as u64);
        assert_eq!(decode_undo(&payload).expect("decode"), u);
        assert!(e.status & STATUS_HAVE_UNDO != 0);
    }
    // no file ever exceeds the limit
    for f in std::fs::read_dir(&dir).expect("dir").flatten() {
        let name = f.file_name().to_string_lossy().into_owned();
        if name.starts_with("blk") || name.starts_with("rev") {
            assert!(f.metadata().expect("md").len() <= SMALL as u64, "{name}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_block_is_idempotent_and_reconnects_a_disconnected_block() {
    let dir = tmp("idem");
    let blocks = real(5);
    let (mut s, _) = BlockStore::open(&dir, SMALL).expect("open");
    let f = Faults::none();
    let (b, raw) = &blocks[0];
    let e1 = s.write_block(b, raw, 0, &f).expect("w");
    let before = std::fs::metadata(dir.join("blk00000.dat"))
        .expect("md")
        .len();
    let e2 = s.write_block(b, raw, 0, &f).expect("w again");
    assert_eq!(e1, e2);
    assert_eq!(
        std::fs::metadata(dir.join("blk00000.dat"))
            .expect("md")
            .len(),
        before
    );
    s.set_disconnected(&b.hash(), true, &f).expect("dc");
    assert!(s.get(&b.hash()).expect("e").status & STATUS_DISCONNECTED != 0);
    let e3 = s.write_block(b, raw, 0, &f).expect("rewrite");
    assert_eq!(e3.status & STATUS_DISCONNECTED, 0);
    drop(s);
    let (s, _) = BlockStore::open(&dir, SMALL).expect("reopen");
    assert_eq!(s.get(&b.hash()).expect("e").status & STATUS_DISCONNECTED, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn structural_validity_of_the_real_blocks_and_of_damaged_ones() {
    for (b, _) in real(200).iter().skip(1) {
        assert!(structurally_valid(b));
        let mut bad = b.clone();
        bad.header.nonce = bad.header.nonce.wrapping_add(1);
        assert!(!structurally_valid(&bad) || bad.header.meets_own_target());
        let mut bad = b.clone();
        bad.header.merkle_root[0] ^= 1;
        assert!(!structurally_valid(&bad));
    }
}

/// Every fault point, at every arrival of the first blocks: after the "crash" the store opens, is consistent, and holds a
/// prefix of the chain in which every block with data reads back identically.
#[test]
fn fault_injection_leaves_a_consistent_prefix() {
    let blocks = real(6);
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
    ];
    let mut cases = 0;
    let mut fired_count = 0;
    for (pi, p) in points.iter().enumerate() {
        for nth in 1..=8_u64 {
            let dir = tmp(&format!("fault{pi}-{nth}"));
            let r = {
                let (mut s, _) = BlockStore::open(&dir, SMALL).expect("open");
                fill(&mut s, &blocks, &Faults::at(p, nth, FaultAction::Error))
            };
            let fired = r.is_err();
            let (s, rep) = BlockStore::open(&dir, SMALL).expect("recover");
            // heights form a contiguous prefix
            let mut hs: Vec<u64> = s.entries().map(|e| e.height).collect();
            hs.sort_unstable();
            for (i, h) in hs.iter().enumerate() {
                assert_eq!(*h, i as u64, "{p}#{nth}");
            }
            for (i, (b, raw)) in blocks.iter().enumerate().take(hs.len()) {
                let e = s
                    .get(&b.hash())
                    .unwrap_or_else(|| panic!("{p}#{nth}: block {i}"));
                assert_eq!(&s.read_raw_block(e).expect("raw"), raw, "{p}#{nth}");
                if e.have_undo() {
                    s.read_undo(&b.hash()).expect("undo readable");
                }
            }
            // the reopened store accepts the rest of the chain and ends complete
            drop(s);
            let (mut s, _) = BlockStore::open(&dir, SMALL).expect("reopen");
            let mut cs = Chainstate::new();
            for (h, (b, raw)) in blocks.iter().enumerate() {
                let (undo, _d) = cs.connect(b, h as u64);
                s.write_block(b, raw, h as u64, &Faults::none()).expect("w");
                let e = s.get(&b.hash()).expect("e").clone();
                if !e.have_undo() {
                    s.write_undo(&b.hash(), &encode_undo(&undo), &Faults::none())
                        .expect("u");
                }
            }
            assert_eq!(s.entries().count(), blocks.len(), "{p}#{nth}");
            for (b, _) in &blocks {
                assert!(s.read_undo(&b.hash()).expect("undo").is_some(), "{p}#{nth}");
            }
            let _ = rep;
            fired_count += usize::from(fired);
            cases += 1;
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    assert_eq!(cases, 80);
    // 6 blocks: block points arrive 6 times, undo points 6 times, index points 12 times
    assert!(fired_count >= 60, "only {fired_count} faults fired");
}

#[test]
fn a_complete_block_written_before_its_index_frame_is_adopted() {
    let blocks = real(4);
    let dir = tmp("adopt");
    {
        let (mut s, _) = BlockStore::open(&dir, SMALL).expect("open");
        for (h, (b, raw)) in blocks.iter().enumerate().take(3) {
            s.write_block(b, raw, h as u64, &Faults::none()).expect("w");
        }
        // crash after the bytes of block 3 are durable but before its index frame
        let r = s.write_block(
            &blocks[3].0,
            &blocks[3].1,
            3,
            &Faults::at("put_index_mid_write", 1, FaultAction::Error),
        );
        assert!(r.is_err());
    }
    let (s, rep) = BlockStore::open(&dir, SMALL).expect("open");
    assert_eq!(rep.adopted, 1);
    assert!(rep.index_bytes_cut > 0);
    assert_eq!(s.entries().count(), 4);
    assert_eq!(s.get(&blocks[3].0.hash()).expect("e").height, 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn torn_and_damaged_tails_are_cut_and_never_adopted() {
    let blocks = real(4);
    // a half-written record after the indexed blocks
    let dir = tmp("torn");
    {
        let (mut s, _) = BlockStore::open(&dir, SMALL).expect("open");
        for (h, (b, raw)) in blocks.iter().enumerate().take(3) {
            s.write_block(b, raw, h as u64, &Faults::none()).expect("w");
        }
        let _ = s.write_block(
            &blocks[3].0,
            &blocks[3].1,
            3,
            &Faults::at("block_mid_write", 1, FaultAction::Error),
        );
    }
    let (s, rep) = BlockStore::open(&dir, SMALL).expect("open");
    assert_eq!(rep.adopted, 0);
    assert!(rep.blk_bytes_cut > 0);
    assert_eq!(s.entries().count(), 3);
    drop(s);
    // a complete record whose block is damaged (hash/PoW fails): not adopted
    let dir2 = tmp("damaged");
    {
        let (mut s, _) = BlockStore::open(&dir2, SMALL).expect("open");
        for (h, (b, raw)) in blocks.iter().enumerate().take(3) {
            s.write_block(b, raw, h as u64, &Faults::none()).expect("w");
        }
    }
    let mut raw = blocks[3].1.clone();
    raw[40] ^= 0xff; // inside the merkle root
    let mut rec = vec![0x0a, 0x0d, 0x0e, 0x10];
    rec.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    rec.extend_from_slice(&raw);
    let p = dir2.join("blk00000.dat");
    let mut data = std::fs::read(&p).expect("read");
    let good = data.len() as u64;
    data.extend_from_slice(&rec);
    std::fs::write(&p, &data).expect("write");
    let (s, rep) = BlockStore::open(&dir2, SMALL).expect("open");
    assert_eq!(rep.adopted, 0);
    assert_eq!(rep.blk_bytes_cut, rec.len() as u64);
    assert_eq!(s.entries().count(), 3);
    assert_eq!(std::fs::metadata(&p).expect("md").len(), good);
    // a complete record that does not extend the chain (orphan): not adopted either
    drop(s);
    let mut data = std::fs::read(&p).expect("read");
    let (b5, raw5) = &real(6)[5];
    let _ = b5;
    let mut rec = vec![0x0a, 0x0d, 0x0e, 0x10];
    rec.extend_from_slice(&(raw5.len() as u32).to_le_bytes());
    rec.extend_from_slice(raw5);
    data.extend_from_slice(&rec);
    std::fs::write(&p, &data).expect("write");
    let (s, rep) = BlockStore::open(&dir2, SMALL).expect("open");
    assert_eq!(rep.adopted, 0);
    assert_eq!(s.entries().count(), 3);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn damaged_index_and_data_are_reported_not_trusted() {
    let blocks = real(8);
    let dir = tmp("dmg");
    {
        let (mut s, _) = BlockStore::open(&dir, SMALL).expect("open");
        fill(&mut s, &blocks, &Faults::none()).expect("fill");
    }
    // cut the index in the middle of a frame: the last entries are lost, the rest stay; the tail blocks are re-adopted
    let ip = dir.join("rust-index.log");
    let full = std::fs::read(&ip).expect("index");
    for cut in [1_usize, 7, 40, 100, 333] {
        std::fs::write(&ip, &full[..full.len() - cut]).expect("cut");
        let (s, rep) = BlockStore::open(&dir, SMALL).expect("open");
        assert!(rep.index_bytes_cut > 0, "cut {cut}");
        for (b, raw) in &blocks {
            if let Some(e) = s.get(&b.hash()) {
                assert_eq!(&s.read_raw_block(e).expect("raw"), raw);
            }
        }
        drop(s);
        std::fs::write(&ip, &full).expect("restore");
    }
    // a flipped byte in the stored block is detected at read time
    let (s, _) = BlockStore::open(&dir, SMALL).expect("open");
    let e = s.get(&blocks[2].0.hash()).expect("e").clone();
    drop(s);
    let bp = dir.join("blk00000.dat");
    let mut d = std::fs::read(&bp).expect("blk");
    let at = e.data_pos as usize + 50;
    d[at] ^= 1;
    std::fs::write(&bp, &d).expect("w");
    let (s, _) = BlockStore::open(&dir, SMALL).expect("open");
    assert!(s.read_block(&blocks[2].0.hash()).is_err());
    assert!(s.read_block(&blocks[3].0.hash()).is_ok());
    // an undo record belongs to ITS block: read with another block's hash it fails its checksum
    let (s, _) = BlockStore::open(&dir, SMALL).expect("open");
    let e = s.get(&blocks[3].0.hash()).expect("e").clone();
    let (upos, _) = e.undo.expect("undo");
    let data = std::fs::read(dir.join("rev00000.dat")).expect("rev");
    let start = upos as usize - 8;
    assert!(read_undo_record(&data, start, &blocks[3].0.hash(), 1 << 20).is_ok());
    assert!(read_undo_record(&data, start, &blocks[4].0.hash(), 1 << 20).is_err());
    // a flipped byte in the undo is detected
    let ue = s.get(&blocks[4].0.hash()).expect("e").clone();
    let (upos, _l) = ue.undo.expect("undo");
    drop(s);
    let up = dir.join("rev00000.dat");
    let mut d = std::fs::read(&up).expect("rev");
    d[upos as usize] ^= 0x55;
    std::fs::write(&up, &d).expect("w");
    let (s, _) = BlockStore::open(&dir, SMALL).expect("open");
    assert!(s.read_undo(&blocks[4].0.hash()).is_err());
    // a damaged frame in the MIDDLE of the index log: everything from it on is dropped (never skipped over)
    let mut idx = std::fs::read(&ip).expect("index");
    let mid = idx.len() / 2;
    idx[mid] ^= 0x01;
    std::fs::write(&ip, &idx).expect("w");
    let (s, rep) = BlockStore::open(&dir, SMALL).expect("open");
    assert!(
        rep.index_bytes_cut > 0 && s.entries().count() < 8 + 1,
        "{rep:?}"
    );
    for e in s.entries() {
        assert!(s.read_raw_block(e).is_ok());
    }
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Index frames that are well formed but disagree with the files, and a frame whose checksum does not match.
#[test]
fn index_entries_that_disagree_with_the_files_or_their_checksum_are_not_trusted() {
    let blocks = real(4);
    let dir = tmp("crafted");
    {
        let (mut s, _) = BlockStore::open(&dir, SMALL).expect("open");
        fill(&mut s, &blocks, &Faults::none()).expect("fill");
    }
    let ip = dir.join("rust-index.log");
    let (s, _) = BlockStore::open(&dir, SMALL).expect("open");
    let good = s.get(&blocks[1].0.hash()).expect("e").clone();
    drop(s);
    let base = std::fs::read(&ip).expect("index");
    // 1. a frame whose payload was changed after its checksum was computed: cut, the older entry stays
    let mut bad = good.index_frame();
    bad[4 + 1 + 32] ^= 0x01; // the height varint
    let mut data = base.clone();
    data.extend_from_slice(&bad);
    std::fs::write(&ip, &data).expect("w");
    let (s, rep) = BlockStore::open(&dir, SMALL).expect("open");
    assert_eq!(rep.index_bytes_cut, bad.len() as u64);
    assert_eq!(s.get(&good.hash).expect("e").height, good.height);
    drop(s);
    // 2. valid frames that say a different length than the record holds: reading refuses
    let mut wrong_data = good.clone();
    wrong_data.data_len -= 1;
    let mut wrong_undo = s_undo(&dir, &blocks[2].0.hash());
    let (p, l) = wrong_undo.undo.expect("undo");
    wrong_undo.undo = Some((p, l + 1));
    let mut data = base.clone();
    data.extend_from_slice(&wrong_data.index_frame());
    data.extend_from_slice(&wrong_undo.index_frame());
    std::fs::write(&ip, &data).expect("w");
    let (s, rep) = BlockStore::open(&dir, SMALL).expect("open");
    assert_eq!(rep.index_bytes_cut, 0);
    assert!(
        s.read_raw_block(s.get(&wrong_data.hash).expect("e"))
            .is_err(),
        "record size differs from the index"
    );
    assert!(
        s.read_undo(&wrong_undo.hash).is_err(),
        "undo length differs from the index"
    );
    assert!(s
        .read_raw_block(s.get(&blocks[0].0.hash()).expect("e"))
        .is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

fn s_undo(dir: &Path, hash: &[u8; 32]) -> tencoin_core::storage::blockstore::IndexEntry {
    let (s, _) = BlockStore::open(dir, SMALL).expect("open");
    s.get(hash).expect("e").clone()
}
