// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P5-03 / P5-04 / P5-05 on the owner's real `blk00000.dat` (16,248 blocks): the chainstate built by connecting every block
//! has the golden UTXO digest at every 1000 blocks and at the tip (`ci/chain_data.json`, the digests of the reference
//! node's own chainstate); disconnecting back down to the genesis reproduces the SAME digests on the way (connect N,
//! disconnect N: the starting digest); every delta replays to the same state; every coin and undo record survives its
//! storage encoding.
use std::collections::BTreeMap;
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::storage::blockfile::BlockFile;
use tencoin_core::storage::chainstate::{Chainstate, Undo};
use tencoin_core::storage::codec::{coin_bytes, decode_coin};
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::undo::{decode_undo, encode_undo};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn golden() -> BTreeMap<u64, String> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/ci/chain_data.json"))
        .expect("chain_data.json");
    let v: serde_json::Value = serde_json::from_str(&text).expect("json");
    v["utxo_digests"]
        .as_object()
        .expect("digests")
        .iter()
        .map(|(k, d)| {
            (
                k.parse().expect("height"),
                d.as_str().expect("hex").to_string(),
            )
        })
        .collect()
}

fn load_blocks() -> Vec<Block> {
    let f = BlockFile::open(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/mainnet_data/blk00000.dat"
    )))
    .expect("read blk00000.dat");
    (0..f.records().len())
        .map(|i| {
            let raw = f.payload(i).expect("payload");
            Block::parse(raw, 0, ParserFlavor::Storage)
                .expect("parses")
                .0
        })
        .collect()
}

#[test]
fn connect_all_then_disconnect_all_reproduces_the_golden_digests() {
    let blocks = load_blocks();
    assert_eq!(blocks.len(), 16_248);
    let gold = golden();
    let mut cs = Chainstate::new();
    let mut mirror = Chainstate::new(); // rebuilt only from the deltas: what a journal replay does
    let mut undos: Vec<Undo> = Vec::new();
    let mut checked = 0;
    let last = (blocks.len() - 1) as u64;
    for (h, b) in blocks.iter().enumerate() {
        let h = h as u64;
        let (undo, delta) = cs.connect(b, h);
        // a delta is NET: it removes only coins that existed and sets only coins that changed
        for o in &delta.removed {
            assert!(
                mirror.get(o).is_some() && cs.get(o).is_none(),
                "delta removes a coin that was absent, height {h}"
            );
        }
        for (o, c) in &delta.set {
            assert!(
                mirror.get(o) != Some(c) && cs.get(o) == Some(c),
                "delta sets an unchanged coin, height {h}"
            );
        }
        mirror.apply_delta(&delta, cs.tip());
        undos.push(undo);
        if h.is_multiple_of(1000) || h == last {
            let (d, _n, _v) = chainstate_digest(&cs);
            if let Some(g) = gold.get(&h) {
                assert_eq!(&hex(&d), g, "digest at height {h}");
                checked += 1;
            }
            assert_eq!(cs, mirror, "delta replay at height {h}");
        }
    }
    assert_eq!(checked, gold.len(), "every golden height was compared");
    let (tip_digest, coins, total) = chainstate_digest(&cs);
    println!(
        "connected {} blocks: {coins} coins, total {total} Teno, digest {}",
        blocks.len(),
        hex(&tip_digest)
    );
    assert_eq!(cs.tip().map(|t| t.height), Some(last));
    // disconnect everything above the genesis, newest first, checking the golden digest on the way
    let mut back = 0;
    for h in (1..blocks.len()).rev() {
        let hh = h as u64;
        let delta = cs
            .disconnect(&blocks[h], hh, &undos[h])
            .expect("disconnects");
        mirror.apply_delta(&delta, cs.tip());
        let below = hh - 1;
        if below.is_multiple_of(1000) {
            let (d, _n, _v) = chainstate_digest(&cs);
            assert_eq!(
                &hex(&d),
                &gold[&below],
                "digest after disconnecting down to {below}"
            );
            assert_eq!(cs, mirror);
            back += 1;
        }
    }
    println!("disconnect checks against the golden digests: {back}");
    assert_eq!(cs.tip().map(|t| t.height), Some(0));
    assert_eq!(cs.len(), 1, "only the genesis coin is left");
}

#[test]
fn every_real_coin_and_undo_record_round_trips_through_the_storage_encoding() {
    let blocks = load_blocks();
    let mut cs = Chainstate::new();
    let (mut coins, mut entries, mut missing) = (0_u64, 0_u64, 0_u64);
    for (h, b) in blocks.iter().enumerate() {
        let (undo, delta) = cs.connect(b, h as u64);
        // every coin ever created (the whole chain) and every undo record
        for (_, c) in &delta.set {
            let bytes = coin_bytes(c);
            assert_eq!(&decode_coin(&bytes).expect("decodes"), c);
            // no shorter and no longer prefix/extension is accepted
            assert!(decode_coin(&bytes[..bytes.len() - 1]).is_err());
            let mut longer = bytes.clone();
            longer.push(0);
            assert!(decode_coin(&longer).is_err());
            coins += 1;
        }
        let payload = encode_undo(&undo);
        assert_eq!(
            decode_undo(&payload).expect("undo decodes"),
            undo,
            "undo of block {h}"
        );
        entries += undo.spent.len() as u64;
        missing += undo.spent.iter().filter(|(_, c)| c.is_none()).count() as u64;
    }
    println!("coins round-tripped: {coins}, undo entries round-tripped: {entries} ({missing} of them 'was missing')");
    assert!(coins > 10_000 && entries > 1_000);
}

/// OQ-03, second half, for the owner's file: does any output of the real chain re-create an outpoint that was created before
/// (a duplicate txid)? `add_utxo` of the reference would replace the old coin silently (Q-30). Evidence about THIS file only.
#[test]
fn no_outpoint_of_the_real_chain_is_created_twice() {
    let blocks = load_blocks();
    let mut created = std::collections::BTreeSet::new();
    let (mut twice, mut outputs) = (0_u64, 0_u64);
    for b in &blocks {
        for tx in &b.transactions {
            let txid = tx.txid();
            for n in 0..tx.vout.len() {
                outputs += 1;
                if !created.insert((txid, n as u32)) {
                    twice += 1;
                }
            }
        }
    }
    println!("outputs created: {outputs}, outpoints created more than once: {twice}");
    assert_eq!(twice, 0);
}
