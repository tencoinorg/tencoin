// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Parallel signature checking (`-par`): deferring the signature checks of a block and running them in a pool gives the verdict of the
//! inline validation; an invalid signature is found whatever the number of threads; and a node fed whole batches of blocks ends in the
//! same chain state as one fed block by block, for every number of threads.
use std::path::Path;

use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::merkle::merkle_root;
use tencoin_core::consensus::sigcheck::{resolve_par, SigPool, MAX_PAR};
use tencoin_core::consensus::validation::{validate_block_deferred_with_pow, validate_block_with_pow, HeaderInfo, HeaderView, ParentInfo};
use tencoin_core::rpc::node_state::NodeState;
use tencoin_core::storage::blockfile::{BlockFile, MAX_BLOCKFILE_SIZE};
use tencoin_core::storage::chainstate::Chainstate;
use tencoin_core::storage::node::StorageNode;

fn real(n: usize) -> Vec<Block> {
    let f = BlockFile::open(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/mainnet_data/blk00000.dat"))).expect("blk00000.dat");
    (0..n.min(f.records().len()))
        .map(|i| Block::parse(f.payload(i).expect("payload"), 0, ParserFlavor::Storage).expect("parse").0)
        .collect()
}

struct NoHeaders;

impl HeaderView for NoHeaders {
    fn header_at(&self, _height: u64) -> Option<HeaderInfo> {
        None
    }
}

fn tmp(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("tcrs-sigpool-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

#[test]
fn par_values_resolve_like_bitcoin_core() {
    assert_eq!(resolve_par(0, 8), 8, "0 = one per core");
    assert_eq!(resolve_par(0, 1), 1);
    assert_eq!(resolve_par(4, 8), 4);
    assert_eq!(resolve_par(-2, 8), 6, "-2 = two cores stay free");
    assert_eq!(resolve_par(-8, 8), 1, "never below one");
    assert_eq!(resolve_par(-100, 8), 1);
    assert_eq!(resolve_par(1, 8), 1);
    assert_eq!(resolve_par(1000, 8), MAX_PAR);
}

#[test]
fn deferred_validation_agrees_with_the_inline_one_and_every_check_passes() {
    let blocks = real(usize::MAX);
    assert!(blocks.len() > 600, "the real chain file is needed");
    let pool = SigPool::new(4);
    let mut cs = Chainstate::new();
    let always = |_: &tencoin_core::consensus::block::BlockHeader, _: &num_bigint::BigUint| true;
    let mut parent: Option<ParentInfo> = None;
    let mut total_checks = 0_usize;
    for (h, block) in blocks.iter().enumerate() {
        let height = h as u64;
        if h == 0 {
            // the genesis block is taken by its hash and never validated
            let _ = cs.connect(block, height);
            parent = Some(ParentInfo { hash: block.hash(), timestamp: block.header.timestamp, bits: block.header.bits });
            continue;
        }
        if total_checks > 500 {
            break;
        }
        let inline = validate_block_with_pow(block, &cs, &NoHeaders, height, parent.as_ref(), &always).unwrap_or_else(|e| panic!("inline at height {h}: {e:?}"));
        let (valid, checks) = validate_block_deferred_with_pow(block, &cs, &NoHeaders, height, parent.as_ref(), &always).expect("deferred");
        assert_eq!(valid.total_fees, inline.total_fees, "block {h}");
        total_checks += checks.len();
        assert!(pool.verify_all(checks).iter().all(|ok| *ok), "block {h}: a signature of a valid block did not verify");
        let _ = cs.connect(block, height);
        parent = Some(ParentInfo { hash: block.hash(), timestamp: block.header.timestamp, bits: block.header.bits });
    }
    assert!(total_checks > 100, "the chain must carry signatures, got {total_checks}");
}

#[test]
fn an_invalid_signature_is_found_with_any_number_of_threads() {
    let blocks = real(usize::MAX);
    let always = |_: &tencoin_core::consensus::block::BlockHeader, _: &num_bigint::BigUint| true;
    let mut cs = Chainstate::new();
    let mut parent: Option<ParentInfo> = None;
    let mut done = false;
    for (h, block) in blocks.iter().enumerate() {
        let height = h as u64;
        if !done && h > 50 {
            let (_, checks) = validate_block_deferred_with_pow(block, &cs, &NoHeaders, height, parent.as_ref(), &always).expect("deferred");
            if !checks.is_empty() {
                // damage one signature of the block and put its merkle root right again
                let mut bad = block.clone();
                let mut target = None;
                for (ti, tx) in bad.transactions.iter_mut().enumerate().skip(1) {
                    for txin in tx.vin.iter_mut() {
                        if let Some(first) = txin.witness.first_mut() {
                            if first.len() > 20 {
                                let mid = first.len() / 2;
                                first[mid] ^= 0x01;
                                target = Some(ti);
                            }
                        }
                    }
                    if target.is_none() {
                        // a legacy input carries its signature in the scriptSig
                        if let Some(txin) = tx.vin.iter_mut().find(|i| i.script_sig.len() > 100) {
                            txin.script_sig[20] ^= 0x01;
                            target = Some(ti);
                        }
                    }
                    if target.is_some() {
                        break;
                    }
                }
                if target.is_some() {
                    let txids: Vec<[u8; 32]> = bad.transactions.iter().map(|t| t.txid()).collect();
                    bad.header.merkle_root = merkle_root(&txids);
                    let inline = validate_block_with_pow(&bad, &cs, &NoHeaders, height, parent.as_ref(), &always);
                    assert!(inline.is_err(), "the inline validation must reject the damaged block");
                    let (_, bad_checks) = validate_block_deferred_with_pow(&bad, &cs, &NoHeaders, height, parent.as_ref(), &always).expect("the other rules hold");
                    let mut verdict_sets = Vec::new();
                    for par in [1_usize, 2, 4, 8] {
                        let v = SigPool::new(par).verify_all(bad_checks.clone());
                        assert!(v.iter().any(|ok| !ok), "par {par}: the damaged signature must be found");
                        verdict_sets.push(v);
                    }
                    assert!(verdict_sets.windows(2).all(|w| w[0] == w[1]), "the verdicts must not depend on the number of threads");
                    done = true;
                }
            }
        }
        let _ = cs.connect(block, height);
        parent = Some(ParentInfo { hash: block.hash(), timestamp: block.header.timestamp, bits: block.header.bits });
        if done {
            break;
        }
    }
    assert!(done, "no block with a signature found to damage");
}

#[test]
fn a_node_fed_in_batches_ends_in_the_same_chain_for_every_par() {
    let blocks = real(usize::MAX);
    assert!(blocks.len() > 800, "the real chain file is needed");
    let raws: Vec<Vec<u8>> = blocks.iter().map(Block::serialize).collect();
    let mut reference: Option<(i64, String, String)> = None;
    for (n, par) in [1_i64, 2, 4, 0].into_iter().enumerate() {
        let dir = tmp(&format!("par{n}"));
        let (node, _) = StorageNode::open_canonical(&dir, MAX_BLOCKFILE_SIZE).expect("open");
        let mut st = NodeState::new(node);
        st.p2p_set_par(par);
        st.p2p_set_bulk(true).expect("bulk");
        for chunk in raws.chunks(37) {
            let refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
            for r in st.p2p_submit_blocks(&refs) {
                r.expect("the block is processed");
            }
        }
        st.p2p_set_bulk(false).expect("flush");
        let fp = st.p2p_chain_fingerprint();
        assert!(fp.0 >= 800, "the chain must have grown, height {}", fp.0);
        match &reference {
            None => reference = Some(fp),
            Some(r) => assert_eq!(&fp, r, "par {par}: another chain state"),
        }
        drop(st);
        // and what is on disk is the same chain
        let (reopened, _) = StorageNode::open_canonical(&dir, MAX_BLOCKFILE_SIZE).expect("reopen");
        assert_eq!(reopened.active().len() as i64 - 1, reference.as_ref().map_or(0, |r| r.0));
    }
}

#[test]
fn a_damaged_block_in_a_batch_is_rejected_and_stops_the_chain_there() {
    // damage one real block (no valid proof of work can be made for it, so it is rejected on its structure; the rejection of a bad
    // SIGNATURE is tested at the consensus level above): the blocks before it must be connected, the ones after it must not, for
    // every par
    let blocks = real(400);
    assert!(blocks.len() > 300, "the real chain file is needed");
    let mut raws: Vec<Vec<u8>> = blocks.iter().map(Block::serialize).collect();
    let victim = 200_usize;
    if let Some(raw) = raws.get_mut(victim) {
        let at = raw.len() - 5;
        raw[at] ^= 0x01;
    }
    for par in [1_i64, 4] {
        let dir = tmp(&format!("bad{par}"));
        let (node, _) = StorageNode::open_canonical(&dir, MAX_BLOCKFILE_SIZE).expect("open");
        let mut st = NodeState::new(node);
        st.p2p_set_par(par);
        let refs: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
        let results = st.p2p_submit_blocks(&refs);
        assert_eq!(results.len(), raws.len());
        let height = st.p2p_chain_fingerprint().0;
        assert_eq!(height, victim as i64 - 1, "par {par}: the chain must stop right before the damaged block");
        assert!(results.get(victim).is_some_and(|r| r.as_ref().map_or(true, |b| !b.added)), "par {par}: the damaged block must not be added");
    }
}
