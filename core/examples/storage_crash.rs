// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Helper of the crash tests (P5-06): a process that the test kills for real. `TENCOIN_FAULT=point:nth` makes it call
//! `std::process::abort()` at that write point (no destructor, no flush runs); without it the run completes.
//!
//! * `storage_crash connect <datadir> <blk file> <count>`: connect the first `count` blocks of the file.
//! * `storage_crash disconnect <datadir> <blk file> <count> <n>`: connect `count`, then disconnect `n`.
//! * `storage_crash submit <datadir> <hex file>`: `submit_block` for every line of the file (the hex of a raw block), in order
//!   (P5-07: a live chain reorganization is killed at a write point).
//! * `storage_crash reindex <datadir> <source dir>` (a `-` source means in place): reindex.
//!
//! A process abort is not a power cut: the operating system keeps what was written. It proves that no step depends on
//! destructors or on code running after the write, not that an fsync is placed correctly (not simulated here).
use std::path::{Path, PathBuf};
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::params::GENESIS_HASH;
use tencoin_core::storage::blockfile::BlockFile;
use tencoin_core::storage::fault::Faults;
use tencoin_core::storage::node::StorageNode;
use tencoin_core::storage::reindex::reindex;

const SMALL: usize = 256 * 1024;

fn genesis() -> [u8; 32] {
    let mut g = [0_u8; 32];
    for (i, c) in g.iter_mut().enumerate() {
        *c = u8::from_str_radix(&GENESIS_HASH[i * 2..i * 2 + 2], 16).expect("hex");
    }
    g
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let faults = Faults::from_env();
    let mode = a.get(1).map_or("", String::as_str);
    let datadir = PathBuf::from(a.get(2).expect("datadir"));
    match mode {
        "connect" | "disconnect" => {
            let f = BlockFile::open(Path::new(a.get(3).expect("blk file"))).expect("blk");
            let count: usize = a.get(4).expect("count").parse().expect("count");
            let (mut node, _) = StorageNode::open(&datadir, SMALL, genesis()).expect("open");
            let have = node
                .tip()
                .map_or(0, |t| usize::try_from(t.height).unwrap_or(0) + 1);
            for i in have..count.min(f.records().len()) {
                let raw = f.payload(i).expect("payload");
                let (b, _) = Block::parse(raw, 0, ParserFlavor::Storage).expect("parse");
                node.connect_block(&b, raw, &faults).expect("connect");
            }
            if mode == "disconnect" {
                let n: usize = a.get(5).expect("n").parse().expect("n");
                for _ in 0..n {
                    node.disconnect_tip(&faults).expect("disconnect");
                }
            }
        }
        "submit" => {
            let text = std::fs::read_to_string(a.get(3).expect("hex file")).expect("read");
            let (mut node, _) = StorageNode::open(&datadir, SMALL, genesis()).expect("open");
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let raw: Vec<u8> = (0..line.len() / 2)
                    .map(|i| u8::from_str_radix(&line[i * 2..i * 2 + 2], 16).expect("hex"))
                    .collect();
                let (b, _) = Block::parse(&raw, 0, ParserFlavor::Storage).expect("parse");
                node.submit_block(&b, &raw, &faults).expect("submit");
            }
            node.activate_best_chain(&faults).expect("activate");
        }
        "reindex" => {
            let src = a.get(3).expect("source");
            let sources: Vec<PathBuf> = if src == "-" {
                vec![]
            } else {
                vec![PathBuf::from(src)]
            };
            reindex(&datadir, &sources, SMALL, genesis(), &faults).expect("reindex");
        }
        _ => panic!("unknown mode"),
    }
}
