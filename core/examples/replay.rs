// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Phase 2 whole-chain replay, Rust side (read-only). Same output as `oracle/replay/replay_python.py`.
//!
//! Usage: `cargo run --release --example replay -- <blk file>`. The record framing is written here independently of the
//! reference (magic, size, payload; zeros or garbage are skipped to the next magic; a record cut short ends the scan).
//! Test harness only: not part of the consensus module.
use std::io::Write;

use serde_json::{json, Value};
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::{merkle, pow};

const MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0e, 0x10];
const MAX_SIZE: usize = 134_217_728;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn find_magic(d: &[u8], from: usize) -> Option<usize> {
    d.get(from..)?
        .windows(4)
        .position(|w| w == MAGIC)
        .map(|i| from + i)
}

fn frames(d: &[u8]) -> Vec<(usize, &[u8])> {
    let mut v = Vec::new();
    let mut pos = 0_usize;
    while pos + 8 <= d.len() {
        let head = &d[pos..pos + 8];
        if head[..4] == MAGIC {
            let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
            if size > 0 && size <= MAX_SIZE {
                if pos + 8 + size > d.len() {
                    return v;
                }
                v.push((pos + 8, &d[pos + 8..pos + 8 + size]));
                pos += 8 + size;
                continue;
            }
        }
        match find_magic(d, pos + 1) {
            Some(n) => pos = n,
            None => return v,
        }
    }
    v
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: replay <blk file>");
    let data = std::fs::read(path).expect("read");
    let out = std::io::stdout();
    let mut out = out.lock();
    for (pos, raw) in frames(&data) {
        let mut rec = serde_json::Map::new();
        rec.insert("pos".into(), json!(pos));
        rec.insert("size".into(), json!(raw.len()));
        match Block::parse(raw, 0, ParserFlavor::Storage) {
            Err(e) => {
                rec.insert(
                    "error".into(),
                    json!({"type": e.python_class(), "message": e.message()}),
                );
            }
            Ok((blk, end)) => {
                let h = &blk.header;
                let txids: Vec<[u8; 32]> = blk.transactions.iter().map(|t| t.txid()).collect();
                let txs: Vec<Value> = blk
                    .transactions
                    .iter()
                    .map(|t| {
                        json!({
                            "txid": hex(&t.txid()),
                            "wtxid": hex(&t.wtxid()),
                            "version": t.version,
                            "locktime": t.locktime,
                            "witness": t.has_witness,
                            "coinbase": t.is_coinbase(),
                            "n_in": t.vin.len(),
                            "n_out": t.vout.len(),
                            "value_out": t.vout.iter().map(|o| u128::from(o.value)).sum::<u128>().to_string().parse::<u64>().unwrap_or(u64::MAX),
                            "flags": t.vout.iter().map(|o| o.condition_flag()).collect::<Vec<_>>(),
                            "op_return": t.vout.iter().map(|o| o.is_op_return()).collect::<Vec<_>>(),
                            "size": t.serialize().len(),
                        })
                    })
                    .collect();
                rec.insert("end".into(), json!(end));
                rec.insert("hash".into(), json!(hex(&blk.hash())));
                rec.insert("version".into(), json!(h.version));
                rec.insert("prev".into(), json!(hex(&h.prev_block_hash)));
                rec.insert("merkle_declared".into(), json!(hex(&h.merkle_root)));
                rec.insert(
                    "merkle_computed".into(),
                    json!(hex(&merkle::merkle_root(&txids))),
                );
                rec.insert("timestamp".into(), json!(h.timestamp));
                rec.insert("bits".into(), json!(h.bits));
                rec.insert("nonce".into(), json!(h.nonce));
                rec.insert(
                    "pow_ok".into(),
                    json!(h.meets_target(&pow::bits_to_target(h.bits))),
                );
                rec.insert(
                    "reserialized_equals_raw".into(),
                    json!(blk.serialize() == raw[..end]),
                );
                rec.insert("txs".into(), Value::Array(txs));
            }
        }
        let line = serde_json::to_string(&Value::Object(rec)).expect("json");
        writeln!(out, "{line}").expect("write");
    }
}
