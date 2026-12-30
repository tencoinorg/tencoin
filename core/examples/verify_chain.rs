// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Phase 3 whole-chain signature replay, Rust side (read-only). Same output as `oracle/replay/verify_chain_python.py`.
//!
//! Usage: `cargo run --release --example replay -- <blk file>`. The record framing is written here independently of the
//! reference (magic, size, payload; zeros or garbage are skipped to the next magic; a record cut short ends the scan).
//! Test harness only: not part of the consensus module.
use std::io::Write;

use serde_json::json;
use std::collections::HashMap;

use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::script::verify_input_signature;
use tencoin_core::consensus::spend::{verify_spend, SpendContext, Spent};

const MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0e, 0x10];
const MAX_SIZE: usize = 134_217_728;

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
    let path = std::env::args()
        .nth(1)
        .expect("usage: verify_chain <blk file>");
    let data = std::fs::read(path).expect("read");
    let out = std::io::stdout();
    let mut out = out.lock();
    let mut blocks = Vec::new();
    for (_, raw) in frames(&data) {
        let (b, _) = Block::parse(raw, 0, ParserFlavor::Storage).expect("parse");
        blocks.push(b);
    }
    // order along the chain (the file is in height order here, but follow the links anyway)
    let mut by_prev: HashMap<[u8; 32], usize> = HashMap::new();
    for (i, b) in blocks.iter().enumerate() {
        by_prev.insert(b.header.prev_block_hash, i);
    }
    let mut order = Vec::new();
    let mut cur = by_prev.get(&[0_u8; 32]).copied();
    while let Some(i) = cur {
        order.push(i);
        cur = by_prev.get(&blocks[i].hash()).copied();
    }
    let mut utxo: HashMap<([u8; 32], u32), Spent> = HashMap::new();
    for (height, &bi) in order.iter().enumerate() {
        let b = &blocks[bi];
        let ctx = SpendContext::in_block(
            u64::try_from(height).expect("height"),
            u64::from(b.header.timestamp),
        );
        for (ti, t) in b.transactions.iter().enumerate() {
            if !t.is_coinbase() {
                let mut spents: Vec<Option<Spent>> = Vec::new();
                for (ii, vin) in t.vin.iter().enumerate() {
                    let spent = utxo.remove(&(vin.prev_txid, vin.vout));
                    let line = match &spent {
                        None => json!({"h": height, "t": ti, "i": ii, "missing": true}),
                        Some(s) if s.condition.flag() >= 0xc4 => {
                            json!({"h": height, "t": ti, "i": ii, "flag": s.condition.flag(), "skipped": "C4/C5 (judged by the whole-transaction line)"})
                        }
                        Some(s) => {
                            let v = verify_input_signature(t, ii, &s.signature_view(), None, None)
                                .expect("index");
                            json!({"h": height, "t": ti, "i": ii, "flag": s.condition.flag(), "ok": v.ok, "reason": v.reason,
                                   "recognized": tencoin_core::consensus::script::is_recognized_script(&s.script_pubkey)})
                        }
                    };
                    writeln!(out, "{}", serde_json::to_string(&line).expect("json"))
                        .expect("write");
                    spents.push(spent);
                }
                // the whole transaction: every rule of every input, in order (what `validate_transaction` does per input)
                let mut verdict = json!({"h": height, "t": ti, "tx_ok": true, "tx_reason": null});
                for (ii, s) in spents.iter().enumerate() {
                    let Some(s) = s else {
                        verdict =
                            json!({"h": height, "t": ti, "tx_ok": false, "tx_reason": "missing"});
                        break;
                    };
                    let v = verify_spend(t, ii, s, &ctx).expect("index");
                    if !v.ok {
                        verdict =
                            json!({"h": height, "t": ti, "tx_ok": false, "tx_reason": v.reason});
                        break;
                    }
                }
                writeln!(out, "{}", serde_json::to_string(&verdict).expect("json")).expect("write");
            }
            let txid = t.txid();
            for (n, o) in t.vout.iter().enumerate() {
                utxo.insert(
                    (txid, u32::try_from(n).expect("vout")),
                    Spent {
                        script_pubkey: o.script_pubkey.clone(),
                        value: o.value,
                        condition: o.condition.clone(),
                    },
                );
            }
        }
    }
}
