// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Phase 4 whole-chain block VALIDATION replay, Rust side (read-only). Same output as
//! `oracle/replay/replay_validate_python.py`: one JSON line per block `{height, hash, ok, reason, fees}`.
//!
//! Usage: `cargo run --release --example replay_validate -- <blk file> [digests.json]`. With a second argument the digest of
//! the state (`tencoin-utxo-digest-v1`, `oracle/utxo_digest.py`) is written for every height that is a multiple of 1000 and for
//! the tip. The record framing is written here independently of
//! the reference (see `examples/replay.rs`). The state is a plain ordered map of the coins of blocks `0..h-1` (OP_RETURN
//! outputs included; each coin carries the height and the coinbase flag of its block); `consensus::validation::validate_block`
//! judges every block with it. Test harness only: not part of the consensus module.
use std::collections::BTreeMap;
use std::io::Write;

use serde_json::json;
use tencoin_core::consensus::block::{Block, ParserFlavor};
use tencoin_core::consensus::hash::sha256;
use tencoin_core::consensus::spend::Spent;
use tencoin_core::consensus::tx::Condition;
use tencoin_core::consensus::validation::{
    validate_block, Coin, CoinView, HeaderInfo, HeaderView, ParentInfo,
};
use tencoin_core::consensus::varint;
use tencoin_core::difficulty_display::{difficulty_from_bits, python_float_repr};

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

fn frames(d: &[u8]) -> Vec<&[u8]> {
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
                v.push(&d[pos + 8..pos + 8 + size]);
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

struct State(BTreeMap<([u8; 32], u32), Coin>);
impl CoinView for State {
    fn coin(&self, txid: &[u8; 32], vout: u32) -> Option<Coin> {
        self.0.get(&(*txid, vout)).cloned()
    }
}
struct Headers(Vec<HeaderInfo>);
impl HeaderView for Headers {
    fn header_at(&self, height: u64) -> Option<HeaderInfo> {
        self.0.get(usize::try_from(height).ok()?).copied()
    }
}

/// `tencoin-utxo-digest-v1` of the state (specified in `tests/vectors/README.md`, implemented in `oracle/utxo_digest.py`):
/// SHA-256 of the records of every coin sorted by (txid bytes, vout); returns (digest, coins, total value).
fn utxo_digest(state: &State) -> (String, usize, u128) {
    let mut buf: Vec<u8> = Vec::new();
    let mut total: u128 = 0;
    for ((txid, vout), c) in &state.0 {
        buf.extend_from_slice(txid);
        buf.extend_from_slice(&vout.to_le_bytes());
        buf.extend_from_slice(&c.spent.value.to_le_bytes());
        buf.extend_from_slice(&u32::try_from(c.height).unwrap_or(u32::MAX).to_le_bytes());
        buf.push(u8::from(c.is_coinbase));
        buf.extend(varint::encode(c.spent.script_pubkey.len() as u64));
        buf.extend_from_slice(&c.spent.script_pubkey);
        total += u128::from(c.spent.value);
        // (flag, time_mode, lock_time, secret_hash, refund, expiry): the reference keeps the expiry of C4 in `lock_time`
        let (flag, mode, lock, secret, refund, expiry): (u8, u8, u64, [u8; 32], &[u8], u64) =
            match &c.spent.condition {
                Condition::None => (0, 0, 0, [0; 32], &[], 0),
                Condition::TimeLock {
                    time_mode,
                    lock_time,
                } => (0xc1, time_mode.byte(), *lock_time, [0; 32], &[], 0),
                Condition::HashLock { secret_hash } => (0xc2, 0, 0, *secret_hash, &[], 0),
                Condition::TimeLockHashLock {
                    time_mode,
                    lock_time,
                    secret_hash,
                } => (0xc3, time_mode.byte(), *lock_time, *secret_hash, &[], 0),
                Condition::HashLockExpiry {
                    secret_hash,
                    time_mode,
                    expiry_time,
                    refund_script,
                } => (
                    0xc4,
                    time_mode.byte(),
                    *expiry_time,
                    *secret_hash,
                    refund_script.as_slice(),
                    0,
                ),
                Condition::Full {
                    time_mode,
                    lock_time,
                    secret_hash,
                    expiry_time,
                    refund_script,
                } => (
                    0xc5,
                    time_mode.byte(),
                    *lock_time,
                    *secret_hash,
                    refund_script.as_slice(),
                    *expiry_time,
                ),
            };
        buf.push(flag);
        if flag != 0 {
            buf.push(mode);
            buf.extend_from_slice(&lock.to_le_bytes());
            buf.extend_from_slice(&secret);
            buf.extend(varint::encode(refund.len() as u64));
            buf.extend_from_slice(refund);
            buf.extend_from_slice(&expiry.to_le_bytes());
        }
    }
    (hex(&sha256(&buf)), state.0.len(), total)
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: replay_validate <blk file>");
    let digests_path = std::env::args().nth(2);
    let mut digests = serde_json::Map::new();
    let data = std::fs::read(path).expect("read");
    let frames = frames(&data);
    let last = frames.len().saturating_sub(1);
    let out = std::io::stdout();
    let mut out = out.lock();
    let mut state = State(BTreeMap::new());
    let mut headers = Headers(Vec::new());
    let mut parent: Option<ParentInfo> = None;
    for (height, raw) in frames.into_iter().enumerate() {
        let (blk, _end) = Block::parse(raw, 0, ParserFlavor::Storage).expect("block parses");
        let height = height as u64;
        let r = validate_block(&blk, &state, &headers, height, parent.as_ref());
        let hash = blk.hash();
        let rec = match r {
            Ok(v) => {
                json!({"height": height, "hash": hex(&hash), "ok": true, "reason": null, "fees": v.total_fees.to_string().parse::<u64>().unwrap_or(u64::MAX)})
            }
            Err(e) => json!({"height": height, "hash": hex(&hash), "ok": false,
                "reason": e.message(&|b| python_float_repr(difficulty_from_bits(b)))}),
        };
        writeln!(out, "{rec}").expect("write");
        for tx in &blk.transactions {
            if !tx.is_coinbase() {
                for txin in &tx.vin {
                    state.0.remove(&(txin.prev_txid, txin.vout));
                }
            }
            let txid = tx.txid();
            for (n, o) in tx.vout.iter().enumerate() {
                state.0.insert(
                    (txid, n as u32),
                    Coin {
                        spent: Spent {
                            script_pubkey: o.script_pubkey.clone(),
                            value: o.value,
                            condition: o.condition.clone(),
                        },
                        height,
                        is_coinbase: tx.is_coinbase(),
                    },
                );
            }
        }
        if digests_path.is_some() && (height.is_multiple_of(1000) || height == last as u64) {
            let (d, coins, total) = utxo_digest(&state);
            digests.insert(
                height.to_string(),
                json!({"digest": d, "coins": coins, "total_value": total.to_string().parse::<u64>().unwrap_or(u64::MAX)}),
            );
        }
        headers.0.push(HeaderInfo {
            timestamp: blk.header.timestamp,
            bits: blk.header.bits,
        });
        parent = Some(ParentInfo {
            hash,
            timestamp: blk.header.timestamp,
            bits: blk.header.bits,
        });
    }
    if let Some(p) = digests_path {
        std::fs::write(
            p,
            serde_json::to_string_pretty(&json!({"digests": digests})).expect("json"),
        )
        .expect("write digests");
    }
}
