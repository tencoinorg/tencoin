// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
use super::queries::{arg_at, from_hex_spaced};
use super::{hash_of_text, NodeState};
use crate::consensus::params::TENOS_PER_TEC;
use crate::consensus::tx::{parse_tx, Transaction};
use crate::mempool::pool::Txid;
use crate::mempool::{ratio_f64, MAX_MEMPOOL_SIZE_MB, MIN_RELAY_FEE};
use crate::rpc::build::{hex_of, jbool, jhex, jstr, ju64, obj};
use crate::rpc::dispatch::RpcFailure;
use crate::rpc::json::JsonValue;
use crate::rpc::textfmt::is_truthy;
use num_bigint::BigInt;

type Args<'a> = &'a [(Option<&'static str>, JsonValue)];

fn tec_of(fee: i128) -> JsonValue {
    let v = ratio_f64(fee.unsigned_abs(), u128::from(TENOS_PER_TEC));
    JsonValue::Float(if fee < 0 { -v } else { v })
}

fn int_of_i64(t: i64) -> JsonValue {
    JsonValue::Int(BigInt::from(t))
}

fn hex_list(ids: impl IntoIterator<Item = Txid>) -> JsonValue {
    JsonValue::List(ids.into_iter().map(|t| jstr(&hex_of(&t))).collect())
}

fn parse_hex_value(value: &JsonValue) -> Result<Transaction, String> {
    let JsonValue::Str(text) = value else {
        let shown = if matches!(value, JsonValue::Null) {
            "None"
        } else {
            value.type_name()
        };
        return Err(format!("expected a hex string, got {shown}"));
    };
    let bytes = from_hex_spaced(text)?;
    parse_tx(&bytes, 0)
        .map(|(tx, _end)| tx)
        .map_err(|e| e.message())
}

impl NodeState {
    pub(super) fn pool_tx_of_text(&self, id: &[u32]) -> Option<Transaction> {
        self.pool.get_transaction(&hash_of_text(id)?).cloned()
    }

    fn tip_time(&self) -> Option<u64> {
        self.rows.last().map(|r| u64::from(r.timestamp))
    }

    pub(super) fn get_mempool_info(&mut self) -> JsonValue {
        let info = self.pool.get_mempool_info(self.env.now);
        let min_fee = ratio_f64(MIN_RELAY_FEE.unsigned_abs(), u128::from(TENOS_PER_TEC));
        obj(vec![
            ("size", ju64(info.size as u64)),
            ("bytes", ju64(info.bytes as u64)),
            ("usage", ju64(info.bytes as u64)),
            ("maxmempool", ju64(MAX_MEMPOOL_SIZE_MB as u64 * 1024 * 1024)),
            ("mempoolminfee", JsonValue::Float(min_fee)),
            ("minrelaytxfee", JsonValue::Float(min_fee)),
            ("unbroadcastcount", ju64(0)),
        ])
    }

    /// `get_raw_mempool(verbose)` / `get_mempool(verbose)`.
    pub(super) fn get_raw_mempool(&mut self, args: Args<'_>) -> JsonValue {
        let verbose = is_truthy(arg_at(args, 0));
        let txs = self.pool.get_transactions(self.env.now);
        if !verbose {
            return hex_list(txs.iter().map(Transaction::txid));
        }
        let children = self.pool.children_map();
        let mut rows: Vec<(String, JsonValue)> = Vec::new();
        for tx in &txs {
            let txid = tx.txid();
            let size = tx.serialize().len();
            let ancestors = self.pool.ancestors_of([txid]);
            let descendants = self.pool.descendants_of([txid]);
            let descendant_size = size
                + descendants
                    .iter()
                    .filter_map(|d| self.pool.get_transaction(d))
                    .map(|t| t.serialize().len())
                    .sum::<usize>();
            let fee = self.pool.fees().get(&txid).copied().unwrap_or(0);
            let spentby = children.get(&txid).cloned().unwrap_or_default();
            rows.push((
                hex_of(&txid),
                obj(vec![
                    ("size", ju64(size as u64)),
                    ("fee", tec_of(fee)),
                    ("time", int_of_i64(self.pool.added_at(&txid).unwrap_or(0))),
                    ("height", ju64(0)),
                    ("ancestorcount", ju64(ancestors.len() as u64 + 1)),
                    ("descendantcount", ju64(descendants.len() as u64 + 1)),
                    ("descendantsize", ju64(descendant_size as u64)),
                    ("depends", hex_list(self.pool.parents_of(&txid))),
                    ("spentby", hex_list(spentby)),
                ]),
            ));
        }
        obj(rows.iter().map(|(k, v)| (k.as_str(), v.clone())).collect())
    }

    /// `get_raw_mempool_hex(verbose)`.
    pub(super) fn get_raw_mempool_hex(&mut self, args: Args<'_>) -> JsonValue {
        let verbose = is_truthy(arg_at(args, 0));
        let txs = self.pool.get_transactions(self.env.now);
        let mut rows: Vec<(String, JsonValue)> = Vec::new();
        for tx in &txs {
            let txid = tx.txid();
            let raw = tx.serialize();
            if !verbose {
                rows.push((hex_of(&txid), jhex(&raw)));
                continue;
            }
            let fee = self.pool.fees().get(&txid).copied().unwrap_or(0);
            rows.push((
                hex_of(&txid),
                obj(vec![
                    ("hex", jhex(&raw)),
                    ("size", ju64(raw.len() as u64)),
                    ("fee", tec_of(fee)),
                    ("time", int_of_i64(self.pool.added_at(&txid).unwrap_or(0))),
                ]),
            ));
        }
        obj(rows.iter().map(|(k, v)| (k.as_str(), v.clone())).collect())
    }

    /// `test_mempool_accept(raw_txs)`: a dry run, in order, as one package (nothing is added).
    pub(super) fn test_mempool_accept(&mut self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        // `for raw_tx in raw_txs`
        let items: Vec<JsonValue> = match arg_at(args, 0) {
            JsonValue::List(v) => v.clone(),
            JsonValue::Dict(d) => d.iter().map(|(k, _)| JsonValue::Str(k.clone())).collect(),
            JsonValue::Str(s) => s.iter().map(|c| JsonValue::Str(vec![*c])).collect(),
            other => {
                return Err(RpcFailure::other(
                    "TypeError",
                    &format!("expected a list, got {}", other.type_name()),
                ))
            }
        };
        let height = self.height();
        let block_time = self.tip_time();
        let mut pending: Vec<Transaction> = Vec::new();
        let mut results: Vec<JsonValue> = Vec::new();
        for item in &items {
            let tx = match parse_hex_value(item) {
                Ok(t) => t,
                Err(why) => {
                    results.push(obj(vec![
                        ("txid", JsonValue::Null),
                        ("allowed", jbool(false)),
                        ("reject-reason", jstr(&why)),
                    ]));
                    continue;
                }
            };
            let staged: Vec<Txid> = pending
                .iter()
                .filter(|p| self.pool.stage_dry_run(p))
                .map(Transaction::txid)
                .collect();
            let verdict =
                self.pool
                    .check_transaction(&tx, Some(self.node.chainstate()), height, block_time);
            for id in &staged {
                self.pool.unstage_dry_run(id);
            }
            let mut entry = vec![("txid", jstr(&hex_of(&tx.txid())))];
            match verdict {
                Ok(fee) => {
                    entry.push(("allowed", jbool(true)));
                    entry.push(("reject-reason", JsonValue::Null));
                    if let Some(f) = fee {
                        entry.push(("fees", obj(vec![("base", tec_of(f))])));
                    }
                    pending.push(tx);
                }
                Err(reason) => {
                    entry.push(("allowed", jbool(false)));
                    let text = if reason.is_empty() {
                        "Validation failed"
                    } else {
                        reason.as_str()
                    };
                    entry.push(("reject-reason", jstr(text)));
                }
            }
            results.push(obj(entry));
        }
        Ok(JsonValue::List(results))
    }

    /// `send_raw_transaction(hex_string, maxfeerate)`.
    pub(super) fn send_raw_transaction(&mut self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let rejected = |why: &str| RpcFailure::value(&format!("Transaction rejected: {why}"));
        let tx = parse_hex_value(arg_at(args, 0)).map_err(|w| rejected(&w))?;
        let height = self.height();
        let block_time = self.tip_time();
        let now = self.env.now;
        self.pool
            .add_transaction(&tx, Some(self.node.chainstate()), height, block_time, now)
            .map_err(|w| rejected(&w))?;
        Ok(jstr(&hex_of(&tx.txid())))
    }
}
