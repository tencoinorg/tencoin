// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The node has no mining code of its own; a block producer is an outside program that reads the work over RPC and sends the
//! finished block back, as in Bitcoin Core.
//!
//! *  `submit_block` answers with the block hash on success.
//! * It does not broadcast (the P2P node of the owner does, like `send_raw_transaction`).
use crate::consensus::difficulty::{chain_required_bits, RETARGET_ENFORCED_HEIGHT};
use super::queries::{arg_at, from_hex_spaced};
use super::{jint_big, NodeState};
use crate::consensus::block::{Block, ParserFlavor};
use crate::consensus::pow::bits_to_target;
use crate::consensus::reward::block_reward;
use crate::consensus::tx::Transaction;
use crate::mempool::pool::Txid;
use crate::rpc::build::{hex_of, jint, jstr, ju64, obj};
use crate::rpc::dispatch::RpcFailure;
use crate::rpc::json::JsonValue;
use crate::storage::fault::Faults;
use crate::storage::node::{ReorgReport, SubmitOutcome};
use std::collections::{BTreeMap, BTreeSet};

type Args<'a> = &'a [(Option<&'static str>, JsonValue)];

/// `get_block_candidates` limit.
const TEMPLATE_TX_LIMIT: usize = 1000;

impl NodeState {
    /// The bits of the block to be mined at `height`: what the consensus rule asks for once it is enforced.
    fn next_block_bits(&self, height: u64) -> u32 {
        let header_at = |h: u64| usize::try_from(h).ok().and_then(|i| self.rows.get(i)).map(|r| (r.timestamp, r.bits));
        match chain_required_bits(height, &header_at) {
            Some(bits) if height >= RETARGET_ENFORCED_HEIGHT => bits,
            _ => self.difficulty.current_bits,
        }
    }

    /// `get_block_template()`.
    pub(super) fn get_block_template(&mut self) -> JsonValue {
        let tip = self.hashes.last().copied();
        let tip_time = self.rows.last().map_or(0_u64, |r| u64::from(r.timestamp));
        let height = u64::try_from(self.height().saturating_add(1)).unwrap_or(0);
        let bits = self.next_block_bits(height);
        let reward = block_reward(height);
        let now = self.env.now;
        let clock = u64::try_from(now).unwrap_or(0);
        let candidates = self.pool.get_block_candidates(
            self.node.chainstate(),
            height,
            tip_time.max(clock),
            TEMPLATE_TX_LIMIT,
            now,
        );
        // `position[txid]`: the 1-based place in the list (every parent comes before its children)
        let position: BTreeMap<Txid, usize> = candidates
            .iter()
            .enumerate()
            .map(|(i, t)| (t.txid(), i + 1))
            .collect();
        let mut total_fees: i128 = 0;
        let mut transactions: Vec<JsonValue> = Vec::with_capacity(candidates.len());
        for tx in &candidates {
            let txid = tx.txid();
            let raw = tx.serialize();
            let fee = self.pool.fees().get(&txid).copied().unwrap_or(0);
            total_fees += fee;
            let depends: BTreeSet<usize> = tx
                .vin
                .iter()
                .filter_map(|i| position.get(&i.prev_txid).copied())
                .collect();
            transactions.push(obj(vec![
                ("data", jstr(&hex_of(&raw))),
                ("txid", jstr(&hex_of(&txid))),
                ("hash", jstr(&hex_of(&tx.wtxid()))),
                ("fee", jint_big(fee)),
                ("sigops", jint(0)),
                ("weight", ju64(raw.len() as u64)),
                (
                    "depends",
                    JsonValue::List(depends.iter().map(|p| ju64(*p as u64)).collect()),
                ),
            ]));
        }
        let previous = tip.map_or(JsonValue::Null, |h| jstr(&hex_of(&h)));
        obj(vec![
            ("version", jint(1)),
            ("previousblockhash", previous.clone()),
            ("transactions", JsonValue::List(transactions)),
            ("coinbaseaux", obj(vec![])),
            ("coinbasevalue", jint_big(i128::from(reward) + total_fees)),
            ("longpollid", previous),
            ("target", jstr(&format!("{:064x}", bits_to_target(bits)))),
            ("mintime", ju64(tip_time.saturating_add(1))),
            ("mutable", JsonValue::List(vec![])),
            ("noncerange", jstr("00000000ffffffff")),
            ("sigoplimit", jint(20_000)),
            ("sizelimit", jint(1_000_000)),
            ("weightlimit", jint(4_000_000)),
            ("curtime", ju64(clock.max(tip_time.saturating_add(1)))),
            (
                "default_witness_commitment",
                jstr(&hex_of(&crate::consensus::guard::commitment_script(&candidates))),
            ),
            ("bits", jstr(&format!("{bits:08x}"))),
            ("height", ju64(height)),
        ])
    }

    pub(super) fn get_work(&self) -> JsonValue {
        let Some(tip) = self.hashes.last() else {
            return obj(vec![("error", jstr("No blocks"))]);
        };
        let height = u64::try_from(self.height().saturating_add(1)).unwrap_or(0);
        let bits = self.next_block_bits(height);
        obj(vec![
            ("data", jstr(&hex_of(tip))),
            ("target", jstr(&format!("{:064x}", bits_to_target(bits)))),
            ("height", ju64(height)),
            ("bits", jstr(&format!("{bits:08x}"))),
            ("reward", ju64(block_reward(height))),
        ])
    }

    /// `submit_block(hex_data, parameters)`: the hash of the block when it became the new tip.
    pub(super) fn submit_block(&mut self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let invalid = |why: &str| RpcFailure::value(&format!("Invalid block: {why}"));
        let raw = match arg_at(args, 0) {
            JsonValue::Str(text) => from_hex_spaced(text).map_err(|w| invalid(&w))?,
            other => {
                let shown = if matches!(other, JsonValue::Null) {
                    "None"
                } else {
                    other.type_name()
                };
                return Err(invalid(&format!(
                    "expected a hex string, got {shown}"
                )));
            }
        };
        let (block, used) =
            Block::parse(&raw, 0, ParserFlavor::Wire).map_err(|e| invalid(&e.message()))?;
        let hash = block.hash();
        // bytes after the block are ignored.
        let span = raw.get(..used).unwrap_or(&raw);
        let outcome = self
            .node
            .submit_block(&block, span, &Faults::none())
            .map_err(|e| invalid(&format!("storage error while saving the block: {e}")))?;
        match outcome {
            SubmitOutcome::Activated(report) => {
                self.after_new_tip(&report);
                Ok(jstr(&hex_of(&hash)))
            }
            _ => Err(invalid("Block rejected")),
        }
    }

    /// The caches and the mempool follow the storage node after it changed its tip: transactions of blocks that left the chain go
    /// back to the pool, transactions that the new blocks confirmed (or double spent) leave it.
    pub(super) fn after_new_tip(&mut self, report: &ReorgReport) {
        self.sync();
        let now = self.env.now;
        let tip_height = self.height();
        let tip_time = self.rows.last().map_or(0_u64, |r| u64::from(r.timestamp));
        if !report.disconnected.is_empty() {
            // `disconnected` lists the tip first; the pool wants the oldest block first
            let left: Vec<Block> = report
                .disconnected
                .iter()
                .rev()
                .filter_map(|h| self.read_block(h).ok())
                .collect();
            let slices: Vec<&[Transaction]> =
                left.iter().map(|b| b.transactions.as_slice()).collect();
            let _ = self.pool.add_disconnected_transactions(
                &slices,
                self.node.chainstate(),
                tip_height,
                tip_time,
                now,
            );
        }
        for h in &report.connected {
            let Ok(block) = self.read_block(h) else {
                continue;
            };
            let next_height = self.index.get(h).map(|i| i.saturating_add(1));
            let _ = self.pool.remove_for_block(
                &block.transactions,
                Some(self.node.chainstate()),
                next_height,
                Some(u64::from(block.header.timestamp)),
            );
        }
    }
}
