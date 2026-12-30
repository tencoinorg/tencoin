// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Everything a command shows is read from the storage node's active chain: the timestamps and bits of the headers, the
//! cumulative chainwork, the transactions of a block (verbosity 2 and 3 decode them with `tx_format`). The difficulty of
//! `getdifficulty` is the live `DifficultyManager`, kept here with the same transitions (`sync_from_tip` after a load or a
//! reorganisation, `current_bits = block.bits` + `adjust_difficulty` on a connected block).
//!
//! The other 43 backend functions answer with a clearly marked "not implemented" failure; they are later slices.
use super::build::{hex_of, jhex, jint, jstr, ju64, obj, push};
use super::dispatch::{Invocation, RpcBackend, RpcFailure};
use super::json::JsonValue;
use super::valops::{int_of, parse_verbosity};
use super::textfmt::{float_repr, quoted_value, QuoteError};
use super::tx_format::{tx_to_dict, DecodeContext, MAX_VERBOSITY};
use crate::consensus::block::Block;
use crate::consensus::params::{
    BITCOIN_RETARGET_HEIGHT, BLOCK_TIME_TARGET_NEW, DIFFICULTY_ADJUSTMENT_INTERVAL,
    DIFFICULTY_START_BLOCK, MAX_DIFFICULTY_ADJUSTMENT_FACTOR, MEDIAN_TIME_SPAN, POW_BITS_INITIAL,
};
use crate::consensus::pow::{bits_to_target, target_to_bits_u32, work_from_bits};
use crate::consensus::retarget::bitcoin_style_bits;
use crate::consensus::tx::Transaction;
use crate::difficulty_display::difficulty_from_bits;
use crate::mempool::pool::Mempool;
use crate::storage::node::StorageNode;
use num_bigint::{BigInt, BigUint};
use num_traits::{ToPrimitive, Zero};
use std::collections::BTreeMap;

#[path = "node_builders.rs"]
mod builders;
#[path = "node_mempool.rs"]
mod mempool;
#[path = "node_wallet_cmds.rs"]
mod wallet_cmds;
#[path = "node_mining.rs"]
mod mining;
#[path = "node_p2p.rs"]
pub mod p2p_glue;
#[path = "node_queries.rs"]
mod queries;
#[path = "node_verify.rs"]
mod verify;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub timestamp: u32,
    pub bits: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifficultyManager {
    pub current_bits: u32,
    pub last_adjustment_height: u64,
    pub next_adjustment_height: u64,
}

impl Default for DifficultyManager {
    fn default() -> Self {
        Self {
            current_bits: POW_BITS_INITIAL,
            last_adjustment_height: 0,
            next_adjustment_height: DIFFICULTY_START_BLOCK,
        }
    }
}

impl DifficultyManager {
    /// `sync_from_tip(bits, height)`: after a load or a reorganisation. `bits == 0` means "unknown": the initial bits.
    pub fn sync_from_tip(&mut self, bits: u32, height: u64) {
        self.current_bits = if bits == 0 { POW_BITS_INITIAL } else { bits };
        if height < DIFFICULTY_START_BLOCK {
            self.next_adjustment_height = DIFFICULTY_START_BLOCK;
            self.last_adjustment_height = 0;
        } else {
            let periods = (height - DIFFICULTY_START_BLOCK) / DIFFICULTY_ADJUSTMENT_INTERVAL;
            self.last_adjustment_height =
                DIFFICULTY_START_BLOCK + periods * DIFFICULTY_ADJUSTMENT_INTERVAL;
            self.next_adjustment_height =
                self.last_adjustment_height + DIFFICULTY_ADJUSTMENT_INTERVAL;
        }
    }

    /// `adjust_difficulty(get_block_at_height, current_height)`; `rows[h]` is the block at height `h`.
    pub fn adjust(&mut self, rows: &[Row], current_height: u64) {
        if current_height < DIFFICULTY_START_BLOCK || current_height < self.next_adjustment_height {
            return;
        }
        let start_height = self.next_adjustment_height - DIFFICULTY_ADJUSTMENT_INTERVAL;
        let end_height = self.next_adjustment_height - 1;
        let at = |h: u64| usize::try_from(h).ok().and_then(|i| rows.get(i));
        let (Some(start), Some(end)) = (at(start_height), at(end_height)) else {
            return;
        };
        let new_bits = if self.next_adjustment_height >= BITCOIN_RETARGET_HEIGHT {
            bitcoin_style_bits(start.timestamp, end.timestamp, end.bits)
        } else {
            let expected = DIFFICULTY_ADJUSTMENT_INTERVAL * BLOCK_TIME_TARGET_NEW;
            let actual = (i128::from(end.timestamp) - i128::from(start.timestamp))
                .max(i128::from(expected / MAX_DIFFICULTY_ADJUSTMENT_FACTOR))
                .min(i128::from(expected * MAX_DIFFICULTY_ADJUSTMENT_FACTOR));
            let actual = u64::try_from(actual).unwrap_or(expected);
            let mut target =
                bits_to_target(self.current_bits) * BigUint::from(actual) / BigUint::from(expected);
            let max_target = bits_to_target(POW_BITS_INITIAL);
            if target > max_target {
                target = max_target;
            }
            target_to_bits_u32(&target)
        };
        // `None` cannot happen (the target is capped at the initial one, whose compact form fits 32 bits)
        let Some(new_bits) = new_bits else { return };
        self.current_bits = new_bits;
        self.last_adjustment_height = current_height;
        self.next_adjustment_height = current_height + DIFFICULTY_ADJUSTMENT_INTERVAL;
    }
}

pub const NODE_VERSION_INT: i64 = 10_000;

/// What the control commands read from the rest of the node (the peer manager, the sync flag, the clock, the data directory):
/// the owner of the node keeps it current.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeEnv {
    pub best_remote_height: i64,
    /// `p2p_node.sync_in_progress`.
    pub sync_in_progress: bool,
    pub connections: u64,
    pub uptime_secs: f64,
    pub size_on_disk: u64,
    /// `bool(config.get("prune_enabled", False))`.
    pub prune_enabled: bool,
    /// A shutdown callback is attached (`stop` is available).
    pub shutdown_attached: bool,
    /// Rust has another format, so the owner of the node supplies the number, like `size_on_disk`).
    pub utxo_disk_size: u64,
    /// `utc_now_ts()`: the clock of the mempool (arrival times, expiry).
    pub now: i64,
}

impl Default for NodeEnv {
    fn default() -> Self {
        Self {
            best_remote_height: 0,
            sync_in_progress: false,
            connections: 0,
            uptime_secs: 0.0,
            size_on_disk: 0,
            prune_enabled: false,
            shutdown_attached: false,
            utxo_disk_size: 0,
            now: 0,
        }
    }
}

pub struct NodeState {
    node: StorageNode,
    hashes: Vec<[u8; 32]>,
    rows: Vec<Row>,
    chainwork: Vec<BigUint>,
    index: BTreeMap<[u8; 32], u64>,
    difficulty: DifficultyManager,
    /// txid (display order) -> (height, position in the block); built on first use, rebuilt when the chain changes.
    tx_index: Option<BTreeMap<[u8; 32], (u64, usize)>>,
    /// How many blocks of the active chain `tx_index` covers (it is extended, not rebuilt, when blocks are added).
    tx_indexed: usize,
    env: NodeEnv,
    stop_requested: bool,
    pool: Mempool,
    /// Every output script of the active chain, for `scanhdaccount` (tip height it was built for).
    active_cache: Option<(i64, std::collections::HashSet<Vec<u8>>)>,
    /// The block that `p2p_submit_block` is just connecting, parsed. `after_new_tip` needs it again, and reading it back from
    /// the block file opened that file once per block (about 19 ms per block on the owner's Windows machine, 8 us on Linux).
    recent_blocks: BTreeMap<[u8; 32], Block>,
}

fn jint_big(v: i128) -> JsonValue {
    JsonValue::Int(BigInt::from(v))
}

/// The failure of a function that a later slice implements.
fn not_implemented(func: &str) -> RpcFailure {
    RpcFailure::other(
        "NotImplementedError",
        &format!("{func} is not implemented in this build of the Rust node (P8-02 slice A)"),
    )
}

fn repr_failure(e: QuoteError) -> RpcFailure {
    match e {
        QuoteError::Value(m) => RpcFailure::value(&m),
        QuoteError::Recursion(m) => RpcFailure::other("RecursionError", &m),
    }
}

/// A 64-character lower-case hex string is the only text that can be a key of `block_index` (hashes are rendered lower-case).
fn hash_of_text(s: &[u32]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let digit = |c: u32| -> Option<u8> {
        match c {
            0x30..=0x39 => u8::try_from(c - 0x30).ok(),
            0x61..=0x66 => u8::try_from(c - 0x61 + 10).ok(),
            _ => None,
        }
    };
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(s.chunks(2)) {
        *slot = digit(*pair.first()?)? * 16 + digit(*pair.get(1)?)?;
    }
    Some(out)
}

fn lookup_key(value: &JsonValue) -> Result<Option<[u8; 32]>, RpcFailure> {
    match value {
        JsonValue::Str(s) => Ok(hash_of_text(s)),
        JsonValue::List(_) | JsonValue::Dict(_) => Err(RpcFailure::other(
            "TypeError",
            &format!("unhashable type: '{}'", value.type_name()),
        )),
        _ => Ok(None),
    }
}

impl NodeState {
    #[must_use]
    pub fn new(node: StorageNode) -> Self {
        Self::new_with_progress(node, &mut |_, _| {})
    }

    /// As [`Self::new`], reporting `(blocks done, blocks total)` while the block rows are read ("Loading blocks...").
    #[must_use]
    pub fn new_with_progress(node: StorageNode, progress: &mut dyn FnMut(usize, usize)) -> Self {
        let mut s = Self {
            node,
            hashes: Vec::new(),
            rows: Vec::new(),
            chainwork: Vec::new(),
            index: BTreeMap::new(),
            difficulty: DifficultyManager::default(),
            tx_index: None,
            tx_indexed: 0,
            env: NodeEnv::default(),
            stop_requested: false,
            pool: Mempool::new(),
            active_cache: None,
            recent_blocks: BTreeMap::new(),
        };
        s.reload_with_progress(progress);
        s
    }

    pub fn env_mut(&mut self) -> &mut NodeEnv {
        &mut self.env
    }

    /// The node's mempool (the owner of the node feeds it with the blocks and the transactions of the network).
    #[must_use]
    pub fn pool(&self) -> &Mempool {
        &self.pool
    }

    pub fn pool_mut(&mut self) -> &mut Mempool {
        &mut self.pool
    }

    /// `stop` was called with a shutdown callback attached.
    #[must_use]
    pub fn stop_requested(&self) -> bool {
        self.stop_requested
    }

    #[must_use]
    pub fn node(&self) -> &StorageNode {
        &self.node
    }

    pub fn node_mut(&mut self) -> &mut StorageNode {
        &mut self.node
    }

    #[must_use]
    pub fn difficulty_manager(&self) -> &DifficultyManager {
        &self.difficulty
    }

    fn row_of(&self, hash: &[u8; 32]) -> Row {
        self.node.blocks().get(hash).map_or(
            Row {
                timestamp: 0,
                bits: 0,
            },
            |e| Row {
                timestamp: e.timestamp(),
                bits: e.bits(),
            },
        )
    }

    pub fn reload(&mut self) {
        self.reload_with_progress(&mut |_, _| {});
    }

    fn reload_with_progress(&mut self, progress: &mut dyn FnMut(usize, usize)) {
        self.hashes = self.node.active().to_vec();
        let total = self.hashes.len();
        let mut rows = Vec::with_capacity(total);
        for (i, h) in self.hashes.iter().enumerate() {
            rows.push(self.row_of(h));
            if i % 512 == 0 {
                progress(i, total);
            }
        }
        progress(total, total);
        self.rows = rows;
        let mut acc = BigUint::zero();
        self.chainwork = self
            .rows
            .iter()
            .map(|r| {
                acc += work_from_bits(r.bits);
                acc.clone()
            })
            .collect();
        self.index = self
            .hashes
            .iter()
            .enumerate()
            .map(|(i, h)| (*h, i as u64))
            .collect();
        self.tx_index = None;
        self.tx_indexed = 0;
        self.resync_difficulty();
    }

    fn resync_difficulty(&mut self) {
        let height = (self.rows.len() as u64).saturating_sub(1);
        let bits = self.rows.last().map_or(0, |r| r.bits);
        self.difficulty.sync_from_tip(bits, height);
    }

    /// Follow the storage node after it connected blocks (the way `add_block` does: for every new block
    /// `current_bits = block.bits`, then `adjust_difficulty`) or after it disconnected some (the way a reorganisation does:
    /// `sync_from_tip`).
    pub fn sync(&mut self) {
        let active = self.node.active();
        // A block hash commits to its parent, so when the last block we know is still at its place in the active chain, the
        // whole prefix is unchanged: no comparison of the whole chain is needed (this ran for every block, O(chain)).
        let common = match self.hashes.last() {
            Some(last) if active.get(self.hashes.len().saturating_sub(1)) == Some(last) => self.hashes.len(),
            _ => self
                .hashes
                .iter()
                .zip(active)
                .take_while(|(a, b)| a == b)
                .count(),
        };
        if common == self.hashes.len() && common == active.len() {
            return;
        }
        let cut = common < self.hashes.len();
        if cut {
            // a reorganisation: only now the derived structures are rebuilt. Plain growth only appends below.
            self.hashes.truncate(common);
            self.rows.truncate(common);
            self.chainwork.truncate(common);
            self.tx_index = None;
            self.tx_indexed = 0;
            self.index = self
                .hashes
                .iter()
                .enumerate()
                .map(|(i, h)| (*h, i as u64))
                .collect();
            self.resync_difficulty();
        }
        let new: Vec<[u8; 32]> = self.node.active().iter().skip(common).copied().collect();
        for h in new {
            let row = self.row_of(&h);
            let prev = self.chainwork.last().cloned().unwrap_or_default();
            self.chainwork.push(prev + work_from_bits(row.bits));
            self.index.insert(h, self.hashes.len() as u64);
            self.hashes.push(h);
            self.rows.push(row);
            let height = (self.rows.len() as u64) - 1;
            if height == 0 {
                self.difficulty.sync_from_tip(row.bits, 0);
            } else {
                self.difficulty.current_bits = row.bits;
                self.difficulty.adjust(&self.rows, height);
            }
        }
    }

    fn height(&self) -> i64 {
        self.rows.len() as i64 - 1
    }

    /// `get_median_time(height)`.
    fn median_time(&self, height: u64) -> u64 {
        let h = usize::try_from(height).unwrap_or(usize::MAX);
        let start = h.saturating_sub(usize::try_from(MEDIAN_TIME_SPAN).unwrap_or(11) - 1);
        let mut times: Vec<u32> = self
            .rows
            .iter()
            .take(h + 1)
            .skip(start)
            .map(|r| r.timestamp)
            .collect();
        times.sort_unstable();
        times.get(times.len() / 2).map_or(0, |t| u64::from(*t))
    }

    fn chainwork_text(&self, height: u64) -> String {
        let i = usize::try_from(height)
            .unwrap_or(usize::MAX)
            .min(self.chainwork.len().saturating_sub(1));
        let w = self.chainwork.get(i).cloned().unwrap_or_default();
        format!("{w:064x}")
    }

    fn read_block(&self, hash: &[u8; 32]) -> Result<Block, RpcFailure> {
        if let Some(block) = self.recent_blocks.get(hash) {
            return Ok(block.clone());
        }
        self.node.blocks().read_block(hash).map_err(|e| {
            RpcFailure::other(
                "OSError",
                &format!("cannot read block {}: {e}", hex_of(hash)),
            )
        })
    }

    fn block_hash_at(&self, height: &BigInt) -> Option<[u8; 32]> {
        let i = height.to_usize()?;
        self.hashes.get(i).copied()
    }

    fn ensure_tx_index(&mut self) -> Result<(), RpcFailure> {
        // built once, then only EXTENDED by the blocks added since (it used to be thrown away and rebuilt from the whole chain
        // every time a block arrived)
        let upto = self.hashes.len();
        if self.tx_index.is_some() && self.tx_indexed >= upto {
            return Ok(());
        }
        let mut map = self.tx_index.take().unwrap_or_default();
        let from = if map.is_empty() { 0 } else { self.tx_indexed.min(upto) };
        for h in from..upto {
            let Some(hash) = self.hashes.get(h) else { break };
            let block = match self.read_block(hash) {
                Ok(b) => b,
                Err(e) => {
                    self.tx_index = Some(map);
                    return Err(e);
                }
            };
            for (pos, tx) in block.transactions.iter().enumerate() {
                map.insert(tx.txid(), (h as u64, pos));
            }
        }
        self.tx_index = Some(map);
        self.tx_indexed = upto;
        Ok(())
    }

    fn find_tx(&self, txid_hex: &str) -> Option<Transaction> {
        let mut key = [0_u8; 32];
        if txid_hex.len() != 64
            || !txid_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        for (i, slot) in key.iter_mut().enumerate() {
            *slot = u8::from_str_radix(txid_hex.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        let Some((h, pos)) = self.tx_index.as_ref()?.get(&key).copied() else {
            return self.pool.get_transaction(&key).cloned();
        };
        let block = self
            .read_block(self.hashes.get(usize::try_from(h).ok()?)?)
            .ok()?;
        block.transactions.into_iter().nth(pos)
    }

    /// The header fields shared by `getblock` and `getblockheader`.
    fn header_fields(&self, block: &Block, height: u64) -> Vec<(&'static str, JsonValue)> {
        let hdr = &block.header;
        vec![
            ("hash", jstr(&hex_of(&block.hash()))),
            (
                "confirmations",
                jint(self.height() - i64::try_from(height).unwrap_or(i64::MAX) + 1),
            ),
            ("height", ju64(height)),
            ("version", ju64(u64::from(hdr.version))),
            ("versionHex", jstr(&format!("{:08x}", hdr.version))),
            ("merkleroot", jstr(&hex_of(&hdr.merkle_root))),
            ("time", ju64(u64::from(hdr.timestamp))),
            ("mediantime", ju64(self.median_time(height))),
            ("nonce", ju64(u64::from(hdr.nonce))),
            ("bits", jstr(&format!("{:08x}", hdr.bits))),
            (
                "difficulty",
                JsonValue::Float(difficulty_from_bits(hdr.bits)),
            ),
        ]
    }

    fn links(&self, block: &Block, height: u64) -> (JsonValue, JsonValue) {
        let prev = if height > 0 {
            jstr(&hex_of(&block.header.prev_block_hash))
        } else {
            JsonValue::Null
        };
        let next = usize::try_from(height + 1)
            .ok()
            .and_then(|i| self.hashes.get(i))
            .map_or(JsonValue::Null, |h| jstr(&hex_of(h)));
        (prev, next)
    }

    fn get_block(
        &mut self,
        args: &[(Option<&'static str>, JsonValue)],
    ) -> Result<JsonValue, RpcFailure> {
        let arg = |name: &str| args.iter().find(|(n, _)| *n == Some(name)).map(|(_, v)| v);
        let verbosity = parse_verbosity(
            arg("verbosity").unwrap_or(&JsonValue::Null),
            1,
            MAX_VERBOSITY,
        )?;
        let block_hash = arg("block_hash").unwrap_or(&JsonValue::Null);
        let height = arg("height").unwrap_or(&JsonValue::Null);
        let found: Option<[u8; 32]> = if super::textfmt::is_truthy(block_hash) {
            lookup_key(block_hash)?
        } else if matches!(height, JsonValue::Null) {
            None
        } else {
            self.block_hash_at(&int_of(height)?)
        };
        let hash = found.ok_or_else(|| RpcFailure::value("Block not found"))?;
        let block = self.read_block(&hash)?;
        if verbosity == 0 {
            return Ok(jhex(&block.serialize()));
        }
        let block_height = *self
            .index
            .get(&hash)
            .ok_or_else(|| RpcFailure::value("Block not found"))?;
        let (prev, next) = self.links(&block, block_height);
        let mut result = obj(self.header_fields(&block, block_height));
        push(
            &mut result,
            "chainwork",
            jstr(&self.chainwork_text(block_height)),
        );
        push(&mut result, "nTx", ju64(block.transactions.len() as u64));
        push(&mut result, "previousblockhash", prev);
        push(&mut result, "nextblockhash", next);
        let txids = JsonValue::List(
            block
                .transactions
                .iter()
                .map(|t| jstr(&hex_of(&t.txid())))
                .collect(),
        );
        push(&mut result, "tx", txids.clone());
        push(&mut result, "size", ju64(block.serialize().len() as u64));
        if verbosity >= 2 {
            self.ensure_tx_index()?;
            let find = |id: &str| self.find_tx(id);
            let unspent = |id: &str, n: u32| -> Option<bool> {
                let mut key = [0_u8; 32];
                for (i, slot) in key.iter_mut().enumerate() {
                    *slot = u8::from_str_radix(id.get(2 * i..2 * i + 2)?, 16).ok()?;
                }
                Some(self.node.chainstate().get(&(key, n)).is_some())
            };
            let tip_time = self.rows.last().map_or(0, |r| u64::from(r.timestamp));
            let ctx = DecodeContext {
                find_tx: &find,
                is_unspent: Some(&unspent),
                next_height: (self.rows.len() as u64),
                tip_time,
            };
            let list = block
                .transactions
                .iter()
                .map(|t| tx_to_dict(t, true, verbosity, Some(&ctx), false))
                .collect();
            if let JsonValue::Dict(d) = &mut result {
                if let Some(slot) = d.iter_mut().find(|(k, _)| *k == super::build::cps("tx")) {
                    slot.1 = JsonValue::List(list);
                }
            }
        }
        Ok(result)
    }

    fn is_ibd(&self) -> bool {
        self.env.sync_in_progress || self.env.best_remote_height > self.height()
    }

    fn verification_progress(&self) -> f64 {
        let height = self.height();
        let remote = self.env.best_remote_height;
        if remote <= height || remote <= 0 {
            return 1.0;
        }
        let v = (height + 1) as f64 / (remote + 1) as f64;
        v.clamp(0.0, 0.999_999)
    }

    fn get_blockchain_info(&self) -> JsonValue {
        let height = self.height();
        let tip = self.rows.last();
        let hash = self
            .hashes
            .last()
            .map_or(JsonValue::Null, |h| jstr(&hex_of(h)));
        let chainwork = jstr(&self.chainwork_text(u64::try_from(height).unwrap_or(0)));
        obj(vec![
            ("chain", jstr("main")),
            ("blocks", jint(height)),
            ("headers", jint(height.max(self.env.best_remote_height))),
            ("bestblockhash", hash),
            (
                "difficulty",
                JsonValue::Float(difficulty_from_bits(
                    tip.map_or(self.difficulty.current_bits, |r| r.bits),
                )),
            ),
            ("time", ju64(tip.map_or(0, |r| u64::from(r.timestamp)))),
            (
                "mediantime",
                ju64(if self.rows.is_empty() {
                    0
                } else {
                    self.median_time(u64::try_from(height).unwrap_or(0))
                }),
            ),
            (
                "verificationprogress",
                JsonValue::Float(self.verification_progress()),
            ),
            ("initialblockdownload", JsonValue::Bool(self.is_ibd())),
            ("chainwork", chainwork),
            ("size_on_disk", ju64(self.env.size_on_disk)),
            ("pruned", JsonValue::Bool(self.env.prune_enabled)),
            ("warnings", jstr("")),
        ])
    }

    fn get_info(&self) -> JsonValue {
        obj(vec![
            ("version", jint(NODE_VERSION_INT)),
            (
                "protocolversion",
                jint(i64::from(crate::consensus::params::PROTOCOL_VERSION)),
            ),
            ("walletversion", JsonValue::Null),
            ("balance", jint(0)),
            ("blocks", jint(self.height())),
            ("timeoffset", jint(0)),
            ("connections", ju64(self.env.connections)),
            ("proxy", jstr("")),
            (
                "difficulty",
                JsonValue::Float(difficulty_from_bits(self.difficulty.current_bits)),
            ),
            ("testnet", JsonValue::Bool(false)),
            ("keypoololdest", jint(0)),
            ("keypoolsize", jint(0)),
            ("unlocked_until", jint(0)),
            ("paytxfee", jint(0)),
            // MIN_RELAY_FEE / TENOS_PER_TEC = 0 / 10**8
            ("relayfee", JsonValue::Float(0.0)),
            ("errors", jstr("")),
        ])
    }

    fn stop(&mut self) -> Result<JsonValue, RpcFailure> {
        if !self.env.shutdown_attached {
            return Err(RpcFailure::value(
                "stop is not available here: no node is attached to shut down",
            ));
        }
        self.stop_requested = true;
        Ok(jstr("Tencoin node stopping..."))
    }

    /// `get_block_at_height(height)` for the raw `height` argument of `getblockstats` (any JSON type, `0 <= height < len`).
    fn block_hash_at_value(&self, height: &JsonValue) -> Result<Option<[u8; 32]>, RpcFailure> {
        let len = self.rows.len();
        match height {
            JsonValue::Bool(b) => Ok(self.hashes.get(usize::from(*b)).copied()),
            JsonValue::Int(i) => Ok(self.block_hash_at(i)),
            JsonValue::Float(f) => {
                if *f >= 0.0 && *f < len as f64 {
                    Err(RpcFailure::other(
                        "TypeError",
                        "list indices must be integers or slices, not float",
                    ))
                } else {
                    Ok(None)
                }
            }
            other => Err(RpcFailure::other(
                "TypeError",
                &format!(
                    "expected a number, got {}",
                    other.type_name()
                ),
            )),
        }
    }

    fn get_block_stats(
        &self,
        args: &[(Option<&'static str>, JsonValue)],
    ) -> Result<JsonValue, RpcFailure> {
        let arg = |name: &str| args.iter().find(|(n, _)| *n == Some(name)).map(|(_, v)| v);
        let block_hash = arg("block_hash").unwrap_or(&JsonValue::Null);
        let height = arg("height").unwrap_or(&JsonValue::Null);
        let (found, shown_height): (Option<[u8; 32]>, JsonValue) =
            if super::textfmt::is_truthy(block_hash) {
                let h = lookup_key(block_hash)?;
                let at = h.and_then(|h| self.index.get(&h).copied());
                (h, at.map_or(JsonValue::Null, ju64))
            } else if matches!(height, JsonValue::Null) {
                (None, JsonValue::Null)
            } else {
                (self.block_hash_at_value(height)?, height.clone())
            };
        let hash = found.ok_or_else(|| RpcFailure::value("Block not found"))?;
        let block = self.read_block(&hash)?;
        let mut total_input: u64 = 0;
        let mut total_output: u64 = 0;
        for tx in block.transactions.iter().skip(1) {
            for txin in &tx.vin {
                if let Some(coin) = self.node.chainstate().get(&(txin.prev_txid, txin.vout)) {
                    total_input += coin.spent.value;
                }
            }
            for out in &tx.vout {
                total_output += out.value;
            }
        }
        let fees = if total_input > 0 {
            jint_big(i128::from(total_input) - i128::from(total_output))
        } else {
            jint(0)
        };
        Ok(obj(vec![
            ("height", shown_height),
            ("hash", jstr(&hex_of(&block.hash()))),
            ("time", ju64(u64::from(block.header.timestamp))),
            ("mediantime", ju64(u64::from(block.header.timestamp))),
            ("txs", ju64(block.transactions.len() as u64)),
            ("size", ju64(block.serialize().len() as u64)),
            ("total_fees", fees),
            ("total_input", ju64(total_input)),
            ("total_output", ju64(total_output)),
            (
                "difficulty",
                JsonValue::Float(difficulty_from_bits(self.difficulty.current_bits)),
            ),
        ]))
    }

    fn get_chain_tips(&self) -> JsonValue {
        JsonValue::List(vec![obj(vec![
            ("height", jint(self.height())),
            (
                "hash",
                self.hashes
                    .last()
                    .map_or(JsonValue::Null, |h| jstr(&hex_of(h))),
            ),
            ("branchlen", jint(0)),
            ("status", jstr("active")),
        ])])
    }

    fn get_chain_tx_stats(
        &self,
        args: &[(Option<&'static str>, JsonValue)],
    ) -> Result<JsonValue, RpcFailure> {
        let n_blocks = args.first().map_or(&JsonValue::Null, |(_, v)| v);
        let height = BigInt::from(self.height());
        // `start = max(0, height - n_blocks + 1)`, then `range(start, height + 1)`
        let start = match n_blocks {
            JsonValue::Bool(_) | JsonValue::Int(_) => {
                let n = match n_blocks {
                    JsonValue::Bool(b) => BigInt::from(u8::from(*b)),
                    JsonValue::Int(i) => i.clone(),
                    _ => BigInt::zero(),
                };
                (height.clone() - n + BigInt::from(1)).max(BigInt::zero())
            }
            JsonValue::Float(f) => {
                if self.height() as f64 - *f + 1.0 > 0.0 {
                    return Err(RpcFailure::other(
                        "TypeError",
                        "'float' object cannot be interpreted as an integer",
                    ));
                }
                BigInt::zero()
            }
            other => {
                return Err(RpcFailure::other(
                    "TypeError",
                    &format!(
                        "cannot subtract {} from a number",
                        other.type_name()
                    ),
                ))
            }
        };
        let mut total_txs: u64 = 0;
        let mut window_tx_count: u64 = 0;
        let mut first_time: Option<u64> = None;
        let mut last_time: Option<u64> = None;
        let start_u = start.to_usize().unwrap_or(usize::MAX);
        let end = usize::try_from(self.height() + 1).unwrap_or(0);
        for h in start_u..end {
            let Some(hash) = self.hashes.get(h) else {
                continue;
            };
            let n_tx = self.read_block(hash)?.transactions.len() as u64;
            total_txs += n_tx;
            window_tx_count += n_tx.saturating_sub(1);
            let ts = u64::from(self.rows.get(h).map_or(0, |r| r.timestamp));
            if first_time.is_none() {
                first_time = Some(ts);
            }
            last_time = Some(ts);
        }
        let time_now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        };
        let time_v = match last_time {
            Some(t) if t != 0 => t,
            _ => time_now(),
        };
        let blocks_in_window = if height >= start {
            (height.clone() - start.clone() + BigInt::from(1))
                .to_i64()
                .unwrap_or(0)
        } else {
            0
        };
        let both = matches!((first_time, last_time), (Some(f), Some(l)) if f != 0 && l != 0);
        let (interval, rate) = match (first_time, last_time) {
            (Some(f), Some(l)) if both => {
                let d = i128::from(l) - i128::from(f);
                (d, window_tx_count as f64 / d.max(1) as f64)
            }
            _ => (0, 0.0),
        };
        Ok(obj(vec![
            ("time", ju64(time_v)),
            ("txcount", ju64(total_txs)),
            ("window_final_block_height", jint(self.height())),
            ("window_block_count", jint(blocks_in_window)),
            ("window_tx_count", ju64(window_tx_count)),
            ("window_interval", jint_big(interval)),
            (
                "txrate",
                if both {
                    JsonValue::Float(rate)
                } else {
                    jint(0)
                },
            ),
        ]))
    }

    fn get_block_hash(
        &self,
        args: &[(Option<&'static str>, JsonValue)],
    ) -> Result<JsonValue, RpcFailure> {
        let height = args.first().map_or(&JsonValue::Null, |(_, v)| v);
        let len = self.rows.len();
        let not_found =
            |shown: String| RpcFailure::value(&format!("Block at height {shown} not found"));
        match height {
            JsonValue::Null => Err(RpcFailure::value("Height parameter is required")),
            JsonValue::Bool(_) | JsonValue::Int(_) => {
                let n = match height {
                    JsonValue::Bool(b) => BigInt::from(u8::from(*b)),
                    JsonValue::Int(i) => i.clone(),
                    _ => BigInt::zero(),
                };
                match self.block_hash_at(&n) {
                    Some(h) => Ok(jstr(&hex_of(&h))),
                    None => {
                        let shown = match height {
                            JsonValue::Bool(true) => "True".to_string(),
                            JsonValue::Bool(false) => "False".to_string(),
                            other => quoted_value(other).map_err(repr_failure)?,
                        };
                        Err(not_found(shown))
                    }
                }
            }
            JsonValue::Float(f) => {
                if *f >= 0.0 && *f < len as f64 {
                    Err(RpcFailure::other(
                        "TypeError",
                        "list indices must be integers or slices, not float",
                    ))
                } else {
                    Err(not_found(float_repr(*f)))
                }
            }
            other => Err(RpcFailure::other(
                "TypeError",
                &format!(
                    "expected a number, got {}",
                    other.type_name()
                ),
            )),
        }
    }

    fn get_block_header(
        &self,
        args: &[(Option<&'static str>, JsonValue)],
    ) -> Result<JsonValue, RpcFailure> {
        let hash_arg = args.first().map_or(&JsonValue::Null, |(_, v)| v);
        let verbose = args
            .iter()
            .find(|(n, _)| *n == Some("verbose"))
            .is_none_or(|(_, v)| super::textfmt::is_truthy(v));
        let hash = lookup_key(hash_arg)?.ok_or_else(|| RpcFailure::value("Block not found"))?;
        let block = self.read_block(&hash)?;
        if !verbose {
            return Ok(jhex(&block.header.serialize()));
        }
        let height = *self
            .index
            .get(&hash)
            .ok_or_else(|| RpcFailure::value("Block not found"))?;
        let (prev, next) = self.links(&block, height);
        let mut result = obj(self.header_fields(&block, height));
        push(&mut result, "nTx", ju64(block.transactions.len() as u64));
        push(&mut result, "previousblockhash", prev);
        push(&mut result, "nextblockhash", next);
        Ok(result)
    }
}

impl RpcBackend for NodeState {
    fn call(&mut self, inv: &Invocation) -> Result<JsonValue, RpcFailure> {
        match inv.func {
            "get_block_count" => Ok(jint(self.height())),
            "get_best_block_hash" => Ok(self
                .hashes
                .last()
                .map_or(JsonValue::Null, |h| jstr(&hex_of(h)))),
            "get_block" => self.get_block(&inv.args),
            "get_block_hash" => self.get_block_hash(&inv.args),
            "get_block_header" => self.get_block_header(&inv.args),
            "get_blockchain_info" => Ok(self.get_blockchain_info()),
            "get_info" => Ok(self.get_info()),
            "uptime" => Ok(jint(self.env.uptime_secs as i64)),
            "stop" => self.stop(),
            "get_block_stats" => self.get_block_stats(&inv.args),
            "get_chain_tips" => Ok(self.get_chain_tips()),
            "get_chain_tx_stats" => self.get_chain_tx_stats(&inv.args),
            "get_difficulty" => Ok(JsonValue::Float(difficulty_from_bits(
                self.difficulty.current_bits,
            ))),
            "get_transaction" => self.get_transaction(&inv.args),
            "get_raw_transaction" => self.get_raw_transaction(&inv.args),
            "decode_raw_transaction" => self.decode_raw_transaction(&inv.args),
            "get_balance" => self.get_balance(&inv.args),
            "get_received_by_address" => self.get_received_by_address(&inv.args),
            "get_address_info" => self.get_address_info(&inv.args),
            "list_unspent" => self.list_unspent(&inv.args),
            "get_txoutsetinfo" => self.get_txoutsetinfo(&inv.args),
            "estimate_fee" => self.estimate_fee(&inv.args),
            "verify_chain" => self.verify_chain(&inv.args),
            "create_raw_transaction" => self.create_raw_transaction(&inv.args),
            "create_timelock_output" => Ok(self.create_timelock_output(&inv.args)),
            "create_hashlock_output" => Ok(self.create_hashlock_output(&inv.args)),
            "create_conditional_output" => Ok(self.create_conditional_output(&inv.args)),
            "create_hashlock_expiry_output" => Ok(self.create_hashlock_expiry_output(&inv.args)),
            "create_full_lock_output" => Ok(self.create_full_lock_output(&inv.args)),
            "get_mempool_info" => Ok(self.get_mempool_info()),
            "get_raw_mempool" => Ok(self.get_raw_mempool(&inv.args)),
            "get_raw_mempool_hex" => Ok(self.get_raw_mempool_hex(&inv.args)),
            "test_mempool_accept" => self.test_mempool_accept(&inv.args),
            "send_raw_transaction" => self.send_raw_transaction(&inv.args),
            "get_block_template" => Ok(self.get_block_template()),
            "get_work" => Ok(self.get_work()),
            "submit_block" => self.submit_block(&inv.args),
            "sign_raw_transaction" => Ok(self.sign_raw_transaction(&inv.args)),
            "get_public_key" => Ok(self.get_public_key(&inv.args)),
            "scan_hd_account" => Ok(self.scan_hd_account(&inv.args)),
            other => Err(not_implemented(other)),
        }
    }
}
