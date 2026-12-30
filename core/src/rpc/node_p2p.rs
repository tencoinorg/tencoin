// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Everything goes through the same [`NodeState`] the RPC server uses, so the P2P threads and the RPC threads take turns on one
//! lock and never see a half-changed state.

use super::NodeState;
use crate::consensus::block::{Block, ParserFlavor};
use crate::consensus::tx::Transaction;
use crate::consensus::validation::CoinView;
use crate::storage::fault::Faults;
use crate::storage::node::SubmitOutcome;

pub type Txid = [u8; 32];

/// What `submit_block` of the P2P layer did.
#[derive(Debug, Clone)]
pub struct BlockResult {
    pub hash: [u8; 32],
    /// The block became the new tip of the best chain.
    pub added: bool,
    /// Why it did not (for the log).
    pub reason: String,
    /// The transactions of the block (for the orphan pool).
    pub transactions: Vec<Transaction>,
}

impl NodeState {
    /// `get_height()`: `-1` for an empty chain.
    #[must_use]
    pub fn p2p_height(&self) -> i64 {
        self.height()
    }

    /// The best block hash, if any.
    #[must_use]
    pub fn p2p_tip_hash(&self) -> Option<[u8; 32]> {
        self.hashes.last().copied()
    }

    #[must_use]
    pub fn p2p_blocks_from(&self, start: u64, limit: usize) -> Vec<Vec<u8>> {
        let Ok(from) = usize::try_from(start) else { return Vec::new() };
        self.hashes
            .iter()
            .skip(from)
            .take(limit)
            .filter_map(|h| self.read_block(h).ok())
            .map(|b| b.serialize())
            .collect()
    }

    /// Headers of the active chain after the first locator hash found in it (after the genesis block if none is), up to and
    /// including `stop`, at most `limit`. An empty locator asks for the header of `stop` alone.
    #[must_use]
    pub fn p2p_headers_after(&self, locator: &[[u8; 32]], stop: &[u8; 32], limit: usize) -> Vec<[u8; 80]> {
        let from = if locator.is_empty() {
            match self.index.get(stop) {
                Some(&h) => h,
                None => return Vec::new(),
            }
        } else {
            locator.iter().find_map(|h| self.index.get(h)).map_or(1, |&h| h.saturating_add(1))
        };
        let Ok(from) = usize::try_from(from) else { return Vec::new() };
        let mut out = Vec::new();
        for hash in self.hashes.iter().skip(from).take(limit) {
            let Ok(block) = self.read_block(hash) else { break };
            out.push(block.header.serialize());
            if hash == stop {
                break;
            }
        }
        out
    }

    /// `get_block_by_hash(hash)`, serialized.
    #[must_use]
    pub fn p2p_block_bytes(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.index.contains_key(hash) {
            return None;
        }
        self.read_block(hash).ok().map(|b| b.serialize())
    }

    #[must_use]
    pub fn p2p_has_block(&self, hash: &[u8; 32]) -> bool {
        self.index.contains_key(hash)
    }

    /// Initial block download: batch the disk syncs of the storage layer (`StorageNode::set_bulk`); `false` runs a barrier and
    /// returns to a sync after every block.
    ///
    /// # Errors
    /// The storage failure as text.
    pub fn p2p_set_bulk(&mut self, on: bool) -> Result<(), String> {
        self.node.set_bulk(on).map_err(|e| format!("storage error: {e}"))
    }

    /// Make everything connected so far durable (bulk mode; a no-op otherwise).
    ///
    /// # Errors
    /// The storage failure as text.
    pub fn p2p_flush(&mut self) -> Result<(), String> {
        self.node.barrier().map_err(|e| format!("storage error: {e}"))
    }

    /// # Errors
    /// The parse error or the storage failure.
    pub fn p2p_submit_block(&mut self, raw: &[u8]) -> Result<BlockResult, String> {
        let stage_started = std::time::Instant::now();
        let parsed = Block::parse(raw, 0, ParserFlavor::Wire);
        crate::storage::metrics::stage_end(crate::storage::metrics::STAGE_PARSE, stage_started);
        let (block, used) = parsed.map_err(|e| e.message())?;
        let hash = block.hash();
        let span = raw.get(..used).unwrap_or(raw);
        let outcome = self.node.submit_block(&block, span, &Faults::none()).map_err(|e| format!("storage error: {e}"))?;
        match outcome {
            SubmitOutcome::Activated(report) => {
                let stage_started = std::time::Instant::now();
                // the block is in memory already: do not open the block file again to read it back (see `recent_block`)
                self.recent_blocks.insert(hash, block.clone());
                self.after_new_tip(&report);
                self.recent_blocks.clear();
                crate::storage::metrics::stage_end(crate::storage::metrics::STAGE_AFTER_TIP, stage_started);
                Ok(BlockResult { hash, added: true, reason: String::new(), transactions: block.transactions })
            }
            other => Ok(BlockResult { hash, added: false, reason: format!("{other:?}"), transactions: block.transactions }),
        }
    }

    /// `-par`: the number of threads that check signatures (see `StorageNode::set_par`); returns the number in use.
    pub fn p2p_set_par(&mut self, par: i64) -> usize {
        self.node.set_par(par)
    }

    /// The number of signature-checking threads in use.
    #[must_use]
    pub fn p2p_par_threads(&self) -> usize {
        self.node.par_threads()
    }

    /// The height, the tip hash and the digest of the whole UTXO set: what two runs must have in common to have reached the same chain.
    #[must_use]
    pub fn p2p_chain_fingerprint(&self) -> (i64, String, String) {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let tip = self.node.active().last().map_or_else(String::new, |h| hex(h));
        (self.p2p_height(), tip, hex(&crate::storage::digest::chainstate_digest(self.node.chainstate()).0))
    }

    /// [`Self::p2p_submit_block`] for several blocks that arrived together, in the order given. The result of each block is the one the
    /// single call gives; with a signature pool (`-par`) their signatures are checked in parallel before any of them is committed.
    pub fn p2p_submit_blocks(&mut self, raws: &[&[u8]]) -> Vec<Result<BlockResult, String>> {
        let mut results: Vec<Option<Result<BlockResult, String>>> = raws.iter().map(|_| None).collect();
        let mut parsed: Vec<(usize, Block, usize)> = Vec::new();
        for (i, raw) in raws.iter().enumerate() {
            let stage_started = std::time::Instant::now();
            let p = Block::parse(raw, 0, ParserFlavor::Wire);
            crate::storage::metrics::stage_end(crate::storage::metrics::STAGE_PARSE, stage_started);
            match p {
                Ok((block, used)) => parsed.push((i, block, used)),
                Err(e) => {
                    if let Some(slot) = results.get_mut(i) {
                        *slot = Some(Err(e.message()));
                    }
                }
            }
        }
        let outcomes = {
            let items: Vec<(&Block, &[u8])> = parsed
                .iter()
                .map(|(i, block, used)| {
                    let raw: &[u8] = raws.get(*i).copied().unwrap_or(&[]);
                    (block, raw.get(..*used).unwrap_or(raw))
                })
                .collect();
            self.node.submit_blocks(&items, &Faults::none())
        };
        let outcomes = match outcomes {
            Ok(o) => o,
            Err(e) => {
                for (i, _, _) in &parsed {
                    if let Some(slot) = results.get_mut(*i) {
                        *slot = Some(Err(format!("storage error: {e}")));
                    }
                }
                return results.into_iter().map(|r| r.unwrap_or_else(|| Err("block not processed".to_owned()))).collect();
            }
        };
        // the blocks are in memory: `after_new_tip` must not read them back from the block file (see `recent_blocks`)
        for ((_, block, _), outcome) in parsed.iter().zip(outcomes.iter()) {
            if matches!(outcome, SubmitOutcome::Activated(_)) {
                self.recent_blocks.insert(block.hash(), block.clone());
            }
        }
        for ((i, block, _), outcome) in parsed.into_iter().zip(outcomes) {
            let hash = block.hash();
            let result = match outcome {
                SubmitOutcome::Activated(report) => {
                    let stage_started = std::time::Instant::now();
                    self.after_new_tip(&report);
                    crate::storage::metrics::stage_end(crate::storage::metrics::STAGE_AFTER_TIP, stage_started);
                    BlockResult { hash, added: true, reason: String::new(), transactions: block.transactions }
                }
                other => BlockResult { hash, added: false, reason: format!("{other:?}"), transactions: block.transactions },
            };
            if let Some(slot) = results.get_mut(i) {
                *slot = Some(Ok(result));
            }
        }
        self.recent_blocks.clear();
        results.into_iter().map(|r| r.unwrap_or_else(|| Err("block not processed".to_owned()))).collect()
    }

    #[must_use]
    pub fn p2p_has_transaction(&self, txid: &Txid) -> bool {
        self.pool.has_transaction(txid)
    }

    #[must_use]
    pub fn p2p_get_transaction(&self, txid: &Txid) -> Option<Transaction> {
        self.pool.get_transaction(txid).cloned()
    }

    /// The txids of the pool, oldest first (`get_transactions()` after the expiry sweep).
    pub fn p2p_mempool_txids(&mut self, now: i64) -> Vec<Txid> {
        self.pool.get_transactions(now).iter().map(Transaction::txid).collect()
    }

    pub fn p2p_find_transaction(&mut self, txid: &Txid) -> bool {
        if self.ensure_tx_index().is_err() {
            return false;
        }
        self.tx_index.as_ref().is_some_and(|m| m.contains_key(txid))
    }

    /// # Errors
    /// The mempool's rejection reason.
    pub fn p2p_accept_transaction(&mut self, tx: &Transaction, now: i64) -> Result<(), String> {
        let height = self.height();
        let block_time = self.rows.last().map(|r| u64::from(r.timestamp));
        self.pool.add_transaction(tx, Some(self.node.chainstate()), height, block_time, now)
    }

    pub fn p2p_is_orphan_reason(&mut self, tx: &Transaction, error: Option<&str>) -> bool {
        match error {
            Some(e) if e.starts_with("Missing UTXO") => {}
            _ => return false,
        }
        for i in &tx.vin {
            if self.node.chainstate().coin(&i.prev_txid, i.vout).is_some() {
                continue;
            }
            if self.pool.has_transaction(&i.prev_txid) {
                continue;
            }
            if self.p2p_find_transaction(&i.prev_txid) {
                return false;
            }
        }
        true
    }
}
