// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Layout under the data directory: `blocks/` (blk/rev files, `rust-index.log`) and `chainstate/` (`rust-chainstate.*`).
//!
//! 1. block bytes appended and synced, then its index frame (`BlockStore::write_block`);
//! 2. the undo record appended and synced, then the index frame that points to it (`write_undo`);
//! 3. the chainstate delta committed to its journal (`ChainstateStore::commit`), which is the commit point.
//!
//! A crash anywhere leaves the chainstate at the previous tip or at the new one, never in between, and the block store holds
//! at least what the chainstate describes. At open the chain is chosen from the index ([`best_chain`]) and the chainstate
//! is brought to its tip: forward (blocks replayed, missing undo written), backward (undo applied) or rebuilt from the
//! genesis when an undo record is missing or does not match.
//!
//! `connect_block` and `disconnect_tip` do NOT validate consensus rules: the caller runs `consensus::validation` first.
//!
//! Activation disconnects the active chain back to the fork point and connects the branch block by block, each one validated by
//! `consensus::validation::validate_block` against the state at that point; a block that fails is marked failed
//! ([`STATUS_FAILED`]) and the selection starts again. The same function serves the load-time choice (without the unverified
//! blocks). Crash safety is that of the single steps: the chainstate is always on a chain of validated blocks, and at open the
//! best chain of validated blocks is chosen again.

use super::blockstore::{
    structurally_valid, BlockStore, OpenReport, STATUS_DISCONNECTED, STATUS_FAILED,
    STATUS_UNVERIFIED,
};
use super::chainselect::{best_chain_preferring, SelectError};
use super::chainstate::{Chainstate, Delta, TipInfo, Undo};
use super::chainstate_store::{ChainstateStore, StoreError};
use super::fault::Faults;
use super::metrics;
use super::undo::{decode_undo, encode_undo};
use crate::consensus::block::Block;
use crate::consensus::guard::{not_mutated, time_not_too_far};
use crate::consensus::sigcheck::{resolve_par, DeferredCheck, SigPool};
use crate::consensus::validation::{validate_block, validate_block_deferred, HeaderInfo, HeaderView, ParentInfo};
use std::path::{Path, PathBuf};

/// Marker file of an unfinished reindex (see `reindex.rs`).
pub const REINDEX_MARKER: &str = "rust-reindex.pending";
/// A snapshot is written when this many journal frames have accumulated.
pub const CHECKPOINT_FRAMES: u64 = 2000;
/// Bulk mode (initial block download, [`StorageNode::set_bulk`]): a durability barrier is run after this many connected blocks...
pub const BULK_BATCH_BLOCKS: u32 = 256;
/// ...or after this many seconds, whichever comes first (so a slow peer never leaves much of the chain unsynced).
pub const BULK_MAX_SECONDS: u64 = 3;

/// Why a node operation failed.
#[derive(Debug)]
pub enum NodeError {
    Store(StoreError),
    /// An earlier reindex did not finish: run it again.
    ReindexPending,
    /// The index has no usable genesis block.
    NoGenesis,
    /// `connect_block`: the block does not extend the tip (or is not the genesis on an empty chain).
    NotOnTip,
    /// `disconnect_tip`: nothing to disconnect, or only the genesis is left.
    NothingToDisconnect,
    /// The tip block has no undo record, or it does not match the block.
    NoUndo,
    /// The reconciliation or a read found data that cannot be used.
    Corrupt(String),
}

impl core::fmt::Display for NodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{e}"),
            Self::ReindexPending => f.write_str("an earlier reindex did not finish; reindex again"),
            Self::NoGenesis => f.write_str("the canonical genesis block is not in the block index"),
            Self::NotOnTip => f.write_str("the block does not extend the current tip"),
            Self::NothingToDisconnect => f.write_str("there is no block to disconnect"),
            Self::NoUndo => f.write_str("the tip block has no usable undo record"),
            Self::Corrupt(m) => write!(f, "corrupt: {m}"),
        }
    }
}
impl core::error::Error for NodeError {}
impl From<StoreError> for NodeError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}
impl From<super::fault::Injected> for NodeError {
    fn from(e: super::fault::Injected) -> Self {
        Self::Store(StoreError::Injected(e))
    }
}

/// What opening did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeReport {
    pub blocks: OpenReport,
    /// Chain entries that could not be read and were forgotten (the chain was cut before them).
    pub forgotten: usize,
    /// Blocks undone from the chainstate to reach the chosen chain.
    pub rolled_back: u64,
    /// Blocks applied to the chainstate to reach the tip of the chosen chain.
    pub rolled_forward: u64,
    /// The chainstate was rebuilt from the genesis (empty, damaged or not reconcilable with undo).
    pub rebuilt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// The block is stored already.
    AlreadyKnown,
    /// The parent is not known; nothing was stored.
    Orphan,
    /// Not accepted and not stored (or known to be invalid); the text says why.
    Rejected(String),
    /// Stored (or already there) on a branch that does not have more work than the active chain: the tip is unchanged.
    /// The report lists blocks that failed validation during the attempt, if any.
    SideBranch(ReorgReport),
    /// The active tip changed (a plain extension has one connected block and nothing disconnected).
    Activated(ReorgReport),
}

/// What an activation did, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReorgReport {
    /// Active blocks that were disconnected, tip first.
    pub disconnected: Vec<[u8; 32]>,
    /// Blocks that were connected, in chain order.
    pub connected: Vec<[u8; 32]>,
    /// Blocks that failed validation and were marked failed, with the rejection.
    pub failed: Vec<([u8; 32], String)>,
    /// The tip after is not the tip before.
    pub tip_changed: bool,
}

/// The headers of the active chain for the retarget window.
struct ActiveHeaders<'a> {
    node: &'a StorageNode,
}

impl HeaderView for ActiveHeaders<'_> {
    fn header_at(&self, height: u64) -> Option<HeaderInfo> {
        let hash = self.node.active.get(usize::try_from(height).ok()?)?;
        let e = self.node.blocks.get(hash)?;
        Some(HeaderInfo {
            timestamp: e.timestamp(),
            bits: e.bits(),
        })
    }
}

/// The headers the retarget reads while a batch of blocks is being validated: the active chain, then the blocks of the batch that
/// are validated but not connected yet.
struct RunHeaders<'a> {
    node: &'a StorageNode,
    base: usize,
    pending: &'a [HeaderInfo],
}

impl HeaderView for RunHeaders<'_> {
    fn header_at(&self, height: u64) -> Option<HeaderInfo> {
        let i = usize::try_from(height).ok()?;
        if i < self.base {
            ActiveHeaders { node: self.node }.header_at(height)
        } else {
            self.pending.get(i - self.base).copied()
        }
    }
}

/// A block of a batch that passed every rule but the signatures and has been applied to the chainstate IN MEMORY only.
struct RunEntry {
    hash: [u8; 32],
    height: u64,
    undo: Undo,
    delta: Delta,
    tip: Option<TipInfo>,
}

/// Block store, chainstate store and the active chain.
pub struct StorageNode {
    datadir: PathBuf,
    genesis: [u8; 32],
    blocks: BlockStore,
    chain: ChainstateStore,
    active: Vec<[u8; 32]>,
    /// Bulk mode: syncs are batched, see [`StorageNode::set_bulk`].
    bulk: bool,
    bulk_pending: u32,
    bulk_flushed_at: std::time::Instant,
    /// The pool that checks the signatures of a batch of blocks in parallel (`-par`); `None` = every block is validated inline.
    sigpool: Option<std::sync::Arc<SigPool>>,
}

fn tip_of(active: &[[u8; 32]]) -> Option<TipInfo> {
    let hash = *active.last()?;
    Some(TipInfo {
        height: u64::try_from(active.len().saturating_sub(1)).unwrap_or(u64::MAX),
        hash,
    })
}

impl StorageNode {
    /// # Errors
    /// As [`StorageNode::open`]; `NoGenesis` also when the built-in genesis block cannot be built.
    pub fn open_canonical(
        datadir: &Path,
        max_file_size: usize,
    ) -> Result<(Self, NodeReport), NodeError> {
        let hash = crate::consensus::genesis::genesis_hash().ok_or(NodeError::NoGenesis)?;
        let (mut node, report) = Self::open(datadir, max_file_size, hash)?;
        if node.tip().is_none() {
            let (g, raw) =
                crate::consensus::genesis::canonical_genesis().ok_or(NodeError::NoGenesis)?;
            node.connect_block(&g, &raw, &Faults::none())?;
        }
        Ok((node, report))
    }

    /// Open `datadir`, creating `blocks/` and `chainstate/`, choose the chain and reconcile the chainstate.
    ///
    /// # Errors
    /// [`NodeError`]: `ReindexPending`, `Store(LegacyDatabase | NeedsReindex | Corrupt ..)`, `NoGenesis`.
    pub fn open(
        datadir: &Path,
        max_file_size: usize,
        genesis: [u8; 32],
    ) -> Result<(Self, NodeReport), NodeError> {
        if datadir.join(REINDEX_MARKER).exists() {
            return Err(NodeError::ReindexPending);
        }
        let cdir = datadir.join("chainstate");
        // a legacy database is refused BEFORE anything is created anywhere.
        if ChainstateStore::holds_legacy_database(&cdir) {
            return Err(StoreError::LegacyDatabase.into());
        }
        let (blocks, open_report) = BlockStore::open(&datadir.join("blocks"), max_file_size)?;
        let mut report = NodeReport {
            blocks: open_report,
            ..NodeReport::default()
        };
        let chain = match ChainstateStore::open(&cdir) {
            Ok(c) => c,
            Err(StoreError::Corrupt(_)) => {
                ChainstateStore::discard(&cdir)?;
                report.rebuilt = true;
                ChainstateStore::open(&cdir)?
            }
            Err(e) => return Err(e.into()),
        };
        let mut node = Self {
            datadir: datadir.to_path_buf(),
            genesis,
            blocks,
            chain,
            active: Vec::new(),
            bulk: false,
            bulk_pending: 0,
            bulk_flushed_at: std::time::Instant::now(),
            sigpool: None,
        };
        if node.blocks.entries().next().is_none() {
            if node.chain.state().tip().is_some() {
                node.rebuild(&mut report)?; // a chainstate without blocks has nothing to stand on
            }
            return Ok((node, report));
        }
        let forget = node.select_chain()?;
        node.reconcile(&mut report)?;
        // only now: the blocks of a cut chain are still needed (with their undo) to roll the chainstate back
        for hash in &forget {
            node.blocks.remove_entry(hash, &Faults::none())?;
            report.forgotten = report.forgotten.saturating_add(1);
        }
        Ok((node, report))
    }

    #[must_use]
    pub fn datadir(&self) -> &Path {
        &self.datadir
    }
    #[must_use]
    pub fn blocks(&self) -> &BlockStore {
        &self.blocks
    }
    #[must_use]
    pub fn chainstate(&self) -> &Chainstate {
        self.chain.state()
    }
    #[must_use]
    pub fn chainstate_store(&self) -> &ChainstateStore {
        &self.chain
    }
    /// Hashes of the active chain, genesis first.
    #[must_use]
    pub fn active(&self) -> &[[u8; 32]] {
        &self.active
    }
    /// Is the undo record of `hash` stored and readable? (Read-only inspection: a block that was connected has one, because the
    /// undo record is written BEFORE the chainstate is committed.)
    #[must_use]
    pub fn has_readable_undo(&self, hash: &[u8; 32]) -> bool {
        matches!(self.blocks.read_undo(hash), Ok(Some(p)) if decode_undo(&p).is_ok())
    }
    #[must_use]
    pub fn tip(&self) -> Option<TipInfo> {
        tip_of(&self.active)
    }

    /// `(tip height, tip block time)` for the wallet. The chainstate alone does not know the time (it only has the tip's hash and
    /// height); the block index does.
    #[must_use]
    pub fn tip_context(&self) -> (i64, i64) {
        let height = self.tip().map_or(-1, |t| i64::try_from(t.height).unwrap_or(i64::MAX));
        let time = self.active.last().and_then(|h| self.blocks.get(h)).map_or(0, |e| i64::from(e.timestamp()));
        (height, time)
    }

    /// Choose the active chain; returns the hashes of the chain entries that could not be used (to be forgotten).
    fn select_chain(&mut self) -> Result<Vec<[u8; 32]>, NodeError> {
        // validated blocks only; among equal work the chain through the chainstate's tip.
        let prefer = self.chain.state().tip().map(|t| t.hash);
        let chain = best_chain_preferring(
            &self.genesis,
            self.blocks
                .entries()
                .filter(|e| e.status & STATUS_UNVERIFIED == 0),
            prefer.as_ref(),
        )
        .map_err(|SelectError::NoGenesis| NodeError::NoGenesis)?;
        let mut active: Vec<[u8; 32]> = Vec::new();
        let mut last: Option<([u8; 32], u32)> = None;
        for hash in &chain {
            let Ok(block) = self.blocks.read_block(hash) else {
                break; // "the chain is cut here"
            };
            if let Some((lh, lts)) = last {
                if block.header.prev_block_hash != lh || block.header.timestamp <= lts {
                    break;
                }
            }
            last = Some((*hash, block.header.timestamp));
            active.push(*hash);
        }
        if active.is_empty() {
            return Err(NodeError::NoGenesis);
        }
        let forget = chain.iter().skip(active.len()).copied().collect();
        self.active = active;
        Ok(forget)
    }

    fn on_active(&self, t: &TipInfo) -> bool {
        usize::try_from(t.height)
            .ok()
            .and_then(|h| self.active.get(h))
            .is_some_and(|h| *h == t.hash)
    }

    fn block_and_undo(&self, hash: &[u8; 32]) -> Option<(Block, super::chainstate::Undo)> {
        let block = self.blocks.read_block(hash).ok()?;
        let payload = self.blocks.read_undo(hash).ok()??;
        let undo = decode_undo(&payload).ok()?;
        Some((block, undo))
    }

    /// Store the undo record of `hash` unless an identical one is already there; a different one is damage.
    fn ensure_undo(
        &mut self,
        hash: &[u8; 32],
        undo: &super::chainstate::Undo,
        faults: &Faults,
    ) -> Result<(), NodeError> {
        let payload = encode_undo(undo);
        if self.blocks.get(hash).is_some_and(|e| e.have_undo()) {
            // a damaged or missing record is replaced; a readable one that differs is a real inconsistency
            match self.blocks.read_undo(hash) {
                Ok(Some(old)) if old == payload => return Ok(()),
                Ok(Some(_)) => {
                    return Err(NodeError::Corrupt(
                        "the stored undo record differs from the one the block produces".into(),
                    ))
                }
                Ok(None) | Err(_) => {}
            }
        }
        self.blocks.write_undo(hash, &payload, faults)?;
        Ok(())
    }

    fn maybe_checkpoint(&mut self) -> Result<(), NodeError> {
        if self.chain.frames_since_snapshot() >= CHECKPOINT_FRAMES {
            // a snapshot must never be durable before the blocks it describes
            self.barrier()?;
            self.chain.checkpoint(&Faults::none())?;
        }
        Ok(())
    }

    fn reconcile(&mut self, report: &mut NodeReport) -> Result<(), NodeError> {
        // backward: the chainstate is on a branch that is not the chosen chain
        while let Some(t) = self.chain.state().tip() {
            if self.on_active(&t) {
                break;
            }
            if t.height == 0 {
                return self.rebuild(report);
            }
            let Some((block, undo)) = self.block_and_undo(&t.hash) else {
                return self.rebuild(report);
            };
            let Ok(delta) = self.chain.state_mut().disconnect(&block, t.height, &undo) else {
                return self.rebuild(report);
            };
            let tip = self.chain.state().tip();
            self.chain.commit(&delta, tip, &Faults::none())?;
            report.rolled_back = report.rolled_back.saturating_add(1);
        }
        // forward
        let start = self
            .chain
            .state()
            .tip()
            .map_or(0, |t| t.height.saturating_add(1));
        if self.chain.state().tip().is_none() {
            report.rebuilt = report.rebuilt || !self.chain.state().is_empty();
        }
        let mut h = usize::try_from(start).unwrap_or(usize::MAX);
        while let Some(hash) = self.active.get(h).copied() {
            let block = self.blocks.read_block(&hash).map_err(NodeError::Store)?;
            let height = u64::try_from(h).unwrap_or(u64::MAX);
            let (undo, delta) = self.chain.state_mut().connect(&block, height);
            self.ensure_undo(&hash, &undo, &Faults::none())?;
            let tip = self.chain.state().tip();
            self.chain.commit(&delta, tip, &Faults::none())?;
            report.rolled_forward = report.rolled_forward.saturating_add(1);
            self.maybe_checkpoint()?;
            h = h.saturating_add(1);
        }
        Ok(())
    }

    /// Replace the chainstate by the one obtained by connecting the whole active chain from the genesis.
    fn rebuild(&mut self, report: &mut NodeReport) -> Result<(), NodeError> {
        report.rebuilt = true;
        let mut fresh = Chainstate::new();
        for (h, hash) in self.active.clone().iter().enumerate() {
            let block = self.blocks.read_block(hash).map_err(NodeError::Store)?;
            let (undo, _delta) = fresh.connect(&block, u64::try_from(h).unwrap_or(u64::MAX));
            self.ensure_undo(hash, &undo, &Faults::none())?;
        }
        let removed: Vec<_> = self
            .chain
            .state()
            .iter()
            .filter(|(o, _)| fresh.get(o).is_none())
            .map(|(o, _)| *o)
            .collect();
        let set: Vec<_> = fresh.iter().map(|(o, c)| (*o, c.clone())).collect();
        let delta = Delta { removed, set };
        let tip = fresh.tip();
        self.chain.state_mut().apply_delta(&delta, tip);
        self.chain.commit(&delta, tip, &Faults::none())?;
        self.chain.checkpoint(&Faults::none())?;
        Ok(())
    }

    /// Append `block` (`raw` is its exact serialization) to the chain, which it must extend (or be the genesis on an empty
    /// chain). The caller has validated it. After an error the node must be dropped and reopened.
    ///
    /// Fault points: those of `write_block`, `write_undo` and `ChainstateStore::commit`.
    ///
    /// # Errors
    /// [`NodeError::NotOnTip`], [`NodeError::Store`].
    pub fn connect_block(
        &mut self,
        block: &Block,
        raw: &[u8],
        faults: &Faults,
    ) -> Result<(), NodeError> {
        let hash = block.hash();
        let height = match tip_of(&self.active) {
            None => {
                if hash != self.genesis {
                    return Err(NodeError::NotOnTip);
                }
                0
            }
            Some(t) => {
                if block.header.prev_block_hash != t.hash {
                    return Err(NodeError::NotOnTip);
                }
                t.height.saturating_add(1)
            }
        };
        let stage_started = std::time::Instant::now();
        self.blocks.write_block(block, raw, height, faults)?;
        metrics::stage_end(metrics::STAGE_WRITE_BLOCK, stage_started);
        let stage_started = std::time::Instant::now();
        let (undo, delta) = self.chain.state_mut().connect(block, height);
        metrics::stage_end(metrics::STAGE_STATE_APPLY, stage_started);
        let stage_started = std::time::Instant::now();
        self.ensure_undo(&hash, &undo, faults)?;
        let tip = self.chain.state().tip();
        self.chain.commit(&delta, tip, faults)?;
        metrics::stage_end(metrics::STAGE_UNDO_JOURNAL, stage_started);
        self.active.push(hash);
        if self.bulk {
            self.bulk_pending = self.bulk_pending.saturating_add(1);
            if self.bulk_pending >= BULK_BATCH_BLOCKS
                || self.bulk_flushed_at.elapsed() >= std::time::Duration::from_secs(BULK_MAX_SECONDS)
            {
                self.barrier()?;
            }
        }
        self.maybe_checkpoint()
    }

    /// `-par`: the number of threads that check signatures (`0` = one per core, a negative number = that many cores stay free, `1` = no
    /// pool, every block is validated inline). Returns the number in use. Replaces the pool when it is called again.
    pub fn set_par(&mut self, par: i64) -> usize {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let n = resolve_par(par, cores);
        self.sigpool = if n > 1 { Some(std::sync::Arc::new(SigPool::new(n))) } else { None };
        n
    }

    /// The number of signature-checking threads in use (`1` when there is no pool).
    #[must_use]
    pub fn par_threads(&self) -> usize {
        self.sigpool.as_ref().map_or(1, |p| p.size())
    }

    /// Several blocks that arrived together (one socket read of an initial block download). The result for each is what
    /// [`Self::submit_block`] returns for it, and the final state is the one the blocks produce one by one.
    ///
    /// With a signature pool the blocks that extend the tip one after the other are processed as a batch: every rule except the
    /// signatures is checked in order against the chainstate (applied in memory), ALL signatures of the batch are checked in
    /// parallel, and only when their verdicts are known the blocks are written and committed, in chain order. A block with an invalid
    /// signature (and every block after it) is not written: the chainstate is put back and the block goes through
    /// [`Self::submit_block`], which reports its rejection exactly as before. Without a pool this is a loop over `submit_block`.
    ///
    /// # Errors
    /// As [`Self::submit_block`].
    pub fn submit_blocks(&mut self, items: &[(&Block, &[u8])], faults: &Faults) -> Result<Vec<SubmitOutcome>, NodeError> {
        let mut out: Vec<SubmitOutcome> = Vec::with_capacity(items.len());
        let mut i = 0_usize;
        while i < items.len() {
            if self.sigpool.is_some() && items.len() - i >= 2 {
                let rest = items.get(i..).unwrap_or(&[]);
                let (done, outcomes) = self.connect_run(rest, faults)?;
                out.extend(outcomes);
                i += done;
                if i >= items.len() {
                    break;
                }
            }
            // the block that could not join a batch (or all of them when there is no pool): the ordinary path
            let (block, raw) = items[i];
            out.push(self.submit_block(block, raw, faults)?);
            i += 1;
        }
        Ok(out)
    }

    /// The batch path of [`Self::submit_blocks`] for the blocks at the start of `run` that extend the tip one after the other.
    /// Returns how many blocks were connected (they are written, committed and active) and their outcomes.
    fn connect_run(&mut self, run: &[(&Block, &[u8])], faults: &Faults) -> Result<(usize, Vec<SubmitOutcome>), NodeError> {
        let Some(pool) = self.sigpool.clone() else { return Ok((0, Vec::new())) };
        let Some(tip) = tip_of(&self.active) else { return Ok((0, Vec::new())) };
        let base = self.active.len();
        let mut parent = match self.blocks.get(&tip.hash) {
            Some(e) => ParentInfo { hash: tip.hash, timestamp: e.timestamp(), bits: e.bits() },
            None => return Ok((0, Vec::new())),
        };
        let mut pending_headers: Vec<HeaderInfo> = Vec::new();
        let mut entries: Vec<RunEntry> = Vec::new();
        let mut checks: Vec<DeferredCheck> = Vec::new();
        let mut owner: Vec<usize> = Vec::new();
        // ---- phase A: every rule but the signatures, in chain order, the chainstate advanced in memory
        for (k, (block, _raw)) in run.iter().enumerate() {
            let hash = block.hash();
            if block.header.prev_block_hash != parent.hash
                || block.header.timestamp <= parent.timestamp
                || self.blocks.get(&hash).is_some_and(|e| e.have_data())
            {
                break;
            }
            let started = std::time::Instant::now();
            let structure_ok = structurally_valid(block);
            metrics::stage_end(metrics::STAGE_STRUCTURE, started);
            if !structure_ok {
                break;
            }
            let height = tip.height.saturating_add(1).saturating_add(k as u64);
            if !time_not_too_far(block.header.timestamp) || !not_mutated(block, height) {
                break;
            }
            let started = std::time::Instant::now();
            let verdict = {
                let headers = RunHeaders { node: self, base, pending: &pending_headers };
                validate_block_deferred(block, self.chain.state(), &headers, height, Some(&parent))
            };
            metrics::stage_end(metrics::STAGE_VALIDATE, started);
            let Ok((_valid, block_checks)) = verdict else { break };
            let started = std::time::Instant::now();
            let (undo, delta) = self.chain.state_mut().connect(block, height);
            metrics::stage_end(metrics::STAGE_STATE_APPLY, started);
            let tip_after = self.chain.state().tip();
            for c in block_checks {
                checks.push(c);
                owner.push(entries.len());
            }
            entries.push(RunEntry { hash, height, undo, delta, tip: tip_after });
            pending_headers.push(HeaderInfo { timestamp: block.header.timestamp, bits: block.header.bits });
            parent = ParentInfo { hash, timestamp: block.header.timestamp, bits: block.header.bits };
        }
        if entries.is_empty() {
            return Ok((0, Vec::new()));
        }
        // ---- phase B: all the signatures of the batch, in parallel; nothing is written before every verdict is known
        let started = std::time::Instant::now();
        let verdicts = pool.verify_all(checks);
        metrics::stage_end(metrics::STAGE_PAR_VERIFY, started);
        let first_bad = verdicts.iter().position(|ok| !ok).and_then(|idx| owner.get(idx).copied());
        let keep = first_bad.unwrap_or(entries.len());
        // ---- phase C: put the chainstate back for the blocks that are not kept, then write and commit the others in order
        for (n, e) in entries.iter().enumerate().skip(keep).rev() {
            let Some((block, _)) = run.get(n) else { continue };
            self.chain
                .state_mut()
                .disconnect(block, e.height, &e.undo)
                .map_err(|_| NodeError::NoUndo)?;
        }
        let started = std::time::Instant::now();
        let mut outcomes: Vec<SubmitOutcome> = Vec::with_capacity(keep);
        for (n, e) in entries.iter().enumerate().take(keep) {
            let Some((block, raw)) = run.get(n) else { continue };
            let t = std::time::Instant::now();
            self.blocks.write_block(block, raw, e.height, faults)?;
            metrics::stage_end(metrics::STAGE_WRITE_BLOCK, t);
            let t = std::time::Instant::now();
            self.ensure_undo(&e.hash, &e.undo, faults)?;
            self.chain.commit(&e.delta, e.tip, faults)?;
            metrics::stage_end(metrics::STAGE_UNDO_JOURNAL, t);
            self.active.push(e.hash);
            if self.bulk {
                self.bulk_pending = self.bulk_pending.saturating_add(1);
            }
            let mut report = ReorgReport::default();
            report.connected.push(e.hash);
            report.tip_changed = true;
            outcomes.push(SubmitOutcome::Activated(report));
        }
        if self.bulk && (self.bulk_pending >= BULK_BATCH_BLOCKS || self.bulk_flushed_at.elapsed() >= std::time::Duration::from_secs(BULK_MAX_SECONDS)) {
            self.barrier()?;
        }
        // a snapshot only when the chainstate in memory is exactly the journal's (here it is: the blocks not kept were taken out)
        self.maybe_checkpoint()?;
        metrics::stage_end(metrics::STAGE_CONNECT, started);
        Ok((keep, outcomes))
    }

    /// Bulk mode for the initial block download: the per-block syncs (block bytes, undo bytes, index frames, journal) are
    /// replaced by one [`Self::barrier`] per batch of blocks ([`BULK_BATCH_BLOCKS`] / [`BULK_MAX_SECONDS`]). The order inside
    /// a barrier is the order of the per-block write: block and undo bytes, then the index frames that point to them, then
    /// the chainstate journal (the commit point), each durable before the next is written, so a crash leaves a chain the
    /// ordinary recovery at open understands (unindexed tail adopted or cut, chainstate rolled forward or back). Turning bulk
    /// mode off runs a barrier first. Nothing here weakens the guarantees of the normal mode, which stays the default.
    ///
    /// # Errors
    /// [`NodeError::Store`].
    pub fn set_bulk(&mut self, on: bool) -> Result<(), NodeError> {
        if self.bulk == on {
            return Ok(());
        }
        if on {
            self.blocks.set_deferred(true)?;
            self.chain.set_deferred(true)?;
        } else {
            self.barrier()?;
            self.blocks.set_deferred(false)?;
            self.chain.set_deferred(false)?;
        }
        self.bulk = on;
        self.bulk_pending = 0;
        self.bulk_flushed_at = std::time::Instant::now();
        Ok(())
    }

    #[must_use]
    pub fn is_bulk(&self) -> bool {
        self.bulk
    }

    /// Make everything connected so far durable (a no-op outside bulk mode).
    ///
    /// # Errors
    /// [`NodeError::Store`].
    pub fn barrier(&mut self) -> Result<(), NodeError> {
        if !self.bulk {
            return Ok(());
        }
        self.blocks.barrier()?;
        self.chain.flush()?;
        self.bulk_pending = 0;
        self.bulk_flushed_at = std::time::Instant::now();
        metrics::note_barrier();
        Ok(())
    }

    /// Undo the tip block (never the genesis) and mark it disconnected in the index.
    ///
    /// # Errors
    /// [`NodeError::NothingToDisconnect`], [`NodeError::NoUndo`], [`NodeError::Store`].
    pub fn disconnect_tip(&mut self, faults: &Faults) -> Result<[u8; 32], NodeError> {
        self.disconnect_inner(true, faults)
    }

    /// `mark`: remember in the index that the block was rolled back ([`STATUS_DISCONNECTED`], which takes it out of every
    /// later chain choice). A reorganization does NOT mark: the displaced blocks stay candidates for a later switch back.
    fn disconnect_inner(&mut self, mark: bool, faults: &Faults) -> Result<[u8; 32], NodeError> {
        let t = tip_of(&self.active).ok_or(NodeError::NothingToDisconnect)?;
        if t.height == 0 {
            return Err(NodeError::NothingToDisconnect);
        }
        let (block, undo) = self.block_and_undo(&t.hash).ok_or(NodeError::NoUndo)?;
        let delta = self
            .chain
            .state_mut()
            .disconnect(&block, t.height, &undo)
            .map_err(|_| NodeError::NoUndo)?;
        let tip = self.chain.state().tip();
        self.chain.commit(&delta, tip, faults)?;
        if mark {
            self.blocks.set_disconnected(&t.hash, true, faults)?;
        }
        self.active.pop();
        self.maybe_checkpoint()?;
        Ok(t.hash)
    }

    /// Validate `block` as the next block of the active chain (`consensus::validation::validate_block` against the chainstate
    /// and the active headers). `Err` carries the rejection as text.
    fn validate_next(&self, block: &Block) -> Result<(), String> {
        let tip = tip_of(&self.active).ok_or_else(|| "no active chain".to_string())?;
        let parent_entry = self
            .blocks
            .get(&tip.hash)
            .ok_or_else(|| "the tip is not in the index".to_string())?;
        let parent = ParentInfo {
            hash: tip.hash,
            timestamp: parent_entry.timestamp(),
            bits: parent_entry.bits(),
        };
        let headers = ActiveHeaders { node: self };
        validate_block(
            block,
            self.chain.state(),
            &headers,
            tip.height.saturating_add(1),
            Some(&parent),
        )
        .map(|_| ())
        .map_err(|r| format!("{r:?}"))
    }

    /// Connect a block that is stored and has passed validation as the next block of the active chain.
    fn connect_validated(&mut self, hash: [u8; 32], faults: &Faults) -> Result<(), NodeError> {
        let block = self.blocks.read_block(&hash).map_err(NodeError::Store)?;
        let height = u64::try_from(self.active.len()).unwrap_or(u64::MAX);
        let (undo, delta) = self.chain.state_mut().connect(&block, height);
        self.ensure_undo(&hash, &undo, faults)?;
        let tip = self.chain.state().tip();
        self.chain.commit(&delta, tip, faults)?;
        self.active.push(hash);
        self.maybe_checkpoint()
    }

    /// Make the best chain (most accumulated work, ties keep `prefer`) the active chain. Blocks that fail validation are
    /// marked failed and recorded in `report`; the selection then starts again, so the node ends on the best chain of blocks
    /// that are valid. After an error the node must be dropped and reopened.
    fn activate(
        &mut self,
        prefer: Option<[u8; 32]>,
        faults: &Faults,
        report: &mut ReorgReport,
    ) -> Result<(), NodeError> {
        loop {
            let target =
                best_chain_preferring(&self.genesis, self.blocks.entries(), prefer.as_ref())
                    .map_err(|SelectError::NoGenesis| NodeError::NoGenesis)?;
            if target == self.active {
                return Ok(());
            }
            let fork = self
                .active
                .iter()
                .zip(&target)
                .take_while(|(a, b)| a == b)
                .count();
            if fork == 0 {
                return Err(NodeError::Corrupt(
                    "the best chain does not start at the active genesis".into(),
                ));
            }
            while self.active.len() > fork {
                let h = self.disconnect_inner(false, faults)?;
                report.disconnected.push(h);
            }
            let mut failed = false;
            for hash in target.iter().skip(fork) {
                let block = self.blocks.read_block(hash).map_err(NodeError::Store)?;
                if let Err(reason) = self.validate_next(&block) {
                    self.blocks
                        .update_status(hash, STATUS_FAILED, STATUS_UNVERIFIED, faults)?;
                    report.failed.push((*hash, reason));
                    failed = true;
                    break;
                }
                // validated: durably usable for the load-time choice before it is connected
                self.blocks
                    .update_status(hash, 0, STATUS_UNVERIFIED, faults)?;
                self.connect_validated(*hash, faults)?;
                report.connected.push(*hash);
            }
            if !failed {
                return Ok(());
            }
        }
    }

    /// `raw` is its exact serialization.
    ///
    /// * known block: [`SubmitOutcome::AlreadyKnown`] (or `Rejected` when it is known to have failed);
    /// * parent unknown: [`SubmitOutcome::Orphan`], nothing stored (the caller keeps orphans);
    /// * parent failed, timestamp not above the parent's, or not structurally valid (proof of work, merkle root, coinbase
    ///   first): [`SubmitOutcome::Rejected`], nothing stored;
    /// *  extends the tip: validated; invalid: `Rejected`, nothing stored; valid: connected.
    /// * any other block: stored as a side branch ([`STATUS_UNVERIFIED`]), then the best chain is activated.
    ///
    /// Fault points: those of `write_block`, `write_undo`, `ChainstateStore::commit`, `put_index_*`.
    ///
    /// # Errors
    /// [`NodeError`]: `NotOnTip` on a node without a chain, `Store`, `Corrupt`. After an error the node must be dropped and
    /// reopened.
    pub fn submit_block(
        &mut self,
        block: &Block,
        raw: &[u8],
        faults: &Faults,
    ) -> Result<SubmitOutcome, NodeError> {
        let hash = block.hash();
        let tip = tip_of(&self.active).ok_or(NodeError::NotOnTip)?;
        if let Some(e) = self.blocks.get(&hash) {
            if e.have_data() {
                return Ok(if e.status & STATUS_FAILED != 0 {
                    SubmitOutcome::Rejected("the block is known to be invalid".into())
                } else {
                    SubmitOutcome::AlreadyKnown
                });
            }
        }
        let Some(parent) = self
            .blocks
            .get(&block.header.prev_block_hash)
            .filter(|e| e.have_data())
            .cloned()
        else {
            return Ok(SubmitOutcome::Orphan);
        };
        if parent.status & STATUS_FAILED != 0 {
            return Ok(SubmitOutcome::Rejected(
                "the parent block is invalid".into(),
            ));
        }
        if block.header.timestamp <= parent.timestamp() {
            return Ok(SubmitOutcome::Rejected(
                "the timestamp is not above the parent's".into(),
            ));
        }
        let stage_started = std::time::Instant::now();
        let structure_ok = structurally_valid(block);
        metrics::stage_end(metrics::STAGE_STRUCTURE, stage_started);
        if !structure_ok {
            return Ok(SubmitOutcome::Rejected(
                "not structurally valid (proof of work, merkle root or coinbase)".into(),
            ));
        }
        // checked before anything is stored, so a refused copy never marks this block hash as failed
        if !time_not_too_far(block.header.timestamp) {
            return Ok(SubmitOutcome::Rejected(
                "the timestamp is too far in the future".into(),
            ));
        }
        if !not_mutated(block, parent.height.saturating_add(1)) {
            return Ok(SubmitOutcome::Rejected(
                "mutated block: witness commitment or repeated transaction".into(),
            ));
        }
        let mut report = ReorgReport::default();
        if parent.hash == tip.hash {
            let stage_started = std::time::Instant::now();
            let verdict = self.validate_next(block);
            metrics::stage_end(metrics::STAGE_VALIDATE, stage_started);
            if let Err(reason) = verdict {
                return Ok(SubmitOutcome::Rejected(reason));
            }
            let stage_started = std::time::Instant::now();
            let connected = self.connect_block(block, raw, faults);
            metrics::stage_end(metrics::STAGE_CONNECT, stage_started);
            connected?;
            report.connected.push(hash);
            report.tip_changed = true;
            return Ok(SubmitOutcome::Activated(report));
        }
        self.blocks
            .write_side_block(block, raw, parent.height.saturating_add(1), faults)?;
        self.activate(Some(tip.hash), faults, &mut report)?;
        Ok(self.finish(report, tip.hash))
    }

    /// Activate the best chain among the blocks stored so far (including side-branch blocks that were stored but not yet
    /// validated, for instance after a crash). Call it after `open` when side branches may be pending.
    ///
    /// # Errors
    /// As [`Self::submit_block`].
    pub fn activate_best_chain(&mut self, faults: &Faults) -> Result<SubmitOutcome, NodeError> {
        let tip = tip_of(&self.active).ok_or(NodeError::NotOnTip)?;
        let mut report = ReorgReport::default();
        self.activate(Some(tip.hash), faults, &mut report)?;
        Ok(self.finish(report, tip.hash))
    }

    fn finish(&self, mut report: ReorgReport, old_tip: [u8; 32]) -> SubmitOutcome {
        report.tip_changed = self.active.last() != Some(&old_tip);
        if report.tip_changed {
            SubmitOutcome::Activated(report)
        } else {
            SubmitOutcome::SideBranch(report)
        }
    }

    /// Write a chainstate snapshot now.
    ///
    /// # Errors
    /// [`NodeError::Store`].
    pub fn checkpoint(&mut self, faults: &Faults) -> Result<(), NodeError> {
        self.barrier()?;
        self.chain.checkpoint(faults)?;
        Ok(())
    }
}

/// `true` when the index marks `hash` disconnected.
#[must_use]
pub fn is_disconnected(blocks: &BlockStore, hash: &[u8; 32]) -> bool {
    blocks
        .get(hash)
        .is_some_and(|e| e.status & STATUS_DISCONNECTED != 0)
}
