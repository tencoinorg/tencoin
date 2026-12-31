// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! 1. every record of every source file is parsed; a block is kept when it parses completely, is new, and is structurally
//!    valid (proof of work, merkle root, coinbase first), except the genesis;
//! 2. [`chain_from_found`] picks the branch from the canonical genesis with the most work;
//! 3. that chain is written, in order, into fresh files of the node's own store, and the chainstate is replayed from it.
//!
//! The golden test checks the result against the UTXO digests node.
//!
//! With no source (`sources` empty) the node's own `blocks/` files are moved to `<datadir>/reindex-source/` first, and that
//! copy is deleted when the reindex has succeeded. A data directory that holds a legacy index or chainstate is refused.
//!
//! **Crash safety.** `<datadir>/rust-reindex.pending` exists from the first change until the block store is complete and
//! durable; [`StorageNode::open`] refuses a directory that has it, and a second reindex starts over (the sources are intact).
//! The chainstate replay after that is the ordinary reconciliation of `open`, which is itself crash-safe.

use super::blockfile::{block_file_name, block_file_numbers, BlockFile};
use super::blockstore::{legacy_index_present, structurally_valid, BlockStore};
use super::chainselect::{chain_from_found, Found};
use super::chainstate_store::{ChainstateStore, StoreError};
use super::fault::Faults;
use super::node::{NodeError, StorageNode, REINDEX_MARKER};
use crate::consensus::block::{Block, ParserFlavor};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Why a reindex did not finish.
#[derive(Debug)]
pub enum ReindexError {
    Node(NodeError),
    Io(std::io::Error),
    /// No chain from the canonical genesis block was found in the sources.
    NoChain,
    Refused(String),
}

impl core::fmt::Display for ReindexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Node(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::NoChain => f.write_str(
                "no chain from the canonical genesis block was found in the block files",
            ),
            Self::Refused(m) => write!(f, "refused: {m}"),
        }
    }
}
impl core::error::Error for ReindexError {}
impl From<std::io::Error> for ReindexError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<NodeError> for ReindexError {
    fn from(e: NodeError) -> Self {
        Self::Node(e)
    }
}
impl From<StoreError> for ReindexError {
    fn from(e: StoreError) -> Self {
        Self::Node(NodeError::Store(e))
    }
}
impl From<super::fault::Injected> for ReindexError {
    fn from(e: super::fault::Injected) -> Self {
        Self::Node(e.into())
    }
}

/// What a reindex found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReindexReport {
    pub files_scanned: usize,
    /// Records that were distinct, complete and structurally valid.
    pub found: usize,
    pub chain_len: usize,
    /// `found - chain_len`: orphans and blocks that do not link by increasing timestamps.
    pub dropped: usize,
}

fn remove_if_exists(p: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn fsync_dir(p: &Path) -> std::io::Result<()> {
    // Windows cannot open a directory with `File::open` (ERROR_ACCESS_DENIED, os error 5) and has no directory fsync.
    #[cfg(windows)]
    {
        let _ = p;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(p)?.sync_all()
    }
}

/// Delete the files this store writes in `blocks_dir` (blk, rev, index log); anything else stays.
fn wipe_own_output(blocks_dir: &Path) -> std::io::Result<()> {
    if !blocks_dir.exists() {
        return Ok(());
    }
    for e in std::fs::read_dir(blocks_dir)? {
        let e = e?;
        let n = e.file_name();
        let n = n.to_string_lossy();
        let ours = n == "rust-index.log"
            || (n.starts_with("rev") && n.ends_with(".dat"))
            || (n.starts_with("blk") && n.ends_with(".dat"));
        if ours && e.file_type()?.is_file() {
            std::fs::remove_file(e.path())?;
        }
    }
    fsync_dir(blocks_dir)
}

/// Reindex `datadir` from `sources` (directories of `blkNNNNN.dat` files, read only), or from its own `blocks/` when `sources`
/// is empty. Fault points: `reindex_after_marker`, `reindex_after_move`, `reindex_after_wipe`, `reindex_after_scan`,
/// `reindex_after_blocks`, and those of the block store while the chain is written.
///
/// # Errors
/// [`ReindexError`].
pub fn reindex(
    datadir: &Path,
    sources: &[PathBuf],
    max_file_size: usize,
    genesis: [u8; 32],
    faults: &Faults,
) -> Result<(StorageNode, ReindexReport), ReindexError> {
    let blocks_dir = datadir.join("blocks");
    let marker = datadir.join(REINDEX_MARKER);
    let in_place = sources.is_empty();
    if legacy_index_present(&blocks_dir) {
        return Err(ReindexError::Refused(
            "the data directory holds a legacy LevelDB block index".into(),
        ));
    }
    if ChainstateStore::holds_legacy_database(&datadir.join("chainstate")) {
        return Err(ReindexError::Refused(
            "the data directory holds a legacy LevelDB chainstate".into(),
        ));
    }
    std::fs::create_dir_all(&blocks_dir)?; // only now: a refused directory is left exactly as it was
    let ours = marker.exists() || blocks_dir.join("rust-index.log").exists();
    if !in_place && !ours && !block_file_numbers(&blocks_dir)?.is_empty() {
        return Err(ReindexError::Refused(
            "the target blocks/ directory holds block files that are not this node's".into(),
        ));
    }
    let source_dirs: Vec<PathBuf> = if in_place {
        vec![datadir.join("reindex-source")]
    } else {
        sources.to_vec()
    };
    for s in &source_dirs {
        if legacy_index_present(&blocks_dir) || s == &blocks_dir {
            return Err(ReindexError::Refused(
                "a source must not be the target blocks/ directory".into(),
            ));
        }
    }

    // 1. marker, then (in place) move the block files aside, then wipe our own output
    {
        let f = std::fs::File::create(&marker)?;
        f.sync_all()?;
        fsync_dir(datadir)?;
    }
    faults.hit("reindex_after_marker")?;
    if in_place {
        let src = &source_dirs[0];
        let moved = src.join(".moved");
        std::fs::create_dir_all(src)?;
        if !moved.exists() {
            for n in block_file_numbers(&blocks_dir)? {
                let name = block_file_name(n);
                std::fs::rename(blocks_dir.join(&name), src.join(&name))?;
            }
            std::fs::write(&moved, b"originals moved")?;
            fsync_dir(src)?;
        }
    }
    faults.hit("reindex_after_move")?;
    wipe_own_output(&blocks_dir)?;
    ChainstateStore::discard(&datadir.join("chainstate"))?;
    faults.hit("reindex_after_wipe")?;

    // 2. pass 1: find every block, remember where it is and how it links
    let mut report = ReindexReport::default();
    let mut found: Vec<Found> = Vec::new();
    let mut place: Vec<(usize, u32, usize)> = Vec::new(); // (source dir, file number, record index)
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (di, dir) in source_dirs.iter().enumerate() {
        for n in block_file_numbers(dir)? {
            report.files_scanned = report.files_scanned.saturating_add(1);
            let file = BlockFile::open(&dir.join(block_file_name(n)))?;
            for ri in 0..file.records().len() {
                let Some(raw) = file.payload(ri) else {
                    continue;
                };
                let Ok((block, used)) = Block::parse(raw, 0, ParserFlavor::Storage) else {
                    continue;
                };
                if used != raw.len() {
                    continue;
                }
                let hash = block.hash();
                if seen.contains(&hash) {
                    continue;
                }
                if hash != genesis && !structurally_valid(&block) {
                    continue;
                }
                seen.insert(hash);
                found.push(Found {
                    hash,
                    prev: block.header.prev_block_hash,
                    timestamp: block.header.timestamp,
                    bits: block.header.bits,
                });
                place.push((di, n, ri));
            }
        }
    }
    faults.hit("reindex_after_scan")?;
    report.found = found.len();
    let chain = chain_from_found(&genesis, &found);
    if chain.is_empty() {
        return Err(ReindexError::NoChain);
    }
    report.chain_len = chain.len();
    report.dropped = found.len().saturating_sub(chain.len());
    let index_of: std::collections::BTreeMap<[u8; 32], usize> =
        found.iter().enumerate().map(|(i, f)| (f.hash, i)).collect();

    // 3. pass 2: write the chain in order into fresh files
    let (mut store, _) = BlockStore::open(&blocks_dir, max_file_size)?;
    let mut cached: Option<((usize, u32), BlockFile)> = None;
    for (height, hash) in chain.iter().enumerate() {
        let Some(&fi) = index_of.get(hash) else {
            return Err(ReindexError::Refused(
                "internal: chain block not found".into(),
            ));
        };
        let Some(&(di, n, ri)) = place.get(fi) else {
            return Err(ReindexError::Refused(
                "internal: no place for a found block".into(),
            ));
        };
        if cached.as_ref().map(|c| c.0) != Some((di, n)) {
            let path = source_dirs[di].join(block_file_name(n));
            cached = Some(((di, n), BlockFile::open(&path)?));
        }
        let Some(raw) = cached.as_ref().and_then(|c| c.1.payload(ri)) else {
            return Err(ReindexError::Refused("internal: record vanished".into()));
        };
        let (block, _) = Block::parse(raw, 0, ParserFlavor::Storage).map_err(|e| {
            ReindexError::Refused(format!(
                "a block that parsed before does not parse now: {e}"
            ))
        })?;
        if !crate::consensus::guard::witness_committed(&block, u64::try_from(height).unwrap_or(u64::MAX)) {
            return Err(ReindexError::Refused(format!(
                "the block at height {height} has a missing or wrong witness commitment"
            )));
        }
        store.write_block(
            &block,
            raw,
            u64::try_from(height).unwrap_or(u64::MAX),
            faults,
        )?;
    }
    drop(store);
    faults.hit("reindex_after_blocks")?;
    remove_if_exists(&marker)?;
    fsync_dir(datadir)?;

    // 4. the chainstate is replayed by the ordinary open (forward reconciliation); then the moved copy can go
    let (mut node, _open) = StorageNode::open(datadir, max_file_size, genesis)?;
    node.checkpoint(&Faults::none())?;
    if node.active().len() != chain.len() {
        return Err(ReindexError::Refused(
            "the chain after the reindex is shorter than the chain found (an unreadable block)"
                .into(),
        ));
    }
    if in_place {
        let _ = std::fs::remove_dir_all(&source_dirs[0]);
    }
    Ok((node, report))
}
