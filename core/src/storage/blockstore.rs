// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! * `blocks/revNNNNN.dat`: `magic | size | undo payload | sha256d(block hash | payload)` (see `undo.rs`), the pair of the
//!   block's own `blk` number.
//! *  `blocks/rust-index.log`: the block index in the node's own format: `"TCI1"` then frames `len u32 | payload |
//!   sha256d(payload)`; later frames override earlier ones for the same hash; a torn or damaged tail is cut at open.
//!
//! Write order for a block: bytes appended, `sync_data`, THEN the index frame, so an index entry never points at bytes that are
//! not durable.

use super::blockfile::{
    block_file_name, block_file_numbers, scan_records, undo_file_name, MAGIC, MAX_BLOCKFILE_SIZE,
    RECORD_HEADER_SIZE,
};
use super::chainstate_store::StoreError;
use super::codec::{get_varint, put_varint, CodecError};
use super::fault::Faults;
use super::metrics;
use super::undo::{checksum, read_undo_record, UndoRecordError};
use crate::consensus::block::{Block, ParserFlavor};
use crate::consensus::hash::sha256d;
use crate::consensus::merkle::merkle_root;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn fsync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    // Windows cannot open a directory with `File::open` (ERROR_ACCESS_DENIED, os error 5) and has no directory fsync.
    #[cfg(windows)]
    {
        let _ = dir;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        File::open(dir)?.sync_all()
    }
}

pub const STATUS_HAVE_DATA: u32 = 1;
pub const STATUS_HAVE_UNDO: u32 = 2;
pub const STATUS_FAILED: u32 = 4;
pub const STATUS_DISCONNECTED: u32 = 8;
/// Own bit: the block was stored as part of a side branch and has NOT been validated against the chain state of its branch yet.
/// Load-time chain selection ignores such blocks; the live activation clears the bit (durably) right after a block passed
/// validation and before it is connected.
pub const STATUS_UNVERIFIED: u32 = 16;

const INDEX_MAGIC: [u8; 4] = *b"TCI1";
const INDEX_NAME: &str = "rust-index.log";
const KIND_PUT: u8 = 1;
const KIND_REMOVE: u8 = 2;

/// What the index knows about one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub hash: [u8; 32],
    pub height: u64,
    pub status: u32,
    pub n_tx: u64,
    pub file: u32,
    /// Offset of the block bytes (after the 8-byte record header).
    pub data_pos: u64,
    pub data_len: u64,
    /// Offset of the undo payload in `rev<file>.dat`, with its length.
    pub undo: Option<(u64, u64)>,
    pub header: [u8; 80],
}

impl IndexEntry {
    #[must_use]
    pub fn have_data(&self) -> bool {
        self.status & STATUS_HAVE_DATA != 0
    }
    #[must_use]
    pub fn have_undo(&self) -> bool {
        self.status & STATUS_HAVE_UNDO != 0 && self.undo.is_some()
    }
    /// Previous block hash in display order (the header holds it reversed).
    #[must_use]
    pub fn prev_hash(&self) -> [u8; 32] {
        let mut h = [0_u8; 32];
        for (d, s) in h.iter_mut().zip(self.header.iter().skip(4).take(32).rev()) {
            *d = *s;
        }
        h
    }
    #[must_use]
    pub fn timestamp(&self) -> u32 {
        le32(&self.header, 68)
    }
    #[must_use]
    pub fn bits(&self) -> u32 {
        le32(&self.header, 72)
    }
    /// The complete index frame (`len | payload | sha256d(payload)`) that records this entry. Public so that tests and tools
    /// can build index files, including deliberately wrong ones.
    #[must_use]
    pub fn index_frame(&self) -> Vec<u8> {
        frame(&self.encode())
    }

    fn encode(&self) -> Vec<u8> {
        let mut p = vec![KIND_PUT];
        p.extend_from_slice(&self.hash);
        put_varint(&mut p, self.height);
        put_varint(&mut p, u64::from(self.status));
        put_varint(&mut p, self.n_tx);
        put_varint(&mut p, u64::from(self.file));
        put_varint(&mut p, self.data_pos);
        put_varint(&mut p, self.data_len);
        match self.undo {
            None => put_varint(&mut p, 0),
            Some((pos, len)) => {
                put_varint(&mut p, pos.saturating_add(1));
                put_varint(&mut p, len);
            }
        }
        p.extend_from_slice(&self.header);
        p
    }
    fn decode(p: &[u8]) -> Result<Self, CodecError> {
        let hash: [u8; 32] = p
            .get(1..33)
            .and_then(|s| s.try_into().ok())
            .ok_or(CodecError::Truncated)?;
        let (height, at) = get_varint(p, 33)?;
        let (status, at) = get_varint(p, at)?;
        let (n_tx, at) = get_varint(p, at)?;
        let (file, at) = get_varint(p, at)?;
        let (data_pos, at) = get_varint(p, at)?;
        let (data_len, at) = get_varint(p, at)?;
        let (undo_pos1, mut at) = get_varint(p, at)?;
        let undo = if undo_pos1 == 0 {
            None
        } else {
            let (len, next) = get_varint(p, at)?;
            at = next;
            Some((undo_pos1.saturating_sub(1), len))
        };
        let header: [u8; 80] = p
            .get(at..at.saturating_add(80))
            .and_then(|s| s.try_into().ok())
            .ok_or(CodecError::Truncated)?;
        if at.saturating_add(80) != p.len() {
            return Err(CodecError::TrailingBytes);
        }
        Ok(Self {
            hash,
            height,
            status: u32::try_from(status).map_err(|_| CodecError::BadLength)?,
            n_tx,
            file: u32::try_from(file).map_err(|_| CodecError::BadLength)?,
            data_pos,
            data_len,
            undo,
            header,
        })
    }
}

#[must_use]
pub fn legacy_index_present(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir.join("index")) else {
        return false;
    };
    rd.filter_map(Result::ok).any(|e| {
        let n = e.file_name();
        let n = n.to_string_lossy();
        n == "CURRENT" || n.starts_with("MANIFEST-") || n.ends_with(".ldb")
    })
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes)
}

#[must_use]
pub fn structurally_valid(block: &Block) -> bool {
    if !block.header.meets_own_target() {
        return false;
    }
    let txids: Vec<[u8; 32]> = block.transactions.iter().map(|t| t.txid()).collect();
    if merkle_root(&txids) != block.header.merkle_root {
        return false;
    }
    block.transactions.first().is_some_and(|t| t.is_coinbase())
}

/// What opening found and repaired.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenReport {
    pub entries: usize,
    /// Complete blocks found after the last indexed one and indexed now.
    pub adopted: usize,
    /// Bytes cut from the end of the last blk file (incomplete or unusable tail).
    pub blk_bytes_cut: u64,
    /// Bytes cut from rev files (undo written but not indexed).
    pub rev_bytes_cut: u64,
    /// Bytes cut from the end of the index log.
    pub index_bytes_cut: u64,
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len().saturating_add(36));
    f.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    f.extend_from_slice(payload);
    f.extend_from_slice(&sha256d(payload));
    f
}

/// The block store.
pub struct BlockStore {
    dir: PathBuf,
    max_file_size: usize,
    entries: BTreeMap<[u8; 32], IndexEntry>,
    blk_used: BTreeMap<u32, u64>,
    rev_used: BTreeMap<u32, u64>,
    last_file: u32,
    index: File,
    index_len: u64,
    /// Deferred durability (bulk mode, see [`Self::set_deferred`]): index frames wait in `pending_index`, block and undo bytes
    /// are written through the cached handles and none of it is synced until [`Self::barrier`].
    deferred: bool,
    blk_handle: Option<(u32, File)>,
    rev_handle: Option<(u32, File)>,
    pending_index: Vec<u8>,
}

impl BlockStore {
    /// Open `dir` (`<datadir>/blocks`), creating it; recover as described in the module text.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn open(dir: &Path, max_file_size: usize) -> Result<(Self, OpenReport), StoreError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(INDEX_NAME);
        let mut report = OpenReport::default();
        // A directory this store did not create is never adopted: block files without our index are not ours to cut, and a
        // legacy LevelDB index is not ours to touch. Checked BEFORE anything is created.
        let ours = std::fs::metadata(&path).is_ok_and(|m| m.len() >= 4);
        if !ours {
            if legacy_index_present(dir) {
                return Err(StoreError::LegacyDatabase);
            }
            if !block_file_numbers(dir)?.is_empty() {
                return Err(StoreError::NeedsReindex(
                    "block files exist without a block index of this node".into(),
                ));
            }
        }
        let mut index = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let mut data = Vec::new();
        index.read_to_end(&mut data)?;
        if data.is_empty() || (data.len() < 4 && INDEX_MAGIC.starts_with(&data)) {
            index.set_len(0)?;
            index.seek(SeekFrom::Start(0))?;
            index.write_all(&INDEX_MAGIC)?;
            index.sync_all()?;
            fsync_dir(dir)?;
            data = INDEX_MAGIC.to_vec();
        } else if data.get(..4) != Some(&INDEX_MAGIC) {
            return Err(StoreError::Corrupt("block index header".into()));
        }
        let mut entries: BTreeMap<[u8; 32], IndexEntry> = BTreeMap::new();
        let mut pos = 4_usize;
        let mut valid_end = 4_usize;
        while let Some(lb) = data.get(pos..pos.saturating_add(4)) {
            let len = lb
                .try_into()
                .map(u32::from_le_bytes)
                .ok()
                .and_then(|l| usize::try_from(l).ok())
                .unwrap_or(usize::MAX);
            if len > (1 << 24) {
                break;
            }
            let ps = pos.saturating_add(4);
            let pe = ps.saturating_add(len);
            let (Some(payload), Some(sum)) =
                (data.get(ps..pe), data.get(pe..pe.saturating_add(32)))
            else {
                break;
            };
            if sum != sha256d(payload) {
                break;
            }
            match payload.first() {
                Some(&KIND_PUT) => match IndexEntry::decode(payload) {
                    Ok(e) => {
                        entries.insert(e.hash, e);
                    }
                    Err(_) => break,
                },
                Some(&KIND_REMOVE) => {
                    let Some(h) = payload
                        .get(1..33)
                        .and_then(|s| <[u8; 32]>::try_from(s).ok())
                    else {
                        break;
                    };
                    entries.remove(&h);
                }
                _ => break,
            }
            pos = pe.saturating_add(32);
            valid_end = pos;
        }
        let file_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let valid_end_u = u64::try_from(valid_end).unwrap_or(u64::MAX);
        if valid_end_u < file_len {
            report.index_bytes_cut = file_len.saturating_sub(valid_end_u);
            index.set_len(valid_end_u)?;
            index.sync_all()?;
        }
        let mut blk_used: BTreeMap<u32, u64> = BTreeMap::new();
        let mut rev_used: BTreeMap<u32, u64> = BTreeMap::new();
        let mut last_file = 0_u32;
        for e in entries.values() {
            if e.have_data() {
                let end = e.data_pos.saturating_add(e.data_len);
                let u = blk_used.entry(e.file).or_insert(0);
                *u = (*u).max(end);
                last_file = last_file.max(e.file);
            }
            if let Some((p, l)) = e.undo {
                let end = p.saturating_add(l).saturating_add(32);
                let u = rev_used.entry(e.file).or_insert(0);
                *u = (*u).max(end);
            }
        }
        let mut store = Self {
            dir: dir.to_path_buf(),
            max_file_size,
            entries,
            blk_used,
            rev_used,
            last_file,
            index,
            index_len: valid_end_u,
            deferred: false,
            blk_handle: None,
            rev_handle: None,
            pending_index: Vec::new(),
        };
        report.entries = store.entries.len();
        store.recover_tail(&mut report)?;
        store.cut_rev_tails(&mut report)?;
        report.entries = store.entries.len();
        Ok((store, report))
    }

    /// Bulk mode on or off (initial block download). While it is on, `write_block` / `write_undo` do NOT sync and index frames
    /// are held back; [`Self::barrier`] makes a whole batch durable in the safe order (block and undo bytes, THEN the index
    /// frames that point to them). Turning it off runs a barrier first. A crash between two barriers leaves the same states the
    /// per-block write order can leave (bytes after the last indexed block, adopted or cut at open), only more blocks of them.
    ///
    /// # Errors
    /// [`StoreError`] from the barrier.
    pub fn set_deferred(&mut self, on: bool) -> Result<(), StoreError> {
        if self.deferred && !on {
            self.barrier()?;
            self.blk_handle = None;
            self.rev_handle = None;
        }
        self.deferred = on;
        Ok(())
    }

    #[must_use]
    pub fn is_deferred(&self) -> bool {
        self.deferred
    }

    /// Make everything written so far durable: the current block file, the current undo file, then the index frames.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn barrier(&mut self) -> Result<(), StoreError> {
        if let Some((_, f)) = self.blk_handle.as_ref() {
            metrics::sync_data(f)?;
        }
        if let Some((_, f)) = self.rev_handle.as_ref() {
            metrics::sync_data(f)?;
        }
        if !self.pending_index.is_empty() {
            let start = self
                .index_len
                .saturating_sub(u64::try_from(self.pending_index.len()).unwrap_or(u64::MAX));
            self.index.seek(SeekFrom::Start(start))?;
            self.index.write_all(&self.pending_index)?;
            metrics::sync_data(&self.index)?;
            self.pending_index.clear();
        }
        Ok(())
    }

    /// Bulk mode: append `rec` at `pos` of block file (or undo file when `rev`) number `n` through the cached handle. A handle
    /// that is left behind (the file rolled over) is synced at once, so a barrier only has the current files to sync.
    fn append_deferred(
        &mut self,
        rev: bool,
        n: u32,
        pos: u64,
        rec: &[u8],
    ) -> Result<(), StoreError> {
        let path = self.dir.join(if rev {
            undo_file_name(n)
        } else {
            block_file_name(n)
        });
        let slot = if rev {
            &mut self.rev_handle
        } else {
            &mut self.blk_handle
        };
        let same = matches!(&*slot, Some((hn, _)) if *hn == n);
        if !same {
            if let Some((_, old)) = slot.take() {
                metrics::sync_data(&old)?;
            }
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)?;
            *slot = Some((n, f));
        }
        if let Some((_, f)) = slot.as_mut() {
            f.seek(SeekFrom::Start(pos))?;
            f.write_all(rec)?;
        }
        Ok(())
    }

    fn append_index(
        &mut self,
        payload: &[u8],
        faults: &Faults,
        label: &str,
    ) -> Result<(), StoreError> {
        let bytes = frame(payload);
        if self.deferred {
            // bulk mode: the frame is only remembered; `barrier` writes and syncs all of them after the block and undo bytes
            // they point to are durable (so the index on disk is never ahead of the data on disk)
            self.pending_index.extend_from_slice(&bytes);
            self.index_len = self
                .index_len
                .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            return Ok(());
        }
        self.index.seek(SeekFrom::Start(self.index_len))?;
        let (a, b) = bytes.split_at(bytes.len() / 2);
        self.index.write_all(a)?;
        faults.hit(&format!("{label}_index_mid_write"))?;
        self.index.write_all(b)?;
        faults.hit(&format!("{label}_index_after_write"))?;
        metrics::sync_data(&self.index)?;
        self.index_len = self
            .index_len
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn recover_tail(&mut self, report: &mut OpenReport) -> Result<(), StoreError> {
        let n = self.last_file;
        let path = self.dir.join(block_file_name(n));
        if !path.exists() {
            return Ok(());
        }
        let data = std::fs::read(&path)?;
        let used = self.blk_used.get(&n).copied().unwrap_or(0);
        let start = usize::try_from(used).unwrap_or(usize::MAX);
        let mut end_of_good = used;
        for r in scan_records(&data, start, self.max_file_size) {
            let Some(raw) = data.get(r.payload_pos..r.end()) else {
                break;
            };
            let Ok((block, used_bytes)) = Block::parse(raw, 0, ParserFlavor::Storage) else {
                break;
            };
            if used_bytes != raw.len() {
                break;
            }
            let hash = block.hash();
            if self.entries.contains_key(&hash) {
                end_of_good = u64::try_from(r.end()).unwrap_or(u64::MAX);
                continue;
            }
            let Some(parent) = self.entries.get(&block.header.prev_block_hash) else {
                break;
            };
            if !parent.have_data() || !structurally_valid(&block) {
                break;
            }
            let entry = IndexEntry {
                hash,
                height: parent.height.saturating_add(1),
                status: STATUS_HAVE_DATA,
                n_tx: u64::try_from(block.transactions.len()).unwrap_or(u64::MAX),
                file: n,
                data_pos: u64::try_from(r.payload_pos).unwrap_or(u64::MAX),
                data_len: u64::try_from(r.len).unwrap_or(u64::MAX),
                undo: None,
                header: block.header.serialize(),
            };
            self.append_index(&entry.encode(), &Faults::none(), "adopt")?;
            end_of_good = entry.data_pos.saturating_add(entry.data_len);
            self.entries.insert(hash, entry);
            report.adopted = report.adopted.saturating_add(1);
        }
        let file_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if end_of_good < file_len {
            report.blk_bytes_cut = file_len.saturating_sub(end_of_good);
            let f = OpenOptions::new().write(true).open(&path)?;
            f.set_len(end_of_good)?;
            f.sync_all()?;
        }
        self.blk_used.insert(n, end_of_good);
        Ok(())
    }

    fn cut_rev_tails(&mut self, report: &mut OpenReport) -> Result<(), StoreError> {
        for (n, used) in self.rev_used.clone() {
            let path = self.dir.join(undo_file_name(n));
            if let Ok(md) = std::fs::metadata(&path) {
                if md.len() > used {
                    report.rev_bytes_cut = report
                        .rev_bytes_cut
                        .saturating_add(md.len().saturating_sub(used));
                    let f = OpenOptions::new().write(true).open(&path)?;
                    f.set_len(used)?;
                    f.sync_all()?;
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn get(&self, hash: &[u8; 32]) -> Option<&IndexEntry> {
        self.entries.get(hash)
    }

    pub fn entries(&self) -> impl Iterator<Item = &IndexEntry> {
        self.entries.values()
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Append `block` (its exact serialization `raw`) and index it; idempotent for a block that is already stored (a stored
    /// block that was disconnected becomes connectable again). Fault points: `block_before_write`, `block_mid_write`,
    /// `block_after_write`, `block_after_sync`, `put_index_mid_write`, `put_index_after_write`.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn write_block(
        &mut self,
        block: &Block,
        raw: &[u8],
        height: u64,
        faults: &Faults,
    ) -> Result<IndexEntry, StoreError> {
        self.write_block_with(block, raw, height, 0, faults)
    }

    /// [`Self::write_block`] for a block of a side branch: a NEW entry is created with [`STATUS_UNVERIFIED`] set (in the same
    /// index frame as the block, so no crash window leaves it usable). A block that is already stored is left as it is.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn write_side_block(
        &mut self,
        block: &Block,
        raw: &[u8],
        height: u64,
        faults: &Faults,
    ) -> Result<IndexEntry, StoreError> {
        if let Some(e) = self.entries.get(&block.hash()) {
            if e.have_data() {
                return Ok(e.clone());
            }
        }
        self.write_block_with(block, raw, height, STATUS_UNVERIFIED, faults)
    }

    fn write_block_with(
        &mut self,
        block: &Block,
        raw: &[u8],
        height: u64,
        extra_status: u32,
        faults: &Faults,
    ) -> Result<IndexEntry, StoreError> {
        let hash = block.hash();
        if let Some(e) = self.entries.get(&hash).cloned() {
            if e.have_data() {
                if e.status & STATUS_DISCONNECTED != 0 {
                    let mut e2 = e;
                    e2.status &= !STATUS_DISCONNECTED;
                    self.put_entry(e2.clone(), faults)?;
                    return Ok(e2);
                }
                return Ok(e);
            }
        }
        let add = raw.len().saturating_add(RECORD_HEADER_SIZE);
        if add > self.max_file_size {
            return Err(StoreError::Corrupt(format!(
                "a block of {} bytes does not fit a {}-byte file",
                raw.len(),
                self.max_file_size
            )));
        }
        let mut n = self.last_file;
        let mut size = self.blk_used.get(&n).copied().unwrap_or(0);
        if size > 0
            && size.saturating_add(u64::try_from(add).unwrap_or(u64::MAX))
                > u64::try_from(self.max_file_size).unwrap_or(u64::MAX)
        {
            n = n.saturating_add(1);
            size = 0;
        }
        let mut rec = MAGIC.to_vec();
        rec.extend_from_slice(&u32::try_from(raw.len()).unwrap_or(u32::MAX).to_le_bytes());
        rec.extend_from_slice(raw);
        if self.deferred {
            self.append_deferred(false, n, size, &rec)?;
        } else {
            let path = self.dir.join(block_file_name(n));
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)?;
            faults.hit("block_before_write")?;
            f.seek(SeekFrom::Start(size))?;
            let (a, b) = rec.split_at(rec.len() / 2);
            f.write_all(a)?;
            faults.hit("block_mid_write")?;
            f.write_all(b)?;
            faults.hit("block_after_write")?;
            metrics::sync_data(&f)?;
            faults.hit("block_after_sync")?;
        }
        let entry = IndexEntry {
            hash,
            height,
            status: self.entries.get(&hash).map_or(0, |e| e.status)
                | STATUS_HAVE_DATA
                | extra_status,
            n_tx: u64::try_from(block.transactions.len()).unwrap_or(u64::MAX),
            file: n,
            data_pos: size.saturating_add(u64::try_from(RECORD_HEADER_SIZE).unwrap_or(8)),
            data_len: u64::try_from(raw.len()).unwrap_or(u64::MAX),
            undo: None,
            header: block.header.serialize(),
        };
        self.put_entry(entry.clone(), faults)?;
        self.blk_used
            .insert(n, entry.data_pos.saturating_add(entry.data_len));
        self.last_file = n;
        Ok(entry)
    }

    fn put_entry(&mut self, e: IndexEntry, faults: &Faults) -> Result<(), StoreError> {
        self.append_index(&e.encode(), faults, "put")?;
        self.entries.insert(e.hash, e);
        Ok(())
    }

    /// Durably remember that `hash` was (or no longer is) rolled back.
    ///
    /// # Errors
    /// [`StoreError`]; `Corrupt` for an unknown block.
    pub fn set_disconnected(
        &mut self,
        hash: &[u8; 32],
        disconnected: bool,
        faults: &Faults,
    ) -> Result<(), StoreError> {
        if disconnected {
            self.update_status(hash, STATUS_DISCONNECTED, 0, faults)
        } else {
            self.update_status(hash, 0, STATUS_DISCONNECTED, faults)
        }
    }

    /// Durably set the status bits `set` and clear the bits `clear` of `hash`; no frame is written when nothing changes.
    /// Fault points: `put_index_mid_write`, `put_index_after_write`.
    ///
    /// # Errors
    /// [`StoreError`]; `Corrupt` for an unknown block.
    pub fn update_status(
        &mut self,
        hash: &[u8; 32],
        set: u32,
        clear: u32,
        faults: &Faults,
    ) -> Result<(), StoreError> {
        let mut e = self
            .entries
            .get(hash)
            .cloned()
            .ok_or_else(|| StoreError::Corrupt("block is not in the block index".into()))?;
        let new = (e.status | set) & !clear;
        if new == e.status {
            return Ok(());
        }
        e.status = new;
        self.put_entry(e, faults)
    }

    /// Forget a block (its bytes stay in the file).
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn remove_entry(&mut self, hash: &[u8; 32], faults: &Faults) -> Result<(), StoreError> {
        let mut p = vec![KIND_REMOVE];
        p.extend_from_slice(hash);
        self.append_index(&p, faults, "remove")?;
        self.entries.remove(hash);
        Ok(())
    }

    /// Append the undo record of block `hash` (the block must be indexed). Fault points: `undo_before_write`,
    /// `undo_mid_write`, `undo_after_write`, `undo_after_sync`, `put_index_*`.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn write_undo(
        &mut self,
        hash: &[u8; 32],
        payload: &[u8],
        faults: &Faults,
    ) -> Result<(), StoreError> {
        let mut e =
            self.entries.get(hash).cloned().ok_or_else(|| {
                StoreError::Corrupt("undo for a block that is not indexed".into())
            })?;
        let n = e.file;
        let pos = self.rev_used.get(&n).copied().unwrap_or(0);
        let mut rec = MAGIC.to_vec();
        rec.extend_from_slice(
            &u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        rec.extend_from_slice(payload);
        rec.extend_from_slice(&checksum(hash, payload));
        if self.deferred {
            self.append_deferred(true, n, pos, &rec)?;
        } else {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(self.dir.join(undo_file_name(n)))?;
            faults.hit("undo_before_write")?;
            f.seek(SeekFrom::Start(pos))?;
            let (a, b) = rec.split_at(rec.len() / 2);
            f.write_all(a)?;
            faults.hit("undo_mid_write")?;
            f.write_all(b)?;
            faults.hit("undo_after_write")?;
            metrics::sync_data(&f)?;
            faults.hit("undo_after_sync")?;
        }
        e.status |= STATUS_HAVE_UNDO;
        e.undo = Some((
            pos.saturating_add(u64::try_from(RECORD_HEADER_SIZE).unwrap_or(8)),
            u64::try_from(payload.len()).unwrap_or(u64::MAX),
        ));
        let end = pos.saturating_add(u64::try_from(rec.len()).unwrap_or(u64::MAX));
        self.put_entry(e, faults)?;
        self.rev_used.insert(n, end);
        Ok(())
    }

    /// The raw bytes of a stored block.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] when the record is missing, cut short or has no header.
    pub fn read_raw_block(&self, e: &IndexEntry) -> Result<Vec<u8>, StoreError> {
        if !e.have_data() {
            return Err(StoreError::Corrupt("block has no data on disk".into()));
        }
        let path = self.dir.join(block_file_name(e.file));
        let mut f = File::open(&path)?;
        let hdr = e
            .data_pos
            .saturating_sub(u64::try_from(RECORD_HEADER_SIZE).unwrap_or(8));
        f.seek(SeekFrom::Start(hdr))?;
        let mut head = [0_u8; RECORD_HEADER_SIZE];
        f.read_exact(&mut head)
            .map_err(|_| StoreError::Corrupt("no record header".into()))?;
        let (m, s) = head.split_at(4);
        if m != MAGIC {
            return Err(StoreError::Corrupt("no record header".into()));
        }
        let size = u64::from(le32(s, 0));
        if size != e.data_len || usize::try_from(size).unwrap_or(usize::MAX) > MAX_BLOCKFILE_SIZE {
            return Err(StoreError::Corrupt(
                "record size differs from the index".into(),
            ));
        }
        let mut raw = vec![0_u8; usize::try_from(size).unwrap_or(0)];
        f.read_exact(&mut raw)
            .map_err(|_| StoreError::Corrupt("record is cut short".into()))?;
        Ok(raw)
    }

    /// A stored block, parsed, checked against its index entry.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] (unknown block, unreadable, does not parse, hash differs).
    pub fn read_block(&self, hash: &[u8; 32]) -> Result<Block, StoreError> {
        let e = self
            .entries
            .get(hash)
            .ok_or_else(|| StoreError::Corrupt("block is not in the block index".into()))?;
        let raw = self.read_raw_block(e)?;
        let (block, used) = Block::parse(&raw, 0, ParserFlavor::Storage)
            .map_err(|er| StoreError::Corrupt(format!("block does not parse: {}", er.message())))?;
        if used != raw.len() || block.hash() != *hash {
            return Err(StoreError::Corrupt(
                "block does not match its index entry".into(),
            ));
        }
        Ok(block)
    }

    /// The undo payload of a block, `None` when it has none.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] when the record is damaged.
    pub fn read_undo(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(e) = self.entries.get(hash) else {
            return Ok(None);
        };
        let Some((pos, len)) = e.undo.filter(|_| e.have_undo()) else {
            return Ok(None);
        };
        // Read only this record (header, payload, checksum), not the whole undo file: `verifychain` and the
        // chain load call this once per block, and reading the file each time made them quadratic.
        let start =
            pos.saturating_sub(u64::try_from(RECORD_HEADER_SIZE).unwrap_or(8));
        let mut f = File::open(self.dir.join(undo_file_name(e.file)))?;
        f.seek(SeekFrom::Start(start))?;
        let mut head = [0_u8; RECORD_HEADER_SIZE];
        f.read_exact(&mut head)
            .map_err(|_| StoreError::Corrupt("no undo record header".into()))?;
        if head.get(..4) != Some(&MAGIC[..]) {
            return Err(StoreError::Corrupt("no undo record header".into()));
        }
        let size = usize::try_from(le32(&head, 4))
            .map_err(|_| StoreError::Corrupt("absurd undo size".into()))?;
        if size > MAX_BLOCKFILE_SIZE {
            return Err(StoreError::Corrupt("absurd undo size".into()));
        }
        let mut rest = vec![0_u8; size.saturating_add(32)];
        f.read_exact(&mut rest)
            .map_err(|_| StoreError::Corrupt("undo record is cut short".into()))?;
        let mut buf = Vec::with_capacity(RECORD_HEADER_SIZE.saturating_add(rest.len()));
        buf.extend_from_slice(&head);
        buf.extend_from_slice(&rest);
        let payload = read_undo_record(&buf, 0, hash, MAX_BLOCKFILE_SIZE).map_err(|er| {
            StoreError::Corrupt(match er {
                UndoRecordError::NoHeader => "no undo record header".into(),
                UndoRecordError::AbsurdSize => "absurd undo size".into(),
                UndoRecordError::CutShort => "undo record is cut short".into(),
                UndoRecordError::BadChecksum => "undo record fails its checksum".into(),
            })
        })?;
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) != len {
            return Err(StoreError::Corrupt(
                "undo length differs from the index".into(),
            ));
        }
        Ok(Some(payload.to_vec()))
    }
}
