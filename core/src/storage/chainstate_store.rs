// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Files in `<datadir>/chainstate/`:
//! * `rust-chainstate.snapshot`: `"TCS1" | seq u64 LE | tip (u8 flag, [height u64 LE, hash 32]) | varint n | n x (outpoint,
//!   len-prefixed coin) | sha256d(everything before)`. Written to `.tmp`, fsynced, renamed, the directory fsynced.
//! * `rust-chainstate.journal`: `"TCJ1" | base_seq u64 LE`, then frames `len u32 LE | payload | sha256d(payload)`; a payload is
//!   `seq u64 | tip | varint n_removed | outpoints | varint n_set | (outpoint, len-prefixed coin)` = one block connected or
//!   disconnected as a NET delta. One frame is one atomic step: it counts only when it is complete and its checksum
//!   matches, in sequence (`seq` = previous + 1). Replaying a delta twice gives the same state.
//!
//! Open = load the snapshot, replay frames with `seq` above the snapshot's, stop at the first frame that is torn, damaged or
//! out of sequence and TRUNCATE the journal there (what a crash leaves behind). A checkpoint writes a new snapshot and then
//! starts a new journal; a crash between the two leaves old frames whose `seq` is not above the snapshot's, and they are
//! skipped. A legacy LevelDB chainstate in the directory is refused.

use super::chainstate::{Chainstate, Delta, TipInfo};
use super::codec::{
    coin_bytes, decode_coin, get_bytes, get_outpoint, get_varint, put_len_bytes, put_outpoint,
    put_varint, CodecError, Outpoint,
};
use super::fault::{Faults, Injected};
use super::metrics;
use crate::consensus::hash::sha256d;
use crate::consensus::validation::Coin;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SNAPSHOT_MAGIC: [u8; 4] = *b"TCS1";
const JOURNAL_MAGIC: [u8; 4] = *b"TCJ1";
const JOURNAL_HEADER_LEN: u64 = 12;
/// A frame larger than this is damage, not data.
const MAX_FRAME: usize = 1 << 30;
const SNAPSHOT_NAME: &str = "rust-chainstate.snapshot";
const JOURNAL_NAME: &str = "rust-chainstate.journal";

/// Why a store operation failed.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// A file that must be intact is not (the message says which and why).
    Corrupt(String),
    /// A fault plan fired.
    Injected(Injected),
    /// The directory holds a legacy LevelDB chainstate; this store does not touch it.
    LegacyDatabase,
    /// Block files exist but the node's own index for them does not: they must be reindexed, never trusted or cut.
    NeedsReindex(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Corrupt(m) => write!(f, "corrupt: {m}"),
            Self::Injected(i) => write!(f, "{i}"),
            Self::NeedsReindex(m) => write!(f, "reindex needed: {m}"),
            Self::LegacyDatabase => write!(
                f,
                "the directory holds a legacy LevelDB chainstate; refusing to touch it"
            ),
        }
    }
}
impl std::error::Error for StoreError {}
impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<Injected> for StoreError {
    fn from(e: Injected) -> Self {
        Self::Injected(e)
    }
}
impl From<CodecError> for StoreError {
    fn from(e: CodecError) -> Self {
        Self::Corrupt(format!("{e}"))
    }
}

fn put_tip(out: &mut Vec<u8>, tip: Option<TipInfo>) {
    match tip {
        None => out.push(0),
        Some(t) => {
            out.push(1);
            out.extend_from_slice(&t.height.to_le_bytes());
            out.extend_from_slice(&t.hash);
        }
    }
}

fn get_tip(buf: &[u8], pos: usize) -> Result<(Option<TipInfo>, usize), CodecError> {
    match buf.get(pos) {
        Some(0) => Ok((None, pos.saturating_add(1))),
        Some(1) => {
            let at = pos.saturating_add(1);
            let h = buf
                .get(at..at.saturating_add(8))
                .ok_or(CodecError::Truncated)?;
            let hash = buf
                .get(at.saturating_add(8)..at.saturating_add(40))
                .ok_or(CodecError::Truncated)?;
            let mut height = [0_u8; 8];
            height.copy_from_slice(h);
            let mut hh = [0_u8; 32];
            hh.copy_from_slice(hash);
            Ok((
                Some(TipInfo {
                    height: u64::from_le_bytes(height),
                    hash: hh,
                }),
                at.saturating_add(40),
            ))
        }
        Some(b) => Err(CodecError::BadFlag(*b)),
        None => Err(CodecError::Truncated),
    }
}

fn encode_delta(seq: u64, tip: Option<TipInfo>, d: &Delta) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&seq.to_le_bytes());
    put_tip(&mut p, tip);
    put_varint(&mut p, u64::try_from(d.removed.len()).unwrap_or(u64::MAX));
    for o in &d.removed {
        put_outpoint(&mut p, o);
    }
    put_varint(&mut p, u64::try_from(d.set.len()).unwrap_or(u64::MAX));
    for (o, c) in &d.set {
        put_outpoint(&mut p, o);
        put_len_bytes(&mut p, &coin_bytes(c));
    }
    p
}

type Decoded = (u64, Option<TipInfo>, Delta);

fn decode_delta(p: &[u8]) -> Result<Decoded, CodecError> {
    let seq = p
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
        .ok_or(CodecError::Truncated)?;
    let (tip, mut at) = get_tip(p, 8)?;
    let (nr, next) = get_varint(p, at)?;
    at = next;
    let mut d = Delta::default();
    for _ in 0..nr {
        let (o, next) = get_outpoint(p, at)?;
        at = next;
        d.removed.push(o);
    }
    let (ns, next) = get_varint(p, at)?;
    at = next;
    for _ in 0..ns {
        let (o, next) = get_outpoint(p, at)?;
        let (raw, next) = get_bytes(p, next)?;
        at = next;
        d.set.push((o, decode_coin(raw)?));
    }
    if at != p.len() {
        return Err(CodecError::TrailingBytes);
    }
    Ok((seq, tip, d))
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

fn fsync_dir(dir: &Path) -> io::Result<()> {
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

fn looks_like_leveldb(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    rd.filter_map(Result::ok).any(|e| {
        let n = e.file_name();
        let n = n.to_string_lossy();
        n == "CURRENT" || n.starts_with("MANIFEST-") || n.ends_with(".ldb")
    })
}

struct Snapshot {
    seq: u64,
    tip: Option<TipInfo>,
    coins: BTreeMap<Outpoint, Coin>,
}

fn parse_snapshot(buf: &[u8]) -> Result<Snapshot, StoreError> {
    if buf.len() < 4 + 8 + 1 + 1 + 32 || buf.get(..4) != Some(&SNAPSHOT_MAGIC) {
        return Err(StoreError::Corrupt("snapshot header".into()));
    }
    let (body, sum) = buf.split_at(buf.len().saturating_sub(32));
    if sum != sha256d(body) {
        return Err(StoreError::Corrupt("snapshot checksum".into()));
    }
    let seq = body
        .get(4..12)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| StoreError::Corrupt("snapshot seq".into()))?;
    let (tip, mut at) = get_tip(body, 12)?;
    let (n, next) = get_varint(body, at)?;
    at = next;
    let mut coins = BTreeMap::new();
    for _ in 0..n {
        let (o, next) = get_outpoint(body, at)?;
        let (raw, next) = get_bytes(body, next)?;
        at = next;
        coins.insert(o, decode_coin(raw)?);
    }
    if at != body.len() {
        return Err(StoreError::Corrupt("snapshot trailing bytes".into()));
    }
    Ok(Snapshot { seq, tip, coins })
}

fn encode_snapshot(seq: u64, s: &Chainstate) -> Vec<u8> {
    let mut b = SNAPSHOT_MAGIC.to_vec();
    b.extend_from_slice(&seq.to_le_bytes());
    put_tip(&mut b, s.tip());
    put_varint(&mut b, u64::try_from(s.len()).unwrap_or(u64::MAX));
    for (o, c) in s.iter() {
        put_outpoint(&mut b, o);
        put_len_bytes(&mut b, &coin_bytes(c));
    }
    let sum = sha256d(&b);
    b.extend_from_slice(&sum);
    b
}

/// What recovery did while opening.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Frames replayed on top of the snapshot.
    pub frames_replayed: u64,
    /// Frames skipped because the snapshot already contains them.
    pub frames_stale: u64,
    /// Bytes cut from the end of the journal (a torn or damaged frame and whatever followed it).
    pub bytes_truncated: u64,
}

/// The durable chainstate.
pub struct ChainstateStore {
    dir: PathBuf,
    state: Chainstate,
    seq: u64,
    snapshot_seq: u64,
    journal: File,
    journal_len: u64,
    recovery: Recovery,
    /// Bulk mode (see [`Self::set_deferred`]): committed frames wait here and are written and synced by [`Self::flush`].
    deferred: bool,
    pending: Vec<u8>,
}

impl ChainstateStore {
    /// `dir` holds a legacy LevelDB chainstate and none of this store's files.
    #[must_use]
    pub fn holds_legacy_database(dir: &Path) -> bool {
        looks_like_leveldb(dir)
            && !dir.join(SNAPSHOT_NAME).exists()
            && !dir.join(JOURNAL_NAME).exists()
    }

    /// Delete the files of THIS store in `dir` (never anything else: a legacy database stays where it is). Used before a
    /// rebuild from the block files.
    ///
    /// # Errors
    /// The I/O error of a removal.
    pub fn discard(dir: &Path) -> Result<(), StoreError> {
        if !dir.exists() {
            return Ok(());
        }
        for n in [
            SNAPSHOT_NAME.to_string(),
            JOURNAL_NAME.to_string(),
            format!("{SNAPSHOT_NAME}.tmp"),
            format!("{JOURNAL_NAME}.tmp"),
        ] {
            match std::fs::remove_file(dir.join(n)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        fsync_dir(dir)?;
        Ok(())
    }

    /// Open (creating the directory and an empty chainstate if there is none) and recover.
    ///
    /// # Errors
    /// [`StoreError`]; a damaged snapshot is `Corrupt` (the caller rebuilds from the block files).
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        std::fs::create_dir_all(dir)?;
        let snap_path = dir.join(SNAPSHOT_NAME);
        let jour_path = dir.join(JOURNAL_NAME);
        if looks_like_leveldb(dir) && !snap_path.exists() && !jour_path.exists() {
            return Err(StoreError::LegacyDatabase);
        }
        let mut state = Chainstate::new();
        let mut seq = 0_u64;
        if snap_path.exists() {
            let s = parse_snapshot(&std::fs::read(&snap_path)?)?;
            seq = s.seq;
            state.load(s.coins, s.tip);
        }
        let snapshot_seq = seq;
        let mut recovery = Recovery::default();
        if !jour_path.exists() {
            let mut f = File::create(&jour_path)?;
            f.write_all(&JOURNAL_MAGIC)?;
            f.write_all(&snapshot_seq.to_le_bytes())?;
            f.sync_all()?;
            fsync_dir(dir)?;
        }
        let mut journal = OpenOptions::new().read(true).write(true).open(&jour_path)?;
        let mut data = Vec::new();
        journal.read_to_end(&mut data)?;
        let header_ok = data.get(..4) == Some(&JOURNAL_MAGIC) && data.len() >= 12;
        let mut valid_end = if header_ok { 12_usize } else { 0 };
        if !header_ok {
            // a journal whose header is torn or foreign: only an EMPTY or header-only torn file is acceptable (a crash while
            // it was being created); anything else is damage that must not be guessed around
            if data.len() > 12 {
                return Err(StoreError::Corrupt("journal header".into()));
            }
            journal.set_len(0)?;
            journal.seek(SeekFrom::Start(0))?;
            journal.write_all(&JOURNAL_MAGIC)?;
            journal.write_all(&snapshot_seq.to_le_bytes())?;
            journal.sync_all()?;
            valid_end = 12;
            data = JOURNAL_MAGIC
                .iter()
                .copied()
                .chain(snapshot_seq.to_le_bytes())
                .collect();
        }
        let base = data
            .get(4..12)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map_or(u64::MAX, u64::from_le_bytes);
        if base > snapshot_seq {
            return Err(StoreError::Corrupt(
                "the journal starts after the snapshot (a snapshot is missing)".into(),
            ));
        }
        let mut pos = valid_end;
        while let Some(len_bytes) = data.get(pos..pos.saturating_add(4)) {
            let len = len_bytes
                .try_into()
                .map(u32::from_le_bytes)
                .ok()
                .and_then(|l| usize::try_from(l).ok())
                .unwrap_or(usize::MAX);
            if len > MAX_FRAME {
                break;
            }
            let pstart = pos.saturating_add(4);
            let pend = pstart.saturating_add(len);
            let (Some(payload), Some(sum)) = (
                data.get(pstart..pend),
                data.get(pend..pend.saturating_add(32)),
            ) else {
                break;
            };
            if sum != sha256d(payload) {
                break;
            }
            let Ok((fseq, tip, delta)) = decode_delta(payload) else {
                break;
            };
            if fseq <= seq {
                recovery.frames_stale = recovery.frames_stale.saturating_add(1);
            } else if fseq == seq.saturating_add(1) {
                state.apply_delta(&delta, tip);
                seq = fseq;
                recovery.frames_replayed = recovery.frames_replayed.saturating_add(1);
            } else {
                break; // a gap: not part of this history
            }
            pos = pend.saturating_add(32);
            valid_end = pos;
        }
        let file_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let valid_end_u = u64::try_from(valid_end).unwrap_or(u64::MAX);
        if valid_end_u < file_len {
            recovery.bytes_truncated = file_len.saturating_sub(valid_end_u);
            journal.set_len(valid_end_u)?;
            journal.sync_all()?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            state,
            seq,
            snapshot_seq,
            journal,
            journal_len: valid_end_u,
            recovery,
            deferred: false,
            pending: Vec::new(),
        })
    }

    /// The in-memory chainstate.
    #[must_use]
    pub fn state(&self) -> &Chainstate {
        &self.state
    }

    /// The in-memory chainstate, for the caller that connects or disconnects a block and then [`Self::commit`]s the delta.
    pub fn state_mut(&mut self) -> &mut Chainstate {
        &mut self.state
    }

    /// Sequence number of the last durable step.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// What recovery did at open.
    #[must_use]
    pub fn recovery(&self) -> &Recovery {
        &self.recovery
    }

    /// Frames in the journal since the last snapshot.
    #[must_use]
    pub fn frames_since_snapshot(&self) -> u64 {
        self.seq.saturating_sub(self.snapshot_seq)
    }

    /// Make one step durable: the delta that took the state to `tip`. The caller has already applied it to
    /// [`Self::state_mut`]. Fault points: `journal_before_write`, `journal_mid_write` (half of the frame is on disk),
    /// `journal_after_write` (all of it, not synced), `journal_after_sync`.
    ///
    /// # Errors
    /// [`StoreError`]. After an error the durable state is unknown until the store is reopened.
    pub fn commit(
        &mut self,
        delta: &Delta,
        tip: Option<TipInfo>,
        faults: &Faults,
    ) -> Result<(), StoreError> {
        let next = self.seq.saturating_add(1);
        let bytes = frame(&encode_delta(next, tip, delta));
        faults.hit("journal_before_write")?;
        if self.deferred {
            // bulk mode: the step is held back until `flush`, which the caller runs after the block store's barrier (so the
            // journal on disk is never ahead of the blocks and undo records on disk)
            self.pending.extend_from_slice(&bytes);
            self.journal_len = self
                .journal_len
                .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            self.seq = next;
            return Ok(());
        }
        self.journal.seek(SeekFrom::Start(self.journal_len))?;
        let half = bytes.len() / 2;
        let (a, b) = bytes.split_at(half);
        self.journal.write_all(a)?;
        faults.hit("journal_mid_write")?;
        self.journal.write_all(b)?;
        faults.hit("journal_after_write")?;
        metrics::sync_data(&self.journal)?;
        faults.hit("journal_after_sync")?;
        self.journal_len = self
            .journal_len
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.seq = next;
        Ok(())
    }

    /// Bulk mode on or off. Turning it off writes and syncs what is held back first.
    ///
    /// # Errors
    /// [`StoreError`] from the flush.
    pub fn set_deferred(&mut self, on: bool) -> Result<(), StoreError> {
        if self.deferred && !on {
            self.flush()?;
        }
        self.deferred = on;
        Ok(())
    }

    /// Write the held-back frames and sync the journal (nothing to do outside bulk mode).
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn flush(&mut self) -> Result<(), StoreError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let start = self
            .journal_len
            .saturating_sub(u64::try_from(self.pending.len()).unwrap_or(u64::MAX));
        self.journal.seek(SeekFrom::Start(start))?;
        self.journal.write_all(&self.pending)?;
        metrics::sync_data(&self.journal)?;
        self.pending.clear();
        Ok(())
    }

    /// Write a snapshot of the current state and start a new journal. Fault points: `snapshot_before_rename`,
    /// `snapshot_after_rename`, `journal_reset_before_rename`.
    ///
    /// # Errors
    /// [`StoreError`].
    pub fn checkpoint(&mut self, faults: &Faults) -> Result<(), StoreError> {
        let snap = encode_snapshot(self.seq, &self.state);
        let tmp = self.dir.join(format!("{SNAPSHOT_NAME}.tmp"));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&snap)?;
            f.sync_all()?;
        }
        faults.hit("snapshot_before_rename")?;
        std::fs::rename(&tmp, self.dir.join(SNAPSHOT_NAME))?;
        fsync_dir(&self.dir)?;
        faults.hit("snapshot_after_rename")?;
        let jtmp = self.dir.join(format!("{JOURNAL_NAME}.tmp"));
        {
            let mut f = File::create(&jtmp)?;
            f.write_all(&JOURNAL_MAGIC)?;
            f.write_all(&self.seq.to_le_bytes())?;
            f.sync_all()?;
        }
        faults.hit("journal_reset_before_rename")?;
        std::fs::rename(&jtmp, self.dir.join(JOURNAL_NAME))?;
        fsync_dir(&self.dir)?;
        self.journal = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.dir.join(JOURNAL_NAME))?;
        self.journal_len = JOURNAL_HEADER_LEN;
        self.snapshot_seq = self.seq;
        // frames held back in bulk mode are part of the snapshot just written
        self.pending.clear();
        Ok(())
    }
}
