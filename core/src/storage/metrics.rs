// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Counters of what the storage layer waits for: how many `fsync`s were issued and how long they took, how many barriers were
//! run, and how long block submission took in total. They are plain process-wide atomics (cheap enough to stay on), read by
//! the sync log line.

use std::fs::File;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static SYNC_CALLS: AtomicU64 = AtomicU64::new(0);
static SYNC_NANOS: AtomicU64 = AtomicU64::new(0);
static BARRIERS: AtomicU64 = AtomicU64::new(0);
static SUBMIT_NANOS: AtomicU64 = AtomicU64::new(0);
static SUBMIT_BLOCKS: AtomicU64 = AtomicU64::new(0);

/// Per-stage timers of block processing. The stages nest: `validate` contains `ecdsa`; `connect` contains `write_block`, `state_apply`
/// and `undo_and_journal`.
pub const STAGE_PARSE: usize = 0;
pub const STAGE_STRUCTURE: usize = 1;
pub const STAGE_VALIDATE: usize = 2;
pub const STAGE_ECDSA: usize = 3;
pub const STAGE_CONNECT: usize = 4;
pub const STAGE_WRITE_BLOCK: usize = 5;
pub const STAGE_STATE_APPLY: usize = 6;
pub const STAGE_UNDO_JOURNAL: usize = 7;
pub const STAGE_AFTER_TIP: usize = 8;
pub const STAGE_PAR_VERIFY: usize = 9;
pub const STAGE_COUNT: usize = 10;
pub const STAGE_NAMES: [&str; STAGE_COUNT] = [
    "parse_wire_block",
    "structure_pow_merkle",
    "validate_block (includes ecdsa_verify)",
    "ecdsa_verify (per signature)",
    "connect_block (includes the three below)",
    "write_block",
    "state_apply (utxo set)",
    "undo_and_journal",
    "after_new_tip (node indexes, mempool)",
    "signature_batch_wall_time (the calling thread, all checks of a batch)",
];
static STAGE_NANOS: [AtomicU64; STAGE_COUNT] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static STAGE_CALLS: [AtomicU64; STAGE_COUNT] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

/// A stage that began at `started` has ended now.
pub fn stage_end(stage: usize, started: Instant) {
    if let (Some(n), Some(c)) = (STAGE_NANOS.get(stage), STAGE_CALLS.get(stage)) {
        n.fetch_add(nanos(started), Ordering::Relaxed);
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// A reading of the counters; subtract an earlier one with [`Counters::since`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub sync_calls: u64,
    pub sync_nanos: u64,
    pub barriers: u64,
    pub submit_nanos: u64,
    pub submit_blocks: u64,
    /// `(calls, nanoseconds)` of each stage, indexed by `STAGE_*`.
    pub stages: [(u64, u64); STAGE_COUNT],
}

impl Counters {
    /// What happened between `earlier` and `self`.
    #[must_use]
    pub fn since(self, earlier: Self) -> Self {
        Self {
            sync_calls: self.sync_calls.saturating_sub(earlier.sync_calls),
            sync_nanos: self.sync_nanos.saturating_sub(earlier.sync_nanos),
            barriers: self.barriers.saturating_sub(earlier.barriers),
            submit_nanos: self.submit_nanos.saturating_sub(earlier.submit_nanos),
            submit_blocks: self.submit_blocks.saturating_sub(earlier.submit_blocks),
            stages: {
                let mut s = [(0_u64, 0_u64); STAGE_COUNT];
                for (i, slot) in s.iter_mut().enumerate() {
                    let (a, b) = (self.stages[i], earlier.stages[i]);
                    *slot = (a.0.saturating_sub(b.0), a.1.saturating_sub(b.1));
                }
                s
            },
        }
    }

    #[must_use]
    pub fn sync_ms(&self) -> f64 {
        self.sync_nanos as f64 / 1_000_000.0
    }

    #[must_use]
    pub fn submit_ms(&self) -> f64 {
        self.submit_nanos as f64 / 1_000_000.0
    }
}

#[must_use]
pub fn counters() -> Counters {
    let mut stages = [(0_u64, 0_u64); STAGE_COUNT];
    for (i, slot) in stages.iter_mut().enumerate() {
        *slot = (
            STAGE_CALLS.get(i).map_or(0, |c| c.load(Ordering::Relaxed)),
            STAGE_NANOS.get(i).map_or(0, |n| n.load(Ordering::Relaxed)),
        );
    }
    Counters {
        stages,
        sync_calls: SYNC_CALLS.load(Ordering::Relaxed),
        sync_nanos: SYNC_NANOS.load(Ordering::Relaxed),
        barriers: BARRIERS.load(Ordering::Relaxed),
        submit_nanos: SUBMIT_NANOS.load(Ordering::Relaxed),
        submit_blocks: SUBMIT_BLOCKS.load(Ordering::Relaxed),
    }
}

fn nanos(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn record(t: Instant) {
    SYNC_CALLS.fetch_add(1, Ordering::Relaxed);
    SYNC_NANOS.fetch_add(nanos(t), Ordering::Relaxed);
}

/// `File::sync_data`, timed.
///
/// # Errors
/// The I/O error of the call.
pub fn sync_data(f: &File) -> std::io::Result<()> {
    let t = Instant::now();
    let r = f.sync_data();
    record(t);
    r
}

/// `File::sync_all`, timed.
///
/// # Errors
/// The I/O error of the call.
pub fn sync_all(f: &File) -> std::io::Result<()> {
    let t = Instant::now();
    let r = f.sync_all();
    record(t);
    r
}

/// One durability barrier (a batch of blocks made durable together) was run.
pub fn note_barrier() {
    BARRIERS.fetch_add(1, Ordering::Relaxed);
}

/// `count` blocks went through block submission together (`started` is when the batch began).
pub fn note_submit_batch(started: Instant, count: u64) {
    SUBMIT_BLOCKS.fetch_add(count, Ordering::Relaxed);
    SUBMIT_NANOS.fetch_add(nanos(started), Ordering::Relaxed);
}

/// One block went through block submission (`started` is when it began).
pub fn note_submit(started: Instant) {
    SUBMIT_BLOCKS.fetch_add(1, Ordering::Relaxed);
    SUBMIT_NANOS.fetch_add(nanos(started), Ordering::Relaxed);
}
