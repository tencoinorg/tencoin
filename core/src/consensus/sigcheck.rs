// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Parallel signature checking (the equivalent of Bitcoin Core's `CCheckQueue`, `-par`).
//!
//! The signature check of one input, [`super::script::verify_input_signature`], is a pure function of the spending transaction, the
//! input index and the output being spent. So the block validator can note each check down ([`DeferredCheck`]) instead of running it,
//! go on with the rules that need the state, and let a fixed pool of threads ([`SigPool`]) run all the checks of a whole batch of
//! blocks at once. The verdict of every check is known before the batch is made durable; one failed check rejects its block.
//!
//! The pool is created once (`par - 1` worker threads; the thread that asks takes part in the work), is reused for every batch and
//! stops when it is dropped. No thread is created per signature or per batch.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use super::script::{verify_input_signature, SpentOutput};
use super::tx::Transaction;

/// The most verification threads (the thread that asks included), like Bitcoin Core's limit of 15 script check threads plus the caller.
pub const MAX_PAR: usize = 16;
/// Fewer checks than this are run by the caller alone: waking the pool costs more than it saves.
pub const MIN_PARALLEL_CHECKS: usize = 4;

/// `-par=<n>` as Bitcoin Core reads it: `0` = automatic (one per core), a positive number = that many, a negative number = that many
/// cores are left free. The result is at least 1 (the caller alone, no worker thread) and at most [`MAX_PAR`].
#[must_use]
pub fn resolve_par(par: i64, cores: usize) -> usize {
    let cores = i64::try_from(cores).unwrap_or(1).max(1);
    let wanted = if par <= 0 { cores.saturating_add(par) } else { par };
    usize::try_from(wanted.clamp(1, i64::try_from(MAX_PAR).unwrap_or(16))).unwrap_or(1)
}

/// The signature check of one input, with everything it needs.
#[derive(Debug, Clone)]
pub struct DeferredCheck {
    pub tx: Transaction,
    pub input_index: usize,
    pub spent: SpentOutput,
    pub script_override: Option<Vec<u8>>,
    pub hashlock_override: Option<bool>,
}

impl DeferredCheck {
    /// `true` when the input's signature verifies (what the inline validator accepts); `false` for a failed check and for an error.
    #[must_use]
    pub fn run(&self) -> bool {
        matches!(
            verify_input_signature(&self.tx, self.input_index, &self.spent, self.script_override.as_deref(), self.hashlock_override),
            Ok(v) if v.ok
        )
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Batch {
    checks: Vec<DeferredCheck>,
    /// 0 = not done, 1 = valid, 2 = invalid.
    results: Vec<AtomicU8>,
    next: AtomicUsize,
    remaining: AtomicUsize,
    done: Mutex<bool>,
    done_cv: Condvar,
}

struct Control {
    current: Option<Arc<Batch>>,
    generation: u64,
    shutdown: bool,
}

struct Shared {
    ctl: Mutex<Control>,
    cv: Condvar,
}

/// Takes checks of `batch` until none is left; the last check to finish wakes the thread that waits for the batch.
fn run_batch(batch: &Batch) {
    loop {
        let i = batch.next.fetch_add(1, Ordering::AcqRel);
        let Some(check) = batch.checks.get(i) else { return };
        // a panic in a check counts as an invalid signature (the sequential validation then reports what it finds)
        let ok = catch_unwind(AssertUnwindSafe(|| check.run())).unwrap_or(false);
        if let Some(slot) = batch.results.get(i) {
            slot.store(if ok { 1 } else { 2 }, Ordering::Release);
        }
        if batch.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            *lock(&batch.done) = true;
            batch.done_cv.notify_all();
        }
    }
}

fn worker(shared: &Shared) {
    let mut seen = 0_u64;
    loop {
        let batch = {
            let mut g = lock(&shared.ctl);
            loop {
                if g.shutdown {
                    return;
                }
                if g.generation != seen {
                    seen = g.generation;
                    if let Some(b) = &g.current {
                        break Arc::clone(b);
                    }
                }
                g = shared.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
            }
        };
        run_batch(&batch);
    }
}

/// A fixed pool of signature-checking threads.
pub struct SigPool {
    size: usize,
    shared: Arc<Shared>,
    handles: Vec<JoinHandle<()>>,
}

impl SigPool {
    /// A pool for `size` verifying threads in all: `size - 1` worker threads plus the thread that calls [`Self::verify_all`].
    #[must_use]
    pub fn new(size: usize) -> Self {
        let size = size.clamp(1, MAX_PAR);
        let shared = Arc::new(Shared { ctl: Mutex::new(Control { current: None, generation: 0, shutdown: false }), cv: Condvar::new() });
        let mut handles = Vec::new();
        for i in 1..size {
            let s = Arc::clone(&shared);
            if let Ok(h) = std::thread::Builder::new().name(format!("tencoin-sigcheck-{i}")).spawn(move || worker(&s)) {
                handles.push(h);
            }
        }
        Self { size, shared, handles }
    }

    /// The number of verifying threads this pool was made for (the caller included).
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// Worker threads that are running (`size - 1`, fewer only if a thread could not be started).
    #[must_use]
    pub fn workers(&self) -> usize {
        self.handles.len()
    }

    /// Runs every check and returns, in the same order, whether it verified. Returns when ALL checks are finished.
    #[must_use]
    pub fn verify_all(&self, checks: Vec<DeferredCheck>) -> Vec<bool> {
        let n = checks.len();
        if n == 0 {
            return Vec::new();
        }
        if self.handles.is_empty() || n < MIN_PARALLEL_CHECKS {
            return checks.iter().map(DeferredCheck::run).collect();
        }
        let batch = Arc::new(Batch {
            results: (0..n).map(|_| AtomicU8::new(0)).collect(),
            checks,
            next: AtomicUsize::new(0),
            remaining: AtomicUsize::new(n),
            done: Mutex::new(false),
            done_cv: Condvar::new(),
        });
        {
            let mut g = lock(&self.shared.ctl);
            g.generation = g.generation.wrapping_add(1);
            g.current = Some(Arc::clone(&batch));
        }
        self.shared.cv.notify_all();
        // the calling thread is one of the verifiers
        run_batch(&batch);
        {
            let mut d = lock(&batch.done);
            while !*d {
                d = batch.done_cv.wait(d).unwrap_or_else(PoisonError::into_inner);
            }
        }
        lock(&self.shared.ctl).current = None;
        batch.results.iter().map(|r| r.load(Ordering::Acquire) == 1).collect()
    }
}

impl Drop for SigPool {
    fn drop(&mut self) {
        lock(&self.shared.ctl).shutdown = true;
        self.shared.cv.notify_all();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}
