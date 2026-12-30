// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A hash-locked output's secret becomes public the moment the output is spent (the preimage is in the spending input), so keeping it in
//! `<wallet>.tcs` after that only leaves a stale secret around. The watcher removes it in two ways that cover each other:
//!
//! * live: the node calls [`SecretWatcher::on_spends`] for every newly applied block's spends of an output whose transaction is in one of
//!   the `.tcs` files ([`SecretWatcher::is_watched`] is the cheap pre-filter); the secret is removed once it is confirmed that the block
//!   revealed that very secret;
//! * reconcile: for every saved `(txid, vout)`, if the transaction is confirmed but its output is no longer in the UTXO set, the output
//!   was spent (while the node was off, or before the secret was saved): the secret is removed.
//!
//! The block-processing thread only does a set lookup per spent input and a channel send; every file operation happens on the watcher's
//! own thread. Nothing here may ever make a block fail. Never logs a whole secret: `txid:vout` only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use super::locks::{PrevOut, HASH_PART_FLAGS};
use super::tcs::TcsStore;
use crate::consensus::params::{COND_FLAG_FULL, COND_FLAG_HASHLOCK_EXPIRY};
use crate::consensus::spend::{extract_hashlock_preimage, resolve_c4_spend_path, Path as SpendPath};
use crate::consensus::tx::Transaction;

/// How often the watcher looks for new / changed `.tcs` files.
pub const REFRESH_SECONDS: u64 = 5;

/// Where a saved secret's output stands on the chain (see [`output_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputState {
    /// Its transaction is not in a block (mempool, or not synced yet).
    Unconfirmed,
    /// Confirmed, and the output is still in the UTXO set.
    Unspent,
    /// Confirmed, and the output is gone from the UTXO set.
    Spent,
    /// Confirmed, but the transaction has no such output (bad data).
    Unknown,
}

/// What the watcher asks of the node.
pub trait ChainView: Send + Sync {
    /// The number of outputs of a CONFIRMED transaction (`txid` in display hex); `None` when it is not in a block.
    fn confirmed_output_count(&self, txid: &str) -> Option<usize>;
    /// The unspent output, `None` when it is not in the UTXO set.
    fn get_utxo(&self, txid: &str, vout: u32) -> Option<PrevOut>;
}

/// The chain's verdict on one output: `(state, utxo)`.
#[must_use]
pub fn output_state(chain: &dyn ChainView, txid: &str, vout: u32) -> (OutputState, Option<PrevOut>) {
    let Some(n) = chain.confirmed_output_count(txid) else { return (OutputState::Unconfirmed, None) };
    if usize::try_from(vout).map_or(true, |v| v >= n) {
        return (OutputState::Unknown, None);
    }
    match chain.get_utxo(txid, vout) {
        None => (OutputState::Spent, None),
        Some(u) => (OutputState::Unspent, Some(u)),
    }
}

/// One spent input the node reports (`SpentInput`).
#[derive(Debug, Clone)]
pub struct SpentInput {
    pub prev_txid: String,
    pub vout: u32,
    pub tx: Transaction,
    pub input_index: usize,
    pub utxo: Option<PrevOut>,
}

enum Msg {
    Spends(Vec<SpentInput>),
    Wake,
    Stop,
}

struct Shared {
    wallets_dir: PathBuf,
    chain: Arc<dyn ChainView>,
    /// txid -> the `.tcs` files that hold a secret of it (replaced, never edited).
    index: RwLock<BTreeMap<String, Vec<PathBuf>>>,
    signatures: Mutex<BTreeMap<String, (u128, u64)>>,
    stop: std::sync::atomic::AtomicBool,
}

/// One per node. [`SecretWatcher::start`] / [`SecretWatcher::stop`] are called by the node controller.
pub struct SecretWatcher {
    shared: Arc<Shared>,
    tx: Mutex<Option<Sender<Msg>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

fn tcs_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "tcs") && p.is_file()).collect();
    v.sort();
    v
}

impl Shared {
    fn refresh_index(&self, force: bool) -> bool {
        let files = tcs_files(&self.wallets_dir);
        let sigs: BTreeMap<String, (u128, u64)> = files.iter().map(|p| (p.to_string_lossy().into_owned(), TcsStore::new(p).signature())).collect();
        {
            let mut cur = self.signatures.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if !force && *cur == sigs {
                return false;
            }
            *cur = sigs;
        }
        let mut index: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for p in &files {
            if let Ok(txids) = TcsStore::new(p).txids() {
                for t in txids {
                    index.entry(t).or_default().push(p.clone());
                }
            }
        }
        *self.index.write().unwrap_or_else(std::sync::PoisonError::into_inner) = index;
        true
    }

    fn paths_of(&self, txid: &str) -> Vec<PathBuf> {
        self.index.read().unwrap_or_else(std::sync::PoisonError::into_inner).get(txid).cloned().unwrap_or_default()
    }

    fn process_spends(&self, matches: &[SpentInput]) -> usize {
        let mut removed = 0;
        for m in matches {
            let paths = self.paths_of(&m.prev_txid);
            let Some(utxo) = m.utxo.as_ref().filter(|_| !paths.is_empty()) else { continue };
            let flag = utxo.condition_flag;
            if flag == COND_FLAG_HASHLOCK_EXPIRY || flag == COND_FLAG_FULL {
                // C4 / C5: the output is gone either way. REDEEM revealed the secret; REFUND revealed nothing but the saved secret is just as stale
                let Some(h) = utxo.secret_hash else { continue };
                let label = if flag == COND_FLAG_FULL { "C5" } else { "C4" };
                match resolve_c4_spend_path(&m.tx, m.input_index, &utxo.script_pubkey, &h, label) {
                    Ok(Ok(SpendPath::Redeem(pre))) => {
                        for p in &paths {
                            if TcsStore::new(p).remove_if_spent(&m.prev_txid, u64::from(m.vout), &pre).unwrap_or(false) {
                                removed += 1;
                            }
                        }
                    }
                    Ok(Ok(SpendPath::Refund)) => {
                        for p in &paths {
                            if TcsStore::new(p).remove_secret(&m.prev_txid, u64::from(m.vout)).unwrap_or(false) {
                                removed += 1;
                            }
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if !HASH_PART_FLAGS.contains(&flag) {
                continue;
            }
            let Ok(Some(pre)) = extract_hashlock_preimage(&m.tx, m.input_index, &utxo.script_pubkey) else { continue };
            for p in &paths {
                if TcsStore::new(p).remove_if_spent(&m.prev_txid, u64::from(m.vout), &pre).unwrap_or(false) {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.refresh_index(true);
        }
        removed
    }

    fn reconcile(&self) -> usize {
        let mut removed = 0;
        for p in tcs_files(&self.wallets_dir) {
            let store = TcsStore::new(&p);
            let Ok(rows) = store.list_entries() else { continue };
            for row in rows {
                if self.stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return removed;
                }
                let (state, _) = output_state(self.chain.as_ref(), &row.txid, u32::try_from(row.vout).unwrap_or(u32::MAX));
                if state == OutputState::Spent && store.remove_secret(&row.txid, row.vout).unwrap_or(false) {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.refresh_index(true);
        }
        removed
    }
}

impl SecretWatcher {
    #[must_use]
    pub fn new(data_dir: &Path, chain: Arc<dyn ChainView>) -> Self {
        Self {
            shared: Arc::new(Shared {
                wallets_dir: data_dir.join("wallets"),
                chain,
                index: RwLock::new(BTreeMap::new()),
                signatures: Mutex::new(BTreeMap::new()),
                stop: std::sync::atomic::AtomicBool::new(false),
            }),
            tx: Mutex::new(None),
            thread: Mutex::new(None),
        }
    }

    /// Builds the index, wakes the thread for a first reconcile (what happened while the node was off) and starts it.
    pub fn start(&self) {
        let mut slot = self.thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_some() {
            return;
        }
        self.shared.stop.store(false, std::sync::atomic::Ordering::Relaxed);
        self.shared.refresh_index(true);
        let (tx, rx) = channel::<Msg>();
        let _ = tx.send(Msg::Wake); // the first reconcile
        *self.tx.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
        let shared = Arc::clone(&self.shared);
        *slot = std::thread::Builder::new()
            .name("SecretWatcher".into())
            .spawn(move || loop {
                match rx.recv_timeout(Duration::from_secs(REFRESH_SECONDS)) {
                    Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                    Ok(Msg::Spends(m)) => {
                        shared.process_spends(&m);
                    }
                    Ok(Msg::Wake) => {
                        shared.refresh_index(false);
                        shared.reconcile();
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        shared.refresh_index(false);
                    }
                }
                if shared.stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
            })
            .ok();
    }

    pub fn stop(&self) {
        self.shared.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(tx) = self.tx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            let _ = tx.send(Msg::Stop);
        }
        if let Some(t) = self.thread.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            let _ = t.join();
        }
    }

    /// A plain map lookup: runs for every input of every block.
    #[must_use]
    pub fn is_watched(&self, txid: &str) -> bool {
        self.shared.index.read().unwrap_or_else(std::sync::PoisonError::into_inner).contains_key(txid)
    }

    /// Queues the work; the watcher thread does it.
    pub fn on_spends(&self, matches: Vec<SpentInput>) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref() {
            let _ = tx.send(Msg::Spends(matches));
        }
    }

    /// Rebuilds the index now (the GUI calls it right after saving a secret, so a spend in the very next block is seen).
    pub fn refresh_index(&self, force: bool) -> bool {
        self.shared.refresh_index(force)
    }

    /// Asks the thread to run a reconcile soon (returns at once).
    pub fn request_reconcile(&self) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref() {
            let _ = tx.send(Msg::Wake);
        }
    }

    /// The work of [`Self::on_spends`], synchronously (tests and the node's shutdown path). Returns how many secrets were removed.
    #[must_use]
    pub fn process_spends(&self, matches: &[SpentInput]) -> usize {
        self.shared.process_spends(matches)
    }

    /// Removes every saved secret whose output the chain shows as spent. Returns how many were removed.
    #[must_use]
    pub fn reconcile(&self) -> usize {
        self.shared.reconcile()
    }

    #[must_use]
    pub fn watched_txids(&self) -> BTreeSet<String> {
        self.shared.index.read().unwrap_or_else(std::sync::PoisonError::into_inner).keys().cloned().collect()
    }
}

impl Drop for SecretWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        outputs: BTreeMap<String, usize>,
        unspent: BTreeSet<(String, u32)>,
    }
    impl ChainView for Fake {
        fn confirmed_output_count(&self, txid: &str) -> Option<usize> {
            self.outputs.get(txid).copied()
        }
        fn get_utxo(&self, txid: &str, vout: u32) -> Option<PrevOut> {
            self.unspent.contains(&(txid.to_owned(), vout)).then(|| PrevOut {
                txid: [0; 32],
                vout,
                value: 1,
                script_pubkey: vec![],
                condition_flag: 0,
                time_mode: None,
                lock_time: None,
                secret_hash: None,
                refund_script: None,
                expiry_time: None,
                is_coinbase: false,
                height: None,
                preimage: None,
            })
        }
    }

    #[test]
    fn states_and_reconcile() {
        let t = "9f2c000000000000000000000000000000000000000000000000000000000001".to_owned();
        let chain = Fake { outputs: BTreeMap::from([(t.clone(), 2)]), unspent: BTreeSet::from([(t.clone(), 1)]) };
        assert_eq!(output_state(&chain, &t, 0).0, OutputState::Spent);
        assert_eq!(output_state(&chain, &t, 1).0, OutputState::Unspent);
        assert_eq!(output_state(&chain, &t, 5).0, OutputState::Unknown);
        assert_eq!(output_state(&chain, "ff", 0).0, OutputState::Unconfirmed);
        let dir = std::env::temp_dir().join(format!("tencoin-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("wallets")).unwrap();
        let store = TcsStore::new(dir.join("wallets").join("w.tcs"));
        store.add_entry(&t, &[(0, "secret-a".into()), (1, "secret-b".into())], Some(1)).unwrap();
        let w = SecretWatcher::new(&dir, Arc::new(chain));
        assert!(w.refresh_index(true) && w.is_watched(&t));
        assert_eq!(w.reconcile(), 1); // vout 0 is spent
        assert_eq!(store.list_entries().unwrap().len(), 1);
        assert_eq!(store.secret_of(&t, 1).unwrap().as_deref(), Some("secret-b"));
    }
}
