// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The open wallet and the worker that keeps it current: balances (`overview_balances`), the receiving addresses found on the chain
//! (`sync_wallet`) and the transaction history (`HistoryEngine`, the `.tch` file), all read straight from the node in this process.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui;

use super::host::lock;
use crate::node::daemon::RunningNode;
use crate::wallet::balances::overview_balances;
use crate::wallet::hd_db::{sync_wallet, UtxoSource};
use crate::wallet::history::{self, open_tch, HistoryEngine};
use crate::wallet::tcb::Tcb;

#[derive(Clone)]
pub struct OpenWallet {
    pub payload: serde_json::Value,
    pub name: String,
    pub tcb_path: PathBuf,
    pub tch_path: PathBuf,
    pub tcm_path: PathBuf,
}

impl OpenWallet {
    #[must_use]
    pub fn from_payload(payload: serde_json::Value) -> Option<Self> {
        let s = |k: &str| payload.get(k).and_then(|v| v.as_str()).map(str::to_owned);
        let tcb_path = PathBuf::from(s("_tcb_path")?);
        let tch_path = s("_tch_path").map_or_else(|| tcb_path.with_extension("tch"), PathBuf::from);
        let tcm_path = s("_tcm_path").map_or_else(|| tcb_path.with_extension("tcm"), PathBuf::from);
        Some(Self { name: s("_name").unwrap_or_default(), tcb_path, tch_path, tcm_path, payload })
    }

    /// Watch-only wallets cannot sign.
    #[must_use]
    pub fn can_sign(&self) -> bool {
        crate::wallet::privkey::can_sign(&crate::wallet::payload::from_serde(&self.payload))
    }

    /// The secrets of the wallet (seed and imported keys) for signing; never kept longer than the call that needs them.
    #[must_use]
    pub fn key_ring(&self) -> Option<crate::wallet::keyring::KeyRing> {
        crate::wallet::privkey::signing_secret(&crate::wallet::payload::from_serde(&self.payload))
    }
}

/// One line of the history (`Row` of the `.tch`, ready to show).
#[derive(Clone, Default, PartialEq)]
pub struct TxLine {
    pub txid: String,
    pub time: i64,
    pub kind: String,
    pub kind_key: String,
    pub text: String,
    pub net: i64,
    pub fee: Option<i64>,
    pub status: String,
    pub confirmations: i64,
    pub immature: bool,
    pub is_tmsg: bool,
    pub is_coinbase: bool,
    pub comment: String,
    pub height: Option<i64>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    /// The wallet's own addresses that took part.
    pub own: Vec<String>,
    pub block_hash: String,
}

/// What the worker found; replaced as a whole.
#[derive(Clone, Default, PartialEq)]
pub struct WalletData {
    pub available: u64,
    pub pending: u64,
    pub locked: u64,
    pub total: u64,
    pub lines: Vec<TxLine>,
    pub labels: BTreeMap<String, String>,
    pub tip_height: i64,
    pub tip_time: i64,
    pub revision: u64,
    pub scanning: bool,
    pub error: String,
}

pub struct WalletWorker {
    pub data: Arc<Mutex<WalletData>>,
    stop: Arc<AtomicBool>,
    pub poke: Arc<AtomicBool>,
}

impl Drop for WalletWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn row_to_line(row: &crate::wallet::tcm::Row, tip: i64) -> TxLine {
    TxLine {
        txid: history::row_text(row, "txid").unwrap_or_default(),
        time: history::row_time(row),
        kind: history::kind_title(row),
        kind_key: history::row_text(row, "kind").unwrap_or_default(),
        text: String::new(),
        net: history::row_int(row, "net").unwrap_or(0),
        fee: history::row_int(row, "fee"),
        status: history::row_text(row, "status").unwrap_or_default(),
        confirmations: history::confirmations(row, tip),
        immature: history::is_immature(row, tip),
        is_tmsg: history::row_int(row, "is_tmsg").unwrap_or(0) != 0,
        is_coinbase: history::row_int(row, "is_coinbase").unwrap_or(0) != 0,
        comment: history::row_text(row, "comment").unwrap_or_default(),
        height: history::row_int(row, "height"),
        from: history::json_list(history::row_text(row, "from_addrs").as_deref()),
        to: history::json_list(history::row_text(row, "to_addrs").as_deref()),
        own: history::json_list(history::row_text(row, "wallet_addrs").as_deref()),
        block_hash: history::row_text(row, "block_hash").unwrap_or_default(),
    }
}

fn pass(node: &RunningNode, wallet: &OpenWallet, out: &Arc<Mutex<WalletData>>, revision: &mut u64) {
    let now = super::jv::now();
    let mut data = lock(out).clone();
    data.error.clear();
    // balances and the receiving addresses that were seen on the chain
    let balances = {
        let mut st = lock(&node.state);
        let (height, time) = st.node().tip_context();
        let mempool = st.pool_mut().get_transactions(now);
        let chain = st.node().chainstate();
        if let Ok(tcb) = Tcb::open(&wallet.tcb_path) {
            let _ = sync_wallet(&tcb, chain);
        }
        let b = overview_balances(Some(&wallet.tcb_path), chain, &mempool, None, height, time);
        data.tip_height = height;
        data.tip_time = time;
        b
    };
    match balances {
        Ok((a, p, l, t)) => {
            data.available = a;
            data.pending = p;
            data.locked = l;
            data.total = t;
        }
        Err(e) => data.error = e,
    }
    // the history: one pass of the engine, then all rows, newest first (the table draws only the visible ones)
    data.scanning = true;
    *lock(out) = data.clone();
    {
        let mut st = lock(&node.state);
        st.prepare_history();
        let view = st.history_view();
        let chain = st.node().chainstate();
        let engine = HistoryEngine::new(&view, &view, chain, &wallet.tcb_path, &wallet.tch_path);
        if let Err(e) = engine.run_pass(None, None, true, None) {
            data.error = format!("{}: {}", e.class, e.message);
        }
    }
    data.scanning = false;
    if let Ok(tch) = open_tch(&wallet.tch_path) {
        if let Ok(rows) = tch.list_transactions(None, false) {
            data.lines = rows.iter().map(|r| row_to_line(r, data.tip_height)).collect();
            data.labels = history::address_labels(&wallet.tcb_path);
            for (line, row) in data.lines.iter_mut().zip(rows.iter()) {
                line.text = history::describe(row, &data.labels);
            }
        }
        tch.close();
    }
    // The window copies the whole list when the revision changes. With tens of thousands of transactions that copy
    // is worth skipping when this pass found nothing new.
    let mut current = lock(out);
    data.revision = current.revision;
    data.scanning = current.scanning;
    let same = data == *current;
    data.scanning = false;
    if !same {
        *revision += 1;
        data.revision = *revision;
    }
    *current = data;
}

/// A wallet whose `.tcb` was lost (or was restored without one) has no address on file and would show a zero balance: rebuild it
/// from the recovery phrase by scanning the chain, as a restore does. Does nothing once one address is known to be used.
fn rebuild_address_file(node: &RunningNode, wallet: &OpenWallet) {
    let scan = |xpub: &str, t: &str, account: u32, gap: u32| scan_in_process(node, xpub, t, account, gap);
    rebuild_from_scan(&wallet.payload, &wallet.tcb_path, &scan);
}

fn rebuild_from_scan(payload: &serde_json::Value, tcb_path: &std::path::Path, scan: crate::wallet::restore::ScanFn<'_>) {
    let Some(seed) = payload.get("seed_hex").and_then(serde_json::Value::as_str).and_then(|h| crate::wallet::payload::from_hex(h).ok()).filter(|s| !s.is_empty()) else {
        return;
    };
    let Ok(tcb) = Tcb::open(tcb_path) else { return };
    if tcb.list_addresses(None, None).map_or(true, |rows| rows.iter().any(|r| r.used)) {
        return;
    }
    let Ok(xpubs) = crate::wallet::hd_wallet::ensure_account_xpubs(&tcb, &seed, 0) else { return };
    let net = crate::consensus::address::Network::MAINNET;
    for (addr_type, xpub) in xpubs {
        let Ok((result, _)) = crate::wallet::restore::scan_type(scan, &xpub, &addr_type, 0, crate::wallet::restore::RESTORE_GAP_LIMIT, None, None) else { continue };
        for (key, chain) in [("receive", 0_i64), ("change", 1)] {
            for entry in result.get(key).and_then(|c| c.get("addresses")).and_then(serde_json::Value::as_array).into_iter().flatten() {
                if entry.get("active").and_then(serde_json::Value::as_bool) != Some(true) {
                    continue;
                }
                let idx = entry.get("index").and_then(serde_json::Value::as_i64).unwrap_or(0);
                if let Ok((address, script)) = crate::wallet::hd_wallet::peek_address(&tcb, &addr_type, chain, idx, &net) {
                    let _ = tcb.add_address(&addr_type, chain, idx, &address, &crate::wallet::payload::to_hex(&script), "", true);
                }
            }
        }
    }
}

/// Starts the worker of a freshly opened wallet.
pub fn spawn_worker(ctx: &egui::Context, node: &Arc<RunningNode>, wallet: &OpenWallet) -> WalletWorker {
    let data = Arc::new(Mutex::new(WalletData::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let poke = Arc::new(AtomicBool::new(true));
    let (d2, s2, p2, c2, n2, w2) = (Arc::clone(&data), Arc::clone(&stop), Arc::clone(&poke), ctx.clone(), Arc::clone(node), wallet.clone());
    let _ = std::thread::Builder::new().name("wallet-worker".to_owned()).spawn(move || {
        let mut revision = 0_u64;
        let mut waited = 0_u32;
        rebuild_address_file(&n2, &w2);
        while !s2.load(Ordering::SeqCst) && !n2.stop.load(Ordering::SeqCst) {
            if p2.swap(false, Ordering::SeqCst) || waited >= 5 {
                pass(&n2, &w2, &d2, &mut revision);
                waited = 0;
                c2.request_repaint();
            }
            std::thread::sleep(Duration::from_secs(1));
            waited += 1;
        }
    });
    WalletWorker { data, stop, poke }
}

#[must_use]
pub fn path_text(p: &Path) -> String {
    p.display().to_string()
}

/// The chain as the wallet code asks for it, taking the node's lock only for the length of each question.
pub struct LockedChain(pub Arc<RunningNode>);

impl UtxoSource for LockedChain {
    fn unspent_by_scripts(&self, scripts: &std::collections::HashSet<Vec<u8>>) -> Vec<(crate::wallet::locks::PrevOut, bool)> {
        lock(&self.0.state).node().chainstate().unspent_by_scripts(scripts)
    }
    fn is_script_active(&self, script: &[u8]) -> bool {
        lock(&self.0.state).node().chainstate().is_script_active(script)
    }
    fn tip_context(&self) -> (i64, i64) {
        lock(&self.0.state).node().tip_context()
    }
}

/// The `scanhdaccount` the restore and the rescan use, answered by this process' node.
#[must_use]
pub fn scan_in_process(node: &RunningNode, xpub: &str, addr_type: &str, account: u32, gap: u32) -> serde_json::Value {
    lock(&node.state).scan_hd_account_json(xpub, addr_type, account, gap)
}

#[cfg(test)]
mod rebuild_tests {
    use super::*;

    #[test]
    fn a_lost_address_file_is_filled_with_the_addresses_the_scan_finds() {
        let path = std::env::temp_dir().join(format!("tencoin-rebuild-{}.tcb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let payload = serde_json::json!({ "seed_hex": "11".repeat(64) });
        let scan = |_xpub: &str, addr_type: &str, _account: u32, _gap: u32| {
            let found = if addr_type == "p2wpkh" { serde_json::json!([{ "index": 3, "active": true }, { "index": 4, "active": false }]) } else { serde_json::json!([]) };
            serde_json::json!({ "receive": { "addresses": found }, "change": { "addresses": [] } })
        };
        drop(Tcb::create(&path).unwrap()); // as open_wallet does for a missing file
        rebuild_from_scan(&payload, &path, &scan);
        let rows = Tcb::open(&path).unwrap().list_addresses(None, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].used && rows[0].idx == 3 && rows[0].addr_type == "p2wpkh", "{}", rows[0].address);
        let _ = std::fs::remove_file(&path);
    }
}
