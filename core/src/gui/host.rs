// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The node inside the window (what `NodeController` is for the Qt program): it is started on a thread while the start-up window reports
//! each step, polled for a [`Snapshot`] a few times per second, and stopped by the safe shutdown.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use eframe::egui;

use super::jv;
use super::rpc::RpcClient;
use crate::node::daemon::{start, Options, RunningNode, StartProgress};
use crate::rpc::json::JsonValue;

pub fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ------------------------------------------------------------------------------------------------------------------ start-up

/// Shared between the start-up thread and the window.
pub struct StartupShared {
    pub message: String,
    pub percent: Option<u8>,
    /// The user closed the start-up window.
    pub abort: bool,
    pub result: Option<Result<Arc<RunningNode>, String>>,
}

/// Starts the node on a thread; the returned state is what the start-up window shows.
pub fn spawn_start(ctx: &egui::Context, opts: Options) -> Arc<Mutex<StartupShared>> {
    let shared = Arc::new(Mutex::new(StartupShared { message: "Loading...".to_owned(), percent: None, abort: false, result: None }));
    let (s2, c2) = (Arc::clone(&shared), ctx.clone());
    let progress: StartProgress = {
        let (s3, c3) = (Arc::clone(&shared), ctx.clone());
        Arc::new(move |msg: &str, pct: Option<u8>| {
            let mut s = lock(&s3);
            s.message = msg.to_owned();
            s.percent = pct;
            let go = !s.abort;
            drop(s);
            c3.request_repaint();
            go
        })
    };
    let _ = std::thread::Builder::new().name("node-start".to_owned()).spawn(move || {
        // for looking at the start-up window on a fast machine: `TENCOIN_SPLASH_HOLD_MS=3000`
        if let Some(ms) = std::env::var("TENCOIN_SPLASH_HOLD_MS").ok().and_then(|v| v.parse::<u64>().ok()) {
            progress("Loading blocks...", Some(42));
            std::thread::sleep(Duration::from_millis(ms));
        }
        let result = start(&opts, false, Some(progress)).map(Arc::new);
        lock(&s2).result = Some(result);
        c2.request_repaint();
    });
    shared
}

// ------------------------------------------------------------------------------------------------------------------ status

#[derive(Clone, Default)]
pub struct BlockInfo {
    pub height: i64,
    pub hash: String,
    pub ntx: i64,
    pub time: i64,
}

/// Everything the windows show of the node, refreshed by [`spawn_poller`].
#[derive(Clone, Default)]
pub struct Snapshot {
    pub reachable: bool,
    pub error: String,
    pub chain: Option<JsonValue>,
    pub network: Option<JsonValue>,
    pub peers: Vec<JsonValue>,
    pub banned: Vec<JsonValue>,
    pub mempool_info: Option<JsonValue>,
    pub mempool: Vec<(String, JsonValue)>,
    pub blocks: Vec<BlockInfo>,
    pub uptime: i64,
    pub revision: u64,
}

impl Snapshot {
    #[must_use]
    pub fn height(&self) -> i64 {
        self.chain.as_ref().map_or(0, |c| jv::i(c, "blocks"))
    }

    /// Percent synchronized (0..=100) and whether the node still catches up (`get_sync_progress`).
    #[must_use]
    pub fn sync(&self) -> (f64, bool) {
        match &self.chain {
            Some(c) => {
                let blocks = jv::i(c, "blocks");
                let headers = jv::i(c, "headers").max(blocks);
                let ibd = jv::get(c, "initialblockdownload").is_some_and(jv::boolean);
                // `get_sync_progress`: blocks we have against the best chain a peer has told us about; never 100 % while catching up
                let mut progress = if headers > blocks { (blocks as f64 + 1.0) / (headers as f64 + 1.0) } else { 1.0 };
                if ibd {
                    progress = progress.min(0.9999);
                }
                (progress.clamp(0.0, 1.0) * 100.0, ibd)
            }
            None => (0.0, true),
        }
    }

    /// The height of the best chain a peer has announced (`headers` of `getblockchaininfo`), never below our own.
    #[must_use]
    pub fn headers(&self) -> i64 {
        self.chain.as_ref().map_or(0, |c| jv::i(c, "headers").max(jv::i(c, "blocks")))
    }

    #[must_use]
    pub fn tip_time(&self) -> i64 {
        self.chain.as_ref().map_or(0, |c| jv::i(c, "time"))
    }

    #[must_use]
    pub fn connections(&self) -> i64 {
        self.network.as_ref().map_or(0, |n| jv::i(n, "connections"))
    }
}

/// Polls the node over its own RPC every second until it stops; `fast` (set by the window) asks for an immediate round.
pub fn spawn_poller(ctx: &egui::Context, node: &Arc<RunningNode>) -> Arc<Mutex<Snapshot>> {
    let shared = Arc::new(Mutex::new(Snapshot::default()));
    let (s2, c2, n2) = (Arc::clone(&shared), ctx.clone(), Arc::clone(node));
    let _ = std::thread::Builder::new().name("node-poll".to_owned()).spawn(move || {
        let rpc = RpcClient::for_node(&n2);
        let mut revision = 0_u64;
        let mut last_tip = (-1_i64, String::new());
        let mut blocks: Vec<BlockInfo> = Vec::new();
        let mut tick = 0_u64;
        while !n2.stop.load(std::sync::atomic::Ordering::SeqCst) {
            let mut snap = Snapshot { reachable: true, ..Snapshot::default() };
            match rpc.call("getblockchaininfo") {
                Ok(c) => {
                    let tip = (jv::i(&c, "blocks"), jv::s(&c, "bestblockhash"));
                    if tip != last_tip {
                        blocks = latest_blocks(&rpc, tip.0, 3);
                        last_tip = tip;
                    }
                    snap.chain = Some(c);
                }
                Err(e) => {
                    snap.reachable = false;
                    snap.error = e.message;
                }
            }
            if snap.reachable {
                snap.network = rpc.call("getnetworkinfo").ok();
                snap.mempool_info = rpc.call("getmempoolinfo").ok();
                snap.uptime = rpc.call("uptime").ok().and_then(|v| jv::int(&v)).unwrap_or(0);
                snap.peers = rpc.call("getpeerinfo").map(|v| jv::list(&v).to_vec()).unwrap_or_default();
                if tick % 3 == 0 {
                    snap.banned = rpc.call("listbanned").map(|v| jv::list(&v).to_vec()).unwrap_or_default();
                }
                if let Ok(JsonValue::Dict(items)) = rpc.call_words("getrawmempool", &["true".to_owned()]) {
                    snap.mempool = items.into_iter().map(|(k, v)| (k.iter().filter_map(|c| char::from_u32(*c)).collect(), v)).collect();
                }
            }
            snap.blocks = blocks.clone();
            revision += 1;
            snap.revision = revision;
            *lock(&s2) = snap;
            tick += 1;
            c2.request_repaint();
            std::thread::sleep(Duration::from_millis(1000));
        }
    });
    shared
}

fn latest_blocks(rpc: &RpcClient, tip: i64, count: i64) -> Vec<BlockInfo> {
    let mut out = Vec::new();
    for h in (0..=tip).rev().take(usize::try_from(count).unwrap_or(3)) {
        let Ok(hash) = rpc.call_words("getblockhash", &[h.to_string()]) else { break };
        let hash_text = jv::text(&hash);
        let Ok(block) = rpc.call_words("getblock", &[hash_text.clone(), "1".to_owned()]) else { break };
        out.push(BlockInfo { height: h, hash: hash_text, ntx: jv::i(&block, "nTx"), time: jv::i(&block, "time") });
    }
    out
}

// ------------------------------------------------------------------------------------------------------------------ shutdown

/// The safe shutdown running on its own thread (`ShutdownWorker`).
pub struct ShutdownShared {
    pub message: String,
    pub percent: u8,
    pub finished: Option<bool>,
}

pub fn spawn_shutdown(ctx: &egui::Context, node: Arc<RunningNode>) -> Arc<Mutex<ShutdownShared>> {
    let shared = Arc::new(Mutex::new(ShutdownShared { message: "Preparing shutdown\u{2026}".to_owned(), percent: 0, finished: None }));
    let (s2, c2) = (Arc::clone(&shared), ctx.clone());
    let _ = std::thread::Builder::new().name("node-shutdown".to_owned()).spawn(move || {
        let (s3, c3) = (Arc::clone(&s2), c2.clone());
        let ok = node.shutdown(&move |msg, pct| {
            let mut s = lock(&s3);
            s.message = msg.to_owned();
            s.percent = pct;
            drop(s);
            c3.request_repaint();
        });
        lock(&s2).finished = Some(ok);
        c2.request_repaint();
    });
    shared
}
