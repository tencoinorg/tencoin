// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! It opens the data directory, serves the JSON-RPC interface on the configured address and stops on the `stop` RPC.
//!
//! The peer-to-peer node (`p2p::node`) is started with the RPC server: it listens on the P2P port, dials saved peers and the DNS seed,
//! downloads blocks it is missing, relays transactions and answers the network commands of the RPC interface.

use super::config::{default_data_dir, ConfigManager, Value};
use crate::consensus::genesis::genesis_hash;
use crate::rpc::dispatch::{Invocation, RpcBackend, RpcFailure};
use crate::p2p::node::{P2pConfig, P2pNode};
use crate::rpc::json::JsonValue;
use crate::rpc::node_network::CONFIG_KEYS;
use crate::rpc::node_state::NodeState;
use crate::rpc::server::{serve_connection, Authenticator, ServerCtx, NODE_VERSION};
use crate::storage::blockfile::{block_file_numbers, MAX_BLOCKFILE_SIZE};
use crate::storage::blockstore::legacy_index_present;
use crate::storage::chainstate_store::ChainstateStore;
use crate::storage::fault::Faults;
use crate::storage::node::{StorageNode, REINDEX_MARKER};
use crate::storage::reindex::reindex;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Name of the sub-directory that holds this node's own block store and chainstate inside a legacy foreign data directory.
pub const RUST_STORE_DIR: &str = "rust";

/// Does `dir` hold a legacy LevelDB block index or chainstate that this node must not overwrite?
#[must_use]
pub fn is_legacy_datadir(dir: &Path) -> bool {
    legacy_index_present(&dir.join("blocks")) || ChainstateStore::holds_legacy_database(&dir.join("chainstate"))
}

/// Where this node keeps its block store and chainstate for the data directory `dir`: `dir` itself, except in a legacy
/// foreign data directory, where existing files stay untouched and the node uses `dir/rust` (block files are imported
/// once, read-only). Everything else (configuration, `auth.json`, wallets, peers, log) is shared as it is.
#[must_use]
pub fn storage_dir_for(dir: &Path) -> PathBuf {
    if is_legacy_datadir(dir) {
        dir.join(RUST_STORE_DIR)
    } else {
        dir.to_path_buf()
    }
}

/// The command line.
#[derive(Debug, Default, Clone)]
pub struct Options {
    pub help: bool,
    pub version: bool,
    pub datadir: Option<PathBuf>,
    pub port: Option<i64>,
    pub rpcport: Option<i64>,
    pub rpcbind: Option<String>,
    pub maxconnections: Option<i64>,
    pub debug: bool,
    pub reindex: bool,
    pub reindex_chainstate: bool,
    /// `-par=<n>`: threads that check signatures (0 = automatic, negative = that many cores stay free); the configuration key `par` when absent.
    pub par: Option<i64>,
    /// Directories with `blk*.dat` files to import (rebuilds the block index and the chainstate from them).
    pub import_blocks: Vec<PathBuf>,
}

pub const HELP: &str = "Tencoin Core - Full node for Tencoin cryptocurrency

Usage:
    tencoind [OPTIONS]
    tencoin-cli <command> [params]

Options:
    --help, -h              Show this help message
    --version, -V           Print version and exit
    --daemon, -d            Run as daemon (accepted; this program has no GUI)
    --datadir, -D DIR       Specify data directory
    --port, -p PORT         P2P port (default: 10110)
    --rpcport, -r PORT      RPC port (default: 10111)
    --rpcbind IP            Bind RPC to specific IP (default: 127.0.0.1)
    --maxconnections, -m N  Maximum number of peer connections
    --debug                 Enable debug logging
    --reindex               Rebuild the block index and the chainstate from the block files
    --reindex-chainstate    Rebuild only the chainstate (the UTXO set)
    -par=N, --par N         Threads that check signatures: 0 = automatic (one per core, the default), N > 0 = N threads,
                            N < 0 = leave that many cores free, 1 = no parallel checking
    --import-blocks DIR     Rebuild the block index and the chainstate from the blk*.dat files of DIR (repeatable)
";

/// # Errors
/// An unknown option or a missing / bad value.
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut i = 0;
    while i < args.len() {
        let raw = args[i].as_str();
        // Bitcoin Core's spelling `-par=<n>`
        if let Some(v) = raw.strip_prefix("-par=") {
            o.par = Some(v.trim().parse::<i64>().map_err(|_| format!("argument -par: invalid int value: '{v}'"))?);
            i += 1;
            continue;
        }
        let (name, inline) = match raw.split_once('=') {
            Some((n, v)) if raw.starts_with("--") => (n, Some(v.to_owned())),
            _ => (raw, None),
        };
        let value = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("argument {name}: expected one argument"))
        };
        let number = |s: String| -> Result<i64, String> {
            s.trim().parse::<i64>().map_err(|_| format!("argument {name}: invalid int value: '{s}'"))
        };
        match name {
            "--help" | "-h" => o.help = true,
            "--version" | "-V" => o.version = true,
            "--daemon" | "-d" | "--gui" | "-g" | "--cli" | "-c" => {}
            "--datadir" | "-D" => o.datadir = Some(PathBuf::from(value(&mut i)?)),
            "--port" | "-p" => o.port = Some(number(value(&mut i)?)?),
            "--rpcport" | "-r" => o.rpcport = Some(number(value(&mut i)?)?),
            "--rpcbind" => o.rpcbind = Some(value(&mut i)?),
            "--maxconnections" | "-m" => o.maxconnections = Some(number(value(&mut i)?)?),
            "--debug" => o.debug = true,
            "--par" | "-par" => o.par = Some(number(value(&mut i)?)?),
            "--reindex" => o.reindex = true,
            "--reindex-chainstate" => o.reindex_chainstate = true,
            "--import-blocks" => o.import_blocks.push(PathBuf::from(value(&mut i)?)),
            other => return Err(format!("unrecognized arguments: {other}")),
        }
        i += 1;
    }
    Ok(o)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// The log: standard output (when there is one) and `tencoin.log`.
struct Log {
    file: Option<std::fs::File>,
    /// `false` inside the GUI: there is no console to write to.
    console: bool,
}

impl Log {
    fn line(&mut self, level: &str, msg: &str) {
        let text = format!("{} [{level}] {msg}", unix_now());
        if self.console {
            // never `println!`: it panics when the program has no console (a Windows GUI program)
            let _ = writeln!(std::io::stdout(), "{text}");
        }
        if let Some(f) = self.file.as_mut() {
            let _ = writeln!(f, "{text}");
        }
    }
}

/// The RPC backend of the daemon: the node state plus what only the owner of the node knows (clock, uptime, disk, shutdown).
struct Backend {
    state: Arc<Mutex<NodeState>>,
    p2p: Option<P2pNode>,
    started: Instant,
    blocks_dir: PathBuf,
    stop: Arc<AtomicBool>,
    /// `getblockchaininfo`'s `size_on_disk` is a directory scan: done at most every 5 s, not for every call of a window that polls.
    size_cache: Mutex<(Option<Instant>, u64)>,
}

impl Backend {
    fn cached_size(&self) -> u64 {
        let mut c = self.size_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if c.0.map_or(true, |t| t.elapsed() >= Duration::from_secs(5)) {
            c.1 = blocks_size(&self.blocks_dir);
            c.0 = Some(Instant::now());
        }
        c.1
    }
}

fn blocks_size(dir: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("blk") && n.ends_with(".dat")
        })
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

impl RpcBackend for Backend {
    fn call(&mut self, inv: &Invocation) -> Result<JsonValue, RpcFailure> {
        // the network commands are answered from the live P2P node
        if let Some(p2p) = &self.p2p {
            if let Some(answer) = super::network_rpc::handle(p2p, inv) {
                return answer;
            }
        }
        let size = self.cached_size();
        // Read BEFORE the state lock is taken (the peer book has its own lock).
        let (remote, syncing) = self.p2p.as_ref().map_or((0, false), |p| (p.best_remote_height(), p.sync_in_progress()));
        let answer = {
            let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let env = st.env_mut();
            env.now = unix_now();
            env.uptime_secs = self.started.elapsed().as_secs_f64();
            env.shutdown_attached = true;
            env.size_on_disk = size;
            env.best_remote_height = remote;
            env.sync_in_progress = syncing;
            let a = st.call(inv);
            if st.stop_requested() {
                self.stop.store(true, Ordering::SeqCst);
            }
            a
        };
        if let (Some(p2p), Ok(JsonValue::Str(hash_text))) = (&self.p2p, &answer) {
            let hex: String = hash_text.iter().filter_map(|c| char::from_u32(*c)).collect();
            if let Some(h) = crate::p2p::identity::unhex32(&hex) {
                match inv.func {
                    "send_raw_transaction" => {
                        let tx = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).p2p_get_transaction(&h);
                        if let Some(tx) = tx {
                            p2p.announce_transaction(&tx);
                        }
                    }
                    "submit_block" => p2p.announce_block(h),
                    _ => {}
                }
            }
        }
        answer
    }
}

/// What the node reports while it starts: `(step, percent)`. Returning `false` abandons the start-up (the user closed the window).
pub type StartProgress = Arc<dyn Fn(&str, Option<u8>) -> bool + Send + Sync>;

/// A node that is running inside this process (the GUI) or in `tencoind`.
pub struct RunningNode {
    pub data_dir: PathBuf,
    pub state: Arc<Mutex<NodeState>>,
    pub stop: Arc<AtomicBool>,
    pub p2p: P2pNode,
    pub rpc_port: i64,
    /// What a client of THIS node passes to `tencoin-cli` (`-rpcport=`, and `-rpctoken=` or `-rpcuser=` / `-rpcpassword=`): the live
    /// credentials and the real port, so a window that runs the node never depends on `auth.json` or `rpc.port` on disk matching.
    pub client_args: Vec<String>,
    pub started: Instant,
    /// UNIX time (seconds) at which the node started: fixed once, so a display of it can never "tick".
    pub started_unix: i64,
    log: Arc<Mutex<Log>>,
    server: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl RunningNode {
    /// Asks the node to stop (the same flag the `stop` RPC sets).
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    fn log_line(&self, level: &str, msg: &str) {
        self.log.lock().unwrap_or_else(std::sync::PoisonError::into_inner).line(level, msg);
    }

    /// The ordered safe shutdown (`GracefulShutdown.STEPS`); `report(message, percent)` after each step.
    pub fn shutdown(&self, report: &dyn Fn(&str, u8)) -> bool {
        const STEPS: [&str; 9] = [
            "Notifying network peers\u{2026}",
            "Stopping P2P connections\u{2026}",
            "Stopping RPC server\u{2026}",
            "Flushing mempool database\u{2026}",
            "Flushing chainstate (UTXO set)\u{2026}",
            "Saving peer database\u{2026}",
            "Syncing block files and block index\u{2026}",
            "Cleaning index directory\u{2026}",
            "Shutdown complete.",
        ];
        let pct = |i: usize| u8::try_from(i * 100 / STEPS.len()).unwrap_or(100);
        let mut ok = true;
        self.log_line("INFO", "Shutting down...");
        report(STEPS[0], pct(0));
        std::thread::sleep(Duration::from_millis(150));
        report(STEPS[1], pct(1));
        self.p2p.stop();
        report(STEPS[2], pct(2));
        self.stop.store(true, Ordering::SeqCst);
        let handle = self.server.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        report(STEPS[3], pct(3));
        report(STEPS[4], pct(4));
        {
            let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.node_mut().checkpoint(&Faults::none()).is_err() {
                ok = false;
                self.log_line("WARNING", "the chainstate snapshot could not be written");
            }
        }
        report(STEPS[5], pct(5));
        report(STEPS[6], pct(6));
        report(STEPS[7], pct(7));
        self.log_line("INFO", "Node stopped");
        report(STEPS[8], 100);
        ok
    }
}

/// Starts the node and returns at once; the RPC server runs on its own thread. `progress` hears every start-up step.
///
/// # Errors
/// The text of what prevented the start (also "Start-up abandoned" when `progress` returned `false`).
pub fn start(opts: &Options, console: bool, progress: Option<StartProgress>) -> Result<RunningNode, String> {
    let say = |msg: &str, pct: Option<u8>| -> Result<(), String> {
        match &progress {
            Some(p) if !p(msg, pct) => Err("Start-up abandoned".to_owned()),
            _ => Ok(()),
        }
    };
    say("Loading configuration...", None)?;
    let data_dir = opts.datadir.clone().unwrap_or_else(default_data_dir);
    std::fs::create_dir_all(data_dir.join("indexes")).map_err(|e| format!("data directory: {e}"))?;
    std::fs::create_dir_all(data_dir.join("blocks")).map_err(|e| format!("data directory: {e}"))?;
    let mut config = ConfigManager::new(&data_dir).map_err(|e| format!("configuration: {e}"))?;
    if let Some(p) = opts.port {
        config.set_value("p2p_port", Value::Int(p));
    }
    if let Some(p) = opts.rpcport {
        config.set_value("rpc_port", Value::Int(p));
    }
    if let Some(b) = &opts.rpcbind {
        config.set_value("rpc_bind", Value::Str(b.clone()));
    }
    if let Some(m) = opts.maxconnections {
        config.set_value("max_connections", Value::Int(m));
    }
    if opts.debug {
        config.set_value("log_level", Value::Str("DEBUG".to_owned()));
    }
    config.set_value("daemon", Value::Bool(console));
    config.set_value("gui_enabled", Value::Bool(!console));
    config.save().map_err(|e| format!("configuration: {e}"))?;
    config.reindex = opts.reindex;
    config.reindex_chainstate = opts.reindex_chainstate;
    let problems = config.validate();
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(config.data_dir.join(config.get_str("log_file_name", "tencoin.log")))
        .ok();
    let log = Arc::new(Mutex::new(Log { file: log_file, console }));
    let log_line = |level: &str, msg: &str| log.lock().unwrap_or_else(std::sync::PoisonError::into_inner).line(level, msg);
    log_line("INFO", "Starting Tencoin Core daemon...");

    // ---- the chain
    let genesis = genesis_hash().ok_or("the built-in genesis block is unavailable")?;
    say("Loading block index...", None)?;
    let store_dir = storage_dir_for(&config.data_dir);
    let side_store = store_dir != config.data_dir;
    std::fs::create_dir_all(store_dir.join("blocks")).map_err(|e| format!("data directory: {e}"))?;
    let old_blocks = config.data_dir.join("blocks");
    let has_old_blocks = side_store && block_file_numbers(&old_blocks).map(|v| !v.is_empty()).unwrap_or(false);
    let first_import = has_old_blocks
        && (store_dir.join(REINDEX_MARKER).exists() || !store_dir.join("blocks").join("rust-index.log").exists());
    if side_store {
        log_line("INFO", &format!("Legacy data directory detected: this node keeps its own files in {}", store_dir.display()));
    }
    let node: StorageNode = if first_import {
        say("Importing blocks from the existing data directory...", None)?;
        log_line("INFO", "Importing existing block files (read-only); original files are not changed...");
        let (node, rep) = reindex(&store_dir, &[old_blocks.clone()], MAX_BLOCKFILE_SIZE, genesis, &Faults::none())
            .map_err(|e| format!("import of existing blocks failed: {e}"))?;
        log_line("INFO", &format!("Import done: {} block(s) found, chain of {} block(s)", rep.found, rep.chain_len));
        node
    } else if config.reindex || config.reindex_chainstate || !opts.import_blocks.is_empty() {
        say("Reindexing blocks on disk...", None)?;
        log_line("INFO", "Rebuilding the block index and the chainstate from the block files...");
        let (node, rep) = reindex(&store_dir, &opts.import_blocks, MAX_BLOCKFILE_SIZE, genesis, &Faults::none())
            .map_err(|e| format!("reindex failed: {e}"))?;
        log_line(
            "INFO",
            &format!(
                "Reindex done: {} file(s), {} block(s) found, chain of {} block(s), {} dropped",
                rep.files_scanned, rep.found, rep.chain_len, rep.dropped
            ),
        );
        node
    } else {
        say("Loading chainstate...", None)?;
        let (node, _report) = StorageNode::open_canonical(&store_dir, MAX_BLOCKFILE_SIZE)
            .map_err(|e| format!("cannot open the data directory: {e}"))?;
        node
    };
    say("Loading blocks...", Some(0))?;
    let state = {
        let progress = progress.clone();
        let mut abandoned = false;
        let st = NodeState::new_with_progress(node, &mut |done, total| {
            if let Some(p) = &progress {
                let pct = u8::try_from((done * 100 / total.max(1)).min(100)).unwrap_or(100);
                if !p("Loading blocks...", Some(pct)) {
                    abandoned = true;
                }
            }
        });
        if abandoned {
            return Err("Start-up abandoned".to_owned());
        }
        Arc::new(Mutex::new(st))
    };
    // ---- signature checking threads (`-par`)
    let par_setting = opts.par.unwrap_or_else(|| config.get_int("par", 0));
    let par_threads = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).p2p_set_par(par_setting);
    let par_mode = if par_setting == 0 {
        "automatic".to_owned()
    } else if par_setting < 0 {
        format!("{} core(s) left free", -par_setting)
    } else {
        "as set".to_owned()
    };
    log_line(
        "INFO",
        &format!(
            "Script verification: par={par_setting} ({par_mode}) -> {par_threads} thread(s), {} worker(s) plus the validating thread{}",
            par_threads.saturating_sub(1),
            if par_threads > 1 { "; blocks that arrive together are checked as a batch" } else { "; every block is checked inline" }
        ),
    );
    say("Loading mempool...", None)?;
    let stop = Arc::new(AtomicBool::new(false));

    // ---- the peer-to-peer node
    say("Initializing P2P...", None)?;
    let mut services = 0_u64;
    let mut services_off = Vec::new();
    for (key, bit) in CONFIG_KEYS {
        if config.get_bool(key, true) {
            services |= bit;
        } else {
            services_off.push(key.to_owned());
        }
    }
    let p2p_port = u16::try_from(config.get_int("p2p_port", 10110)).map_err(|_| "bad P2P port".to_owned())?;
    say("Loading P2P addresses...", None)?;
    let p2p = P2pNode::new(
        P2pConfig {
            p2p_port,
            max_connections: usize::try_from(config.get_int("max_connections", 40)).unwrap_or(40),
            dns_seed_enabled: config.get_bool("dns_seed_enabled", true),
            dns_seed: config.get_str("dns_seed", "seed.tencoin.org"),
            services,
            services_off,
            user_agent: format!("/Tencoin:{NODE_VERSION}/"),
            data_dir: config.data_dir.clone(),
            listen: true,
        },
        Arc::clone(&state),
    );
    say("Loading banlist...", None)?;
    let started = Instant::now();
    let started_unix = unix_now();
    let backend = Backend {
        state: Arc::clone(&state),
        p2p: Some(p2p.clone()),
        started,
        blocks_dir: store_dir.join("blocks"),
        stop: Arc::clone(&stop),
        size_cache: Mutex::new((None, 0)),
    };
    let ctx = Arc::new(Mutex::new(ServerCtx {
        auth: Authenticator::new(config.auth_config()),
        backend: Box::new(backend),
    }));

    // ---- the RPC server
    say("Initializing RPC server...", None)?;
    let bind = config.get_str("rpc_bind", "127.0.0.1");
    let port = config.get_int("rpc_port", 10111);
    let listener = TcpListener::bind((bind.as_str(), u16::try_from(port).map_err(|_| "bad RPC port".to_owned())?))
        .map_err(|e| format!("cannot bind the RPC port {bind}:{port}: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let actual = listener.local_addr().map_or(port, |a| i64::from(a.port()));
    let _ = std::fs::write(config.data_dir.join("rpc.port"), actual.to_string());
    let auth = config.auth_config();
    let mut client_args = vec![format!("-rpcport={actual}")];
    if auth.auth_type == "token" {
        client_args.push(format!("-rpctoken={}", auth.token.clone().unwrap_or_default()));
    } else {
        client_args.push(format!("-rpcuser={}", auth.user.clone().unwrap_or_default()));
        client_args.push(format!("-rpcpassword={}", auth.password.clone().unwrap_or_default()));
    }
    log_line("INFO", &format!("Data directory: {}", config.data_dir.display()));
    log_line("INFO", &format!("P2P port: {p2p_port}"));
    log_line("INFO", &format!("RPC port: {actual}"));
    say("Starting P2P node...", None)?;
    p2p.start();
    say("Starting RPC server...", None)?;
    let server_stop = Arc::clone(&stop);
    let server_log = Arc::clone(&log);
    let handle = std::thread::Builder::new()
        .name("rpc-server".to_owned())
        .spawn(move || {
            while !server_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, addr)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                        let ctx = Arc::clone(&ctx);
                        std::thread::spawn(move || serve_connection(stream, &addr.ip().to_string(), &ctx));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                    Err(e) => {
                        server_log.lock().unwrap_or_else(std::sync::PoisonError::into_inner).line("ERROR", &format!("accept failed: {e}"));
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        })
        .map_err(|e| format!("cannot start the RPC thread: {e}"))?;
    log_line("INFO", "Tencoin Core Daemon Started");
    Ok(RunningNode {
        data_dir: config.data_dir.clone(),
        state,
        stop,
        p2p,
        rpc_port: actual,
        client_args,
        started,
        started_unix,
        log,
        server: Mutex::new(Some(handle)),
    })
}

/// Runs the node until `stop`.
///
/// # Errors
/// The text of what prevented the start.
pub fn run(opts: &Options) -> Result<(), String> {
    if opts.help {
        let _ = writeln!(std::io::stdout(), "{HELP}");
        return Ok(());
    }
    if opts.version {
        let _ = writeln!(std::io::stdout(), "Tencoin Core version {NODE_VERSION}");
        return Ok(());
    }
    let node = start(opts, true, None)?;
    while !node.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
    }
    // let the answer of `stop` reach its client
    std::thread::sleep(Duration::from_millis(500));
    node.shutdown(&|_, _| {});
    Ok(())
}
