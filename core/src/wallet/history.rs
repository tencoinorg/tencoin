// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The history is BUILT FROM THE CHAIN, never from "the user pressed Send in this program".

use super::hd_db::{quoted_value, UtxoSource};
use super::payload::to_hex;
use super::textutil::now_secs;
use super::tcb::{open_tcb, Db, DbError};
use super::tcm::{field, rows_of, Row};
use crate::consensus::address::{hash160_to_bech32, Network};
use crate::consensus::hash::sha256;
use crate::consensus::params::COINBASE_MATURITY;
use crate::consensus::tmsg::is_tmsg_tx;
use crate::consensus::tx::{Condition, Transaction, TxOut};
use crate::rpc::json::{loads, JsonValue};
use crate::rpc::script_decode::extract_address_from_script;
use rusqlite::types::Value;
use rusqlite::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const KIND_MINED: &str = "mined";
pub const KIND_RECEIVE: &str = "receive";
pub const KIND_SEND: &str = "send";
pub const KIND_SELF: &str = "self";
pub const KINDS: [&str; 4] = [KIND_MINED, KIND_RECEIVE, KIND_SEND, KIND_SELF];

pub const STATUS_PENDING: &str = "pending";
pub const STATUS_CONFIRMED: &str = "confirmed";
pub const STATUS_CONFLICTED: &str = "conflicted";

/// A pending transaction must be missing for this long before it is "conflicted".
pub const PENDING_GRACE_SECONDS: i64 = 120;
pub const COMMIT_EVERY_BLOCKS: i64 = 200;
pub const PASS_INTERVAL_SECONDS: f64 = 5.0;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS transactions (
    txid         TEXT PRIMARY KEY,
    kind         TEXT    NOT NULL,
    net          INTEGER NOT NULL,
    fee          INTEGER,
    height       INTEGER,
    block_hash   TEXT,
    block_time   INTEGER NOT NULL DEFAULT 0,
    first_seen   INTEGER NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'pending',
    from_addrs   TEXT    NOT NULL DEFAULT '[]',
    to_addrs     TEXT    NOT NULL DEFAULT '[]',
    wallet_addrs TEXT    NOT NULL DEFAULT '[]',
    is_tmsg      INTEGER NOT NULL DEFAULT 0,
    is_coinbase  INTEGER NOT NULL DEFAULT 0,
    comment      TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_transactions_height ON transactions(height);
CREATE INDEX IF NOT EXISTS idx_transactions_status ON transactions(status);

CREATE TABLE IF NOT EXISTS wallet_outputs (
    txid     TEXT    NOT NULL,
    n        INTEGER NOT NULL,
    script   TEXT    NOT NULL,
    value    INTEGER NOT NULL,
    address  TEXT    NOT NULL DEFAULT '',
    spent_by TEXT,
    PRIMARY KEY (txid, n)
);
CREATE INDEX IF NOT EXISTS idx_wallet_outputs_spent ON wallet_outputs(spent_by);

CREATE TABLE IF NOT EXISTS scan_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- scriptPubKeys (hex) the history already covers
CREATE TABLE IF NOT EXISTS scanned_scripts (
    script TEXT PRIMARY KEY
);

-- where a spend came from: 'local' = made by this program, 'other' = found on the chain and already handled
CREATE TABLE IF NOT EXISTS device_txids (
    txid   TEXT PRIMARY KEY,
    origin TEXT NOT NULL
);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryFailure {
    pub class: String,
    pub message: String,
}

impl HistoryFailure {
    fn cancelled() -> Self {
        Self { class: "HistoryCancelled".to_owned(), message: "cancelled".to_owned() }
    }

    fn is_cancelled(&self) -> bool {
        self.class == "HistoryCancelled"
    }
}

impl From<DbError> for HistoryFailure {
    fn from(e: DbError) -> Self {
        Self { class: e.class, message: e.message }
    }
}

impl From<rusqlite::Error> for HistoryFailure {
    fn from(e: rusqlite::Error) -> Self {
        DbError::from(e).into()
    }
}

type Res<T> = Result<T, HistoryFailure>;

fn overflow() -> HistoryFailure {
    HistoryFailure { class: "OverflowError".to_owned(), message: "integer is too large to convert to SQLite INTEGER".to_owned() }
}

fn to_i64(v: i128) -> Res<i64> {
    i64::try_from(v).map_err(|_| overflow())
}

// ------------------------------------------------------------------------------------------------------------ the .tch file

/// An open `.tch`.
pub struct Tch {
    pub db: Db,
}

/// `open_tch(path)`: creates the file (empty) when it does not exist yet.
///
/// # Errors
/// The SQLite error.
pub fn open_tch(path: &Path) -> Result<Tch, DbError> {
    let db = Db::connect_wal(path)?;
    db.executescript(SCHEMA)?;
    db.commit()?;
    Ok(Tch { db })
}

/// `is_tch_file(path)`: a usable `.tch` (checked before a backup's `.tch` is adopted).
#[must_use]
pub fn is_tch_file(path: &Path) -> bool {
    let Ok(conn) = Connection::open(path) else {
        return false;
    };
    let Ok(rows) = rows_of(&conn, "SELECT name FROM sqlite_master WHERE type='table'", &[]) else {
        return false;
    };
    let tables: BTreeSet<String> = rows.iter().filter_map(|r| if let Value::Text(t) = field(r, "name") { Some(t.clone()) } else { None }).collect();
    ["transactions", "wallet_outputs", "scan_state"].iter().all(|t| tables.contains(*t))
}

pub(super) struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub(super) fn new() -> std::io::Result<Self> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!("tencoin-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir_all(&p)?;
        Ok(Self(p))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Copy `path` and its `-wal` / `-shm` side files (when present) into `local` and its `-wal` / `-shm`.
pub(super) fn copy_with_sides(source: &Path, local: &Path) -> std::io::Result<()> {
    std::fs::copy(source, local)?;
    for suffix in ["-wal", "-shm"] {
        let mut side = source.as_os_str().to_owned();
        side.push(suffix);
        let side = std::path::PathBuf::from(side);
        if side.is_file() {
            let mut to = local.as_os_str().to_owned();
            to.push(suffix);
            std::fs::copy(&side, std::path::PathBuf::from(to))?;
        }
    }
    Ok(())
}

pub(super) fn backup_into(src: &Connection, dest: &Path) -> Result<(), DbError> {
    if dest.exists() && std::fs::metadata(dest).map_or(false, |m| m.len() == 0) {
        let _ = std::fs::remove_file(dest);
    }
    let text = dest.to_string_lossy().into_owned();
    src.execute("VACUUM INTO ?1", params![text])?;
    Ok(())
}

/// `adopt_backup(tcw_source, dest_tch)`: if a `.tch` sits next to the backed-up `.tcw` (same name), copy it to `dest_tch` so the user's
/// comments come back. `true` when one was adopted.
///
/// # Errors
/// The SQLite or file error of the copy.
pub fn adopt_backup(tcw_source: &Path, dest_tch: &Path) -> Result<bool, DbError> {
    let source = tcw_source.with_extension("tch");
    if !source.is_file() {
        return Ok(false);
    }
    let io = |e: std::io::Error| DbError::new("OSError", e.to_string());
    let tmp = TempDir::new().map_err(io)?;
    let local = tmp.0.join("source.tch");
    copy_with_sides(&source, &local).map_err(io)?;
    if !is_tch_file(&local) {
        return Ok(false);
    }
    let src = Connection::open(&local)?;
    backup_into(&src, dest_tch)?;
    let _ = src.close();
    Ok(true)
}

impl Tch {
    fn c(&self) -> &Connection {
        &self.db.conn
    }

    /// # Errors
    /// The SQLite error.
    pub fn commit(&self) -> Result<(), DbError> {
        self.db.commit()
    }

    /// # Errors
    /// The SQLite error.
    pub fn rollback(&self) -> Result<(), DbError> {
        self.db.rollback()
    }

    pub fn close(self) {
        self.db.close();
    }

    fn exec(&self, sql: &str, ps: &[Value]) -> Result<usize, DbError> {
        self.db.begin_if_needed()?;
        Ok(self.c().execute(sql, rusqlite::params_from_iter(ps.iter()))?)
    }

    fn rows(&self, sql: &str, ps: &[Value]) -> Result<Vec<Row>, DbError> {
        rows_of(self.c(), sql, ps)
    }

    /// # Errors
    /// The SQLite error.
    pub fn get_state(&self, key: &str) -> Result<Option<String>, DbError> {
        let rows = self.rows("SELECT value FROM scan_state WHERE key = ?", &[key.to_owned().into()])?;
        Ok(rows.first().map(|r| match field(r, "value") {
            Value::Text(t) => t.clone(),
            Value::Integer(i) => i.to_string(),
            _ => String::new(),
        }))
    }

    /// # Errors
    /// The SQLite error.
    pub fn set_state(&self, key: &str, value: &str) -> Result<(), DbError> {
        self.exec(
            "INSERT INTO scan_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            &[key.to_owned().into(), value.to_owned().into()],
        )?;
        Ok(())
    }

    /// `list_transactions(conn, limit, include_conflicted)`: newest first.
    ///
    /// # Errors
    /// The SQLite error.
    pub fn list_transactions(&self, limit: Option<i64>, include_conflicted: bool) -> Result<Vec<Row>, DbError> {
        let mut q = String::from("SELECT * FROM transactions ");
        if !include_conflicted {
            q.push_str("WHERE status != 'conflicted' ");
        }
        q.push_str("ORDER BY CASE WHEN height IS NULL THEN first_seen ELSE block_time END DESC, rowid DESC");
        let mut ps: Vec<Value> = Vec::new();
        if let Some(l) = limit.filter(|l| *l != 0) {
            q.push_str(" LIMIT ?");
            ps.push(l.into());
        }
        self.rows(&q, &ps)
    }

    /// `get_transaction(conn, txid)`.
    ///
    /// # Errors
    /// The SQLite error.
    pub fn get_transaction(&self, txid: &str) -> Result<Option<Row>, DbError> {
        Ok(self.rows("SELECT * FROM transactions WHERE txid = ?", &[txid.to_owned().into()])?.into_iter().next())
    }

    /// `set_comment(conn, txid, comment)`: the comment is stripped; `true` when a row was changed.
    ///
    /// # Errors
    /// The SQLite error.
    pub fn set_comment(&self, txid: &str, comment: &str) -> Result<bool, DbError> {
        let n = self.exec("UPDATE transactions SET comment = ? WHERE txid = ?", &[super::textutil::strip(comment).to_owned().into(), txid.to_owned().into()])?;
        self.commit()?;
        Ok(n > 0)
    }

    /// `note_local_tx(conn, txid)`: this program made (broadcast) `txid`.
    ///
    /// # Errors
    /// The SQLite error.
    pub fn note_local_tx(&self, txid: &str) -> Result<(), DbError> {
        self.exec("INSERT OR REPLACE INTO device_txids (txid, origin) VALUES (?, 'local')", &[txid.to_owned().into()])?;
        self.commit()
    }

    /// `count_transactions(conn)`.
    ///
    /// # Errors
    /// The SQLite error.
    pub fn count_transactions(&self) -> Result<i64, DbError> {
        Ok(self.c().query_row("SELECT COUNT(*) FROM transactions", [], |r| r.get::<_, i64>(0))?)
    }
}

/// `count_in_file(path)`.
///
/// # Errors
/// The SQLite error.
pub fn count_in_file(path: &Path) -> Result<i64, DbError> {
    let t = open_tch(path)?;
    let n = t.count_transactions();
    t.close();
    n
}

// ------------------------------------------------------------------------------------------------- what the GUI needs to show a row

pub fn row_int(row: &Row, key: &str) -> Option<i64> {
    match field(row, key) {
        Value::Integer(i) => Some(*i),
        _ => None,
    }
}

pub fn row_text(row: &Row, key: &str) -> Option<String> {
    match field(row, key) {
        Value::Text(t) => Some(t.clone()),
        _ => None,
    }
}

/// `json_list(text)`: the strings of a stored JSON list (`[]` for anything else).
#[must_use]
pub fn json_list(text: Option<&str>) -> Vec<String> {
    let t = match text {
        Some(t) if !t.is_empty() => t,
        _ => "[]",
    };
    let Ok(JsonValue::List(items)) = loads(t) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|v| match v {
            JsonValue::Str(s) => s.iter().filter_map(|c| char::from_u32(*c)).collect(),
            JsonValue::Int(i) => i.to_string(),
            JsonValue::Bool(true) => "True".to_owned(),
            JsonValue::Bool(false) => "False".to_owned(),
            _ => "None".to_owned(),
        })
        .collect()
}

#[must_use]
pub fn dumps_strs(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                c if (' '..='~').contains(&c) => out.push(c),
                c => {
                    let mut buf = [0_u16; 2];
                    for u in c.encode_utf16(&mut buf) {
                        out.push_str(&format!("\\u{u:04x}"));
                    }
                }
            }
        }
        out.push('"');
    }
    out.push(']');
    out
}

/// `confirmations(row, tip_height)`.
#[must_use]
pub fn confirmations(row: &Row, tip_height: i64) -> i64 {
    let Some(height) = row_int(row, "height") else {
        return 0;
    };
    if row_text(row, "status").as_deref() != Some(STATUS_CONFIRMED) {
        return 0;
    }
    (tip_height - height + 1).max(0)
}

/// `is_immature(row, tip_height)`: a mined (coinbase) row is immature for `COINBASE_MATURITY` blocks.
#[must_use]
pub fn is_immature(row: &Row, tip_height: i64) -> bool {
    row_int(row, "is_coinbase").unwrap_or(0) != 0 && row_text(row, "status").as_deref() == Some(STATUS_CONFIRMED) && confirmations(row, tip_height) <= i64::try_from(COINBASE_MATURITY).unwrap_or(i64::MAX)
}

/// `row_time(row)`.
#[must_use]
pub fn row_time(row: &Row) -> i64 {
    if row_int(row, "height").is_some() {
        let bt = row_int(row, "block_time").unwrap_or(0);
        if bt != 0 {
            return bt;
        }
    }
    row_int(row, "first_seen").unwrap_or(0)
}

/// `short_address(address)`: 22 characters or fewer are kept whole.
#[must_use]
pub fn short_address(address: &str) -> String {
    let chars: Vec<char> = address.chars().collect();
    if chars.len() <= 22 {
        return address.to_owned();
    }
    let head: String = chars[..10].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{head}...{tail}")
}

/// `kind_title(row)`.
#[must_use]
pub fn kind_title(row: &Row) -> String {
    let kind = match field(row, "kind") {
        Value::Text(t) => Some(t.clone()),
        _ => None,
    };
    match kind.as_deref() {
        Some(KIND_MINED) => "Mined".to_owned(),
        Some(KIND_RECEIVE) => "Received".to_owned(),
        Some(KIND_SEND) => "Sent".to_owned(),
        Some(KIND_SELF) => "Payment to yourself".to_owned(),
        Some(k) => k.to_owned(),
        None => "None".to_owned(),
    }
}

/// `describe(row, labels)`: the text next to a transaction.
#[must_use]
pub fn describe(row: &Row, labels: &BTreeMap<String, String>) -> String {
    let comment = super::textutil::strip(&row_text(row, "comment").unwrap_or_default()).to_owned();
    if !comment.is_empty() {
        return comment;
    }
    let kind = row_text(row, "kind");
    let mut text = match kind.as_deref() {
        Some(KIND_MINED) => "Mined".to_owned(),
        Some(KIND_SELF) => "Payment to yourself".to_owned(),
        Some(KIND_RECEIVE) => {
            let own = json_list(row_text(row, "wallet_addrs").as_deref());
            let first = own.first().cloned().unwrap_or_default();
            let label = super::textutil::strip(labels.get(&first).map_or("", String::as_str));
            let mut text = if label.is_empty() { if first.is_empty() { "Received".to_owned() } else { short_address(&first) } } else { label.to_owned() };
            if own.len() > 1 {
                text.push_str(&format!(" (+{})", own.len() - 1));
            }
            if label.is_empty() && !first.is_empty() {
                text = format!("Received with {text}");
            }
            text
        }
        _ => {
            let dest = json_list(row_text(row, "to_addrs").as_deref());
            if let Some(d) = dest.first() {
                let mut text = format!("Sent to {}", short_address(d));
                if dest.len() > 1 {
                    text.push_str(&format!(" (+{})", dest.len() - 1));
                }
                text
            } else {
                "Sent".to_owned()
            }
        }
    };
    if row_int(row, "is_tmsg").unwrap_or(0) != 0 {
        text.push_str("  [message]");
    }
    text
}

// ----------------------------------------------------------------------------------------------------- the wallet as the scanner sees it

/// `script_to_address(script)`: the address of a scriptPubKey, including P2WSH (which `extract_address_from_script` does not do).
#[must_use]
pub fn script_to_address(script: &[u8]) -> Option<String> {
    if let Some(a) = extract_address_from_script(script) {
        return Some(a);
    }
    if script.len() == 34 && script[0] == 0x00 && script[1] == 0x20 {
        return hash160_to_bech32(&script[2..], Network::MAINNET.hrp, 0).ok().filter(|a| !a.is_empty());
    }
    None
}

/// `WalletView`.
#[derive(Debug, Clone)]
pub struct WalletView {
    pub scripts: BTreeSet<Vec<u8>>,
    pub address_of: BTreeMap<Vec<u8>, String>,
    pub labels: BTreeMap<String, String>,
    /// Identifies the wallet this history belongs to.
    pub key: String,
}

/// `load_wallet_view(tcb_path)`.
///
/// # Errors
/// The SQLite error, or a stored script that is not hex.
pub fn load_wallet_view(tcb_path: &Path) -> Res<WalletView> {
    let conn = open_tcb(tcb_path)?;
    let rows = conn.list_addresses(None, None);
    let xpubs = conn.get_all_account_xpubs();
    conn.close();
    let (rows, xpubs) = (rows?, xpubs?);
    let mut view = WalletView { scripts: BTreeSet::new(), address_of: BTreeMap::new(), labels: BTreeMap::new(), key: String::new() };
    for row in rows {
        let script = super::textutil::bytes_fromhex(&row.script_pubkey).map_err(|m| HistoryFailure { class: "ValueError".to_owned(), message: m })?;
        view.scripts.insert(script.clone());
        view.address_of.insert(script, row.address.clone());
        let label = super::textutil::strip(&row.label);
        if !label.is_empty() {
            view.labels.insert(row.address.clone(), label.to_owned());
        }
    }
    view.key = if xpubs.is_empty() {
        "no-xpubs".to_owned()
    } else {
        let mut values: Vec<&str> = xpubs.iter().map(|(_, x)| x.as_str()).collect();
        values.sort_unstable();
        to_hex(&sha256(values.join("|").as_bytes()))[..32].to_owned()
    };
    Ok(view)
}

/// `address_labels(tcb_path)`: `{}` on any failure.
#[must_use]
pub fn address_labels(tcb_path: &Path) -> BTreeMap<String, String> {
    load_wallet_view(tcb_path).map(|v| v.labels).unwrap_or_default()
}

// ------------------------------------------------------------------------------------------------------------------ the scan engine

#[derive(Debug, Clone)]
pub struct HistoryBlock {
    pub hash: String,
    pub timestamp: i64,
    pub transactions: Vec<Transaction>,
}

/// The part of `Blockchain` the engine reads.
pub trait HistoryChain {
    /// `get_height()`.
    fn get_height(&self) -> i64;
    /// `get_block_at_height(height)`.
    fn get_block_at_height(&self, height: i64) -> Option<HistoryBlock>;
    /// `get_blocks_from_height(height, count)`.
    fn get_blocks_from_height(&self, height: i64, count: usize) -> Vec<HistoryBlock>;
    /// `find_transaction(txid)` (the transaction only).
    fn find_transaction(&self, txid: &str) -> Option<Transaction>;
}

/// The part of `Mempool` the engine reads.
pub trait HistoryMempool {
    /// `list(transactions.items())` in insertion order, with `added_at` (`None` when the mempool has no time for it).
    fn items(&self) -> Vec<(String, Transaction, Option<i64>)>;
    /// `get_transaction(txid)`.
    fn get_transaction(&self, txid: &str) -> Option<Transaction>;
}

/// `PassResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassResult {
    pub changed: bool,
    /// The whole chain was (re)scanned.
    pub rebuilt: bool,
    pub blocks_scanned: i64,
    pub transactions_found: i64,
    pub pending: i64,
    pub foreign_sends: Vec<String>,
    pub rescanned: bool,
}

struct LedgerEntry {
    #[allow(dead_code)]
    script: Vec<u8>,
    value: i64,
    address: String,
    spent_by: Option<String>,
}

struct Ctx<'a> {
    tch: &'a Tch,
    view: &'a WalletView,
    ledger: BTreeMap<(String, i64), LedgerEntry>,
    device: BTreeMap<String, String>,
    prev_cache: BTreeMap<(String, i64), Option<String>>,
    foreign: Vec<String>,
    live: bool,
    found: i64,
    changed: bool,
}

impl Ctx<'_> {
    /// `(script, address)` if the output pays the wallet (a C4 / C5 output also counts for its refund owner).
    fn mine(&self, out: &TxOut) -> Option<(Vec<u8>, String)> {
        if self.view.scripts.contains(&out.script_pubkey) {
            return Some((out.script_pubkey.clone(), self.view.address_of.get(&out.script_pubkey).cloned().unwrap_or_default()));
        }
        let refund = match &out.condition {
            Condition::HashLockExpiry { refund_script, .. } | Condition::Full { refund_script, .. } => Some(refund_script),
            _ => None,
        };
        if let Some(r) = refund.filter(|r| !r.is_empty()) {
            if self.view.scripts.contains(r) {
                return Some((r.clone(), self.view.address_of.get(r).cloned().unwrap_or_default()));
            }
        }
        None
    }
}

/// `rescan_fn()`: runs a wallet rescan; `Ok(true)` if it ran (`false`: not now, try again later); an error is logged and ignored.
pub type RescanFn<'a> = &'a mut dyn FnMut() -> Result<bool, String>;
/// `progress(text)`.
pub type Progress<'a> = &'a mut dyn FnMut(&str);
/// `cancel()`.
pub type Cancel<'a> = &'a dyn Fn() -> bool;

/// `HistoryEngine`.
pub struct HistoryEngine<'a> {
    pub blockchain: &'a dyn HistoryChain,
    pub mempool: &'a dyn HistoryMempool,
    pub utxo_set: &'a dyn UtxoSource,
    pub tcb_path: &'a Path,
    pub tch_path: &'a Path,
    clock: Box<dyn Fn() -> i64 + 'a>,
}

fn hex_of_prev(prev: &[u8; 32]) -> String {
    to_hex(prev)
}

impl<'a> HistoryEngine<'a> {
    #[must_use]
    pub fn new(blockchain: &'a dyn HistoryChain, mempool: &'a dyn HistoryMempool, utxo_set: &'a dyn UtxoSource, tcb_path: &'a Path, tch_path: &'a Path) -> Self {
        Self { blockchain, mempool, utxo_set, tcb_path, tch_path, clock: Box::new(now_secs) }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + 'a) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// `run_pass(progress, cancel, allow_rescan)`.
    ///
    /// # Errors
    /// [`HistoryFailure`] (`HistoryCancelled` after a cancel, the SQLite error, ...).
    pub fn run_pass(&self, mut progress: Option<Progress<'_>>, cancel: Option<Cancel<'_>>, allow_rescan: bool, rescan_fn: Option<RescanFn<'_>>) -> Res<PassResult> {
        let tch = open_tch(self.tch_path)?;
        // a fresh, shorter reborrow of the callback (`as_deref_mut` would tie it to the lifetime of `progress` itself)
        let reborrowed: Option<Progress<'_>> = match progress.as_mut() {
            Some(p) => Some(&mut **p),
            None => None,
        };
        let result = self.pass(&tch, reborrowed, cancel);
        tch.close();
        let mut result = result?;
        if allow_rescan && !result.foreign_sends.is_empty() {
            if let Some(rescan_fn) = rescan_fn {
                let ran = rescan_fn().unwrap_or(false);
                if ran {
                    result.rescanned = true;
                    let tch = open_tch(self.tch_path)?;
                    for txid in &result.foreign_sends {
                        tch.exec("INSERT OR IGNORE INTO device_txids (txid, origin) VALUES (?, 'other')", &[txid.clone().into()])?;
                    }
                    tch.commit()?;
                    tch.close();
                    let again = self.run_pass(progress, cancel, false, None)?;
                    result.changed = result.changed || again.changed;
                    result.blocks_scanned += again.blocks_scanned;
                    result.rebuilt = result.rebuilt || again.rebuilt;
                }
            }
        }
        Ok(result)
    }

    fn pass(&self, tch: &Tch, mut progress: Option<Progress<'_>>, cancel: Option<Cancel<'_>>) -> Res<PassResult> {
        let mut result = PassResult::default();
        let view = load_wallet_view(self.tcb_path)?;
        let mut ctx = Ctx { tch, view: &view, ledger: BTreeMap::new(), device: BTreeMap::new(), prev_cache: BTreeMap::new(), foreign: Vec::new(), live: false, found: 0, changed: false };

        // a .tch that belongs to another wallet (a copied file) is thrown away, not trusted
        let stored_key = tch.get_state("wallet_key")?;
        if let Some(k) = &stored_key {
            if *k != view.key {
                for table in ["transactions", "wallet_outputs", "scan_state", "scanned_scripts", "device_txids"] {
                    tch.exec(&format!("DELETE FROM {table}"), &[])?;
                }
                tch.commit()?;
            }
        }
        tch.set_state("wallet_key", &view.key)?;

        for row in tch.rows("SELECT txid, n, script, value, address, spent_by FROM wallet_outputs", &[])? {
            let script = super::textutil::bytes_fromhex(&row_text(&row, "script").unwrap_or_default()).map_err(|m| HistoryFailure { class: "ValueError".to_owned(), message: m })?;
            ctx.ledger.insert(
                (row_text(&row, "txid").unwrap_or_default(), row_int(&row, "n").unwrap_or(0)),
                LedgerEntry { script, value: row_int(&row, "value").unwrap_or(0), address: row_text(&row, "address").unwrap_or_default(), spent_by: row_text(&row, "spent_by") },
            );
        }
        for row in tch.rows("SELECT txid, origin FROM device_txids", &[])? {
            ctx.device.insert(row_text(&row, "txid").unwrap_or_default(), row_text(&row, "origin").unwrap_or_default());
        }

        let parse_int = |v: Option<String>, default: i64| -> Res<i64> {
            match v {
                None => Ok(default),
                Some(t) => super::textutil::strip(&t).parse::<i64>().map_err(|_| HistoryFailure { class: "ValueError".to_owned(), message: format!("invalid integer: {}", quoted_value(&t)) }),
            }
        };
        let mut scanned = parse_int(tch.get_state("scanned_height")?, -1)?;
        let scanned_hash = tch.get_state("scanned_block_hash")?.unwrap_or_default();

        // 1. did the chain change under us?
        if scanned >= 0 {
            let block = self.blockchain.get_block_at_height(scanned);
            if block.as_ref().map_or(true, |b| b.hash != scanned_hash) {
                scanned = self.fork_point(&mut ctx)?;
                result.changed = true;
            }
        }
        let scanned_hash = if scanned >= 0 { tch.get_state("scanned_block_hash")?.unwrap_or_default() } else { scanned_hash };
        let scanned_hash = if result.changed { scanned_hash } else { scanned_hash };

        // 2. addresses the history does not cover yet
        let known: BTreeSet<String> = tch.rows("SELECT script FROM scanned_scripts", &[])?.iter().filter_map(|r| row_text(r, "script")).collect();
        let new_scripts: Vec<Vec<u8>> = view.scripts.iter().filter(|s| !known.contains(&to_hex(s))).cloned().collect();
        let mut backfill = false;
        for script in &new_scripts {
            if view.address_of.get(script).is_some_and(|a| !a.is_empty()) && self.utxo_set.is_script_active(script) {
                backfill = true;
                break;
            }
        }
        if backfill && scanned >= 0 {
            scanned = -1;
            result.rebuilt = true;
        }
        if scanned < 0 {
            result.rebuilt = true;
        }
        ctx.live = scanned >= 0;

        // 3. blocks
        let tip = self.blockchain.get_height();
        let mut height = scanned + 1;
        let (mut last_height, mut last_hash) = (scanned, scanned_hash);
        let scan_result: Res<()> = (|| {
            while height <= tip {
                let blocks = self.blockchain.get_blocks_from_height(height, 500);
                if blocks.is_empty() {
                    break;
                }
                for block in &blocks {
                    if cancel.is_some_and(|c| c()) {
                        return Err(HistoryFailure::cancelled());
                    }
                    if height > tip {
                        break;
                    }
                    self.process_block(&mut ctx, height, block)?;
                    last_height = height;
                    last_hash.clone_from(&block.hash);
                    result.blocks_scanned += 1;
                    if (height - scanned) % COMMIT_EVERY_BLOCKS == 0 {
                        tch.set_state("scanned_height", &last_height.to_string())?;
                        tch.set_state("scanned_block_hash", &last_hash)?;
                        tch.commit()?;
                        if let Some(p) = progress.as_deref_mut() {
                            p(&format!("Scanning the blockchain for wallet transactions: block {} of {}", group3(height), group3(tip)));
                        }
                    }
                    height += 1;
                }
            }
            Ok(())
        })();
        if let Err(e) = scan_result {
            if e.is_cancelled() {
                tch.rollback()?;
            }
            return Err(e);
        }
        if last_height >= 0 {
            tch.set_state("scanned_height", &last_height.to_string())?;
            tch.set_state("scanned_block_hash", &last_hash)?;
        }

        // 4. pending transactions (mempool)
        if let Some(p) = progress.as_deref_mut() {
            p("Looking at unconfirmed transactions ...");
        }
        self.process_mempool(&mut ctx)?;
        self.settle_pending(&mut ctx)?;

        // 5. the history now covers every script of the wallet
        if height > tip {
            for script in &new_scripts {
                tch.exec("INSERT OR IGNORE INTO scanned_scripts (script) VALUES (?)", &[to_hex(script).into()])?;
            }
        }
        tch.commit()?;

        result.changed = result.changed || ctx.changed || result.blocks_scanned > 0;
        result.transactions_found = ctx.found;
        result.pending = tch.c().query_row("SELECT COUNT(*) FROM transactions WHERE status = 'pending'", [], |r| r.get::<_, i64>(0))?;
        result.foreign_sends = ctx.foreign.iter().filter(|t| !ctx.device.contains_key(*t)).cloned().collect();
        Ok(result)
    }

    fn fork_point(&self, ctx: &mut Ctx<'_>) -> Res<i64> {
        let tch = ctx.tch;
        let mut fork = -1_i64;
        let rows = tch.rows("SELECT DISTINCT height, block_hash FROM transactions WHERE height IS NOT NULL ORDER BY height DESC", &[])?;
        for row in rows {
            let h = row_int(&row, "height").unwrap_or(0);
            if let Some(b) = self.blockchain.get_block_at_height(h) {
                if Some(&b.hash) == row_text(&row, "block_hash").as_ref() {
                    fork = h;
                    break;
                }
            }
        }
        tch.exec("UPDATE transactions SET status = 'pending', height = NULL, block_hash = NULL, block_time = 0 WHERE height IS NOT NULL AND height > ?", &[fork.into()])?;
        let block = if fork >= 0 { self.blockchain.get_block_at_height(fork) } else { None };
        tch.set_state("scanned_height", &fork.to_string())?;
        tch.set_state("scanned_block_hash", &block.map(|b| b.hash).unwrap_or_default())?;
        tch.commit()?;
        Ok(fork)
    }

    fn process_block(&self, ctx: &mut Ctx<'_>, height: i64, block: &HistoryBlock) -> Res<()> {
        for tx in &block.transactions {
            if !Self::relevant(ctx, tx) {
                continue;
            }
            self.record(ctx, tx, None, Some(height), Some(&block.hash), block.timestamp, None)?;
        }
        Ok(())
    }

    fn process_mempool(&self, ctx: &mut Ctx<'_>) -> Res<()> {
        let mut items = self.mempool.items();
        items.sort_by_key(|(_, _, added)| added.unwrap_or(0));
        let mut remaining: Vec<(String, Transaction, Option<i64>)> = items;
        for _ in 0..3 {
            let mut progressed = false;
            let mut still = Vec::new();
            for (txid, tx, added) in remaining {
                let row = ctx.tch.rows("SELECT status FROM transactions WHERE txid = ?", &[txid.clone().into()])?;
                if row.first().and_then(|r| row_text(r, "status")).as_deref() == Some(STATUS_CONFIRMED) {
                    continue;
                }
                if Self::relevant(ctx, &tx) {
                    let first_seen = match added {
                        Some(a) if a != 0 => a,
                        _ => (self.clock)(),
                    };
                    if self.record(ctx, &tx, Some(&txid), None, None, 0, Some(first_seen))? {
                        progressed = true;
                    }
                } else {
                    still.push((txid, tx, added));
                }
            }
            if !progressed {
                break;
            }
            remaining = still;
        }
        Ok(())
    }

    fn settle_pending(&self, ctx: &mut Ctx<'_>) -> Res<()> {
        let in_mempool: BTreeSet<String> = self.mempool.items().into_iter().map(|(t, _, _)| t).collect();
        let now = (self.clock)();
        let rows = ctx.tch.rows("SELECT txid, first_seen FROM transactions WHERE status = 'pending'", &[])?;
        for row in rows {
            let txid = row_text(&row, "txid").unwrap_or_default();
            if in_mempool.contains(&txid) {
                continue;
            }
            if self.blockchain.find_transaction(&txid).is_some() {
                continue;
            }
            if now - row_int(&row, "first_seen").unwrap_or(0) > PENDING_GRACE_SECONDS {
                Self::conflict(ctx, &txid)?;
            }
        }
        Ok(())
    }

    fn relevant(ctx: &Ctx<'_>, tx: &Transaction) -> bool {
        tx.vin.iter().any(|i| ctx.ledger.contains_key(&(hex_of_prev(&i.prev_txid), i64::from(i.vout)))) || tx.vout.iter().any(|o| ctx.mine(o).is_some())
    }

    fn prev_address(&self, ctx: &mut Ctx<'_>, prev_txid: &str, vout: i64) -> Option<String> {
        let key = (prev_txid.to_owned(), vout);
        if let Some(a) = ctx.prev_cache.get(&key) {
            return a.clone();
        }
        let prev = self.blockchain.find_transaction(prev_txid).or_else(|| self.mempool.get_transaction(prev_txid));
        let address = prev.and_then(|p| usize::try_from(vout).ok().and_then(|n| p.vout.get(n).and_then(|o| script_to_address(&o.script_pubkey))));
        ctx.prev_cache.insert(key, address.clone());
        address
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn record(&self, ctx: &mut Ctx<'_>, tx: &Transaction, txid: Option<&str>, height: Option<i64>, block_hash: Option<&str>, block_time: i64, first_seen: Option<i64>) -> Res<bool> {
        let txid = txid.map_or_else(|| to_hex(&tx.txid()), str::to_owned);
        let tch = ctx.tch;

        let mut spent: Vec<(String, i64)> = Vec::new();
        for txin in &tx.vin {
            let key = (hex_of_prev(&txin.prev_txid), i64::from(txin.vout));
            let Some(entry) = ctx.ledger.get(&key) else {
                continue;
            };
            let owner = entry.spent_by.clone();
            match owner {
                None => spent.push(key),
                Some(o) if o == txid => spent.push(key),
                Some(o) if height.is_some() => {
                    Self::conflict(ctx, &o)?;
                    spent.push(key);
                }
                Some(_) => {}
            }
        }
        let mut paid: Vec<(usize, &TxOut, Vec<u8>, String)> = Vec::new();
        for (n, out) in tx.vout.iter().enumerate() {
            if let Some((script, address)) = ctx.mine(out) {
                paid.push((n, out, script, address));
            }
        }
        if spent.is_empty() && paid.is_empty() {
            return Ok(false);
        }

        let is_cb = tx.is_coinbase();
        let in_sum: i128 = spent.iter().map(|k| i128::from(ctx.ledger[k].value)).sum();
        let paid_sum: i128 = paid.iter().map(|(_, o, _, _)| i128::from(o.value)).sum();
        let paid_ns: BTreeSet<usize> = paid.iter().map(|(n, _, _, _)| *n).collect();
        let externals: Vec<&TxOut> = tx.vout.iter().enumerate().filter(|(n, o)| !paid_ns.contains(n) && !o.is_op_return()).map(|(_, o)| o).collect();
        let all_inputs_mine = !is_cb && !tx.vin.is_empty() && spent.len() == tx.vin.len();

        let kind = if is_cb {
            KIND_MINED
        } else if spent.is_empty() {
            KIND_RECEIVE
        } else if all_inputs_mine && externals.is_empty() {
            KIND_SELF
        } else {
            KIND_SEND
        };
        let net = paid_sum - in_sum;
        let fee: Option<i128> = if all_inputs_mine { Some(in_sum - tx.vout.iter().map(|o| i128::from(o.value)).sum::<i128>()) } else { None };

        let mut from_addrs: Vec<String> = Vec::new();
        if !is_cb {
            for txin in &tx.vin {
                let ptxid = hex_of_prev(&txin.prev_txid);
                let vout = i64::from(txin.vout);
                let known = ctx.ledger.get(&(ptxid.clone(), vout)).map(|e| e.address.clone()).filter(|a| !a.is_empty());
                let address = match known {
                    Some(a) => Some(a),
                    None => self.prev_address(ctx, &ptxid, vout),
                };
                if let Some(a) = address.filter(|a| !a.is_empty()) {
                    if !from_addrs.contains(&a) {
                        from_addrs.push(a);
                    }
                }
            }
        }
        let mut to_addrs: Vec<String> = Vec::new();
        for out in &externals {
            if let Some(a) = script_to_address(&out.script_pubkey).filter(|a| !a.is_empty()) {
                if !to_addrs.contains(&a) {
                    to_addrs.push(a);
                }
            }
        }
        let mut wallet_addrs: Vec<String> = Vec::new();
        for (_, _, _, address) in &paid {
            if !address.is_empty() && !wallet_addrs.contains(address) {
                wallet_addrs.push(address.clone());
            }
        }

        let status = if height.is_some() { STATUS_CONFIRMED } else { STATUS_PENDING };
        let existing = tch.rows(
            "SELECT kind, net, fee, height, block_hash, block_time, status, from_addrs, to_addrs, wallet_addrs, is_tmsg, is_coinbase FROM transactions WHERE txid = ?",
            &[txid.clone().into()],
        )?;
        let stamp = match first_seen {
            Some(f) if f != 0 => f,
            _ if block_time != 0 => block_time,
            _ => (self.clock)(),
        };
        let opt_i = |v: Option<i64>| v.map_or(Value::Null, Value::Integer);
        let values: Vec<Value> = vec![
            Value::Text(kind.to_owned()),
            Value::Integer(to_i64(net)?),
            match fee {
                Some(f) => Value::Integer(to_i64(f)?),
                None => Value::Null,
            },
            opt_i(height),
            block_hash.map_or(Value::Null, |h| Value::Text(h.to_owned())),
            Value::Integer(block_time),
            Value::Text(status.to_owned()),
            Value::Text(dumps_strs(&from_addrs)),
            Value::Text(dumps_strs(&to_addrs)),
            Value::Text(dumps_strs(&wallet_addrs)),
            Value::Integer(i64::from(is_tmsg_tx(tx))),
            Value::Integer(i64::from(is_cb)),
        ];
        match existing.first() {
            None => {
                let mut ps = values.clone();
                ps.push(txid.clone().into());
                ps.push(stamp.into());
                tch.exec(
                    "INSERT INTO transactions (kind, net, fee, height, block_hash, block_time, status, from_addrs, to_addrs, wallet_addrs, is_tmsg, is_coinbase, txid, first_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    &ps,
                )?;
                ctx.found += 1;
                ctx.changed = true;
            }
            Some(row) => {
                let same = row.iter().map(|(_, v)| v).eq(values.iter());
                if !same {
                    let mut ps = values.clone();
                    ps.push(txid.clone().into());
                    tch.exec(
                        "UPDATE transactions SET kind=?, net=?, fee=?, height=?, block_hash=?, block_time=?, status=?, from_addrs=?, to_addrs=?, wallet_addrs=?, is_tmsg=?, is_coinbase=? WHERE txid=?",
                        &ps,
                    )?;
                    ctx.changed = true;
                }
            }
        }

        for (n, out, script, address) in &paid {
            let key = (txid.clone(), i64::try_from(*n).unwrap_or(i64::MAX));
            if !ctx.ledger.contains_key(&key) {
                tch.exec(
                    "INSERT OR IGNORE INTO wallet_outputs (txid, n, script, value, address, spent_by) VALUES (?,?,?,?,?,NULL)",
                    &[txid.clone().into(), key.1.into(), to_hex(script).into(), to_i64(i128::from(out.value))?.into(), address.clone().into()],
                )?;
                ctx.ledger.insert(key, LedgerEntry { script: script.clone(), value: to_i64(i128::from(out.value))?, address: address.clone(), spent_by: None });
            }
        }
        for key in &spent {
            tch.exec("UPDATE wallet_outputs SET spent_by = ? WHERE txid = ? AND n = ?", &[txid.clone().into(), key.0.clone().into(), key.1.into()])?;
            if let Some(e) = ctx.ledger.get_mut(key) {
                e.spent_by = Some(txid.clone());
            }
        }

        if ctx.live && (kind == KIND_SEND || kind == KIND_SELF) && !ctx.device.contains_key(&txid) && !ctx.foreign.contains(&txid) {
            ctx.foreign.push(txid);
        }
        Ok(true)
    }

    fn conflict(ctx: &mut Ctx<'_>, txid: &str) -> Res<()> {
        let tch = ctx.tch;
        tch.exec("UPDATE transactions SET status = 'conflicted', height = NULL, block_hash = NULL, block_time = 0 WHERE txid = ?", &[txid.to_owned().into()])?;
        for row in tch.rows("SELECT n FROM wallet_outputs WHERE txid = ?", &[txid.to_owned().into()])? {
            ctx.ledger.remove(&(txid.to_owned(), row_int(&row, "n").unwrap_or(0)));
        }
        tch.exec("DELETE FROM wallet_outputs WHERE txid = ?", &[txid.to_owned().into()])?;
        for row in tch.rows("SELECT txid, n FROM wallet_outputs WHERE spent_by = ?", &[txid.to_owned().into()])? {
            if let Some(e) = ctx.ledger.get_mut(&(row_text(&row, "txid").unwrap_or_default(), row_int(&row, "n").unwrap_or(0))) {
                e.spent_by = None;
            }
        }
        tch.exec("UPDATE wallet_outputs SET spent_by = NULL WHERE spent_by = ?", &[txid.to_owned().into()])?;
        ctx.changed = true;
        Ok(())
    }
}

/// `f"{n:,}"`.
fn group3(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

/// `rebuild_history(...)`: scan the whole chain for the wallet right now.
///
/// # Errors
/// [`HistoryFailure`].
pub fn rebuild_history(engine: &HistoryEngine<'_>, progress: Option<Progress<'_>>, cancel: Option<Cancel<'_>>) -> Res<PassResult> {
    let tch = open_tch(engine.tch_path)?;
    tch.set_state("scanned_height", "-1")?;
    tch.set_state("scanned_block_hash", "")?;
    tch.exec("DELETE FROM scanned_scripts", &[])?;
    tch.commit()?;
    tch.close();
    engine.run_pass(progress, cancel, false, None)
}

#[cfg(test)]
mod scale_tests {
    use super::*;
    use crate::consensus::tx::{Condition, TxIn, TxOut};
    use crate::wallet::tcb::Tcb;
    use std::collections::HashSet;

    struct Chain(Vec<HistoryBlock>);
    impl HistoryChain for Chain {
        fn get_height(&self) -> i64 {
            i64::try_from(self.0.len()).unwrap_or(0) - 1
        }
        fn get_block_at_height(&self, height: i64) -> Option<HistoryBlock> {
            usize::try_from(height).ok().and_then(|h| self.0.get(h).cloned())
        }
        fn get_blocks_from_height(&self, height: i64, count: usize) -> Vec<HistoryBlock> {
            self.0.iter().skip(usize::try_from(height).unwrap_or(0)).take(count).cloned().collect()
        }
        fn find_transaction(&self, _: &str) -> Option<Transaction> {
            None
        }
    }
    impl HistoryMempool for Chain {
        fn items(&self) -> Vec<(String, Transaction, Option<i64>)> {
            Vec::new()
        }
        fn get_transaction(&self, _: &str) -> Option<Transaction> {
            None
        }
    }
    impl UtxoSource for Chain {
        fn unspent_by_scripts(&self, _: &HashSet<Vec<u8>>) -> Vec<(crate::wallet::locks::PrevOut, bool)> {
            Vec::new()
        }
        fn is_script_active(&self, _: &[u8]) -> bool {
            true
        }
        fn tip_context(&self) -> (i64, i64) {
            (self.get_height(), 0)
        }
    }

    #[test]
    fn sixty_thousand_transactions_are_all_listed() {
        const BLOCKS: u64 = 600;
        const PER_BLOCK: u64 = 100;
        let dir = std::env::temp_dir().join(format!("tencoin-bighistory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let (tcb_path, tch_path) = (dir.join("w.tcb"), dir.join("w.tch"));
        let tcb = Tcb::create(&tcb_path).expect("tcb");
        tcb.begin().expect("begin");
        let mut blocks = Vec::new();
        for b in 0..BLOCKS {
            let mut transactions = Vec::new();
            for n in 0..PER_BLOCK {
                let id = b * PER_BLOCK + n;
                let mut script = vec![0_u8, 20];
                script.extend_from_slice(&[0_u8; 12]);
                script.extend_from_slice(&id.to_be_bytes());
                tcb.add_address("p2wpkh", 0, i64::try_from(id).expect("index"), &format!("address-{id}"), &to_hex(&script), "", true).expect("address");
                let mut prev = [9_u8; 32];
                prev[..8].copy_from_slice(&id.to_be_bytes());
                transactions.push(Transaction {
                    version: 1,
                    locktime: 0,
                    has_witness: false,
                    vin: vec![TxIn { prev_txid: prev, vout: 0, script_sig: vec![], sequence: 0, witness: vec![] }],
                    vout: vec![TxOut { value: 1000, script_pubkey: script, condition: Condition::None }],
                });
            }
            blocks.push(HistoryBlock { hash: format!("{b:064x}"), timestamp: i64::try_from(b).expect("time"), transactions });
        }
        tcb.commit().expect("commit");
        drop(tcb);
        let chain = Chain(blocks);
        let engine = HistoryEngine::new(&chain, &chain, &chain, &tcb_path, &tch_path);
        for pass in ["first", "second"] {
            let t = std::time::Instant::now();
            engine.run_pass(None, None, true, None).expect("pass");
            eprintln!("history {pass} pass: {:?}", t.elapsed());
        }
        let tch = open_tch(&tch_path).expect("tch");
        let t = std::time::Instant::now();
        let rows = tch.list_transactions(None, false).expect("rows");
        eprintln!("history list: {:?}", t.elapsed());
        assert_eq!(rows.len(), usize::try_from(BLOCKS * PER_BLOCK).expect("count"));
        tch.close();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
