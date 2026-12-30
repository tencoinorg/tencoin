// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Plain readable UTF-8 JSON (NOT encrypted, on purpose): `{"format": "TCS", "version": 1, "entries": [{"txid", "created_at",
//! "secrets": {"<vout>": text}}]}`.
//!
//! Safety rules: atomic writes (`<n>.tcs.tmp`, fsync, rename, a few retries for Windows); one process-wide lock per path; a
//! file that cannot be parsed is copied to `<n>.tcs.corrupt-<unix time>` before an empty store takes its place and a notice is
//! queued for the GUI; fields this code does not know are left as they are. Nothing logs a whole secret.
//!
//! Both read each other's files.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

pub const TCS_FORMAT: &str = "TCS";
pub const TCS_VERSION: u64 = 1;
const REPLACE_ATTEMPTS: u32 = 8;
const REPLACE_DELAY_MS: u64 = 50;

/// `TcsError`: the message is meant for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcsError(pub String);

impl std::fmt::Display for TcsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TcsError {}

fn terr<T>(m: impl Into<String>) -> Result<T, TcsError> {
    Err(TcsError(m.into()))
}

#[derive(Default)]
struct PathInner {
    notices: Vec<String>,
}

struct PathState {
    inner: Mutex<PathInner>,
}

fn states() -> &'static Mutex<HashMap<String, Arc<PathState>>> {
    static S: OnceLock<Mutex<HashMap<String, Arc<PathState>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn state_for(path: &Path) -> Arc<PathState> {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut key = abs.to_string_lossy().into_owned();
    if cfg!(windows) {
        key = key.to_lowercase();
    }
    let mut map = states().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(map.entry(key).or_insert_with(|| Arc::new(PathState { inner: Mutex::new(PathInner::default()) })))
}

fn lock(state: &PathState) -> MutexGuard<'_, PathInner> {
    state.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn valid_txid(v: Option<&Value>) -> Option<&str> {
    let s = v?.as_str()?;
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then_some(s)
}

fn valid_secret_text(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    (!s.trim().is_empty()).then_some(s)
}

fn valid_vout_key(k: &str) -> Option<u64> {
    if k.is_empty() || !k.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    k.parse().ok()
}

fn empty_doc() -> Value {
    json!({"format": TCS_FORMAT, "version": TCS_VERSION, "entries": []})
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One row of [`TcsStore::list_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRow {
    pub txid: String,
    pub vout: u64,
    pub secret: String,
    pub created_at: i64,
}

/// Reads and writes one `.tcs` file. Cheap to create; every call reads the file afresh.
pub struct TcsStore {
    pub path: PathBuf,
    state: Arc<PathState>,
}

impl TcsStore {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let state = state_for(&path);
        Self { path, state }
    }

    fn name(&self) -> String {
        self.path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    }

    fn read_doc(&self, g: &mut PathInner) -> Result<Value, TcsError> {
        let raw = match std::fs::read(&self.path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(empty_doc()),
            Err(e) => return terr(format!("Could not read {}: {e}", self.name())),
        };
        if raw.iter().all(u8::is_ascii_whitespace) {
            return Ok(empty_doc());
        }
        let text = raw.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(&raw);
        let parsed: Result<Value, String> = std::str::from_utf8(text).map_err(|e| e.to_string()).and_then(|t| {
            let mut v: Value = serde_json::from_str(t).map_err(|e| e.to_string())?;
            let obj = v.as_object_mut().ok_or_else(|| "the top level is not an object".to_owned())?;
            match obj.get("entries") {
                None | Some(Value::Null) => {
                    obj.insert("entries".into(), json!([]));
                }
                Some(Value::Array(_)) => {}
                Some(_) => return Err("\"entries\" is not a list".to_owned()),
            }
            Ok(v)
        });
        match parsed {
            Ok(v) => Ok(v),
            Err(reason) => self.quarantine(g, &raw, &reason),
        }
    }

    fn quarantine(&self, g: &mut PathInner, raw: &[u8], reason: &str) -> Result<Value, TcsError> {
        let stamp = unix_now();
        let name = self.name();
        let mut backup = self.path.with_file_name(format!("{name}.corrupt-{stamp}"));
        let mut counter = 1;
        while backup.exists() {
            backup = self.path.with_file_name(format!("{name}.corrupt-{stamp}-{counter}"));
            counter += 1;
        }
        if let Err(e) = std::fs::write(&backup, raw) {
            return terr(format!("{name} is damaged ({reason}) and a copy of it could not be made: {e}"));
        }
        let bname = backup.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        g.notices.push(format!(
            "The secrets file {name} could not be read ({reason}).\nA copy of it was kept as {bname} in the same folder, and a new empty file was started."
        ));
        let doc = empty_doc();
        self.write_doc(&doc)?;
        Ok(doc)
    }

    fn write_doc(&self, doc: &Value) -> Result<(), TcsError> {
        let mut doc = doc.clone();
        if let Some(o) = doc.as_object_mut() {
            o.entry("format").or_insert_with(|| json!(TCS_FORMAT));
            o.entry("version").or_insert_with(|| json!(TCS_VERSION));
        }
        let payload = serde_json::to_string_pretty(&doc).map_err(|e| TcsError(format!("Could not write {}: {e}", self.name())))?;
        let tmp = self.path.with_file_name(format!("{}.tmp", self.name()));
        let res = (|| -> std::io::Result<()> {
            if let Some(parent) = self.path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(payload.as_bytes())?;
            f.flush()?;
            f.sync_all()?;
            drop(f);
            let mut last: Option<std::io::Error> = None;
            for attempt in 0..REPLACE_ATTEMPTS {
                match std::fs::rename(&tmp, &self.path) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        last = Some(e);
                        std::thread::sleep(Duration::from_millis(REPLACE_DELAY_MS * u64::from(attempt + 1)));
                    }
                }
            }
            Err(last.unwrap_or_else(|| std::io::Error::other("rename failed")))
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp);
            return terr(format!("Could not write {}: {e}", self.name()));
        }
        Ok(())
    }

    /// The whole document (an empty one if the file does not exist).
    ///
    /// # Errors
    /// [`TcsError`] when the file cannot be read or set aside.
    pub fn load(&self) -> Result<Value, TcsError> {
        let mut g = lock(&self.state);
        self.read_doc(&mut g)
    }

    /// Saves the secret(s) of a transaction, `(vout, text)`; merges into the entry of this txid if there is one.
    ///
    /// # Errors
    /// [`TcsError`] on bad input or a write failure.
    pub fn add_entry(&self, txid: &str, secrets_by_vout: &[(u64, String)], created_at: Option<i64>) -> Result<(), TcsError> {
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return terr("The transaction ID must be 64 hexadecimal characters.");
        }
        let mut clean: Map<String, Value> = Map::new();
        for (vout, text) in secrets_by_vout {
            if text.trim().is_empty() {
                return terr("A secret cannot be empty.");
            }
            clean.insert(vout.to_string(), Value::String(text.clone()));
        }
        if clean.is_empty() {
            return terr("There is no secret to save.");
        }
        let txid = txid.to_lowercase();
        let mut g = lock(&self.state);
        let mut doc = self.read_doc(&mut g)?;
        let entries = doc.get_mut("entries").and_then(Value::as_array_mut).ok_or_else(|| TcsError("entries".into()))?;
        let mut merged = false;
        for e in entries.iter_mut() {
            let same = valid_txid(e.get("txid")).is_some_and(|t| t.to_lowercase() == txid) && e.get("secrets").is_some_and(Value::is_object);
            if same {
                if let Some(s) = e.get_mut("secrets").and_then(Value::as_object_mut) {
                    for (k, v) in &clean {
                        s.insert(k.clone(), v.clone());
                    }
                }
                merged = true;
                break;
            }
        }
        if !merged {
            let created = created_at.unwrap_or_else(|| i64::try_from(unix_now()).unwrap_or(0));
            entries.push(json!({"txid": txid, "created_at": created, "secrets": Value::Object(clean)}));
        }
        self.write_doc(&doc)
    }

    /// One row per secret, newest first. Invalid rows are skipped, never fatal.
    ///
    /// # Errors
    /// [`TcsError`] when the file cannot be read.
    pub fn list_entries(&self) -> Result<Vec<SecretRow>, TcsError> {
        let mut g = lock(&self.state);
        let doc = self.read_doc(&mut g)?;
        let mut rows = Vec::new();
        for e in doc.get("entries").and_then(Value::as_array).into_iter().flatten() {
            let (Some(txid), Some(secrets)) = (valid_txid(e.get("txid")), e.get("secrets").and_then(Value::as_object)) else {
                continue;
            };
            let created = e.get("created_at").map_or(0, |c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)).unwrap_or(0));
            for (k, v) in secrets {
                if let (Some(vout), Some(text)) = (valid_vout_key(k), valid_secret_text(v)) {
                    rows.push(SecretRow { txid: txid.to_lowercase(), vout, secret: text.to_owned(), created_at: created });
                }
            }
        }
        rows.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.txid.cmp(&b.txid)).then_with(|| a.vout.cmp(&b.vout)));
        Ok(rows)
    }

    /// The saved secret text of one output.
    ///
    /// # Errors
    /// [`TcsError`] when the file cannot be read.
    pub fn secret_of(&self, txid: &str, vout: u64) -> Result<Option<String>, TcsError> {
        let txid = txid.to_lowercase();
        let mut g = lock(&self.state);
        let doc = self.read_doc(&mut g)?;
        for e in doc.get("entries").and_then(Value::as_array).into_iter().flatten() {
            if valid_txid(e.get("txid")).is_some_and(|t| t.to_lowercase() == txid) {
                if let Some(s) = e.get("secrets").and_then(Value::as_object) {
                    return Ok(s.get(&vout.to_string()).and_then(valid_secret_text).map(str::to_owned));
                }
            }
        }
        Ok(None)
    }

    /// Deletes the secret of one output; the entry goes with its last secret. `false` if there was none.
    ///
    /// # Errors
    /// [`TcsError`] on a read or write failure.
    pub fn remove_secret(&self, txid: &str, vout: u64) -> Result<bool, TcsError> {
        let txid = txid.to_lowercase();
        let key = vout.to_string();
        let mut g = lock(&self.state);
        let mut doc = self.read_doc(&mut g)?;
        let Some(entries) = doc.get_mut("entries").and_then(Value::as_array_mut) else { return Ok(false) };
        let mut found = None;
        for (i, e) in entries.iter_mut().enumerate() {
            if valid_txid(e.get("txid")).is_some_and(|t| t.to_lowercase() == txid) {
                if let Some(s) = e.get_mut("secrets").and_then(Value::as_object_mut) {
                    if s.remove(&key).is_some() {
                        found = Some((i, s.is_empty()));
                        break;
                    }
                }
            }
        }
        let Some((i, now_empty)) = found else { return Ok(false) };
        if now_empty {
            entries.remove(i);
        }
        self.write_doc(&doc)?;
        Ok(true)
    }

    /// The output was spent with `preimage`: removes its saved secret, but ONLY if the saved text is exactly that preimage (ends
    /// stripped, UTF-8). A different text (a hand-edited file) is kept.
    ///
    /// # Errors
    /// [`TcsError`] on a read or write failure.
    pub fn remove_if_spent(&self, txid: &str, vout: u64, preimage: &[u8]) -> Result<bool, TcsError> {
        let Some(saved) = self.secret_of(txid, vout)? else { return Ok(false) };
        if saved.trim().as_bytes() != preimage {
            return Ok(false);
        }
        self.remove_secret(txid, vout)
    }

    /// Lower-case txids that have at least one usable secret.
    ///
    /// # Errors
    /// [`TcsError`] when the file cannot be read.
    pub fn txids(&self) -> Result<BTreeSet<String>, TcsError> {
        Ok(self.list_entries()?.into_iter().map(|r| r.txid).collect())
    }

    /// Modification time in seconds (0 when the file does not exist).
    #[must_use]
    pub fn mtime(&self) -> f64 {
        std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0.0, |d| d.as_secs_f64())
    }

    /// `(mtime in ns, size)`; `(0, 0)` when the file does not exist.
    #[must_use]
    pub fn signature(&self) -> (u128, u64) {
        match std::fs::metadata(&self.path) {
            Ok(m) => (m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos()), m.len()),
            Err(_) => (0, 0),
        }
    }

    /// Runs `f` while holding this file's process-wide lock (the secret watcher writes the file too); `f` must not call this store.
    pub fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let _g = lock(&self.state);
        f()
    }

    /// Messages for the user (a damaged file was set aside); each is returned once.
    #[must_use]
    pub fn take_notices(&self) -> Vec<String> {
        std::mem::take(&mut lock(&self.state).notices)
    }
}

/// Creates an empty `.tcs` at `path` if there is no file there yet (an existing file is never touched).
///
/// # Errors
/// [`TcsError`] when the file cannot be written.
pub fn ensure_tcs(path: &Path) -> Result<TcsStore, TcsError> {
    let store = TcsStore::new(path);
    let _g = lock(&store.state);
    if !store.path.exists() {
        store.write_doc(&empty_doc())?;
    }
    drop(_g);
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tencoin-tcs-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("w.tcs")
    }

    const T1: &str = "9f2c000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn add_list_remove() {
        let p = tmp("a");
        let s = ensure_tcs(&p).unwrap();
        s.add_entry(T1, &[(0, "TCS-A".into()), (5, "manual".into())], Some(100)).unwrap();
        s.add_entry(&T1.to_uppercase(), &[(7, "x".into())], Some(999)).unwrap();
        let rows = s.list_entries().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].created_at, 100);
        assert_eq!(s.secret_of(T1, 5).unwrap().as_deref(), Some("manual"));
        assert!(!s.remove_if_spent(T1, 5, b"other").unwrap());
        assert!(s.remove_if_spent(T1, 5, b"manual").unwrap());
        assert!(s.remove_secret(T1, 0).unwrap() && s.remove_secret(T1, 7).unwrap());
        assert!(s.list_entries().unwrap().is_empty());
        assert!(s.add_entry("zz", &[(0, "a".into())], None).is_err());
        assert!(s.add_entry(T1, &[(0, "  ".into())], None).is_err());
    }

    #[test]
    fn damaged_file_is_kept() {
        let p = tmp("b");
        std::fs::write(&p, b"{not json").unwrap();
        let s = TcsStore::new(&p);
        assert!(s.list_entries().unwrap().is_empty());
        assert_eq!(s.take_notices().len(), 1);
        assert!(s.take_notices().is_empty());
        let n = std::fs::read_dir(p.parent().unwrap()).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".corrupt-")).count();
        assert_eq!(n, 1);
    }
}
