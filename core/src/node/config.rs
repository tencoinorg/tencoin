// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Same files, same keys, same defaults, same order, so a data directory configured by one node is read by the other.

use crate::rpc::json::{dumps_with, loads, JsonValue};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};

pub const DEFAULT_P2P_PORT: i64 = 10110;
pub const DEFAULT_RPC_PORT: i64 = 10111;
pub const MAX_PEER_CONNECTIONS: i64 = 40;
pub const DEFAULT_DNS_SEED: &str = "seed.tencoin.org";
pub const OBSOLETE_DNS_SEEDS: [&str; 1] = ["seed.tenoscan.io"];
pub const MAX_MEMPOOL_SIZE_MB: i64 = 300;
pub const MEMPOOL_EXPIRY_SECONDS: i64 = 72 * 3600;
pub const AUTH_FILE: &str = "auth.json";

const SENSITIVE_KEYS: [&str; 2] = ["rpc_token", "rpc_password"];

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<String>),
}

impl Value {
    fn text(&self) -> String {
        match self {
            Self::Bool(b) => (if *b { "1" } else { "0" }).to_owned(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => crate::rpc::textfmt::float_repr(*f),
            Self::Str(s) => s.clone(),
            Self::List(l) => l.join(","),
        }
    }

    fn json(&self) -> JsonValue {
        match self {
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Int(i) => crate::rpc::build::jint(*i),
            Self::Float(f) => JsonValue::Float(*f),
            Self::Str(s) => crate::rpc::build::jstr(s),
            Self::List(l) => JsonValue::List(l.iter().map(|s| crate::rpc::build::jstr(s)).collect()),
        }
    }
}

fn from_json(v: &JsonValue) -> Option<Value> {
    Some(match v {
        JsonValue::Bool(b) => Value::Bool(*b),
        JsonValue::Int(i) => Value::Int(i64::try_from(i).ok()?),
        JsonValue::Float(f) => Value::Float(*f),
        JsonValue::Str(s) => Value::Str(s.iter().filter_map(|c| char::from_u32(*c)).collect()),
        JsonValue::List(l) => Value::List(
            l.iter()
                .map(|x| match x {
                    JsonValue::Str(s) => s.iter().filter_map(|c| char::from_u32(*c)).collect(),
                    _ => String::new(),
                })
                .collect(),
        ),
        _ => return None,
    })
}

/// Windows included).
fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0_u8; n];
    if getrandom::getrandom(&mut out).is_ok() {
        return out;
    }
    // last resort only (the operating system refused): `RandomState` is seeded by the operating system's generator as well
    out.clear();
    while out.len() < n {
        out.extend_from_slice(&RandomState::new().build_hasher().finish().to_le_bytes());
    }
    out.truncate(n);
    out
}

pub fn generate_rpc_token() -> String {
    random_bytes(16).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn generate_rpc_password() -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bytes = random_bytes(18);
    let mut out = String::with_capacity(24);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0_u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for k in 0..4 {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    out
}

/// The settings of one data directory.
#[derive(Debug, Clone)]
pub struct ConfigManager {
    pub data_dir: PathBuf,
    config_file: PathBuf,
    json_config_file: PathBuf,
    auth_file: PathBuf,
    pub config: Vec<(String, Value)>,
    /// One-shot options of this start (never saved): `reindex`, `reindex_chainstate`.
    pub reindex: bool,
    pub reindex_chainstate: bool,
}

impl ConfigManager {
    fn defaults(data_dir: &Path) -> Vec<(String, Value)> {
        let b = Value::Bool;
        let i = Value::Int;
        let s = |x: &str| Value::Str(x.to_owned());
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
        let abs = plain_path(std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf()));
        [
            ("p2p_port", i(DEFAULT_P2P_PORT)),
            ("rpc_port", i(DEFAULT_RPC_PORT)),
            ("rpc_bind", s("127.0.0.1")),
            ("max_connections", i(MAX_PEER_CONNECTIONS)),
            ("dns_seed", s(DEFAULT_DNS_SEED)),
            ("dns_seed_enabled", b(true)),
            ("rpc_auth_type", s("token")),
            ("rpc_token", s("")),
            ("rpc_user", s("tencoin")),
            ("rpc_password", s("")),
            ("rpc_allow_ip", Value::List(vec!["127.0.0.1".to_owned()])),
            ("rpc_public_enabled", b(true)),
            ("data_dir", s(&abs.to_string_lossy())),
            ("prune_enabled", b(false)),
            ("prune_size_mb", i(10_000)),
            ("max_mempool_size_mb", i(MAX_MEMPOOL_SIZE_MB)),
            ("max_mempool_tx_count", i(50_000)),
            ("mempool_expiry_hours", Value::Float((MEMPOOL_EXPIRY_SECONDS / 3600) as f64)),
            ("min_relay_fee", i(0)),
            ("log_level", s("INFO")),
            ("log_file_enabled", b(true)),
            ("log_file_name", s("tencoin.log")),
            ("log_file_level", s("DEBUG")),
            ("log_max_mb", i(10)),
            ("log_backups", i(5)),
            ("gui_enabled", b(true)),
            ("gui_auto_start", b(true)),
            ("gui_minimize_to_tray", b(false)),
            ("gui_dark_mode", b(false)),
            ("gui_display_unit", s("TEC")),
            ("daemon", b(false)),
            ("testnet", b(false)),
            ("debug", b(false)),
            ("disable_wallet", b(true)),
            ("check_blocks", i(100)),
            ("check_level", i(3)),
            ("max_orphan_blocks", i(100)),
            ("max_orphan_txs", i(1000)),
            ("service_network", b(true)),
            ("service_p2p_v1", b(true)),
            ("service_relay_tx", b(true)),
            ("service_relay_block", b(true)),
            ("service_witness", b(true)),
            ("service_tmsg", b(true)),
            ("service_mempool", b(true)),
            ("service_p2p_v2", b(true)),
            ("created_at", i(created)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    /// # Errors
    /// The directory cannot be created.
    pub fn new(data_dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let mut me = Self {
            data_dir: data_dir.to_path_buf(),
            config_file: data_dir.join("tencoin.conf"),
            json_config_file: data_dir.join("config.json"),
            auth_file: data_dir.join(AUTH_FILE),
            config: Self::defaults(data_dir),
            reindex: false,
            reindex_chainstate: false,
        };
        me.load()?;
        Ok(me)
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.config.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn set_value(&mut self, key: &str, value: Value) {
        match self.config.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = value,
            None => self.config.push((key.to_owned(), value)),
        }
    }

    #[must_use]
    pub fn get_int(&self, key: &str, default: i64) -> i64 {
        match self.get(key) {
            Some(Value::Int(i)) => *i,
            Some(Value::Float(f)) => *f as i64,
            Some(Value::Str(s)) => s.trim().parse().unwrap_or(default),
            Some(Value::Bool(b)) => i64::from(*b),
            _ => default,
        }
    }

    #[must_use]
    pub fn get_str(&self, key: &str, default: &str) -> String {
        match self.get(key) {
            Some(Value::Str(s)) => s.clone(),
            Some(other) => other.text(),
            None => default.to_owned(),
        }
    }

    #[must_use]
    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(Value::Bool(b)) => *b,
            Some(Value::Int(i)) => *i != 0,
            Some(Value::Str(s)) => !s.is_empty(),
            _ => default,
        }
    }

    fn read_files(&mut self) {
        if self.config_file.exists() {
            if let Ok(text) = std::fs::read_to_string(&self.config_file) {
                self.load_conf_text(&text);
            }
        }
        if self.json_config_file.exists() {
            if let Ok(text) = std::fs::read_to_string(&self.json_config_file) {
                if let Ok(JsonValue::Dict(pairs)) = loads(&text) {
                    for (k, v) in &pairs {
                        let key: String = k.iter().filter_map(|c| char::from_u32(*c)).collect();
                        if let Some(val) = from_json(v) {
                            self.set_value(&key, val);
                        }
                    }
                }
            }
        }
    }

    fn load(&mut self) -> std::io::Result<()> {
        self.read_files();
        for stale in ["privacy_link_previews", "privacy_use_proxy", "privacy_proxy_url"] {
            self.config.retain(|(k, _)| k != stale);
        }
        self.migrate_p2p_settings();
        self.load_or_create_auth()?;
        let dir = PathBuf::from(self.get_str("data_dir", &self.data_dir.to_string_lossy()));
        std::fs::create_dir_all(&dir)?;
        let abs = plain_path(std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone()));
        // The settings are saved in the data directory. When that is another one than the directory the program starts from,
        // what was saved there counts; otherwise a changed port would be lost (and overwritten) at every start.
        if abs != plain_path(std::fs::canonicalize(&self.data_dir).unwrap_or_else(|_| self.data_dir.clone())) {
            self.config_file = dir.join("tencoin.conf");
            self.json_config_file = dir.join("config.json");
            self.auth_file = dir.join(AUTH_FILE);
            self.read_files();
            self.load_or_create_auth()?;
        }
        self.set_value("data_dir", Value::Str(abs.to_string_lossy().into_owned()));
        self.data_dir = dir;
        self.config_file = self.data_dir.join("tencoin.conf");
        self.json_config_file = self.data_dir.join("config.json");
        self.auth_file = self.data_dir.join(AUTH_FILE);
        Ok(())
    }

    fn load_conf_text(&mut self, text: &str) {
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let mut key = k.trim().to_lowercase();
            let value = v.trim();
            if key == "datadir" {
                key = "data_dir".to_owned();
            }
            if SENSITIVE_KEYS.contains(&key.as_str()) {
                continue;
            }
            let lower = value.to_lowercase();
            let parsed = if ["true", "yes", "1"].contains(&lower.as_str()) {
                Value::Bool(true)
            } else if ["false", "no", "0"].contains(&lower.as_str()) {
                Value::Bool(false)
            } else if !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()) {
                value.parse().map_or_else(|_| Value::Str(value.to_owned()), Value::Int)
            } else if is_ip_address(value) {
                Value::Str(value.to_owned())
            } else if value.contains('.') && value.parse::<f64>().is_ok() {
                Value::Float(value.parse().unwrap_or(0.0))
            } else {
                Value::Str(value.to_owned())
            };
            self.set_value(&key, parsed);
        }
    }

    fn migrate_p2p_settings(&mut self) {
        let seed = self.get_str("dns_seed", "");
        if OBSOLETE_DNS_SEEDS.contains(&seed.trim()) || seed.is_empty() {
            self.set_value("dns_seed", Value::Str(DEFAULT_DNS_SEED.to_owned()));
        }
        match self.get("max_connections") {
            Some(Value::Int(8)) => self.set_value("max_connections", Value::Int(MAX_PEER_CONNECTIONS)),
            Some(Value::Int(_)) | None => {}
            Some(_) => self.set_value("max_connections", Value::Int(MAX_PEER_CONNECTIONS)),
        }
    }

    fn load_or_create_auth(&mut self) -> std::io::Result<()> {
        let mut auth: Vec<(String, JsonValue)> = Vec::new();
        if self.auth_file.exists() {
            if let Ok(text) = std::fs::read_to_string(&self.auth_file) {
                if let Ok(JsonValue::Dict(p)) = loads(&text) {
                    auth = p
                        .into_iter()
                        .map(|(k, v)| (k.iter().filter_map(|c| char::from_u32(*c)).collect(), v))
                        .collect();
                }
            }
        }
        for key in ["rpc_token", "rpc_password", "rpc_user", "rpc_auth_type"] {
            if let Some((_, JsonValue::Str(s))) = auth.iter().find(|(k, _)| k == key) {
                if !s.is_empty() {
                    let text: String = s.iter().filter_map(|c| char::from_u32(*c)).collect();
                    self.set_value(key, Value::Str(text));
                }
            }
        }
        let mut changed = false;
        if self.get_str("rpc_token", "").is_empty() {
            self.set_value("rpc_token", Value::Str(generate_rpc_token()));
            changed = true;
        }
        if self.get_str("rpc_password", "").is_empty() {
            self.set_value("rpc_password", Value::Str(generate_rpc_password()));
            changed = true;
        }
        if self.get_str("rpc_user", "").is_empty() {
            self.set_value("rpc_user", Value::Str("tencoin".to_owned()));
            changed = true;
        }
        if changed || !self.auth_file.exists() {
            self.save_auth()?;
        }
        Ok(())
    }

    fn save_auth(&self) -> std::io::Result<()> {
        let s = |k: &str, d: &str| crate::rpc::build::jstr(&self.get_str(k, d));
        let payload = crate::rpc::build::obj(vec![
            ("rpc_auth_type", s("rpc_auth_type", "token")),
            ("rpc_token", s("rpc_token", "")),
            ("rpc_user", s("rpc_user", "tencoin")),
            ("rpc_password", s("rpc_password", "")),
        ]);
        let text = dumps_with(&payload, Some(2), true).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        std::fs::write(&self.auth_file, text)
    }

    /// # Errors
    /// A file cannot be written.
    pub fn save(&self) -> std::io::Result<()> {
        let mut conf = String::from("# Tencoin Core Configuration\n# Generated: node\n\n");
        for (k, v) in &self.config {
            if SENSITIVE_KEYS.contains(&k.as_str()) {
                continue;
            }
            conf.push_str(&format!("{k}={}\n", v.text()));
        }
        std::fs::write(&self.config_file, conf)?;
        let pairs: Vec<(&str, JsonValue)> = self
            .config
            .iter()
            .filter(|(k, _)| !SENSITIVE_KEYS.contains(&k.as_str()))
            .map(|(k, v)| (k.as_str(), v.json()))
            .collect();
        let text = dumps_with(&crate::rpc::build::obj(pairs), Some(2), true)
            .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        std::fs::write(&self.json_config_file, text)?;
        self.save_auth()?;
        // `write_datadir_pointer`: the file `datadir` in the OS default directory names the real data directory, so the CLI finds it
        let _ = write_datadir_pointer(&self.data_dir);
        Ok(())
    }

    /// Saves a copy of the settings in `dir`; `data_dir` stays what it is.
    ///
    /// # Errors
    /// A file cannot be written.
    pub fn save_in(&mut self, dir: &Path) -> std::io::Result<()> {
        let before = (self.config_file.clone(), self.json_config_file.clone(), self.auth_file.clone());
        self.config_file = dir.join("tencoin.conf");
        self.json_config_file = dir.join("config.json");
        self.auth_file = dir.join(AUTH_FILE);
        let done = self.save();
        (self.config_file, self.json_config_file, self.auth_file) = before;
        done
    }

    /// `get_rpc_auth()` as the authenticator wants it.
    #[must_use]
    pub fn auth_config(&self) -> crate::rpc::server::AuthConfig {
        let allowed = match self.get("rpc_allow_ip") {
            Some(Value::List(l)) => l.clone(),
            Some(Value::Str(s)) => s.split(',').map(|x| x.trim().to_owned()).filter(|x| !x.is_empty()).collect(),
            _ => vec!["127.0.0.1".to_owned()],
        };
        crate::rpc::server::AuthConfig {
            auth_type: self.get_str("rpc_auth_type", "token"),
            token: Some(self.get_str("rpc_token", "")),
            user: Some(self.get_str("rpc_user", "tencoin")),
            password: Some(self.get_str("rpc_password", "")),
            allowed_ips: allowed,
            ..crate::rpc::server::AuthConfig::default()
        }
    }

    /// `validate()`: the problems of the settings.
    #[must_use]
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let p2p = self.get_int("p2p_port", DEFAULT_P2P_PORT);
        let rpc = self.get_int("rpc_port", DEFAULT_RPC_PORT);
        if !(1024..=65535).contains(&p2p) {
            errors.push(format!("Invalid P2P port: {p2p}"));
        }
        if !(1024..=65535).contains(&rpc) {
            errors.push(format!("Invalid RPC port: {rpc}"));
        }
        if p2p == rpc {
            errors.push("P2P and RPC ports must be different".to_owned());
        }
        errors
    }
}

fn plain_path(p: PathBuf) -> PathBuf {
    let text = p.to_string_lossy().into_owned();
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        if !rest.starts_with("UNC\\") {
            return PathBuf::from(rest);
        }
    }
    p
}

fn is_ip_address(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.trim().parse::<u8>().is_ok())
}

/// `get_default_data_dir()`: `TENCOIN_DATADIR`, else `%APPDATA%\Tencoin` (Windows) or `~/.tencoin`.
#[must_use]
pub fn default_data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("TENCOIN_DATADIR") {
        return PathBuf::from(d);
    }
    if cfg!(windows) {
        let base = std::env::var_os("APPDATA")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        return base.join("Tencoin");
    }
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from).join(".tencoin")
}

/// `write_datadir_pointer(data_dir)`: `<default data dir>/datadir` holds the absolute path of the data directory in use.
///
/// # Errors
/// The pointer file cannot be written.
pub fn write_datadir_pointer(data_dir: &Path) -> std::io::Result<()> {
    let default = default_data_dir();
    std::fs::create_dir_all(&default)?;
    let abs = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut text = abs.display().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        text = rest.to_owned();
    }
    std::fs::write(default.join("datadir"), text)
}

#[cfg(test)]
mod redirect_tests {
    use super::*;

    #[test]
    fn a_port_saved_in_a_moved_data_directory_is_read_back() {
        let base = std::env::temp_dir().join(format!("tencoin-conf-{}", std::process::id()));
        let (start, moved) = (base.join("start"), base.join("moved"));
        std::fs::create_dir_all(&start).unwrap();
        std::fs::create_dir_all(&moved).unwrap();
        std::fs::write(start.join("tencoin.conf"), format!("data_dir={}\np2p_port=10110\n", moved.display())).unwrap();
        let mut c = ConfigManager::new(&start).unwrap();
        c.set_value("p2p_port", Value::Int(14_110));
        c.save().unwrap();
        assert_eq!(ConfigManager::new(&start).unwrap().get_int("p2p_port", 0), 14_110);
        let _ = std::fs::remove_dir_all(&base);
    }
}
