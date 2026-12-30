// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Same file (`banlist.json`, written atomically), same rules.

use super::netaddr::{ip_address, ip_network, network_error};
use super::util::now;
use crate::rpc::build::{jstr, obj};
use crate::rpc::json::{dumps_with, loads, JsonValue};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const BAN_THRESHOLD: u32 = 100;
pub const DEFAULT_BAN_SECONDS: f64 = 24.0 * 3600.0;
/// "Forever" is stored as ten years.
pub const MAX_BAN_SECONDS: f64 = 10.0 * 365.0 * 24.0 * 3600.0;

#[derive(Debug, Clone, PartialEq)]
struct Ban {
    until: f64,
    created: f64,
    reason: String,
}

/// One row of `listbanned`.
#[derive(Debug, Clone, PartialEq)]
pub struct BanEntry {
    pub address: String,
    pub ban_created: i64,
    pub banned_until: i64,
    pub time_remaining: i64,
    pub ban_reason: String,
}

#[derive(Debug, Default)]
pub struct BanMan {
    path: Option<PathBuf>,
    bans: BTreeMap<String, Ban>,
    scores: BTreeMap<String, u32>,
}

fn cps(s: &str) -> Vec<u32> {
    s.chars().map(u32::from).collect()
}

fn text_of(v: &[u32]) -> String {
    v.iter().filter_map(|c| char::from_u32(*c)).collect()
}

/// `parse_subnet`: `'1.2.3.4'` or `'1.2.3.0/24'` to the canonical network text.
///
/// # Errors
pub fn parse_subnet(text: &str) -> Result<String, String> {
    let t = text.trim_matches(crate::consensus::address::is_text_space);
    if t.is_empty() {
        return Err("empty address".to_owned());
    }
    ip_network(t).map(|n| n.text()).ok_or_else(|| network_error(t))
}

impl BanMan {
    /// `BanMan(path)`: loads the list (expired bans are dropped; an unreadable file starts an empty list).
    #[must_use]
    pub fn new(path: Option<PathBuf>) -> Self {
        let mut me = Self { path, bans: BTreeMap::new(), scores: BTreeMap::new() };
        me.load();
        me
    }

    fn load(&mut self) {
        let Some(p) = &self.path else { return };
        let Ok(text) = std::fs::read_to_string(p) else { return };
        let Ok(JsonValue::Dict(top)) = loads(&text) else { return };
        let t = now();
        for (k, v) in top {
            if text_of(&k) != "bans" {
                continue;
            }
            let JsonValue::Dict(entries) = v else { continue };
            for (net, rec) in entries {
                let net = text_of(&net);
                let (Some(_), JsonValue::Dict(fields)) = (ip_network(&net), rec) else { continue };
                let num = |name: &str| -> Option<f64> {
                    fields.iter().find(|(k, _)| text_of(k) == name).and_then(|(_, v)| match v {
                        JsonValue::Float(f) => Some(*f),
                        JsonValue::Int(i) => i64::try_from(i).ok().map(|x| x as f64),
                        _ => None,
                    })
                };
                let Some(until) = num("until") else { continue };
                if until <= t {
                    continue;
                }
                let reason = fields
                    .iter()
                    .find(|(k, _)| text_of(k) == "reason")
                    .map(|(_, v)| match v {
                        JsonValue::Str(s) => text_of(s),
                        _ => String::new(),
                    })
                    .unwrap_or_default();
                self.bans.insert(net, Ban { until, created: num("created").unwrap_or(t), reason });
            }
        }
    }

    fn save(&self) {
        let Some(p) = &self.path else { return };
        let entries: Vec<(Vec<u32>, JsonValue)> = self
            .bans
            .iter()
            .map(|(net, b)| {
                (
                    cps(net),
                    obj(vec![("until", JsonValue::Float(b.until)), ("created", JsonValue::Float(b.created)), ("reason", jstr(&b.reason))]),
                )
            })
            .collect();
        let doc = obj(vec![("version", crate::rpc::build::jint(1)), ("bans", JsonValue::Dict(entries))]);
        let Ok(text) = dumps_with(&doc, Some(1), true) else { return };
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let mut tmp = p.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, p);
        }
    }

    fn sweep(&mut self, t: f64) {
        let before = self.bans.len();
        self.bans.retain(|_, b| b.until > t);
        if self.bans.len() != before {
            self.save();
        }
    }

    /// Is `ip` inside a ban?
    pub fn is_banned(&mut self, ip: &str) -> bool {
        if self.bans.is_empty() {
            return false;
        }
        self.sweep(now());
        let Some(addr) = ip_address(ip) else { return false };
        self.bans.keys().any(|net| ip_network(net).is_some_and(|n| n.contains(&addr)))
    }

    /// `list()`, oldest end first.
    pub fn list(&mut self) -> Vec<BanEntry> {
        let t = now();
        self.sweep(t);
        let mut rows: Vec<(&String, &Ban)> = self.bans.iter().collect();
        rows.sort_by(|a, b| a.1.until.partial_cmp(&b.1.until).unwrap_or(std::cmp::Ordering::Equal));
        rows.into_iter()
            .map(|(net, b)| BanEntry {
                address: net.clone(),
                ban_created: b.created as i64,
                banned_until: b.until as i64,
                time_remaining: ((b.until - t) as i64).max(0),
                ban_reason: b.reason.clone(),
            })
            .collect()
    }

    fn canonical(address: &str) -> Result<String, String> {
        let mut net = parse_subnet(address)?;
        if !address.contains('/') && net.contains('/') {
            net = net.split('/').next().unwrap_or("").to_owned();
        }
        Ok(net)
    }

    /// `ban(address, seconds, reason, absolute)`: the canonical network text.
    ///
    /// # Errors
    pub fn ban(&mut self, address: &str, seconds: Option<f64>, reason: &str, absolute: bool) -> Result<String, String> {
        let net = Self::canonical(address)?;
        let t = now();
        let until = match seconds {
            Some(s) if absolute => s,
            Some(s) if s != 0.0 => t + s,
            _ => t + DEFAULT_BAN_SECONDS,
        };
        let until = until.min(t + MAX_BAN_SECONDS);
        if until <= t {
            return Err("the ban would already be over".to_owned());
        }
        self.bans.insert(net.clone(), Ban { until, created: t, reason: reason.to_owned() });
        self.save();
        Ok(net)
    }

    /// `unban(address)`: was it banned?
    ///
    /// # Errors
    pub fn unban(&mut self, address: &str) -> Result<bool, String> {
        let net = Self::canonical(address)?;
        if self.bans.remove(&net).is_none() {
            return Ok(false);
        }
        self.save();
        Ok(true)
    }

    /// `clear()`: how many bans were lifted.
    pub fn clear(&mut self) -> usize {
        let n = self.bans.len();
        self.bans.clear();
        self.save();
        n
    }

    /// `misbehaving(conn_key, score, reason)`: true when the threshold was reached (the IP is banned for 24 h; the caller disconnects).
    pub fn misbehaving(&mut self, conn_key: &str, score: u32, reason: &str) -> bool {
        let total = self.scores.get(conn_key).copied().unwrap_or(0).saturating_add(score);
        self.scores.insert(conn_key.to_owned(), total);
        if total >= BAN_THRESHOLD {
            let ip = super::util::key_ip(conn_key).to_owned();
            let _ = self.ban(&ip, Some(DEFAULT_BAN_SECONDS), &format!("ban score {total}: {reason}"), false);
            return true;
        }
        false
    }

    pub fn set_score(&mut self, conn_key: &str, score: u32) {
        if score > 0 {
            let cur = self.scores.get(conn_key).copied().unwrap_or(0);
            self.scores.insert(conn_key.to_owned(), cur.max(score));
        }
    }

    #[must_use]
    pub fn score(&self, conn_key: &str) -> u32 {
        self.scores.get(conn_key).copied().unwrap_or(0)
    }

    pub fn forget(&mut self, conn_key: &str) {
        self.scores.remove(conn_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ban_unban_and_subnets() {
        let mut b = BanMan::new(None);
        assert!(!b.is_banned("1.2.3.4"));
        assert_eq!(b.ban("1.2.3.4", None, "test", false).unwrap(), "1.2.3.4");
        assert_eq!(b.ban("203.0.113.7/24", Some(3600.0), "net", false).unwrap(), "203.0.113.0/24");
        assert!(b.is_banned("1.2.3.4"));
        assert!(!b.is_banned("1.2.3.5"));
        assert!(b.is_banned("203.0.113.99"));
        assert_eq!(b.list().len(), 2);
        assert_eq!(b.unban("1.2.3.4").unwrap(), true);
        assert_eq!(b.unban("1.2.3.4").unwrap(), false);
        assert_eq!(b.clear(), 1);
        assert_eq!(b.ban("", None, "", false).unwrap_err(), "empty address");
        assert!(b.ban("nonsense", None, "", false).unwrap_err().contains("does not appear to be an IPv4 or IPv6 network"));
        assert_eq!(b.ban("1.2.3.4", Some(-5.0), "", false).unwrap_err(), "the ban would already be over");
    }

    #[test]
    fn score_threshold_bans_the_ip() {
        let mut b = BanMan::new(None);
        assert!(!b.misbehaving("9.9.9.9:1000", 60, "x"));
        assert_eq!(b.score("9.9.9.9:1000"), 60);
        assert!(b.misbehaving("9.9.9.9:1000", 40, "y"));
        assert!(b.is_banned("9.9.9.9"));
        b.forget("9.9.9.9:1000");
        assert_eq!(b.score("9.9.9.9:1000"), 0);
    }

    #[test]
    fn the_list_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("tcrs-ban-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("banlist.json");
        let mut b = BanMan::new(Some(path.clone()));
        b.ban("5.6.7.8", Some(3600.0), "kept", false).unwrap();
        let mut again = BanMan::new(Some(path));
        assert!(again.is_banned("5.6.7.8"));
        assert_eq!(again.list()[0].ban_reason, "kept");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
