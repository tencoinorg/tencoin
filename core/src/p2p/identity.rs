// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::util::{now, random_bytes};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const NODE_ID_LEN: usize = 32;
/// A full ban score fades in a day.
pub const MISBEHAVIOR_DECAY_PER_HOUR: f64 = 100.0 / 24.0;
pub const MAX_IDENTITIES: usize = 5000;

#[derive(Debug, Clone, PartialEq)]
pub struct IdentityRec {
    pub node_id: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub last_ip: Option<String>,
    pub dial_port: Option<u16>,
    pub height: i64,
    pub user_agent: String,
    pub connections: u32,
    pub reliability: f64,
    pub misbehavior: f64,
    pub misbehavior_ts: f64,
    pub banned_until: f64,
    pub ban_reason: String,
}

#[derive(Debug)]
pub struct IdentityBook {
    path: Option<PathBuf>,
    ids: BTreeMap<String, IdentityRec>,
    pub local_id: [u8; NODE_ID_LEN],
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0_u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c }).collect()
}

impl IdentityBook {
    /// Opens (or creates) the book; a new node id is made on the first start.
    #[must_use]
    pub fn new(path: Option<PathBuf>) -> Self {
        let mut local = [0_u8; NODE_ID_LEN];
        let mut fresh = true;
        let mut ids = BTreeMap::new();
        if let Some(p) = &path {
            if let Ok(text) = std::fs::read_to_string(p) {
                for (n, line) in text.lines().enumerate() {
                    if n == 0 {
                        if let Some(id) = line.strip_prefix("node_id=").and_then(unhex32) {
                            local = id;
                            fresh = false;
                        }
                        continue;
                    }
                    let f: Vec<&str> = line.split('\t').collect();
                    if f.len() < 13 {
                        continue;
                    }
                    let rec = IdentityRec {
                        node_id: f[0].to_owned(),
                        first_seen: f[1].parse().unwrap_or(0),
                        last_seen: f[2].parse().unwrap_or(0),
                        last_ip: if f[3].is_empty() { None } else { Some(f[3].to_owned()) },
                        dial_port: f[4].parse().ok(),
                        height: f[5].parse().unwrap_or(0),
                        user_agent: f[6].to_owned(),
                        connections: f[7].parse().unwrap_or(0),
                        reliability: f[8].parse().unwrap_or(1.0),
                        misbehavior: f[9].parse().unwrap_or(0.0),
                        misbehavior_ts: f[10].parse().unwrap_or(0.0),
                        banned_until: f[11].parse().unwrap_or(0.0),
                        ban_reason: f[12].to_owned(),
                    };
                    ids.insert(rec.node_id.clone(), rec);
                }
            }
        }
        if fresh {
            let b = random_bytes(NODE_ID_LEN);
            local.copy_from_slice(&b[..NODE_ID_LEN]);
        }
        let me = Self { path, ids, local_id: local };
        if fresh {
            me.save();
        }
        me
    }

    fn save(&self) {
        let Some(p) = &self.path else { return };
        let mut text = format!("node_id={}\n", hex(&self.local_id));
        for r in self.ids.values() {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                r.node_id,
                r.first_seen,
                r.last_seen,
                r.last_ip.as_deref().unwrap_or(""),
                r.dial_port.map_or(String::new(), |x| x.to_string()),
                r.height,
                clean(&r.user_agent),
                r.connections,
                r.reliability,
                r.misbehavior,
                r.misbehavior_ts,
                r.banned_until,
                clean(&r.ban_reason)
            ));
        }
        let mut tmp = p.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, p);
        }
    }

    fn prune(&mut self) {
        if self.ids.len() <= MAX_IDENTITIES {
            return;
        }
        let t = now();
        let mut by_seen: Vec<(&String, i64)> = self.ids.iter().map(|(k, r)| (k, r.last_seen)).collect();
        by_seen.sort_by_key(|(_, s)| std::cmp::Reverse(*s));
        let keep: std::collections::BTreeSet<String> = by_seen.iter().take(MAX_IDENTITIES).map(|(k, _)| (*k).clone()).collect();
        self.ids.retain(|k, r| keep.contains(k) || r.banned_until > t);
    }

    #[must_use]
    pub fn get(&self, node_id: &str) -> Option<IdentityRec> {
        self.ids.get(node_id).cloned()
    }

    fn decayed(rec: &IdentityRec, t: f64) -> f64 {
        if rec.misbehavior <= 0.0 {
            return 0.0;
        }
        let hours = ((t - rec.misbehavior_ts) / 3600.0).max(0.0);
        (rec.misbehavior - hours * MISBEHAVIOR_DECAY_PER_HOUR).max(0.0)
    }

    #[must_use]
    pub fn misbehavior(&self, node_id: &str) -> f64 {
        self.ids.get(node_id).map_or(0.0, |r| Self::decayed(r, now()))
    }

    #[must_use]
    pub fn is_banned(&self, node_id: &str) -> bool {
        self.ids.get(node_id).is_some_and(|r| r.banned_until > now())
    }

    /// The node is connected right now from `ip`; returns what was known BEFORE this call.
    pub fn touch(&mut self, node_id: &str, ip: &str, dial_port: Option<u16>, height: i64, user_agent: &str) -> Option<IdentityRec> {
        let t = now();
        let prev = self.ids.get(node_id).cloned();
        let rec = self.ids.entry(node_id.to_owned()).or_insert_with(|| IdentityRec {
            node_id: node_id.to_owned(),
            first_seen: t as i64,
            last_seen: t as i64,
            last_ip: Some(ip.to_owned()),
            dial_port,
            height,
            user_agent: user_agent.to_owned(),
            connections: 0,
            reliability: 1.0,
            misbehavior: 0.0,
            misbehavior_ts: t,
            banned_until: 0.0,
            ban_reason: String::new(),
        });
        rec.last_seen = t as i64;
        rec.last_ip = Some(ip.to_owned());
        if dial_port.is_some() {
            rec.dial_port = dial_port;
        }
        rec.height = height;
        rec.user_agent = user_agent.to_owned();
        rec.connections += 1;
        self.prune();
        self.save();
        prev
    }

    pub fn set_reliability(&mut self, node_id: &str, score: f64) {
        if let Some(r) = self.ids.get_mut(node_id) {
            r.reliability = score;
            self.save();
        }
    }

    /// Adds to the node's misbehaviour score (after the old score decayed); returns the new total.
    pub fn add_misbehavior(&mut self, node_id: &str, score: f64) -> f64 {
        let t = now();
        let Some(r) = self.ids.get_mut(node_id) else { return score };
        r.misbehavior = Self::decayed(r, t) + score;
        r.misbehavior_ts = t;
        let total = r.misbehavior;
        self.save();
        total
    }

    pub fn ban(&mut self, node_id: &str, seconds: f64, reason: &str) {
        if let Some(r) = self.ids.get_mut(node_id) {
            r.banned_until = now() + seconds;
            r.ban_reason = reason.to_owned();
            self.save();
        }
    }

    /// An operator lifted the ban of `ip`: lift the ban of every node id last seen there too.
    pub fn unban_by_ip(&mut self, ip: &str) -> usize {
        let t = now();
        let mut n = 0;
        for r in self.ids.values_mut() {
            if r.last_ip.as_deref() == Some(ip) && r.banned_until > t {
                r.banned_until = 0.0;
                r.misbehavior = 0.0;
                n += 1;
            }
        }
        if n > 0 {
            self.save();
        }
        n
    }

    pub fn unban_all(&mut self) -> usize {
        let t = now();
        let mut n = 0;
        for r in self.ids.values_mut() {
            if r.banned_until > t {
                r.banned_until = 0.0;
                r.misbehavior = 0.0;
                n += 1;
            }
        }
        if n > 0 {
            self.save();
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_misbehavior_and_ban() {
        let mut b = IdentityBook::new(None);
        let id = hex(&[5_u8; 32]);
        assert!(b.touch(&id, "1.2.3.4", Some(10110), 5, "/x/").is_none());
        let prev = b.touch(&id, "5.6.7.8", Some(10110), 6, "/x/").unwrap();
        assert_eq!(prev.last_ip.as_deref(), Some("1.2.3.4"));
        assert!(b.add_misbehavior(&id, 30.0) >= 29.9);
        assert!(b.misbehavior(&id) > 29.0);
        assert!(!b.is_banned(&id));
        b.ban(&id, 3600.0, "bad");
        assert!(b.is_banned(&id));
        assert_eq!(b.unban_by_ip("5.6.7.8"), 1);
        assert!(!b.is_banned(&id));
        assert_eq!(unhex32(&hex(&[9_u8; 32])), Some([9_u8; 32]));
        assert_eq!(unhex32("zz"), None);
    }

    #[test]
    fn the_node_id_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("tcrs-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.dat");
        let a = IdentityBook::new(Some(path.clone()));
        let mut b = IdentityBook::new(Some(path.clone()));
        assert_eq!(a.local_id, b.local_id);
        b.touch(&hex(&[1_u8; 32]), "9.9.9.9", None, 1, "ua\twith tab");
        let c = IdentityBook::new(Some(path));
        assert_eq!(c.get(&hex(&[1_u8; 32])).unwrap().user_agent, "ua with tab");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
