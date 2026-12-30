// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Every address lives in exactly one of two tables, `new` (heard of) and `tried` (connected at least once); a keyed hash
//! decides its bucket and slot, so one peer or one /16 can only reach a small part of a table. The records are owned by
//! [`super::book::PeerBook`] and passed in; this type holds the tables, the key and the rules.

use super::util::{netgroup, now, random_bytes, Rng};
use crate::consensus::hash::sha256;
use std::collections::BTreeMap;

pub const NEW_BUCKET_COUNT: u64 = 256;
pub const TRIED_BUCKET_COUNT: u64 = 64;
pub const BUCKET_SIZE: u64 = 64;
pub const NEW_BUCKETS_PER_SOURCE_GROUP: u64 = 32;
pub const TRIED_BUCKETS_PER_GROUP: u64 = 8;
pub const HORIZON_SECONDS: f64 = 30.0 * 24.0 * 3600.0;
pub const RETRIES: u32 = 3;
pub const MAX_FAILURES: u32 = 10;
pub const MIN_FAIL_SECONDS: f64 = 7.0 * 24.0 * 3600.0;
pub const ADDR_MAX_PERCENT: usize = 23;
pub const ADDR_MAX_COUNT: usize = 250;
pub const FUTURE_SLACK: f64 = 10.0 * 60.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    New,
    Tried,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PeerRecord {
    pub ip: String,
    pub port: u16,
    pub first_seen: i64,
    pub last_seen: i64,
    pub last_connected: Option<i64>,
    pub successful_connections: u32,
    pub failed_connections: u32,
    pub reliability_score: f64,
    pub height: i64,
    pub version: i32,
    pub services: u64,
    pub source: Option<String>,
    pub last_try: i64,
    pub attempts: u32,
    pub last_success: i64,
    /// A connection-only entry (never saved, never dialed).
    pub ephemeral: bool,
    pub table: Option<Table>,
    pub bucket: Option<u64>,
    pub slot: Option<u64>,
}

impl PeerRecord {
    #[must_use]
    pub fn new(ip: &str, port: u16, now_ts: i64) -> Self {
        Self {
            ip: ip.to_owned(),
            port,
            first_seen: now_ts,
            last_seen: now_ts,
            last_connected: None,
            successful_connections: 0,
            failed_connections: 0,
            reliability_score: 1.0,
            height: 0,
            version: 0,
            services: 0,
            source: None,
            last_try: 0,
            attempts: 0,
            last_success: 0,
            ephemeral: false,
            table: None,
            bucket: None,
            slot: None,
        }
    }
}

pub type Records = BTreeMap<String, PeerRecord>;

enum Part<'a> {
    Bytes(&'a [u8]),
    Int(u64),
    Str(&'a str),
}

fn h(parts: &[Part<'_>]) -> u64 {
    let mut buf = Vec::new();
    for p in parts {
        match p {
            Part::Bytes(b) => buf.extend_from_slice(b),
            Part::Int(i) => buf.extend_from_slice(&i.to_le_bytes()),
            Part::Str(s) => buf.extend_from_slice(s.as_bytes()),
        }
    }
    let d = sha256(&buf);
    let mut a = [0_u8; 8];
    a.copy_from_slice(&d[..8]);
    u64::from_le_bytes(a)
}

#[derive(Debug)]
pub struct AddrMan {
    pub key: [u8; 32],
    pub new_table: BTreeMap<u64, BTreeMap<u64, String>>,
    pub tried_table: BTreeMap<u64, BTreeMap<u64, String>>,
    rng: Rng,
}

impl AddrMan {
    #[must_use]
    pub fn new() -> Self {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&random_bytes(32));
        Self { key, new_table: BTreeMap::new(), tried_table: BTreeMap::new(), rng: Rng::new() }
    }

    fn new_bucket(&self, ip: &str, source_ip: &str) -> u64 {
        let g = netgroup(ip);
        let sg = netgroup(if source_ip.is_empty() { ip } else { source_ip });
        let k = h(&[Part::Bytes(&self.key), Part::Str(&g), Part::Str(&sg)]) % NEW_BUCKETS_PER_SOURCE_GROUP;
        h(&[Part::Bytes(&self.key), Part::Str("new"), Part::Str(&sg), Part::Int(k)]) % NEW_BUCKET_COUNT
    }

    fn tried_bucket(&self, ip: &str, port: u16) -> u64 {
        let k = h(&[Part::Bytes(&self.key), Part::Str(&format!("{ip}:{port}"))]) % TRIED_BUCKETS_PER_GROUP;
        h(&[Part::Bytes(&self.key), Part::Str("tried"), Part::Str(&netgroup(ip)), Part::Int(k)]) % TRIED_BUCKET_COUNT
    }

    fn slot(&self, table: &str, bucket: u64, peer_key: &str) -> u64 {
        h(&[Part::Bytes(&self.key), Part::Str(table), Part::Int(bucket), Part::Str(peer_key)]) % BUCKET_SIZE
    }

    fn unplace(&mut self, records: &mut Records, peer_key: &str) {
        let Some(rec) = records.get_mut(peer_key) else { return };
        if let (Some(t), Some(b), Some(s)) = (rec.table, rec.bucket, rec.slot) {
            let table = if t == Table::New { &mut self.new_table } else { &mut self.tried_table };
            if let Some(slots) = table.get_mut(&b) {
                if slots.get(&s).map(String::as_str) == Some(peer_key) {
                    slots.remove(&s);
                }
            }
        }
        rec.table = None;
        rec.bucket = None;
        rec.slot = None;
    }

    fn place(&mut self, records: &mut Records, peer_key: &str, table: Table, bucket: u64, t: f64) -> bool {
        if !records.contains_key(peer_key) {
            return false;
        }
        let tname = if table == Table::New { "new" } else { "tried" };
        let slot = self.slot(tname, bucket, peer_key);
        let occupant = {
            let tbl = if table == Table::New { &mut self.new_table } else { &mut self.tried_table };
            tbl.entry(bucket).or_default().get(&slot).cloned()
        };
        if let Some(occ) = occupant {
            if occ != peer_key {
                let better = records.get(&occ).is_some_and(|r| !Self::is_terrible(r, t));
                if better {
                    if table == Table::New {
                        return false;
                    }
                    self.unplace(records, &occ);
                    self.place_new_or_drop(records, &occ, t);
                } else {
                    self.unplace(records, &occ);
                }
            }
        }
        self.unplace(records, peer_key);
        let tbl = if table == Table::New { &mut self.new_table } else { &mut self.tried_table };
        tbl.entry(bucket).or_default().insert(slot, peer_key.to_owned());
        if let Some(rec) = records.get_mut(peer_key) {
            rec.table = Some(table);
            rec.bucket = Some(bucket);
            rec.slot = Some(slot);
        }
        true
    }

    fn place_new_or_drop(&mut self, records: &mut Records, peer_key: &str, t: f64) {
        let Some(rec) = records.get(peer_key) else { return };
        let src = rec.source.clone().unwrap_or_else(|| rec.ip.clone());
        let b = self.new_bucket(&rec.ip, &src);
        if !self.place(records, peer_key, Table::New, b, t) {
            if let Some(rec) = records.get_mut(peer_key) {
                rec.table = None;
                rec.bucket = None;
                rec.slot = None;
            }
        }
    }

    /// Places every record (after the records were loaded). Records that worked before go to `tried`.
    pub fn rebuild(&mut self, records: &mut Records) {
        let t = now();
        self.new_table.clear();
        self.tried_table.clear();
        for r in records.values_mut() {
            r.table = None;
            r.bucket = None;
            r.slot = None;
        }
        let mut keys: Vec<(String, i64, bool, String, u16)> = records
            .iter()
            .filter(|(_, r)| !r.ephemeral)
            .map(|(k, r)| (k.clone(), r.last_connected.unwrap_or(0), r.successful_connections > 0 || r.last_connected.is_some(), r.ip.clone(), r.port))
            .collect();
        keys.sort_by_key(|(_, lc, _, _, _)| std::cmp::Reverse(*lc));
        for (key, _, worked, ip, port) in keys {
            if worked {
                let b = self.tried_bucket(&ip, port);
                if self.place(records, &key, Table::Tried, b, t) {
                    continue;
                }
            }
            self.place_new_or_drop(records, &key, t);
        }
    }

    /// Index a record that was just created. False if it found no free slot.
    pub fn add(&mut self, records: &mut Records, peer_key: &str, source_ip: Option<&str>) -> bool {
        let Some(rec) = records.get_mut(peer_key) else { return false };
        if rec.ephemeral {
            return false;
        }
        if rec.table.is_some() {
            return true;
        }
        if let Some(s) = source_ip {
            rec.source = Some(s.to_owned());
        }
        let src = rec.source.clone().unwrap_or_else(|| rec.ip.clone());
        let b = self.new_bucket(&rec.ip, &src);
        self.place(records, peer_key, Table::New, b, now())
    }

    pub fn attempt(records: &mut Records, peer_key: &str) {
        if let Some(r) = records.get_mut(peer_key) {
            r.last_try = now() as i64;
            r.attempts = r.attempts.saturating_add(1);
        }
    }

    /// The node connected to this address successfully: it moves to the `tried` table.
    pub fn good(&mut self, records: &mut Records, peer_key: &str) {
        let (ip, port, already) = {
            let Some(rec) = records.get_mut(peer_key) else { return };
            if rec.ephemeral {
                return;
            }
            rec.attempts = 0;
            rec.last_success = now() as i64;
            (rec.ip.clone(), rec.port, rec.table == Some(Table::Tried))
        };
        if already {
            return;
        }
        let t = now();
        let b = self.tried_bucket(&ip, port);
        if !self.place(records, peer_key, Table::Tried, b, t) {
            self.place_new_or_drop(records, peer_key, t);
        }
    }

    pub fn remove(&mut self, records: &mut Records, peer_key: &str) {
        self.unplace(records, peer_key);
    }

    /// An address that is not worth keeping or handing out (rules of Bitcoin Core's `CAddrInfo`).
    #[must_use]
    pub fn is_terrible(rec: &PeerRecord, t: f64) -> bool {
        let last_seen = rec.last_seen as f64;
        let last_ok = rec.last_connected.unwrap_or(0) as f64;
        let last_try = rec.last_try as f64;
        if last_try > 0.0 && last_try >= t - 60.0 {
            return false;
        }
        if last_seen > 0.0 && last_seen > t + FUTURE_SLACK {
            return true;
        }
        if last_seen == 0.0 || t - last_seen > HORIZON_SECONDS {
            return true;
        }
        if last_ok == 0.0 && rec.attempts >= RETRIES {
            return true;
        }
        if last_ok > 0.0 && t - last_ok > MIN_FAIL_SECONDS && rec.failed_connections >= MAX_FAILURES {
            return true;
        }
        false
    }

    /// Relative selection weight: falls with recent attempts.
    #[must_use]
    pub fn chance(rec: &PeerRecord, t: f64) -> f64 {
        let mut c = 1.0;
        if t - rec.last_try as f64 > 0.0 && t - (rec.last_try as f64) < 600.0 {
            c *= 0.01;
        }
        c * 0.66_f64.powi(i32::try_from(rec.attempts.min(8)).unwrap_or(8))
    }

    /// One address chosen at random (tried / new about half each when both are non-empty).
    pub fn select(&mut self, records: &Records, new_only: bool, tried_only: bool, exclude: &[String]) -> Option<PeerRecord> {
        let tried_n: usize = self.tried_table.values().map(BTreeMap::len).sum();
        let new_n: usize = self.new_table.values().map(BTreeMap::len).sum();
        let use_tried = if new_only || tried_n == 0 {
            false
        } else if tried_only || new_n == 0 {
            true
        } else {
            self.rng.f64() < 0.5
        };
        let tbl = if use_tried { &self.tried_table } else { &self.new_table };
        let buckets: Vec<u64> = tbl.iter().filter(|(_, s)| !s.is_empty()).map(|(b, _)| *b).collect();
        if buckets.is_empty() {
            return None;
        }
        let mut factor = 1.0;
        let t = now();
        for _ in 0..2000 {
            let b = buckets[self.rng.below(buckets.len())];
            let Some(slots) = tbl.get(&b) else { continue };
            if slots.is_empty() {
                continue;
            }
            let keys: Vec<&String> = slots.values().collect();
            let key = keys[self.rng.below(keys.len())];
            let Some(rec) = records.get(key) else { continue };
            if exclude.contains(key) {
                continue;
            }
            if self.rng.f64() < factor * Self::chance(rec, t) {
                return Some(rec.clone());
            }
            factor *= 1.2;
        }
        None
    }

    /// A random sample for an ADDR answer: not terrible, routable, at most `max_pct` % of the book.
    pub fn get_addr(&mut self, records: &Records, max_count: usize, max_pct: usize) -> Vec<PeerRecord> {
        let t = now();
        let mut pool: Vec<PeerRecord> = records
            .values()
            .filter(|r| !r.ephemeral && r.table.is_some() && !Self::is_terrible(r, t) && super::util::is_routable(&r.ip))
            .cloned()
            .collect();
        self.rng.shuffle(&mut pool);
        let mut limit = if max_pct == 0 { pool.len() } else { pool.len().min((pool.len() * max_pct).div_ceil(100)) };
        if max_count > 0 {
            limit = limit.min(max_count);
        }
        pool.truncate(limit);
        pool
    }

    /// Drops terrible addresses from the `new` table (kept in the store if they ever worked).
    pub fn cleanup(&mut self, records: &mut Records) -> usize {
        let t = now();
        let doomed: Vec<String> = records
            .iter()
            .filter(|(_, r)| !r.ephemeral && r.table == Some(Table::New) && Self::is_terrible(r, t) && r.last_connected.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        for k in &doomed {
            self.unplace(records, k);
        }
        doomed.len()
    }

    /// `(new, tried, total)`.
    #[must_use]
    pub fn info(&self) -> (usize, usize, usize) {
        let tried: usize = self.tried_table.values().map(BTreeMap::len).sum();
        let new: usize = self.new_table.values().map(BTreeMap::len).sum();
        (new, tried, new + tried)
    }
}

impl Default for AddrMan {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ip: &str) -> PeerRecord {
        PeerRecord::new(ip, 10110, now() as i64)
    }

    #[test]
    fn add_good_remove_and_counts() {
        let mut am = AddrMan::new();
        let mut recs = Records::new();
        for i in 1..=20 {
            let ip = format!("8.8.{i}.1");
            recs.insert(format!("{ip}:10110"), rec(&ip));
        }
        let keys: Vec<String> = recs.keys().cloned().collect();
        let mut placed = 0;
        for k in &keys {
            if am.add(&mut recs, k, Some("1.1.1.1")) {
                placed += 1;
            }
        }
        assert!(placed >= 15, "{placed}");
        let (new, tried, total) = am.info();
        assert_eq!((tried, new + tried), (0, total));
        am.good(&mut recs, &keys[0]);
        assert_eq!(recs[&keys[0]].table, Some(Table::Tried));
        am.remove(&mut recs, &keys[0]);
        assert_eq!(recs[&keys[0]].table, None);
        assert!(am.select(&recs, false, false, &[]).is_some());
        let sample = am.get_addr(&recs, 250, 23);
        assert!(!sample.is_empty() && sample.len() <= 6, "{}", sample.len());
    }

    #[test]
    fn terrible_rules() {
        let t = now();
        let mut r = rec("8.8.8.8");
        assert!(!AddrMan::is_terrible(&r, t));
        r.last_seen = (t - HORIZON_SECONDS - 10.0) as i64;
        assert!(AddrMan::is_terrible(&r, t));
        let mut r = rec("8.8.8.8");
        r.attempts = RETRIES;
        assert!(AddrMan::is_terrible(&r, t));
        r.last_try = t as i64;
        assert!(!AddrMan::is_terrible(&r, t));
        let mut r = rec("8.8.8.8");
        r.last_seen = (t + 3600.0) as i64;
        assert!(AddrMan::is_terrible(&r, t));
    }
}
