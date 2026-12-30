// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Both pick the branch from the canonical genesis with the most accumulated work, and both are pure functions of their input.
//!
//! `best_chain` is that rule without a preference.
//!
//! The input order is the order of the block index (hash bytes ascending, the LevelDB key order) for `best_chain`, and the
//! order blocks were found in (file number, position) for `chain_from_found`.

use super::blockstore::{IndexEntry, STATUS_DISCONNECTED, STATUS_FAILED};
use crate::consensus::pow::work_from_bits;
use num_bigint::BigUint;
use std::collections::BTreeMap;

/// One block found by a scan of block files: where it links and what its header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub hash: [u8; 32],
    pub prev: [u8; 32],
    pub timestamp: u32,
    pub bits: u32,
}

/// Why no chain could be chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectError {
    /// The canonical genesis block is not in the index, or has no data (`ChainLoadError`).
    NoGenesis,
}

impl core::fmt::Display for SelectError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the canonical genesis block is not in the block index")
    }
}
impl core::error::Error for SelectError {}

fn children_of<'a, T>(map: &'a BTreeMap<[u8; 32], Vec<T>>, h: &[u8; 32]) -> &'a [T] {
    map.get(h).map_or(&[], Vec::as_slice)
}

/// Empty when `genesis` was not found. Children whose timestamp is not strictly greater than their parent's are not part of any
/// chain; the depth-first walk uses an explicit stack because the chain may be very deep.
#[must_use]
pub fn chain_from_found(genesis: &[u8; 32], found: &[Found]) -> Vec<[u8; 32]> {
    let mut by_hash: BTreeMap<[u8; 32], &Found> = BTreeMap::new();
    for f in found {
        by_hash.entry(f.hash).or_insert(f);
    }
    let Some(g) = by_hash.get(genesis).copied() else {
        return Vec::new();
    };
    let mut children: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    for f in found {
        if f.hash != *genesis && by_hash.get(&f.hash).is_some_and(|x| core::ptr::eq(*x, f)) {
            children.entry(f.prev).or_default().push(f.hash);
        }
    }
    let mut order: Vec<[u8; 32]> = Vec::new();
    let mut stack = vec![g.hash];
    while let Some(h) = stack.pop() {
        order.push(h);
        let Some(parent_ts) = by_hash.get(&h).map(|f| f.timestamp) else {
            continue;
        };
        for c in children_of(&children, &h) {
            if by_hash.get(c).is_some_and(|f| f.timestamp > parent_ts) {
                stack.push(*c);
            }
        }
    }
    let mut best_work: BTreeMap<[u8; 32], BigUint> = BTreeMap::new();
    let mut best_child: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
    for h in order.iter().rev() {
        let own = by_hash
            .get(h)
            .map_or_else(BigUint::default, |f| work_from_bits(f.bits));
        let mut top: Option<([u8; 32], &BigUint)> = None;
        for c in children_of(&children, h) {
            if let Some(w) = best_work.get(c) {
                if top.is_none_or(|(_, tw)| w > tw) {
                    top = Some((*c, w));
                }
            }
        }
        let total = match top {
            Some((c, w)) => {
                best_child.insert(*h, c);
                own + w
            }
            None => own,
        };
        best_work.insert(*h, total);
    }
    let mut chain = vec![*genesis];
    while let Some(next) = chain.last().and_then(|l| best_child.get(l)) {
        chain.push(*next);
    }
    chain
}

/// A child counts only when its height is its parent's height + 1.
///
/// # Errors
/// [`SelectError::NoGenesis`] when `genesis` is missing or has no data.
pub fn best_chain<'a>(
    genesis: &[u8; 32],
    entries: impl IntoIterator<Item = &'a IndexEntry>,
) -> Result<Vec<[u8; 32]>, SelectError> {
    best_chain_preferring(genesis, entries, None)
}

/// A `prefer` that is not a usable block of the index is ignored.
///
/// # Errors
/// [`SelectError::NoGenesis`] when `genesis` is missing or has no data.
pub fn best_chain_preferring<'a>(
    genesis: &[u8; 32],
    entries: impl IntoIterator<Item = &'a IndexEntry>,
    prefer: Option<&[u8; 32]>,
) -> Result<Vec<[u8; 32]>, SelectError> {
    let all: Vec<&IndexEntry> = entries.into_iter().collect();
    let g = all
        .iter()
        .copied()
        .find(|e| e.hash == *genesis)
        .filter(|e| e.have_data())
        .ok_or(SelectError::NoGenesis)?;
    let usable: Vec<&IndexEntry> = all
        .iter()
        .copied()
        .filter(|e| {
            e.have_data()
                && e.hash != *genesis
                && e.status & (STATUS_DISCONNECTED | STATUS_FAILED) == 0
        })
        .collect();
    let mut children: BTreeMap<[u8; 32], Vec<&IndexEntry>> = BTreeMap::new();
    for e in &usable {
        children.entry(e.prev_hash()).or_default().push(e);
    }
    let mut order: Vec<&IndexEntry> = usable.clone();
    order.push(g);
    order.sort_by_key(|e| core::cmp::Reverse(e.height));
    let mut best_work: BTreeMap<[u8; 32], BigUint> = BTreeMap::new();
    let mut best_child: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
    for e in order {
        let own = work_from_bits(e.bits());
        let mut top: Option<(&IndexEntry, &BigUint)> = None;
        for k in children_of(&children, &e.hash) {
            if k.height != e.height.saturating_add(1) {
                continue;
            }
            if let Some(w) = best_work.get(&k.hash) {
                if top.is_none_or(|(_, tw)| w > tw) {
                    top = Some((*k, w));
                }
            }
        }
        let total = match top {
            Some((k, w)) => {
                best_child.insert(e.hash, k.hash);
                own + w
            }
            None => own,
        };
        best_work.insert(e.hash, total);
    }
    let follow = |mut chain: Vec<[u8; 32]>| {
        while let Some(next) = chain.last().and_then(|l| best_child.get(l)) {
            chain.push(*next);
        }
        chain
    };
    let default_chain = follow(vec![g.hash]);
    let Some(p) = prefer else {
        return Ok(default_chain);
    };
    if default_chain.contains(p) {
        return Ok(default_chain);
    }
    // the path genesis .. prefer, through usable blocks whose heights step by one; its best total work is the work of the
    // path above `prefer` plus the best work at or below `prefer`
    let by_hash: BTreeMap<[u8; 32], &IndexEntry> = usable
        .iter()
        .copied()
        .chain(core::iter::once(g))
        .map(|e| (e.hash, e))
        .collect();
    let (Some(mut cur), Some(p_work)) = (by_hash.get(p).copied(), best_work.get(p)) else {
        return Ok(default_chain);
    };
    let mut path = vec![cur.hash];
    let mut above = BigUint::default();
    while cur.hash != *genesis {
        let Some(parent) = by_hash.get(&cur.prev_hash()).copied() else {
            return Ok(default_chain);
        };
        if parent.height.saturating_add(1) != cur.height || path.contains(&parent.hash) {
            return Ok(default_chain);
        }
        above += work_from_bits(parent.bits());
        path.push(parent.hash);
        cur = parent;
    }
    let through = above + p_work;
    match best_work.get(&g.hash) {
        Some(top) if through == *top => {
            path.reverse();
            Ok(follow(path))
        }
        _ => Ok(default_chain),
    }
}
