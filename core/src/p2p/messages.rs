// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Pure functions: the clock and the nonce are arguments.
//!
//! Stated domain (not a silent narrowing):
//! *  An address is 16 raw bytes (`Ip16`, IPv4 as `::ffff:a.b.c.d`).

use super::protocol::{ADDR_ENTRIES_MAX, MAX_ADDR2_ITEMS, MAX_INV_ITEMS, PROTOCOL_VERSION};
use super::wire::pack;
use crate::consensus::varint;
use core::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Sixteen bytes: an IPv6 address, IPv4 as `::ffff:a.b.c.d`.
pub type Ip16 = [u8; 16];

const MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// `ip_to_16`, canonical forms only (see the module text).
#[must_use]
pub fn ip_to_16(text: &str) -> Ip16 {
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        return mapped(v4.octets());
    }
    if let Ok(v6) = text.parse::<Ipv6Addr>() {
        return v6.octets();
    }
    [0; 16]
}

#[must_use]
pub fn mapped(v4: [u8; 4]) -> Ip16 {
    let mut out = [0_u8; 16];
    for (slot, b) in out.iter_mut().zip(MAPPED_PREFIX.iter().chain(v4.iter())) {
        *slot = *b;
    }
    out
}

/// The IPv4 octets when `ip` is an IPv4-mapped address.
#[must_use]
pub fn ipv4_of(ip: &Ip16) -> Option<[u8; 4]> {
    if ip.get(..12)? == MAPPED_PREFIX {
        let t = ip.get(12..16)?;
        Some([*t.first()?, *t.get(1)?, *t.get(2)?, *t.get(3)?])
    } else {
        None
    }
}

fn take<const N: usize>(buf: &[u8], start: usize) -> Option<[u8; N]> {
    let end = start.checked_add(N)?;
    <[u8; N]>::try_from(buf.get(start..end)?).ok()
}

// ---------------------------------------------------------------------------------------- VERSION

/// `net_addr` inside VERSION (no time field): services u64 LE, ip 16, port u16 big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetAddr {
    pub services: u64,
    pub ip: Ip16,
    pub port: u16,
}

fn encode_net_addr(out: &mut Vec<u8>, ip: &Ip16, port: u16, services: u64) {
    out.extend_from_slice(&services.to_le_bytes());
    out.extend_from_slice(ip);
    out.extend_from_slice(&port.to_be_bytes());
}

fn decode_net_addr(data: &[u8], offset: usize) -> Option<NetAddr> {
    Some(NetAddr {
        services: u64::from_le_bytes(take::<8>(data, offset)?),
        ip: take::<16>(data, offset.checked_add(8)?)?,
        port: u16::from_be_bytes(take::<2>(data, offset.checked_add(24)?)?),
    })
}

#[derive(Debug, Clone)]
pub struct VersionArgs<'a> {
    pub version: i32,
    pub height: i32,
    pub user_agent: &'a str,
    pub services: u64,
    pub nonce: u64,
    pub timestamp: i64,
    pub addr_recv: (Ip16, u16),
    pub addr_from: (Ip16, u16),
    pub relay: bool,
}

impl<'a> VersionArgs<'a> {
    /// The defaults (`version` is the protocol version of the build, services 0, both addresses `0.0.0.0:0`, relay on).
    #[must_use]
    pub fn new(height: i32, user_agent: &'a str, nonce: u64, timestamp: i64) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            height,
            user_agent,
            services: 0,
            nonce,
            timestamp,
            addr_recv: (mapped([0; 4]), 0),
            addr_from: (mapped([0; 4]), 0),
            relay: true,
        }
    }
}

/// The VERSION payload (without the frame).
#[must_use]
pub fn version_payload(a: &VersionArgs<'_>) -> Vec<u8> {
    let mut p = Vec::with_capacity(100);
    p.extend_from_slice(&a.version.to_le_bytes());
    p.extend_from_slice(&a.services.to_le_bytes());
    p.extend_from_slice(&a.timestamp.to_le_bytes());
    encode_net_addr(&mut p, &a.addr_recv.0, a.addr_recv.1, 0);
    encode_net_addr(&mut p, &a.addr_from.0, a.addr_from.1, a.services);
    p.extend_from_slice(&a.nonce.to_le_bytes());
    let ua = a.user_agent.as_bytes();
    varint::encode_into(&mut p, u64::try_from(ua.len()).unwrap_or(u64::MAX));
    p.extend_from_slice(ua);
    p.extend_from_slice(&a.height.to_le_bytes());
    p.push(u8::from(a.relay));
    p
}

/// `version_message`: the framed message.
#[must_use]
pub fn version_message(a: &VersionArgs<'_>) -> Vec<u8> {
    pack(super::protocol::MSG_VERSION, &version_payload(a))
}

/// What `parse_version` returns: every field present only when enough bytes were there (an empty value when the
/// payload is shorter than 20 bytes). `relay` is present exactly when `height` is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub version: Option<i32>,
    pub services: Option<u64>,
    pub timestamp: Option<i64>,
    pub addr_recv: Option<NetAddr>,
    pub addr_from: Option<NetAddr>,
    pub nonce: Option<u64>,
    pub user_agent: Option<String>,
    pub height: Option<i32>,
    pub relay: Option<bool>,
}

/// `parse_version`. Never fails: a truncated payload yields the prefix that could be read.
#[must_use]
pub fn parse_version(payload: &[u8]) -> VersionInfo {
    let mut r = VersionInfo::default();
    if payload.len() < 20 {
        return r;
    }
    r.version = take::<4>(payload, 0).map(i32::from_le_bytes);
    r.services = take::<8>(payload, 4).map(u64::from_le_bytes);
    r.timestamp = take::<8>(payload, 12).map(i64::from_le_bytes);
    let mut offset = 20_usize;
    let Some(recv) = decode_net_addr(payload, offset) else {
        return r;
    };
    r.addr_recv = Some(recv);
    offset = offset.saturating_add(26);
    let Some(from) = decode_net_addr(payload, offset) else {
        return r;
    };
    r.addr_from = Some(from);
    offset = offset.saturating_add(26);
    let Some(nonce) = take::<8>(payload, offset).map(u64::from_le_bytes) else {
        return r;
    };
    r.nonce = Some(nonce);
    offset = offset.saturating_add(8);
    let Ok((len, after)) = varint::decode(payload, offset) else {
        return r;
    };
    let Some(end) = usize::try_from(len).ok().and_then(|l| after.checked_add(l)) else {
        return r;
    };
    let Some(bytes) = payload.get(after..end) else {
        return r;
    };
    r.user_agent = Some(String::from_utf8_lossy(bytes).into_owned());
    offset = end;
    let Some(height) = take::<4>(payload, offset).map(i32::from_le_bytes) else {
        return r;
    };
    r.height = Some(height);
    offset = offset.saturating_add(4);
    // the relay flag was added later: absence means "relay"
    r.relay = Some(payload.get(offset).is_none_or(|b| *b != 0));
    r
}

// ------------------------------------------------------------------------------------ PING / PONG

/// PING payload: time stamp (f64 LE) and, for a v2 peer, the sender's height (i32 LE).
#[must_use]
pub fn ping_payload(timestamp: f64, height: Option<i32>) -> Vec<u8> {
    let mut p = timestamp.to_le_bytes().to_vec();
    if let Some(h) = height {
        p.extend_from_slice(&h.to_le_bytes());
    }
    p
}

#[must_use]
pub fn ping_message(timestamp: f64, height: Option<i32>) -> Vec<u8> {
    pack(super::protocol::MSG_PING, &ping_payload(timestamp, height))
}

/// PONG: the time stamp of the PING (as received) and, for a v2 peer, our own height.
#[must_use]
pub fn pong_message(sent_timestamp: f64, height: Option<i32>) -> Vec<u8> {
    pack(
        super::protocol::MSG_PONG,
        &ping_payload(sent_timestamp, height),
    )
}

/// `parse_ping_height`: the height after the time stamp, if the payload is at least 12 bytes.
#[must_use]
pub fn parse_ping_height(payload: &[u8]) -> Option<i32> {
    take::<4>(payload, 8).map(i32::from_le_bytes)
}

/// `parse_ping`: the time stamp, if the payload is at least 8 bytes.
#[must_use]
pub fn parse_ping(payload: &[u8]) -> Option<f64> {
    take::<8>(payload, 0).map(f64::from_le_bytes)
}

// ------------------------------------------------------------------------------------ simple messages

#[must_use]
pub fn verack_message() -> Vec<u8> {
    pack(super::protocol::MSG_VERACK, &[])
}

#[must_use]
pub fn identity_message(node_id: &[u8]) -> Vec<u8> {
    pack(super::protocol::MSG_IDENTITY, node_id)
}

/// Headers in one HEADERS message.
pub const MAX_HEADERS: usize = 2_000;
/// Hashes accepted in the locator of one GETHEADERS.
pub const MAX_LOCATOR: usize = 101;

/// GETHEADERS (Bitcoin layout): protocol version (u32 LE), varint count, locator hashes (newest first, in the byte order
/// of INV), then the stop hash (all zero: none).
#[must_use]
pub fn getheaders_message(locator: &[[u8; 32]], stop: &[u8; 32]) -> Vec<u8> {
    let locator = locator.get(..locator.len().min(MAX_LOCATOR)).unwrap_or_default();
    let mut p = (PROTOCOL_VERSION as u32).to_le_bytes().to_vec();
    varint::encode_into(&mut p, locator.len() as u64);
    for h in locator {
        p.extend_from_slice(h);
    }
    p.extend_from_slice(stop);
    pack(super::protocol::MSG_GETHEADERS, &p)
}

/// The locator and the stop hash of a GETHEADERS payload; `None` if it is malformed.
#[must_use]
pub fn parse_getheaders(payload: &[u8]) -> Option<(Vec<[u8; 32]>, [u8; 32])> {
    let rest = payload.get(4..)?;
    let (&count, rest) = rest.split_first()?;
    // at most MAX_LOCATOR entries, so the varint is one byte
    let count = usize::from(count);
    if count > MAX_LOCATOR || rest.len() != (count + 1) * 32 {
        return None;
    }
    let mut hashes: Vec<[u8; 32]> = rest.chunks_exact(32).filter_map(|c| c.try_into().ok()).collect();
    let stop = hashes.pop()?;
    Some((hashes, stop))
}

/// HEADERS: varint count, then per block its 80 header bytes and a zero transaction count.
#[must_use]
pub fn headers_message(headers: &[[u8; 80]]) -> Vec<u8> {
    let mut p = Vec::with_capacity(3 + headers.len() * 81);
    varint::encode_into(&mut p, headers.len() as u64);
    for h in headers {
        p.extend_from_slice(h);
        p.push(0);
    }
    pack(super::protocol::MSG_HEADERS, &p)
}

/// The headers of a HEADERS payload; `None` if it is malformed.
#[must_use]
pub fn parse_headers(payload: &[u8]) -> Option<Vec<[u8; 80]>> {
    let (&first, rest) = payload.split_first()?;
    let (count, rest) = match first {
        0xfd => (usize::from(u16::from_le_bytes(rest.get(..2)?.try_into().ok()?)), rest.get(2..)?),
        n if n < 0xfd => (usize::from(n), rest),
        _ => return None,
    };
    if count > MAX_HEADERS || rest.len() != count * 81 {
        return None;
    }
    Some(rest.chunks_exact(81).filter_map(|c| c.get(..80)?.try_into().ok()).collect())
}

#[must_use]
pub fn getblocks_message(start_height: u32) -> Vec<u8> {
    pack(super::protocol::MSG_GETBLOCKS, &start_height.to_le_bytes())
}

#[must_use]
pub fn block_message(block_data: &[u8]) -> Vec<u8> {
    pack(super::protocol::MSG_BLOCK, block_data)
}

#[must_use]
pub fn tx_message(tx_data: &[u8]) -> Vec<u8> {
    pack(super::protocol::MSG_TX, tx_data)
}

#[must_use]
pub fn mempool_message() -> Vec<u8> {
    pack(super::protocol::MSG_MEMPOOL, &[])
}

#[must_use]
pub fn getaddr_message() -> Vec<u8> {
    pack(super::protocol::MSG_GETADDR, &[])
}

// ------------------------------------------------------------------------------- INV / GETDATA / NOTFOUND

/// One inventory item: type byte and the 32 hash bytes in WIRE order (the decoded display hex).
pub type InvItem = (u8, [u8; 32]);

/// The shared payload of INV, GETDATA and NOTFOUND: varint count, then `type(1) + hash(32)` per item.
#[must_use]
pub fn inv_payload(items: &[InvItem]) -> Vec<u8> {
    let mut out = Vec::new();
    varint::encode_into(&mut out, u64::try_from(items.len()).unwrap_or(u64::MAX));
    for (kind, hash) in items {
        out.push(*kind);
        out.extend_from_slice(hash);
    }
    out
}

#[must_use]
pub fn inv_message(items: &[InvItem]) -> Vec<u8> {
    pack(super::protocol::MSG_INV, &inv_payload(items))
}

#[must_use]
pub fn getdata_message(items: &[InvItem]) -> Vec<u8> {
    pack(super::protocol::MSG_GETDATA, &inv_payload(items))
}

#[must_use]
pub fn notfound_message(items: &[InvItem]) -> Vec<u8> {
    pack(super::protocol::MSG_NOTFOUND, &inv_payload(items))
}

/// The reason a counted payload (INV family, ADDR2) is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListError {
    BadCount,
    TooMany(u64),
    LengthMismatch,
}

impl ListError {
    #[must_use]
    pub const fn error_kind(&self) -> &'static str {
        "ValueError"
    }

    fn text(&self, many: &str, mismatch: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadCount => f.write_str("bad item count"),
            Self::TooMany(n) => write!(f, "{many} ({n})"),
            Self::LengthMismatch => f.write_str(mismatch),
        }
    }
}

/// Error of `parse_inv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvError(pub ListError);

impl fmt::Display for InvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.text(
            "too many items",
            "payload length does not match the item count",
            f,
        )
    }
}

impl core::error::Error for InvError {}

/// `parse_inv` (INV, GETDATA, NOTFOUND): strict. Any item type byte is accepted.
///
/// # Errors
/// Bad count, more than `MAX_INV_ITEMS` items, or a payload whose length is not exactly `count * 33` after the count.
pub fn parse_inv(payload: &[u8]) -> Result<Vec<InvItem>, InvError> {
    let (count, mut off) = varint::decode(payload, 0).map_err(|_| InvError(ListError::BadCount))?;
    if count > MAX_INV_ITEMS {
        return Err(InvError(ListError::TooMany(count)));
    }
    let n = usize::try_from(count).map_err(|_| InvError(ListError::TooMany(count)))?;
    let want = n
        .checked_mul(33)
        .and_then(|b| b.checked_add(off))
        .ok_or(InvError(ListError::LengthMismatch))?;
    if payload.len() != want {
        return Err(InvError(ListError::LengthMismatch));
    }
    let mut items = Vec::with_capacity(n);
    for _ in 0..n {
        let kind = *payload
            .get(off)
            .ok_or(InvError(ListError::LengthMismatch))?;
        let hash = take::<32>(payload, off.saturating_add(1))
            .ok_or(InvError(ListError::LengthMismatch))?;
        items.push((kind, hash));
        off = off.saturating_add(33);
    }
    Ok(items)
}

// -------------------------------------------------------------------------------------------- ADDR2

/// One ADDR2 entry (`time` u32 LE, `services` u64 LE, ip 16, port u16 big-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addr2Entry {
    pub time: u32,
    pub services: u64,
    pub ip: Ip16,
    pub port: u16,
}

/// `addr2_message`: at most `MAX_ADDR2_ITEMS` entries are written.
#[must_use]
pub fn addr2_payload(entries: &[Addr2Entry]) -> Vec<u8> {
    let cap = usize::try_from(MAX_ADDR2_ITEMS).unwrap_or(usize::MAX);
    let used = entries.get(..cap).unwrap_or(entries);
    let mut out = Vec::new();
    varint::encode_into(&mut out, u64::try_from(used.len()).unwrap_or(u64::MAX));
    for e in used {
        out.extend_from_slice(&e.time.to_le_bytes());
        out.extend_from_slice(&e.services.to_le_bytes());
        out.extend_from_slice(&e.ip);
        out.extend_from_slice(&e.port.to_be_bytes());
    }
    out
}

#[must_use]
pub fn addr2_message(entries: &[Addr2Entry]) -> Vec<u8> {
    pack(super::protocol::MSG_ADDR2, &addr2_payload(entries))
}

/// Error of `parse_addr2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addr2Error(pub ListError);

impl fmt::Display for Addr2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.text(
            "too many addresses",
            "payload length does not match the address count",
            f,
        )
    }
}

impl core::error::Error for Addr2Error {}

/// `parse_addr2`.
///
/// # Errors
/// Bad count, more than `MAX_ADDR2_ITEMS`, or a length that is not exactly `count * 30` after the count.
pub fn parse_addr2(payload: &[u8]) -> Result<Vec<Addr2Entry>, Addr2Error> {
    let (count, mut off) =
        varint::decode(payload, 0).map_err(|_| Addr2Error(ListError::BadCount))?;
    if count > MAX_ADDR2_ITEMS {
        return Err(Addr2Error(ListError::TooMany(count)));
    }
    let n = usize::try_from(count).map_err(|_| Addr2Error(ListError::TooMany(count)))?;
    let want = n
        .checked_mul(30)
        .and_then(|b| b.checked_add(off))
        .ok_or(Addr2Error(ListError::LengthMismatch))?;
    if payload.len() != want {
        return Err(Addr2Error(ListError::LengthMismatch));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let mismatch = Addr2Error(ListError::LengthMismatch);
        let time = take::<4>(payload, off)
            .map(u32::from_le_bytes)
            .ok_or(mismatch)?;
        let services = take::<8>(payload, off.saturating_add(4))
            .map(u64::from_le_bytes)
            .ok_or(mismatch)?;
        let ip = take::<16>(payload, off.saturating_add(12)).ok_or(mismatch)?;
        let port = take::<2>(payload, off.saturating_add(28))
            .map(u16::from_be_bytes)
            .ok_or(mismatch)?;
        off = off.saturating_add(30);
        if port != 0 {
            out.push(Addr2Entry {
                time,
                services,
                ip,
                port,
            });
        }
    }
    Ok(out)
}

// --------------------------------------------------------------------------------------------- ADDR (v1)

#[must_use]
pub fn addr_message(peers: &[(&str, u16)]) -> Vec<u8> {
    let mut payload = u16::try_from(peers.len())
        .unwrap_or(u16::MAX)
        .to_le_bytes()
        .to_vec();
    for (ip, port) in peers.iter().take(ADDR_ENTRIES_MAX) {
        if let Ok(v4) = ip.parse::<Ipv4Addr>() {
            payload.extend_from_slice(&v4.octets());
            payload.extend_from_slice(&port.to_le_bytes());
        }
    }
    pack(super::protocol::MSG_ADDR, &payload)
}

/// `parse_addr`: the count is read, the loop stops at the first entry that does not fit entirely.
#[must_use]
pub fn parse_addr(payload: &[u8]) -> Vec<([u8; 4], u16)> {
    let Some(count) = take::<2>(payload, 0).map(u16::from_le_bytes) else {
        return Vec::new();
    };
    let mut off = 2_usize;
    let mut out = Vec::new();
    for _ in 0..count {
        let (Some(ip), Some(port)) = (
            take::<4>(payload, off),
            off.checked_add(4)
                .and_then(|o| take::<2>(payload, o))
                .map(u16::from_le_bytes),
        ) else {
            break;
        };
        out.push((ip, port));
        off = off.saturating_add(6);
    }
    out
}
