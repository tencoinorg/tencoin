// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

pub const MSG_VERSION: u8 = 1;
pub const MSG_VERACK: u8 = 2;
pub const MSG_GETBLOCKS: u8 = 3;
pub const MSG_INV: u8 = 4;
pub const MSG_GETDATA: u8 = 5;
pub const MSG_BLOCK: u8 = 6;
pub const MSG_TX: u8 = 7;
pub const MSG_PING: u8 = 8;
pub const MSG_PONG: u8 = 9;
pub const MSG_GETADDR: u8 = 10;
pub const MSG_ADDR: u8 = 11;
pub const MSG_GETHEADERS: u8 = 12;
pub const MSG_HEADERS: u8 = 13;
pub const MSG_NOTFOUND: u8 = 14;
pub const MSG_MEMPOOL: u8 = 15;
pub const MSG_ADDR2: u8 = 16;
pub const MSG_IDENTITY: u8 = 17;
pub const NODE_ID_LEN: usize = 32;

pub const INV_TX: u8 = 1;
pub const INV_BLOCK: u8 = 2;

/// `TENCOIN_MAGIC`, sent little-endian.
pub const TENCOIN_MAGIC: u32 = 0x100e_0d0a;
pub const PROTOCOL_VERSION: i32 = 2;

pub const MAX_PAYLOAD_DEFAULT: u32 = 4_000_000;
pub const MAX_INV_ITEMS: u64 = 50_000;
pub const INV_BATCH: usize = 5_000;
pub const GETDATA_BATCH: usize = 1_000;
pub const MAX_ADDR2_ITEMS: u64 = 1_000;
/// Items one `addr_message` writes (the count field is NOT capped; see `messages::addr_message`).
pub const ADDR_ENTRIES_MAX: usize = 250;

pub const TARGET_PEER_CONNECTIONS: u32 = 8;
pub const MAX_PEER_CONNECTIONS: u32 = 40;
pub const MAX_INBOUND_PER_IP: u32 = 6;
pub const PEER_DISCOVERY_INTERVAL: u32 = 600;
pub const PEER_CONNECTION_TIMEOUT: u32 = 5;
pub const PEER_MAINTENANCE_INTERVAL: u32 = 120;
pub const PEER_RECONNECT_INTERVAL: u32 = 15;
pub const DIAL_PARALLELISM: u32 = 8;
pub const MAX_DIAL_ATTEMPTS_PER_ROUND: u32 = 40;
pub const DNS_RETRY_INTERVAL: u32 = 600;
pub const PING_INTERVAL: u32 = 120;
pub const HANDSHAKE_TIMEOUT: u32 = 30;
pub const TX_REQUEST_TIMEOUT: u32 = 60;
pub const MEMPOOL_SYNC_PEERS: u32 = 3;
pub const MEMPOOL_REQUEST_MIN_INTERVAL: u32 = 60;

/// Largest payload accepted for `msg_type` (`MAX_PAYLOAD.get(msg_type, MAX_PAYLOAD_DEFAULT)`).
#[must_use]
pub const fn max_payload(msg_type: u8) -> u32 {
    match msg_type {
        MSG_VERSION => 2_000,
        MSG_VERACK | MSG_GETADDR | MSG_MEMPOOL => 0,
        MSG_GETBLOCKS | MSG_PING | MSG_PONG | MSG_IDENTITY => 64,
        MSG_ADDR => 4_000,
        MSG_ADDR2 => 40_000,
        // 5 + 50000 * 33
        MSG_INV | MSG_GETDATA | MSG_NOTFOUND => 1_650_005,
        MSG_TX => 4_000_000,
        MSG_BLOCK => 32_000_000,
        _ => MAX_PAYLOAD_DEFAULT,
    }
}

#[must_use]
pub const fn msg_name(msg_type: u8) -> Option<&'static str> {
    Some(match msg_type {
        MSG_VERSION => "VERSION",
        MSG_VERACK => "VERACK",
        MSG_GETBLOCKS => "GETBLOCKS",
        MSG_INV => "INV",
        MSG_GETDATA => "GETDATA",
        MSG_BLOCK => "BLOCK",
        MSG_TX => "TX",
        MSG_PING => "PING",
        MSG_PONG => "PONG",
        MSG_GETADDR => "GETADDR",
        MSG_ADDR => "ADDR",
        MSG_GETHEADERS => "GETHEADERS",
        MSG_HEADERS => "HEADERS",
        MSG_NOTFOUND => "NOTFOUND",
        MSG_MEMPOOL => "MEMPOOL",
        MSG_ADDR2 => "ADDR2",
        MSG_IDENTITY => "IDENTITY",
        _ => return None,
    })
}

/// A request kind of `RATE_LIMITS`: `(burst, refill per second)`.
#[must_use]
pub fn rate_limit(kind: &str) -> Option<(f64, f64)> {
    Some(match kind {
        "getblocks" => (1_000_000.0, 1_000_000.0),
        "getaddr" => (1.0, 1.0 / 600.0),
        "mempool" => (1.0, 1.0 / f64::from(MEMPOOL_REQUEST_MIN_INTERVAL)),
        "getdata" => (20_000.0, 2_000.0),
        "inv" => (50_000.0, 5_000.0),
        "msg" => (3_000.0, 600.0),
        _ => return None,
    })
}
