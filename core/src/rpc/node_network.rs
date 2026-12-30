// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::build::{jbool, jint, jstr, obj};
use super::convert::parse_int_value;
use super::dispatch::RpcFailure;
use super::json::{JsonValue, Utext};
use super::textfmt::{to_text, is_truthy, QuoteError};
use crate::consensus::address::is_text_space;
use num_bigint::BigInt;

const SERVICES: [(u64, &str, &str); 9] = [
    (1 << 0, "NETWORK", "Full node: keeps and serves the whole block chain"),
    (1 << 1, "P2P_V1", "Tencoin P2P protocol v1 (version, blocks, tx push)"),
    (1 << 2, "RELAY_TX", "Relays unconfirmed transactions"),
    (1 << 3, "RELAY_BLOCK", "Relays new blocks"),
    (1 << 4, "WITNESS", "Understands witness (SegWit) data"),
    (1 << 11, "TMSG", "TMSG encrypted on-chain messages"),
    (1 << 12, "MEMPOOL", "Answers the mempool request with its transaction list"),
    (
        1 << 13,
        "P2P_V2",
        "P2P v2: INV / GETDATA / NOTFOUND relay, ADDR2 with timestamps, height in ping",
    ),
    (
        1 << 14,
        "NETWORK_LIMITED",
        "Pruned node: serves only recent blocks, not the whole chain",
    ),
];

const SERVICE_NETWORK: u64 = 1;
const SERVICE_RELAY_TX: u64 = 1 << 2;
const SERVICE_NETWORK_LIMITED: u64 = 1 << 14;

pub const CONFIG_KEYS: [(&str, u64); 8] = [
    ("service_network", 1 << 0),
    ("service_p2p_v1", 1 << 1),
    ("service_relay_tx", 1 << 2),
    ("service_relay_block", 1 << 3),
    ("service_witness", 1 << 4),
    ("service_tmsg", 1 << 11),
    ("service_mempool", 1 << 12),
    ("service_p2p_v2", 1 << 13),
];

const USER_AGENT: &str = "/Tencoin:1.0.0/";
const PROTOCOL_VERSION: i64 = 2;
const DEFAULT_P2P_PORT: i64 = 10_110;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConnInfo {
    pub services: Option<u64>,
    pub user_agent: Option<String>,
    pub inbound: Option<bool>,
    pub conn_type: Option<String>,
    pub version: Option<i64>,
    pub height: Option<i64>,
    pub last_send: f64,
    pub last_recv: f64,
    pub connected_at: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PeerData {
    pub services: Option<u64>,
    pub user_agent: Option<String>,
    pub inbound: Option<bool>,
    pub version: Option<i64>,
    pub height: Option<i64>,
}

/// One connected peer.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PeerConn {
    /// `"ip:port"`.
    pub key: String,
    pub info: ConnInfo,
    pub data: PeerData,
    pub ping_cache: Option<f64>,
    pub ping: Option<f64>,
    pub bytes_sent: i64,
    pub bytes_recv: i64,
    pub sent_per_msg: Vec<(String, i64)>,
    pub recv_per_msg: Vec<(String, i64)>,
    pub banscore: i64,
    pub inflight: Vec<String>,
}

/// `connect_to_peer(ip, port)` of the P2P node: it may add the connected peer to the list; it answers its own return value.
pub type Connector = Box<dyn FnMut(&str, &BigInt, &mut Vec<PeerConn>) -> bool + Send>;

/// Everything the network commands read from the peer manager and the P2P node.
#[derive(Default)]
pub struct PeerView {
    /// `get_connected_peers()` in the order the owner gives.
    pub connected: Vec<PeerConn>,
    pub known: Vec<(String, i64)>,
    /// `get_peer_count()`.
    pub known_count: i64,
    pub addrman: (i64, i64, i64),
    pub added_nodes: Vec<String>,
    pub local_ip: String,
    pub p2p_port: Option<i64>,
    /// The `service_*` keys the configuration sets to a falsy value (absent keys read as `True`).
    pub services_off: Vec<String>,
    pub prune_enabled: bool,
    pub mempool_done: bool,
    pub mempool_asked: Vec<String>,
    pub relay_counters: Option<Vec<(String, i64)>>,
    /// Records of the calls the commands made (`add_peer(ip, port)`, `disconnect_peer(key)`), in order.
    pub calls: Vec<String>,
    /// The owner's `connect_to_peer`.
    pub connector: Option<Connector>,
}

impl std::fmt::Debug for PeerView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerView")
            .field("connected", &self.connected)
            .field("known", &self.known)
            .finish_non_exhaustive()
    }
}

fn ji(v: i64) -> JsonValue {
    jint(v)
}

fn jfloat(v: f64) -> JsonValue {
    JsonValue::Float(v)
}

fn jlist_str(v: &[String]) -> JsonValue {
    JsonValue::List(v.iter().map(|s| jstr(s)).collect())
}

fn jdict_ints(v: &[(String, i64)]) -> JsonValue {
    JsonValue::Dict(
        v.iter()
            .map(|(k, n)| (k.chars().map(u32::from).collect(), ji(*n)))
            .collect(),
    )
}

/// `services_from_config(config)` for a configuration whose listed keys are off.
fn services_from_config(off: &[String], prune: bool) -> u64 {
    let mut flags = 0_u64;
    for (key, bit) in CONFIG_KEYS {
        if !off.iter().any(|k| k == key) {
            flags |= bit;
        }
    }
    if prune {
        flags &= !SERVICE_NETWORK;
        flags |= SERVICE_NETWORK_LIMITED;
    }
    flags
}

fn services_hex(flags: u64) -> String {
    format!("{flags:016x}")
}

fn service_names(flags: u64) -> Vec<String> {
    if flags == 0 {
        return vec!["NETWORK".to_owned()];
    }
    let names: Vec<String> = SERVICES
        .iter()
        .filter(|(bit, _, _)| flags & bit != 0)
        .map(|(_, n, _)| (*n).to_owned())
        .collect();
    if names.is_empty() {
        vec!["NETWORK".to_owned()]
    } else {
        names
    }
}

fn service_details(flags: u64) -> JsonValue {
    let flags = if flags == 0 { SERVICE_NETWORK } else { flags };
    JsonValue::List(
        SERVICES
            .iter()
            .filter(|(bit, _, _)| flags & bit != 0)
            .map(|(bit, name, desc)| {
                obj(vec![
                    ("name", jstr(name)),
                    ("bit", ji(i64::from(bit.trailing_zeros()))),
                    ("description", jstr(desc)),
                ])
            })
            .collect(),
    )
}

/// `abs(hash(key)) % 2**31` with a fixed hash (see the module docs).
fn peer_id(key: &str) -> i64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    i64::try_from(h % (1_u64 << 31)).unwrap_or(0)
}

fn to_int_f(x: f64) -> JsonValue {
    let t = if x.is_finite() { x.trunc() } else { 0.0 };
    JsonValue::Int(BigInt::from(t as i128))
}

impl PeerView {
    fn port(&self) -> i64 {
        self.p2p_port.unwrap_or(DEFAULT_P2P_PORT)
    }

    fn is_inbound_conn(p: &PeerConn) -> bool {
        p.info.inbound.unwrap_or(false)
    }

    fn mempool_sync(&self) -> JsonValue {
        let mut pairs: Vec<(String, JsonValue)> = vec![
            ("done".to_owned(), jbool(self.mempool_done)),
            ("asked".to_owned(), jlist_str(&self.mempool_asked)),
        ];
        for (k, n) in self.relay_counters.iter().flatten() {
            if let Some(slot) = pairs.iter_mut().find(|(name, _)| name == k) {
                slot.1 = ji(*n);
            } else {
                pairs.push((k.clone(), ji(*n)));
            }
        }
        JsonValue::Dict(
            pairs
                .into_iter()
                .map(|(k, v)| (k.chars().map(u32::from).collect(), v))
                .collect(),
        )
    }

    /// `get_network_info()`
    #[must_use]
    pub fn network_info(&self, banned: i64) -> JsonValue {
        let flags = services_from_config(&self.services_off, self.prune_enabled);
        let inbound = self.connected.iter().filter(|p| Self::is_inbound_conn(p)).count();
        let outbound = self.connected.len().saturating_sub(inbound);
        obj(vec![
            ("version", ji(10_000)),
            ("subversion", jstr(USER_AGENT)),
            ("protocolversion", ji(PROTOCOL_VERSION)),
            ("localservices", jstr(&services_hex(flags))),
            ("localservicesnames", jlist_str(&service_names(flags))),
            ("localservicedetails", service_details(flags)),
            (
                "localrelay",
                jbool(!self.services_off.iter().any(|k| k == "service_relay_tx")),
            ),
            ("timeoffset", ji(0)),
            ("networkactive", jbool(true)),
            ("connections", ji(i64::try_from(self.connected.len()).unwrap_or(0))),
            ("connections_in", ji(i64::try_from(inbound).unwrap_or(0))),
            ("connections_out", ji(i64::try_from(outbound).unwrap_or(0))),
            (
                "networks",
                JsonValue::List(vec![obj(vec![
                    ("name", jstr("ipv4")),
                    ("limited", jbool(false)),
                    ("reachable", jbool(true)),
                    ("proxy", jstr("")),
                    ("proxy_randomize_credentials", jbool(false)),
                ])]),
            ),
            ("relayfee", jfloat(0.0)),
            ("incrementalfee", jfloat(0.00001)),
            (
                "localaddresses",
                JsonValue::List(vec![obj(vec![
                    ("address", jstr(&self.local_ip)),
                    ("port", ji(self.port())),
                    ("score", ji(1)),
                ])]),
            ),
            (
                "addrman",
                obj(vec![
                    ("new", ji(self.addrman.0)),
                    ("tried", ji(self.addrman.1)),
                    ("total", ji(self.addrman.2)),
                ]),
            ),
            ("banned", ji(banned)),
            ("mempool_sync", self.mempool_sync()),
            ("warnings", jstr("")),
        ])
    }

    /// `get_peer_info()`.
    ///
    /// # Errors
    pub fn peer_info(&self) -> Result<JsonValue, RpcFailure> {
        let mut peers = Vec::new();
        for p in &self.connected {
            if !p.key.contains(':') {
                return Err(RpcFailure::value(
                    "not enough values to unpack (expected 2, got 1)",
                ));
            }
            let rtt = match p.ping_cache {
                Some(v) if v != 0.0 => Some(v),
                _ => p.ping,
            };
            let rtt = rtt.filter(|v| *v != 0.0);
            let raw_services = p.info.services.or(p.data.services).unwrap_or(0);
            let svc = if raw_services == 0 { SERVICE_NETWORK } else { raw_services };
            let subver = p
                .info
                .user_agent
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| p.data.user_agent.clone().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "/unknown/".to_owned());
            let is_inbound = p.info.inbound.or(p.data.inbound).unwrap_or(false);
            let conn_type = p
                .info
                .conn_type
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if is_inbound { "inbound" } else { "outbound-full-relay" }.to_owned()
                });
            let version = p
                .info
                .version
                .filter(|v| *v != 0)
                .or_else(|| p.data.version.filter(|v| *v != 0))
                .unwrap_or(PROTOCOL_VERSION);
            let addr = format!("{}:{}", self.local_ip, self.port());
            peers.push(obj(vec![
                ("id", ji(peer_id(&p.key))),
                ("addr", jstr(&p.key)),
                ("addrbind", jstr(&addr)),
                ("addrlocal", jstr(&addr)),
                ("services", jstr(&services_hex(svc))),
                ("servicesnames", jlist_str(&service_names(svc))),
                ("servicedetails", service_details(svc)),
                (
                    "relaytxes",
                    jbool(raw_services == 0 || raw_services & SERVICE_RELAY_TX != 0),
                ),
                ("lastsend", to_int_f(p.info.last_send)),
                ("lastrecv", to_int_f(p.info.last_recv)),
                ("bytessent", ji(p.bytes_sent)),
                ("bytesrecv", ji(p.bytes_recv)),
                ("conntime", to_int_f(p.info.connected_at)),
                ("timeoffset", ji(0)),
                ("pingtime", rtt.map_or(JsonValue::Null, jfloat)),
                ("minping", rtt.map_or(JsonValue::Null, jfloat)),
                ("version", ji(version)),
                ("subver", jstr(&subver)),
                ("inbound", jbool(is_inbound)),
                ("addnode", jbool(self.added_nodes.contains(&p.key))),
                (
                    "startingheight",
                    ji(p.info.height.or(p.data.height).unwrap_or(0)),
                ),
                ("currentheight", ji(p.data.height.unwrap_or(0))),
                ("banscore", ji(p.banscore)),
                ("synced_headers", jbool(true)),
                ("synced_blocks", jbool(true)),
                ("inflight", jlist_str(&p.inflight)),
                ("whitelisted", jbool(false)),
                ("permissions", JsonValue::List(vec![])),
                ("minfee_filter", jfloat(0.0)),
                ("bytessent_per_msg", jdict_ints(&p.sent_per_msg)),
                ("bytesrecv_per_msg", jdict_ints(&p.recv_per_msg)),
                ("connection_type", jstr(&conn_type)),
                ("network", jstr("ipv4")),
                ("mapped_as", ji(0)),
            ]));
        }
        Ok(JsonValue::List(peers))
    }

    /// `get_addrman_info()`.
    #[must_use]
    pub fn addrman_info(&self) -> JsonValue {
        obj(vec![
            ("new", ji(self.addrman.0)),
            ("tried", ji(self.addrman.1)),
            ("total", ji(self.addrman.2)),
            ("known", ji(self.known_count)),
        ])
    }

    /// `get_added_node_info(node)`.
    #[must_use]
    pub fn added_node_info(&self, node: &JsonValue) -> JsonValue {
        let mut out = Vec::new();
        for (ip, port) in &self.known {
            let addr = format!("{ip}:{port}");
            if is_truthy(node) {
                // `peer_addr != node`: a string is compared, any other value is never equal
                let same = matches!(node, JsonValue::Str(s) if *s == addr.chars().map(u32::from).collect::<Vec<u32>>());
                if !same {
                    continue;
                }
            }
            let connected = self.connected.iter().any(|p| p.key == addr);
            out.push(obj(vec![
                ("addednode", jstr(&addr)),
                ("connected", jbool(connected)),
                (
                    "addresses",
                    JsonValue::List(vec![obj(vec![
                        ("address", jstr(ip)),
                        ("connected", jstr("outbound")),
                    ])]),
                ),
            ]));
        }
        JsonValue::List(out)
    }

    fn disconnect(&mut self, key: &str) {
        self.calls.push(format!("disconnect_peer {key}"));
        self.connected.retain(|p| p.key != key);
    }

    /// `add_node(node, command)`.
    ///
    /// # Errors
    pub fn add_node(
        &mut self,
        node: &JsonValue,
        command: &JsonValue,
    ) -> Result<JsonValue, RpcFailure> {
        if !is_truthy(node) {
            return Err(RpcFailure::value("Missing node parameter"));
        }
        let repr_err = |e: QuoteError| match e {
            QuoteError::Value(m) => RpcFailure::value(&m),
            QuoteError::Recursion(m) => RpcFailure::other("RecursionError", &m),
        };
        let node_s = to_text(node).map_err(repr_err)?;
        let node_s = strip_all(&node_s);
        let command_v = if is_truthy(command) { command.clone() } else { jstr("add") };
        let JsonValue::Str(cmd) = &command_v else {
            return Err(RpcFailure::other(
                "AttributeError",
                &format!(
                    "expected a string, got {}",
                    command_v.type_name()
                ),
            ));
        };
        let lowered = super::dispatch::lower_text(cmd);
        let mut cmd = strip_all(&lowered);
        if cmd == to_cps("ontry") {
            cmd = to_cps("onetry");
        }
        let mut node_text: String = node_s
            .iter()
            .map(|c| char::from_u32(*c).unwrap_or('\u{fffd}'))
            .collect();
        if !node_text.contains(':') {
            node_text.push_str(&format!(":{}", self.port()));
        }
        let (ip, port_s) = node_text.rsplit_once(':').unwrap_or((&node_text, ""));
        let Some(port) = parse_int_value(port_s, false) else {
            return Err(RpcFailure::value("Invalid node address"));
        };
        let (ip, key) = (ip.to_owned(), node_text.clone());
        if cmd == to_cps("remove") {
            self.disconnect(&key);
            self.added_nodes.retain(|n| *n != key);
            return Ok(JsonValue::Null);
        }
        let is_add = cmd == to_cps("add");
        if !is_add && cmd != to_cps("onetry") {
            return Err(RpcFailure::value(
                "addnode command must be add, remove, or onetry",
            ));
        }
        if is_add {
            self.calls.push(format!("add_peer {ip} {port}"));
            if !self.added_nodes.contains(&key) {
                self.added_nodes.push(key.clone());
            }
        }
        let ok = match self.connector.take() {
            Some(mut f) => {
                let r = f(&ip, &port, &mut self.connected);
                self.connector = Some(f);
                r
            }
            None => false,
        };
        self.calls.push(format!("connect_to_peer {ip} {port}"));
        let _ = ok;
        if self.connected.iter().any(|p| p.key == key) {
            return Ok(JsonValue::Null);
        }
        Err(RpcFailure::value(&format!(
            "failed to connect to {key} (timeout)"
        )))
    }
}

fn to_cps(s: &str) -> Utext {
    s.chars().map(u32::from).collect()
}

/// `.strip().strip('"').strip("'")`.
fn strip_all(s: &[u32]) -> Utext {
    fn strip_with(s: &[u32], pred: impl Fn(u32) -> bool) -> &[u32] {
        let start = s.iter().position(|c| !pred(*c)).unwrap_or(s.len());
        let rest = s.get(start..).unwrap_or_default();
        let end = rest
            .iter()
            .rposition(|c| !pred(*c))
            .map_or(0, |i| i.saturating_add(1));
        rest.get(..end).unwrap_or_default()
    }
    let a = strip_with(s, |c| char::from_u32(c).is_some_and(is_text_space));
    let b = strip_with(a, |c| c == 0x22);
    strip_with(b, |c| c == 0x27).to_vec()
}
