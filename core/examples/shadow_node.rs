// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Shadow node driver (P7-04): one outbound TCP connection, blocks fetched by `GETBLOCKS`, every block judged by the
//! storage node, nothing relayed, nothing served. Test and shadow-mode harness: not the node.
//!
//! Usage:
//! `shadow_node --peer HOST:PORT --datadir DIR [--verdicts FILE] [--max-seconds N] [--stop-at H]`
//!
//! * The genesis block is built in (the same block as the reference and as the first record of `blk00000.dat`).
//! * `--verdicts FILE`: one JSON line per received block `{n, tip_height_before, hash, verdict, detail}`.
//! * The summary (one JSON object) is written to stdout when the run ends: why it ended, the tip, the digest of the
//!   chainstate (`tencoin-utxo-digest-v1`), the verdict counts, the dropped message types.
//!
//! The peer is whatever address is given: this program never looks for peers and never listens.
use std::path::PathBuf;
use std::time::Instant;

use serde_json::{json, Value};
use tencoin_core::consensus::hash::sha256;
use tencoin_core::p2p::messages::ip_to_16;
use tencoin_core::p2p::session::{Direction, Session, SessionConfig};
use tencoin_core::p2p::shadow::{Shadow, VerdictKind};
use tencoin_core::p2p::tcp::{run_blocking, wall_clock, Limits};
use tencoin_core::storage::digest::chainstate_digest;
use tencoin_core::storage::node::StorageNode;

const MAX_FILE: usize = 128 * 1024 * 1024;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}

fn main() {
    let peer = arg("--peer").expect("--peer HOST:PORT");
    let datadir = PathBuf::from(arg("--datadir").expect("--datadir DIR"));
    let verdict_path = arg("--verdicts");
    let max_seconds: f64 = arg("--max-seconds").map_or(600.0, |s| s.parse().expect("seconds"));
    let stop_at: Option<u64> = arg("--stop-at").map(|s| s.parse().expect("height"));

    // the genesis block is built in (`consensus::genesis`): a new datadir starts from it, no block file is needed
    let (node, _report) =
        StorageNode::open_canonical(&datadir, MAX_FILE).expect("open the datadir");

    let nonce = u64::from_le_bytes(
        sha256(&wall_clock().to_le_bytes())[..8]
            .try_into()
            .expect("8 bytes"),
    );
    let cfg = SessionConfig {
        nonce,
        node_id: sha256(&nonce.to_le_bytes()),
        services: 0, // a client that relays nothing: a v2 peer would send it INV and height PINGs it ignores
        user_agent: "/TencoinRust-shadow:0.1/".to_string(),
        listen_port: 0,
        local_ip: ip_to_16("127.0.0.1"),
    };
    let (host, port) = peer.rsplit_once(':').expect("HOST:PORT");
    let port: u16 = port.parse().expect("port");
    let start = Instant::now();
    let mono = |s: &Instant| s.elapsed().as_secs_f64();
    let session = Session::new(
        cfg,
        Direction::Outbound,
        ip_to_16(host),
        port,
        wall_clock(),
        mono(&start),
    );
    let mut shadow = Shadow::new(session, node);

    let limits = Limits {
        max_seconds,
        stop_at,
    };
    let ended = run_blocking(&mut shadow, &peer, &start, limits).expect("connect");

    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let mut lines = String::new();
    for (n, v) in shadow.verdicts().iter().enumerate() {
        *counts.entry(v.kind.name()).or_insert(0) += 1;
        lines.push_str(
            &json!({
                "n": n,
                "tip_height_before": v.tip_height_before,
                "hash": v.hash.map(|h| hex(&h)),
                "verdict": v.kind.name(),
                "detail": v.detail,
            })
            .to_string(),
        );
        lines.push('\n');
    }
    if let Some(p) = verdict_path {
        std::fs::write(p, lines).expect("write verdicts");
    }
    let tip = shadow.node().tip().expect("tip");
    let (digest, coins, total) = chainstate_digest(shadow.node().chainstate());
    let bad = shadow
        .verdicts()
        .iter()
        .filter(|v| !matches!(v.kind, VerdictKind::Activated | VerdictKind::AlreadyKnown))
        .count();
    let summary: Value = json!({
        "ended": ended,
        "tip_height": tip.height,
        "tip_hash": hex(&tip.hash),
        "digest": hex(&digest),
        "coins": coins,
        "total_value": total.to_string(),
        "verdicts": counts,
        "not_activated_or_known": bad,
        "ignored_message_types": shadow.ignored(),
        "target": shadow.target(),
        "getblocks_sent": shadow.requests_sent(),
        "peer_user_agent": shadow.session().info().user_agent,
        "peer_height": shadow.session().info().height,
        "session_score": shadow.session().score(),
    });
    println!("{summary}");
}
