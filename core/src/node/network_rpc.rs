// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The formatting is [`crate::rpc::node_network::PeerView`]; this file hands it the data and carries out what it asked for.

use crate::p2p::node::P2pNode;
use crate::rpc::build::{jint, jstr, obj};
use crate::rpc::dispatch::{Invocation, RpcFailure};
use crate::rpc::json::JsonValue;
use crate::rpc::textfmt::{to_text, is_truthy};
use std::sync::{Mutex, PoisonError};

fn arg<'a>(inv: &'a Invocation, idx: usize, name: &str) -> Option<&'a JsonValue> {
    if let Some((_, v)) = inv.args.iter().find(|(n, _)| *n == Some(name)) {
        return Some(v);
    }
    inv.args.iter().filter(|(n, _)| n.is_none()).nth(idx).map(|(_, v)| v)
}

fn text(v: &JsonValue) -> String {
    match to_text(v) {
        Ok(cps) => cps.iter().filter_map(|c| char::from_u32(*c)).collect(),
        Err(_) => String::new(),
    }
}

fn clean_subnet(v: Option<&JsonValue>) -> String {
    let raw = match v {
        Some(x) if is_truthy(x) => text(x),
        _ => String::new(),
    };
    let t = raw.trim_matches(crate::consensus::address::is_text_space);
    t.trim_matches('"').trim_matches('\'').to_owned()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Answers `inv` when it is a network command; `None` for every other command.
pub fn handle(p2p: &P2pNode, inv: &Invocation) -> Option<Result<JsonValue, RpcFailure>> {
    match inv.func {
        "get_network_info" => {
            let banned = i64::try_from(lock(&p2p.inner.book).banman.list().len()).unwrap_or(0);
            Some(Ok(p2p.peer_view().network_info(banned)))
        }
        "get_peer_info" => Some(p2p.peer_view().peer_info()),
        "get_addrman_info" => Some(Ok(p2p.peer_view().addrman_info())),
        "get_added_node_info" => {
            let node = arg(inv, 0, "node").cloned().unwrap_or(JsonValue::Null);
            Some(Ok(p2p.peer_view().added_node_info(&node)))
        }
        "add_node" => {
            let node = arg(inv, 0, "node").cloned().unwrap_or(JsonValue::Null);
            let command = arg(inv, 1, "command").cloned().unwrap_or(JsonValue::Null);
            Some(add_node(p2p, &node, &command))
        }
        "disconnect_node" => {
            let node = arg(inv, 0, "node").cloned().unwrap_or(JsonValue::Null);
            Some(add_node(p2p, &node, &crate::rpc::build::jstr("remove")))
        }
        "set_ban" => Some(set_ban(p2p, inv)),
        "list_banned" => {
            let rows = lock(&p2p.inner.book).banman.list();
            Some(Ok(JsonValue::List(
                rows.into_iter()
                    .map(|e| {
                        obj(vec![
                            ("address", jstr(&e.address)),
                            ("ban_created", jint(e.ban_created)),
                            ("banned_until", jint(e.banned_until)),
                            ("time_remaining", jint(e.time_remaining)),
                            ("ban_reason", jstr(&e.ban_reason)),
                        ])
                    })
                    .collect(),
            )))
        }
        "clear_banned" => {
            let mut b = lock(&p2p.inner.book);
            b.clear_bans();
            Some(Ok(JsonValue::Null))
        }
        _ => None,
    }
}

fn add_node(p2p: &P2pNode, node: &JsonValue, command: &JsonValue) -> Result<JsonValue, RpcFailure> {
    let mut view = p2p.peer_view();
    let is_add = !is_truthy(command) || text(command).trim().eq_ignore_ascii_case("add");
    let p2 = p2p.clone();
    view.connector = Some(Box::new(move |ip, port, connected| {
        let Some(port16) = u16::try_from(port).ok() else { return false };
        if is_add {
            // a node added by hand is "manual": it is exempt from the one-peer-per-network-group rule
            let mut b = lock(&p2.inner.book);
            b.add_peer(ip, i64::from(port16), None, 0, false, None);
            b.added_nodes.insert(format!("{ip}:{port16}"));
        }
        match p2.connect_for_rpc(ip, port16) {
            Some(pc) => {
                if !connected.iter().any(|c| c.key == pc.key) {
                    connected.push(pc);
                }
                true
            }
            None => false,
        }
    }));
    let result = view.add_node(node, command);
    p2p.apply_calls(&view.calls);
    result
}

fn set_ban(p2p: &P2pNode, inv: &Invocation) -> Result<JsonValue, RpcFailure> {
    let subnet = clean_subnet(arg(inv, 0, "subnet"));
    let command = match arg(inv, 1, "command") {
        Some(c) if is_truthy(c) => text(c).trim().to_lowercase(),
        _ => String::new(),
    };
    if command != "add" && command != "remove" {
        return Err(RpcFailure::value("setban command must be add or remove"));
    }
    let bantime = match arg(inv, 2, "bantime") {
        Some(v) if is_truthy(v) => match v {
            JsonValue::Int(i) => i64::try_from(i).ok().map(|x| x as f64),
            JsonValue::Float(f) => Some(*f),
            JsonValue::Bool(_) => Some(1.0),
            other => {
                let t = text(other);
                match t.trim().parse::<f64>() {
                    Ok(f) => Some(f),
                    Err(_) => return Err(RpcFailure::value(&format!("invalid number: '{t}'"))),
                }
            }
        },
        _ => None,
    };
    let absolute = arg(inv, 3, "absolute").is_some_and(is_truthy);
    let mut closed = Vec::new();
    {
        let mut b = lock(&p2p.inner.book);
        if command == "add" {
            match b.ban_address(&subnet, bantime, "manually added (setban)", absolute) {
                Ok((_, c)) => closed = c,
                Err(e) => return Err(RpcFailure::value(&e)),
            }
        } else {
            match b.unban_address(&subnet) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(RpcFailure::value("Error: Unban failed. Requested address/subnet was not previously manually banned."));
                }
                Err(e) => return Err(RpcFailure::value(&e)),
            }
        }
    }
    for k in closed {
        p2p.disconnect_peer(&k);
    }
    Ok(JsonValue::Null)
}
