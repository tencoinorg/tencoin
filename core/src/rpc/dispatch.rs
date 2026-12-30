// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The function itself is an [`Invocation`] handed to an [`RpcBackend`]; the three commands that need no node state are in
//! [`stateless_call`].
pub use super::build::{cps, jint, jstr};
use super::json::{JsonValue, Utext};
use super::textfmt::is_truthy;
use super::spec::{get_spec, usage_line, Method};
use crate::consensus::address::{is_text_space, validate_address, Network, Validation};
use crate::consensus::descriptors::{descriptor_info, p2pk_address};

pub const DEFAULT_GAP_LIMIT: i64 = 20;

/// How a command ends without a result.
#[derive(Debug, Clone, PartialEq)]
pub enum RpcFailure {
    Unknown(Utext),
    Value(Utext),
    Other { class: String, message: Utext },
}

impl RpcFailure {
    #[must_use]
    pub fn value(msg: &str) -> Self {
        RpcFailure::Value(cps(msg))
    }

    /// Any other exception class.
    #[must_use]
    pub fn other(class: &str, msg: &str) -> Self {
        RpcFailure::Other {
            class: class.to_string(),
            message: cps(msg),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Invocation {
    pub func: &'static str,
    pub args: Vec<(Option<&'static str>, JsonValue)>,
}

/// What stands behind the dispatcher: the node (or a test double).
pub trait RpcBackend {
    /// # Errors
    fn call(&mut self, inv: &Invocation) -> Result<JsonValue, RpcFailure>;
}


pub(super) fn lower_text(s: &[u32]) -> Utext {
    let mut out: Utext = Vec::with_capacity(s.len());
    let mut run = String::new();
    for &c in s {
        match char::from_u32(c) {
            Some(ch) => run.push(ch),
            None => {
                out.extend(run.to_lowercase().chars().map(u32::from));
                run.clear();
                out.push(c);
            }
        }
    }
    out.extend(run.to_lowercase().chars().map(u32::from));
    out
}

pub(super) fn trim_points(s: &[u32]) -> &[u32] {
    let space = |c: u32| char::from_u32(c).is_some_and(is_text_space);
    let start = s.iter().position(|&c| !space(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|&c| !space(c)).map_or(start, |i| i + 1);
    &s[start..end]
}

/// The text as a Rust `String` for code that decides on characters only: a lone surrogate (never white space, hex, base58, ...)
/// becomes U+FFFD, which is none of those either.
pub(super) fn lossy(s: &[u32]) -> String {
    s.iter()
        .map(|&c| char::from_u32(c).unwrap_or('\u{fffd}'))
        .collect()
}

fn dict_get<'a>(d: &'a [(Utext, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    let k = cps(key);
    d.iter().find(|(name, _)| *name == k).map(|(_, v)| v)
}

fn dict_set(d: &mut Vec<(Utext, JsonValue)>, key: Utext, value: JsonValue) {
    match d.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = value,
        None => d.push((key, value)),
    }
}

/// `x not in (None, "")`.
fn given_value(v: &JsonValue) -> bool {
    !matches!(v, JsonValue::Null) && !matches!(v, JsonValue::Str(s) if s.is_empty())
}

fn looks_like_height(v: &JsonValue) -> bool {
    match v {
        JsonValue::Int(i) => !num_traits::Signed::is_negative(i),
        JsonValue::Str(s) => {
            s.len() < 64
                && !s.is_empty()
                && s.iter()
                    .all(|&c| char::from_u32(c).is_some_and(super::convert::is_digit_char))
        }
        _ => false,
    }
}

fn height_int(v: &JsonValue) -> Result<JsonValue, RpcFailure> {
    match v {
        JsonValue::Int(i) => Ok(JsonValue::Int(i.clone())),
        JsonValue::Str(s) => {
            let text = lossy(s);
            super::convert::parse_int_value(&text, false)
                .map(JsonValue::Int)
                .ok_or_else(|| {
                    RpcFailure::Value(cps(&format!(
                        "invalid integer: '{text}'"
                    )))
                })
        }
        _ => Err(RpcFailure::other(
            "TypeError",
            "expected a string",
        )),
    }
}

// ------------------------------------------------------------------------------------------------ parameter helpers

/// # Errors
pub fn positional_to_named(method: &str, args: &[JsonValue]) -> Result<JsonValue, RpcFailure> {
    let Some(spec) = get_spec(method) else {
        return Ok(JsonValue::Dict(match args.first() {
            Some(first) => vec![(cps("param"), first.clone())],
            None => vec![],
        }));
    };
    if args.len() > spec.params.len() {
        return Err(RpcFailure::Value(cps(&format!(
            "Too many parameters for '{}' (max {})",
            spec.name,
            spec.params.len()
        ))));
    }
    let mut out: Vec<(Utext, JsonValue)> = Vec::new();
    for (idx, value) in args.iter().enumerate() {
        if matches!(value, JsonValue::Null) {
            continue; // JSON null = "use the default"
        }
        let mut name = spec.params[idx].name;
        let mut value = value.clone();
        if idx == 0 && spec.hash_or_height && looks_like_height(&value) {
            name = "height";
            value = height_int(&value)?;
        }
        dict_set(&mut out, cps(name), value);
    }
    Ok(JsonValue::Dict(out))
}

/// # Errors
pub fn check_params(spec: &Method, params: &[(Utext, JsonValue)]) -> Result<(), RpcFailure> {
    let given = |key: &str| dict_get(params, key).is_some_and(given_value);
    let present = |name: &str, aliases: &[&str]| given(name) || aliases.iter().any(|a| given(a));
    let mut missing: Vec<String> = spec
        .params
        .iter()
        .filter(|p| p.required && !present(p.name, p.aliases))
        .map(|p| p.name.to_string())
        .collect();
    for group in spec.any_of {
        let ok = group.iter().any(|n| {
            given(n)
                || spec
                    .params
                    .iter()
                    .filter(|q| q.name == *n)
                    .any(|q| q.aliases.iter().any(|a| given(a)))
        });
        if !ok {
            missing.push(group.join(" or "));
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(RpcFailure::Value(cps(&format!(
            "Missing required parameter(s): {}\n\n{}",
            missing.join(", "),
            usage_line(spec)
        ))))
    }
}

// ------------------------------------------------------------------------------------------------ the dispatcher

fn as_bool(v: &JsonValue) -> bool {
    match v {
        JsonValue::Str(s) => {
            let low = lower_text(trim_points(s));
            ["1", "true", "yes", "on"].iter().any(|w| low == cps(w))
        }
        other => is_truthy(other),
    }
}

/// `a or b` of two values (`None` is a missing key).
fn or2(a: Option<&JsonValue>, b: Option<&JsonValue>) -> JsonValue {
    match a {
        Some(x) if is_truthy(x) => x.clone(),
        _ => b.cloned().unwrap_or(JsonValue::Null),
    }
}

/// `a or b or c ...`: the first true value, else the last operand.
fn or_chain(vals: &[Option<&JsonValue>]) -> JsonValue {
    for x in vals.iter().flatten() {
        if is_truthy(x) {
            return (*x).clone();
        }
    }
    vals.last()
        .and_then(|v| v.cloned())
        .unwrap_or(JsonValue::Null)
}

fn verbosity_param(params: &[(Utext, JsonValue)], default: i64) -> JsonValue {
    for key in ["verbosity", "verbose"] {
        if let Some(v) = dict_get(params, key) {
            if given_value(v) {
                return v.clone();
            }
        }
    }
    jint(default)
}

/// `execute_rpc`.
///
/// # Errors
pub fn execute_rpc(
    method: &JsonValue,
    params: &JsonValue,
    backend: &mut dyn RpcBackend,
) -> Result<JsonValue, RpcFailure> {
    if !is_truthy(method) {
        return Err(RpcFailure::value("Missing method name"));
    }
    let JsonValue::Str(raw) = method else {
        return Err(RpcFailure::other(
            "AttributeError",
            &format!("expected a string, got {}", method.type_name()),
        ));
    };
    let name: Utext = trim_points(&lower_text(raw)).to_vec();
    let empty = JsonValue::Dict(vec![]);
    let params = if is_truthy(params) { params } else { &empty };
    let JsonValue::Dict(params) = params else {
        return Err(RpcFailure::value(
            "params must be an object (named) or an array (positional)",
        ));
    };
    let spec = if name.iter().all(|&c| c < 0x80) {
        get_spec(&lossy(&name))
    } else {
        None
    };
    let Some(spec) = spec else {
        let mut msg = cps("Unknown command: ");
        msg.extend(&name);
        return Err(RpcFailure::Unknown(msg));
    };
    check_params(spec, params)?;
    let inv = build_invocation(spec.name, params);
    let result = match stateless_call(&inv) {
        Some(r) => r,
        None => backend.call(&inv),
    }?;
    // builders report failures as {"error": "..."}: a real RPC error
    if let JsonValue::Dict(d) = &result {
        if let [(k, JsonValue::Str(text))] = d.as_slice() {
            if *k == cps("error") {
                return Err(RpcFailure::Value(text.clone()));
            }
        }
    }
    Ok(result)
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_invocation(method: &str, p: &[(Utext, JsonValue)]) -> Invocation {
    let g = |k: &str| dict_get(p, k);
    let gv = |k: &str| g(k).cloned().unwrap_or(JsonValue::Null);
    let gd = |k: &str, d: JsonValue| g(k).cloned().unwrap_or(d);
    let s = |k: &str| gd(k, jstr(""));
    let pos = |v: JsonValue| (None, v);
    let kw = |n: &'static str, v: JsonValue| (Some(n), v);
    let b = JsonValue::Bool;
    let (func, args): (&'static str, Vec<(Option<&'static str>, JsonValue)>) = match method {
        // Blockchain
        "getblockchaininfo" => ("get_blockchain_info", vec![]),
        "getblockcount" => ("get_block_count", vec![]),
        "getbestblockhash" => ("get_best_block_hash", vec![]),
        "getblock" => (
            "get_block",
            vec![
                kw(
                    "block_hash",
                    or_chain(&[g("hash"), g("blockhash"), g("block_hash")]),
                ),
                kw("height", gv("height")),
                kw("verbosity", gd("verbosity", jint(1))),
            ],
        ),
        "getblockhash" => ("get_block_hash", vec![pos(gv("height"))]),
        "getblockheader" => (
            "get_block_header",
            vec![
                pos(or2(g("hash"), g("blockhash"))),
                kw("verbose", b(as_bool(&gd("verbose", b(true))))),
            ],
        ),
        "getdifficulty" => ("get_difficulty", vec![]),
        "getblockstats" => (
            "get_block_stats",
            vec![
                kw("block_hash", or2(g("hash"), g("blockhash"))),
                kw("height", gv("height")),
            ],
        ),
        "getchaintips" => ("get_chain_tips", vec![]),
        "getchaintxstats" => ("get_chain_tx_stats", vec![pos(gd("nblocks", jint(100)))]),
        "gettxoutsetinfo" => (
            "get_txoutsetinfo",
            vec![pos(gd("hash_type", jstr("hash_serialized_3")))],
        ),
        "verifychain" => (
            "verify_chain",
            vec![
                pos(gd("checklevel", jint(3))),
                pos(gd("nblocks", jint(6))),
                pos(b(is_truthy(&gd("verbose", b(false))))),
            ],
        ),
        // Mempool
        "getmempoolinfo" => ("get_mempool_info", vec![]),
        "getrawmempool" | "getmempool" => (
            "get_raw_mempool",
            vec![pos(b(as_bool(&gd("verbose", b(method == "getmempool")))))],
        ),
        "getrawmempool_hex" => (
            "get_raw_mempool_hex",
            vec![pos(b(as_bool(&gd("verbose", b(true)))))],
        ),
        "sendrawtransaction" => (
            "send_raw_transaction",
            vec![
                pos(or_chain(&[
                    g("hex"),
                    g("hex_string"),
                    g("tx_hex"),
                    g("rawtx"),
                ])),
                pos(gd("maxfeerate", JsonValue::Float(0.1))),
            ],
        ),
        "estimatefee" => ("estimate_fee", vec![pos(gv("nblocks"))]),
        "testmempoolaccept" => {
            let empty = JsonValue::List(vec![]);
            let raw = or_chain(&[g("rawtxs"), g("rawtx"), Some(&empty)]);
            let raw = if matches!(raw, JsonValue::Str(_)) {
                JsonValue::List(vec![raw])
            } else {
                raw
            };
            ("test_mempool_accept", vec![pos(raw)])
        }
        // Network
        "getnetworkinfo" => ("get_network_info", vec![]),
        "getpeerinfo" => ("get_peer_info", vec![]),
        "addnode" => (
            "add_node",
            vec![pos(s("node")), pos(gd("command", jstr("add")))],
        ),
        "disconnectnode" => ("disconnect_node", vec![pos(s("node"))]),
        "setban" => (
            "set_ban",
            vec![
                pos(s("subnet")),
                pos(s("command")),
                pos(gd("bantime", jint(0))),
                pos(b(as_bool(&gd("absolute", b(false))))),
            ],
        ),
        "listbanned" => ("list_banned", vec![]),
        "clearbanned" => ("clear_banned", vec![]),
        "getaddrmaninfo" => ("get_addrman_info", vec![]),
        "getaddednodeinfo" => ("get_added_node_info", vec![pos(gv("node"))]),
        // Mining
        "getblocktemplate" => ("get_block_template", vec![]),
        "getwork" => ("get_work", vec![]),
        "submitblock" => (
            "submit_block",
            vec![
                pos(or2(g("hex"), g("hexdata").or(Some(&jstr(""))))),
                pos(gv("parameters")),
            ],
        ),
        // Wallet / address
        "getbalance" => (
            "get_balance",
            vec![pos(gv("address")), pos(gd("minconf", jint(1)))],
        ),
        "getreceivedbyaddress" => (
            "get_received_by_address",
            vec![pos(gv("address")), pos(gd("minconf", jint(1)))],
        ),
        "listunspent" => (
            "list_unspent",
            vec![
                pos(gd("minconf", jint(1))),
                pos(gd("maxconf", jint(9_999_999))),
                pos(gv("addresses")),
            ],
        ),
        "validateaddress" => ("validate_address", vec![pos(s("address"))]),
        "getdescriptorinfo" => ("get_descriptor_info", vec![pos(s("descriptor"))]),
        "getaddressinfo" => ("get_address_info", vec![pos(s("address"))]),
        "getpublickey" => ("get_public_key", vec![pos(s("address"))]),
        "scanhdaccount" => (
            "scan_hd_account",
            vec![
                pos(gv("xpub")),
                pos(gv("type")),
                pos(gd("account", jint(0))),
                pos(gd("gap_limit", jint(DEFAULT_GAP_LIMIT))),
            ],
        ),
        // Transactions
        "gettransaction" => (
            "get_transaction",
            vec![pos(s("txid")), pos(verbosity_param(p, 1))],
        ),
        "getrawtransaction" => (
            "get_raw_transaction",
            vec![pos(s("txid")), pos(verbosity_param(p, 0))],
        ),
        "decoderawtransaction" => (
            "decode_raw_transaction",
            vec![
                pos(or2(g("hex"), g("hexstring").or(Some(&jstr(""))))),
                pos(verbosity_param(p, 1)),
            ],
        ),
        "createrawtransaction" => (
            "create_raw_transaction",
            vec![
                pos(gd("inputs", JsonValue::List(vec![]))),
                pos(gd("outputs", JsonValue::Dict(vec![]))),
            ],
        ),
        "createtimelockoutput" => (
            "create_timelock_output",
            vec![
                pos(gv("from_address")),
                pos(gv("to_address")),
                pos(gv("amount")),
                pos(gv("time_mode")),
                pos(gv("lock_time")),
            ],
        ),
        "createhashlockoutput" => (
            "create_hashlock_output",
            vec![
                pos(gv("from_address")),
                pos(gv("to_address")),
                pos(gv("amount")),
                pos(gv("secret_hash")),
            ],
        ),
        "createconditionaloutput" => (
            "create_conditional_output",
            vec![
                pos(gv("from_address")),
                pos(gv("to_address")),
                pos(gv("amount")),
                pos(gv("time_mode")),
                pos(gv("lock_time")),
                pos(gv("secret_hash")),
            ],
        ),
        "createhashlockexpiryoutput" => (
            "create_hashlock_expiry_output",
            vec![
                pos(gv("from_address")),
                pos(gv("to_address")),
                pos(gv("refund_address")),
                pos(gv("amount")),
                pos(gv("secret_hash")),
                pos(gv("time_mode")),
                pos(gv("expiry_time")),
            ],
        ),
        "createfulllockoutput" => (
            "create_full_lock_output",
            vec![
                pos(gv("from_address")),
                pos(gv("to_address")),
                pos(gv("refund_address")),
                pos(gv("amount")),
                pos(gv("secret_hash")),
                pos(gv("time_mode")),
                pos(gv("lock_time")),
                pos(gv("expiry_time")),
            ],
        ),
        "signrawtransaction" => (
            "sign_raw_transaction",
            vec![
                pos(or_chain(&[
                    g("hex"),
                    g("hexstring"),
                    g("hex_string"),
                    g("tx_hex"),
                    g("rawtx"),
                    Some(&jstr("")),
                ])),
                pos(or2(g("signers"), g("privkeys"))),
            ],
        ),
        // Control
        "stop" => ("stop", vec![]),
        "getinfo" => ("get_info", vec![]),
        "uptime" => ("uptime", vec![]),
        "help" => ("help", vec![pos(gv("command"))]),
        other => unreachable!("method {other:?} is in the table but not in the dispatcher"),
    };
    Invocation { func, args }
}

// ------------------------------------------------------------------------------------------------ stateless commands

pub(super) fn bech32_decode_non_str(v: &JsonValue) -> Result<(), RpcFailure> {
    if !is_truthy(v) {
        return Ok(());
    }
    let items: Vec<JsonValue> = match v {
        JsonValue::List(l) => l.clone(),
        JsonValue::Dict(d) => d.iter().map(|(k, _)| JsonValue::Str(k.clone())).collect(),
        other => {
            return Err(RpcFailure::other(
                "TypeError",
                &format!("expected a list, got {}", other.type_name()),
            ));
        }
    };
    for x in &items {
        let code = match x {
            JsonValue::Str(s) if s.len() == 1 => s[0],
            JsonValue::Str(s) => {
                return Err(RpcFailure::other(
                    "TypeError",
                    &format!(
                        "ord() expected a character, but string of length {} found",
                        s.len()
                    ),
                ));
            }
            other => {
                return Err(RpcFailure::other(
                    "TypeError",
                    &format!(
                        "ord() expected string of length 1, but {} found",
                        other.type_name()
                    ),
                ));
            }
        };
        if !(33..=126).contains(&code) {
            return Ok(());
        }
    }
    Err(RpcFailure::other(
        "AttributeError",
        &format!("expected a string, got {}", v.type_name()),
    ))
}

/// # Errors
pub fn validate_address_value(address: &JsonValue) -> Result<JsonValue, RpcFailure> {
    let mut d: Vec<(Utext, JsonValue)> = vec![
        (cps("isvalid"), JsonValue::Bool(false)),
        (cps("address"), address.clone()),
        (cps("type"), jstr("unknown")),
        (cps("is_script"), JsonValue::Bool(false)),
    ];
    let set = |d: &mut Vec<(Utext, JsonValue)>, k: &str, v: JsonValue| dict_set(d, cps(k), v);
    let JsonValue::Str(text) = address else {
        bech32_decode_non_str(address)?;
        return Ok(JsonValue::Dict(d));
    };
    match validate_address(&lossy(text), &Network::MAINNET) {
        Validation::P2pkError(e) => set(&mut d, "error", jstr(&e.message())),
        Validation::Invalid => {}
        Validation::Valid(a) => {
            set(&mut d, "isvalid", JsonValue::Bool(true));
            set(&mut d, "type", jstr(a.type_name()));
            let hexs = |b: &[u8]| jstr(&b.iter().map(|x| format!("{x:02x}")).collect::<String>());
            match a.type_name() {
                "p2pkh" | "p2sh" => {
                    set(
                        &mut d,
                        "is_script",
                        JsonValue::Bool(a.type_name() == "p2sh"),
                    );
                    set(&mut d, "hash160", hexs(&a.program));
                }
                "p2wpkh" | "p2wsh" => {
                    set(
                        &mut d,
                        "is_script",
                        JsonValue::Bool(a.type_name() == "p2wsh"),
                    );
                    set(&mut d, "witness_version", jint(0));
                    set(&mut d, "witness_program", hexs(&a.program));
                }
                _ => {
                    set(&mut d, "address", jstr(&p2pk_address(&a.program)));
                    set(&mut d, "pubkey", hexs(&a.program));
                    set(&mut d, "iscompressed", JsonValue::Bool(a.is_compressed()));
                }
            }
        }
    }
    Ok(JsonValue::Dict(d))
}

/// # Errors
/// The `AttributeError` of `.strip()` on a value that is not a string.
pub fn get_descriptor_info_value(descriptor: &JsonValue) -> Result<JsonValue, RpcFailure> {
    let text: String = match descriptor {
        JsonValue::Str(s) => lossy(s),
        other if !is_truthy(other) => String::new(),
        other => {
            return Err(RpcFailure::other(
                "AttributeError",
                &format!("expected a string, got {}", other.type_name()),
            ));
        }
    };
    Ok(match descriptor_info(&text) {
        Ok(i) => JsonValue::Dict(vec![
            (cps("descriptor"), jstr(&i.descriptor)),
            (cps("checksum"), jstr(&i.checksum)),
            (cps("isrange"), JsonValue::Bool(i.is_range)),
            (cps("issolvable"), JsonValue::Bool(i.is_solvable)),
            (cps("hasprivatekeys"), JsonValue::Bool(i.has_private_keys)),
        ]),
        Err(m) => JsonValue::Dict(vec![(cps("error"), jstr(&m))]),
    })
}

/// # Errors
pub fn help_value(command: &JsonValue) -> Result<JsonValue, RpcFailure> {
    match command {
        JsonValue::Str(s) if !s.is_empty() => {
            // format_help(command): get_spec(command) is None for anything but a table name; the message repeats the text
            let name: Utext = trim_points(&lower_text(s)).to_vec();
            if !name.is_empty() && name.iter().all(|&c| c < 0x80) {
                if let Ok(text) = super::spec::format_help(Some(&lossy(&name))) {
                    return Ok(JsonValue::Str(cps(&text)));
                }
            }
            let mut msg = cps("help: unknown command: ");
            msg.extend(s);
            Err(RpcFailure::Value(msg))
        }
        other if !is_truthy(other) => super::spec::format_help(None)
            .map(|t| JsonValue::Str(cps(&t)))
            .map_err(|e| RpcFailure::value(&e)),
        other => Err(RpcFailure::other(
            "AttributeError",
            &format!("expected a string, got {}", other.type_name()),
        )),
    }
}

/// The three commands that need no node state (`validateaddress`, `getdescriptorinfo`, `help`); `None` for any other function.
#[must_use]
pub fn stateless_call(inv: &Invocation) -> Option<Result<JsonValue, RpcFailure>> {
    let arg = |i: usize| inv.args.get(i).map(|(_, v)| v);
    match inv.func {
        "validate_address" => Some(validate_address_value(arg(0)?)),
        "get_descriptor_info" => Some(get_descriptor_info_value(arg(0)?)),
        "help" => Some(help_value(arg(0)?)),
        _ => None,
    }
}
