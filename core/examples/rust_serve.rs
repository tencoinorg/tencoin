// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The Rust side of the differential fuzz runner (`oracle/fuzz/diff_runner.py`, mode `differential`).
//!
//! It speaks the same JSON-lines protocol as `oracle/serve.py` and answers the Phase 1 methods with the Rust consensus
//! code. It is a test harness and is NOT part of the consensus module (`serde_json` is a dev-dependency, available to
//! examples). Rules:
//!   * an input outside the domain of the Rust function (a value above `u32`, a negative number, a network that is not
//!     the owner's testnet, ...) is answered `{"ok": true, "skipped": "<why>"}`; the runner counts it and compares
//!     nothing. Python accepts arbitrary integers there, Rust does not (see COMPATIBILITY.md section 21 (c)).
//!   * big integers travel as decimal strings in the answers; floats as JSON numbers; the runner projects the Python
//!     answers to the same shape.
//!   * a panic ends the process; the runner reports the death as a finding.
use std::io::{BufRead, Write};

use num_bigint::BigUint;
use num_traits::Num;
use serde_json::{json, Value};
use tencoin_core::consensus::address::{
    self as addr, AddressKind, Network, ScriptLookup, Validation,
};
use tencoin_core::consensus::block::{Block, BlockHeader, ParserFlavor};
use tencoin_core::consensus::ecdsa;
use tencoin_core::consensus::tmsg;
use tencoin_core::consensus::{
    descriptors as desc, difficulty, expiry, hash, merkle, params_testnet, pow, retarget, reward,
    tx, varint,
};
use tencoin_core::difficulty_display;

type Out = Result<Value, (String, String)>;

fn skip(why: &str) -> Out {
    Ok(json!({"__skipped": why}))
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(v: &Value) -> Option<Vec<u8>> {
    let s = v.as_str()?;
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

/// A non-negative integer given as a JSON number or a decimal string.
fn big(v: &Value) -> Option<BigUint> {
    match v {
        Value::Number(n) => n.as_u64().map(BigUint::from),
        Value::String(s) => BigUint::from_str_radix(s, 10).ok(),
        _ => None,
    }
}

fn u64_of(p: &Value, k: &str) -> Option<u64> {
    u64::try_from(big(p.get(k)?)?).ok()
}

fn u32_of(p: &Value, k: &str) -> Option<u32> {
    u32::try_from(big(p.get(k)?)?).ok()
}

fn text<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    p.get(k)?.as_str()
}

/// The `net` parameter: absent means mainnet; the owner's testnet constants map to `Network::TESTNET`; anything else
/// cannot be expressed as a `Network`.
fn network(p: &Value) -> Option<Network> {
    let Some(n) = p.get("net").filter(|n| !n.is_null()) else {
        return Some(Network::MAINNET);
    };
    let ok = unhex(n.get("p2pkh")?)? == [params_testnet::TESTNET_P2PKH_VERSION]
        && unhex(n.get("p2sh")?)? == [params_testnet::TESTNET_P2SH_VERSION]
        && n.get("hrp")?.as_str()? == params_testnet::TESTNET_HRP;
    ok.then_some(Network::TESTNET)
}

fn kind_name(k: AddressKind) -> &'static str {
    match k {
        AddressKind::P2pkh => "p2pkh",
        AddressKind::P2sh => "p2sh",
        AddressKind::P2wpkh => "p2wpkh",
        AddressKind::P2wsh => "p2wsh",
        AddressKind::P2pk => "p2pk",
    }
}

fn validate_json(t: &str, net: &Network) -> Value {
    match addr::validate_address(t, net) {
        Validation::Valid(d) => match d.kind {
            AddressKind::P2pk => json!({
                "isvalid": true, "address": desc::p2pk_address(&d.program), "type": "p2pk", "is_script": false,
                "pubkey": hexs(&d.program), "iscompressed": d.is_compressed()
            }),
            AddressKind::P2pkh | AddressKind::P2sh => json!({
                "isvalid": true, "address": t, "type": kind_name(d.kind),
                "is_script": d.kind == AddressKind::P2sh, "hash160": hexs(&d.program)
            }),
            AddressKind::P2wpkh | AddressKind::P2wsh => json!({
                "isvalid": true, "address": t, "type": kind_name(d.kind),
                "is_script": d.kind == AddressKind::P2wsh, "witness_version": 0,
                "witness_program": hexs(&d.program)
            }),
        },
        Validation::P2pkError(e) => json!({
            "isvalid": false, "address": t, "type": "unknown", "is_script": false, "error": e.message()
        }),
        Validation::Invalid => {
            json!({"isvalid": false, "address": t, "type": "unknown", "is_script": false})
        }
    }
}

fn desc_result(r: Result<Vec<u8>, desc::DescriptorError>) -> Out {
    match r {
        Ok(k) => Ok(json!({"hex": hexs(&k)})),
        Err(e) => Ok(json!({"error": {"type": "DescriptorError", "message": e.message()}})),
    }
}

/// A JSON array of integers 0..=255 (a byte list); `None` when anything else is in it.
fn bytes_of(p: &Value, k: &str) -> Option<Vec<u8>> {
    p.get(k)?
        .as_array()?
        .iter()
        .map(|v| u8::try_from(v.as_u64()?).ok())
        .collect()
}

fn tx_out_json(o: &tx::TxOut) -> Value {
    use tx::Condition as C;
    let none = Value::Null;
    let (mode, lock, secret, refund, expiry) = match &o.condition {
        C::None => (none.clone(), none.clone(), none.clone(), none.clone(), none),
        C::TimeLock {
            time_mode,
            lock_time,
        } => (
            json!(time_mode.byte()),
            json!(lock_time),
            none.clone(),
            none.clone(),
            none,
        ),
        C::HashLock { secret_hash } => (
            none.clone(),
            none.clone(),
            json!(hexs(secret_hash)),
            none.clone(),
            none,
        ),
        C::TimeLockHashLock {
            time_mode,
            lock_time,
            secret_hash,
        } => (
            json!(time_mode.byte()),
            json!(lock_time),
            json!(hexs(secret_hash)),
            none.clone(),
            none,
        ),
        // the reference keeps the C4 expiry in `lock_time`
        C::HashLockExpiry {
            secret_hash,
            time_mode,
            expiry_time,
            refund_script,
        } => (
            json!(time_mode.byte()),
            json!(expiry_time),
            json!(hexs(secret_hash)),
            json!(hexs(refund_script)),
            none,
        ),
        C::Full {
            time_mode,
            lock_time,
            secret_hash,
            expiry_time,
            refund_script,
        } => (
            json!(time_mode.byte()),
            json!(lock_time),
            json!(hexs(secret_hash)),
            json!(hexs(refund_script)),
            json!(expiry_time),
        ),
    };
    json!({
        "value": o.value, "script_pubkey": hexs(&o.script_pubkey), "condition_flag": o.condition_flag(),
        "time_mode": mode, "lock_time": lock, "secret_hash": secret, "refund_script": refund, "expiry_time": expiry
    })
}

/// The same shape as `tx_to_json` + the parse keys of `oracle/serve.py`.
fn parse_tx_json(t: &tx::Transaction, end: usize, len: usize) -> Value {
    json!({
        "version": t.version, "locktime": t.locktime, "has_witness": t.has_witness,
        "vin": t.vin.iter().map(|i| json!({
            "prev_txid": hexs(&i.prev_txid), "vout": i.vout, "script_sig": hexs(&i.script_sig),
            "sequence": i.sequence, "witness": i.witness.iter().map(|w| hexs(w)).collect::<Vec<_>>()
        })).collect::<Vec<_>>(),
        "vout": t.vout.iter().map(tx_out_json).collect::<Vec<_>>(),
        "txid": hexs(&t.txid()), "wtxid": hexs(&t.wtxid()), "is_coinbase": t.is_coinbase(),
        "end_offset": end, "trailing_bytes": len.saturating_sub(end), "serialized_hex": hexs(&t.serialize())
    })
}

fn block_json(b: &Block, end: usize, len: usize) -> Value {
    let h = &b.header;
    json!({
        "header": {"version": h.version, "prev_block_hash": hexs(&h.prev_block_hash), "merkle_root": hexs(&h.merkle_root),
                   "timestamp": h.timestamp, "bits": h.bits, "nonce": h.nonce},
        "hash": hexs(&h.hash()), "header_hex": hexs(&h.serialize()), "tx_count": b.transactions.len(),
        "txids": b.transactions.iter().map(|t| hexs(&t.txid())).collect::<Vec<_>>(),
        "wtxids": b.transactions.iter().map(|t| hexs(&t.wtxid())).collect::<Vec<_>>(),
        "serialized_hex": hexs(&b.serialize()), "end_offset": end, "trailing_bytes": len.saturating_sub(end)
    })
}

fn raw_and_offset(p: &Value) -> Option<(Vec<u8>, usize)> {
    let raw = unhex(&p["hex"])?;
    let off = p
        .get("offset")
        .map_or(Some(0), |o| u64_of(&json!({"o": o}), "o"))?;
    Some((raw, usize::try_from(off).ok()?))
}

fn call(method: &str, p: &Value) -> Out {
    match method {
        "ping" => Ok(json!("pong")),
        "sha256d" => {
            unhex(&p["data"]).map_or_else(|| skip("hex"), |d| Ok(json!(hexs(&hash::sha256d(&d)))))
        }
        "sha256" => {
            unhex(&p["data"]).map_or_else(|| skip("hex"), |d| Ok(json!(hexs(&hash::sha256(&d)))))
        }
        "ripemd160" => {
            unhex(&p["data"]).map_or_else(|| skip("hex"), |d| Ok(json!(hexs(&hash::ripemd160(&d)))))
        }
        "hash160" => {
            unhex(&p["data"]).map_or_else(|| skip("hex"), |d| Ok(json!(hexs(&hash::hash160(&d)))))
        }
        "varint_encode" => match u64_of(p, "value") {
            Some(v) => Ok(json!(hexs(&varint::encode(v)))),
            None => skip("value outside u64"),
        },
        "varint_decode" => {
            let (Some(data), Some(off)) = (
                unhex(&p["data"]),
                p.get("offset")
                    .map_or(Some(0), |o| u64_of(&json!({"o": o}), "o")),
            ) else {
                return skip("data or offset");
            };
            let Ok(off) = usize::try_from(off) else {
                return skip("offset");
            };
            match varint::decode(&data, off) {
                Ok((value, offset)) => Ok(json!({"value": value.to_string(), "offset": offset})),
                Err(e) => Err((e.python_class().to_string(), e.to_string())),
            }
        }
        "parse_tx" => {
            let (Some(raw), Some(off)) = (
                unhex(&p["hex"]),
                p.get("offset").map_or(Some(0), |o| u64_of(&json!({"o": o}), "o")),
            ) else {
                return skip("hex or offset");
            };
            let Ok(off) = usize::try_from(off) else {
                return skip("offset");
            };
            match tx::parse_tx(&raw, off) {
                Ok((t, end)) => Ok(parse_tx_json(&t, end, raw.len())),
                Err(e) => Err((e.python_class().to_string(), e.message())),
            }
        }
        "serialize_output_script" => unhex(&p["script"]).map_or_else(
            || skip("hex"),
            |s| Ok(json!(hexs(&tx::serialize_output_script(&s)))),
        ),
        "parse_block" | "parse_block_stored" => {
            let Some((raw, off)) = raw_and_offset(p) else {
                return skip("hex or offset");
            };
            let flavor = if method == "parse_block" {
                ParserFlavor::Wire
            } else {
                ParserFlavor::Storage
            };
            match Block::parse(&raw, off, flavor) {
                Ok((b, end)) => Ok(block_json(&b, end, raw.len())),
                Err(e) => Err((e.python_class().to_string(), e.message())),
            }
        }
        "parse_header" => {
            let Some((raw, off)) = raw_and_offset(p) else {
                return skip("hex or offset");
            };
            match BlockHeader::parse(&raw, off, ParserFlavor::Storage) {
                Ok((h, end)) => Ok(json!({
                    "version": h.version, "prev_block_hash": hexs(&h.prev_block_hash), "merkle_root": hexs(&h.merkle_root),
                    "timestamp": h.timestamp, "bits": h.bits, "nonce": h.nonce, "hash": hexs(&h.hash()),
                    "end_offset": end, "meets_own_target": h.meets_own_target()
                })),
                Err(e) => Err((e.python_class().to_string(), e.message())),
            }
        }
        "verify_signature" => {
            let (Some(sig), Some(pk), Some(d)) = (
                unhex(&p["signature_der"]),
                unhex(&p["pubkey"]),
                unhex(&p["digest"]),
            ) else {
                return skip("hex");
            };
            let Ok(d32) = <[u8; 32]>::try_from(d.as_slice()) else {
                return skip("digest is not 32 bytes");
            };
            Ok(json!(ecdsa::verify_signature(&sig, &pk, &d32)))
        }
        "decompress_pubkey" => {
            let Some(pk) = unhex(&p["pubkey"]) else {
                return skip("hex");
            };
            match ecdsa::decompress_pubkey(&pk) {
                Ok(v) => Ok(json!({"hex": hexs(&v)})),
                Err(e) => Err((e.python_class().to_string(), e.message().to_string())),
            }
        }
        "op_return_payload" => unhex(&p["script"]).map_or_else(
            || skip("hex"),
            |s| Ok(json!({"payload": tmsg::op_return_payload(&s).map(hexs)})),
        ),
        "is_tmsg_script" => unhex(&p["script"])
            .map_or_else(|| skip("hex"), |s| Ok(json!(tmsg::is_tmsg_script(&s)))),
        "tmsg_info" => unhex(&p["script"]).map_or_else(
            || skip("hex"),
            |s| {
                Ok(tmsg::tmsg_info(&s).map_or(Value::Null, |i| {
                    json!({"version": i.version, "payload_size": i.payload_size, "payload": hexs(&i.payload)})
                }))
            },
        ),
        "bits_to_target" => match u32_of(p, "bits") {
            Some(b) => {
                let t = pow::bits_to_target(b);
                Ok(json!({"target": t.to_string(), "target_hex": t.to_str_radix(16)}))
            }
            None => skip("bits outside u32"),
        },
        "target_to_bits" => match big(&p["target"]) {
            Some(t) => Ok(json!(pow::target_to_bits(&t).to_string())),
            None => skip("target"),
        },
        "work_from_bits" => match u32_of(p, "bits") {
            Some(b) => Ok(json!(pow::work_from_bits(b).to_string())),
            None => skip("bits outside u32"),
        },
        "difficulty_from_bits" => match u32_of(p, "bits") {
            Some(b) => {
                let mut v = json!({
                    "value": difficulty_display::difficulty_from_bits(b),
                    "repr": difficulty_display::python_float_repr(difficulty_display::difficulty_from_bits(b)),
                    "meets_minimum": difficulty::meets_minimum_difficulty(b)
                });
                // the consensus verdict (integer rule) is what is compared with Python; the float port of the Python rule must
                // agree with it, and an extra key (which Python never has) makes any disagreement a visible mismatch
                if difficulty_display::meets_minimum_difficulty_float(b)
                    != difficulty::meets_minimum_difficulty(b)
                {
                    v["float_port_disagrees"] = json!(true);
                }
                Ok(v)
            }
            None => skip("bits outside u32"),
        },
        "int_true_divide" => match (big(&p["num"]), big(&p["den"])) {
            (Some(n), Some(d)) => match difficulty_display::ratio_to_f64(&n, &d) {
                Some(v) => Ok(json!({"value": v})),
                None if d == BigUint::from(0u32) => Err((
                    "ZeroDivisionError".to_string(),
                    "division by zero".to_string(),
                )),
                None => Err((
                    "OverflowError".to_string(),
                    "integer division result too large for a float".to_string(),
                )),
            },
            _ => skip("num or den"),
        },
        "redeem_open" | "refund_open" => match (u64_of(p, "current"), u64_of(p, "expiry")) {
            (Some(c), Some(e)) => Ok(json!(if method == "redeem_open" {
                expiry::redeem_open(c, e)
            } else {
                expiry::refund_open(c, e)
            })),
            _ => skip("outside u64"),
        },
        "block_reward" => u64_of(p, "height")
            .map_or_else(|| skip("height"), |h| Ok(json!(reward::block_reward(h)))),
        "retarget_bits" => match (
            u32_of(p, "start_ts"),
            u32_of(p, "end_ts"),
            u32_of(p, "base_bits"),
        ) {
            (Some(a), Some(b), Some(c)) => Ok(json!(retarget::bitcoin_style_bits(a, b, c))),
            _ => skip("outside u32"),
        },
        "merkle" => {
            let Some(list) = p["txids"].as_array() else {
                return skip("txids");
            };
            let mut ids: Vec<[u8; 32]> = Vec::with_capacity(list.len());
            for v in list {
                match unhex(v).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                    Some(a) => ids.push(a),
                    None => return skip("txid is not 32 bytes of hex"),
                }
            }
            let r = hexs(&merkle::merkle_root(&ids));
            Ok(json!({"crypto_merkle_root": r, "validator_merkle_root": r, "equal": true}))
        }
        "address_validate" => match (text(p, "address"), network(p)) {
            (Some(t), Some(n)) => Ok(validate_json(t, &n)),
            _ => skip("address or network"),
        },
        "address_decode" => match (text(p, "address"), network(p)) {
            (Some(t), Some(n)) => match addr::decode_address(t, &n) {
                Ok((k, payload)) => Ok(json!({"type": kind_name(k), "payload": hexs(&payload)})),
                Err(_) => Ok(
                    json!({"error": {"type": "ValueError", "message": "Invalid Tencoin address"}}),
                ),
            },
            _ => skip("address or network"),
        },
        "script_for_address" => match (text(p, "address"), network(p)) {
            (Some(t), Some(n)) => Ok(match addr::script_for_address(t, &n) {
                ScriptLookup::Script(s) => json!(hexs(&s)),
                ScriptLookup::NotAnAddress => Value::Null,
            }),
            _ => skip("address or network"),
        },
        "address_encode" => {
            let (Some(ty), Some(data), Some(n)) =
                (text(p, "type"), unhex(&p["payload"]), network(p))
            else {
                return skip("params");
            };
            match ty {
                "p2pkh" => Ok(json!(addr::hash160_to_p2pkh_address(&data, &n))),
                "p2sh" => Ok(json!(addr::hash160_to_p2sh_address(&data, &n))),
                "p2wpkh" | "p2wsh" => match addr::hash160_to_bech32(&data, n.hrp, 0) {
                    Ok(s) => Ok(json!(s)),
                    Err(_) => skip("out of domain"),
                },
                _ => skip("type"),
            }
        }
        "destination_error" => match (text(p, "text"), network(p)) {
            (Some(t), Some(n)) => Ok(match addr::destination_error(t, &n) {
                Some(e) => json!(e.message()),
                None => Value::Null,
            }),
            _ => skip("text or network"),
        },
        "normalize_destination" => match text(p, "text") {
            Some(t) => Ok(match addr::normalize_destination(t) {
                Ok(s) => json!({"text": s}),
                Err(e) => json!({"error": {"type": "ValueError", "message": e.message()}}),
            }),
            None => skip("text"),
        },
        "parse_p2pk_input" => {
            text(p, "text").map_or_else(|| skip("text"), |t| desc_result(desc::parse_p2pk_input(t)))
        }
        "parse_pubkey_hex" => {
            text(p, "text").map_or_else(|| skip("text"), |t| desc_result(desc::parse_pubkey_hex(t)))
        }
        "descriptor_checksum" => text(p, "text").map_or_else(
            || skip("text"),
            |t| Ok(desc::descriptor_checksum(t).map_or(Value::Null, |s| json!(s))),
        ),
        "looks_like_p2pk_input" => text(p, "text").map_or_else(
            || skip("text"),
            |t| Ok(json!(addr::looks_like_p2pk_input(t))),
        ),
        "retarget_required" => match (
            u64_of(p, "height"),
            u32_of(p, "start_ts"),
            u32_of(p, "end_ts"),
            u32_of(p, "end_bits"),
            u32_of(p, "prev_bits"),
        ) {
            (Some(h), Some(st), Some(et), Some(eb), Some(pb)) => {
                let asked: Vec<u64> = retarget::retarget_window(h)
                    .map(|(a, b)| vec![a, b])
                    .unwrap_or_default();
                Ok(json!({"bits": retarget::required_bits(h, pb, Some((st, et, eb))), "asked": asked}))
            }
            _ => skip("height, timestamps or bits outside the Rust domain"),
        },
        "pubkey_from_p2pk_script" => unhex(p.get("hex").unwrap_or(&Value::Null)).map_or_else(
            || skip("hex"),
            |b| Ok(desc::pubkey_from_p2pk_script(&b).map_or(Value::Null, |k| json!(hexs(&k)))),
        ),
        "p2pk_script" => unhex(p.get("hex").unwrap_or(&Value::Null)).map_or_else(
            || skip("hex"),
            |b| desc_result(desc::p2pk_script(&b)),
        ),
        "p2pk_address" => unhex(p.get("hex").unwrap_or(&Value::Null)).map_or_else(
            || skip("hex"),
            |b| Ok(json!(desc::p2pk_address(&b))),
        ),
        "b58_encode" => unhex(p.get("hex").unwrap_or(&Value::Null))
            .map_or_else(|| skip("hex"), |b| Ok(json!(addr::b58_encode(&b)))),
        "b58_decode" => text(p, "text").map_or_else(
            || skip("text"),
            |t| {
                Ok(match addr::b58_decode(t) {
                    Ok(b) => json!({"hex": hexs(&b)}),
                    Err(e) => json!({"error": {
                        "type": e.python_class(), "message": e.value_error_message().unwrap_or_default()
                    }}),
                })
            },
        ),
        "decode_base58_address" => text(p, "text").map_or_else(
            || skip("text"),
            |t| {
                Ok(match addr::decode_base58_address(t) {
                    Some((v, pl)) => json!({"version": hexs(&[v]), "payload": hexs(&pl)}),
                    None => json!({"version": Value::Null, "payload": Value::Null}),
                })
            },
        ),
        "bech32_decode_raw" => text(p, "text").map_or_else(
            || skip("text"),
            |t| {
                Ok(match addr::bech32_decode(t) {
                    Some((h, d)) => json!({"hrp": h, "data": hexs(&d)}),
                    None => json!({"hrp": Value::Null, "data": Value::Null}),
                })
            },
        ),
        "bech32_encode_raw" | "hash160_to_bech32" if text(p, "hrp").is_some_and(|h| h.chars().any(|c| !(33..=126).contains(&u32::from(c)))) => {
            // documented out-of-domain input (COMPATIBILITY.md section 21 (c)): Python encodes any code point, Rust refuses
            skip("hrp outside printable ASCII")
        }
        "bech32_encode_raw" => match (text(p, "hrp"), bytes_of(p, "data")) {
            (Some(h), Some(d)) => Ok(match addr::bech32_encode(h, &d) {
                Ok(t) => json!({"text": t}),
                Err(_) => json!({"error": true}),
            }),
            _ => skip("hrp or data"),
        },
        "convert_bits" => {
            let (Some(d), Some(f), Some(t), Some(pad)) = (
                bytes_of(p, "data"),
                u32_of(p, "frombits"),
                u32_of(p, "tobits"),
                p.get("pad").and_then(Value::as_bool),
            ) else {
                return skip("convert_bits arguments");
            };
            match (f, t, pad) {
                (8, 5, true) => Ok(json!({"data": addr::convert_8_to_5_pad(&d)})),
                (5, 8, false) => Ok(json!({"data": addr::convert_5_to_8_no_pad(&d)})),
                _ => skip("convert_bits: only the two uses of the reference"),
            }
        }
        "hash160_to_bech32" => match (
            unhex(p.get("hex").unwrap_or(&Value::Null)),
            text(p, "hrp"),
            u32_of(p, "witver").and_then(|w| u8::try_from(w).ok()),
        ) {
            (Some(h), Some(hrp), Some(w)) => Ok(match addr::hash160_to_bech32(&h, hrp, w) {
                Ok(t) => json!({"text": t}),
                Err(_) => json!({"error": true}),
            }),
            _ => skip("hex, hrp or witver"),
        },
        "extract_hash160_from_script" => unhex(p.get("hex").unwrap_or(&Value::Null)).map_or_else(
            || skip("hex"),
            |s| {
                Ok(addr::extract_hash160_from_script(&s).map_or(Value::Null, |h| json!(hexs(&h))))
            },
        ),
        _ => Err(("UnknownMethod".to_string(), method.to_string())),
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(
                    stdout,
                    "{}",
                    json!({"id": null, "ok": false, "error": {"type": "BadRequest", "message": e.to_string()}})
                );
                let _ = stdout.flush();
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let empty = json!({});
        let params = req.get("params").unwrap_or(&empty);
        let resp = match call(method, params) {
            Ok(v) => match v.get("__skipped") {
                Some(why) => json!({"id": id, "ok": true, "skipped": why}),
                None => json!({"id": id, "ok": true, "result": v}),
            },
            Err((ty, msg)) => json!({"id": id, "ok": false, "error": {"type": ty, "message": msg}}),
        };
        let _ = writeln!(stdout, "{resp}");
        let _ = stdout.flush();
    }
}
