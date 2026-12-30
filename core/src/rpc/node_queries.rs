// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
use super::{hash_of_text, NodeState};
use crate::consensus::address::{script_for_address, Network, ScriptLookup};
use crate::consensus::expiry::{redeem_open, refund_open};
use crate::consensus::hash::sha256;
use crate::consensus::params::{COINBASE_MATURITY, TENOS_PER_TEC};
use crate::consensus::tx::{parse_tx, Condition, TimeMode, Transaction};
use crate::consensus::validation::{Coin, Outpoint};
use crate::consensus::varint;
use crate::mempool::fee::{
    estimate_fee_from_chain, minimum_feerate_per_kb, FeeChain, FEE_ESTIMATE_BLOCKS,
};
use crate::mempool::pool::Txid;
use crate::mempool::ratio_f64;
use crate::rpc::build::{cps, hex_of, jbool, jhex, jint, jopt_str, jstr, ju64, obj, push};
use crate::rpc::dispatch::{lossy, lower_text, trim_points, validate_address_value, RpcFailure};
use crate::rpc::json::{JsonValue, Utext};
use crate::rpc::valops::{int_of, parse_verbosity, parse_verbosity_what};
use crate::rpc::textfmt::is_truthy;
use crate::rpc::script_decode::extract_address_from_script;
use crate::rpc::tx_format::{tx_to_dict, DecodeContext, MAX_VERBOSITY};
use num_bigint::BigInt;
use num_traits::ToPrimitive;

type Args<'a> = &'a [(Option<&'static str>, JsonValue)];

pub(super) fn arg_at<'a>(args: Args<'a>, i: usize) -> &'a JsonValue {
    args.get(i).map_or(&JsonValue::Null, |(_, v)| v)
}

pub(super) fn from_hex_spaced(text: &[u32]) -> Result<Vec<u8>, String> {
    let digit = |c: u32| -> Option<u8> {
        match c {
            0x30..=0x39 => u8::try_from(c - 0x30).ok(),
            0x41..=0x46 => u8::try_from(c - 0x41 + 10).ok(),
            0x61..=0x66 => u8::try_from(c - 0x61 + 10).ok(),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut i = 0;
    while i < text.len() {
        let c = text.get(i).copied().unwrap_or(0);
        if matches!(c, 0x20 | 0x09 | 0x0a | 0x0d | 0x0b | 0x0c) {
            i += 1;
            continue;
        }
        let bad =
            |at: usize| format!("non-hexadecimal number found in fromhex() arg at position {at}");
        let hi = digit(c).ok_or_else(|| bad(i))?;
        let lo = text
            .get(i + 1)
            .copied()
            .and_then(digit)
            .ok_or_else(|| bad(i + 1))?;
        out.push(hi * 16 + lo);
        i += 2;
    }
    Ok(out)
}

pub(super) fn tec(teno: u128) -> JsonValue {
    JsonValue::Float(ratio_f64(teno, u128::from(TENOS_PER_TEC)))
}

fn attribute_error(v: &JsonValue, attr: &str) -> RpcFailure {
    RpcFailure::other(
        "AttributeError",
        &format!("a value of type {} has no field '{attr}'", v.type_name()),
    )
}

pub(super) struct AddrRow<'a> {
    pub(super) outpoint: Outpoint,
    pub(super) coin: &'a Coin,
    pub(super) mature: bool,
    as_redeem: bool,
    as_refund: bool,
    confirmations: i64,
}

pub(super) fn refund_script_of(c: &Condition) -> Option<&[u8]> {
    match c {
        Condition::HashLockExpiry { refund_script, .. } | Condition::Full { refund_script, .. } => {
            Some(refund_script.as_slice())
        }
        _ => None,
    }
}

fn outpoint_key(o: &Outpoint) -> Vec<u8> {
    let mut k = o.0.to_vec();
    varint::encode_into(&mut k, u64::from(o.1));
    k
}

/// What `estimate_fee_from_chain` reads of the node.
struct ChainView<'a>(&'a NodeState);

impl FeeChain for ChainView<'_> {
    fn height(&self) -> i64 {
        self.0.height()
    }
    fn block_transactions(&self, height: i64) -> Option<Vec<Transaction>> {
        let i = usize::try_from(height).ok()?;
        let hash = self.0.hashes.get(i)?;
        self.0.read_block(hash).ok().map(|b| b.transactions)
    }
    fn find_transaction(&self, txid: &Txid) -> Option<Transaction> {
        let (h, pos) = *self.0.tx_index.as_ref()?.get(txid)?;
        let block = self
            .0
            .read_block(self.0.hashes.get(usize::try_from(h).ok()?)?)
            .ok()?;
        block.transactions.into_iter().nth(pos)
    }
}

fn big(v: impl Into<BigInt>) -> JsonValue {
    JsonValue::Int(v.into())
}

fn per_byte(per_kb: i128) -> JsonValue {
    JsonValue::Float(ratio_f64(u128::try_from(per_kb).unwrap_or(0), 1000))
}

fn mode_name(m: TimeMode) -> &'static str {
    match m {
        TimeMode::Height => "block_height",
        TimeMode::Timestamp => "timestamp",
    }
}

impl NodeState {
    // ------------------------------------------------------------------------------------------ transactions

    fn with_decode_context<R>(
        &mut self,
        unconfirmed: bool,
        f: impl FnOnce(&DecodeContext) -> R,
    ) -> Result<R, RpcFailure> {
        self.ensure_tx_index()?;
        let this: &NodeState = self;
        let find = |id: &str| this.find_tx(id);
        let unspent = |id: &str, n: u32| -> Option<bool> {
            if unconfirmed {
                return Some(true);
            }
            let mut key = [0_u8; 32];
            for (i, slot) in key.iter_mut().enumerate() {
                *slot = u8::from_str_radix(id.get(2 * i..2 * i + 2)?, 16).ok()?;
            }
            Some(this.node.chainstate().get(&(key, n)).is_some())
        };
        let ctx = DecodeContext {
            find_tx: &find,
            is_unspent: Some(&unspent),
            next_height: this.rows.len() as u64,
            tip_time: this.rows.last().map_or(0, |r| u64::from(r.timestamp)),
        };
        Ok(f(&ctx))
    }

    /// `get_transaction(txid, verbosity)` once `verbosity` is a number.
    fn get_transaction_at(
        &mut self,
        txid: &JsonValue,
        verbosity: i64,
    ) -> Result<JsonValue, RpcFailure> {
        let verbosity = parse_verbosity(&jint(verbosity), 1, MAX_VERBOSITY)?;
        // `txid = (txid or "").strip().lower()`
        let text: Utext = if is_truthy(txid) {
            match txid {
                JsonValue::Str(s) => lower_text(trim_points(s)),
                other => return Err(attribute_error(other, "strip")),
            }
        } else {
            Vec::new()
        };
        if text.is_empty() {
            return Err(RpcFailure::value("Missing txid"));
        }
        self.ensure_tx_index()?;
        let found = hash_of_text(&text)
            .and_then(|k| self.tx_index.as_ref().and_then(|m| m.get(&k).copied()));
        let Some((h, pos)) = found else {
            let Some(tx) = self.pool_tx_of_text(&text) else {
                return Err(RpcFailure::value("Transaction not found"));
            };
            if verbosity == 0 {
                return Ok(jhex(&tx.serialize()));
            }
            let mut result = self.with_decode_context(true, |ctx| {
                tx_to_dict(&tx, true, verbosity, Some(ctx), verbosity >= 3)
            })?;
            push(&mut result, "confirmations", ju64(0));
            let added = hash_of_text(&text)
                .and_then(|k| self.pool.added_at(&k))
                .unwrap_or(0);
            push(&mut result, "time", JsonValue::Int(BigInt::from(added)));
            return Ok(result);
        };
        let hash = *self
            .hashes
            .get(usize::try_from(h).unwrap_or(usize::MAX))
            .ok_or_else(|| RpcFailure::value("Transaction not found"))?;
        let block = self.read_block(&hash)?;
        let tx = block
            .transactions
            .get(pos)
            .ok_or_else(|| RpcFailure::value("Transaction not found"))?;
        if verbosity == 0 {
            return Ok(jhex(&tx.serialize()));
        }
        let mut result = self.with_decode_context(false, |ctx| {
            tx_to_dict(tx, true, verbosity, Some(ctx), verbosity >= 3)
        })?;
        push(&mut result, "blockhash", jstr(&hex_of(&block.hash())));
        push(&mut result, "blockheight", ju64(h));
        push(
            &mut result,
            "confirmations",
            jint(self.height() - i64::try_from(h).unwrap_or(i64::MAX) + 1),
        );
        push(&mut result, "time", ju64(u64::from(block.header.timestamp)));
        push(
            &mut result,
            "blocktime",
            ju64(u64::from(block.header.timestamp)),
        );
        Ok(result)
    }

    pub(super) fn get_transaction(&mut self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let verbosity = parse_verbosity(arg_at(args, 1), 1, MAX_VERBOSITY)?;
        self.get_transaction_at(arg_at(args, 0), verbosity)
    }

    pub(super) fn get_raw_transaction(&mut self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let verbosity = parse_verbosity_what(arg_at(args, 1), 0, MAX_VERBOSITY, "verbose")?;
        self.get_transaction_at(arg_at(args, 0), verbosity)
    }

    pub(super) fn decode_raw_transaction(
        &mut self,
        args: Args<'_>,
    ) -> Result<JsonValue, RpcFailure> {
        let verbosity = parse_verbosity(arg_at(args, 1), 1, MAX_VERBOSITY)?;
        if verbosity >= 3 {
            return Err(RpcFailure::value(
                "decoderawtransaction supports verbosity 1 and 2 only (3 needs the chain; use gettransaction or getrawtransaction for a transaction that is on it)",
            ));
        }
        let failed = |why: &str| RpcFailure::value(&format!("Failed to decode transaction: {why}"));
        let hex_arg = arg_at(args, 0);
        let text: Utext = if is_truthy(hex_arg) {
            match hex_arg {
                JsonValue::Str(s) => trim_points(s).to_vec(),
                other => {
                    return Err(failed(&format!(
                        "expected a string, got {}",
                        other.type_name()
                    )))
                }
            }
        } else {
            Vec::new()
        };
        let bytes = from_hex_spaced(&text).map_err(|m| failed(&m))?;
        let (tx, _end): (Transaction, usize) =
            parse_tx(&bytes, 0).map_err(|e| failed(&e.message()))?;
        self.with_decode_context(false, |ctx| {
            tx_to_dict(&tx, false, verbosity.max(1), Some(ctx), false)
        })
    }

    // ------------------------------------------------------------------------------------------ the UTXO set

    /// `get_unspent_by_address` for an address value: `Err` for what `validate_address` raises.
    pub(super) fn address_rows(&self, address: &JsonValue) -> Result<Vec<AddrRow<'_>>, RpcFailure> {
        let checked = validate_address_value(address)?;
        let valid = matches!(&checked, JsonValue::Dict(d)
            if d.iter().any(|(k, v)| *k == cps("isvalid") && *v == JsonValue::Bool(true)));
        let JsonValue::Str(text) = address else {
            return Ok(Vec::new());
        };
        if !valid {
            return Ok(Vec::new());
        }
        let ScriptLookup::Script(script) = script_for_address(&lossy(text), &Network::MAINNET)
        else {
            return Ok(Vec::new());
        };
        if script.is_empty() {
            return Ok(Vec::new());
        }
        let mut by_script: Vec<(Vec<u8>, Outpoint, &Coin)> = Vec::new();
        let mut by_refund: Vec<(Vec<u8>, Outpoint, &Coin)> = Vec::new();
        for (op, coin) in self.node.chainstate().iter() {
            if coin.spent.script_pubkey == script {
                by_script.push((outpoint_key(op), *op, coin));
            } else if refund_script_of(&coin.spent.condition) == Some(script.as_slice()) {
                by_refund.push((outpoint_key(op), *op, coin));
            }
        }
        by_script.sort_by(|a, b| a.0.cmp(&b.0));
        by_refund.sort_by(|a, b| a.0.cmp(&b.0));
        let current = self.height();
        Ok(by_script
            .into_iter()
            .chain(by_refund)
            .map(|(_, op, coin)| {
                let as_redeem = coin.spent.script_pubkey == script;
                let as_refund = refund_script_of(&coin.spent.condition) == Some(script.as_slice());
                let height = i64::try_from(coin.height).unwrap_or(i64::MAX);
                let mature = !(coin.is_coinbase
                    && current >= 0
                    && current - height + 1 < i64::try_from(COINBASE_MATURITY).unwrap_or(100));
                AddrRow {
                    outpoint: op,
                    coin,
                    mature,
                    as_redeem,
                    as_refund,
                    confirmations: current - height + 1,
                }
            })
            .collect())
    }

    fn conditional_fields(
        &self,
        row: &AddrRow<'_>,
    ) -> Option<(Vec<(&'static str, JsonValue)>, bool)> {
        let next_height = self.rows.len() as u64;
        let tip_time = self.rows.last().map_or(0, |r| u64::from(r.timestamp));
        let spk = &row.coin.spent.script_pubkey;
        let redeem_address = jopt_str(extract_address_from_script(spk));
        let refund_address = |rs: &[u8]| {
            jopt_str(if rs.is_empty() {
                None
            } else {
                extract_address_from_script(rs)
            })
        };
        let secret = |h: &[u8; 32]| jstr(&hex_of(h));
        let both = row.as_redeem && row.as_refund;
        match &row.coin.spent.condition {
            Condition::HashLockExpiry {
                secret_hash,
                time_mode,
                expiry_time,
                refund_script,
            } => {
                let current = if *time_mode == TimeMode::Height {
                    next_height
                } else {
                    tip_time
                };
                let redeem = redeem_open(current, *expiry_time);
                let active = if redeem { "redeem" } else { "refund" };
                let requires = if both { redeem } else { row.as_redeem };
                let matches = (row.as_refund && !redeem) || (row.as_redeem && redeem);
                Some((
                    vec![
                        ("lock_type", jstr("hashlock_expiry_refund")),
                        ("secret_hash", secret(secret_hash)),
                        ("expiry_mode", jstr(mode_name(*time_mode))),
                        ("expiry_time", ju64(*expiry_time)),
                        ("redeem_address", redeem_address),
                        ("refund_address", refund_address(refund_script)),
                        ("active_path", jstr(active)),
                        ("requires_preimage", jbool(requires)),
                    ],
                    matches,
                ))
            }
            Condition::Full {
                time_mode,
                lock_time,
                secret_hash,
                expiry_time,
                refund_script,
            } => {
                let current = if *time_mode == TimeMode::Height {
                    next_height
                } else {
                    tip_time
                };
                let active = if refund_open(current, *expiry_time) {
                    "refund"
                } else if current < *lock_time {
                    "locked"
                } else {
                    "redeem"
                };
                let requires = if both {
                    active == "redeem"
                } else {
                    row.as_redeem
                };
                let matches =
                    (row.as_refund && active == "refund") || (row.as_redeem && active == "redeem");
                Some((
                    vec![
                        ("lock_type", jstr("timelock_hashlock_expiry_refund")),
                        ("secret_hash", secret(secret_hash)),
                        ("lock_mode", jstr(mode_name(*time_mode))),
                        ("lock_time", ju64(*lock_time)),
                        ("expiry_mode", jstr(mode_name(*time_mode))),
                        ("expiry_time", ju64(*expiry_time)),
                        ("redeem_address", redeem_address),
                        ("refund_address", refund_address(refund_script)),
                        ("active_path", jstr(active)),
                        ("requires_preimage", jbool(requires)),
                    ],
                    matches,
                ))
            }
            _ => None,
        }
    }

    fn balance_teno(&self, address: &JsonValue) -> Result<u128, RpcFailure> {
        Ok(self
            .address_rows(address)?
            .iter()
            .filter(|r| r.mature)
            .map(|r| u128::from(r.coin.spent.value))
            .sum())
    }

    pub(super) fn get_balance(&self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let address = arg_at(args, 0);
        if !is_truthy(address) {
            return Ok(JsonValue::Float(0.0));
        }
        Ok(tec(self.balance_teno(address)?))
    }

    pub(super) fn get_received_by_address(&self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        Ok(tec(self.balance_teno(arg_at(args, 0))?))
    }

    pub(super) fn get_address_info(&self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let address = arg_at(args, 0);
        let mut result = validate_address_value(address)?;
        let valid = matches!(&result, JsonValue::Dict(d)
            if d.iter().any(|(k, v)| *k == cps("isvalid") && *v == JsonValue::Bool(true)));
        if valid {
            let rows = self.address_rows(address)?;
            let balance: u128 = rows
                .iter()
                .filter(|r| r.mature)
                .map(|r| u128::from(r.coin.spent.value))
                .sum();
            push(&mut result, "balance", tec(balance));
            push(&mut result, "received", tec(balance));
            push(&mut result, "tx_count", ju64(rows.len() as u64));
        }
        Ok(result)
    }

    pub(super) fn list_unspent(&self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let addresses = arg_at(args, 2);
        let mut out: Vec<JsonValue> = Vec::new();
        if !is_truthy(addresses) {
            return Ok(JsonValue::List(out));
        }
        // `for address in addresses`
        let items: Vec<JsonValue> = match addresses {
            JsonValue::List(v) => v.clone(),
            JsonValue::Dict(d) => d.iter().map(|(k, _)| JsonValue::Str(k.clone())).collect(),
            JsonValue::Str(s) => s.iter().map(|c| JsonValue::Str(vec![*c])).collect(),
            other => {
                return Err(RpcFailure::other(
                    "TypeError",
                    &format!("expected a list, got {}", other.type_name()),
                ))
            }
        };
        for address in &items {
            for row in self.address_rows(address)? {
                if !row.mature {
                    continue;
                }
                let extra = self.conditional_fields(&row);
                let spendable = row.mature && extra.as_ref().is_none_or(|(_, m)| *m);
                let mut entry = obj(vec![
                    ("txid", jstr(&hex_of(&row.outpoint.0))),
                    ("vout", ju64(u64::from(row.outpoint.1))),
                    ("address", address.clone()),
                    ("scriptPubKey", jhex(&row.coin.spent.script_pubkey)),
                    ("amount", tec(u128::from(row.coin.spent.value))),
                    ("confirmations", jint(row.confirmations)),
                    ("spendable", jbool(spendable)),
                    ("solvable", jbool(true)),
                    ("safe", jbool(true)),
                ]);
                if let Some((fields, _)) = extra {
                    for (k, v) in fields {
                        push(&mut entry, k, v);
                    }
                    let role = if row.as_redeem && row.as_refund {
                        "redeem+refund"
                    } else if row.as_refund {
                        "refund"
                    } else {
                        "redeem"
                    };
                    push(&mut entry, "owner_role", jstr(role));
                }
                out.push(entry);
            }
        }
        Ok(JsonValue::List(out))
    }

    /// `estimate_fee(nblocks)`: the fee rate of the latest blocks that carried transactions.
    pub(super) fn estimate_fee(&mut self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let raw = arg_at(args, 0);
        let default =
            matches!(raw, JsonValue::Null) || matches!(raw, JsonValue::Str(t) if t.is_empty());
        let nblocks: i64 = if default {
            FEE_ESTIMATE_BLOCKS
        } else {
            match int_of(raw) {
                Ok(n) => n
                    .to_i64()
                    .unwrap_or(if n.sign() == num_bigint::Sign::Minus {
                        i64::MIN
                    } else {
                        i64::MAX
                    }),
                Err(RpcFailure::Value(_)) => {
                    return Err(RpcFailure::value("nblocks must be an integer"))
                }
                Err(RpcFailure::Other { class, .. }) if class == "TypeError" => {
                    return Err(RpcFailure::value("nblocks must be an integer"))
                }
                Err(e) => return Err(e),
            }
        };
        self.ensure_tx_index()?;
        let est = estimate_fee_from_chain(&ChainView(self), nblocks)
            .map_err(|m| RpcFailure::value(&m))?;
        let (low, normal, high) = est.levels_per_kb();
        Ok(obj(vec![
            ("feerate", per_byte(est.feerate_per_kb)),
            ("feerate_per_kb", big(est.feerate_per_kb)),
            (
                "feerate_tec_per_kb",
                JsonValue::Float(ratio_f64(
                    u128::try_from(est.feerate_per_kb).unwrap_or(0),
                    u128::from(TENOS_PER_TEC),
                )),
            ),
            (
                "levels",
                obj(vec![
                    ("low", per_byte(low)),
                    ("normal", per_byte(normal)),
                    ("high", per_byte(high)),
                ]),
            ),
            ("blocks", jint(est.blocks_used)),
            ("blocks_requested", jint(est.blocks_requested)),
            ("blocks_scanned", jint(est.blocks_scanned)),
            ("txs", ju64(est.txs)),
            ("total_fee", big(est.total_fee)),
            ("total_size", big(est.total_size)),
            ("skipped_txs", ju64(est.skipped_txs)),
            ("minimum_feerate", per_byte(minimum_feerate_per_kb())),
            ("fallback", jbool(est.fallback)),
            ("height", jint(est.height)),
        ]))
    }

    pub(super) fn get_txoutsetinfo(&self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        let hash_type = arg_at(args, 0);
        let ok = match hash_type {
            JsonValue::Null => true,
            JsonValue::Str(s) => s.is_empty() || *s == cps("hash_serialized_3"),
            _ => false,
        };
        if !ok {
            return Err(
                if matches!(hash_type, JsonValue::Str(s) if *s == cps("hash_serialized_2")) {
                    RpcFailure::value("hash_serialized_2 is not supported; use hash_serialized_3")
                } else {
                    RpcFailure::value("Only hash_serialized_3 is allowed")
                },
            );
        }
        let height = u64::try_from(self.height()).unwrap_or(0);
        let state = self.node.chainstate();
        let count = state.len() as u64;
        let total: u128 = state.iter().map(|(_, c)| u128::from(c.spent.value)).sum();
        let mut pre = Vec::new();
        pre.extend_from_slice(b"hash_serialized_3");
        pre.extend_from_slice(&height.to_le_bytes());
        pre.extend_from_slice(&count.to_le_bytes());
        pre.extend_from_slice(&total.to_le_bytes());
        let best = self.hashes.last();
        if let Some(h) = best {
            pre.extend(h.iter().rev());
        }
        let hash_serialized = hex_of(&sha256(&sha256(&pre)));
        Ok(obj(vec![
            ("height", ju64(height)),
            (
                "bestblock",
                best.map_or(JsonValue::Null, |h| jstr(&hex_of(h))),
            ),
            ("txouts", ju64(count)),
            ("bogosize", ju64(count * 50)),
            ("hash_serialized_3", jstr(&hash_serialized)),
            ("disk_size", ju64(self.env.utxo_disk_size)),
            ("total_amount", tec(total)),
        ]))
    }
}
