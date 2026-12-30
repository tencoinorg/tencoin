// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
use super::queries::arg_at;
use super::NodeState;
use crate::consensus::address::{validate_address, Network, Validation};
use crate::consensus::hash::hash160;
use crate::consensus::script::parse_push_operations;
use crate::consensus::spend::Spent;
use crate::consensus::validation::Coin;
use crate::rpc::build::{hex_of, jbool, jhex, jint, jstr, ju64, obj};
use crate::rpc::dispatch::DEFAULT_GAP_LIMIT;
use crate::rpc::json::{dumps, loads, JsonValue};
use crate::rpc::textfmt::is_truthy;
use crate::wallet::history::{HistoryBlock, HistoryChain, HistoryMempool};
use crate::wallet::hd::{hd_purpose_for_type, normalize_hd_address_type, pubkey_to_address_for_type, ExtendedPublicKey};
use crate::wallet::hd_db::prev_out_from_coin;
use crate::wallet::locks::PrevOut;
use crate::wallet::rawsign;
use crate::consensus::params::COINBASE_MATURITY;
use crate::wallet::restore::MAX_GAP_LIMIT;
use std::collections::{HashMap, HashSet};

type Args<'a> = &'a [(Option<&'static str>, JsonValue)];

fn error_dict(message: &str) -> JsonValue {
    obj(vec![("error", jstr(message))])
}

fn failure_dict(message: &str) -> JsonValue {
    obj(vec![("success", jbool(false)), ("error", jstr(message))])
}

fn text_of(v: &JsonValue) -> String {
    match v {
        JsonValue::Str(s) => s.iter().filter_map(|c| char::from_u32(*c)).collect(),
        _ => String::new(),
    }
}

fn dict_get<'a>(d: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    match d {
        JsonValue::Dict(items) => items.iter().find(|(k, _)| k.iter().filter_map(|c| char::from_u32(*c)).collect::<String>() == key).map(|(_, v)| v),
        _ => None,
    }
}

fn pubkey_shape(b: &[u8]) -> bool {
    (b.len() == 33 && matches!(b.first(), Some(0x02 | 0x03))) || (b.len() == 65 && b.first() == Some(&0x04))
}

impl NodeState {
    /// `(tip height, timestamp of the tip block)`.
    fn chain_reference(&self) -> (i64, i64) {
        let height = self.height();
        let time = self.rows.last().map_or(0, |r| i64::from(r.timestamp));
        (height, time)
    }

    /// `sign_raw_transaction(hex_string, signers)`: signs with EXPLICIT keys, never broadcasts.
    pub(super) fn sign_raw_transaction(&mut self, args: Args<'_>) -> JsonValue {
        let hex = text_of(arg_at(args, 0));
        let signers_json = arg_at(args, 1);
        let signers: serde_json::Value = match dumps(signers_json, None).ok().and_then(|t| serde_json::from_str(&t).ok()) {
            Some(v) => v,
            None => serde_json::Value::Null,
        };
        let net = Network::MAINNET;
        let result = (|| -> Result<serde_json::Value, rawsign::SignerError> {
            let items = rawsign::parse_signers(&signers)?;
            let plan = rawsign::plan_from_keys(&items, &net)?;
            let lookup = |txid_bytes: &[u8; 32], vout: u32| -> (Option<PrevOut>, bool) {
                if let Some(coin) = self.node.chainstate().get(&(*txid_bytes, vout)) {
                    return (Some(prev_out_from_coin(*txid_bytes, vout, coin)), false);
                }
                if let Some(parent) = self.pool.get_transaction(txid_bytes) {
                    if let Some(out) = parent.vout.get(usize::try_from(vout).unwrap_or(usize::MAX)) {
                        let coin = Coin {
                            spent: Spent { script_pubkey: out.script_pubkey.clone(), value: out.value, condition: out.condition.clone() },
                            height: 0,
                            is_coinbase: false,
                        };
                        let mut prev = prev_out_from_coin(*txid_bytes, vout, &coin);
                        prev.height = None;
                        return (Some(prev), true);
                    }
                }
                (None, false)
            };
            rawsign::sign_raw(&hex, &plan, &lookup, self.chain_reference())
        })();
        match result {
            Ok(v) => serde_json::to_string(&v).ok().and_then(|t| loads(&t).ok()).unwrap_or_else(|| error_dict("signrawtransaction failed: unreadable result")),
            Err(e) => error_dict(&e.0),
        }
    }

    /// `get_public_key(address)`: the public key REVEALED on chain for a P2PKH / P2WPKH address, verified by hash160.
    pub(super) fn get_public_key(&self, args: Args<'_>) -> JsonValue {
        let address_v = arg_at(args, 0);
        if !is_truthy(address_v) {
            return failure_dict("Missing address");
        }
        let address = text_of(address_v);
        let net = Network::MAINNET;
        let info = match validate_address(&address, &net) {
            Validation::Valid(i) => Some(i),
            _ => None,
        };
        // P2PK: the output IS the public key
        if let Ok(checked) = super::super::dispatch::validate_address_value(address_v) {
            if dict_get(&checked, "type").map(text_of).as_deref() == Some("p2pk") {
                if dict_get(&checked, "isvalid") != Some(&JsonValue::Bool(true)) {
                    let msg = dict_get(&checked, "error").map(text_of).unwrap_or_else(|| format!("Invalid address: {address}"));
                    return failure_dict(&msg);
                }
                let compressed = dict_get(&checked, "iscompressed") == Some(&JsonValue::Bool(true));
                return obj(vec![
                    ("success", jbool(true)),
                    ("address", dict_get(&checked, "address").cloned().unwrap_or_else(|| jstr(&address))),
                    ("public_key", dict_get(&checked, "pubkey").cloned().unwrap_or(JsonValue::Null)),
                    ("format", jstr(if compressed { "compressed" } else { "uncompressed" })),
                    ("source", obj(vec![("location", jstr("address"))])),
                    ("verified", jbool(true)),
                ]);
            }
        }
        let Some(info) = info else {
            return failure_dict(&format!("Invalid or unsupported address: {address}"));
        };
        let kind = info.type_name().to_owned();
        if kind == "p2sh" || kind == "p2wsh" {
            return failure_dict(&format!(
                "{} addresses commit to a script hash, not a public key hash directly -- a revealed public key inside the redeem/witness script cannot be cryptographically tied to this address by hash160 comparison alone. getpublickey currently supports P2PKH and P2WPKH only.",
                kind.to_uppercase()
            ));
        }
        if (kind != "p2pkh" && kind != "p2wpkh") || info.program.len() != 20 {
            return failure_dict(&format!("Invalid or unsupported address: {address}"));
        }
        let want = info.program;
        let mut matches: Vec<(Vec<u8>, String, usize, &'static str, usize)> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        for (height, hash) in self.hashes.iter().enumerate() {
            let Ok(block) = self.read_block(hash) else {
                continue;
            };
            for tx in &block.transactions {
                if tx.is_coinbase() {
                    continue;
                }
                for (index, txin) in tx.vin.iter().enumerate() {
                    let mut cands: Vec<(Vec<u8>, &'static str)> = Vec::new();
                    for item in &txin.witness {
                        if pubkey_shape(item) {
                            cands.push((item.clone(), "witness"));
                        }
                    }
                    if !txin.script_sig.is_empty() {
                        for item in parse_push_operations(&txin.script_sig) {
                            if pubkey_shape(&item) {
                                cands.push((item, "scriptSig"));
                            }
                        }
                    }
                    for (key, source) in cands {
                        if hash160(&key).as_slice() != want.as_slice() {
                            continue;
                        }
                        if seen.insert(key.clone()) {
                            matches.push((key, hex_of(&tx.txid()), index, source, height));
                        }
                    }
                }
            }
        }
        let entry = |m: &(Vec<u8>, String, usize, &'static str, usize)| {
            (
                jhex(&m.0),
                jstr(if m.0.len() == 33 { "compressed" } else { "uncompressed" }),
                obj(vec![("txid", jstr(&m.1)), ("input_index", ju64(m.2 as u64)), ("location", jstr(m.3)), ("height", ju64(m.4 as u64))]),
            )
        };
        match matches.len() {
            0 => failure_dict("No public key found for this address (it has never been used as a spending input)."),
            1 => {
                let (pk, format, source) = entry(&matches[0]);
                obj(vec![
                    ("success", jbool(true)),
                    ("address", jstr(&address)),
                    ("public_key", pk),
                    ("format", format),
                    ("source", source),
                    ("verified", jbool(true)),
                ])
            }
            _ => {
                let list: Vec<JsonValue> = matches
                    .iter()
                    .map(|m| {
                        let (pk, format, source) = entry(m);
                        obj(vec![("public_key", pk), ("format", format), ("source", source)])
                    })
                    .collect();
                obj(vec![
                    ("success", jbool(false)),
                    ("error", jstr("Multiple DIFFERENT public keys were verified against this address. Refusing to guess -- this should be investigated.")),
                    ("conflicting_keys", JsonValue::List(list)),
                ])
            }
        }
    }

    fn active_scripts(&mut self) -> &HashSet<Vec<u8>> {
        let tip = self.height();
        let stale = self.active_cache.as_ref().is_none_or(|(h, _)| *h != tip);
        if stale {
            let mut set: HashSet<Vec<u8>> = HashSet::new();
            for hash in &self.hashes {
                if let Ok(block) = self.read_block(hash) {
                    for tx in &block.transactions {
                        for out in &tx.vout {
                            set.insert(out.script_pubkey.clone());
                        }
                    }
                }
            }
            self.active_cache = Some((tip, set));
        }
        &self.active_cache.as_ref().map(|(_, s)| s).expect("filled above")
    }

    /// The mature balance (Teno) of every script of the UTXO set, counted as `get_balance` counts it: a coin belongs to
    /// its scriptPubKey and, for a refund lock, also to its refund script.
    fn mature_balances(&self) -> HashMap<Vec<u8>, u128> {
        let current = self.height();
        let mut out: HashMap<Vec<u8>, u128> = HashMap::new();
        for (_, coin) in self.node.chainstate().iter() {
            let height = i64::try_from(coin.height).unwrap_or(i64::MAX);
            if coin.is_coinbase && current >= 0 && current - height + 1 < i64::try_from(COINBASE_MATURITY).unwrap_or(100) {
                continue;
            }
            let value = u128::from(coin.spent.value);
            let script = coin.spent.script_pubkey.as_slice();
            *out.entry(script.to_vec()).or_default() += value;
            if let Some(refund) = super::queries::refund_script_of(&coin.spent.condition).filter(|r| *r != script) {
                *out.entry(refund.to_vec()).or_default() += value;
            }
        }
        out
    }

    /// `scan_hd_account(xpub, type, account, gap_limit)`: the watch-only gap-limit scan of an account xpub.
    pub(super) fn scan_hd_account(&mut self, args: Args<'_>) -> JsonValue {
        let xpub_v = arg_at(args, 0);
        let type_v = arg_at(args, 1);
        let account_v = arg_at(args, 2);
        let gap_v = arg_at(args, 3);
        if !is_truthy(xpub_v) {
            return error_dict("Missing xpub");
        }
        if !is_truthy(type_v) {
            return error_dict("Missing 'type' (expected one of: p2pkh, p2sh, p2wpkh)");
        }
        let addr_type = match normalize_hd_address_type(&text_of(type_v)) {
            Ok(t) => t,
            Err(e) => return error_dict(&e.0),
        };
        let int_of = |v: &JsonValue, default: i64| -> Option<i64> {
            match v {
                JsonValue::Null => Some(default),
                JsonValue::Int(i) => i64::try_from(i.clone()).ok(),
                JsonValue::Bool(b) => Some(i64::from(*b)),
                JsonValue::Float(f) => Some(*f as i64),
                JsonValue::Str(_) => text_of(v).trim().parse::<i64>().ok(),
                _ => None,
            }
        };
        let Some(account) = int_of(account_v, 0) else {
            return error_dict("Invalid 'account': must be an integer");
        };
        if account < 0 {
            return error_dict("Invalid 'account': must be >= 0");
        }
        let Some(mut gap_limit) = int_of(gap_v, DEFAULT_GAP_LIMIT) else {
            return error_dict("Invalid 'gap_limit': must be an integer");
        };
        if gap_limit <= 0 {
            return error_dict("Invalid 'gap_limit': must be > 0");
        }
        gap_limit = gap_limit.min(i64::from(MAX_GAP_LIMIT));
        let account_xpub = match ExtendedPublicKey::from_xpub(&text_of(xpub_v)) {
            Ok(k) => k,
            Err(e) => return error_dict(&e.0),
        };
        let Ok(purpose) = hd_purpose_for_type(addr_type) else {
            return error_dict(&format!("Unsupported address type: {addr_type}"));
        };
        let net = Network::MAINNET;
        let coin_type = crate::consensus::params::COIN_TYPE;
        // One pass over the UTXO set for the whole scan. Asking `get_balance` per address walks the whole set every time,
        // which makes a wallet with thousands of addresses take minutes.
        let balances = self.mature_balances();
        let scan_chain = |me: &mut Self, chain_index: u32| -> Result<JsonValue, String> {
            let chain_xpub = account_xpub.ckd_pub(chain_index).map_err(|e| e.0)?;
            let mut index: u32 = 0;
            let mut consecutive_unused = 0_i64;
            let mut last_active: i64 = -1;
            let mut addresses = Vec::new();
            // No ceiling on the number of addresses: the chain ends after `gap_limit` unused ones in a row. (This ends:
            // the blockchain holds a finite number of used scripts.)
            while consecutive_unused < gap_limit {
                let child = chain_xpub.ckd_pub(index).map_err(|e| e.0)?;
                let address = pubkey_to_address_for_type(&child.pubkey, addr_type, &net).map_err(|e| e.0)?;
                let script = match crate::consensus::address::script_for_address(&address, &net) {
                    crate::consensus::address::ScriptLookup::Script(s) => s,
                    _ => Vec::new(),
                };
                let active = !script.is_empty() && me.active_scripts().contains(&script);
                let balance = super::queries::tec(balances.get(&script).copied().unwrap_or(0));
                addresses.push(obj(vec![("index", ju64(u64::from(index))), ("address", jstr(&address)), ("active", jbool(active)), ("balance", balance)]));
                if active {
                    last_active = i64::from(index);
                    consecutive_unused = 0;
                } else {
                    consecutive_unused += 1;
                }
                index += 1;
            }
            Ok(obj(vec![
                ("path", jstr(&format!("m/{purpose}'/{coin_type}'/{account}'/{chain_index}"))),
                ("last_active_index", if last_active >= 0 { jint(last_active) } else { JsonValue::Null }),
                ("next_unused_index", jint(last_active + 1)),
                ("addresses_scanned", ju64(u64::from(index))),
                ("addresses", JsonValue::List(addresses)),
            ]))
        };
        let receive = match scan_chain(self, 0) {
            Ok(v) => v,
            Err(e) => return error_dict(&format!("Derivation failed: {e}")),
        };
        let change = match scan_chain(self, 1) {
            Ok(v) => v,
            Err(e) => return error_dict(&format!("Derivation failed: {e}")),
        };
        obj(vec![("account", jint(account)), ("type", jstr(addr_type)), ("receive", receive), ("change", change)])
    }

    /// `scan_hd_account` for the wallet code that runs in this process (restore, rescan): the answer as a plain JSON value.
    pub fn scan_hd_account_json(&mut self, xpub: &str, addr_type: &str, account: u32, gap_limit: u32) -> serde_json::Value {
        let args = [(None, jstr(xpub)), (None, jstr(addr_type)), (None, jint(i64::from(account))), (None, jint(i64::from(gap_limit)))];
        let answer = self.scan_hd_account(&args);
        dumps(&answer, None).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(serde_json::Value::Null)
    }

    /// Builds the transaction index the history engine looks transactions up in (call before [`Self::history_view`]).
    pub fn prepare_history(&mut self) {
        let _ = self.ensure_tx_index();
    }

    /// The node as the wallet's history engine reads it.
    #[must_use]
    pub fn history_view(&self) -> NodeHistoryView<'_> {
        NodeHistoryView(self)
    }
}

pub struct NodeHistoryView<'a>(&'a NodeState);

impl NodeHistoryView<'_> {
    fn block_at(&self, height: usize) -> Option<HistoryBlock> {
        let hash = self.0.hashes.get(height)?;
        let block = self.0.read_block(hash).ok()?;
        Some(HistoryBlock { hash: hex_of(hash), timestamp: i64::from(self.0.rows.get(height)?.timestamp), transactions: block.transactions })
    }
}

impl HistoryChain for NodeHistoryView<'_> {
    fn get_height(&self) -> i64 {
        self.0.height()
    }
    fn get_block_at_height(&self, height: i64) -> Option<HistoryBlock> {
        self.block_at(usize::try_from(height).ok()?)
    }
    fn get_blocks_from_height(&self, height: i64, count: usize) -> Vec<HistoryBlock> {
        let Ok(start) = usize::try_from(height) else {
            return Vec::new();
        };
        (start..start.saturating_add(count)).map_while(|h| self.block_at(h)).collect()
    }
    fn find_transaction(&self, txid: &str) -> Option<crate::consensus::tx::Transaction> {
        self.0.find_tx(txid)
    }
}

impl HistoryMempool for NodeHistoryView<'_> {
    fn items(&self) -> Vec<(String, crate::consensus::tx::Transaction, Option<i64>)> {
        self.0
            .pool
            .txids_in_order()
            .into_iter()
            .filter_map(|id| self.0.pool.get_transaction(&id).map(|tx| (hex_of(&id), tx.clone(), self.0.pool.added_at(&id))))
            .collect()
    }
    fn get_transaction(&self, txid: &str) -> Option<crate::consensus::tx::Transaction> {
        self.0.pool.get_transaction(&super::hash_of_text(&txid.chars().map(u32::from).collect::<Vec<u32>>())?).cloned()
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;
    use crate::wallet::restore::{scan_and_store, RESTORE_GAP_LIMIT};
    use crate::wallet::tcb::Tcb;

    /// More used addresses than the old ceilings (1000 listed, 10000 per chain): all of them are restored and listed, and the
    /// scan stops by itself `gap_limit` addresses after the last used one.
    #[test]
    fn a_wallet_with_more_than_ten_thousand_used_addresses_is_restored_completely() {
        const USED: u32 = 12_500;
        let dir = std::env::temp_dir().join(format!("tencoin-bigscan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (node, _) = crate::storage::node::StorageNode::open_canonical(&dir.join("node"), crate::storage::blockfile::MAX_BLOCKFILE_SIZE).expect("node");
        let mut st = NodeState::new(node);
        let tcb = Tcb::create(&dir.join("w.tcb")).expect("tcb");
        let seed = [7_u8; 64];
        let net = Network::MAINNET;
        let xpubs = crate::wallet::hd_wallet::ensure_account_xpubs(&tcb, &seed, 0).expect("xpubs");
        let xpub = xpubs.into_iter().find(|(t, _)| t.as_str() == "p2wpkh").expect("p2wpkh").1;
        // mark the first USED receive addresses as seen on the chain, with a hole that is smaller than the gap limit
        let chain_xpub = ExtendedPublicKey::from_xpub(&xpub).expect("xpub").ckd_pub(0).expect("receive chain");
        let mut used = HashSet::new();
        for i in (0..USED).filter(|i| !(500..650).contains(i)) {
            let a = pubkey_to_address_for_type(&chain_xpub.ckd_pub(i).expect("child").pubkey, "p2wpkh", &net).expect("address");
            let crate::consensus::address::ScriptLookup::Script(s) = crate::consensus::address::script_for_address(&a, &net) else { panic!("script") };
            used.insert(s);
        }
        st.active_cache = Some((st.height(), used));
        let shared = std::cell::RefCell::new(st);
        let scan = |x: &str, t: &str, account: u32, gap: u32| shared.borrow_mut().scan_hd_account_json(x, t, account, gap);
        tcb.begin().expect("begin");
        let started = std::time::Instant::now();
        let (per_type, labelled, gap) = scan_and_store(&tcb, &seed, &scan, RESTORE_GAP_LIMIT, None, None, &net).expect("restore");
        tcb.commit().expect("commit");
        eprintln!("restored {labelled} addresses in {:?}", started.elapsed());
        let want = (USED - 150) as usize;
        assert_eq!(per_type.get("p2wpkh"), Some(&(want, 0)));
        assert_eq!((labelled, gap), (want, RESTORE_GAP_LIMIT));
        assert_eq!(tcb.list_requests(-1).expect("requests").len(), want);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
