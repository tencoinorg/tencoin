// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Received messages are never decrypted automatically.
//!
//! * [`list_accounts`]: which wallet addresses act as Inbox accounts;
//! * [`scan_inbox`]: finds received messages in the transactions of the coins the wallet received (fetched with the node's
//!   `gettransaction`); the sender is the address that input 0 spends from, backed by a signature;
//! * [`resolve_public_key`]: the recipient's key (chat, wallet itself, or the node's `getpublickey`);
//! * [`prepare_message`] / [`submit_message`]: encrypt, choose coins, sign, then mempool + broadcast + the `.tcm` record;
//! * [`decrypt_message`]: decrypt one stored message when the user asks.
//!
//! The node's answers (`gettransaction`, `getpublickey`) are passed in as closures over [`JsonValue`], the mempool and the P2P
//! node as the traits [`MempoolView`] and [`Broadcaster`], so everything here is testable without a running node.

use super::hd_db::{wallet_utxos, UtxoSource, WalletUtxo};
use super::hd_wallet::{KeyError, KeyRing, CHAIN_EXTERNAL, CHAIN_IMPORTED};
use super::locks::PrevOut;
use super::payload::{get, jstr, rust_str, truthy};
use super::textutil::{bytes_fromhex, strip};
use super::send::{CoinSelection, SendFailure};
use super::tcb::{AddressRow, DbError, Tcb};
use super::tcm::{field, Row, Tcm, PENDING_TIMEOUT_SECONDS};
use super::tmsg_crypto::{compress_pubkey, decrypt_payload, is_valid_payload, message_size, public_key_for_private, TmsgError};
use super::tmsg_send::{build_and_sign_tmsg_transaction, check_message_address, plan_tmsg_transaction, TmsgPlan, MESSAGE_ADDRESS_TYPES};
use crate::consensus::address::{validate_address, Network, Validation};
use crate::consensus::hash::hash160;
use crate::consensus::ecdsa::decompress_pubkey;
use crate::consensus::params::{TMSG_FEE_RATE, TMSG_MAX_MESSAGE_BYTES, TMSG_MIN_AMOUNT, TMSG_PAYLOAD_OVERHEAD};
use crate::consensus::script::parse_push_operations;
use crate::consensus::tmsg::is_tmsg_tx;
use crate::consensus::tx::Transaction;
use crate::rpc::json::JsonValue;
use crate::rpc::script_decode::extract_address_from_script;
use rusqlite::types::Value;
use std::collections::BTreeSet;

/// Contact name of a message whose sender could not be resolved.
pub const UNKNOWN_PEER: &str = "unknown";
/// Transactions looked at per scan pass (the rest wait for the next one).
pub const MAX_NEW_TX_PER_SCAN: usize = 40;
/// Receiving addresses + imported-key addresses.
pub const INBOX_CHAINS: [i64; 2] = [CHAIN_EXTERNAL, CHAIN_IMPORTED];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxError {
    pub class: String,
    pub message: String,
}

impl InboxError {
    fn of(class: &str, message: impl Into<String>) -> Self {
        Self { class: class.to_owned(), message: message.into() }
    }
}

impl From<SendFailure> for InboxError {
    fn from(e: SendFailure) -> Self {
        Self { class: e.class, message: e.message }
    }
}
impl From<DbError> for InboxError {
    fn from(e: DbError) -> Self {
        Self { class: e.class, message: e.message }
    }
}
impl From<rusqlite::Error> for InboxError {
    fn from(e: rusqlite::Error) -> Self {
        Self::from(DbError::from(e))
    }
}
/// A failure of `wallet_utxos` (a database error of the wallet file, as text).
impl From<String> for InboxError {
    fn from(e: String) -> Self {
        Self::of("DatabaseError", e)
    }
}
impl From<TmsgError> for InboxError {
    fn from(e: TmsgError) -> Self {
        Self::of("TmsgError", e.0)
    }
}
impl From<KeyError> for InboxError {
    fn from(e: KeyError) -> Self {
        let class = if e.0.starts_with('\'') { "KeyError" } else { "ValueError" };
        Self::of(class, e.0)
    }
}

/// `GetTx`: `txid -> gettransaction result`, `None` if not found.
pub type GetTx<'a> = &'a dyn Fn(&str) -> Option<JsonValue>;

fn s_of(v: Option<&JsonValue>) -> Option<String> {
    match v? {
        JsonValue::Str(s) => Some(rust_str(s)),
        _ => None,
    }
}

fn list_of(v: Option<&JsonValue>) -> &[JsonValue] {
    match v {
        Some(JsonValue::List(l)) => l,
        _ => &[],
    }
}

fn int_of(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Int(i) => i64::try_from(i).ok(),
        JsonValue::Bool(b) => Some(i64::from(*b)),
        #[allow(clippy::cast_possible_truncation)]
        JsonValue::Float(f) if f.is_finite() => Some(f.trunc() as i64),
        _ => None,
    }
}

// ------------------------------------------------------------------------------------------------------------ accounts

/// `list_accounts(tcb_conn, labelled_only)`: receiving (chain 0) P2PKH and P2WPKH addresses plus the addresses of imported private keys
/// (chain 2), P2PKH first, each in index order. By default only labelled ones (imported-key addresses are always listed).
///
/// # Errors
/// The database error.
pub fn list_accounts(conn: &Tcb, labelled_only: bool) -> Result<Vec<AddressRow>, InboxError> {
    let mut rows = Vec::new();
    for addr_type in MESSAGE_ADDRESS_TYPES {
        for chain in INBOX_CHAINS {
            for row in conn.list_addresses(Some(addr_type), Some(chain))? {
                if labelled_only && chain != CHAIN_IMPORTED && strip(&row.label).is_empty() {
                    continue;
                }
                rows.push(row);
            }
        }
    }
    Ok(rows)
}

/// `mempool_tmsg_txids`: txids (display hex) of the mempool's TMSG transactions.
#[must_use]
pub fn mempool_tmsg_txids(transactions: &[(String, Transaction)]) -> Vec<String> {
    transactions.iter().filter(|(_, tx)| is_tmsg_tx(tx)).map(|(id, _)| id.clone()).collect()
}

// ----------------------------------------------------------------------------------------------------------- who sent it

/// `{address, type, ok, pubkey}` of a sender: `ok` says an encrypted reply is possible (P2PKH / P2WPKH only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub address: String,
    pub addr_type: String,
    pub ok: bool,
    pub pubkey: String,
}

/// `peer_from_script(script)`: the address of a scriptPubKey and whether it can receive an encrypted reply.
#[must_use]
pub fn peer_from_script(script: &[u8]) -> Option<Peer> {
    let address = extract_address_from_script(script)?;
    let addr_type = match validate_address(&address, &Network::MAINNET) {
        Validation::Valid(info) => info.type_name().to_owned(),
        _ => "unknown".to_owned(),
    };
    let ok = MESSAGE_ADDRESS_TYPES.contains(&addr_type.as_str());
    Some(Peer { address, addr_type, ok, pubkey: String::new() })
}

#[must_use]
pub fn hash160_of_address(address: &str) -> Option<Vec<u8>> {
    match validate_address(address, &Network::MAINNET) {
        Validation::Valid(info) if MESSAGE_ADDRESS_TYPES.contains(&info.type_name()) && !info.program.is_empty() => Some(info.program),
        _ => None,
    }
}

fn pubkey_shape(b: &[u8]) -> bool {
    (b.len() == 33 && matches!(b.first(), Some(0x02 | 0x03))) || (b.len() == 65 && b.first() == Some(&0x04))
}

fn from_hex(text: &str) -> Result<Vec<u8>, InboxError> {
    bytes_fromhex(text).map_err(|m| InboxError::of("ValueError", m))
}

/// `verified_pubkey_from_input(vin, address)`: the compressed public key (hex) that input `vin` reveals for `address`, only if
/// hash160(key) really is the address; `""` if there is none.
///
/// # Errors
pub fn verified_pubkey_from_input(vin: &JsonValue, address: &str) -> Result<String, InboxError> {
    let Some(want) = hash160_of_address(address) else {
        return Ok(String::new());
    };
    let mut witness: Vec<Vec<u8>> = Vec::new();
    for w in list_of(get(vin, "txinwitness")) {
        witness.push(from_hex(&s_of(Some(w)).unwrap_or_default())?);
    }
    let script_sig = match get(vin, "scriptSig") {
        Some(v) if truthy(v) => from_hex(&s_of(Some(v)).unwrap_or_default())?,
        _ => Vec::new(),
    };
    let mut candidates: Vec<Vec<u8>> = witness.into_iter().filter(|i| pubkey_shape(i)).collect();
    if !script_sig.is_empty() {
        candidates.extend(parse_push_operations(&script_sig).into_iter().filter(|i| pubkey_shape(i)));
    }
    for c in candidates {
        if hash160(&c).as_slice() == want.as_slice() {
            if let Ok(k) = compress_pubkey(&c) {
                return Ok(super::payload::to_hex(&k));
            }
        }
    }
    Ok(String::new())
}

/// `resolve_sender(info, get_tx)`: whoever signed input 0 of the transaction, or `None` if unknown.
///
/// # Errors
pub fn resolve_sender(info: &JsonValue, get_tx: GetTx<'_>) -> Result<Option<Peer>, InboxError> {
    let vin = list_of(get(info, "vin"));
    let Some(first) = vin.first() else {
        return Ok(None);
    };
    if get(first, "coinbase").is_some_and(truthy) {
        return Ok(None);
    }
    let txid = s_of(get(first, "txid")).ok_or_else(|| InboxError::of("KeyError", "'txid'"))?;
    let Some(prev) = get_tx(&txid).filter(truthy) else {
        return Ok(None);
    };
    let vout_ref = get(first, "vout").ok_or_else(|| InboxError::of("KeyError", "'vout'"))?;
    let Some(n) = int_of(vout_ref) else {
        return Ok(None);
    };
    let outs = list_of(get(&prev, "vout"));
    let idx = if n < 0 { i64::try_from(outs.len()).unwrap_or(0) + n } else { n };
    let Some(out) = usize::try_from(idx).ok().and_then(|i| outs.get(i)) else {
        return Ok(None);
    };
    let Some(spk_hex) = s_of(get(out, "scriptPubKey")) else {
        return Ok(None);
    };
    let Ok(script) = bytes_fromhex(&spk_hex) else {
        return Ok(None);
    };
    let Some(mut peer) = peer_from_script(&script) else {
        return Ok(None);
    };
    peer.pubkey = if peer.ok { verified_pubkey_from_input(first, &peer.address)? } else { String::new() };
    Ok(Some(peer))
}

// ------------------------------------------------------------------------------------------------------------ scanning

/// A message stored by [`scan_inbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewMessage {
    pub chat_id: i64,
    pub message_id: i64,
    pub account: String,
    pub peer: String,
    pub new_chat: bool,
}

/// `ScanResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResult {
    pub new_messages: Vec<NewMessage>,
    pub looked_at: usize,
    pub updated: usize,
}

fn tmsg_payload(info: &JsonValue) -> Option<Vec<u8>> {
    for out in list_of(get(info, "vout")) {
        if let Some(tm) = get(out, "tmsg").filter(|v| truthy(v)) {
            if let Some(p) = get(tm, "payload").filter(|v| truthy(v)) {
                return bytes_fromhex(&s_of(Some(p)).unwrap_or_default()).ok();
            }
        }
    }
    None
}

fn row_int(row: &Row, key: &str) -> i64 {
    match field(row, key) {
        Value::Integer(i) => *i,
        _ => 0,
    }
}

fn row_text(row: &Row, key: &str) -> String {
    match field(row, key) {
        Value::Text(t) => t.clone(),
        _ => String::new(),
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// `scan_inbox(...)`: store every TMSG message found in the transactions of the coins the Inbox addresses received (plus the given
/// unconfirmed txids) that have not been looked at yet. Every transaction is examined once (`seen_txids`).
///
/// # Errors
/// [`InboxError`].
pub fn scan_inbox(conn: &Tcb, tcm: &Tcm, utxo_set: &dyn UtxoSource, get_tx: GetTx<'_>, extra_txids: &[String], limit: usize) -> Result<ScanResult, InboxError> {
    let mut result = ScanResult::default();
    let mut accounts: Vec<(String, AddressRow)> = Vec::new();
    for r in list_accounts(conn, false)? {
        if let Some(slot) = accounts.iter_mut().find(|(k, _)| *k == r.script_pubkey) {
            slot.1 = r;
        } else {
            accounts.push((r.script_pubkey.clone(), r));
        }
    }
    if accounts.is_empty() {
        return Ok(result);
    }
    let seen = tcm.seen_txids()?;
    let mut txids: Vec<String> = Vec::new();
    let scripts: std::collections::HashSet<Vec<u8>> = accounts.iter().map(|(s, _)| from_hex(s)).collect::<Result<_, _>>()?;
    for (prev, _mature) in utxo_set.unspent_by_scripts(&scripts) {
        let id = prev.txid_hex();
        if !seen.contains(&id) && !txids.contains(&id) {
            txids.push(id);
        }
    }
    for id in extra_txids {
        if !seen.contains(id) && !txids.contains(id) {
            txids.push(id.clone());
        }
    }
    for txid in txids.iter().take(limit) {
        let Some(info) = get_tx(txid) else {
            continue;
        };
        result.looked_at += 1;
        let payload = if get(&info, "is_tmsg").is_some_and(truthy) { tmsg_payload(&info) } else { None };
        let Some(payload) = payload.filter(|p| is_valid_payload(p)) else {
            tcm.mark_seen(txid, true)?;
            continue;
        };
        let vout = list_of(get(&info, "vout"));
        let opret_n = vout.iter().position(|o| get(o, "tmsg").is_some_and(truthy)).unwrap_or(0);
        let mut paid: Vec<(String, i64)> = Vec::new();
        for out in vout.iter().take(opret_n) {
            let script = s_of(get(out, "scriptPubKey")).ok_or_else(|| InboxError::of("KeyError", "'scriptPubKey'"))?;
            if let Some((_, row)) = accounts.iter().find(|(k, _)| *k == script) {
                let value = get(out, "value").and_then(int_of).ok_or_else(|| InboxError::of("KeyError", "'value'"))?;
                if let Some(slot) = paid.iter_mut().find(|(a, _)| *a == row.address) {
                    slot.1 += value;
                } else {
                    paid.push((row.address.clone(), value));
                }
            }
        }
        if paid.is_empty() {
            tcm.mark_seen(txid, true)?;
            continue;
        }
        let sender = resolve_sender(&info, get_tx)?;
        let peer_address = sender.as_ref().map_or_else(|| UNKNOWN_PEER.to_owned(), |s| s.address.clone());
        let stamp = match get(&info, "time") {
            Some(v) if truthy(v) => int_of(v).unwrap_or_else(now_secs),
            _ => now_secs(),
        };
        let height = get(&info, "blockheight").and_then(int_of);
        for (account, amount) in &paid {
            let (chat, created) = tcm.get_or_create_chat(
                account,
                &peer_address,
                sender.as_ref().map_or("", |s| s.addr_type.as_str()),
                sender.as_ref().map_or("", |s| s.pubkey.as_str()),
                false,
            )?;
            let chat_id = row_int(&chat, "id");
            let message_id = tcm.add_message(chat_id, "received", txid, &peer_address, account, stamp, height, &super::payload::to_hex(&payload), None, Some(*amount), None, false, None)?;
            if let Some(message_id) = message_id {
                result.new_messages.push(NewMessage { chat_id, message_id, account: account.clone(), peer: peer_address.clone(), new_chat: created });
            }
        }
        tcm.mark_seen(txid, false)?;
        tcm.commit()?;
    }
    Ok(result)
}

/// `refresh_pending(tcm_conn, get_tx, now)`: a pending message becomes confirmed once its transaction is in a block, failed once it has
/// vanished for longer than the timeout. Returns how many changed.
///
/// # Errors
/// [`InboxError`].
pub fn refresh_pending(tcm: &Tcm, get_tx: GetTx<'_>, now: Option<i64>) -> Result<usize, InboxError> {
    let now = now.unwrap_or_else(now_secs);
    let mut changed = 0;
    for msg in tcm.pending_messages()? {
        let info = get_tx(&row_text(&msg, "txid"));
        let height = info.as_ref().and_then(|i| get(i, "blockheight")).and_then(int_of);
        if let (Some(info), Some(h)) = (&info, height) {
            tcm.set_confirmed(row_int(&msg, "id"), h, get(info, "time").and_then(int_of))?;
            changed += 1;
        } else if info.is_none() && now - row_int(&msg, "timestamp") > PENDING_TIMEOUT_SECONDS {
            tcm.set_failed(row_int(&msg, "id"))?;
            changed += 1;
        }
    }
    Ok(changed)
}

// ------------------------------------------------------------------------------------------------ the recipient's key

/// The node's `getpublickey`: `(command, address) -> result`.
pub type RpcCall<'a> = &'a dyn Fn(&str, &str) -> JsonValue;

/// `resolve_public_key(address, ...)`: the compressed public key of `address`: from the chat if known there, derived locally if the address
/// is one of this wallet's own, otherwise by asking the node's `getpublickey`.
///
/// # Errors
/// `LookupError_` with a message for the user, or the error of an address check.
pub fn resolve_public_key(
    address: &str,
    conn: Option<&Tcb>,
    keys: Option<&KeyRing>,
    tcm: Option<&Tcm>,
    account_address: Option<&str>,
    rpc_call: Option<RpcCall<'_>>,
) -> Result<Vec<u8>, InboxError> {
    check_message_address(address, "recipient address", &Network::MAINNET)?;
    if let (Some(tcm), Some(account)) = (tcm, account_address.filter(|a| !a.is_empty())) {
        if let Some(chat) = tcm.find_chat(account, address)? {
            let pk = row_text(&chat, "peer_pubkey");
            if !pk.is_empty() {
                return from_hex(&pk);
            }
        }
    }
    if let (Some(conn), Some(keys)) = (conn, keys) {
        if let Some(row) = conn.get_address_row(address)? {
            let owner = row.to_addr_row().ok_or_else(|| InboxError::of("ValueError", "Non-hexadecimal digit found"))?;
            let key = keys.private_key_for(&owner)?;
            return Ok(public_key_for_private(key.as_ref())?.to_vec());
        }
    }
    let Some(rpc_call) = rpc_call else {
        return Err(InboxError::of("LookupError_", "The node is not running, so the public key cannot be looked up."));
    };
    let res = rpc_call("getpublickey", address);
    if get(&res, "success").is_some_and(truthy) {
        if let Some(pk) = get(&res, "public_key").filter(|v| truthy(v)) {
            return Ok(compress_pubkey(&from_hex(&s_of(Some(pk)).unwrap_or_default())?)?.to_vec());
        }
    }
    let reason = s_of(get(&res, "error")).filter(|r| !r.is_empty());
    Err(InboxError::of("LookupError_", reason.unwrap_or_else(|| "The public key of this address could not be found.".to_owned())))
}

fn uncompressed_form(compressed: &[u8]) -> Option<Vec<u8>> {
    // the node's own secp256k1 code (no external curve crate): 33 bytes -> the 65-byte `04 || x || y` form
    decompress_pubkey(compressed).ok()
}

/// `pubkey_matches_address(pubkey, address)`: hash160 of the key (compressed or uncompressed form) is the address's hash.
#[must_use]
pub fn pubkey_matches_address(pubkey: &[u8], address: &str) -> bool {
    let Some(want) = hash160_of_address(address) else {
        return false;
    };
    let mut forms: Vec<Vec<u8>> = vec![pubkey.to_vec()];
    if let Ok(c) = compress_pubkey(pubkey) {
        if let Some(u) = uncompressed_form(&c) {
            forms.push(u);
        }
        forms.push(c.to_vec());
    }
    forms.iter().any(|f| hash160(f).as_slice() == want.as_slice())
}

// --------------------------------------------------------------------------------------------------------------- sending

/// The mempool as the Inbox sees it.
pub trait MempoolView {
    fn spent_inputs(&self) -> BTreeSet<(String, u32)>;
    fn transaction(&self, txid: &str) -> Option<Transaction>;
    fn add_transaction(&mut self, tx: &Transaction, utxo_set: &dyn UtxoSource, height: i64, block_time: i64) -> (bool, String);
}

/// `p2p_node.broadcast_transaction(tx)`.
pub trait Broadcaster {
    fn broadcast_transaction(&mut self, tx: &Transaction);
}

/// `PreparedMessage`.
#[derive(Debug, Clone)]
pub struct PreparedMessage {
    pub tx: Transaction,
    pub plan: TmsgPlan,
    pub payload: Vec<u8>,
    pub change_row: Option<AddressRow>,
    pub from_address: String,
    pub to_address: String,
    pub to_type: String,
    pub text: String,
    pub recipient_pubkey: Vec<u8>,
}

/// `check_text(text)`.
///
/// # Errors
/// `SendError`.
pub fn check_text(text: &str) -> Result<(), InboxError> {
    if strip(text).is_empty() {
        return Err(InboxError::of("SendError", "Write a message first."));
    }
    if message_size(text) > TMSG_MAX_MESSAGE_BYTES {
        return Err(InboxError::of(
            "SendError",
            format!("The message is {} bytes; the most one message can carry is {TMSG_MAX_MESSAGE_BYTES}.", message_size(text)),
        ));
    }
    Ok(())
}

/// `spendable_utxos(...)`: every wallet coin not already spent by a transaction waiting in the mempool, plus the still unconfirmed change
/// that the wallet's own pending messages sent back to `from_address`.
///
/// # Errors
/// [`InboxError`].
pub fn spendable_utxos(conn: &Tcb, tcm: Option<&Tcm>, utxo_set: &dyn UtxoSource, mempool: Option<&dyn MempoolView>, from_address: &str) -> Result<Vec<WalletUtxo>, InboxError> {
    let mut utxos = wallet_utxos(conn, utxo_set)?;
    let spent: BTreeSet<(String, u32)> = mempool.map(MempoolView::spent_inputs).unwrap_or_default();
    utxos.retain(|u| !spent.contains(&(u.prev.txid_hex(), u.prev.vout)));
    let row = conn.get_address_row(from_address)?;
    let (Some(row), Some(mempool), Some(tcm)) = (row, mempool, tcm) else {
        return Ok(utxos);
    };
    let script = from_hex(&row.script_pubkey)?;
    for msg in tcm.pending_messages()? {
        if row_text(&msg, "direction") != "sent" {
            continue;
        }
        let txid = row_text(&msg, "txid");
        let Some(tx) = mempool.transaction(&txid) else {
            continue;
        };
        for (n, out) in tx.vout.iter().enumerate() {
            let n32 = u32::try_from(n).unwrap_or(u32::MAX);
            if out.script_pubkey == script && out.value > 0 && !spent.contains(&(txid.clone(), n32)) {
                let id: [u8; 32] = from_hex(&txid)?.try_into().map_err(|_| InboxError::of("ValueError", "bad txid"))?;
                let prev = PrevOut {
                    txid: id,
                    vout: n32,
                    value: out.value,
                    script_pubkey: script.clone(),
                    condition_flag: 0,
                    time_mode: None,
                    lock_time: None,
                    secret_hash: None,
                    refund_script: None,
                    expiry_time: None,
                    is_coinbase: false,
                    height: None,
                    preimage: None,
                };
                utxos.push(WalletUtxo {
                    prev,
                    mature: true,
                    wallet_address: Some(row.clone()),
                    redeem_wallet_address: None,
                    refund_wallet_address: None,
                    c4_role: None,
                    from_source: None,
                });
            }
        }
    }
    Ok(utxos)
}

/// `preview_plan(...)`: the coins and the fee a message would use right now, without encrypting, signing or reserving anything.
///
/// # Errors
/// [`InboxError`].
#[allow(clippy::too_many_arguments)]
pub fn preview_plan(
    conn: &Tcb,
    tcm: Option<&Tcm>,
    utxo_set: &dyn UtxoSource,
    mempool: Option<&dyn MempoolView>,
    from_address: &str,
    to_address: &str,
    text: &str,
    amount: u64,
    height: i64,
    block_time: i64,
) -> Result<TmsgPlan, InboxError> {
    let payload_len = message_size(text) + TMSG_PAYLOAD_OVERHEAD;
    let utxos = spendable_utxos(conn, tcm, utxo_set, mempool, from_address)?;
    Ok(plan_tmsg_transaction(&utxos, from_address, to_address, payload_len, amount, height, block_time, TMSG_FEE_RATE, &Network::MAINNET)?)
}

/// The encryption used by [`prepare_message`]: `(plaintext, recipient_pubkey) -> payload`. The product uses
/// [`super::tmsg_crypto::encrypt_message`]; the tests pass a deterministic one.
pub type Encryptor<'a> = &'a dyn Fn(&[u8], &[u8]) -> Result<Vec<u8>, TmsgError>;

/// The arguments of [`prepare_message`].
#[derive(Debug, Clone)]
pub struct PrepareArgs<'a> {
    pub from_address: &'a str,
    pub to_address: &'a str,
    pub recipient_pubkey: &'a [u8],
    pub text: &'a str,
    pub amount: u64,
    pub height: i64,
    pub block_time: i64,
}

/// `prepare_message(...)`: encrypt the text, choose the coins (from-address first), build and sign the transaction.
///
/// # Errors
/// [`InboxError`].
pub fn prepare_message(
    conn: &Tcb,
    tcm: Option<&Tcm>,
    keys: &KeyRing,
    utxo_set: &dyn UtxoSource,
    mempool: Option<&dyn MempoolView>,
    args: &PrepareArgs<'_>,
    encrypt: Encryptor<'_>,
) -> Result<PreparedMessage, InboxError> {
    check_text(args.text)?;
    let to_type = check_message_address(args.to_address, "recipient address", &Network::MAINNET)?;
    let row = conn.get_address_row(args.from_address)?;
    let ok_row = row.as_ref().is_some_and(|r| INBOX_CHAINS.contains(&r.chain) && MESSAGE_ADDRESS_TYPES.contains(&r.addr_type.as_str()));
    if !ok_row {
        return Err(InboxError::of("SendError", "The From address is not a receiving P2PKH / P2WPKH address of this wallet."));
    }
    if args.amount < TMSG_MIN_AMOUNT {
        return Err(InboxError::of("SendError", "The amount cannot be less than 0.00000001 TEC."));
    }
    let payload = encrypt(args.text.as_bytes(), args.recipient_pubkey)?;
    let utxos = spendable_utxos(conn, tcm, utxo_set, mempool, args.from_address)?;
    let plan = plan_tmsg_transaction(&utxos, args.from_address, args.to_address, payload.len(), args.amount, args.height, args.block_time, TMSG_FEE_RATE, &Network::MAINNET)?;
    let (tx, change_row) = build_and_sign_tmsg_transaction(conn, keys, &plan, args.to_address, &payload, args.height, args.block_time, Some(args.from_address), &Network::MAINNET)?;
    Ok(PreparedMessage {
        tx,
        plan,
        payload,
        change_row,
        from_address: args.from_address.to_owned(),
        to_address: args.to_address.to_owned(),
        to_type: to_type.to_owned(),
        text: args.text.to_owned(),
        recipient_pubkey: compress_pubkey(args.recipient_pubkey)?.to_vec(),
    })
}

/// What [`submit_message`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submitted {
    pub txid: String,
    pub chat_id: i64,
    pub message_id: Option<i64>,
    pub new_chat: bool,
}

/// `submit_message(...)`: put the transaction into the mempool, broadcast it, record the message in the `.tcm`.
///
/// # Errors
/// `SendError("The node rejected the message: ...")`; a reserved change address is released then.
#[allow(clippy::too_many_arguments)]
pub fn submit_message(
    prepared: &PreparedMessage,
    conn: &Tcb,
    tcm: &Tcm,
    mempool: &mut dyn MempoolView,
    utxo_set: &dyn UtxoSource,
    p2p: Option<&mut dyn Broadcaster>,
    height: i64,
    block_time: i64,
    now: Option<i64>,
) -> Result<Submitted, InboxError> {
    let tx = &prepared.tx;
    let (ok, reason) = mempool.add_transaction(tx, utxo_set, height, block_time);
    if !ok {
        if let Some(r) = &prepared.change_row {
            conn.remove_address(&r.address)?;
        }
        return Err(InboxError::of("SendError", format!("The node rejected the message: {reason}")));
    }
    if let Some(p) = p2p {
        p.broadcast_transaction(tx);
    }
    let (chat, created) = tcm.get_or_create_chat(&prepared.from_address, &prepared.to_address, &prepared.to_type, &super::payload::to_hex(&prepared.recipient_pubkey), true)?;
    let chat_id = row_int(&chat, "id");
    let txid = super::payload::to_hex(&tx.txid());
    let message_id = tcm.add_message(
        chat_id,
        "sent",
        &txid,
        &prepared.from_address,
        &prepared.to_address,
        now.unwrap_or_else(now_secs),
        None,
        &super::payload::to_hex(&prepared.payload),
        Some(&prepared.text),
        Some(i64::try_from(prepared.plan.amount).unwrap_or(i64::MAX)),
        Some(i64::try_from(prepared.plan.fee).unwrap_or(i64::MAX)),
        true,
        None,
    )?;
    Ok(Submitted { txid, chat_id, message_id, new_chat: created })
}

// ------------------------------------------------------------------------------------------------------------- decrypting

/// `decrypt_message(tcb_conn, tcm_conn, seed, message_id)`: decrypt one received message with the private key of the wallet address it was
/// sent to, store the text in the `.tcm` and return it.
///
/// # Errors
/// `TmsgError` and the database errors.
pub fn decrypt_message(conn: &Tcb, tcm: &Tcm, keys: &KeyRing, message_id: i64) -> Result<String, InboxError> {
    let Some(msg) = tcm.get_message(message_id)? else {
        return Err(InboxError::of("TmsgError", "That message no longer exists."));
    };
    if row_int(&msg, "decrypted") != 0 {
        return Ok(row_text(&msg, "plaintext"));
    }
    let chat = tcm.get_chat(row_int(&msg, "chat_id"))?;
    let row = match &chat {
        Some(c) => conn.get_address_row(&row_text(c, "account_address"))?,
        None => None,
    };
    let Some(row) = row else {
        return Err(InboxError::of("TmsgError", "The address this message was sent to is not in this wallet."));
    };
    let owner = row.to_addr_row().ok_or_else(|| InboxError::of("ValueError", "Non-hexadecimal digit found"))?;
    let key = keys.private_key_for(&owner)?;
    let plain = decrypt_payload(&from_hex(&row_text(&msg, "payload_hex"))?, key.as_ref())?;
    let text = String::from_utf8_lossy(&plain).into_owned();
    tcm.set_decrypted(message_id, &text)?;
    Ok(text)
}

/// `jstr` re-export for callers that build `gettransaction` answers by hand.
#[must_use]
pub fn json_text(s: &str) -> JsonValue {
    jstr(s)
}

#[allow(dead_code)]
fn _unused(_: &CoinSelection) {}
