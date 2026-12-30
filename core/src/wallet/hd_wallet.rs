// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::bip32::{ExtendedPrivateKey, BIP44_PURPOSE, BIP49_PURPOSE, BIP84_PURPOSE, COIN_TYPE};
use super::hd::{pubkey_to_address_for_type, ExtendedPublicKey};
pub use super::tcb::AddressRow;
use super::tcb::Tcb;
use crate::consensus::address::{script_for_address, Network, ScriptLookup};

/// `ADDR_TYPES`.
pub const ADDR_TYPES: [&str; 3] = ["p2pkh", "p2sh", "p2wpkh"];
/// `CHAIN_EXTERNAL`.
pub const CHAIN_EXTERNAL: i64 = 0;
/// `CHAIN_INTERNAL`.
pub const CHAIN_INTERNAL: i64 = 1;
/// `CHAIN_IMPORTED`.
pub const CHAIN_IMPORTED: i64 = 2;

fn purpose(addr_type: &str) -> Result<u32, String> {
    match addr_type {
        "p2pkh" => Ok(BIP44_PURPOSE),
        "p2sh" => Ok(BIP49_PURPOSE),
        "p2wpkh" => Ok(BIP84_PURPOSE),
        _ => Err(format!("Unknown address type: {addr_type:?}")),
    }
}

/// `account_path`: `m/<purpose>'/<coin type>'/<account>'`.
///
/// # Errors
/// An unknown address type.
pub fn account_path(addr_type: &str, account: u32) -> Result<String, String> {
    Ok(format!("m/{}'/{COIN_TYPE}'/{account}'", purpose(addr_type)?))
}

/// `address_path`.
///
/// # Errors
/// An unknown address type.
pub fn address_path(addr_type: &str, chain: i64, index: i64, account: u32) -> Result<String, String> {
    Ok(format!("{}/{chain}/{index}", account_path(addr_type, account)?))
}

/// `ensure_account_xpubs`: derive and store the missing account xpubs from the seed; `(addr_type, xpub)` of all three.
///
/// # Errors
/// Derivation or SQLite errors.
pub fn ensure_account_xpubs(tcb: &Tcb, seed: &[u8], account: u32) -> Result<Vec<(String, String)>, String> {
    let mut existing = tcb.get_all_account_xpubs().map_err(|e| e.to_string())?;
    for t in ADDR_TYPES {
        if existing.iter().any(|(k, _)| k == t) {
            continue;
        }
        let path = account_path(t, account)?;
        let node = ExtendedPrivateKey::from_seed(seed).and_then(|m| m.derive_path(&path)).map_err(|e| e.0)?;
        let xpub = node.to_xpub().map_err(|e| e.0)?;
        tcb.store_account_xpub(t, &xpub, i64::from(account)).map_err(|e| e.to_string())?;
        existing.push((t.to_owned(), xpub));
    }
    Ok(existing)
}

/// The public key of one chain (`xpub/chain`), so that walking thousands of addresses of it parses the xpub only once.
///
/// # Errors
/// As [`peek_address`].
pub fn chain_key(tcb: &Tcb, addr_type: &str, chain: i64) -> Result<ExtendedPublicKey, String> {
    if !ADDR_TYPES.contains(&addr_type) {
        return Err(format!("Unknown address type: {addr_type:?}"));
    }
    let xpub = tcb
        .get_account_xpub(addr_type)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("No stored xpub for address type '{addr_type}' -- wallet not fully initialized"))?;
    let chain = u32::try_from(chain).map_err(|_| "chain out of range".to_owned())?;
    ExtendedPublicKey::from_xpub(&xpub).and_then(|x| x.ckd_pub(chain)).map_err(|e| e.0)
}

/// `(address, scriptPubKey)` of one index below a [`chain_key`].
///
/// # Errors
/// As [`peek_address`].
pub fn address_at(key: &ExtendedPublicKey, addr_type: &str, index: i64, net: &Network) -> Result<(String, Vec<u8>), String> {
    let index = u32::try_from(index).map_err(|_| "index out of range".to_owned())?;
    let node = key.ckd_pub(index).map_err(|e| e.0)?;
    let address = pubkey_to_address_for_type(&node.pubkey, addr_type, net).map_err(|e| e.0)?;
    match script_for_address(&address, net) {
        ScriptLookup::Script(s) => Ok((address, s)),
        _ => Err(format!("Could not compute scriptPubKey for freshly-derived address {address:?}")),
    }
}

/// # Errors
/// A missing xpub, an invalid derivation or an address without a script.
pub fn peek_address(tcb: &Tcb, addr_type: &str, chain: i64, index: i64, net: &Network) -> Result<(String, Vec<u8>), String> {
    if !ADDR_TYPES.contains(&addr_type) {
        return Err(format!("Unknown address type: {addr_type:?}"));
    }
    let xpub = tcb
        .get_account_xpub(addr_type)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("No stored xpub for address type '{addr_type}' -- wallet not fully initialized"))?;
    let chain = u32::try_from(chain).map_err(|_| "chain out of range".to_owned())?;
    let index = u32::try_from(index).map_err(|_| "index out of range".to_owned())?;
    let node = ExtendedPublicKey::from_xpub(&xpub).and_then(|x| x.ckd_pub(chain)).and_then(|x| x.ckd_pub(index)).map_err(|e| e.0)?;
    let address = pubkey_to_address_for_type(&node.pubkey, addr_type, net).map_err(|e| e.0)?;
    match script_for_address(&address, net) {
        ScriptLookup::Script(s) => Ok((address, s)),
        _ => Err(format!("Could not compute scriptPubKey for freshly-derived address {address:?}")),
    }
}

/// `get_or_create_next_address`: derive the next unused address of `(addr_type, chain)`, store it and return its row.
///
/// # Errors
/// As [`peek_address`].
pub fn get_or_create_next_address(tcb: &Tcb, addr_type: &str, chain: i64, label: &str, net: &Network) -> Result<AddressRow, String> {
    if !ADDR_TYPES.contains(&addr_type) {
        return Err(format!("Unknown address type: {addr_type:?}"));
    }
    let index = tcb.next_index(addr_type, chain).map_err(|e| e.to_string())?;
    let (address, script) = peek_address(tcb, addr_type, chain, index, net)?;
    let hex: String = script.iter().map(|b| format!("{b:02x}")).collect();
    tcb.add_address(addr_type, chain, index, &address, &hex, label, false).map_err(|e| e.to_string())?;
    tcb.get_address_row(&address).map_err(|e| e.to_string())?.ok_or_else(|| "the new address row is missing".to_owned())
}

/// `derive_private_key_for_address` for a plain HD seed.
///
/// # Errors
/// An imported address (needs its stored key) or a derivation error.
pub fn derive_private_key_for_address(seed: &[u8], row: &AddressRow) -> Result<[u8; 32], String> {
    if row.chain == CHAIN_IMPORTED {
        return Err("This address belongs to an imported private key, which a bare seed cannot derive.".into());
    }
    let path = address_path(&row.addr_type, row.chain, row.idx, 0)?;
    super::bip32::derive_private_key(seed, &path).map_err(|e| e.0)
}

pub use super::keyring::{derive_private_key_for_seed, AddrRow, KeyError, KeyRing};
