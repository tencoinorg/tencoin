// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Secrets are held in zeroizing wrappers and are never printed.

use super::bip32::ExtendedPrivateKey;
use super::secret::{Secret32, SecretBytes};
use std::collections::BTreeMap;

use super::hd_wallet::CHAIN_IMPORTED;
const BIP44_PURPOSE: u32 = 44;
const BIP49_PURPOSE: u32 = 49;
const BIP84_PURPOSE: u32 = 84;
const COIN_TYPE: u32 = 5353;

/// An address row of the wallet's `.tcb` (the fields the signer reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrRow {
    pub addr_type: String,
    pub chain: i64,
    pub idx: i64,
    pub address: String,
    pub script_pubkey: Vec<u8>,
    pub label: String,
    pub used: bool,
}

/// `account_path`
#[must_use]
fn account_path_opt(addr_type: &str, account: i64) -> Option<String> {
    let purpose = match addr_type {
        "p2pkh" => BIP44_PURPOSE,
        "p2sh" => BIP49_PURPOSE,
        "p2wpkh" => BIP84_PURPOSE,
        _ => return None,
    };
    Some(format!("m/{purpose}'/{COIN_TYPE}'/{account}'"))
}

/// `address_path`.
#[must_use]
fn address_path_opt(addr_type: &str, chain: i64, index: i64, account: i64) -> Option<String> {
    Some(format!("{}/{chain}/{index}", account_path_opt(addr_type, account)?))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

/// The secrets of a wallet: optionally the HD seed, plus the private key of every imported address.
#[derive(Debug, Default)]
pub struct KeyRing {
    pub seed: Option<SecretBytes>,
    pub imported: BTreeMap<String, Secret32>,
}

impl KeyRing {
    #[must_use]
    pub fn new(seed: Option<SecretBytes>, imported: BTreeMap<String, Secret32>) -> Self {
        Self { seed, imported }
    }

    /// # Errors
    pub fn private_key_for(&self, row: &AddrRow) -> Result<Secret32, KeyError> {
        if row.chain == CHAIN_IMPORTED {
            return self
                .imported
                .get(&row.address)
                .map(Secret32::duplicate)
                .ok_or_else(|| {
                    KeyError(format!(
                        "The private key of {} is not in the wallet file.",
                        row.address
                    ))
                });
        }
        match &self.seed {
            None => Err(KeyError(
                "This wallet has no seed to derive the key for this address from.".to_owned(),
            )),
            Some(seed) => derive_private_key_for_seed(seed, row),
        }
    }
}

/// `derive_private_key_for_address(seed, row)` with a bare seed.
///
/// # Errors
pub fn derive_private_key_for_seed(seed: &SecretBytes, row: &AddrRow) -> Result<Secret32, KeyError> {
    if row.chain == CHAIN_IMPORTED {
        return Err(KeyError(
            "This address belongs to an imported private key, which a bare seed cannot derive."
                .to_owned(),
        ));
    }
    let path = address_path_opt(&row.addr_type, row.chain, row.idx, 0)
        .ok_or_else(|| KeyError(format!("'{}'", row.addr_type)))?;
    let master = ExtendedPrivateKey::from_seed(seed.expose()).map_err(|e| KeyError(e.0))?;
    let node = master.derive_path(&path).map_err(|e| KeyError(e.0))?;
    Ok(Secret32::from_slice(&node.key))
}
