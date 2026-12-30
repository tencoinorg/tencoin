// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::bip32::{b58check_decode, BIP44_PURPOSE, BIP84_PURPOSE, XPUB_VERSION_BYTES};
use super::hmac::hmac_sha512;
use crate::consensus::address::{hash160_to_bech32, hash160_to_p2pkh_address, hash160_to_p2sh_address, Network};
use crate::consensus::ecdsa::{ckd_pub_point, public_point};
use crate::consensus::hash::hash160;

/// `HDDerivationError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdError(pub String);

impl std::fmt::Display for HdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HdError {}

fn err<T>(m: impl Into<String>) -> Result<T, HdError> {
    Err(HdError(m.into()))
}

/// `ExtendedPublicKey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedPublicKey {
    /// Compressed 33 byte public key.
    pub pubkey: [u8; 33],
    /// 32 byte chain code.
    pub chain_code: [u8; 32],
    /// Depth in the tree.
    pub depth: u8,
    /// First four bytes of the parent's `hash160(pubkey)`.
    pub parent_fingerprint: [u8; 4],
    /// Index of this key under its parent.
    pub child_number: u32,
}

impl ExtendedPublicKey {
    /// `from_xpub`: a Base58Check `xpub...` of 78 bytes with the xpub version.
    ///
    /// # Errors
    /// Bad Base58Check, wrong length or version, or a key that is not on the curve.
    pub fn from_xpub(text: &str) -> Result<Self, HdError> {
        let raw = b58check_decode(text).map_err(|e| HdError(format!("Invalid xpub: {}", e.0)))?;
        if raw.len() != 78 {
            return err(format!("Invalid xpub length: expected 78 bytes, got {}", raw.len()));
        }
        if raw[..4] != XPUB_VERSION_BYTES {
            return err("Unsupported xpub version bytes");
        }
        let mut pubkey = [0_u8; 33];
        pubkey.copy_from_slice(&raw[45..78]);
        if !matches!(pubkey[0], 0x02 | 0x03) || public_point(&pubkey).is_none() {
            return err("xpub holds an invalid public key");
        }
        let mut chain_code = [0_u8; 32];
        chain_code.copy_from_slice(&raw[13..45]);
        let mut parent_fingerprint = [0_u8; 4];
        parent_fingerprint.copy_from_slice(&raw[5..9]);
        Ok(Self {
            pubkey,
            chain_code,
            depth: raw[4],
            parent_fingerprint,
            child_number: u32::from_be_bytes([raw[9], raw[10], raw[11], raw[12]]),
        })
    }

    /// `ckd_pub`: a non-hardened child.
    ///
    /// # Errors
    /// A hardened index, or the (practically impossible) invalid derivations of BIP-32.
    pub fn ckd_pub(&self, index: u32) -> Result<Self, HdError> {
        if index >= 0x8000_0000 {
            return err(format!("Cannot perform hardened derivation from a public key (index {index} >= 2^31)"));
        }
        let i = hmac_sha512(&self.chain_code, &[&self.pubkey, &index.to_be_bytes()]);
        let child = ckd_pub_point(&self.pubkey, &i[..32])
            .ok_or_else(|| HdError(format!("Invalid derivation at index {index} (try the next index)")))?;
        let mut pubkey = [0_u8; 33];
        pubkey.copy_from_slice(&child);
        let mut chain_code = [0_u8; 32];
        chain_code.copy_from_slice(&i[32..]);
        let mut parent_fingerprint = [0_u8; 4];
        parent_fingerprint.copy_from_slice(&hash160(&self.pubkey)[..4]);
        Ok(Self { pubkey, chain_code, depth: self.depth.saturating_add(1), parent_fingerprint, child_number: index })
    }
}

/// `normalize_hd_address_type`.
///
/// # Errors
/// Unknown or unsupported types, with the messages.
pub fn normalize_hd_address_type(raw: &str) -> Result<&'static str, HdError> {
    if raw.is_empty() {
        return err("Missing or invalid 'type'");
    }
    match raw.trim().to_lowercase().as_str() {
        "p2wsh-p2wpkh" | "p2wpkh" | "native-segwit" | "segwit" => Ok("p2wpkh"),
        "p2pkh" => Ok("p2pkh"),
        "p2sh" => Ok("p2sh"),
        "p2wsh" => err("type 'p2wsh' is not yet supported: the per-index witness script has not been confirmed, and guessing would silently produce addresses that don't match the wallet. Use 'p2pkh', 'p2sh', or 'p2wpkh' for now."),
        _ => err(format!("Unknown type '{raw}': expected one of p2pkh, p2sh, p2wpkh")),
    }
}

/// # Errors
/// An unsupported type.
pub fn hd_purpose_for_type(addr_type: &str) -> Result<u32, HdError> {
    match addr_type {
        "p2pkh" | "p2sh" => Ok(BIP44_PURPOSE),
        "p2wpkh" => Ok(BIP84_PURPOSE),
        _ => err(format!("Unsupported address type: {addr_type}")),
    }
}

/// `pubkey_to_address_for_type`.
///
/// # Errors
/// An unsupported type.
pub fn pubkey_to_address_for_type(pubkey: &[u8], addr_type: &str, net: &Network) -> Result<String, HdError> {
    let pkh = hash160(pubkey);
    match addr_type {
        "p2pkh" => Ok(hash160_to_p2pkh_address(&pkh, net)),
        "p2sh" => {
            let mut redeem = vec![0x00, 0x14];
            redeem.extend_from_slice(&pkh);
            Ok(hash160_to_p2sh_address(&hash160(&redeem), net))
        }
        "p2wpkh" => hash160_to_bech32(&pkh, net.hrp, 0).map_err(|e| HdError(format!("{e:?}"))),
        "p2pk" => Ok(crate::consensus::descriptors::p2pk_address(pubkey)),
        _ => err(format!("Unsupported address type for encoding: {addr_type}")),
    }
}
