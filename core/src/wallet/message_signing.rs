// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The signed data is `sha256d(prefix + varint(len) + message)`; the signature is Base64 of `header || r || s` with
//! `header = 31 + recovery_id` (compressed key) or `27 + recovery_id` (uncompressed key, accepted when verifying). Only P2PKH
//! addresses can be used: the signer's key is recovered and turned into a P2PKH address that must equal the given one.

use num_bigint::BigUint;

use super::keyring::KeyRing;
use super::tcb::AddressRow;
use super::hd_wallet;
use super::tcb::Tcb;
use crate::consensus::address::{hash160_to_p2pkh_address, validate_address, AddressKind, Network, Validation};
use crate::consensus::ecdsa::{parse_der_signature, recover_pubkey};
use crate::consensus::hash::{hash160, sha256d};

pub const MAGIC_PREFIX: &[u8] = b"\x18Tencoin Signed Message:\n";

/// `MessageSigningError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSigningError(pub String);

impl std::fmt::Display for MessageSigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MessageSigningError {}

fn merr<T>(m: impl Into<String>) -> Result<T, MessageSigningError> {
    Err(MessageSigningError(m.into()))
}

/// `<prefix> + <varint(len)> + <message bytes>`.
#[must_use]
pub fn build_message_data(message: &str) -> Vec<u8> {
    let msg = message.as_bytes();
    let n = msg.len();
    let mut out = MAGIC_PREFIX.to_vec();
    if n < 253 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else if n < 0x1_0000 {
        out.push(0xfd);
        out.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
    } else {
        out.push(0xfe);
        out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
    }
    out.extend_from_slice(msg);
    out
}

/// The hash that is signed.
#[must_use]
pub fn message_hash(message: &str) -> [u8; 32] {
    sha256d(&build_message_data(message))
}

// ---- Base64 (standard alphabet, padded) ---------------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[must_use]
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(char::from(B64[(n >> 18) as usize & 63]));
        out.push(char::from(B64[(n >> 12) as usize & 63]));
        out.push(if chunk.len() > 1 { char::from(B64[(n >> 6) as usize & 63]) } else { '=' });
        out.push(if chunk.len() > 2 { char::from(B64[n as usize & 63]) } else { '=' });
    }
    out
}

#[must_use]
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::new();
    let mut pad = 0_usize;
    for c in text.bytes() {
        match c {
            b'A'..=b'Z' => vals.push(c - b'A'),
            b'a'..=b'z' => vals.push(c - b'a' + 26),
            b'0'..=b'9' => vals.push(c - b'0' + 52),
            b'+' => vals.push(62),
            b'/' => vals.push(63),
            b'=' => pad += 1,
            _ => {}
        }
    }
    if pad > 2 || (vals.len() + pad) % 4 != 0 || (pad > 0 && vals.len() % 4 == 0) {
        return None;
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let mut n = 0_u32;
        for (i, v) in chunk.iter().enumerate() {
            n |= u32::from(*v) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

// ---- sign / verify ------------------------------------------------------------------------------------------------------

/// Signs a message with a 32-byte private key; the result is the Base64 of 65 bytes (header 31 + recovery id).
///
/// # Errors
/// [`MessageSigningError`] with the messages.
pub fn sign_message(private_key: &[u8], message: &str) -> Result<String, MessageSigningError> {
    if private_key.len() != 32 {
        return merr(format!("Private key must be 32 bytes, got {}", private_key.len()));
    }
    let fail = |e: String| MessageSigningError(format!("Signing failed: {e}"));
    let digest = message_hash(message);
    let der = super::ec::sign(private_key, &digest).map_err(|e| fail(e.0))?;
    let (r, s) = parse_der_signature(&der).ok_or_else(|| fail("bad signature".into()))?;
    let pubkey = super::ec::privkey_to_pubkey(private_key, true).map_err(|e| fail(e.0))?;
    for rec in 0..4_u8 {
        if recover_pubkey(&digest, &r, &s, rec, true).as_deref() == Some(&pubkey[..]) {
            let mut raw = Vec::with_capacity(65);
            raw.push(31 + rec);
            raw.extend_from_slice(&be32(&r));
            raw.extend_from_slice(&be32(&s));
            return Ok(base64_encode(&raw));
        }
    }
    merr("Signing failed: could not determine the recovery id")
}

fn be32(v: &BigUint) -> [u8; 32] {
    let b = v.to_bytes_be();
    let mut out = [0_u8; 32];
    out[32 - b.len().min(32)..].copy_from_slice(&b[b.len().saturating_sub(32)..]);
    out
}

/// `(recovery_id, compressed)` of a header byte.
#[must_use]
pub fn decode_recovery_byte(b: u8) -> Option<(u8, bool)> {
    match b {
        31..=34 => Some((b - 31, true)),
        27..=30 => Some((b - 27, false)),
        _ => None,
    }
}

/// Verifies a signed message: the public key is recovered from the signature and turned into a P2PKH address for comparison.
///
/// # Errors
pub fn verify_message(address: &str, message: &str, signature_b64: &str, net: &Network) -> Result<bool, MessageSigningError> {
    let Some(sig) = base64_decode(signature_b64) else {
        return merr("Invalid Base64 signature: Incorrect padding");
    };
    if sig.len() != 65 {
        return merr(format!("Signature must be 65 bytes, got {}", sig.len()));
    }
    let Some((rec, compressed)) = decode_recovery_byte(sig[0]) else {
        return merr(format!("Invalid recovery byte: {} (expected 27-34)", sig[0]));
    };
    let r = BigUint::from_bytes_be(&sig[1..33]);
    let s = BigUint::from_bytes_be(&sig[33..65]);
    let Some(pubkey) = recover_pubkey(&message_hash(message), &r, &s, rec, compressed) else {
        return merr("Public key recovery failed: signature r/s out of range, invalid recovery id or point not on the curve");
    };
    Ok(hash160_to_p2pkh_address(&hash160(&pubkey), net) == address)
}

/// The P2PKH address that signed, or `None` if recovery fails.
#[must_use]
pub fn recover_address_from_signature(message: &str, signature_b64: &str, net: &Network) -> Option<String> {
    let sig = base64_decode(signature_b64)?;
    if sig.len() != 65 {
        return None;
    }
    let (rec, compressed) = decode_recovery_byte(sig[0])?;
    let r = BigUint::from_bytes_be(&sig[1..33]);
    let s = BigUint::from_bytes_be(&sig[33..65]);
    let pubkey = recover_pubkey(&message_hash(message), &r, &s, rec, compressed)?;
    Some(hash160_to_p2pkh_address(&hash160(&pubkey), net))
}

/// The `.tcb` row of a P2PKH address of this wallet that a message may be signed with.
fn signing_row(tcb: &Tcb, address: &str, net: &Network) -> Result<AddressRow, MessageSigningError> {
    match validate_address(address, net) {
        Validation::Valid(d) if d.kind == AddressKind::P2pkh => {}
        Validation::Valid(_) => {
            return merr("Message signing only works with Legacy (P2PKH) addresses, the Base58 addresses that start with 'T'.");
        }
        _ => return merr("That is not a valid Tencoin address."),
    }
    let row = tcb.get_address_row(address).map_err(|e| MessageSigningError(e.to_string()))?;
    let Some(row) = row.filter(|r| r.addr_type == "p2pkh") else {
        return merr("This address does not belong to the open wallet.");
    };
    Ok(row)
}

/// Signs `message` with the key of a P2PKH address of the open wallet (HD wallet: derived from the seed).
///
/// # Errors
/// [`MessageSigningError`].
pub fn sign_message_for_wallet_address(tcb: &Tcb, seed: &[u8], address: &str, message: &str, net: &Network) -> Result<String, MessageSigningError> {
    let address = address.trim();
    let row = signing_row(tcb, address, net)?;
    let private_key = hd_wallet::derive_private_key_for_address(seed, &row).map_err(MessageSigningError)?;
    sign_with_key(&private_key[..], address, message, net)
}

/// The same for every kind of wallet: the key comes from the key ring, so that addresses of imported private keys (a wallet
/// without a seed) can sign as well.
///
/// # Errors
/// [`MessageSigningError`].
pub fn sign_message_with_keys(tcb: &Tcb, keys: &KeyRing, address: &str, message: &str, net: &Network) -> Result<String, MessageSigningError> {
    let address = address.trim();
    let row = signing_row(tcb, address, net)?;
    let owner = row.to_addr_row().ok_or_else(|| MessageSigningError("The address file of this wallet is damaged.".to_owned()))?;
    let private_key = keys.private_key_for(&owner).map_err(|e| MessageSigningError(e.0))?;
    sign_with_key(private_key.as_ref(), address, message, net)
}

fn sign_with_key(private_key: &[u8], address: &str, message: &str, net: &Network) -> Result<String, MessageSigningError> {
    let address_of = |compressed: bool| -> Result<String, MessageSigningError> {
        let pk = super::ec::privkey_to_pubkey(private_key, compressed).map_err(|e| MessageSigningError(e.0))?;
        Ok(hash160_to_p2pkh_address(&hash160(&pk), net))
    };
    let compressed = if address_of(true)? == address {
        true
    } else if address_of(false)? == address {
        false
    } else {
        return merr("The key derived for this address does not match it; refusing to sign.");
    };
    let signature = sign_message(private_key, message)?;
    if compressed {
        return Ok(signature);
    }
    let mut raw = base64_decode(&signature).ok_or_else(|| MessageSigningError("bad signature".into()))?;
    raw[0] = raw[0].saturating_sub(4);
    Ok(base64_encode(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        for n in 0..70_usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
        }
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert_eq!(base64_encode(b"M"), "TQ==");
        assert!(base64_decode("TWE").is_none());
    }

    #[test]
    fn message_data_layout() {
        let d = build_message_data("hi");
        assert_eq!(&d[..MAGIC_PREFIX.len()], MAGIC_PREFIX);
        assert_eq!(&d[MAGIC_PREFIX.len()..], &[2, b'h', b'i']);
        let big = build_message_data(&"x".repeat(300));
        assert_eq!(&big[MAGIC_PREFIX.len()..MAGIC_PREFIX.len() + 3], &[0xfd, 0x2c, 0x01]);
    }

    #[test]
    fn sign_verify_recover() {
        let net = Network::MAINNET;
        let mut key = [0_u8; 32];
        key[31] = 1;
        key[0] = 0x42;
        let sig = sign_message(&key, "Tencoin test").unwrap();
        assert!(sig.starts_with('H') || sig.starts_with('I'));
        let pk = super::super::ec::privkey_to_pubkey(&key, true).unwrap();
        let addr = hash160_to_p2pkh_address(&hash160(&pk), &net);
        assert!(verify_message(&addr, "Tencoin test", &sig, &net).unwrap());
        assert!(!verify_message(&addr, "Tencoin tesT", &sig, &net).unwrap());
        assert_eq!(recover_address_from_signature("Tencoin test", &sig, &net), Some(addr));
        assert!(verify_message("x", "m", "AAAA", &net).is_err());
        assert!(sign_message(&key[..31], "m").is_err());
    }
}
