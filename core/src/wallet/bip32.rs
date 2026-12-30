// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Same formulas, same error texts.

use super::ec::{order, privkey_to_pubkey};
use super::hmac::hmac_sha512;
use crate::consensus::address::{b58_decode, b58_encode};
use crate::consensus::hash::{hash160, sha256d};
use num_bigint::BigUint;
use num_traits::Zero;

pub const HARDENED_OFFSET: u32 = 0x8000_0000;
pub const XPUB_VERSION_BYTES: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
pub const XPRV_VERSION_BYTES: [u8; 4] = [0x04, 0x88, 0xAD, 0xE4];
pub const COIN_TYPE: u32 = 5353;
pub const BIP44_PURPOSE: u32 = 44;
pub const BIP49_PURPOSE: u32 = 49;
pub const BIP84_PURPOSE: u32 = 84;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bip32Error(pub String);

impl std::fmt::Display for Bip32Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Bip32Error {}

fn err<T>(m: String) -> Result<T, Bip32Error> {
    Err(Bip32Error(m))
}

fn to_32(v: &BigUint) -> [u8; 32] {
    let b = v.to_bytes_be();
    let mut out = [0_u8; 32];
    let start = 32_usize.saturating_sub(b.len());
    out[start..].copy_from_slice(&b[b.len().saturating_sub(32)..]);
    out
}

fn compressed_pubkey(privkey: &[u8]) -> Result<Vec<u8>, Bip32Error> {
    privkey_to_pubkey(privkey, true).map_err(|e| Bip32Error(e.0))
}

/// `base58check(payload)`.
#[must_use]
pub fn b58check_encode(payload: &[u8]) -> String {
    let mut data = payload.to_vec();
    data.extend_from_slice(&sha256d(payload)[..4]);
    b58_encode(&data)
}

/// # Errors
/// `Invalid extended key: too short`, `Invalid extended key: checksum mismatch`, or the Base58 error.
pub fn b58check_decode(text: &str) -> Result<Vec<u8>, Bip32Error> {
    let raw = b58_decode(text).map_err(|e| Bip32Error(format!("{e:?}")))?;
    if raw.len() < 4 {
        return err("Invalid extended key: too short".to_owned());
    }
    let (payload, checksum) = raw.split_at(raw.len() - 4);
    if sha256d(payload)[..4] != *checksum {
        return err("Invalid extended key: checksum mismatch".to_owned());
    }
    Ok(payload.to_vec())
}

/// `path_to_indices("m/84'/5353'/0'/0/0")`.
///
/// # Errors
pub fn path_to_indices(path: &str) -> Result<Vec<u32>, Bip32Error> {
    let bad = || {
        let cps: Vec<u32> = path.chars().map(u32::from).collect();
        Bip32Error(format!("Invalid derivation path: {}", crate::rpc::textfmt::str_repr(&cps)))
    };
    let Some(rest) = path.strip_prefix("m/") else {
        return Err(bad());
    };
    let mut out = Vec::new();
    for part in rest.split('/') {
        if part.is_empty() {
            return Err(bad());
        }
        let (digits, hardened) = match part.strip_suffix('\'') {
            Some(d) => (d, true),
            None => (part, false),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let n: u32 = digits.parse().map_err(|_| bad())?;
        if n >= HARDENED_OFFSET {
            return Err(bad());
        }
        out.push(if hardened { n + HARDENED_OFFSET } else { n });
    }
    Ok(out)
}

/// `master_key_from_seed(seed)`: `(master private key, master chain code)`.
///
/// # Errors
/// `Invalid master key derived from this seed (try a different seed)`.
pub fn master_key_from_seed(seed: &[u8]) -> Result<([u8; 32], [u8; 32]), Bip32Error> {
    let i = hmac_sha512(b"Bitcoin seed", &[seed]);
    let mut key = [0_u8; 32];
    let mut chain = [0_u8; 32];
    key.copy_from_slice(&i[..32]);
    chain.copy_from_slice(&i[32..]);
    let k = BigUint::from_bytes_be(&key);
    if k.is_zero() || k >= order() {
        return err("Invalid master key derived from this seed (try a different seed)".to_owned());
    }
    Ok((key, chain))
}

/// `ckd_priv(parent_key, parent_chain_code, index)`.
///
/// # Errors
/// `Invalid private key length: N`, `Invalid derivation at index I (IL >= curve order)`, `... (child key is zero)`.
pub fn ckd_priv(parent_key: &[u8], parent_chain_code: &[u8], index: u32) -> Result<([u8; 32], [u8; 32]), Bip32Error> {
    if parent_key.len() != 32 {
        return err(format!("Invalid private key length: {}", parent_key.len()));
    }
    let mut data = Vec::with_capacity(37);
    if index >= HARDENED_OFFSET {
        data.push(0);
        data.extend_from_slice(parent_key);
    } else {
        data.extend_from_slice(&compressed_pubkey(parent_key)?);
    }
    data.extend_from_slice(&index.to_be_bytes());
    let i = hmac_sha512(parent_chain_code, &[&data]);
    let il = BigUint::from_bytes_be(&i[..32]);
    let n = order();
    if il >= n {
        return err(format!("Invalid derivation at index {index} (IL >= curve order)"));
    }
    let child = (il + BigUint::from_bytes_be(parent_key)) % &n;
    if child.is_zero() {
        return err(format!("Invalid derivation at index {index} (child key is zero)"));
    }
    let mut chain = [0_u8; 32];
    chain.copy_from_slice(&i[32..]);
    Ok((to_32(&child), chain))
}

/// A BIP-32 extended private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedPrivateKey {
    pub key: [u8; 32],
    pub chain_code: [u8; 32],
    pub depth: u32,
    pub parent_fingerprint: [u8; 4],
    pub child_number: u32,
}

impl ExtendedPrivateKey {
    /// `from_seed`.
    ///
    /// # Errors
    /// As [`master_key_from_seed`].
    pub fn from_seed(seed: &[u8]) -> Result<Self, Bip32Error> {
        let (key, chain_code) = master_key_from_seed(seed)?;
        Ok(Self { key, chain_code, depth: 0, parent_fingerprint: [0; 4], child_number: 0 })
    }

    /// The first 4 bytes of `hash160(public key)`.
    ///
    /// # Errors
    /// An invalid key.
    pub fn fingerprint(&self) -> Result<[u8; 4], Bip32Error> {
        let h = hash160(&compressed_pubkey(&self.key)?);
        Ok([h[0], h[1], h[2], h[3]])
    }

    /// `child(index)`.
    ///
    /// # Errors
    /// As [`ckd_priv`].
    pub fn child(&self, index: u32) -> Result<Self, Bip32Error> {
        let (key, chain_code) = ckd_priv(&self.key, &self.chain_code, index)?;
        Ok(Self {
            key,
            chain_code,
            depth: self.depth + 1,
            parent_fingerprint: self.fingerprint()?,
            child_number: index,
        })
    }

    /// `derive_path("m/...")`.
    ///
    /// # Errors
    /// As [`path_to_indices`] and [`ExtendedPrivateKey::child`].
    pub fn derive_path(&self, path: &str) -> Result<Self, Bip32Error> {
        let mut node = self.clone();
        for index in path_to_indices(path)? {
            node = node.child(index)?;
        }
        Ok(node)
    }

    /// The compressed public key.
    ///
    /// # Errors
    /// An invalid key.
    pub fn compressed_pubkey(&self) -> Result<Vec<u8>, Bip32Error> {
        compressed_pubkey(&self.key)
    }

    fn header(&self, version: [u8; 4]) -> Result<Vec<u8>, Bip32Error> {
        let depth = u8::try_from(self.depth).map_err(|_| Bip32Error("bytes must be in range(0, 256)".to_owned()))?;
        let mut p = version.to_vec();
        p.push(depth);
        p.extend_from_slice(&self.parent_fingerprint);
        p.extend_from_slice(&self.child_number.to_be_bytes());
        p.extend_from_slice(&self.chain_code);
        Ok(p)
    }

    /// `to_xpub()`.
    ///
    /// # Errors
    /// An invalid key or a depth above 255.
    pub fn to_xpub(&self) -> Result<String, Bip32Error> {
        let mut p = self.header(XPUB_VERSION_BYTES)?;
        p.extend_from_slice(&self.compressed_pubkey()?);
        Ok(b58check_encode(&p))
    }

    /// `to_xprv()`: never write this to disk unencrypted.
    ///
    /// # Errors
    /// A depth above 255.
    pub fn to_xprv(&self) -> Result<String, Bip32Error> {
        let mut p = self.header(XPRV_VERSION_BYTES)?;
        p.push(0);
        p.extend_from_slice(&self.key);
        Ok(b58check_encode(&p))
    }
}

/// `derive_private_key(seed, "m/84'/5353'/0'/0/3")`.
///
/// # Errors
/// Any derivation error.
pub fn derive_private_key(seed: &[u8], path: &str) -> Result<[u8; 32], Bip32Error> {
    Ok(ExtendedPrivateKey::from_seed(seed)?.derive_path(path)?.key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn bip32_official_vector_1() {
        // https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki, test vector 1
        let seed = unhex("000102030405060708090a0b0c0d0e0f");
        let m = ExtendedPrivateKey::from_seed(&seed).unwrap();
        assert_eq!(m.to_xpub().unwrap(), "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8");
        assert_eq!(m.to_xprv().unwrap(), "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi");
        let c = m.child(HARDENED_OFFSET).unwrap();
        assert_eq!(c.to_xpub().unwrap(), "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw");
        assert_eq!(c.to_xprv().unwrap(), "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7");
        let last = m.derive_path("m/0'/1/2'/2/1000000000").unwrap();
        assert_eq!(last.to_xpub().unwrap(), "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy");
        assert_eq!(last.depth, 5);
    }

    #[test]
    fn paths() {
        assert_eq!(
            path_to_indices("m/84'/5353'/0'/0/3").unwrap(),
            vec![84 + HARDENED_OFFSET, 5353 + HARDENED_OFFSET, HARDENED_OFFSET, 0, 3]
        );
        for bad in ["", "m", "m/", "m//1", "84'/0", "m/x", "m/1''", "m/-1", "m/2147483648", "m/1/ "] {
            let e = path_to_indices(bad).unwrap_err();
            let quote = if bad.contains('\'') { '"' } else { '\'' };
            assert!(e.0.starts_with(&format!("Invalid derivation path: {quote}")), "{bad}: {e}");
        }
    }

    #[test]
    fn errors_have_the_reference_texts() {
        assert_eq!(ckd_priv(&[1; 31], &[0; 32], 0).unwrap_err().0, "Invalid private key length: 31");
        assert_eq!(b58check_decode("1").unwrap_err().0, "Invalid extended key: too short");
    }

    #[test]
    fn xpub_round_trips_through_base58check() {
        let seed = unhex("000102030405060708090a0b0c0d0e0f");
        let x = ExtendedPrivateKey::from_seed(&seed).unwrap().to_xpub().unwrap();
        let payload = b58check_decode(&x).unwrap();
        assert_eq!(payload.len(), 78);
        assert_eq!(payload[..4], XPUB_VERSION_BYTES);
        let mut bad = x.clone();
        bad.replace_range(5..6, if &x[5..6] == "a" { "b" } else { "a" });
        assert_eq!(b58check_decode(&bad).unwrap_err().0, "Invalid extended key: checksum mismatch");
    }
}
