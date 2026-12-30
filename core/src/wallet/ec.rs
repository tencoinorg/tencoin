// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! `ecdsa`'s `sign_digest_deterministic` gives the same bytes). The point multiplication is the node's
//! ([`crate::consensus::ecdsa::pubkey_from_private`]); this module adds the signature arithmetic modulo the curve order.
//!
//! NOT constant time (see the note in [`super`]).

use super::hmac::hmac_sha256;
use crate::consensus::ecdsa::pubkey_from_private;
use num_bigint::BigUint;
use num_traits::{One, Zero};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcError(pub String);

impl std::fmt::Display for EcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EcError {}

/// The order `n` of secp256k1.
#[must_use]
pub fn order() -> BigUint {
    BigUint::from_bytes_be(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF,
        0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
    ])
}

fn checked_secret(privkey: &[u8]) -> Result<BigUint, EcError> {
    if privkey.len() != 32 {
        return Err(EcError("private key must be exactly 32 bytes".to_owned()));
    }
    let d = BigUint::from_bytes_be(privkey);
    if d.is_zero() || d >= order() {
        return Err(EcError("private key is out of range for secp256k1".to_owned()));
    }
    Ok(d)
}

fn to_32(v: &BigUint) -> [u8; 32] {
    let b = v.to_bytes_be();
    let mut out = [0_u8; 32];
    let start = 32_usize.saturating_sub(b.len());
    out[start..].copy_from_slice(&b[b.len().saturating_sub(32)..]);
    out
}

/// `privkey_to_pubkey(privkey, compressed)`.
///
/// # Errors
/// A key that is not 32 bytes or not in `1..n`.
pub fn privkey_to_pubkey(privkey: &[u8], compressed: bool) -> Result<Vec<u8>, EcError> {
    checked_secret(privkey)?;
    pubkey_from_private(privkey, compressed).ok_or_else(|| EcError("private key is out of range for secp256k1".to_owned()))
}

/// The successive `k` candidates of RFC 6979 section 3.2 (HMAC-SHA256, 256-bit order).
struct Rfc6979 {
    k: [u8; 32],
    v: [u8; 32],
}

impl Rfc6979 {
    fn new(secret: &[u8; 32], digest: &[u8; 32]) -> Self {
        let n = order();
        let h = to_32(&(BigUint::from_bytes_be(digest) % &n));
        let mut k = [0_u8; 32];
        let mut v = [1_u8; 32];
        k = hmac_sha256(&k, &[&v, &[0x00], secret, &h]);
        v = hmac_sha256(&k, &[&v]);
        k = hmac_sha256(&k, &[&v, &[0x01], secret, &h]);
        v = hmac_sha256(&k, &[&v]);
        Self { k, v }
    }

    /// The next candidate in `1..n` (the generator advances past rejected candidates, as the RFC says).
    fn next_k(&mut self) -> BigUint {
        let n = order();
        loop {
            self.v = hmac_sha256(&self.k, &[&self.v]);
            let cand = BigUint::from_bytes_be(&self.v);
            if !cand.is_zero() && cand < n {
                // prepare the state for a possible next call (step h.3 is applied lazily on the next request)
                let out = cand;
                self.k = hmac_sha256(&self.k, &[&self.v, &[0x00]]);
                self.v = hmac_sha256(&self.k, &[&self.v]);
                return out;
            }
            self.k = hmac_sha256(&self.k, &[&self.v, &[0x00]]);
            self.v = hmac_sha256(&self.k, &[&self.v]);
        }
    }
}

fn der_int(v: &BigUint) -> Vec<u8> {
    let mut b = v.to_bytes_be();
    if b.is_empty() {
        b.push(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    let mut out = vec![0x02, u8::try_from(b.len()).unwrap_or(0xff)];
    out.extend_from_slice(&b);
    out
}

/// `sign(privkey, digest)`: the DER signature (low S) WITHOUT the sighash-type byte (the caller appends it).
///
/// # Errors
pub fn sign(privkey: &[u8], digest: &[u8]) -> Result<Vec<u8>, EcError> {
    let digest: [u8; 32] = digest
        .try_into()
        .map_err(|_| EcError("digest must be exactly 32 bytes".to_owned()))?;
    let d = checked_secret(privkey)?;
    let secret = to_32(&d);
    let n = order();
    let z = BigUint::from_bytes_be(&digest);
    let mut gen = Rfc6979::new(&secret, &digest);
    loop {
        let k = gen.next_k();
        let Some(point) = pubkey_from_private(&to_32(&k), true) else {
            continue;
        };
        let r = BigUint::from_bytes_be(&point[1..]) % &n;
        if r.is_zero() {
            continue;
        }
        let k_inv = k.modpow(&(&n - BigUint::from(2_u8)), &n);
        let mut s = (k_inv * ((&z + &r * &d) % &n)) % &n;
        if s.is_zero() {
            continue;
        }
        if s > (&n >> 1) {
            s = &n - s;
        }
        let body: Vec<u8> = [der_int(&r), der_int(&s)].concat();
        let mut out = vec![0x30, u8::try_from(body.len()).unwrap_or(0xff)];
        out.extend_from_slice(&body);
        return Ok(out);
    }
}

/// Is `n` odd-one-out helper for tests: `1`.
#[allow(dead_code)]
fn one() -> BigUint {
    BigUint::one()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ecdsa::verify_signature;
    use crate::consensus::hash::sha256;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn key(n: u8) -> [u8; 32] {
        let mut k = [0_u8; 32];
        k[31] = n;
        k
    }

    #[test]
    fn rfc6979_secp256k1_vector_satoshi_nakamoto() {
        let d = sha256(b"Satoshi Nakamoto");
        let mut gen = Rfc6979::new(&key(1), &d);
        assert_eq!(
            hex(&to_32(&gen.next_k())),
            "8f8a276c19f4149656b280621e358cce24f5f52542772691ee69063b74f15d15"
        );
        let sig = sign(&key(1), &d).unwrap();
        assert_eq!(
            hex(&sig),
            "3045022100934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d802202442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5"
        );
        let pubkey = privkey_to_pubkey(&key(1), true).unwrap();
        assert!(verify_signature(&sig, &pubkey, &d));
    }

    #[test]
    fn second_vector_and_verification() {
        let secret: [u8; 32] = [
            0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93, 0x4e, 0x50, 0xc3, 0xdb,
            0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
        ];
        let d = sha256(b"sample");
        let sig = sign(&secret, &d).unwrap();
        assert_eq!(
            hex(&sig),
            "30440220432310e32cb80eb6503a26ce83cc165c783b870845fb8aad6d970889fcd7a6c80220530128b6b81c548874a6305d93ed071ca6e05074d85863d4056ce89b02bfab69"
        );
        for compressed in [true, false] {
            let pubkey = privkey_to_pubkey(&secret, compressed).unwrap();
            assert!(verify_signature(&sig, &pubkey, &d));
        }
    }

    #[test]
    fn errors_have_the_reference_texts() {
        assert_eq!(sign(&key(1), &[0; 31]).unwrap_err().0, "digest must be exactly 32 bytes");
        assert_eq!(sign(&[1; 31], &[0; 32]).unwrap_err().0, "private key must be exactly 32 bytes");
        assert_eq!(sign(&[0; 32], &[0; 32]).unwrap_err().0, "private key is out of range for secp256k1");
        assert_eq!(sign(&[0xff; 32], &[0; 32]).unwrap_err().0, "private key is out of range for secp256k1");
        assert_eq!(privkey_to_pubkey(&[0; 32], true).unwrap_err().0, "private key is out of range for secp256k1");
        let _ = one();
    }

    #[test]
    fn public_key_of_one_is_the_generator() {
        assert_eq!(
            hex(&privkey_to_pubkey(&key(1), true).unwrap()),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
    }
}
