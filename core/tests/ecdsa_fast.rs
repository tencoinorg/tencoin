// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The fixed-limb signature verifier (`consensus::fastec`, behind `ecdsa::verify_signature`) gives the verdict of the `BigUint`
//! reference verifier (`ecdsa::verify_signature_reference`) for valid signatures, tampered ones and malformed keys.
use tencoin_core::consensus::ecdsa::{verify_signature, verify_signature_reference};
use tencoin_core::consensus::hash::sha256;
use tencoin_core::wallet::ec::{privkey_to_pubkey, sign};

/// A small deterministic generator (xorshift64*), so the test needs no randomness source.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_be_bytes());
        }
        out
    }
}

fn same(sig: &[u8], key: &[u8], digest: &[u8; 32]) -> bool {
    let fast = verify_signature(sig, key, digest);
    let slow = verify_signature_reference(sig, key, digest);
    assert_eq!(fast, slow, "verdicts differ: sig={sig:02x?} key={key:02x?} digest={digest:02x?}");
    fast
}

#[test]
fn valid_signatures_verify_in_every_key_encoding() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..40 {
        let secret = rng.bytes32();
        let digest = sha256(&rng.bytes32());
        let Ok(sig) = sign(&secret, &digest) else { continue }; // a secret outside 1..n-1
        let compressed = privkey_to_pubkey(&secret, true).expect("pubkey");
        let uncompressed = privkey_to_pubkey(&secret, false).expect("pubkey");
        assert!(same(&sig, &compressed, &digest));
        assert!(same(&sig, &uncompressed, &digest));
        assert!(same(&sig, &uncompressed[1..], &digest), "64 raw bytes");
    }
}

#[test]
fn the_known_vector_verifies() {
    let mut secret = [0_u8; 32];
    secret[31] = 1;
    let d = sha256(b"Satoshi Nakamoto");
    let sig = sign(&secret, &d).expect("sign");
    let key = privkey_to_pubkey(&secret, true).expect("pubkey");
    assert!(same(&sig, &key, &d));
}

#[test]
fn tampered_input_gets_the_same_verdict() {
    let mut rng = Rng(0xdead_beef_0bad_f00d);
    for round in 0..25 {
        let secret = rng.bytes32();
        let digest = sha256(&rng.bytes32());
        let Ok(sig) = sign(&secret, &digest) else { continue };
        let key = privkey_to_pubkey(&secret, true).expect("pubkey");
        // another digest
        let mut other = digest;
        other[usize::try_from(rng.next() % 32).unwrap_or(0)] ^= 1 << (rng.next() % 8);
        assert!(!same(&sig, &key, &other));
        // one flipped bit anywhere in the signature
        let mut bad = sig.clone();
        let at = usize::try_from(rng.next()).unwrap_or(0) % bad.len();
        bad[at] ^= 1 << (rng.next() % 8);
        let _ = same(&bad, &key, &digest);
        // the key of somebody else
        let stranger = privkey_to_pubkey(&rng.bytes32(), true);
        if let Ok(k) = stranger {
            assert!(!same(&sig, &k, &digest), "round {round}");
        }
    }
}

#[test]
fn malformed_keys_get_the_same_verdict() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let digest = sha256(b"x");
    let secret = rng.bytes32();
    let sig = sign(&secret, &digest).expect("sign");
    // random "compressed" keys: about half of the x values have no square root
    for _ in 0..60 {
        let mut key = vec![if rng.next() % 2 == 0 { 0x02 } else { 0x03 }];
        key.extend_from_slice(&rng.bytes32());
        let _ = same(&sig, &key, &digest);
    }
    // coordinates at or above p, all-ones, zero, wrong lengths and prefixes
    let mut ff = vec![0x02];
    ff.extend_from_slice(&[0xff; 32]);
    let mut zero = vec![0x02];
    zero.extend_from_slice(&[0; 32]);
    let mut hybrid = vec![0x06];
    hybrid.extend_from_slice(&rng.bytes32());
    hybrid.extend_from_slice(&rng.bytes32());
    let mut p_minus_1 = vec![0x03];
    p_minus_1.extend_from_slice(&hex32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"));
    let mut p_exact = vec![0x02];
    p_exact.extend_from_slice(&hex32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"));
    for key in [ff, zero, hybrid, p_minus_1, p_exact, vec![], vec![0x02; 5], vec![0x04; 65], vec![0x04; 64], vec![0; 64]] {
        let _ = same(&sig, &key, &digest);
    }
}

fn hex32(h: &str) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

#[test]
fn edge_signatures_get_the_same_verdict() {
    let mut rng = Rng(77);
    let secret = rng.bytes32();
    let digest = sha256(b"edge");
    let key = privkey_to_pubkey(&secret, true).expect("pubkey");
    // r = 0, s = 0, r = n, s = n, short and long garbage in DER shells
    let n = hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let der = |r: &[u8], s: &[u8]| {
        let mut v = vec![0x30, (4 + r.len() + s.len()) as u8, 0x02, r.len() as u8];
        v.extend_from_slice(r);
        v.push(0x02);
        v.push(s.len() as u8);
        v.extend_from_slice(s);
        v
    };
    let mut n_pos = vec![0x00];
    n_pos.extend_from_slice(&n);
    for (r, s) in [(vec![1_u8], vec![1_u8]), (vec![0], vec![1]), (vec![1], vec![0]), (n_pos.clone(), vec![1]), (vec![1], n_pos.clone())] {
        let sig = der(&r, &s);
        let _ = same(&sig, &key, &digest);
    }
}

fn der_of(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    fn int(v: &[u8; 32]) -> Vec<u8> {
        let start = v.iter().position(|b| *b != 0).unwrap_or(31);
        let mut out = Vec::new();
        if v[start] & 0x80 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&v[start..]);
        out
    }
    let (ri, si) = (int(r), int(s));
    let mut der = vec![0x30, (4 + ri.len() + si.len()) as u8, 0x02, ri.len() as u8];
    der.extend_from_slice(&ri);
    der.push(0x02);
    der.push(si.len() as u8);
    der.extend_from_slice(&si);
    der
}

#[test]
fn many_random_signatures_get_the_same_verdict() {
    let mut rng = Rng(0x5eed_5eed_5eed_5eed);
    let mut accepted = 0;
    for round in 0..150 {
        let secret = rng.bytes32();
        let key = match privkey_to_pubkey(&secret, round % 2 == 0) {
            Ok(k) => k,
            Err(_) => continue,
        };
        // a digest at or above n as well (all ones)
        let digest = if round % 25 == 0 { [0xff_u8; 32] } else { sha256(&rng.bytes32()) };
        if let Ok(sig) = sign(&secret, &digest) {
            if same(&sig, &key, &digest) {
                accepted += 1;
            }
        }
        // a random (r, s): almost never valid, the verdict must still agree
        let mut r = rng.bytes32();
        let mut s = rng.bytes32();
        r[0] &= 0x7f;
        s[0] &= 0x7f;
        let _ = same(&der_of(&r, &s), &key, &digest);
    }
    assert!(accepted > 100, "valid signatures must be accepted, got {accepted}");
}

#[test]
fn extreme_scalars_get_the_same_verdict() {
    let mut rng = Rng(42);
    let secret = rng.bytes32();
    let key = privkey_to_pubkey(&secret, true).expect("pubkey");
    let digest = sha256(b"scalars");
    let n_minus_1 = hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
    let n_minus_2 = hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f");
    let mut one = [0_u8; 32];
    one[31] = 1;
    let mut two = [0_u8; 32];
    two[31] = 2;
    let half = hex32("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");
    let p_ish = hex32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let lambda = hex32("5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72");
    let values = [one, two, n_minus_1, n_minus_2, half, p_ish, lambda];
    for r in &values {
        for s in &values {
            let _ = same(&der_of(r, s), &key, &digest);
        }
    }
}
