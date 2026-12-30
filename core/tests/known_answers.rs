// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Literal known answers (no oracle needed). The expected values were produced by the reference on 2026-10-24
//! (Python hashlib through `utils/crypto.py`) and are standard test vectors where one exists.
mod common;
use common::*;
use tencoin_core::consensus::{hash, params, pow};

struct Row {
    input: &'static [u8],
    sha256: &'static str,
    sha256d: &'static str,
    ripemd160: &'static str,
    hash160: &'static str,
}

const ROWS: [Row; 3] = [
    Row {
        input: b"",
        sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        sha256d: "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
        ripemd160: "9c1185a5c5e9fc54612808977ee8f548b2258d31",
        hash160: "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb",
    },
    Row {
        input: b"abc",
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        sha256d: "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
        ripemd160: "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
        hash160: "bb1be98c142444d7a56aa3981c3942a978e4dc33",
    },
    Row {
        input: b"hello",
        sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        sha256d: "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50",
        ripemd160: "108f07b8382412612c048d07d13f814118445acd",
        hash160: "b6a9c8c230722b7c748331a8b450f05566dc7d0f",
    },
];

#[test]
fn hash_known_answers() {
    for r in &ROWS {
        assert_eq!(hex(&hash::sha256(r.input)), r.sha256);
        assert_eq!(hex(&hash::sha256d(r.input)), r.sha256d);
        assert_eq!(hex(&hash::ripemd160(r.input)), r.ripemd160);
        assert_eq!(hex(&hash::hash160(r.input)), r.hash160);
    }
}

#[test]
fn hash160_is_ripemd_of_a_single_sha256_not_of_sha256d() {
    let d = b"abc";
    assert_eq!(hash::hash160(d), hash::ripemd160(&hash::sha256(d)));
    assert_ne!(hash::hash160(d), hash::ripemd160(&hash::sha256d(d)));
}

#[test]
fn genesis_header_hash_and_proof_of_work() {
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&params::GENESIS_VERSION.to_le_bytes());
    hdr.extend_from_slice(&[0_u8; 32]);
    let mut m = unhex(params::GENESIS_MERKLE);
    m.reverse();
    hdr.extend_from_slice(&m);
    hdr.extend_from_slice(&params::GENESIS_TIMESTAMP.to_le_bytes());
    hdr.extend_from_slice(&params::GENESIS_BITS.to_le_bytes());
    hdr.extend_from_slice(&params::GENESIS_NONCE.to_le_bytes());
    let mut h = hash::sha256d(&hdr);
    h.reverse();
    assert_eq!(hex(&h), params::GENESIS_HASH);
    // the genesis hash is a valid proof of work for the genesis bits
    let value = num_bigint::BigUint::from_bytes_be(&h);
    assert!(value <= pow::bits_to_target(params::GENESIS_BITS));
}
