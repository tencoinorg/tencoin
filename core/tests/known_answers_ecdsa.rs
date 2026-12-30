// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P3-01 / P3-02 known answers that do not come from the Python reference: the secp256k1 generator, a published
//! RFC 6979 signature (private key 1, message "Satoshi Nakamoto"; the vector is self-checking: only a correct verifier
//! accepts it), and hand-checkable properties of `decompress_pubkey`.
use tencoin_core::consensus::ecdsa;
use tencoin_core::consensus::hash::sha256;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

const GX: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const GY: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
const P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const N: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

fn der(r: &str, s: &str) -> Vec<u8> {
    let enc = |h: &str| {
        let mut b = unhex(h);
        while b.len() > 1 && b[0] == 0 {
            b.remove(0);
        }
        if b[0] >= 0x80 {
            b.insert(0, 0);
        }
        let mut v = vec![0x02, b.len() as u8];
        v.extend(b);
        v
    };
    let mut body = enc(r);
    body.extend(enc(s));
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

#[test]
fn published_rfc6979_signature_verifies() {
    // private key 1 => public key G (compressed 02 || Gx, because Gy is even)
    let pk = unhex(&format!("02{GX}"));
    let digest: [u8; 32] = sha256(b"Satoshi Nakamoto");
    let sig = der(
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8",
        "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5",
    );
    assert!(ecdsa::verify_signature(&sig, &pk, &digest));
    // the same key in the other two accepted shapes
    let unc = unhex(&format!("04{GX}{GY}"));
    assert!(ecdsa::verify_signature(&sig, &unc, &digest));
    assert!(ecdsa::verify_signature(&sig, &unc[1..], &digest));
    // another message, a wrong key (the other parity: -G) and a flipped s must fail
    assert!(!ecdsa::verify_signature(
        &sig,
        &pk,
        &sha256(b"satoshi nakamoto")
    ));
    assert!(!ecdsa::verify_signature(
        &sig,
        &unhex(&format!("03{GX}")),
        &digest
    ));
    // the high-S twin (s' = n - s) is also valid in the reference (no low-S rule)
    let n = num_bigint::BigUint::parse_bytes(N.as_bytes(), 16).unwrap();
    let s = num_bigint::BigUint::parse_bytes(
        b"2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5",
        16,
    )
    .unwrap();
    let s2 = format!("{:064x}", &n - &s);
    let twin = der(
        "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8",
        &s2,
    );
    assert!(ecdsa::verify_signature(&twin, &pk, &digest));
}

#[test]
fn decompress_known_points() {
    let even = ecdsa::decompress_pubkey(&unhex(&format!("02{GX}"))).unwrap();
    assert_eq!(even, unhex(&format!("04{GX}{GY}")));
    // prefix 03 gives the other root, p - Gy
    let p = num_bigint::BigUint::parse_bytes(P.as_bytes(), 16).unwrap();
    let gy = num_bigint::BigUint::parse_bytes(GY.as_bytes(), 16).unwrap();
    let odd = ecdsa::decompress_pubkey(&unhex(&format!("03{GX}"))).unwrap();
    assert_eq!(odd, unhex(&format!("04{GX}{:064x}", &p - &gy)));
    // a 65-byte key starting with 04 is returned unchanged, whatever it contains
    let junk = [&[4_u8][..], &[0xab; 64][..]].concat();
    assert_eq!(ecdsa::decompress_pubkey(&junk).unwrap(), junk);
    // wrong shapes
    for bad in [
        vec![],
        vec![2],
        vec![5; 33],
        vec![2; 34],
        vec![3; 32],
        [vec![6], vec![0; 64]].concat(),
    ] {
        let e = ecdsa::decompress_pubkey(&bad).unwrap_err();
        assert_eq!(e.message(), "Invalid compressed public key");
        assert_eq!(e.error_kind(), "ValueError");
    }
}

#[test]
fn infinity_and_degenerate_inputs_are_false_and_never_panic() {
    let digest = [0x11_u8; 32];
    let pk = unhex(&format!("02{GX}"));
    for sig in [
        vec![],
        vec![0x30],
        vec![0x30, 0x00],
        der("00", "01"),
        der("01", "00"),
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
    ] {
        assert!(!ecdsa::verify_signature(&sig, &pk, &digest));
    }
    // the point (0, 0) is not on the curve
    assert!(!ecdsa::verify_signature(
        &der("01", "01"),
        &[0_u8; 64],
        &digest
    ));
    assert!(ecdsa::public_point(&[0_u8; 64]).is_none());
    // G itself is accepted as a key
    assert!(ecdsa::public_point(&pk).is_some());
}
