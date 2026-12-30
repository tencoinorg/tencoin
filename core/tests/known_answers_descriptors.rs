// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P1-07b known answers: a golden file written by the reference (`oracle/make_descriptors_golden.py`), plus values that
//! are known independently of the reference (secp256k1 G and 2G, the Bitcoin genesis public key, the field prime).
mod common;
use common::*;
use serde_json::Value;
use tencoin_core::consensus::address::{
    self as addr, AddressKind, Network, ScriptLookup, Validation,
};
use tencoin_core::consensus::descriptors::{self as desc, DescriptorError};

fn golden() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/descriptors_golden.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).expect("golden file")).expect("json")
}

const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const G_Y: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
/// 2G, compressed (a widely published value).
const TWO_G: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
/// The public key in the output of the Bitcoin genesis block (a P2PK script).
const SATOSHI: &str = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f";
/// Curve points with a tiny y (1, 6, 11), and the same points with y written as y + p (still 32 bytes). The first group is
/// on the curve; the second is not a valid key, because the coordinate must be below the field prime.
const LOW_Y: [&str; 3] = [
    "041fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff5070000000000000000000000000000000000000000000000000000000000000001",
    "04c8b492e17665b9e65e4a124661e1103f1aebfcc849dcd94f7688dcf149f6f4f20000000000000000000000000000000000000000000000000000000000000006",
    "04a95c7e1d4c5db1863b7c6fb26ac231479ff552c18707b69a9ac6bf9c3676f31b000000000000000000000000000000000000000000000000000000000000000b",
];
const HIGH_Y: [&str; 3] = [
    "041fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff507fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30",
    "04c8b492e17665b9e65e4a124661e1103f1aebfcc849dcd94f7688dcf149f6f4f2fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc35",
    "04a95c7e1d4c5db1863b7c6fb26ac231479ff552c18707b69a9ac6bf9c3676f31bfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc3a",
];
const P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";

#[test]
fn golden_p2pk_parsing_destinations_and_scripts() {
    let g = golden();
    let (mut ok, mut bad) = (0, 0);
    for e in g["parse"].as_array().unwrap() {
        let t = e["text"].as_str().unwrap();
        let want = &e["parse_p2pk_input"];
        match desc::parse_p2pk_input(t) {
            Ok(k) => {
                ok += 1;
                assert_eq!(hex(&k), want["hex"].as_str().unwrap(), "{e}");
            }
            Err(err) => {
                bad += 1;
                assert_eq!(
                    err.message(),
                    want["error"]["message"].as_str().unwrap(),
                    "{e}"
                );
            }
        }
        let de = addr::destination_error(t, &Network::MAINNET).map(|x| x.message());
        assert_eq!(de.as_deref(), e["destination_error"].as_str(), "{e}");
        let nd = addr::normalize_destination(t).map_err(|x| x.message());
        match (&nd, e["normalize_destination"].get("text")) {
            (Ok(a), Some(b)) => assert_eq!(a, b.as_str().unwrap(), "{e}"),
            (Err(a), None) => assert_eq!(
                a,
                e["normalize_destination"]["error"]["message"]
                    .as_str()
                    .unwrap(),
                "{e}"
            ),
            _ => panic!("normalize_destination: {e}"),
        }
        let v = &e["validate"];
        let rs = addr::validate_address(t, &Network::MAINNET);
        match &rs {
            Validation::Valid(d) if d.kind == AddressKind::P2pk => {
                assert_eq!(v["type"], "p2pk", "{e}");
                assert_eq!(v["pubkey"].as_str().unwrap(), hex(&d.program), "{e}");
                assert_eq!(
                    v["iscompressed"].as_bool().unwrap(),
                    d.is_compressed(),
                    "{e}"
                );
            }
            Validation::P2pkError(err) => {
                assert_eq!(v["error"].as_str().unwrap(), err.message(), "{e}")
            }
            Validation::Valid(_) | Validation::Invalid => {
                assert!(v.get("error").is_none() && v["type"] != "p2pk", "{e}")
            }
        }
        let sc = match addr::script_for_address(t, &Network::MAINNET) {
            ScriptLookup::Script(s) => Some(hex(&s)),
            ScriptLookup::NotAnAddress => None,
        };
        assert_eq!(sc.as_deref(), e["script"].as_str(), "{e}");
    }
    assert!(ok >= 50 && bad >= 50, "valid {ok}, invalid {bad}");
    for e in g["checksums"].as_array().unwrap() {
        let got = desc::descriptor_checksum(e["text"].as_str().unwrap());
        assert_eq!(got.as_deref(), e["checksum"].as_str(), "{e}");
    }
    for e in g["scripts"].as_array().unwrap() {
        let k = unhex(e["key"].as_str().unwrap());
        let s = desc::p2pk_script(&k).unwrap();
        assert_eq!(hex(&s), e["script"].as_str().unwrap());
        assert_eq!(
            desc::pubkey_from_p2pk_script(&s)
                .map(|b| hex(&b))
                .as_deref(),
            e["back"].as_str()
        );
        assert_eq!(desc::p2pk_address(&k), e["text"].as_str().unwrap());
    }
}

#[test]
fn values_known_independently_of_the_reference() {
    // G, compressed and uncompressed: on the curve.
    let g_c = format!("02{G_X}");
    let g_u = format!("04{G_X}{G_Y}");
    assert_eq!(hex(&desc::parse_pubkey_hex(&g_c).unwrap()), g_c);
    assert_eq!(hex(&desc::parse_pubkey_hex(&g_u).unwrap()), g_u);
    assert!(desc::parse_pubkey_hex(TWO_G).is_ok());
    // the odd-parity twin of G (same x) is also on the curve; a nudged y is not
    assert!(desc::parse_pubkey_hex(&format!("03{G_X}")).is_ok());
    let y_plus_1 = G_Y.replace("d4b8", "d4b9");
    assert_eq!(
        desc::parse_pubkey_hex(&format!("04{G_X}{y_plus_1}")),
        Err(DescriptorError::NotOnCurve)
    );
    // y just below the prime is fine, y + p is not (checked before the equation, as `y >= p`)
    for (low, high) in LOW_Y.iter().zip(HIGH_Y) {
        assert_eq!(hex(&desc::parse_pubkey_hex(low).unwrap()), *low);
        assert_eq!(
            desc::parse_pubkey_hex(high),
            Err(DescriptorError::NotOnCurve)
        );
    }
    // the Bitcoin genesis key is a point of the curve, and its P2PK script is the one in that block: 41 <key> ac
    let k = desc::parse_pubkey_hex(SATOSHI).unwrap();
    assert_eq!(k.len(), 65);
    assert_eq!(
        hex(&desc::p2pk_script(&k).unwrap()),
        format!("41{SATOSHI}ac")
    );
    // the field prime: x = p and x = p - 1 ... x = p is outside the field (checked before the curve test)
    assert_eq!(
        desc::parse_pubkey_hex(&format!("02{P}")),
        Err(DescriptorError::XOutsideField)
    );
    // prefixes and lengths
    assert_eq!(
        desc::parse_pubkey_hex(&format!("06{G_X}{G_Y}")),
        Err(DescriptorError::Hybrid)
    );
    assert_eq!(
        desc::parse_pubkey_hex(&format!("05{G_X}")),
        Err(DescriptorError::CompressedPrefix(5))
    );
    assert_eq!(
        desc::parse_pubkey_hex(&format!("02{}", &G_X[..62])),
        Err(DescriptorError::KeyLength(32, 64))
    );
    assert_eq!(desc::parse_pubkey_hex(""), Err(DescriptorError::KeyEmpty));
    assert_eq!(
        desc::parse_p2pk_input(" \n"),
        Err(DescriptorError::EnterKey)
    );
    // the descriptor text form and its checksum (the reference's own docstring value; BIP-380 algorithm)
    assert_eq!(
        desc::descriptor_checksum(&format!("pk({g_c})")).as_deref(),
        Some("gn28ywm7")
    );
    assert_eq!(
        desc::parse_p2pk_input(&format!("pk({g_c})#gn28ywm7")).map(|b| hex(&b)),
        Ok(g_c.clone())
    );
    assert_eq!(
        desc::parse_p2pk_input(&format!("pk({g_c})#gn28ywm8")),
        Err(DescriptorError::ChecksumWrong)
    );
    // normalisation: any accepted spelling becomes pk(<lower-case hex>)
    assert_eq!(
        addr::normalize_destination(&format!("  {} ", g_c.to_uppercase())).unwrap(),
        format!("pk({g_c})")
    );
    // a bare key and a descriptor are both destinations; a plain address is only stripped
    assert_eq!(addr::destination_error(&g_c, &Network::MAINNET), None);
    assert_eq!(addr::normalize_destination("  Tabc ").unwrap(), "Tabc");
}
