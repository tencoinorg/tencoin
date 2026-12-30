// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P1-07 known answers: the committed golden vectors `tests/vectors/address_golden.json` (generated from the frozen
//! reference by `oracle/make_address_golden.py`, which `--check` re-verifies) against the Rust implementation. These
//! tests do not start the oracle. Mainnet vectors are the reference's answers; testnet vectors are the reference CODE
//! with the owner's testnet constants substituted (no testnet reference exists).
mod common;
use common::*;
use serde_json::Value;
use tencoin_core::consensus::address::{
    self as addr, AddressKind, Network, ScriptLookup, Validation,
};

fn golden() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/address_golden.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("golden file")).expect("golden json")
}

fn net_of(v: &Value) -> Network {
    match v.as_str().unwrap() {
        "mainnet" => Network::MAINNET,
        "testnet" => Network::TESTNET,
        other => panic!("unknown net {other}"),
    }
}

#[test]
fn golden_encodings() {
    let g = golden();
    let mut n = 0;
    for e in g["encode"].as_array().unwrap() {
        let net = net_of(&e["net"]);
        let payload = unhex(e["payload"].as_str().unwrap());
        let got = match e["type"].as_str().unwrap() {
            "p2pkh" => addr::hash160_to_p2pkh_address(&payload, &net),
            "p2sh" => addr::hash160_to_p2sh_address(&payload, &net),
            "p2wpkh" | "p2wsh" => addr::hash160_to_bech32(&payload, net.hrp, 0).unwrap(),
            other => panic!("{other}"),
        };
        assert_eq!(got, e["address"].as_str().unwrap(), "{e}");
        n += 1;
    }
    assert_eq!(n, 20);
    // spot values that are worth seeing in the source: the all-zero hash160 on mainnet
    assert_eq!(
        addr::hash160_to_p2pkh_address(&[0; 20], &Network::MAINNET),
        "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
    );
    assert_eq!(
        addr::hash160_to_bech32(&[0; 20], "tc", 0).unwrap(),
        "tc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqp0lsrp"
    );
}

#[test]
fn golden_validation_and_scripts() {
    let g = golden();
    let (mut valid, mut invalid, mut p2pk) = (0, 0, 0);
    for e in g["validate"].as_array().unwrap() {
        let net = net_of(&e["net"]);
        let text = e["text"].as_str().unwrap();
        let r = &e["result"];
        let routed_to_p2pk = r["type"] == "p2pk" || r.get("error").is_some();
        let rs = addr::validate_address(text, &net);
        if routed_to_p2pk {
            p2pk += 1;
            match &rs {
                Validation::Valid(d) => {
                    assert_eq!(d.kind, AddressKind::P2pk, "{e}");
                    assert!(r["isvalid"].as_bool().unwrap(), "{e}");
                    assert_eq!(hex(&d.program), r["pubkey"].as_str().unwrap(), "{e}");
                    assert_eq!(
                        r["iscompressed"].as_bool().unwrap(),
                        d.is_compressed(),
                        "{e}"
                    );
                    assert_eq!(
                        format!("pk({})", hex(&d.program)),
                        r["address"].as_str().unwrap(),
                        "{e}"
                    );
                }
                Validation::P2pkError(err) => {
                    assert!(!r["isvalid"].as_bool().unwrap(), "{e}");
                    assert_eq!(err.message(), r["error"].as_str().unwrap(), "{e}");
                }
                Validation::Invalid => panic!("P2PK text judged plain invalid: {e}"),
            }
            let want = e["script"].as_str();
            let got = match addr::script_for_address(text, &net) {
                ScriptLookup::Script(s) => Some(hex(&s)),
                ScriptLookup::NotAnAddress => None,
            };
            assert_eq!(got.as_deref(), want, "{e}");
            continue;
        }
        match rs {
            Validation::Valid(d) => {
                valid += 1;
                assert!(r["isvalid"].as_bool().unwrap(), "{e}");
                let name = match d.kind {
                    AddressKind::P2pkh => "p2pkh",
                    AddressKind::P2sh => "p2sh",
                    AddressKind::P2wpkh => "p2wpkh",
                    AddressKind::P2wsh => "p2wsh",
                    AddressKind::P2pk => panic!("{e}"),
                };
                assert_eq!(r["type"].as_str().unwrap(), name, "{e}");
                let prog = r["hash160"]
                    .as_str()
                    .or(r["witness_program"].as_str())
                    .unwrap();
                assert_eq!(hex(&d.program), prog, "{e}");
            }
            Validation::Invalid => {
                invalid += 1;
                assert!(!r["isvalid"].as_bool().unwrap(), "{e}");
                assert_eq!(r["type"].as_str().unwrap(), "unknown", "{e}");
            }
            Validation::P2pkError(_) => panic!("unexpected P2PK routing: {e}"),
        }
        let want = e["script"].as_str();
        let got = match addr::script_for_address(text, &net) {
            ScriptLookup::Script(s) => Some(hex(&s)),
            ScriptLookup::NotAnAddress => None,
        };
        assert_eq!(got.as_deref(), want, "{e}");
    }
    assert!(
        valid >= 8 && invalid >= 20 && p2pk >= 2,
        "valid {valid}, invalid {invalid}, p2pk {p2pk}"
    );
}

#[test]
fn golden_base58_bech32_and_scripts() {
    let g = golden();
    for e in g["b58_decode"].as_array().unwrap() {
        let text = e["text"].as_str().unwrap();
        let r = &e["result"];
        match addr::b58_decode(text) {
            Ok(b) => assert_eq!(r["hex"].as_str().unwrap(), hex(&b), "{e}"),
            Err(err) => {
                assert_eq!(
                    r["error"]["type"].as_str().unwrap(),
                    err.error_kind(),
                    "{e}"
                );
                if let Some(m) = err.value_error_message() {
                    assert_eq!(r["error"]["message"].as_str().unwrap(), m, "{e}");
                }
            }
        }
    }
    for e in g["bech32_decode"].as_array().unwrap() {
        let r = &e["result"];
        let want = r["hrp"]
            .as_str()
            .map(|h| (h.to_string(), r["data"].as_str().unwrap().to_string()));
        let got = addr::bech32_decode(e["text"].as_str().unwrap()).map(|(h, d)| (h, hex(&d)));
        assert_eq!(got, want, "{e}");
    }
    for e in g["scripts"].as_array().unwrap() {
        let got =
            addr::extract_hash160_from_script(&unhex(e["hex"].as_str().unwrap())).map(|h| hex(&h));
        assert_eq!(got.as_deref(), e["hash160"].as_str(), "{e}");
    }
}

#[test]
fn base58_known_answers_from_outside_the_reference() {
    // Plain Base58Check with a widely published Bitcoin value (version 0x00, hash160 62e907b1...8f18, checksum c29b7d93).
    let d = addr::b58_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
    assert_eq!(
        hex(&d),
        "0062e907b15cbf27d5425399ebf6f0fb50ebb88f18c29b7d93"
    );
    assert_eq!(addr::b58_encode(&d), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    // BIP-173 test vector (the checksum constant is 1): a valid empty-program string decodes to nothing in the reference
    assert_eq!(addr::bech32_decode("A12UEL5L"), None);
    // BIP-173 valid address: HRP bc, witness version 0, 20-byte program; the reference accepts it for decoding, the
    // HRP is then simply not the network's, so it is not a Tencoin address
    let (hrp, prog) = addr::bech32_decode("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap();
    assert_eq!(hrp, "bc");
    assert_eq!(hex(&prog), "751e76e8199196d454941c45d1b3a323f1433bd6");
    assert_eq!(
        addr::validate_address(
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            &Network::MAINNET
        ),
        Validation::Invalid
    );
}
