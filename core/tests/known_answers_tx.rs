// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P2-02 / P2-04 known answers for the transaction codec, independent of the Python reference where possible.
//!
//! * The BITCOIN genesis coinbase (a standard transaction in the same wire shape) with its well-known txid: external evidence
//!   that the parser, the serializer and the `txid` byte order are right for the ordinary case. (It is not Tencoin data.)
//! * The Tencoin mainnet and testnet genesis coinbase transactions, with the txids pinned elsewhere (owner's note, Q-31).
//! * Hand-built conditional outputs: the wire bytes are written out here by hand from the layout of `tx.py`, then parsed.
mod common;
use common::*;
use tencoin_core::consensus::params::{GENESIS_COINBASE_TX_HASH_INTERNAL, MAX_LOCK_TIME};
use tencoin_core::consensus::params_testnet::TESTNET_GENESIS_COINBASE_TX_HEX;
use tencoin_core::consensus::tx::{parse_tx, Condition, TimeMode, TxError};

/// The Bitcoin genesis coinbase transaction (203 bytes) and its txid (public, widely published).
const BITCOIN_GENESIS_TX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";
const BITCOIN_GENESIS_TXID: &str =
    "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

const TENCOIN_GENESIS_TX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5b005468652054696d65732030312f4a616e2f323032362057686572652062616e6b732063686172676520746f20636865636b2062616c616e6365732c2054656e436f696e207072657365727665732076616c756520667265656c79ffffffff0100f2052a01000000160014318c6365a4e97b685f9750836cee4f2969c5be9000000000";

fn roundtrip(h: &str) -> tencoin_core::consensus::tx::Transaction {
    let raw = unhex(h);
    let (t, end) = parse_tx(&raw, 0).expect("parse");
    assert_eq!(end, raw.len(), "the whole buffer is one transaction");
    assert_eq!(t.serialize(), raw, "re-serialization is byte-identical");
    t
}

#[test]
fn bitcoin_genesis_coinbase_txid_is_the_published_one() {
    let t = roundtrip(BITCOIN_GENESIS_TX);
    assert_eq!(hex(&t.txid()), BITCOIN_GENESIS_TXID);
    assert_eq!(t.wtxid(), t.txid(), "no witness: wtxid == txid");
    assert!(t.is_coinbase());
    assert_eq!(t.vout.len(), 1);
    assert_eq!(t.vout[0].value, 5_000_000_000);
    assert_eq!(t.vout[0].script_pubkey.len(), 67);
}

#[test]
fn tencoin_genesis_coinbases_roundtrip_and_have_the_pinned_txids() {
    let t = roundtrip(TENCOIN_GENESIS_TX);
    assert_eq!(hex(&t.txid()), GENESIS_COINBASE_TX_HASH_INTERNAL); // Q-31: the display-order txid
    assert!(t.is_coinbase());
    assert_eq!(t.vin[0].script_sig.len(), 0x5b);
    let tn = roundtrip(TESTNET_GENESIS_COINBASE_TX_HEX);
    assert!(tn.is_coinbase());
    assert_eq!(tn.vout[0].value, 5_000_000_000);
}

/// version 1, one input (zero txid, vout 0, empty script, sequence 0), then the given output bytes, locktime 0
fn with_output(out: &[u8]) -> Vec<u8> {
    let mut b = vec![1, 0, 0, 0, 1];
    b.extend_from_slice(&[0; 32]);
    b.extend_from_slice(&[0; 4]);
    b.push(0);
    b.extend_from_slice(&[0; 4]);
    b.push(1);
    b.extend_from_slice(out);
    b.extend_from_slice(&[0; 4]);
    b
}

#[test]
fn hand_written_conditional_outputs_parse_to_the_documented_fields() {
    let value = 7_u64.to_le_bytes();
    let secret = [0xab_u8; 32];
    let script = [0x51_u8, 0x52];
    // C1: flag, time_mode, lock_time, script
    let mut o = value.to_vec();
    o.extend_from_slice(&[0xc1, 0x02]);
    o.extend_from_slice(&1_700_000_000_u64.to_le_bytes());
    o.push(2);
    o.extend_from_slice(&script);
    let (t, end) = parse_tx(&with_output(&o), 0).expect("C1");
    assert_eq!(end, with_output(&o).len());
    assert_eq!(
        t.vout[0].condition,
        Condition::TimeLock {
            time_mode: TimeMode::Timestamp,
            lock_time: 1_700_000_000
        }
    );
    assert_eq!(t.vout[0].script_pubkey, script);
    assert_eq!(t.serialize(), with_output(&o));
    // C2: flag, secret, script
    let mut o = value.to_vec();
    o.push(0xc2);
    o.extend_from_slice(&secret);
    o.push(2);
    o.extend_from_slice(&script);
    let (t, _) = parse_tx(&with_output(&o), 0).expect("C2");
    assert_eq!(
        t.vout[0].condition,
        Condition::HashLock {
            secret_hash: secret
        }
    );
    // C4: flag, secret, time_mode, expiry, refund (len+bytes), script; the reference keeps the expiry in `lock_time`
    let mut o = value.to_vec();
    o.push(0xc4);
    o.extend_from_slice(&secret);
    o.push(1);
    o.extend_from_slice(&500_u64.to_le_bytes());
    o.extend_from_slice(&[3, 0xaa, 0xbb, 0xcc]);
    o.push(2);
    o.extend_from_slice(&script);
    let (t, _) = parse_tx(&with_output(&o), 0).expect("C4");
    assert_eq!(
        t.vout[0].condition,
        Condition::HashLockExpiry {
            secret_hash: secret,
            time_mode: TimeMode::Height,
            expiry_time: 500,
            refund_script: vec![0xaa, 0xbb, 0xcc]
        }
    );
    assert_eq!(t.serialize(), with_output(&o));
    // C5: flag, time_mode, lock, secret, expiry, refund, script
    let mut o = value.to_vec();
    o.extend_from_slice(&[0xc5, 0x01]);
    o.extend_from_slice(&100_u64.to_le_bytes());
    o.extend_from_slice(&secret);
    o.extend_from_slice(&200_u64.to_le_bytes());
    o.extend_from_slice(&[1, 0x99]);
    o.push(2);
    o.extend_from_slice(&script);
    let (t, _) = parse_tx(&with_output(&o), 0).expect("C5");
    assert_eq!(t.vout[0].condition_flag(), 0xc5);
    assert_eq!(t.serialize(), with_output(&o));
}

#[test]
fn consensus_range_of_the_time_fields_is_inclusive_at_two_to_the_63_minus_1() {
    let mk = |lock: u64| {
        let mut o = 1_u64.to_le_bytes().to_vec();
        o.extend_from_slice(&[0xc1, 0x01]);
        o.extend_from_slice(&lock.to_le_bytes());
        o.push(0);
        with_output(&o)
    };
    assert!(parse_tx(&mk(MAX_LOCK_TIME), 0).is_ok());
    assert_eq!(
        parse_tx(&mk(MAX_LOCK_TIME + 1), 0).expect_err("range"),
        TxError::LockTimeRange(MAX_LOCK_TIME + 1)
    );
}

#[test]
fn the_error_class_is_always_value_error() {
    for h in ["", "0100", "01000000", "0100000001"] {
        let e = parse_tx(&unhex(h), 0).expect_err("fails");
        assert_eq!(e.error_kind(), "ValueError");
    }
}
