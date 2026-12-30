// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Named tests Q-08, Q-09, Q-14 to Q-18 and the boundary tests of `C1..C5` (P3 test list), with the expectations written by hand
//! from COMPATIBILITY.md sections 7 and 8 (not computed by any reference): the differential tests compare with Python, these
//! pin the rules themselves, so a shared mistake of both sides in the generator would still show here.
//!
//! Owner scripts that are not recognized (Q-08) are never signature-checked, so the rule outcome (time, preimage, path) is
//! observed without signatures.
mod common;
use common::*;
use tencoin_core::consensus::hash::sha256;
use tencoin_core::consensus::script::{self, SpentOutput};
use tencoin_core::consensus::spend::{self, Path, SpendContext, Spent};
use tencoin_core::consensus::tx::{parse_tx, Condition, TimeMode, Transaction, TxIn, TxOut};

/// An opaque owner script: unrecognized, so it is not signature-checked (Q-08).
const OPAQUE: [u8; 2] = [0x51, 0x51];
const REFUND: [u8; 3] = [0x51, 0x51, 0x51];

fn tx_with(script_sig: Vec<u8>, witness: Vec<Vec<u8>>) -> Transaction {
    let t = Transaction {
        version: 1,
        locktime: 0,
        has_witness: !witness.is_empty(),
        vin: vec![TxIn {
            prev_txid: [7; 32],
            vout: 0,
            script_sig,
            sequence: 0xffff_ffff,
            witness,
        }],
        vout: vec![TxOut {
            value: 1,
            script_pubkey: vec![0x51],
            condition: Condition::None,
        }],
    };
    parse_tx(&t.serialize(), 0).expect("own serialization").0
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut v = vec![u8::try_from(data.len()).expect("short")];
    v.extend_from_slice(data);
    v
}

fn spent(spk: &[u8], condition: Condition) -> Spent {
    Spent {
        script_pubkey: spk.to_vec(),
        value: 1_000,
        condition,
    }
}

fn at(mode: TimeMode, x: u64) -> SpendContext {
    // the clock the rule must NOT read is set to a value that would flip every verdict
    match mode {
        TimeMode::Height => SpendContext::in_block(x, u64::MAX),
        TimeMode::Timestamp => SpendContext::in_block(0, x),
    }
}

fn accepted(tx: &Transaction, s: &Spent, ctx: &SpendContext) -> bool {
    spend::verify_spend(tx, 0, s, ctx).expect("index").ok
}

// ------------------------------------------------------------------------------------------------ Q-08, Q-09

#[test]
fn q_08_unrecognized_spent_scripts_are_not_checked() {
    let tx = tx_with(vec![0xde, 0xad], vec![]);
    for spk in [
        vec![],
        vec![0x6a, 1, 2, 3],                      // OP_RETURN
        vec![0x51],                               // OP_1
        vec![0x76; 24],                           // 24 bytes
        [vec![0xa9, 0x14], vec![0; 20]].concat(), // 22 bytes, not a shape
    ] {
        let u = SpentOutput {
            script_pubkey: spk.clone(),
            value: 5,
            condition_flag: 0,
        };
        let v = script::verify_input_signature(&tx, 0, &u, None, None).expect("index");
        assert!(v.ok, "{spk:?} must pass without a check (Q-08)");
        // even an input index that does not exist: nothing is read
        let v = script::verify_input_signature(&tx, 9, &u, None, None).expect("no index read");
        assert!(v.ok);
    }
}

#[test]
fn q_09_recognized_shapes_fail_closed() {
    let tx = tx_with(vec![0xde, 0xad], vec![]);
    let mut p2pkh_like = vec![0x76, 0xa9];
    p2pkh_like.extend(vec![0_u8; 23]); // 25 bytes, starts 76 a9, is not a full P2PKH
    let shapes: Vec<Vec<u8>> = vec![
        p2pkh_like,
        [vec![0xa9], vec![0_u8; 22]].concat(), // 23 bytes starting a9
        [vec![0, 0x14], vec![0_u8; 20]].concat(), // P2WPKH
        [vec![0, 0x20], vec![0_u8; 32]].concat(), // P2WSH
        [vec![0x21], vec![2_u8; 33], vec![0xac]].concat(), // P2PK
    ];
    for spk in shapes {
        let u = SpentOutput {
            script_pubkey: spk.clone(),
            value: 5,
            condition_flag: 0,
        };
        let v = script::verify_input_signature(&tx, 0, &u, None, None).expect("index");
        assert!(
            !v.ok,
            "{spk:?} is recognized, so a spend without a valid signature fails"
        );
        assert_eq!(
            v.reason.as_deref(),
            Some(
                format!(
                    "Input 0 ({}:0): signature verification failed",
                    hex(&[7; 32])
                )
                .as_str()
            )
        );
        // a recognized script with an input index that does not exist is the reference's IndexError
        assert_eq!(
            script::verify_input_signature(&tx, 9, &u, None, None),
            Err("IndexError")
        );
    }
}

// ------------------------------------------------------------------------------------------------ Q-14, Q-15

#[test]
fn q_14_the_two_push_parsers_differ_on_a_truncated_push() {
    // `02 aa`: a push of two bytes with one byte present
    assert!(script::parse_push_operations(&[0x02, 0xaa]).is_empty());
    let tx = tx_with(vec![0x02, 0xaa], vec![]);
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &[0x76, 0xa9]).expect("index"),
        Some(vec![0xaa]),
        "the preimage locator keeps the truncated push"
    );
    // a length field cut short ends both scans
    let tx = tx_with(vec![0x01, 0x11, 0x4c], vec![]);
    assert_eq!(
        script::parse_push_operations(&[0x01, 0x11, 0x4c]),
        vec![vec![0x11]]
    );
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &[0x76, 0xa9]).expect("index"),
        Some(vec![0x11])
    );
    // a non-push opcode ends both scans
    let tx = tx_with(vec![0x01, 0x11, 0x51, 0x01, 0x22], vec![]);
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &[0x76, 0xa9]).expect("index"),
        Some(vec![0x11])
    );
}

#[test]
fn q_15_the_preimage_position_depends_on_the_shape_of_the_spent_script() {
    let (a, b, c) = (vec![0xa1], vec![0xb2], vec![0xc3]);
    let p2pkh = [vec![0x76, 0xa9, 0x14], vec![0; 20], vec![0x88, 0xac]].concat();
    let p2sh = [vec![0xa9, 0x14], vec![0; 20], vec![0x87]].concat();
    let p2wpkh = [vec![0, 0x14], vec![0; 20]].concat();
    let p2wsh = [vec![0, 0x20], vec![0; 32]].concat();
    let ss3 = [push(&a), push(&b), push(&c)].concat();
    // P2PKH and anything else without a witness: the LAST push
    let tx = tx_with(ss3.clone(), vec![]);
    for spk in [&p2pkh, &p2wpkh, &p2wsh, &vec![0x51]] {
        assert_eq!(
            spend::extract_hashlock_preimage(&tx, 0, spk).unwrap(),
            Some(c.clone())
        );
    }
    // classic P2SH: the second to last push
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &p2sh).unwrap(),
        Some(b.clone())
    );
    // with a witness: P2WPKH (and everything but P2WSH / nested P2WSH): the last item
    let tx = tx_with(vec![], vec![a.clone(), b.clone(), c.clone()]);
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &p2wpkh).unwrap(),
        Some(c.clone())
    );
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &p2sh).unwrap(),
        Some(c.clone())
    );
    // P2WSH: the second to last item
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &p2wsh).unwrap(),
        Some(b.clone())
    );
    // nested P2SH-P2WSH: a P2SH output whose script_sig is exactly one push of `00 20 <32 bytes>`
    let nested_ss = push(&[vec![0, 0x20], vec![9; 32]].concat());
    let tx = tx_with(nested_ss, vec![a.clone(), b.clone(), c.clone()]);
    assert_eq!(
        spend::extract_hashlock_preimage(&tx, 0, &p2sh).unwrap(),
        Some(b.clone())
    );
    // a one-item witness has no second to last item
    let tx = tx_with(vec![], vec![a]);
    assert_eq!(
        spend::find_hashlock_preimage(&tx, 0, &p2wsh).unwrap(),
        Err("HASHLOCK P2WSH: witness too short, preimage missing")
    );
    assert_eq!(
        spend::extract_c4_redeem_candidate(&tx, 0, &p2wsh).unwrap(),
        None
    );
    // an empty script_sig and no witness
    let tx = tx_with(vec![], vec![]);
    assert_eq!(
        spend::find_hashlock_preimage(&tx, 0, &p2pkh).unwrap(),
        Err("HASHLOCK: scriptSig is empty, preimage missing")
    );
    // a script_sig that starts with a non-push opcode has no items
    let tx = tx_with(vec![0x51, 0x01, 0x02], vec![]);
    assert_eq!(
        spend::find_hashlock_preimage(&tx, 0, &p2pkh).unwrap(),
        Err("HASHLOCK: no push items found in scriptSig")
    );
}

// ------------------------------------------------------------------------------------------------ Q-16

#[test]
fn q_16_the_c4_path_is_inferred_by_hashing_the_candidate() {
    let pre = vec![0x42; 32];
    let secret = sha256(&pre);
    let right = tx_with(push(&pre), vec![]);
    let wrong = tx_with(push(&[0x43; 32]), vec![]);
    let none = tx_with(vec![], vec![]);
    // the owner and the refund script are the SAME script: the path is still unambiguous
    for (tx, expected) in [
        (&right, Ok(Path::Redeem(pre.clone()))),
        (&wrong, Ok(Path::Refund)),
        (&none, Ok(Path::Refund)),
    ] {
        let r = spend::resolve_c4_spend_path(tx, 0, &OPAQUE, &secret, "C4").unwrap();
        assert_eq!(r, expected);
    }
    // a matching item of a size outside [1, 64] is "invalid", not a refund
    for size in [0_usize, 65, 100] {
        let big = vec![0x42; size];
        let tx = tx_with(
            if size == 0 {
                vec![0x00]
            } else {
                [vec![0x4c, size as u8], big.clone()].concat()
            },
            vec![],
        );
        let r = spend::resolve_c4_spend_path(&tx, 0, &OPAQUE, &sha256(&big), "C5").unwrap();
        assert_eq!(
            r,
            Err(format!(
                "C5 redeem preimage size {size} bytes outside consensus bounds [1, 64]"
            ))
        );
    }
}

// ------------------------------------------------------------------------------------------------ Q-17 and the boundaries

fn modes() -> [(TimeMode, &'static str); 2] {
    [
        (TimeMode::Height, "height"),
        (TimeMode::Timestamp, "timestamp"),
    ]
}

/// C4 at `expiry - 1, expiry, expiry + 1`: REDEEM up to and including the expiry, REFUND from `expiry + 1` (Q-17).
#[test]
fn q_17_c4_expiry_boundaries_in_both_time_modes() {
    let pre = vec![0x42; 32];
    let secret = sha256(&pre);
    let redeem = tx_with(push(&pre), vec![]);
    let refund = tx_with(push(&[0x01]), vec![]);
    for (mode, name) in modes() {
        let expiry = if mode == TimeMode::Height {
            500
        } else {
            1_800_000_000
        };
        let s = spent(
            &OPAQUE,
            Condition::HashLockExpiry {
                secret_hash: secret,
                time_mode: mode,
                expiry_time: expiry,
                refund_script: REFUND.to_vec(),
            },
        );
        for (x, redeem_ok, refund_ok) in [
            (expiry - 1, true, false),
            (expiry, true, false),
            (expiry + 1, false, true),
        ] {
            let ctx = at(mode, x);
            assert_eq!(
                accepted(&redeem, &s, &ctx),
                redeem_ok,
                "C4 redeem {name} {x}"
            );
            assert_eq!(
                accepted(&refund, &s, &ctx),
                refund_ok,
                "C4 refund {name} {x}"
            );
            // exact complements: never both valid, never both invalid
            assert_ne!(redeem_ok, refund_ok);
        }
    }
}

/// C5: LOCKED below the lock, REDEEM from the lock to the expiry (both inclusive), REFUND after the expiry.
#[test]
fn c5_zone_boundaries_in_both_time_modes() {
    let pre = vec![0x42; 32];
    let secret = sha256(&pre);
    let redeem = tx_with(push(&pre), vec![]);
    let refund = tx_with(push(&[0x01]), vec![]);
    for (mode, name) in modes() {
        let (lock, expiry) = if mode == TimeMode::Height {
            (100_u64, 500_u64)
        } else {
            (1_700_000_000, 1_800_000_000)
        };
        let s = spent(
            &OPAQUE,
            Condition::Full {
                time_mode: mode,
                lock_time: lock,
                secret_hash: secret,
                expiry_time: expiry,
                refund_script: REFUND.to_vec(),
            },
        );
        for (x, redeem_ok, refund_ok) in [
            (lock - 1, false, false),
            (lock, true, false),
            (lock + 1, true, false),
            (expiry - 1, true, false),
            (expiry, true, false),
            (expiry + 1, false, true),
        ] {
            let ctx = at(mode, x);
            assert_eq!(
                accepted(&redeem, &s, &ctx),
                redeem_ok,
                "C5 redeem {name} {x}"
            );
            assert_eq!(
                accepted(&refund, &s, &ctx),
                refund_ok,
                "C5 refund {name} {x}"
            );
        }
        // lock == expiry is a one-block window
        let one = spent(
            &OPAQUE,
            Condition::Full {
                time_mode: mode,
                lock_time: lock,
                secret_hash: secret,
                expiry_time: lock,
                refund_script: REFUND.to_vec(),
            },
        );
        assert!(!accepted(&redeem, &one, &at(mode, lock - 1)));
        assert!(accepted(&redeem, &one, &at(mode, lock)));
        assert!(!accepted(&redeem, &one, &at(mode, lock + 1)));
        assert!(accepted(&refund, &one, &at(mode, lock + 1)));
    }
}

/// C1 and C3: open from the lock on; C3 also needs the preimage. Q-18: the block's own timestamp, nothing like a median.
#[test]
fn q_18_c1_and_c3_time_locks_in_both_time_modes() {
    let pre = vec![0x42; 32];
    let secret = sha256(&pre);
    let with_pre = tx_with(push(&pre), vec![]);
    let without = tx_with(push(&[0x01]), vec![]);
    for (mode, name) in modes() {
        let lock = if mode == TimeMode::Height {
            100_u64
        } else {
            1_700_000_000
        };
        let c1 = spent(
            &OPAQUE,
            Condition::TimeLock {
                time_mode: mode,
                lock_time: lock,
            },
        );
        let c3 = spent(
            &OPAQUE,
            Condition::TimeLockHashLock {
                time_mode: mode,
                lock_time: lock,
                secret_hash: secret,
            },
        );
        for (x, open) in [(lock - 1, false), (lock, true), (lock + 1, true)] {
            let ctx = at(mode, x);
            assert_eq!(accepted(&without, &c1, &ctx), open, "C1 {name} {x}");
            assert_eq!(accepted(&with_pre, &c3, &ctx), open, "C3 {name} {x}");
            assert!(
                !accepted(&without, &c3, &ctx),
                "C3 needs the preimage {name} {x}"
            );
        }
        let v = spend::verify_spend(&without, 0, &c1, &at(mode, lock - 1)).unwrap();
        let text = if mode == TimeMode::Height {
            format!("TIMELOCK not satisfied: height {} < {lock}", lock - 1)
        } else {
            format!("TIMELOCK not satisfied: time {} < {lock}", lock - 1)
        };
        assert_eq!(v.reason, Some(text));
    }
}

/// C2: only the preimage matters; its size must be 1..=64 bytes.
#[test]
fn c2_preimage_rules_and_sizes() {
    let ctx = SpendContext::in_block(1, 1);
    for (size, ok) in [
        (0_usize, false),
        (1, true),
        (32, true),
        (64, true),
        (65, false),
    ] {
        let pre = vec![0x42; size];
        let tx = tx_with(
            if size == 0 {
                vec![0x00]
            } else {
                [vec![0x4c, size as u8], pre.clone()].concat()
            },
            vec![],
        );
        let c2 = spent(
            &OPAQUE,
            Condition::HashLock {
                secret_hash: sha256(&pre),
            },
        );
        assert_eq!(accepted(&tx, &c2, &ctx), ok, "size {size}");
        // a different secret never matches
        let other = spent(
            &OPAQUE,
            Condition::HashLock {
                secret_hash: sha256(b"other"),
            },
        );
        assert!(!accepted(&tx, &other, &ctx));
    }
}

/// A candidate transaction is judged for the next block by C4/C5, and for the tip by C1/C3 (the reference's two heights).
#[test]
fn candidate_context_uses_the_next_block_for_c4_c5_and_the_tip_for_c1_c3() {
    let pre = vec![0x42; 32];
    let secret = sha256(&pre);
    let redeem = tx_with(push(&pre), vec![]);
    let c4 = spent(
        &OPAQUE,
        Condition::HashLockExpiry {
            secret_hash: secret,
            time_mode: TimeMode::Height,
            expiry_time: 100,
            refund_script: REFUND.to_vec(),
        },
    );
    // tip 99: the next block is 100, the last redeem block; tip 100: the next block is 101, refund only
    assert!(accepted(&redeem, &c4, &SpendContext::candidate(99, 0)));
    assert!(!accepted(&redeem, &c4, &SpendContext::candidate(100, 0)));
    let c1 = spent(
        &OPAQUE,
        Condition::TimeLock {
            time_mode: TimeMode::Height,
            lock_time: 100,
        },
    );
    let none = tx_with(push(&[1]), vec![]);
    assert!(
        !accepted(&none, &c1, &SpendContext::candidate(99, 0)),
        "C1 reads the tip height, not tip + 1"
    );
    assert!(accepted(&none, &c1, &SpendContext::candidate(100, 0)));
}
