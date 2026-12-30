// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! *  A spent script of an unknown shape is not spendable.
//! * No unused data: the witness has exactly the items its script reads, and a SegWit input has no `scriptSig` of its own, so
//!   that nobody else can change the transaction id or pad the transaction.

use super::script::{is_p2pkh_shape, is_recognized_script, parse_push_operations};
use super::tx::TxIn;

/// From this block on, these rules and the duplicate-output rule are part of consensus. No earlier block of the chain breaks
/// them.
pub const STRICT_RULES_ACTIVATION_HEIGHT: u64 = 1;

const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;

fn is_program(script: &[u8], len: u8) -> bool {
    script.len() == usize::from(len) + 2 && script.first() == Some(&0) && script.get(1) == Some(&len)
}

fn check_wsh(witness: &[Vec<u8>], hashlock: bool) -> Result<(), &'static str> {
    let Some((script, mut args)) = witness.split_last() else {
        return Err("empty witness");
    };
    if hashlock {
        let Some((_preimage, rest)) = args.split_last() else {
            return Err("missing preimage");
        };
        args = rest;
    }
    let p2pk = (script.len() == 35 && script.first() == Some(&0x21) || script.len() == 67 && script.first() == Some(&0x41)) && script.last() == Some(&OP_CHECKSIG);
    let expected = if script.last() == Some(&OP_CHECKMULTISIG) {
        // m signatures, with or without the empty "dummy" item in front
        if args.first().is_some_and(Vec::is_empty) {
            args = args.get(1..).unwrap_or(&[]);
        }
        if args.iter().any(Vec::is_empty) {
            return Err("unused data in the witness");
        }
        usize::from(script.first().copied().unwrap_or(0).saturating_sub(0x50))
    } else if is_p2pkh_shape(script) {
        2
    } else if p2pk {
        1
    } else {
        return Err("the witness script does not name its key (only multisig, P2PKH and P2PK scripts can be spent)");
    };
    if args.len() == expected { Ok(()) } else { Err("unused data in the witness") }
}

/// Checks the shape of one input against `script`, the script whose signature rules apply to it (the spent output's, or the one
/// a conditional path selected). Signatures themselves are checked by [`super::script::verify_input_signature`].
///
/// # Errors
/// Why the input is refused.
pub fn check_strict(input: &TxIn, script: &[u8], hashlock: bool) -> Result<(), &'static str> {
    if !is_recognized_script(script) {
        return Err("the spent script is of an unknown type: no signature can prove ownership of it");
    }
    let extra = usize::from(hashlock);
    let no_script_sig = || if input.script_sig.is_empty() { Ok(()) } else { Err("a SegWit input must have an empty scriptSig") };
    if is_program(script, 20) {
        no_script_sig()?;
        return if input.witness.len() == 2 + extra { Ok(()) } else { Err("unused data in the witness") };
    }
    if is_program(script, 32) {
        no_script_sig()?;
        return check_wsh(&input.witness, hashlock);
    }
    if script.len() == 23 {
        let pushes = parse_push_operations(&input.script_sig);
        if let Some(redeem) = pushes.last().filter(|r| is_program(r, 20) || is_program(r, 32)) {
            // nested SegWit: the scriptSig is the one push of the redeem script and nothing else
            if input.script_sig.len() != redeem.len() + 1 || input.script_sig.get(1..) != Some(redeem.as_slice()) {
                return Err("a nested SegWit input must push its redeem script and nothing else");
            }
            return if redeem.len() == 34 {
                check_wsh(&input.witness, hashlock)
            } else if input.witness.len() == 2 + extra {
                Ok(())
            } else {
                Err("unused data in the witness")
            };
        }
    }
    if input.witness.is_empty() { Ok(()) } else { Err("an input without SegWit must not carry a witness") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(script_sig: Vec<u8>, witness: Vec<Vec<u8>>) -> TxIn {
        TxIn { prev_txid: [1; 32], vout: 0, script_sig, sequence: u32::MAX, witness }
    }

    fn p2wpkh() -> Vec<u8> {
        [vec![0, 20], vec![7; 20]].concat()
    }

    fn p2wsh() -> Vec<u8> {
        [vec![0, 32], vec![7; 32]].concat()
    }

    #[test]
    fn unknown_scripts_cannot_be_spent() {
        for script in [vec![0x51], Vec::new(), vec![0x6a, 1, 2]] {
            assert!(check_strict(&input(Vec::new(), Vec::new()), &script, false).is_err());
        }
    }

    #[test]
    fn a_custom_witness_script_cannot_be_opened_with_a_foreign_key() {
        let custom = vec![0x75, OP_CHECKSIG];
        assert!(check_strict(&input(Vec::new(), vec![vec![1; 71], vec![2; 33], custom]), &p2wsh(), false).is_err());
    }

    #[test]
    fn padding_and_script_sig_are_refused_on_segwit() {
        let honest = vec![vec![1; 71], vec![2; 33]];
        assert!(check_strict(&input(Vec::new(), honest.clone()), &p2wpkh(), false).is_ok());
        let mut padded = honest.clone();
        padded.push(vec![0; 4000]);
        assert!(check_strict(&input(Vec::new(), padded), &p2wpkh(), false).is_err());
        assert!(check_strict(&input(vec![1, 0], honest), &p2wpkh(), false).is_err());
    }

    #[test]
    fn honest_multisig_and_legacy_inputs_pass() {
        let ms = vec![0x52, 1, 9, 1, 9, 0x52, OP_CHECKMULTISIG];
        let w = vec![Vec::new(), vec![1; 71], vec![1; 71], ms.clone()];
        assert!(check_strict(&input(Vec::new(), w), &p2wsh(), false).is_ok());
        let p2pkh = [vec![0x76, 0xa9, 20], vec![7; 20], vec![0x88, 0xac]].concat();
        assert!(check_strict(&input(vec![1, 2], Vec::new()), &p2pkh, false).is_ok());
        assert!(check_strict(&input(vec![1, 2], vec![vec![0]]), &p2pkh, false).is_err());
    }
}
