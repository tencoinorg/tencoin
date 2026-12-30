// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! There is no script interpreter in Tencoin: a fixed list of templates, each with dedicated code, and every spend of anything
//! else is NOT checked.

use super::ecdsa;
use super::hash::{hash160, sha256};
use super::sighash::{bip143_digest, legacy_digest};
use super::tx::Transaction;

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;
/// `HASHLOCK_FLAGS`: the outputs whose spend carries a preimage (`C2`, `C3`).
const HASHLOCK_FLAGS: [u8; 2] = [0xc2, 0xc3];

/// `parse_push_operations`: the pushed items of the front of a script. Stops (returning what it has) at the first non-push
/// opcode, at a length field cut short, or at a push that runs past the end (that truncated push is DROPPED). Never fails.
#[must_use]
pub fn parse_push_operations(script: &[u8]) -> Vec<Vec<u8>> {
    let mut items = Vec::new();
    let mut off = 0_usize;
    while off < script.len() {
        let Some(&opcode) = script.get(off) else {
            return items;
        };
        off = off.saturating_add(1);
        let push_size: usize = match opcode {
            OP_PUSHDATA1 => {
                let Some(&b) = script.get(off) else {
                    return items;
                };
                off = off.saturating_add(1);
                usize::from(b)
            }
            OP_PUSHDATA2 => {
                let Some(b) = script.get(off..off.saturating_add(2)) else {
                    return items;
                };
                off = off.saturating_add(2);
                match <[u8; 2]>::try_from(b) {
                    Ok(a) => usize::from(u16::from_le_bytes(a)),
                    Err(_) => return items,
                }
            }
            OP_PUSHDATA4 => {
                let Some(b) = script.get(off..off.saturating_add(4)) else {
                    return items;
                };
                off = off.saturating_add(4);
                match <[u8; 4]>::try_from(b) {
                    Ok(a) => match usize::try_from(u32::from_le_bytes(a)) {
                        Ok(n) => n,
                        Err(_) => return items,
                    },
                    Err(_) => return items,
                }
            }
            0x00..=0x4b => usize::from(opcode),
            _ => return items,
        };
        let Some(end) = off.checked_add(push_size) else {
            return items;
        };
        let Some(data) = script.get(off..end) else {
            return items;
        };
        off = end;
        items.push(data.to_vec());
    }
    items
}

/// Anything else is not enforced.
#[must_use]
pub fn is_recognized_script(spk: &[u8]) -> bool {
    let first = spk.first().copied();
    let second = spk.get(1).copied();
    let last = spk.last().copied();
    match spk.len() {
        25 => first == Some(OP_DUP) && second == Some(OP_HASH160),
        23 => first == Some(OP_HASH160),
        22 => first == Some(OP_0) && second == Some(0x14),
        34 => first == Some(OP_0) && second == Some(0x20),
        35 => first == Some(0x21) && last == Some(OP_CHECKSIG),
        67 => first == Some(0x41) && last == Some(OP_CHECKSIG),
        _ => false,
    }
}

/// `sig[-1]` (0 for an empty signature) and `sig[:-1]`.
fn split_sig(sig: &[u8]) -> (u8, &[u8]) {
    match sig.split_last() {
        Some((last, rest)) => (*last, rest),
        None => (0, sig),
    }
}

fn verify_digest(sig_der: &[u8], pubkey: &[u8], digest: Option<[u8; 32]>) -> bool {
    digest.is_some_and(|d| ecdsa::verify_signature(sig_der, pubkey, &d))
}

pub(crate) fn is_p2pkh_shape(s: &[u8]) -> bool {
    s.len() == 25
        && s.first() == Some(&OP_DUP)
        && s.get(1) == Some(&OP_HASH160)
        && s.get(2) == Some(&0x14)
        && s.get(23) == Some(&OP_EQUALVERIFY)
        && s.get(24) == Some(&OP_CHECKSIG)
}

fn p2pkh_hash(s: &[u8]) -> &[u8] {
    s.get(3..23).unwrap_or(&[])
}

/// `verify_p2pkh_script`.
#[must_use]
pub fn verify_p2pkh_script(
    script_sig: &[u8],
    script_pubkey: &[u8],
    tx: &Transaction,
    input_index: usize,
) -> bool {
    if !is_p2pkh_shape(script_pubkey) {
        return false;
    }
    let pushes = parse_push_operations(script_sig);
    let (Some(sig), Some(pubkey)) = (pushes.first(), pushes.get(1)) else {
        return false;
    };
    if hash160(pubkey).as_slice() != p2pkh_hash(script_pubkey) {
        return false;
    }
    let (sighash, der) = split_sig(sig);
    let digest = legacy_digest(tx, input_index, script_pubkey, sighash);
    ecdsa::verify_signature(der, pubkey, &digest)
}

/// `verify_multisig_script(stack, redeem_script, tx, input_index, use_bip143, prev_value)`.
#[must_use]
pub fn verify_multisig_script(
    stack: &[Vec<u8>],
    redeem: &[u8],
    tx: &Transaction,
    input_index: usize,
    use_bip143: bool,
    prev_value: u64,
) -> bool {
    let Some(&first) = redeem.first() else {
        return false;
    };
    if !(OP_1..=OP_16).contains(&first) {
        return false;
    }
    let m = usize::from(first.saturating_sub(OP_1)).saturating_add(1);
    let mut off = 1_usize;
    let mut pubkeys: Vec<&[u8]> = Vec::new();
    while off < redeem.len() {
        let Some(&opcode) = redeem.get(off) else {
            return false;
        };
        if (OP_1..=OP_16).contains(&opcode) {
            break;
        }
        off = off.saturating_add(1);
        let push_size: usize = match opcode {
            0x00..=0x4b => usize::from(opcode),
            OP_PUSHDATA1 => {
                let Some(&b) = redeem.get(off) else {
                    return false;
                };
                off = off.saturating_add(1);
                usize::from(b)
            }
            OP_PUSHDATA2 => {
                let Some(b) = redeem.get(off..off.saturating_add(2)) else {
                    return false;
                };
                off = off.saturating_add(2);
                match <[u8; 2]>::try_from(b) {
                    Ok(a) => usize::from(u16::from_le_bytes(a)),
                    Err(_) => return false,
                }
            }
            _ => return false,
        };
        let Some(end) = off.checked_add(push_size) else {
            return false;
        };
        let Some(key) = redeem.get(off..end) else {
            return false;
        };
        off = end;
        pubkeys.push(key);
    }
    let Some(&n_opcode) = redeem.get(off) else {
        return false;
    };
    if !(OP_1..=OP_16).contains(&n_opcode) {
        return false;
    }
    let n = usize::from(n_opcode.saturating_sub(OP_1)).saturating_add(1);
    off = off.saturating_add(1);
    if redeem.get(off) != Some(&OP_CHECKMULTISIG) {
        return false;
    }
    if pubkeys.len() != n || m > n {
        return false;
    }
    let signatures: Vec<&Vec<u8>> = stack.iter().filter(|s| !s.is_empty()).collect();
    if signatures.len() < m {
        return false;
    }
    let mut valid = 0_usize;
    let mut key_idx = 0_usize;
    for (sig_idx, sig) in signatures.iter().enumerate() {
        let (sighash, der) = split_sig(sig);
        let mut matched = false;
        while let Some(pubkey) = pubkeys.get(key_idx) {
            key_idx = key_idx.saturating_add(1);
            let digest = if use_bip143 {
                bip143_digest(tx, input_index, redeem, prev_value, sighash)
            } else {
                Some(legacy_digest(tx, input_index, redeem, sighash))
            };
            if verify_digest(der, pubkey, digest) {
                valid = valid.saturating_add(1);
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
        let remaining_sigs = signatures.len().saturating_sub(sig_idx.saturating_add(1));
        let remaining_keys = pubkeys.len().saturating_sub(key_idx);
        if remaining_keys < remaining_sigs {
            return false;
        }
    }
    valid >= m
}

/// `verify_p2wpkh_script`.
#[must_use]
pub fn verify_p2wpkh_script(
    witness: &[Vec<u8>],
    script_pubkey: &[u8],
    tx: &Transaction,
    input_index: usize,
    prev_value: u64,
    is_hashlock: bool,
) -> bool {
    if script_pubkey.len() != 22
        || script_pubkey.first() != Some(&OP_0)
        || script_pubkey.get(1) != Some(&0x14)
    {
        return false;
    }
    let pubkey_hash = script_pubkey.get(2..22).unwrap_or(&[]);
    if witness.len() != if is_hashlock { 3 } else { 2 } {
        return false;
    }
    let (Some(sig), Some(pubkey)) = (witness.first(), witness.get(1)) else {
        return false;
    };
    if hash160(pubkey).as_slice() != pubkey_hash || sig.is_empty() {
        return false;
    }
    let (sighash, der) = split_sig(sig);
    let mut code = vec![OP_DUP, OP_HASH160, 0x14];
    code.extend_from_slice(pubkey_hash);
    code.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
    verify_digest(
        der,
        pubkey,
        bip143_digest(tx, input_index, &code, prev_value, sighash),
    )
}

/// `verify_p2wsh_script`.
#[must_use]
pub fn verify_p2wsh_script(
    witness: &[Vec<u8>],
    script_pubkey: &[u8],
    tx: &Transaction,
    input_index: usize,
    prev_value: u64,
    is_hashlock: bool,
) -> bool {
    if script_pubkey.len() != 34
        || script_pubkey.first() != Some(&OP_0)
        || script_pubkey.get(1) != Some(&0x20)
    {
        return false;
    }
    let expected = script_pubkey.get(2..34).unwrap_or(&[]);
    let Some((witness_script, args)) = witness.split_last() else {
        return false;
    };
    if sha256(witness_script).as_slice() != expected {
        return false;
    }
    let mut args: &[Vec<u8>] = args;
    if is_hashlock {
        let Some((_preimage, rest)) = args.split_last() else {
            return false;
        };
        args = rest;
    }
    let ws: &[u8] = witness_script;
    // 1) m-of-n multisig
    if ws.last() == Some(&OP_CHECKMULTISIG) {
        return verify_multisig_script(args, ws, tx, input_index, true, prev_value);
    }
    // 2) P2PKH inside P2WSH
    if is_p2pkh_shape(ws) {
        let (Some(sig), Some(pubkey)) = (args.first(), args.get(1)) else {
            return false;
        };
        if hash160(pubkey).as_slice() != p2pkh_hash(ws) || sig.is_empty() {
            return false;
        }
        let (sighash, der) = split_sig(sig);
        return verify_digest(
            der,
            pubkey,
            bip143_digest(tx, input_index, ws, prev_value, sighash),
        );
    }
    // 3) P2PK inside P2WSH
    if (ws.len() == 35 && ws.first() == Some(&0x21) && ws.last() == Some(&OP_CHECKSIG))
        || (ws.len() == 67 && ws.first() == Some(&0x41) && ws.last() == Some(&OP_CHECKSIG))
    {
        let Some(sig) = args.first() else {
            return false;
        };
        if sig.is_empty() {
            return false;
        }
        let pubkey = ws.get(1..ws.len().saturating_sub(1)).unwrap_or(&[]);
        let (sighash, der) = split_sig(sig);
        return verify_digest(
            der,
            pubkey,
            bip143_digest(tx, input_index, ws, prev_value, sighash),
        );
    }
    // 4) generic single signature: any script ending in OP_CHECKSIG (the key is NOT tied to the script)
    if ws.last() == Some(&OP_CHECKSIG) {
        let (Some(sig), Some(pubkey)) = (args.first(), args.get(1)) else {
            return false;
        };
        if sig.is_empty() {
            return false;
        }
        let (sighash, der) = split_sig(sig);
        return verify_digest(
            der,
            pubkey,
            bip143_digest(tx, input_index, ws, prev_value, sighash),
        );
    }
    false
}

/// `verify_p2sh_script` (classic P2SH, nested P2WPKH, nested P2WSH, multisig and P2PKH redeem scripts).
#[must_use]
pub fn verify_p2sh_script(
    script_sig: &[u8],
    script_pubkey: &[u8],
    tx: &Transaction,
    input_index: usize,
    witness: &[Vec<u8>],
    prev_value: u64,
    is_hashlock: bool,
) -> bool {
    if script_pubkey.len() != 23
        || script_pubkey.first() != Some(&OP_HASH160)
        || script_pubkey.get(1) != Some(&0x14)
        || script_pubkey.get(22) != Some(&OP_EQUAL)
    {
        return false;
    }
    let want = script_pubkey.get(2..22).unwrap_or(&[]);
    let pushes = parse_push_operations(script_sig);
    let Some((redeem, sig_stack)) = pushes.split_last() else {
        return false;
    };
    if hash160(redeem).as_slice() != want {
        return false;
    }
    // nested P2WPKH is tested BEFORE multisig (the last byte of the 22-byte program is part of a hash)
    if redeem.len() == 22 && redeem.first() == Some(&OP_0) && redeem.get(1) == Some(&0x14) {
        if witness.is_empty() {
            return false;
        }
        return verify_p2wpkh_script(witness, redeem, tx, input_index, prev_value, is_hashlock);
    }
    if redeem.len() == 34 && redeem.first() == Some(&OP_0) && redeem.get(1) == Some(&0x20) {
        if witness.is_empty() {
            return false;
        }
        if is_hashlock && pushes.len() != 1 {
            return false;
        }
        return verify_p2wsh_script(witness, redeem, tx, input_index, prev_value, is_hashlock);
    }
    let mut sig_stack: &[Vec<u8>] = sig_stack;
    if is_hashlock {
        let Some((_preimage, rest)) = sig_stack.split_last() else {
            return false;
        };
        sig_stack = rest;
    }
    if redeem.last() == Some(&OP_CHECKMULTISIG) {
        return verify_multisig_script(sig_stack, redeem, tx, input_index, false, 0);
    }
    if is_p2pkh_shape(redeem) {
        let (Some(sig), Some(pubkey)) = (sig_stack.first(), sig_stack.get(1)) else {
            return false;
        };
        if hash160(pubkey).as_slice() != p2pkh_hash(redeem) {
            return false;
        }
        let (sighash, der) = split_sig(sig);
        let digest = legacy_digest(tx, input_index, redeem, sighash);
        return ecdsa::verify_signature(der, pubkey, &digest);
    }
    false
}

/// `verify_transaction_script`: routes by the shape of the spent script. `condition_flag` is the flag of the spent output;
/// `is_hashlock_override` is set by the caller for `C4`/`C5` (the resolved path decides whether a preimage is present).
#[must_use]
pub fn verify_transaction_script(
    tx: &Transaction,
    input_index: usize,
    prev_spk: &[u8],
    witness: &[Vec<u8>],
    prev_value: u64,
    condition_flag: u8,
    is_hashlock_override: Option<bool>,
) -> bool {
    let Some(txin) = tx.vin.get(input_index) else {
        return false;
    };
    let script_sig: &[u8] = &txin.script_sig;
    let is_hashlock =
        is_hashlock_override.unwrap_or_else(|| HASHLOCK_FLAGS.contains(&condition_flag));
    let first = prev_spk.first().copied();
    let last = prev_spk.last().copied();
    match prev_spk.len() {
        25 if first == Some(OP_DUP) => verify_p2pkh_script(script_sig, prev_spk, tx, input_index),
        23 if first == Some(OP_HASH160) => verify_p2sh_script(
            script_sig,
            prev_spk,
            tx,
            input_index,
            witness,
            prev_value,
            is_hashlock,
        ),
        22 if first == Some(OP_0) && prev_spk.get(1) == Some(&0x14) => {
            !witness.is_empty()
                && verify_p2wpkh_script(witness, prev_spk, tx, input_index, prev_value, is_hashlock)
        }
        34 if first == Some(OP_0) && prev_spk.get(1) == Some(&0x20) => {
            !witness.is_empty()
                && verify_p2wsh_script(witness, prev_spk, tx, input_index, prev_value, is_hashlock)
        }
        35 | 67
            if last == Some(OP_CHECKSIG)
                && first == Some(if prev_spk.len() == 35 { 0x21 } else { 0x41 }) =>
        {
            let pushes = parse_push_operations(script_sig);
            let Some(sig) = pushes.first() else {
                return false;
            };
            if sig.is_empty() {
                return false;
            }
            let (sighash, der) = split_sig(sig);
            let pubkey = prev_spk
                .get(1..prev_spk.len().saturating_sub(1))
                .unwrap_or(&[]);
            let digest = legacy_digest(tx, input_index, prev_spk, sighash);
            ecdsa::verify_signature(der, pubkey, &digest)
        }
        _ => false,
    }
}

/// The part of a UTXO row the signature check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentOutput {
    pub script_pubkey: Vec<u8>,
    pub value: u64,
    pub condition_flag: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputVerdict {
    pub ok: bool,
    pub reason: Option<String>,
}

/// `verify_input_signature(tx, input_index, utxo, script_override, is_hashlock_override)`.
///
/// A spent script that is not recognized passes WITHOUT any check, even with an input index past the inputs.
///
/// # Errors
/// `Err("IndexError")` when the script is recognized and `input_index` is not an input.
pub fn verify_input_signature(
    tx: &Transaction,
    input_index: usize,
    utxo: &SpentOutput,
    script_override: Option<&[u8]>,
    is_hashlock_override: Option<bool>,
) -> Result<InputVerdict, &'static str> {
    let spk: &[u8] = script_override.unwrap_or(&utxo.script_pubkey);
    if !is_recognized_script(spk) {
        return Ok(InputVerdict {
            ok: true,
            reason: None,
        });
    }
    let txin = tx.vin.get(input_index).ok_or("IndexError")?;
    if verify_transaction_script(
        tx,
        input_index,
        spk,
        &txin.witness,
        utxo.value,
        utxo.condition_flag,
        is_hashlock_override,
    ) {
        return Ok(InputVerdict {
            ok: true,
            reason: None,
        });
    }
    let txid: String = txin.prev_txid.iter().map(|b| format!("{b:02x}")).collect();
    Ok(InputVerdict {
        ok: false,
        reason: Some(format!(
            "Input {input_index} ({txid}:{}): signature verification failed",
            txin.vout
        )),
    })
}
