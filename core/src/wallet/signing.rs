// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::ec;
use crate::consensus::hash::hash160;
use crate::consensus::sighash::{bip143_digest, legacy_digest};
use crate::consensus::tx::Transaction;

/// `SIGHASH_ALL`.
pub const SIGHASH_ALL: u8 = 1;

/// `SigningError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignError(pub String);

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignError {}

#[must_use]
pub fn push_data(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    match data.len() {
        n if n <= 0x4b => out.push(n as u8),
        n if n <= 0xff => out.extend_from_slice(&[0x4c, n as u8]),
        n if n <= 0xffff => {
            out.push(0x4d);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        n => {
            out.push(0x4e);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
    out.extend_from_slice(data);
    out
}

fn pubkey_of(privkey: &[u8]) -> Result<Vec<u8>, SignError> {
    ec::privkey_to_pubkey(privkey, true).map_err(|e| SignError(e.0))
}

fn der_with_type(privkey: &[u8], digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
    let mut sig = ec::sign(privkey, digest).map_err(|e| SignError(e.0))?;
    sig.push(SIGHASH_ALL);
    Ok(sig)
}

fn check_index(tx: &Transaction, i: usize) -> Result<(), SignError> {
    if i < tx.vin.len() {
        Ok(())
    } else {
        Err(SignError(format!("Failed to sign input {i}: no such input")))
    }
}

/// The `76 a9 14 <hash160> 88 ac` script code of a key.
fn p2pkh_script(pubkey: &[u8]) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&hash160(pubkey));
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

/// # Errors
/// A bad key or input index.
pub fn sign_p2pkh_input(tx: &mut Transaction, i: usize, privkey: &[u8], script_pubkey: &[u8]) -> Result<(), SignError> {
    check_index(tx, i)?;
    let pubkey = pubkey_of(privkey)?;
    let digest = legacy_digest(tx, i, script_pubkey, SIGHASH_ALL);
    let sig = der_with_type(privkey, &digest)?;
    let mut script_sig = push_data(&sig);
    script_sig.extend_from_slice(&push_data(&pubkey));
    tx.vin[i].script_sig = script_sig;
    tx.vin[i].witness = Vec::new();
    Ok(())
}

fn witness_for(tx: &Transaction, i: usize, privkey: &[u8], value: u64) -> Result<Vec<Vec<u8>>, SignError> {
    check_index(tx, i)?;
    let pubkey = pubkey_of(privkey)?;
    let code = p2pkh_script(&pubkey);
    let digest = bip143_digest(tx, i, &code, value, SIGHASH_ALL).ok_or_else(|| SignError(format!("Failed to sign input {i}: no such input")))?;
    Ok(vec![der_with_type(privkey, &digest)?, pubkey])
}

/// # Errors
/// A bad key or input index.
pub fn sign_p2wpkh_input(tx: &mut Transaction, i: usize, privkey: &[u8], value: u64) -> Result<(), SignError> {
    let w = witness_for(tx, i, privkey, value)?;
    tx.vin[i].witness = w;
    tx.vin[i].script_sig = Vec::new();
    tx.has_witness = true;
    Ok(())
}

/// P2SH-P2WPKH: `scriptSig = push(0 <20 byte hash>)`, `witness = [sig, pubkey]`.
///
/// # Errors
/// A bad key or input index.
pub fn sign_p2sh_p2wpkh_input(tx: &mut Transaction, i: usize, privkey: &[u8], value: u64) -> Result<(), SignError> {
    let w = witness_for(tx, i, privkey, value)?;
    let mut program = vec![0x00, 0x14];
    program.extend_from_slice(&hash160(&w[1]));
    tx.vin[i].script_sig = push_data(&program);
    tx.vin[i].witness = w;
    tx.has_witness = true;
    Ok(())
}

/// Sign one input of a wallet address of the given type.
///
/// # Errors
/// An unknown type, a bad key or input index.
pub fn sign_standard_input(
    tx: &mut Transaction,
    i: usize,
    addr_type: &str,
    privkey: &[u8],
    script_pubkey: &[u8],
    value: u64,
) -> Result<(), SignError> {
    match addr_type {
        "p2pkh" => sign_p2pkh_input(tx, i, privkey, script_pubkey),
        "p2wpkh" => sign_p2wpkh_input(tx, i, privkey, value),
        "p2sh" => sign_p2sh_p2wpkh_input(tx, i, privkey, value),
        other => Err(SignError(format!("UTXO {i} has unsupported address type: {other}"))),
    }
}


use super::hd_wallet::AddrRow;
use super::locks::{has_usable_preimage, PrevOut, Role, REFUND_FLAGS};
use crate::consensus::descriptors::pubkey_from_p2pk_script;
use crate::consensus::params::{COND_FLAG_FULL, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK};
use crate::consensus::script::{verify_input_signature, SpentOutput};
use crate::consensus::spend::{resolve_c4_spend_path, validate_hashlock_spend, Path};

/// `SendError`: signing or building a spend failed; the text is meant for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendError(pub String);

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SendError {}

fn serr<T>(m: impl Into<String>) -> Result<T, SendError> {
    Err(SendError(m.into()))
}

fn sign_p2pkh_uncompressed(tx: &mut Transaction, i: usize, privkey: &[u8], spk: &[u8]) -> Result<(), SignError> {
    check_index(tx, i)?;
    let pubkey = ec::privkey_to_pubkey(privkey, false).map_err(|e| SignError(e.0))?;
    let digest = legacy_digest(tx, i, spk, SIGHASH_ALL);
    let sig = der_with_type(privkey, &digest)?;
    let mut script_sig = push_data(&sig);
    script_sig.extend_from_slice(&push_data(&pubkey));
    tx.vin[i].script_sig = script_sig;
    tx.vin[i].witness = Vec::new();
    Ok(())
}

/// # Errors
/// A script that is not P2PK, a key that is not the output's, or a bad input index.
pub fn sign_p2pk_input(tx: &mut Transaction, i: usize, privkey: &[u8], spk: &[u8]) -> Result<(), SignError> {
    check_index(tx, i)?;
    let Some(wanted) = pubkey_from_p2pk_script(spk) else {
        return Err(SignError("Not a P2PK output (expected <public key> OP_CHECKSIG)".into()));
    };
    let mine = ec::privkey_to_pubkey(privkey, wanted.len() == 33).map_err(|e| SignError(e.0))?;
    if mine != wanted {
        return Err(SignError("The private key does not belong to the public key of this P2PK output".into()));
    }
    let digest = legacy_digest(tx, i, spk, SIGHASH_ALL);
    let sig = der_with_type(privkey, &digest)?;
    tx.vin[i].script_sig = push_data(&sig);
    tx.vin[i].witness = Vec::new();
    Ok(())
}

fn is_uncompressed_p2pkh(privkey: &[u8], spk: &[u8]) -> bool {
    if spk.len() != 25 || spk[..3] != [0x76, 0xa9, 0x14] {
        return false;
    }
    let h = &spk[3..23];
    let compressed = ec::privkey_to_pubkey(privkey, true).map(|p| hash160(&p)).ok();
    if compressed.as_ref().is_some_and(|c| c[..] == *h) {
        return false;
    }
    ec::privkey_to_pubkey(privkey, false).map(|p| hash160(&p)).is_ok_and(|u| u[..] == *h)
}

fn add_preimage(tx: &mut Transaction, i: usize, prev: &PrevOut, addr_type: &str) -> Result<(), SendError> {
    if !has_usable_preimage(prev) {
        return serr(format!("The secret for hash-locked coin {}:{} is missing. Enter it first in File > UTXOs.", prev.txid_hex(), prev.vout));
    }
    let pre = prev.preimage.clone().unwrap_or_default();
    let txin = &mut tx.vin[i];
    match addr_type {
        "p2wpkh" | "p2sh" => txin.witness.push(pre),
        "p2pkh" | "p2pk" => {
            let mut s = txin.script_sig.clone();
            s.push(u8::try_from(pre.len()).unwrap_or(0));
            s.extend_from_slice(&pre);
            txin.script_sig = s;
        }
        other => return serr(format!("Don't know how to add a hash lock secret to address type '{other}'")),
    }
    Ok(())
}

/// `owner` is the wallet's address row of the coin's owner on the path taken (`role` for a C4 / C5 coin).
///
/// # Errors
/// [`SendError`] with the messages.
pub fn sign_input(tx: &mut Transaction, i: usize, prev: &PrevOut, role: Option<Role>, owner: &AddrRow, key: &[u8]) -> Result<(), SendError> {
    let flag = prev.condition_flag;
    let mut spk = prev.script_pubkey.clone();
    let mut role_used = None;
    if REFUND_FLAGS.contains(&flag) {
        let Some(r) = role else {
            return serr(format!(
                "Refund/full-lock coin {}:{}: the path to spend it on was not decided (resolve_c4_inputs was not run).",
                prev.txid_hex(),
                prev.vout
            ));
        };
        if r == Role::Refund {
            // the refund owner's script is what the signature has to satisfy
            spk = prev.refund_script.clone().unwrap_or_default();
        }
        role_used = Some(r);
    }
    if i >= tx.vin.len() {
        return serr(format!("Could not sign input {i} ({}:{}): Failed to sign input {i}: no such input", prev.txid_hex(), prev.vout));
    }
    let wrap = |e: SignError| SendError(format!("Could not sign input {i} ({}:{}): {e}", prev.txid_hex(), prev.vout));
    match owner.addr_type.as_str() {
        "p2pkh" => {
            if is_uncompressed_p2pkh(key, &spk) {
                sign_p2pkh_uncompressed(tx, i, key, &spk).map_err(wrap)?;
            } else {
                sign_p2pkh_input(tx, i, key, &spk).map_err(wrap)?;
            }
            tx.vin[i].witness = Vec::new();
        }
        "p2pk" => {
            sign_p2pk_input(tx, i, key, &spk).map_err(wrap)?;
        }
        "p2wpkh" => sign_p2wpkh_input(tx, i, key, prev.value).map_err(wrap)?,
        "p2sh" => {
            let pubkey = ec::privkey_to_pubkey(key, true).map_err(|e| wrap(SignError(e.0)))?;
            let mut redeem = vec![0x00, 0x14];
            redeem.extend_from_slice(&hash160(&pubkey));
            if spk.len() < 22 || hash160(&redeem)[..] != spk[2..22] {
                return serr(format!(
                    "Derived key does not match the P2SH output being spent ({}:{}) -- wallet address/key mismatch",
                    prev.txid_hex(),
                    prev.vout
                ));
            }
            sign_p2sh_p2wpkh_input(tx, i, key, prev.value).map_err(wrap)?;
        }
        other => return serr(format!("Don't know how to sign address type '{other}'")),
    }
    if flag == COND_FLAG_HASHLOCK || flag == COND_FLAG_TIMELOCK_HASHLOCK || role_used == Some(Role::Redeem) {
        add_preimage(tx, i, prev, &owner.addr_type)?;
    }
    Ok(())
}

/// `verify_signed_input`: the node's own checks for one signed input (hash lock rule, refund path, the signature), before anything is
/// broadcast. `(true, "")` or `(false, reason)`.
#[must_use]
pub fn verify_signed_input(tx: &Transaction, i: usize, prev: &PrevOut, role: Option<Role>) -> (bool, String) {
    let flag = prev.condition_flag;
    let mut script_override: Option<Vec<u8>> = None;
    let mut hashlock_override: Option<bool> = None;
    if flag == COND_FLAG_HASHLOCK || flag == COND_FLAG_TIMELOCK_HASHLOCK {
        let Some(h) = prev.secret_hash else { return (false, "Internal hash lock check failed: no secret hash".into()) };
        match validate_hashlock_spend(tx, i, &prev.script_pubkey, &h) {
            Ok(Ok(())) => {}
            Ok(Err(reason)) => return (false, format!("Internal hash lock check failed: {reason}")),
            Err(e) => return (false, format!("Internal hash lock check failed: {e}")),
        }
    } else if REFUND_FLAGS.contains(&flag) {
        let Some(h) = prev.secret_hash else { return (false, "Internal refund lock check failed: no secret hash".into()) };
        let label = if flag == COND_FLAG_FULL { "C5" } else { "C4" };
        let path = match resolve_c4_spend_path(tx, i, &prev.script_pubkey, &h, label) {
            Ok(Ok(p)) => p,
            Ok(Err(reason)) => return (false, format!("Internal refund lock check failed: {reason}")),
            Err(e) => return (false, format!("Internal refund lock check failed: {e}")),
        };
        let got = if matches!(path, Path::Redeem(_)) { Role::Redeem } else { Role::Refund };
        if let Some(wanted) = role {
            if wanted != got {
                return (
                    false,
                    format!(
                        "Internal refund lock check failed: input {i} was meant to take the {} path but the node would read it as {}.",
                        wanted.name(),
                        got.name()
                    ),
                );
            }
        }
        script_override = Some(if got == Role::Redeem { prev.script_pubkey.clone() } else { prev.refund_script.clone().unwrap_or_default() });
        hashlock_override = Some(got == Role::Redeem);
    }
    let spent = SpentOutput { script_pubkey: prev.script_pubkey.clone(), value: prev.value, condition_flag: flag };
    match verify_input_signature(tx, i, &spent, script_override.as_deref(), hashlock_override) {
        Ok(v) if v.ok => (true, String::new()),
        Ok(v) => (false, format!("Internal signing check failed: {}", v.reason.unwrap_or_default())),
        Err(e) => (false, format!("Internal signing check failed: {e}")),
    }
}

#[cfg(test)]
mod send_signing_tests {
    use super::*;
    use crate::consensus::tx::{TxIn, TxOut, Condition};

    #[test]
    fn p2wpkh_sign_and_verify() {
        let mut key = [0_u8; 32];
        key[31] = 3;
        key[0] = 0x22;
        let pubkey = ec::privkey_to_pubkey(&key, true).unwrap();
        let mut spk = vec![0x00, 0x14];
        spk.extend_from_slice(&hash160(&pubkey));
        let prev = PrevOut {
            txid: [5; 32],
            vout: 0,
            value: 10_000,
            script_pubkey: spk.clone(),
            condition_flag: 0,
            time_mode: None,
            lock_time: None,
            secret_hash: None,
            refund_script: None,
            expiry_time: None,
            is_coinbase: false,
            height: Some(1),
            preimage: None,
        };
        let mut tx = Transaction {
            version: 1,
            vin: vec![TxIn { prev_txid: [5; 32], vout: 0, script_sig: vec![], sequence: 0xffff_fffe, witness: vec![] }],
            vout: vec![TxOut { value: 9_000, script_pubkey: spk.clone(), condition: Condition::None }],
            locktime: 0,
            has_witness: false,
        };
        let owner = AddrRow { addr_type: "p2wpkh".into(), chain: 0, idx: 0, address: "x".into(), script_pubkey: spk, label: String::new(), used: false };
        sign_input(&mut tx, 0, &prev, None, &owner, &key).unwrap();
        tx.has_witness = true;
        assert_eq!(verify_signed_input(&tx, 0, &prev, None), (true, String::new()));
        assert!(sign_input(&mut tx, 3, &prev, None, &owner, &key).is_err());
    }
}
