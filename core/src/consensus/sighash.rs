// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Both digests are `sha256d` of a fixed layout.
//! *  **BIP-143 style:** `hashPrevouts` and `hashSequence` over ALL inputs and `hashOutputs` over ALL outputs, always (the
//!   sighash byte is not interpreted here either); `value` is the 8-byte value of the spent output.

use super::hash::sha256d;
use super::tx::{Transaction, TxIn};
use super::varint;

/// `get_tx_digest_for_signing(tx, input_index, script_code, sighash_type)`. An index past the inputs signs no input (all
/// script_sigs empty), which does not raise.
#[must_use]
pub fn legacy_digest(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    sighash_type: u8,
) -> [u8; 32] {
    let vin: Vec<TxIn> = tx
        .vin
        .iter()
        .enumerate()
        .map(|(i, t)| TxIn {
            prev_txid: t.prev_txid,
            vout: t.vout,
            script_sig: if i == input_index {
                script_code.to_vec()
            } else {
                Vec::new()
            },
            sequence: t.sequence,
            witness: Vec::new(),
        })
        .collect();
    let temp = Transaction {
        version: tx.version,
        vin,
        vout: tx.vout.clone(),
        locktime: tx.locktime,
        has_witness: false,
    };
    let mut data = temp.serialize();
    data.extend_from_slice(&u32::from(sighash_type).to_le_bytes());
    sha256d(&data)
}

/// `get_bip143_digest(tx, input_index, script_code, value, sighash_type)`; `None` when `input_index` is not an input.
#[must_use]
pub fn bip143_digest(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    value: u64,
    sighash_type: u8,
) -> Option<[u8; 32]> {
    let me = tx.vin.get(input_index)?;
    let mut prevouts = Vec::new();
    let mut sequences = Vec::new();
    for t in &tx.vin {
        prevouts.extend(t.prev_txid.iter().rev());
        prevouts.extend_from_slice(&t.vout.to_le_bytes());
        sequences.extend_from_slice(&t.sequence.to_le_bytes());
    }
    let mut outputs = Vec::new();
    for o in &tx.vout {
        outputs.extend_from_slice(&o.serialize());
    }
    let mut d = Vec::new();
    d.extend_from_slice(&tx.version.to_le_bytes());
    d.extend_from_slice(&sha256d(&prevouts));
    d.extend_from_slice(&sha256d(&sequences));
    d.extend(me.prev_txid.iter().rev());
    d.extend_from_slice(&me.vout.to_le_bytes());
    varint::encode_into(&mut d, u64::try_from(script_code.len()).unwrap_or(u64::MAX));
    d.extend_from_slice(script_code);
    d.extend_from_slice(&value.to_le_bytes());
    d.extend_from_slice(&me.sequence.to_le_bytes());
    d.extend_from_slice(&sha256d(&outputs));
    d.extend_from_slice(&tx.locktime.to_le_bytes());
    d.extend_from_slice(&u32::from(sighash_type).to_le_bytes());
    Some(sha256d(&d))
}
