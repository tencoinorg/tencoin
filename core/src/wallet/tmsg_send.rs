// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Builds the transaction of an encrypted on-chain message.
//!
//! * `vout[0]` the recipient, `amount` Teno (default and minimum 1 Teno, the TMSG dust limit);
//! * `vout[1]` `OP_RETURN <payload>` with value 0;
//! * `vout[2]` the change, back to the From address (`TMSG_CHANGE_TO_SENDER`) or, if that is off, to a fresh BIP-84 change address.
//!
//! The coins of the From address come first (at least one is always spent: that ties the message to the sender), then change-address
//! coins; a refund / full lock coin is used on its REDEEM path only. The fee is fixed: `TMSG_FEE_RATE` Teno per byte of a dummy-signed
//! serialization of exactly this transaction. The payload itself is made by [`super::tmsg_crypto`].

use super::hd_db::WalletUtxo;
use super::hd_wallet::{KeyRing, CHAIN_INTERNAL};
use super::locks::{is_refund_flag, Role};
use super::textutil::strip;
use super::send::{
    assert_inputs_unlocked, blank_input, change_destination, dummy_signed_size, is_utxo_spendable_now, preimage_lens, resolve_c4_inputs, script_of, types_of,
    CoinSelection, SendFailure, MAX_TX_BYTES,
};
use super::signing::sign_input;
use super::tcb::{AddressRow, Tcb};
use super::tmsg_crypto::op_return_script;
use crate::consensus::address::{validate_address, Network, Validation};
use crate::consensus::params::{TMSG_FEE_RATE, TMSG_MIN_AMOUNT};
use crate::consensus::script::{verify_input_signature, SpentOutput};
use crate::consensus::tmsg::{is_tmsg_tx, op_return_payload};
use crate::consensus::tx::{Transaction, TxIn, TxOut};

/// `TMSG_CHANGE_TO_SENDER`: the leftover goes back to the address the message is sent from.
pub const TMSG_CHANGE_TO_SENDER: bool = true;
/// `MESSAGE_ADDRESS_TYPES`.
pub const MESSAGE_ADDRESS_TYPES: [&str; 2] = ["p2pkh", "p2wpkh"];

/// `TmsgPlan`: which coins a message will spend and what it costs. Nothing is reserved or signed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmsgPlan {
    pub utxos: Vec<WalletUtxo>,
    /// Teno to the recipient.
    pub amount: u64,
    /// Teno: always `TMSG_FEE_RATE * size`, plus the dust folded in when the change would be empty.
    pub fee: i128,
    /// Teno back to the wallet (0 = no change output).
    pub change: i128,
    /// Bytes of the finished transaction (estimate on a dummy-signed copy).
    pub size: usize,
    pub fee_rate: u64,
    pub input_total: i128,
}

fn tmsg_error(e: &super::tmsg_crypto::TmsgError) -> SendFailure {
    SendFailure { class: "TmsgError".to_owned(), message: e.0.clone() }
}

fn send_err(m: impl Into<String>) -> SendFailure {
    SendFailure { class: "SendError".to_owned(), message: m.into() }
}

/// `check_message_address(address, what)`: the address type (`p2pkh` / `p2wpkh`) or a `SendError`.
///
/// # Errors
/// [`SendFailure`].
pub fn check_message_address(address: &str, what: &str, net: &Network) -> Result<&'static str, SendFailure> {
    match validate_address(strip(address), net) {
        Validation::Valid(info) => {
            let t = info.type_name();
            if MESSAGE_ADDRESS_TYPES.contains(&t) {
                Ok(if t == "p2pkh" { "p2pkh" } else { "p2wpkh" })
            } else {
                Err(send_err(format!("The {what} must be a P2PKH or a P2WPKH address (got {}).", t.to_uppercase())))
            }
        }
        _ => Err(send_err(format!("The {what} is not a valid Tencoin address."))),
    }
}

/// `estimate_size(input_types, payload_len, dest_script, with_change, preimage_lens, change_script)`.
///
/// # Errors
/// [`SendFailure`] when the payload cannot be an `OP_RETURN` output.
pub fn estimate_size(input_types: &[String], payload_len: usize, dest_script: &[u8], with_change: bool, preimage_lens: &[usize], change_script: &[u8]) -> Result<usize, SendFailure> {
    let op = op_return_script(&vec![0_u8; payload_len]).map_err(|e| tmsg_error(&e))?;
    let mut outputs = vec![TxOut::standard(TMSG_MIN_AMOUNT, dest_script.to_vec()), TxOut::standard(0, op)];
    if with_change {
        outputs.push(TxOut::standard(TMSG_MIN_AMOUNT, change_script.to_vec()));
    }
    let mut tx = Transaction { version: 1, vin: input_types.iter().map(|_| blank_input()).collect(), vout: outputs, locktime: 0, has_witness: false };
    Ok(dummy_signed_size(&mut tx, input_types, preimage_lens))
}

/// `None` when the open path is not this wallet's redeem path.
fn c4_redeem_coin(u: &WalletUtxo, height: i64, block_time: i64) -> Option<WalletUtxo> {
    let mut one = [u.clone()];
    resolve_c4_inputs(&mut one, height, block_time).ok()?;
    let [coin] = one;
    (coin.c4_role == Some(Role::Redeem)).then_some(coin)
}

/// `plan_tmsg_transaction(...)`: choose the coins (from-address first, then change) and work out the fee. Side-effect free.
///
/// # Errors
/// [`SendFailure`].
#[allow(clippy::too_many_arguments)]
pub fn plan_tmsg_transaction(
    utxos: &[WalletUtxo],
    from_address: &str,
    destination: &str,
    payload_len: usize,
    amount: u64,
    height: i64,
    block_time: i64,
    fee_rate: u64,
    net: &Network,
) -> Result<TmsgPlan, SendFailure> {
    check_message_address(destination, "recipient address", net)?;
    if amount < TMSG_MIN_AMOUNT {
        return Err(send_err(format!("The amount cannot be less than {TMSG_MIN_AMOUNT} Teno (0.00000001 TEC).")));
    }
    let Some(dest_script) = script_of(destination, net) else {
        return Err(send_err("Could not resolve a script for the recipient address."));
    };
    let change_script = if TMSG_CHANGE_TO_SENDER { script_of(from_address, net).filter(|s| !s.is_empty()).unwrap_or_else(|| vec![0_u8; 22]) } else { vec![0_u8; 22] };

    let mut spendable: Vec<WalletUtxo> = Vec::new();
    for u in utxos {
        let coin = if is_refund_flag(u.prev.condition_flag) {
            match c4_redeem_coin(u, height, block_time) {
                Some(c) => c,
                None => continue,
            }
        } else {
            u.clone()
        };
        if is_utxo_spendable_now(&coin, height, block_time) {
            spendable.push(coin);
        }
    }
    let mut own: Vec<WalletUtxo> = spendable.iter().filter(|u| u.wallet_address.as_ref().is_some_and(|r| r.address == from_address)).cloned().collect();
    let mut change_coins: Vec<WalletUtxo> = spendable.iter().filter(|u| u.wallet_address.as_ref().is_some_and(|r| r.chain == CHAIN_INTERNAL)).cloned().collect();
    if own.is_empty() {
        return Err(SendFailure {
            class: "InsufficientFundsError".to_owned(),
            message: "The address this message is sent from has no spendable coins right now. Send some TEC to it, or wait until its pending transaction is confirmed (a message must be paid from the address it is sent from).".to_owned(),
        });
    }
    own.sort_by_key(|u| std::cmp::Reverse(u.prev.value));
    change_coins.sort_by_key(|u| std::cmp::Reverse(u.prev.value));

    let rate = i128::from(fee_rate);
    let mut selected: Vec<WalletUtxo> = Vec::new();
    let mut total: i128 = 0;
    let mut size = 0_usize;
    let mut covered = false;
    for u in own.into_iter().chain(change_coins) {
        total += i128::from(u.prev.value);
        selected.push(u);
        size = estimate_size(&types_of(&selected), payload_len, &dest_script, true, &preimage_lens(&selected), &change_script)?;
        if size > MAX_TX_BYTES {
            return Err(SendFailure {
                class: "TooManyInputsError".to_owned(),
                message: format!("This message would make a transaction larger than {MAX_TX_BYTES} bytes; consolidate the address's coins first."),
            });
        }
        if total >= i128::from(amount) + i128::try_from(size).unwrap_or(i128::MAX) * rate {
            covered = true;
            break;
        }
    }
    if !covered {
        let fee = i128::try_from(size).unwrap_or(i128::MAX) * rate;
        return Err(SendFailure {
            class: "InsufficientFundsError".to_owned(),
            message: format!(
                "Not enough spendable funds on the selected address (and its change): have {total} Teno, need {} Teno ({amount} to the recipient + a {fee} Teno fee).",
                i128::from(amount) + fee
            ),
        });
    }
    let mut fee = i128::try_from(size).unwrap_or(i128::MAX) * rate;
    let mut change = total - i128::from(amount) - fee;
    if change < i128::from(TMSG_MIN_AMOUNT) {
        size = estimate_size(&types_of(&selected), payload_len, &dest_script, false, &preimage_lens(&selected), &[])?;
        fee = total - i128::from(amount);
        change = 0;
    }
    Ok(TmsgPlan { utxos: selected, amount, fee, change, size, fee_rate, input_total: total })
}

/// `plan_tmsg_transaction(...)` with the default fee rate `TMSG_FEE_RATE`.
///
/// # Errors
/// [`SendFailure`].
pub fn plan_tmsg_default(utxos: &[WalletUtxo], from_address: &str, destination: &str, payload_len: usize, amount: u64, height: i64, block_time: i64, net: &Network) -> Result<TmsgPlan, SendFailure> {
    plan_tmsg_transaction(utxos, from_address, destination, payload_len, amount, height, block_time, TMSG_FEE_RATE, net)
}

/// `build_and_sign_tmsg_transaction(...)`: build and sign the transaction of `plan`. Returns `(tx, change_row)`; the row is set only when
/// a fresh change address had to be reserved (the caller frees it if the broadcast fails).
///
/// # Errors
/// [`SendFailure`]; a change address reserved here is removed again.
#[allow(clippy::too_many_arguments)]
pub fn build_and_sign_tmsg_transaction(
    conn: &Tcb,
    keys: &KeyRing,
    plan: &TmsgPlan,
    destination: &str,
    payload: &[u8],
    height: i64,
    block_time: i64,
    from_address: Option<&str>,
    net: &Network,
) -> Result<(Transaction, Option<AddressRow>), SendFailure> {
    let Some(dest_script) = script_of(destination, net) else {
        return Err(send_err("Could not resolve a script for the recipient address."));
    };
    assert_inputs_unlocked(&CoinSelection { utxos: plan.utxos.clone(), fee: 0, change: 0 }, height, block_time)?;

    let op = op_return_script(payload).map_err(|e| tmsg_error(&e))?;
    let mut vout = vec![TxOut::standard(plan.amount, dest_script), TxOut::standard(0, op)];
    let mut change_row: Option<AddressRow> = None;
    let mut change_unresolved = false;
    if plan.change > 0 {
        let value = u64::try_from(plan.change).unwrap_or(0);
        match from_address.filter(|a| TMSG_CHANGE_TO_SENDER && !a.is_empty()) {
            Some(a) => match script_of(a, net) {
                Some(s) => vout.push(TxOut::standard(value, s)),
                None => {
                    change_unresolved = true;
                    vout.push(TxOut::standard(value, Vec::new()));
                }
            },
            None => {
                let (s, row) = change_destination(conn, &plan.utxos, net)?;
                change_row = row;
                vout.push(TxOut::standard(value, s));
            }
        }
    }
    let vin: Vec<TxIn> = plan.utxos.iter().map(|u| TxIn { prev_txid: u.prev.txid, vout: u.prev.vout, script_sig: Vec::new(), sequence: 0xffff_ffff, witness: Vec::new() }).collect();
    let mut tx = Transaction { version: 1, vin, vout, locktime: 0, has_witness: false };
    let signed = sign_message_tx(&mut tx, keys, plan, payload, change_unresolved);
    if let Err(e) = signed {
        if let Some(r) = &change_row {
            conn.remove_address(&r.address).ok();
        }
        return Err(e);
    }
    Ok((tx, change_row))
}

fn sign_message_tx(tx: &mut Transaction, keys: &KeyRing, plan: &TmsgPlan, payload: &[u8], change_unresolved: bool) -> Result<(), SendFailure> {
    for (i, u) in plan.utxos.iter().enumerate() {
        let Some(row) = &u.wallet_address else {
            return Err(send_err(format!("UTXO {}:{} is not annotated with a wallet address", u.prev.txid_hex(), u.prev.vout)));
        };
        let owner = row.to_addr_row().ok_or_else(|| SendFailure { class: "ValueError".to_owned(), message: "Non-hexadecimal digit found".to_owned() })?;
        let key = keys.private_key_for(&owner)?;
        if change_unresolved {
            return Err(SendFailure { class: "TypeError".to_owned(), message: "no data was given".to_owned() });
        }
        sign_input(tx, i, &u.prev, u.c4_role, &owner, key.as_ref())?;
    }
    tx.has_witness = tx.vin.iter().any(|v| !v.witness.is_empty());
    for (i, u) in plan.utxos.iter().enumerate() {
        let spent = SpentOutput { script_pubkey: u.prev.script_pubkey.clone(), value: u.prev.value, condition_flag: u.prev.condition_flag };
        match verify_input_signature(tx, i, &spent, None, None) {
            Ok(v) if v.ok => {}
            Ok(v) => return Err(send_err(format!("Internal signing check failed: {}", v.reason.unwrap_or_default()))),
            Err(e) => return Err(send_err(format!("Internal signing check failed: {e}"))),
        }
    }
    let carries = tx.vout.get(1).and_then(|o| op_return_payload(&o.script_pubkey)) == Some(payload);
    if !is_tmsg_tx(tx) || !carries {
        return Err(send_err("Internal check failed: the OP_RETURN output does not carry the encrypted payload."));
    }
    Ok(())
}
