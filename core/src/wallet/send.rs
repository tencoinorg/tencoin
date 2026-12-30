// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Same selection order ("change first, then smallest first"), same size estimate (a real dummy-signed serialization), same fee
//! rule (`fee_for_size`, exact rational arithmetic rounded UP), same messages.
//!
//! Amounts are `u64` (a negative amount is not representable). Signing and the node's own input checks live in
//! [`super::signing`].

use super::hashlock::{FullLock, HashLock, RefundLock};
use super::hd_db::{get_or_create_next_address, WalletUtxo};
use super::hd_wallet::{AddrRow, KeyError, KeyRing, CHAIN_IMPORTED, CHAIN_INTERNAL};
use super::locks::{c5_open_zone, has_usable_preimage, is_refund_flag, is_timelocked, refund_wallet_path, PrevOut, Role, Zone};
use super::textutil::strip;
use super::signing::{sign_input, verify_signed_input, SendError};
use super::tcb::{AddressRow, DbError, Tcb};
use super::timelock::TimeLock;
use crate::consensus::address::{script_for_address, Network, ScriptLookup};
use crate::consensus::params::{
    COND_FLAG_FULL, COND_FLAG_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, DUST_LIMIT,
};
use crate::consensus::tx::{Condition, TimeMode, Transaction, TxIn, TxOut};
use crate::mempool::policy::{check_c4_output_policy, check_c5_output_policy};
use std::collections::{BTreeMap, BTreeSet};

/// A practical ceiling so coin selection can't build an absurdly large, expensive transaction.
pub const MAX_SEND_INPUTS: usize = usize::MAX;

/// The only ceiling on a transaction's inputs: its serialized size has to fit the P2P `tx` message, or no peer takes it.
pub const MAX_TX_BYTES: usize = 4_000_000;
const SIGHASH_ALL: u8 = 1;
const DUMMY_SIG_LEN: usize = 72;
const DUMMY_PUBKEY_LEN: usize = 33;
/// `HIGH_FEE_WARNING_MULTIPLE`.
pub const HIGH_FEE_WARNING_MULTIPLE: i128 = 5;

// ------------------------------------------------------------------------------------------------------------- errors

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendFailure {
    pub class: String,
    pub message: String,
}

impl SendFailure {
    fn of(class: &str, message: impl Into<String>) -> Self {
        Self { class: class.to_owned(), message: message.into() }
    }
    fn send(message: impl Into<String>) -> Self {
        Self::of("SendError", message)
    }
    fn insufficient(message: impl Into<String>) -> Self {
        Self::of("InsufficientFundsError", message)
    }
    fn too_large() -> Self {
        Self {
            class: "TooManyInputsError".to_owned(),
            message: format!("This transaction would be larger than {MAX_TX_BYTES} bytes, the largest the network relays; send it in several parts."),
        }
    }

    fn too_many(max_inputs: usize) -> Self {
        Self::of(
            "TooManyInputsError",
            format!("This send would need more than {max_inputs} inputs; consolidate this wallet's UTXOs first."),
        )
    }
    fn is_send_error(&self) -> bool {
        self.class == "SendError" || self.class == "InsufficientFundsError" || self.class == "TooManyInputsError"
    }
}

impl From<SendError> for SendFailure {
    fn from(e: SendError) -> Self {
        Self::send(e.0)
    }
}
impl From<rusqlite::Error> for SendFailure {
    fn from(e: rusqlite::Error) -> Self {
        Self::from(DbError::from(e))
    }
}
impl From<DbError> for SendFailure {
    fn from(e: DbError) -> Self {
        Self { class: e.class, message: e.message }
    }
}
impl From<KeyError> for SendFailure {
    fn from(e: KeyError) -> Self {
        let class = if e.0.starts_with('\'') { "KeyError" } else { "ValueError" };
        Self { class: class.to_owned(), message: e.0 }
    }
}
impl From<crate::consensus::tx::TxError> for SendFailure {
    fn from(e: crate::consensus::tx::TxError) -> Self {
        Self { class: e.error_kind().to_owned(), message: e.message() }
    }
}

// --------------------------------------------------------------------------------------------------------------- fees

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub num: i128,
    pub den: i128,
}

impl Rate {
    /// `Fraction(num, den)`: `None` for a zero denominator; the sign lives in the numerator.
    #[must_use]
    pub fn new(num: i128, den: i128) -> Option<Self> {
        if den == 0 {
            return None;
        }
        if den < 0 {
            return Some(Self { num: -num, den: -den });
        }
        Some(Self { num, den })
    }

    /// A whole number of Teno per byte.
    #[must_use]
    pub const fn int(n: i128) -> Self {
        Self { num: n, den: 1 }
    }

    #[must_use]
    pub const fn is_positive(&self) -> bool {
        self.num > 0
    }

    fn as_f64(&self) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let v = self.num as f64 / self.den as f64;
        v
    }
}

/// `fee_for_size(size, fee_rate)`: the fee in Teno, exact, rounded UP.
#[must_use]
pub fn fee_for_size(size: i128, rate: &Rate) -> i128 {
    -((-size).saturating_mul(rate.num).div_euclid(rate.den))
}

/// `recommended_fee_rates`: the three presets as exact fractions (`per_kb` / 1000), in the order low, normal, high.
#[must_use]
pub fn recommended_fee_rates(levels_per_kb: (i128, i128, i128)) -> (Rate, Rate, Rate) {
    (Rate { num: levels_per_kb.0, den: 1000 }, Rate { num: levels_per_kb.1, den: 1000 }, Rate { num: levels_per_kb.2, den: 1000 })
}

/// `format_fee_rate`: up to 3 decimals, no trailing zeros (5, 3.75, 7.5, 5.373).
#[must_use]
pub fn format_fee_rate(rate: &Rate) -> String {
    let text = format!("{:.3}", rate.as_f64());
    let t = text.trim_end_matches('0').trim_end_matches('.');
    if t.is_empty() {
        "0".to_owned()
    } else {
        t.to_owned()
    }
}

#[must_use]
pub fn tec(teno: i128) -> String {
    format!("{}.{:08} TEC", teno.div_euclid(100_000_000), teno.unsigned_abs() % 100_000_000)
}

// ---------------------------------------------------------------------------------------------------- coin properties

/// `is_utxo_spendable_now`: whether the wallet can spend the coin right now on its own.
#[must_use]
pub fn is_utxo_spendable_now(u: &WalletUtxo, height: i64, block_time: i64) -> bool {
    if !u.mature {
        return false;
    }
    let p = &u.prev;
    let flag = p.condition_flag;
    let clock_ok = p.lock_time.is_some() && matches!(p.time_mode, Some(1 | 2));
    match flag {
        0 => true,
        COND_FLAG_TIMELOCK => clock_ok && !is_timelocked(p, height, block_time),
        COND_FLAG_HASHLOCK => has_usable_preimage(p),
        COND_FLAG_TIMELOCK_HASHLOCK => clock_ok && !is_timelocked(p, height, block_time) && has_usable_preimage(p),
        COND_FLAG_HASHLOCK_EXPIRY | COND_FLAG_FULL => match wallet_path(u, height, block_time) {
            Some(Role::Refund) => true,
            Some(Role::Redeem) => has_usable_preimage(p),
            None => false,
        },
        _ => false,
    }
}

/// `refund_wallet_path(utxo, h, t)` on an annotated row.
fn wallet_path(u: &WalletUtxo, height: i64, block_time: i64) -> Option<Role> {
    refund_wallet_path(&u.prev, height, block_time, u.redeem_wallet_address.is_some(), u.refund_wallet_address.is_some())
}

/// `resolve_c4_inputs`: for every C4 / C5 coin fix the role this wallet plays NOW and point the coin at that owner.
///
/// # Errors
/// [`SendFailure`] for a coin whose open path is not this wallet's (or a C5 that is still LOCKED).
pub fn resolve_c4_inputs(utxos: &mut [WalletUtxo], height: i64, block_time: i64) -> Result<(), SendFailure> {
    for u in utxos.iter_mut() {
        let flag = u.prev.condition_flag;
        if !is_refund_flag(flag) {
            continue;
        }
        let Some(path) = wallet_path(u, height, block_time) else {
            if flag == COND_FLAG_FULL && c5_open_zone(&u.prev, height, block_time) == Zone::Locked {
                return Err(SendFailure::send(format!(
                    "Full-lock coin {}:{} cannot be spent by anybody yet: it is still in its LOCKED period (until its lock).",
                    u.prev.txid_hex(),
                    u.prev.vout
                )));
            }
            return Err(SendFailure::send(format!(
                "{}-lock coin {}:{} cannot be spent by this wallet right now: the path that is open belongs to the other owner.",
                if flag == COND_FLAG_FULL { "Full" } else { "Refund" },
                u.prev.txid_hex(),
                u.prev.vout
            )));
        };
        u.c4_role = Some(path);
        u.wallet_address = match path {
            Role::Redeem => u.redeem_wallet_address.clone(),
            Role::Refund => u.refund_wallet_address.clone(),
        };
    }
    Ok(())
}

/// # Errors
/// The reason text.
pub fn validate_conditional_spend_row(p: &PrevOut, current_height: i64, current_block_time: i64) -> Result<(), String> {
    let flag = p.condition_flag;
    if flag == 0 || flag < 0xC0 {
        return Ok(());
    }
    let lock_ok = |label: &str, what: &str| -> Result<(), String> {
        let (Some(mode), Some(lock)) = (p.time_mode, p.lock_time) else {
            return Err(format!("{label}output missing time_mode or {what}"));
        };
        let lock_i = i128::from(lock);
        match mode {
            1 => {
                if i128::from(current_height) < lock_i {
                    return Err(format!("{label}TIMELOCK not satisfied: height {current_height} < {lock}"));
                }
                Ok(())
            }
            2 => {
                if i128::from(current_block_time) < lock_i {
                    return Err(format!("{label}TIMELOCK not satisfied: time {current_block_time} < {lock}"));
                }
                Ok(())
            }
            m => Err(format!("{label}unknown time_mode 0x{m:02x}")),
        }
    };
    match flag {
        COND_FLAG_TIMELOCK => {
            let (Some(_), Some(_)) = (p.time_mode, p.lock_time) else {
                return Err("TIMELOCK output missing time_mode or lock_time".to_owned());
            };
            lock_ok("", "lock_time").map_err(|m| if m.starts_with("unknown") { format!("TIMELOCK {m}") } else { m })
        }
        COND_FLAG_HASHLOCK => {
            if p.secret_hash.is_none() {
                return Err("HASHLOCK output has missing or invalid secret_hash (must be 32 bytes)".to_owned());
            }
            Ok(())
        }
        COND_FLAG_TIMELOCK_HASHLOCK => {
            let (Some(_), Some(_)) = (p.time_mode, p.lock_time) else {
                return Err("C3 output missing time_mode or lock_time".to_owned());
            };
            lock_ok("C3 ", "lock_time")?;
            if p.secret_hash.is_none() {
                return Err("C3 output has missing or invalid secret_hash (must be 32 bytes)".to_owned());
            }
            Ok(())
        }
        COND_FLAG_HASHLOCK_EXPIRY => {
            let (Some(mode), Some(_)) = (p.time_mode, p.lock_time) else {
                return Err("C4 output missing time_mode or expiry_time".to_owned());
            };
            if mode == 0 {
                return Err("C4 output has reserved/invalid time_mode 0x00".to_owned());
            }
            if mode != 1 && mode != 2 {
                return Err(format!("C4 output has unknown time_mode 0x{mode:02x}"));
            }
            if p.secret_hash.is_none() {
                return Err("C4 output has missing or invalid secret_hash (HASHLOCK part, must be 32 bytes)".to_owned());
            }
            if p.refund_script.as_ref().is_none_or(Vec::is_empty) {
                return Err("C4 output has missing refund_script (REFUND part)".to_owned());
            }
            Ok(())
        }
        COND_FLAG_FULL => {
            let (Some(mode), Some(lock), Some(expiry)) = (p.time_mode, p.lock_time, p.expiry_time) else {
                return Err("C5 output missing time_mode, lock_time or expiry_time".to_owned());
            };
            if mode == 0 {
                return Err("C5 output has reserved/invalid time_mode 0x00".to_owned());
            }
            if mode != 1 && mode != 2 {
                return Err(format!("C5 output has unknown time_mode 0x{mode:02x}"));
            }
            if lock > expiry {
                return Err(format!("C5 output has lock_time {lock} > expiry_time {expiry} (empty redeem window)"));
            }
            if p.secret_hash.is_none() {
                return Err("C5 output has missing or invalid secret_hash (HASHLOCK part, must be 32 bytes)".to_owned());
            }
            if p.refund_script.as_ref().is_none_or(Vec::is_empty) {
                return Err("C5 output has missing refund_script (REFUND part)".to_owned());
            }
            Ok(())
        }
        other => Err(format!("Unknown conditional output flag 0x{other:02x}")),
    }
}

// --------------------------------------------------------------------------------------------------------- the outputs

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyRefund {
    Refund(RefundLock),
    Full(FullLock),
}

impl AnyRefund {
    fn refund_address(&self) -> &str {
        match self {
            Self::Refund(r) => &r.refund_address,
            Self::Full(f) => &f.refund_address,
        }
    }
    fn check_expiry_ahead(&self, h: i64, t: i64) -> Result<(), String> {
        match self {
            Self::Refund(r) => r.check_expiry_ahead(h, t).map_err(|e| e.0),
            Self::Full(f) => f.check_expiry_ahead(h, t).map_err(|e| e.0),
        }
    }
}

fn mode_of(b: u8) -> TimeMode {
    TimeMode::from_byte(b).unwrap_or(TimeMode::Height)
}

fn lock_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub fn script_of(address: &str, net: &Network) -> Option<Vec<u8>> {
    match script_for_address(address, net) {
        ScriptLookup::Script(s) => Some(s),
        ScriptLookup::NotAnAddress => None,
    }
}

fn to_text_quoted(s: &str) -> String {
    super::hd_db::quoted_value(s)
}

fn refund_script_of(address: &str, net: &Network) -> Result<Vec<u8>, SendFailure> {
    script_of(strip(address), net)
        .ok_or_else(|| SendFailure::send(format!("Could not resolve a valid script for the refund address {}", to_text_quoted(address))))
}

/// `c4_refund_output` (a [`FullLock`] gives the C5 output, see `c5_full_output`).
///
/// # Errors
/// [`SendFailure`].
pub fn c4_refund_output(amount: u64, dest_script: &[u8], lock: &AnyRefund, net: &Network) -> Result<TxOut, SendFailure> {
    let refund_script = refund_script_of(lock.refund_address(), net)?;
    let condition = match lock {
        AnyRefund::Full(f) => Condition::Full {
            time_mode: mode_of(f.time_mode()),
            lock_time: lock_u64(f.lock.lock_time),
            secret_hash: f.hash_lock.secret_hash(),
            expiry_time: lock_u64(f.expiry.lock_time),
            refund_script,
        },
        AnyRefund::Refund(r) => Condition::HashLockExpiry {
            secret_hash: r.hash_lock.secret_hash(),
            time_mode: mode_of(r.expiry.time_mode),
            expiry_time: lock_u64(r.expiry.lock_time),
            refund_script,
        },
    };
    Ok(TxOut::with_condition(amount, dest_script.to_vec(), condition)?)
}

/// # Errors
/// [`SendFailure`].
pub fn payment_txout(
    dest_script: &[u8],
    amount: u64,
    timelock: Option<&TimeLock>,
    hashlock: Option<&HashLock>,
    refundlock: Option<&AnyRefund>,
    net: &Network,
) -> Result<TxOut, SendFailure> {
    if let Some(r) = refundlock {
        if timelock.is_some() || hashlock.is_some() {
            return Err(SendFailure::send("A refund / full lock cannot be combined with a time lock or a hash lock."));
        }
        return c4_refund_output(amount, dest_script, r, net);
    }
    let condition = match (timelock, hashlock) {
        (Some(t), Some(h)) => Condition::TimeLockHashLock { time_mode: mode_of(t.time_mode), lock_time: lock_u64(t.lock_time), secret_hash: h.secret_hash() },
        (Some(t), None) => Condition::TimeLock { time_mode: mode_of(t.time_mode), lock_time: lock_u64(t.lock_time) },
        (None, Some(h)) => Condition::HashLock { secret_hash: h.secret_hash() },
        (None, None) => return Ok(TxOut::standard(amount, dest_script.to_vec())),
    };
    Ok(TxOut::with_condition(amount, dest_script.to_vec(), condition)?)
}

/// `payment_output(destination_address, amount, ...)`.
///
/// # Errors
/// [`SendFailure`].
pub fn payment_output(
    destination: &str,
    amount: u64,
    timelock: Option<&TimeLock>,
    hashlock: Option<&HashLock>,
    refundlock: Option<&AnyRefund>,
    net: &Network,
) -> Result<TxOut, SendFailure> {
    let dest = script_of(destination, net)
        .ok_or_else(|| SendFailure::send(format!("Could not resolve a valid script for address {}", to_text_quoted(destination))))?;
    payment_txout(&dest, amount, timelock, hashlock, refundlock, net)
}

// ----------------------------------------------------------------------------------------------------- size estimate

fn push1(data: &[u8]) -> Vec<u8> {
    let mut v = vec![u8::try_from(data.len()).unwrap_or(0)];
    v.extend_from_slice(data);
    v
}

pub fn dummy_signed_size(tx: &mut Transaction, addr_types: &[String], preimage_lens: &[usize]) -> usize {
    for (i, txin) in tx.vin.iter_mut().enumerate() {
        let Some(addr_type) = addr_types.get(i) else {
            break;
        };
        dummy_sign(txin, addr_type, preimage_lens.get(i).copied().unwrap_or(0));
    }
    tx.has_witness = tx.vin.iter().any(|i| !i.witness.is_empty());
    tx.serialize().len()
}

fn dummy_sign(txin: &mut TxIn, addr_type: &str, plen: usize) {
        let pubkey = vec![0_u8; DUMMY_PUBKEY_LEN];
        let mut sig_hashtype = vec![0_u8; DUMMY_SIG_LEN];
        sig_hashtype.push(SIGHASH_ALL);
        let preimage = vec![0_u8; plen];
        let tail = if plen > 0 { push1(&preimage) } else { Vec::new() };
        match addr_type {
            "p2pkh" => {
                txin.script_sig = [push1(&sig_hashtype), push1(&pubkey), tail].concat();
            }
            "p2pk" => {
                txin.script_sig = [push1(&sig_hashtype), tail].concat();
            }
            "p2sh" => {
                let mut redeem = vec![0x00, 0x14];
                redeem.extend_from_slice(&[0_u8; 20]);
                txin.script_sig = push1(&redeem);
                txin.witness = vec![sig_hashtype.clone(), pubkey.clone()];
                if plen > 0 {
                    txin.witness.push(preimage);
                }
            }
            _ => {
                txin.witness = vec![sig_hashtype.clone(), pubkey.clone()];
                if plen > 0 {
                    txin.witness.push(preimage);
                }
            }
        }
}

fn var_len(n: usize) -> usize {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        _ => 5,
    }
}

/// The bytes the inputs chosen so far add to a signed transaction, kept as a running sum: choosing thousands of coins
/// must not serialize the whole transaction again for every one of them.
#[derive(Debug, Default)]
struct InputTally {
    count: usize,
    base: usize,
    witness: usize,
    any_witness: bool,
    /// longest change script an imported-key coin needs (see `change_script_len`)
    change_len: usize,
}

impl InputTally {
    fn add(&mut self, u: &WalletUtxo) {
        let mut txin = blank_input();
        dummy_sign(&mut txin, &addr_type_of(u), preimage_len(u));
        self.count += 1;
        self.base += 36 + var_len(txin.script_sig.len()) + txin.script_sig.len() + 4;
        self.witness += var_len(txin.witness.len()) + txin.witness.iter().map(|w| var_len(w.len()) + w.len()).sum::<usize>();
        self.any_witness |= !txin.witness.is_empty();
        self.change_len = self.change_len.max(change_script_len(std::slice::from_ref(u)));
    }

    /// The size of the whole transaction, given the size of the same transaction with no inputs.
    fn size(&self, without_inputs: usize) -> usize {
        let witness = if self.any_witness { 2 + self.witness } else { 0 };
        without_inputs - 1 + var_len(self.count) + self.base + witness
    }
}

pub fn blank_input() -> TxIn {
    TxIn { prev_txid: [0_u8; 32], vout: 0, script_sig: Vec::new(), sequence: 0xffff_ffff, witness: Vec::new() }
}

/// Which lock the payment output of an estimate carries (`estimate_size`'s flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeOpts {
    pub timelock_output: bool,
    pub hashlock_output: bool,
    pub refundlock_output: bool,
    pub fulllock_output: bool,
    pub dest_script_len: usize,
    pub change_script_len: usize,
}

impl Default for SizeOpts {
    fn default() -> Self {
        Self { timelock_output: false, hashlock_output: false, refundlock_output: false, fulllock_output: false, dest_script_len: 22, change_script_len: 22 }
    }
}

fn lenient(v: Result<TxOut, crate::consensus::tx::TxError>, value: u64, spk: &[u8]) -> TxOut {
    v.unwrap_or_else(|_| TxOut::standard(value, spk.to_vec()))
}

/// `estimate_size(num_inputs_by_type, num_outputs, ...)`: byte size of a transaction with these input types and outputs.
#[must_use]
pub fn estimate_size(input_types: &[String], num_outputs: usize, opts: &SizeOpts, preimage_lens: &[usize]) -> usize {
    let dummy_spk = vec![0_u8; opts.dest_script_len];
    let mut outputs: Vec<TxOut> = (0..num_outputs)
        .map(|i| TxOut::standard(1, if i == 0 { dummy_spk.clone() } else { vec![0_u8; opts.change_script_len] }))
        .collect();
    if !outputs.is_empty() {
        let height = TimeMode::Height;
        let first = if opts.fulllock_output {
            Some(lenient(
                TxOut::with_condition(
                    1,
                    dummy_spk.clone(),
                    Condition::Full { time_mode: height, lock_time: (1_u64 << 32) - 1, secret_hash: [0; 32], expiry_time: 1_u64 << 32, refund_script: vec![0; 34] },
                ),
                1,
                &dummy_spk,
            ))
        } else if opts.refundlock_output {
            Some(lenient(
                TxOut::with_condition(
                    1,
                    dummy_spk.clone(),
                    Condition::HashLockExpiry { secret_hash: [0; 32], time_mode: height, expiry_time: 1_u64 << 32, refund_script: vec![0; 34] },
                ),
                1,
                &dummy_spk,
            ))
        } else if opts.timelock_output && opts.hashlock_output {
            Some(lenient(
                TxOut::with_condition(1, dummy_spk.clone(), Condition::TimeLockHashLock { time_mode: height, lock_time: 1_u64 << 32, secret_hash: [0; 32] }),
                1,
                &dummy_spk,
            ))
        } else if opts.timelock_output {
            Some(lenient(TxOut::with_condition(1, dummy_spk.clone(), Condition::TimeLock { time_mode: height, lock_time: 1_u64 << 32 }), 1, &dummy_spk))
        } else if opts.hashlock_output {
            Some(lenient(TxOut::with_condition(1, dummy_spk.clone(), Condition::HashLock { secret_hash: [0; 32] }), 1, &dummy_spk))
        } else {
            None
        };
        if let (Some(o), Some(slot)) = (first, outputs.first_mut()) {
            *slot = o;
        }
    }
    let mut tx = Transaction { version: 1, vin: input_types.iter().map(|_| blank_input()).collect(), vout: outputs, locktime: 0, has_witness: false };
    dummy_signed_size(&mut tx, input_types, preimage_lens)
}

/// `estimate_size_for_outputs(input_types, outputs, preimage_lens, with_change, change_script_len)`.
#[must_use]
pub fn estimate_size_for_outputs(input_types: &[String], outputs: &[TxOut], preimage_lens: &[usize], with_change: bool, change_script_len: usize) -> usize {
    let mut outs = outputs.to_vec();
    if with_change {
        outs.push(TxOut::standard(1, vec![0_u8; change_script_len]));
    }
    let mut tx = Transaction { version: 1, vin: input_types.iter().map(|_| blank_input()).collect(), vout: outs, locktime: 0, has_witness: false };
    dummy_signed_size(&mut tx, input_types, preimage_lens)
}

/// `preview_output(kind, dest_script, refund_script)`: a stand-in payment output, only for estimating a size.
#[must_use]
pub fn preview_output(kind: Option<&str>, dest_script: Option<&[u8]>, refund_script: Option<&[u8]>) -> TxOut {
    let spk: Vec<u8> = match dest_script {
        Some(s) if !s.is_empty() => s.to_vec(),
        _ => vec![0_u8; 22],
    };
    let refund: Vec<u8> = match refund_script {
        Some(s) if !s.is_empty() => s.to_vec(),
        _ => vec![0_u8; 34],
    };
    let height = TimeMode::Height;
    let c = match kind {
        Some("time") => Condition::TimeLock { time_mode: height, lock_time: 1_u64 << 32 },
        Some("hash") => Condition::HashLock { secret_hash: [0; 32] },
        Some("dual") => Condition::TimeLockHashLock { time_mode: height, lock_time: 1_u64 << 32, secret_hash: [0; 32] },
        Some("full") => Condition::Full { time_mode: height, lock_time: (1_u64 << 32) - 1, secret_hash: [0; 32], expiry_time: 1_u64 << 32, refund_script: refund },
        Some("refund") => Condition::HashLockExpiry { secret_hash: [0; 32], time_mode: height, expiry_time: 1_u64 << 32, refund_script: refund },
        _ => return TxOut::standard(1, spk),
    };
    lenient(TxOut::with_condition(1, spk.clone(), c), 1, &spk)
}

fn addr_type_of(u: &WalletUtxo) -> String {
    u.wallet_address.as_ref().map_or_else(|| "p2wpkh".to_owned(), |r| r.addr_type.clone())
}

pub fn types_of(selected: &[WalletUtxo]) -> Vec<String> {
    selected.iter().map(addr_type_of).collect()
}

fn preimage_len(u: &WalletUtxo) -> usize {
    let flag = u.prev.condition_flag;
    let len = u.prev.preimage.as_ref().map_or(0, Vec::len);
    if (flag == COND_FLAG_HASHLOCK || flag == COND_FLAG_TIMELOCK_HASHLOCK) && len > 0 {
        return len;
    }
    if is_refund_flag(flag) && u.c4_role == Some(Role::Redeem) && len > 0 {
        return len;
    }
    0
}

pub fn preimage_lens(selected: &[WalletUtxo]) -> Vec<usize> {
    selected.iter().map(preimage_len).collect()
}

fn change_script_len(selected: &[WalletUtxo]) -> usize {
    let mut longest = 22_usize;
    for u in selected {
        if let Some(row) = &u.wallet_address {
            if row.chain == CHAIN_IMPORTED && !row.script_pubkey.is_empty() {
                longest = longest.max(row.script_pubkey.len() / 2);
            }
        }
    }
    longest
}

// ------------------------------------------------------------------------------------------------------ coin selection

/// `CoinSelection`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinSelection {
    pub utxos: Vec<WalletUtxo>,
    pub fee: i128,
    /// 0 if folded into the fee (below dust).
    pub change: i128,
}

fn is_change(u: &WalletUtxo) -> bool {
    u.wallet_address.as_ref().is_some_and(|r| r.chain == CHAIN_INTERNAL)
}

fn spendable_candidates(utxos: &[WalletUtxo], height: i64, block_time: i64) -> Result<Vec<WalletUtxo>, SendFailure> {
    let mut candidates: Vec<WalletUtxo> = utxos.iter().filter(|u| is_utxo_spendable_now(u, height, block_time)).cloned().collect();
    resolve_c4_inputs(&mut candidates, height, block_time)?;
    candidates.sort_by_key(|u| (u8::from(!is_change(u)), u.prev.value));
    Ok(candidates)
}

type SizeFn<'a> = &'a dyn Fn(&InputTally) -> usize;

fn select_with(
    candidates: Vec<WalletUtxo>,
    target: i128,
    rate: &Rate,
    max_inputs: usize,
    size_with_change: SizeFn<'_>,
    size_without_change: SizeFn<'_>,
) -> Result<CoinSelection, SendFailure> {
    let mut selected: Vec<WalletUtxo> = Vec::new();
    let mut input_sum: i128 = 0;
    let mut fee: i128 = 0;
    let mut covered = false;
    let mut tally = InputTally::default();
    for u in candidates {
        input_sum += i128::from(u.prev.value);
        tally.add(&u);
        selected.push(u);
        if selected.len() > max_inputs {
            return Err(SendFailure::too_many(max_inputs));
        }
        let size = size_with_change(&tally);
        if size > MAX_TX_BYTES {
            return Err(SendFailure::too_large());
        }
        fee = fee_for_size(i128::try_from(size).unwrap_or(i128::MAX), rate);
        if input_sum >= target + fee {
            covered = true;
            break;
        }
    }
    if !covered {
        return Err(SendFailure::insufficient(format!(
            "Not enough spendable funds: have {input_sum} Teno, need {} Teno (including an estimated {fee} Teno fee).",
            target + fee
        )));
    }
    let mut change = input_sum - target - fee;
    if change < i128::from(DUST_LIMIT) {
        let size_no_change = size_without_change(&tally);
        fee = input_sum - target;
        if fee < fee_for_size(i128::try_from(size_no_change).unwrap_or(i128::MAX), rate) {
            return Err(SendFailure::insufficient(format!(
                "Not enough spendable funds once the leftover change ({change} Teno) is folded into the fee instead (it's below the {DUST_LIMIT}-Teno dust limit)."
            )));
        }
        change = 0;
    }
    Ok(CoinSelection { utxos: selected, fee, change })
}

/// `select_coins(...)`: UTXOs to cover `target_amount` plus the fee at `rate`; change-address coins first, then ascending by value.
///
/// # Errors
/// [`SendFailure`] (`SendError`, `InsufficientFundsError`, `TooManyInputsError`).
pub fn select_coins(
    utxos: &[WalletUtxo],
    target_amount: u64,
    rate: &Rate,
    height: i64,
    block_time: i64,
    max_inputs: usize,
    opts: &SizeOpts,
) -> Result<CoinSelection, SendFailure> {
    if target_amount == 0 {
        return Err(SendFailure::send("Amount must be positive"));
    }
    let candidates = spendable_candidates(utxos, height, block_time)?;
    let with = |t: &InputTally| {
        let o = SizeOpts { change_script_len: t.change_len, ..*opts };
        t.size(estimate_size(&[], 2, &o, &[]))
    };
    let without = |t: &InputTally| t.size(estimate_size(&[], 1, opts, &[]));
    select_with(candidates, i128::from(target_amount), rate, max_inputs, &with, &without)
}

/// `select_coins_for_outputs(...)`: for any number of real payment outputs.
///
/// # Errors
/// [`SendFailure`].
pub fn select_coins_for_outputs(
    utxos: &[WalletUtxo],
    outputs: &[TxOut],
    rate: &Rate,
    height: i64,
    block_time: i64,
    max_inputs: usize,
) -> Result<CoinSelection, SendFailure> {
    let target: i128 = outputs.iter().map(|o| i128::from(o.value)).sum();
    if target <= 0 {
        return Err(SendFailure::send("Amount must be positive"));
    }
    let candidates = spendable_candidates(utxos, height, block_time)?;
    let with = |t: &InputTally| t.size(estimate_size_for_outputs(&[], outputs, &[], true, t.change_len));
    let without = |t: &InputTally| t.size(estimate_size_for_outputs(&[], outputs, &[], false, 22));
    select_with(candidates, target, rate, max_inputs, &with, &without)
}

/// # Errors
/// [`SendFailure`].
pub fn select_coins_fixed_fee(utxos: &[WalletUtxo], target_amount: i128, fixed_fee: i128, height: i64, block_time: i64, max_inputs: usize) -> Result<CoinSelection, SendFailure> {
    let candidates = spendable_candidates(utxos, height, block_time)?;
    let needed = target_amount + fixed_fee;
    let mut selected: Vec<WalletUtxo> = Vec::new();
    let mut input_sum: i128 = 0;
    let mut covered = false;
    let mut tally = InputTally::default();
    for u in candidates {
        input_sum += i128::from(u.prev.value);
        tally.add(&u);
        selected.push(u);
        if selected.len() > max_inputs {
            return Err(SendFailure::too_many(max_inputs));
        }
        // the inputs alone; `sign_and_check` checks the finished transaction
        if tally.base + tally.witness > MAX_TX_BYTES {
            return Err(SendFailure::too_large());
        }
        if input_sum >= needed {
            covered = true;
            break;
        }
    }
    if !covered {
        return Err(SendFailure::insufficient(format!("Not enough spendable funds: have {input_sum} Teno, need {needed} Teno ({fixed_fee} Teno fixed fee).")));
    }
    let mut change = input_sum - needed;
    let mut fee = fixed_fee;
    if change > 0 && change < i128::from(DUST_LIMIT) {
        fee += change;
        change = 0;
    }
    Ok(CoinSelection { utxos: selected, fee, change })
}

// ------------------------------------------------------------------------------------------------ change destination

fn imported_best(utxos: &[WalletUtxo]) -> (Vec<(String, i128)>, usize) {
    let mut imported: Vec<(String, i128)> = Vec::new();
    let mut hd_inputs = 0_usize;
    for u in utxos {
        match &u.wallet_address {
            Some(row) if row.chain == CHAIN_IMPORTED => {
                let v = i128::from(u.prev.value);
                if let Some(e) = imported.iter_mut().find(|(k, _)| *k == row.script_pubkey) {
                    e.1 += v;
                } else {
                    imported.push((row.script_pubkey.clone(), v));
                }
            }
            _ => hd_inputs += 1,
        }
    }
    (imported, hd_inputs)
}

fn first_best(imported: &[(String, i128)]) -> Option<&String> {
    let mut best: Option<&(String, i128)> = None;
    for e in imported {
        if best.is_none_or(|b| e.1 > b.1) {
            best = Some(e);
        }
    }
    best.map(|b| &b.0)
}

fn unhex(text: &str) -> Result<Vec<u8>, SendFailure> {
    super::textutil::bytes_fromhex(text).map_err(|m| SendFailure::of("ValueError", m))
}

/// `change_destination(tcb_conn, utxos)`: `(scriptPubKey, reserved_row)`: coins of an imported key go back to their own address (nothing
/// reserved); otherwise a freshly reserved BIP-84 internal address.
///
/// # Errors
/// [`SendFailure`].
pub fn change_destination(conn: &Tcb, utxos: &[WalletUtxo], net: &Network) -> Result<(Vec<u8>, Option<AddressRow>), SendFailure> {
    let (imported, hd_inputs) = imported_best(utxos);
    let has_hd_tree = conn.get_account_xpub("p2wpkh")?.is_some();
    if !imported.is_empty() && (hd_inputs == 0 || !has_hd_tree) {
        if let Some(best) = first_best(&imported) {
            return Ok((unhex(best)?, None));
        }
    }
    let row = get_or_create_next_address(conn, "p2wpkh", CHAIN_INTERNAL, "", net)?.ok_or_else(|| SendFailure::of("TypeError", "no address is available"))?;
    Ok((unhex(&row.script_pubkey)?, Some(row)))
}

/// `pick_change_row(tcb_conn, utxos)`: `(scriptPubKey, address_row, created)` for the change of an UNSIGNED transaction.
///
/// # Errors
/// [`SendFailure`].
pub fn pick_change_row(conn: &Tcb, utxos: &[WalletUtxo], net: &Network) -> Result<(Vec<u8>, Option<AddressRow>, bool), SendFailure> {
    let (imported, hd_inputs) = imported_best(utxos);
    let has_hd_tree = conn.get_account_xpub("p2wpkh")?.is_some();
    if !imported.is_empty() && (hd_inputs == 0 || !has_hd_tree) {
        if let Some(best) = first_best(&imported) {
            let row = conn.get_address_row_by_script(best)?;
            return Ok((unhex(best)?, row, false));
        }
    }
    let mut newest: Option<AddressRow> = None;
    for r in conn.list_addresses(Some("p2wpkh"), Some(CHAIN_INTERNAL))? {
        if !r.used && newest.as_ref().is_none_or(|b| r.idx > b.idx) {
            newest = Some(r);
        }
    }
    if let Some(row) = newest {
        return Ok((unhex(&row.script_pubkey)?, Some(row), false));
    }
    let row = get_or_create_next_address(conn, "p2wpkh", CHAIN_INTERNAL, "", net)?.ok_or_else(|| SendFailure::of("TypeError", "no address is available"))?;
    Ok((unhex(&row.script_pubkey)?, Some(row), true))
}

// ------------------------------------------------------------------------------------------------------- building

/// `change_script` (the caller's choice, nothing reserved) wins, else `change_row`, else [`change_destination`].
///
/// # Errors
/// [`SendFailure`].
pub fn build_unsigned(
    conn: &Tcb,
    selection: &CoinSelection,
    mut vout: Vec<TxOut>,
    change_row: Option<&AddressRow>,
    change_script: Option<&[u8]>,
    net: &Network,
) -> Result<(Transaction, Option<AddressRow>), SendFailure> {
    let mut reserved = None;
    if selection.change > 0 {
        let script = if let Some(s) = change_script {
            s.to_vec()
        } else if let Some(r) = change_row {
            unhex(&r.script_pubkey)?
        } else {
            let (s, row) = change_destination(conn, &selection.utxos, net)?;
            reserved = row;
            s
        };
        vout.push(TxOut::standard(u64::try_from(selection.change).unwrap_or(0), script));
    }
    let vin = selection
        .utxos
        .iter()
        .map(|u| TxIn { prev_txid: u.prev.txid, vout: u.prev.vout, script_sig: Vec::new(), sequence: 0xffff_ffff, witness: Vec::new() })
        .collect();
    Ok((Transaction { version: 1, vin, vout, locktime: 0, has_witness: false }, reserved))
}

/// # Errors
/// [`SendFailure`].
pub fn assert_inputs_unlocked(selection: &CoinSelection, height: i64, block_time: i64) -> Result<(), SendFailure> {
    for u in &selection.utxos {
        if let Err(reason) = validate_conditional_spend_row(&u.prev, height, block_time) {
            return Err(SendFailure::send(format!("Input {}:{} is not spendable yet: {reason}", u.prev.txid_hex(), u.prev.vout)));
        }
    }
    Ok(())
}

/// # Errors
/// [`SendFailure`].
pub fn check_lock_timing(timelock: Option<&TimeLock>, hashlock: Option<&HashLock>, refundlock: Option<&AnyRefund>, height: i64, block_time: i64) -> Result<(), SendFailure> {
    if let Some(t) = timelock {
        t.check_in_future(height, block_time).map_err(|e| SendFailure::send(e.0))?;
    }
    if let Some(r) = refundlock {
        if timelock.is_some() || hashlock.is_some() {
            return Err(SendFailure::send("A refund lock cannot be combined with a time lock or a hash lock."));
        }
        r.check_expiry_ahead(height, block_time).map_err(SendFailure::send)?;
    }
    Ok(())
}

/// # Errors
/// [`SendFailure`].
pub fn check_c4_policy(destination: &str, amount: u64, refundlock: Option<&AnyRefund>, height: i64, block_time: i64, net: &Network) -> Result<(), SendFailure> {
    let Some(lock) = refundlock else {
        return Ok(());
    };
    let dest = script_of(destination, net)
        .ok_or_else(|| SendFailure::send(format!("Could not resolve a valid script for address {}", to_text_quoted(destination))))?;
    let out = c4_refund_output(amount, &dest, lock, net)?;
    let next = u64::try_from(height.saturating_add(1)).unwrap_or(0);
    let now = u64::try_from(block_time).unwrap_or(0);
    let verdict = match lock {
        AnyRefund::Full(_) => check_c5_output_policy(&out, next, now),
        AnyRefund::Refund(_) => check_c4_output_policy(&out, next, now),
    };
    verdict.map_err(SendFailure::send)
}

/// # Errors
/// [`SendFailure`]; a change address reserved here is removed again.
pub fn finish_transaction(conn: &Tcb, keys: &KeyRing, selection: &CoinSelection, vout: Vec<TxOut>, net: &Network) -> Result<(Transaction, Option<AddressRow>), SendFailure> {
    let (mut tx, change_row) = build_unsigned(conn, selection, vout, None, None, net)?;
    let signed = sign_and_check(&mut tx, keys, selection);
    if let Err(e) = signed {
        if let Some(r) = &change_row {
            conn.remove_address(&r.address).ok();
        }
        return Err(e);
    }
    Ok((tx, change_row))
}

fn sign_and_check(tx: &mut Transaction, keys: &KeyRing, selection: &CoinSelection) -> Result<(), SendFailure> {
    for (i, u) in selection.utxos.iter().enumerate() {
        let Some(row) = &u.wallet_address else {
            return Err(SendFailure::send(format!("UTXO {}:{} is not annotated with a wallet address", u.prev.txid_hex(), u.prev.vout)));
        };
        let owner: AddrRow = row.to_addr_row().ok_or_else(|| SendFailure::of("ValueError", "Non-hexadecimal digit found"))?;
        let key = keys.private_key_for(&owner)?;
        sign_input(tx, i, &u.prev, u.c4_role, &owner, key.as_ref())?;
    }
    tx.has_witness = tx.vin.iter().any(|v| !v.witness.is_empty());
    if tx.serialize().len() > MAX_TX_BYTES {
        return Err(SendFailure::too_large());
    }
    for (i, u) in selection.utxos.iter().enumerate() {
        let (ok, reason) = verify_signed_input(tx, i, &u.prev, u.c4_role);
        if !ok {
            return Err(SendFailure::send(reason));
        }
    }
    Ok(())
}

/// The result of building a send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub tx: Transaction,
    pub selection: CoinSelection,
    /// The change address row (created here only when `Some` and the caller must free it if broadcasting fails).
    pub change_row: Option<AddressRow>,
}

/// The arguments of [`create_send_transaction`].
#[derive(Debug, Clone)]
pub struct SendRequest<'a> {
    pub destination: &'a str,
    pub amount: u64,
    pub height: i64,
    pub block_time: i64,
    pub fee_rate: Option<Rate>,
    pub fixed_fee: Option<i128>,
    pub timelock: Option<TimeLock>,
    pub hashlock: Option<HashLock>,
    pub refundlock: Option<AnyRefund>,
}

const MSG_BOTH_FEES: &str = "Specify exactly one of fee_rate or fixed_fee, not both and not neither";

fn check_fee_choice(fee_rate: Option<&Rate>, fixed_fee: Option<i128>) -> Result<(), SendFailure> {
    if fee_rate.is_none() == fixed_fee.is_none() {
        return Err(SendFailure::send(MSG_BOTH_FEES));
    }
    Ok(())
}

fn check_fee_values(fee_rate: Option<&Rate>, fixed_fee: Option<i128>) -> Result<(), SendFailure> {
    if let Some(f) = fixed_fee {
        if f <= 0 {
            return Err(SendFailure::send("Fixed fee must be positive"));
        }
    } else if let Some(r) = fee_rate {
        if !r.is_positive() {
            return Err(SendFailure::send("Fee rate must be positive"));
        }
    }
    Ok(())
}

/// `create_send_transaction(...)`: select coins, build and sign. Exactly one of `fee_rate` / `fixed_fee`.
///
/// # Errors
/// [`SendFailure`]. On any failure nothing stays reserved.
pub fn create_send_transaction(conn: &Tcb, keys: &KeyRing, utxos: &[WalletUtxo], req: &SendRequest<'_>, net: &Network) -> Result<Built, SendFailure> {
    check_fee_choice(req.fee_rate.as_ref(), req.fixed_fee)?;
    check_lock_timing(req.timelock.as_ref(), req.hashlock.as_ref(), req.refundlock.as_ref(), req.height, req.block_time)?;
    check_c4_policy(req.destination, req.amount, req.refundlock.as_ref(), req.height, req.block_time, net)?;
    check_fee_values(req.fee_rate.as_ref(), req.fixed_fee)?;
    let mut selection = if let Some(fee) = req.fixed_fee {
        select_coins_fixed_fee(utxos, i128::from(req.amount), fee, req.height, req.block_time, MAX_SEND_INPUTS)?
    } else {
        let rate = req.fee_rate.unwrap_or(Rate::int(0));
        let opts = SizeOpts {
            timelock_output: req.timelock.is_some(),
            hashlock_output: req.hashlock.is_some(),
            refundlock_output: matches!(req.refundlock, Some(AnyRefund::Refund(_))),
            fulllock_output: matches!(req.refundlock, Some(AnyRefund::Full(_))),
            dest_script_len: script_of(req.destination, net).map_or(22, |s| s.len()),
            change_script_len: 22,
        };
        select_coins(utxos, req.amount, &rate, req.height, req.block_time, MAX_SEND_INPUTS, &opts)?
    };
    assert_inputs_unlocked(&selection, req.height, req.block_time)?;
    resolve_c4_inputs(&mut selection.utxos, req.height, req.block_time)?;
    let out = payment_output(req.destination, req.amount, req.timelock.as_ref(), req.hashlock.as_ref(), req.refundlock.as_ref(), net)?;
    let (tx, change_row) = finish_transaction(conn, keys, &selection, vec![out], net)?;
    Ok(Built { tx, selection, change_row })
}

// ----------------------------------------------------------------------------------------------- several recipients

/// `Payment`: one recipient of a send with its own lock.
#[derive(Debug, Clone)]
pub struct Payment {
    pub address: String,
    pub amount: u64,
    pub timelock: Option<TimeLock>,
    pub hashlock: Option<HashLock>,
    pub refundlock: Option<AnyRefund>,
}

/// `create_multi_send_transaction(...)`: ONE transaction paying every payment (output i = payment i; change last).
///
/// # Errors
/// [`SendFailure`]; a problem of one payment is reported as "Recipient N: ...".
pub fn create_multi_send_transaction(
    conn: &Tcb,
    keys: &KeyRing,
    utxos: &[WalletUtxo],
    payments: &[Payment],
    height: i64,
    block_time: i64,
    fee_rate: Option<Rate>,
    fixed_fee: Option<i128>,
    net: &Network,
) -> Result<Built, SendFailure> {
    check_fee_choice(fee_rate.as_ref(), fixed_fee)?;
    if payments.is_empty() {
        return Err(SendFailure::send("Add at least one recipient."));
    }
    let mut outputs: Vec<TxOut> = Vec::new();
    for (i, pay) in payments.iter().enumerate() {
        let one = (|| -> Result<TxOut, SendFailure> {
            if pay.amount < DUST_LIMIT {
                return Err(SendFailure::send(format!("The amount is below the minimum of {DUST_LIMIT} Teno ({}).", tec(i128::from(DUST_LIMIT)))));
            }
            check_lock_timing(pay.timelock.as_ref(), pay.hashlock.as_ref(), pay.refundlock.as_ref(), height, block_time)?;
            check_c4_policy(&pay.address, pay.amount, pay.refundlock.as_ref(), height, block_time, net)?;
            payment_output(&pay.address, pay.amount, pay.timelock.as_ref(), pay.hashlock.as_ref(), pay.refundlock.as_ref(), net)
        })();
        match one {
            Ok(o) => outputs.push(o),
            Err(e) if e.is_send_error() => return Err(SendFailure::send(format!("Recipient {}: {}", i + 1, e.message))),
            Err(e) => return Err(e),
        }
    }
    let total: i128 = outputs.iter().map(|o| i128::from(o.value)).sum();
    check_fee_values(fee_rate.as_ref(), fixed_fee)?;
    let mut selection = if let Some(fee) = fixed_fee {
        select_coins_fixed_fee(utxos, total, fee, height, block_time, MAX_SEND_INPUTS)?
    } else {
        select_coins_for_outputs(utxos, &outputs, &fee_rate.unwrap_or(Rate::int(0)), height, block_time, MAX_SEND_INPUTS)?
    };
    assert_inputs_unlocked(&selection, height, block_time)?;
    resolve_c4_inputs(&mut selection.utxos, height, block_time)?;
    let (tx, change_row) = finish_transaction(conn, keys, &selection, outputs, net)?;
    Ok(Built { tx, selection, change_row })
}

#[must_use]
pub fn coin_owner_row(u: &WalletUtxo, height: i64, block_time: i64) -> Option<AddressRow> {
    if is_refund_flag(u.prev.condition_flag) {
        return match wallet_path(u, height, block_time) {
            Some(Role::Redeem) => u.redeem_wallet_address.clone(),
            Some(Role::Refund) => u.refund_wallet_address.clone(),
            None => None,
        };
    }
    u.wallet_address.clone()
}

/// The arguments of [`build_unsigned_multi_transaction`].
#[derive(Debug, Clone)]
pub struct MultiBuild<'a> {
    pub outputs: Vec<TxOut>,
    pub height: i64,
    pub block_time: i64,
    pub fee_rate: Option<Rate>,
    pub fixed_fee: Option<i128>,
    /// `None` = every wallet coin; else `{address: source_tag}`.
    pub allowed_owners: Option<BTreeMap<String, String>>,
    /// `{(txid_hex, vout)}` never selected.
    pub excluded: BTreeSet<(String, u32)>,
    pub change_address: Option<&'a str>,
}

/// `build_unsigned_multi_transaction(...)`: select coins and build ONE UNSIGNED transaction that creates exactly `outputs`.
///
/// # Errors
/// [`SendFailure`]; a change address derived here is removed again if the build fails afterwards.
pub fn build_unsigned_multi_transaction(conn: &Tcb, utxos: &[WalletUtxo], args: &MultiBuild<'_>, net: &Network) -> Result<Built, SendFailure> {
    check_fee_choice(args.fee_rate.as_ref(), args.fixed_fee)?;
    if args.outputs.is_empty() {
        return Err(SendFailure::send("Add at least one recipient."));
    }
    check_fee_values(args.fee_rate.as_ref(), args.fixed_fee)?;
    let mut candidates: Vec<WalletUtxo> = Vec::new();
    for u in utxos {
        if args.excluded.contains(&(u.prev.txid_hex(), u.prev.vout)) {
            continue;
        }
        let mut copy = u.clone();
        if let Some(tags) = &args.allowed_owners {
            let Some(owner) = coin_owner_row(&copy, args.height, args.block_time) else {
                continue;
            };
            let Some(tag) = tags.get(&owner.address) else {
                continue;
            };
            copy.from_source = Some(tag.clone());
        }
        candidates.push(copy);
    }
    let total: i128 = args.outputs.iter().map(|o| i128::from(o.value)).sum();
    let mut selection = if let Some(fee) = args.fixed_fee {
        select_coins_fixed_fee(&candidates, total, fee, args.height, args.block_time, MAX_SEND_INPUTS)?
    } else {
        select_coins_for_outputs(&candidates, &args.outputs, &args.fee_rate.unwrap_or(Rate::int(0)), args.height, args.block_time, MAX_SEND_INPUTS)?
    };
    assert_inputs_unlocked(&selection, args.height, args.block_time)?;
    resolve_c4_inputs(&mut selection.utxos, args.height, args.block_time)?;

    let mut change_row: Option<AddressRow> = None;
    let mut created = false;
    let mut change_script: Option<Vec<u8>> = None;
    if selection.change > 0 {
        if let Some(addr) = args.change_address {
            change_script = Some(script_of(addr, net).ok_or_else(|| {
                SendFailure::send(format!("Could not resolve a valid script for the change address {}", to_text_quoted(addr)))
            })?);
        } else {
            let (s, row, c) = pick_change_row(conn, &selection.utxos, net)?;
            change_script = Some(s);
            change_row = row;
            created = c;
        }
    }
    match build_unsigned(conn, &selection, args.outputs.clone(), None, change_script.as_deref(), net) {
        Ok((tx, _)) => Ok(Built { tx, selection, change_row }),
        Err(e) => {
            if created {
                if let Some(r) = &change_row {
                    conn.remove_address(&r.address).ok();
                }
            }
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------- sweep

/// `SweepPlan`: what "send everything" would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepPlan {
    pub selection: CoinSelection,
    /// Teno that reaches the recipient: the spendable total minus the fee.
    pub amount: i128,
    /// Estimated size in bytes (`None` with a fixed fee).
    pub size: Option<usize>,
    /// Spendable coins that did not fit in one transaction.
    pub skipped: usize,
}

/// `plan_sweep(...)`: spend EVERY coin this wallet can spend right now, one output, no change.
///
/// # Errors
/// [`SendFailure`].
pub fn plan_sweep(
    utxos: &[WalletUtxo],
    template: &TxOut,
    height: i64,
    block_time: i64,
    fee_rate: Option<Rate>,
    fixed_fee: Option<i128>,
    max_inputs: usize,
) -> Result<SweepPlan, SendFailure> {
    check_fee_choice(fee_rate.as_ref(), fixed_fee)?;
    check_fee_values(fee_rate.as_ref(), fixed_fee)?;
    let mut candidates: Vec<WalletUtxo> = utxos.iter().filter(|u| is_utxo_spendable_now(u, height, block_time)).cloned().collect();
    resolve_c4_inputs(&mut candidates, height, block_time)?;
    if candidates.is_empty() {
        return Err(SendFailure::insufficient("There are no spendable coins in this wallet right now."));
    }
    candidates.sort_by(|a, b| b.prev.value.cmp(&a.prev.value).then_with(|| a.prev.txid_hex().cmp(&b.prev.txid_hex())).then(a.prev.vout.cmp(&b.prev.vout)));
    // as many of the largest coins as one transaction can carry
    let empty = estimate_size_for_outputs(&[], std::slice::from_ref(template), &[], false, 22);
    let mut tally = InputTally::default();
    let fits = candidates
        .iter()
        .take(max_inputs)
        .take_while(|u| {
            tally.add(u);
            tally.size(empty) <= MAX_TX_BYTES
        })
        .count();
    let skipped = candidates.len() - fits;
    candidates.truncate(fits);
    let total: i128 = candidates.iter().map(|u| i128::from(u.prev.value)).sum();
    let mut size = None;
    let fee = if let Some(f) = fixed_fee {
        f
    } else {
        let rate = fee_rate.unwrap_or(Rate::int(0));
        let s = estimate_size_for_outputs(&types_of(&candidates), std::slice::from_ref(template), &preimage_lens(&candidates), false, 22);
        size = Some(s);
        fee_for_size(i128::try_from(s).unwrap_or(i128::MAX), &rate)
    };
    let amount = total - fee;
    if amount < i128::from(DUST_LIMIT) {
        return Err(SendFailure::insufficient(format!(
            "The available balance ({}) does not cover the fee ({}) plus the minimum amount of {DUST_LIMIT} Teno.",
            tec(total),
            tec(fee)
        )));
    }
    Ok(SweepPlan { selection: CoinSelection { utxos: candidates, fee, change: 0 }, amount, size, skipped })
}

/// The arguments of [`create_sweep_transaction`].
#[derive(Debug, Clone)]
pub struct SweepRequest<'a> {
    pub destination: &'a str,
    pub height: i64,
    pub block_time: i64,
    pub fee_rate: Option<Rate>,
    pub fixed_fee: Option<i128>,
    pub timelock: Option<TimeLock>,
    pub hashlock: Option<HashLock>,
    pub refundlock: Option<AnyRefund>,
}

/// `create_sweep_transaction(...)`: build and sign the "send everything" transaction.
///
/// # Errors
/// [`SendFailure`].
pub fn create_sweep_transaction(conn: &Tcb, keys: &KeyRing, utxos: &[WalletUtxo], req: &SweepRequest<'_>, net: &Network) -> Result<(Transaction, SweepPlan), SendFailure> {
    check_lock_timing(req.timelock.as_ref(), req.hashlock.as_ref(), req.refundlock.as_ref(), req.height, req.block_time)?;
    let template = payment_output(req.destination, 1, req.timelock.as_ref(), req.hashlock.as_ref(), req.refundlock.as_ref(), net)?;
    let mut plan = plan_sweep(utxos, &template, req.height, req.block_time, req.fee_rate, req.fixed_fee, MAX_SEND_INPUTS)?;
    check_c4_policy(req.destination, u64::try_from(plan.amount).unwrap_or(0), req.refundlock.as_ref(), req.height, req.block_time, net)?;
    assert_inputs_unlocked(&plan.selection, req.height, req.block_time)?;
    resolve_c4_inputs(&mut plan.selection.utxos, req.height, req.block_time)?;
    let output = payment_output(req.destination, u64::try_from(plan.amount).unwrap_or(0), req.timelock.as_ref(), req.hashlock.as_ref(), req.refundlock.as_ref(), net)?;
    let (tx, _no_change) = finish_transaction(conn, keys, &plan.selection, vec![output], net)?;
    Ok((tx, plan))
}

#[cfg(test)]
mod size_tests {
    use super::*;

    /// The running sum equals the full serialization, across the input-count varint step and with mixed input types.
    #[test]
    fn the_input_tally_matches_the_full_estimate() {
        let opts = SizeOpts::default();
        for types in [vec!["p2pkh"; 300], vec!["p2wpkh"; 300], ["p2pkh", "p2wpkh", "p2sh", "p2pk"].repeat(70)] {
            let types: Vec<String> = types.iter().map(|t| (*t).to_owned()).collect();
            let mut tally = InputTally::default();
            for (n, t) in types.iter().enumerate() {
                let mut txin = blank_input();
                dummy_sign(&mut txin, t, 0);
                tally.count += 1;
                tally.base += 36 + var_len(txin.script_sig.len()) + txin.script_sig.len() + 4;
                tally.witness += var_len(txin.witness.len()) + txin.witness.iter().map(|w| var_len(w.len()) + w.len()).sum::<usize>();
                tally.any_witness |= !txin.witness.is_empty();
                assert_eq!(tally.size(estimate_size(&[], 2, &opts, &[])), estimate_size(&types[..=n], 2, &opts, &[]), "{t} {n}");
            }
        }
    }

    /// Timing only (`--ignored --nocapture`): signing cost per input of a 10,000-input transaction.
    #[test]
    #[ignore]
    fn signing_time_of_a_large_transaction() {
        let mut tx = Transaction { version: 1, vin: vec![blank_input(); 10_000], vout: vec![TxOut::standard(1, vec![0; 22])], locktime: 0, has_witness: false };
        let started = std::time::Instant::now();
        for i in 0..100 {
            crate::wallet::signing::sign_p2wpkh_input(&mut tx, i, &[7; 32], 1000).expect("sign");
        }
        eprintln!("per input: {:?}", started.elapsed() / 100);
    }
}
