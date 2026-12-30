// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! They are pure functions of their arguments and of the UTXO set / tip: no signing, no pool.
//!
//! The five `create_*_output` commands catch every exception and answer `{"error": "<command> failed: <exception>"}`;
//! `create_raw_transaction` does not catch anything.
use super::queries::{arg_at, from_hex_spaced};
use super::NodeState;
use crate::consensus::address::{script_for_address, Network, ScriptLookup};
use crate::consensus::params::{DUST_LIMIT, MAX_LOCK_TIME, TENOS_PER_TEC};
use crate::consensus::tx::{
    serialize_output_script, Condition, TimeMode, Transaction, TxIn, TxOut,
};
use crate::mempool::policy::{check_c5_output_policy, classify_owner_script, LOCKTIME_THRESHOLD};
use crate::rpc::build::{cps, hex_of, jstr, ju64, obj};
use crate::rpc::dispatch::{bech32_decode_non_str, lossy, RpcFailure};
use crate::rpc::json::{JsonValue, Utext};
use crate::rpc::textfmt::{float_repr, to_text, is_truthy, QuoteError};
use num_bigint::BigInt;
use num_traits::{FromPrimitive, Signed, ToPrimitive, Zero};
use std::cmp::Ordering;

type Selection = (Vec<([u8; 32], u32)>, BigInt);
type Args<'a> = &'a [(Option<&'static str>, JsonValue)];

struct Exc(Utext);
type Res<T> = Result<T, Exc>;

fn exc(msg: &str) -> Exc {
    Exc(cps(msg))
}

fn from_failure(f: RpcFailure) -> Exc {
    match f {
        RpcFailure::Unknown(m) | RpcFailure::Value(m) => Exc(m),
        RpcFailure::Other { message, .. } => Exc(message),
    }
}

fn from_repr(e: QuoteError) -> Exc {
    match e {
        QuoteError::Value(m) | QuoteError::Recursion(m) => exc(&m),
    }
}

fn error_dict(msg: Utext) -> JsonValue {
    obj(vec![("error", JsonValue::Str(msg))])
}

fn text(parts: &[&[u32]]) -> Utext {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

fn msg(s: &str) -> Utext {
    cps(s)
}

fn show(v: &JsonValue) -> Res<Utext> {
    to_text(v).map_err(from_repr)
}

// ------------------------------------------------------------------------------------------------ numbers

#[derive(Clone)]
enum Num {
    Int(BigInt),
    Float(f64),
}

fn num(v: &JsonValue) -> Option<Num> {
    match v {
        JsonValue::Int(i) => Some(Num::Int(i.clone())),
        JsonValue::Bool(b) => Some(Num::Int(BigInt::from(u8::from(*b)))),
        JsonValue::Float(f) => Some(Num::Float(*f)),
        _ => None,
    }
}

fn cmp_float_int(f: f64, i: &BigInt) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    if f.is_infinite() {
        return Some(if f > 0.0 {
            Ordering::Greater
        } else {
            Ordering::Less
        });
    }
    let t = f.trunc();
    let ti = BigInt::from_f64(t)?;
    match ti.cmp(i) {
        Ordering::Equal => {
            let frac = f - t;
            Some(if frac > 0.0 {
                Ordering::Greater
            } else if frac < 0.0 {
                Ordering::Less
            } else {
                Ordering::Equal
            })
        }
        other => Some(other),
    }
}

fn cmp_num(a: &Num, b: &Num) -> Option<Ordering> {
    match (a, b) {
        (Num::Int(x), Num::Int(y)) => Some(x.cmp(y)),
        (Num::Float(x), Num::Float(y)) => x.partial_cmp(y),
        (Num::Float(f), Num::Int(i)) => cmp_float_int(*f, i),
        (Num::Int(i), Num::Float(f)) => cmp_float_int(*f, i).map(Ordering::reverse),
    }
}

#[derive(Clone, Copy)]
enum Op {
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn symbol(self) -> &'static str {
        match self {
            Op::Lt => "<",
            Op::Le => "<=",
            Op::Gt => ">",
            Op::Ge => ">=",
        }
    }
}

fn compare(v: &JsonValue, op: Op, rhs: &BigInt) -> Res<bool> {
    let Some(n) = num(v) else {
        return Err(exc(&format!(
            "'{}' cannot compare {} with a number",
            op.symbol(),
            v.type_name()
        )));
    };
    let ord = cmp_num(&n, &Num::Int(rhs.clone()));
    Ok(match (op, ord) {
        (_, None) => false,
        (Op::Lt, Some(o)) => o == Ordering::Less,
        (Op::Le, Some(o)) => o != Ordering::Greater,
        (Op::Gt, Some(o)) => o == Ordering::Greater,
        (Op::Ge, Some(o)) => o != Ordering::Less,
    })
}

/// `value == k` for a small `int` constant (`time_mode in (1, 2)`).
fn equals(v: &JsonValue, k: i64) -> bool {
    num(v).is_some_and(|n| cmp_num(&n, &Num::Int(BigInt::from(k))) == Some(Ordering::Equal))
}

/// NaN and infinity raise).
fn to_int(n: &Num) -> Res<BigInt> {
    match n {
        Num::Int(i) => Ok(i.clone()),
        Num::Float(f) if f.is_nan() => Err(exc("cannot convert float NaN to integer")),
        Num::Float(f) if f.is_infinite() => Err(exc("cannot convert float infinity to integer")),
        Num::Float(f) => BigInt::from_f64(f.trunc()).ok_or_else(|| exc("cannot convert float")),
    }
}

fn num_str(v: &JsonValue) -> Res<Utext> {
    match v {
        JsonValue::Float(f) => Ok(cps(&float_repr(*f))),
        other => show(other),
    }
}

/// `f"{value:02x}"`.
fn hex02(v: &JsonValue) -> Res<String> {
    match v {
        JsonValue::Int(_) | JsonValue::Bool(_) => {
            let Some(Num::Int(i)) = num(v) else {
                return Err(exc("unreachable"));
            };
            let neg = i.is_negative();
            let digits = i.abs().to_str_radix(16);
            let width = if neg { 1 } else { 2 };
            let padded = format!("{digits:0>width$}");
            Ok(if neg { format!("-{padded}") } else { padded })
        }
        JsonValue::Float(_) | JsonValue::Str(_) => Err(exc(&format!(
            "Unknown format code 'x' for object of type '{}'",
            v.type_name()
        ))),
        other => Err(exc(&format!(
            "cannot format a value of type {}",
            other.type_name()
        ))),
    }
}

fn pack_u64(v: &JsonValue) -> Res<u64> {
    match num(v) {
        Some(Num::Int(i)) => i
            .to_u64()
            .ok_or_else(|| exc("'Q' format requires 0 <= number <= 18446744073709551615")),
        _ => Err(exc("required argument is not an integer")),
    }
}

fn int_u64(v: &JsonValue) -> Res<u64> {
    let n = num(v).ok_or_else(|| exc("expected a number"))?;
    to_int(&n)?
        .to_u64()
        .ok_or_else(|| exc("'Q' format requires 0 <= number <= 18446744073709551615"))
}

fn time_mode_of(v: &JsonValue) -> TimeMode {
    if equals(v, 2) {
        TimeMode::Timestamp
    } else {
        TimeMode::Height
    }
}

// ------------------------------------------------------------------------------------------------ shared steps

fn secret_of(v: &JsonValue) -> Res<Result<[u8; 32], Utext>> {
    let JsonValue::Str(t) = v else {
        let shown = if matches!(v, JsonValue::Null) {
            "None"
        } else {
            v.type_name()
        };
        return Err(exc(&format!("expected a hex string, got {shown}")));
    };
    let Ok(bytes) = from_hex_spaced(t) else {
        return Ok(Err(msg("secret_hash must be a hex string")));
    };
    match <[u8; 32]>::try_from(bytes.as_slice()) {
        Ok(a) => Ok(Ok(a)),
        Err(_) => Ok(Err(msg(
            "secret_hash must be exactly 32 bytes (SHA256 output)",
        ))),
    }
}

fn time_mode_error(v: &JsonValue) -> Res<Option<Utext>> {
    if equals(v, 1) || equals(v, 2) {
        return Ok(None);
    }
    let shown = hex02(v)?;
    Ok(Some(msg(&format!(
        "time_mode must be 0x01 (height) or 0x02 (timestamp), got 0x{shown}"
    ))))
}

fn lock_range_text(name: &str) -> Utext {
    msg(&format!(
        "{name} must be an integer between 0 and {MAX_LOCK_TIME}"
    ))
}

fn out_range(v: &JsonValue) -> Res<()> {
    let n = num(v).ok_or_else(|| exc("lock_time is not a number"))?;
    let zero = Num::Int(BigInt::zero());
    let max = Num::Int(BigInt::from(MAX_LOCK_TIME));
    let ok = cmp_num(&zero, &n).is_some_and(|o| o != Ordering::Greater)
        && cmp_num(&n, &max).is_some_and(|o| o != Ordering::Greater);
    if ok {
        Ok(())
    } else {
        Err(Exc(text(&[
            &msg("TxOut lock_time/expiry_time "),
            &num_str(v)?,
            &msg(&format!(" outside consensus range [0, {MAX_LOCK_TIME}]")),
        ])))
    }
}

fn script_of(v: &JsonValue) -> Res<Option<Vec<u8>>> {
    match v {
        JsonValue::Str(t) => Ok(match script_for_address(&lossy(t), &Network::MAINNET) {
            ScriptLookup::Script(s) if !s.is_empty() => Some(s),
            _ => None,
        }),
        other => {
            bech32_decode_non_str(other).map_err(from_failure)?;
            Ok(None)
        }
    }
}

fn invalid_address(name: &str, v: &JsonValue) -> Res<Utext> {
    Ok(text(&[&msg(&format!("Invalid {name}: ")), &show(v)?]))
}

fn missing(names: &str) -> JsonValue {
    error_dict(msg(&format!("Missing required parameter(s): {names}")))
}

fn truthy(v: &JsonValue) -> bool {
    is_truthy(v)
}

impl NodeState {
    fn select_spendable(&self, from: &JsonValue, amount: &Num) -> Res<Selection> {
        let rows = self.address_rows(from).map_err(from_failure)?;
        let mut spendable: Vec<(([u8; 32], u32), u64)> = rows
            .iter()
            .filter(|r| r.mature && matches!(r.coin.spent.condition, Condition::None))
            .map(|r| (r.outpoint, r.coin.spent.value))
            .collect();
        spendable.sort_by_key(|x| x.1);
        let mut selected = Vec::new();
        let mut total = BigInt::zero();
        for (op, value) in spendable {
            selected.push(op);
            total += BigInt::from(value);
            if cmp_num(&Num::Int(total.clone()), amount).is_some_and(|o| o != Ordering::Less) {
                break;
            }
        }
        Ok((selected, total))
    }

    fn tip_time_or_zero(&self) -> u64 {
        self.rows.last().map_or(0, |r| u64::from(r.timestamp))
    }

    /// The common tail of the five builders after the arguments are checked: funds, the output, the change, serialization.
    ///
    /// `make` receives nothing and returns the condition of the output.
    fn finish_builder(
        &self,
        from: &JsonValue,
        dest: Vec<u8>,
        amount_v: &JsonValue,
        init_checks: &[&JsonValue],
        make: impl FnOnce() -> Res<Condition>,
    ) -> Res<JsonValue> {
        let amount = num(amount_v).ok_or_else(|| exc("amount is not a number"))?;
        let (selected, total) = self.select_spendable(from, &amount)?;
        if cmp_num(&Num::Int(total.clone()), &amount) == Some(Ordering::Less) {
            return Ok(error_dict(text(&[
                &msg(&format!(
                    "Insufficient funds: available {total} Tenos, need "
                )),
                &num_str(amount_v)?,
                &msg(" Tenos"),
            ])));
        }
        for v in init_checks {
            out_range(v)?;
        }
        let condition = make()?;
        let value = pack_u64(amount_v)?;
        let mut vout = vec![TxOut {
            value,
            script_pubkey: dest,
            condition,
        }];
        let change = total - BigInt::from(value);
        if change > BigInt::from(DUST_LIMIT) {
            if let Some(script) = script_of(from)? {
                if let Some(v) = change.to_u64() {
                    vout.push(TxOut::standard(v, script));
                }
            }
        }
        let vin: Vec<TxIn> = selected
            .iter()
            .map(|(txid, n)| TxIn {
                prev_txid: *txid,
                vout: *n,
                script_sig: vec![],
                sequence: 0xffff_ffff,
                witness: vec![],
            })
            .collect();
        let tx = Transaction {
            version: 1,
            vin,
            vout,
            locktime: 0,
            has_witness: false,
        };
        Ok(obj(vec![
            ("txid", jstr(&hex_of(&tx.txid()))),
            ("raw", jstr(&hex_of(&tx.serialize()))),
            ("inputs", ju64(tx.vin.len() as u64)),
            ("outputs", ju64(tx.vout.len() as u64)),
            (
                "note",
                jstr("Transaction is UNSIGNED. Sign before submitting."),
            ),
        ]))
    }

    fn wrap(name: &str, r: Res<JsonValue>) -> JsonValue {
        match r {
            Ok(v) => v,
            Err(Exc(m)) => error_dict(text(&[&msg(&format!("{name} failed: ")), &m])),
        }
    }

    // ------------------------------------------------------------------------------------------ the commands

    pub(super) fn create_timelock_output(&self, args: Args<'_>) -> JsonValue {
        Self::wrap("createtimelockoutput", self.timelock_inner(args))
    }

    fn timelock_inner(&self, args: Args<'_>) -> Res<JsonValue> {
        let (from, to, amount, mode, lock) = (
            arg_at(args, 0),
            arg_at(args, 1),
            arg_at(args, 2),
            arg_at(args, 3),
            arg_at(args, 4),
        );
        if !truthy(from) || !truthy(to) || !truthy(amount) {
            return Ok(missing(
                "from_address, to_address, amount, time_mode, lock_time",
            ));
        }
        if let Some(t) = time_mode_error(mode)? {
            return Ok(error_dict(t));
        }
        let zero = BigInt::zero();
        if matches!(lock, JsonValue::Null)
            || compare(lock, Op::Lt, &zero)?
            || compare(lock, Op::Gt, &BigInt::from(MAX_LOCK_TIME))?
        {
            return Ok(error_dict(lock_range_text("lock_time")));
        }
        if compare(amount, Op::Le, &zero)? {
            return Ok(error_dict(msg("amount must be positive")));
        }
        let Some(dest) = script_of(to)? else {
            return Ok(error_dict(invalid_address("to_address", to)?));
        };
        self.finish_builder(from, dest, amount, &[lock], || {
            Ok(Condition::TimeLock {
                time_mode: time_mode_of(mode),
                lock_time: int_of_num(lock)?,
            })
        })
    }

    pub(super) fn create_hashlock_output(&self, args: Args<'_>) -> JsonValue {
        Self::wrap("createhashlockoutput", self.hashlock_inner(args))
    }

    fn hashlock_inner(&self, args: Args<'_>) -> Res<JsonValue> {
        let (from, to, amount, secret) = (
            arg_at(args, 0),
            arg_at(args, 1),
            arg_at(args, 2),
            arg_at(args, 3),
        );
        if !truthy(from) || !truthy(to) || !truthy(amount) || !truthy(secret) {
            return Ok(missing("from_address, to_address, amount, secret_hash"));
        }
        let hash = match secret_of(secret)? {
            Ok(h) => h,
            Err(t) => return Ok(error_dict(t)),
        };
        if compare(amount, Op::Le, &BigInt::zero())? {
            return Ok(error_dict(msg("amount must be positive")));
        }
        let Some(dest) = script_of(to)? else {
            return Ok(error_dict(invalid_address("to_address", to)?));
        };
        self.finish_builder(from, dest, amount, &[], || {
            Ok(Condition::HashLock { secret_hash: hash })
        })
    }

    pub(super) fn create_conditional_output(&self, args: Args<'_>) -> JsonValue {
        Self::wrap("createconditionaloutput", self.conditional_inner(args))
    }

    fn conditional_inner(&self, args: Args<'_>) -> Res<JsonValue> {
        let (from, to, amount, mode, lock, secret) = (
            arg_at(args, 0),
            arg_at(args, 1),
            arg_at(args, 2),
            arg_at(args, 3),
            arg_at(args, 4),
            arg_at(args, 5),
        );
        if !truthy(from)
            || !truthy(to)
            || !truthy(amount)
            || matches!(lock, JsonValue::Null)
            || !truthy(secret)
        {
            return Ok(missing(
                "from_address, to_address, amount, time_mode, lock_time, secret_hash",
            ));
        }
        if let Some(t) = time_mode_error(mode)? {
            return Ok(error_dict(t));
        }
        let zero = BigInt::zero();
        if compare(lock, Op::Lt, &zero)? || compare(lock, Op::Gt, &BigInt::from(MAX_LOCK_TIME))? {
            return Ok(error_dict(lock_range_text("lock_time")));
        }
        let hash = match secret_of(secret)? {
            Ok(h) => h,
            Err(t) => return Ok(error_dict(t)),
        };
        if compare(amount, Op::Le, &zero)? {
            return Ok(error_dict(msg("amount must be positive")));
        }
        let Some(dest) = script_of(to)? else {
            return Ok(error_dict(invalid_address("to_address", to)?));
        };
        self.finish_builder(from, dest, amount, &[lock], || {
            Ok(Condition::TimeLockHashLock {
                time_mode: time_mode_of(mode),
                lock_time: int_of_num(lock)?,
                secret_hash: hash,
            })
        })
    }

    pub(super) fn create_hashlock_expiry_output(&self, args: Args<'_>) -> JsonValue {
        Self::wrap(
            "createhashlockexpiryoutput",
            self.hashlock_expiry_inner(args),
        )
    }

    fn hashlock_expiry_inner(&self, args: Args<'_>) -> Res<JsonValue> {
        let (from, to, refund, amount, secret, mode, expiry) = (
            arg_at(args, 0),
            arg_at(args, 1),
            arg_at(args, 2),
            arg_at(args, 3),
            arg_at(args, 4),
            arg_at(args, 5),
            arg_at(args, 6),
        );
        if !truthy(from)
            || !truthy(to)
            || !truthy(refund)
            || !truthy(amount)
            || matches!(expiry, JsonValue::Null)
            || matches!(mode, JsonValue::Null)
            || !truthy(secret)
        {
            return Ok(missing(
                "from_address, to_address, refund_address, amount, secret_hash, time_mode, expiry_time",
            ));
        }
        if let Some(t) = time_mode_error(mode)? {
            return Ok(error_dict(t));
        }
        let zero = BigInt::zero();
        if compare(expiry, Op::Lt, &zero)? || compare(expiry, Op::Gt, &BigInt::from(MAX_LOCK_TIME))?
        {
            return Ok(error_dict(lock_range_text("expiry_time")));
        }
        let hash = match secret_of(secret)? {
            Ok(h) => h,
            Err(t) => return Ok(error_dict(t)),
        };
        if compare(amount, Op::Le, &zero)? {
            return Ok(error_dict(msg("amount must be positive")));
        }
        let Some(redeem) = script_of(to)? else {
            return Ok(error_dict(invalid_address("to_address", to)?));
        };
        let Some(refund_script) = script_of(refund)? else {
            return Ok(error_dict(invalid_address("refund_address", refund)?));
        };
        // `TxOut(...)` of the C4 output: the range check, then the mempool output policy
        out_range(expiry)?;
        let next_height = u64::try_from(self.height() + 1).unwrap_or(0);
        if let Some(why) = c4_policy(
            &redeem,
            &refund_script,
            mode,
            expiry,
            next_height,
            self.tip_time_or_zero(),
        )? {
            return Ok(error_dict(why));
        }
        self.finish_builder(from, redeem, amount, &[], || {
            Ok(Condition::HashLockExpiry {
                secret_hash: hash,
                time_mode: time_mode_of(mode),
                expiry_time: int_of_num(expiry)?,
                refund_script,
            })
        })
    }

    pub(super) fn create_full_lock_output(&self, args: Args<'_>) -> JsonValue {
        Self::wrap("createfulllockoutput", self.full_lock_inner(args))
    }

    fn full_lock_inner(&self, args: Args<'_>) -> Res<JsonValue> {
        let (from, to, refund, amount, secret, mode, lock, expiry) = (
            arg_at(args, 0),
            arg_at(args, 1),
            arg_at(args, 2),
            arg_at(args, 3),
            arg_at(args, 4),
            arg_at(args, 5),
            arg_at(args, 6),
            arg_at(args, 7),
        );
        if !truthy(from)
            || !truthy(to)
            || !truthy(refund)
            || !truthy(amount)
            || matches!(lock, JsonValue::Null)
            || matches!(expiry, JsonValue::Null)
            || matches!(mode, JsonValue::Null)
            || !truthy(secret)
        {
            return Ok(missing(
                "from_address, to_address, refund_address, amount, secret_hash, time_mode, lock_time, expiry_time",
            ));
        }
        if let Some(t) = time_mode_error(mode)? {
            return Ok(error_dict(t));
        }
        let max = BigInt::from(MAX_LOCK_TIME);
        for (name, value) in [("lock_time", lock), ("expiry_time", expiry)] {
            let is_int = matches!(value, JsonValue::Int(_) | JsonValue::Bool(_));
            if !is_int || compare(value, Op::Lt, &BigInt::zero())? || compare(value, Op::Gt, &max)?
            {
                return Ok(error_dict(lock_range_text(name)));
            }
        }
        let (Some(Num::Int(l)), Some(Num::Int(e))) = (num(lock), num(expiry)) else {
            return Err(exc("unreachable"));
        };
        if l > e {
            return Ok(error_dict(text(&[
                &msg("lock_time ("),
                &show(lock)?,
                &msg(") must not be after expiry_time ("),
                &show(expiry)?,
                &msg("): otherwise the redeem window is empty"),
            ])));
        }
        let hash = match secret_of(secret)? {
            Ok(h) => h,
            Err(t) => return Ok(error_dict(t)),
        };
        if compare(amount, Op::Le, &BigInt::zero())? {
            return Ok(error_dict(msg("amount must be positive")));
        }
        let Some(redeem) = script_of(to)? else {
            return Ok(error_dict(invalid_address("to_address", to)?));
        };
        let Some(refund_script) = script_of(refund)? else {
            return Ok(error_dict(invalid_address("refund_address", refund)?));
        };
        let (lock_u, expiry_u) = (
            l.to_u64().ok_or_else(|| exc("lock_time"))?,
            e.to_u64().ok_or_else(|| exc("expiry_time"))?,
        );
        let condition = Condition::Full {
            time_mode: time_mode_of(mode),
            lock_time: lock_u,
            secret_hash: hash,
            expiry_time: expiry_u,
            refund_script,
        };
        let probe = TxOut {
            value: 0,
            script_pubkey: redeem.clone(),
            condition: condition.clone(),
        };
        let next_height = u64::try_from(self.height() + 1).unwrap_or(0);
        if let Err(why) = check_c5_output_policy(&probe, next_height, self.tip_time_or_zero()) {
            return Ok(error_dict(msg(&why)));
        }
        self.finish_builder(from, redeem, amount, &[], || Ok(condition))
    }

    /// `create_raw_transaction(inputs, outputs)`: nothing is caught.
    pub(super) fn create_raw_transaction(&self, args: Args<'_>) -> Result<JsonValue, RpcFailure> {
        raw_transaction(arg_at(args, 0), arg_at(args, 1))
    }
}

fn int_of_num(v: &JsonValue) -> Res<u64> {
    int_u64(v)
}

/// `check_c4_output_policy` with the numbers the caller gave (an expiry may be a `float` here).
fn c4_policy(
    redeem: &[u8],
    refund: &[u8],
    mode: &JsonValue,
    expiry: &JsonValue,
    next_height: u64,
    last_time: u64,
) -> Res<Option<Utext>> {
    if classify_owner_script(redeem).is_none() {
        return Ok(Some(msg("C4 redeem owner must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH (other script types cannot carry the preimage; a P2WSH owner carries it as the second-to-last witness item)")));
    }
    if classify_owner_script(refund).is_none() {
        return Ok(Some(msg(
            "C4 refund_script must be P2PKH, P2PK, P2SH, P2WPKH or P2WSH",
        )));
    }
    let threshold = BigInt::from(LOCKTIME_THRESHOLD);
    if equals(mode, 1) {
        if compare(expiry, Op::Ge, &threshold)? {
            return Ok(Some(msg(
                "C4 expiry looks like a timestamp but time_mode is block height",
            )));
        }
        if compare(expiry, Op::Lt, &BigInt::from(next_height))? {
            return Ok(Some(text(&[
                &msg("C4 expiry height "),
                &num_str(expiry)?,
                &msg(&format!(
                    " is already past (next block is {next_height}; the expiry is the last block where REDEEM is valid)"
                )),
            ])));
        }
    } else if equals(mode, 2) {
        if compare(expiry, Op::Lt, &threshold)? {
            return Ok(Some(msg(
                "C4 expiry looks like a block height but time_mode is timestamp",
            )));
        }
        if compare(expiry, Op::Le, &BigInt::from(last_time))? {
            return Ok(Some(msg("C4 expiry timestamp is not in the future")));
        }
    } else {
        return Ok(Some(msg("C4 has invalid time_mode")));
    }
    Ok(None)
}

// ------------------------------------------------------------------------------------------------ createrawtransaction

fn other(class: &str, message: &str) -> RpcFailure {
    RpcFailure::other(class, message)
}

/// `inp[key]` for the element of `inputs`.
fn subscript(inp: &JsonValue, key: &str) -> Result<JsonValue, RpcFailure> {
    match inp {
        JsonValue::Dict(d) => {
            let k = cps(key);
            d.iter()
                .rev()
                .find(|(name, _)| *name == k)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| other("KeyError", &format!("'{key}'")))
        }
        JsonValue::Str(_) => Err(other(
            "TypeError",
            "expected an object, got a string",
        )),
        JsonValue::List(_) => Err(other(
            "TypeError",
            "list indices must be integers or slices, not str",
        )),
        other_value => Err(other(
            "TypeError",
            &format!("expected an object or a list, got {}", other_value.type_name()),
        )),
    }
}

fn iterate(v: &JsonValue) -> Result<Vec<JsonValue>, RpcFailure> {
    match v {
        JsonValue::List(l) => Ok(l.clone()),
        JsonValue::Dict(d) => Ok(d.iter().map(|(k, _)| JsonValue::Str(k.clone())).collect()),
        JsonValue::Str(s) => Ok(s.iter().map(|c| JsonValue::Str(vec![*c])).collect()),
        other_value => Err(other(
            "TypeError",
            &format!("expected a list, got {}", other_value.type_name()),
        )),
    }
}

fn failure_of(e: Exc, class: &str) -> RpcFailure {
    RpcFailure::Other {
        class: class.to_string(),
        message: e.0,
    }
}

fn teno_of(amount: &JsonValue) -> Result<BigInt, RpcFailure> {
    let scale = BigInt::from(TENOS_PER_TEC);
    match amount {
        JsonValue::Int(i) => Ok(i * scale),
        JsonValue::Bool(b) => Ok(BigInt::from(u8::from(*b)) * scale),
        JsonValue::Float(f) => {
            let product = f * (TENOS_PER_TEC as f64);
            to_int(&Num::Float(product)).map_err(|e| {
                if product.is_infinite() {
                    failure_of(e, "OverflowError")
                } else {
                    RpcFailure::Value(e.0)
                }
            })
        }
        JsonValue::Str(s) => {
            // `s * 100000000` repeats the text.
            if s.is_empty() {
                return Err(RpcFailure::Value(cps(
                    "invalid integer: ''",
                )));
            }
            if s.iter().all(|c| (0x30..=0x39).contains(c)) {
                return Err(RpcFailure::Value(cps(&format!(
                    "Exceeds the limit (4300 digits) for integer string conversion: value has {} digits; use sys.set_int_max_str_digits() to increase the limit",
                    s.len() as u64 * TENOS_PER_TEC
                ))));
            }
            let mut repeated: Vec<u32> = Vec::new();
            while repeated.len() < 200 {
                repeated.extend_from_slice(s);
            }
            let shown: String = crate::rpc::textfmt::str_repr(&repeated)
                .chars()
                .take(200)
                .collect();
            Err(RpcFailure::Value(cps(&format!(
                "invalid integer: {shown}"
            ))))
        }
        JsonValue::List(_) => Err(other(
            "TypeError",
            "expected a number or a string, got 'list'",
        )),
        JsonValue::Null | JsonValue::Dict(_) => Err(other(
            "TypeError",
            &format!(
                "cannot multiply {} by a number",
                amount.type_name()
            ),
        )),
    }
}

fn raw_transaction(inputs: &JsonValue, outputs: &JsonValue) -> Result<JsonValue, RpcFailure> {
    let mut vin: Vec<(JsonValue, JsonValue)> = Vec::new();
    for inp in iterate(inputs)? {
        let txid = subscript(&inp, "txid")?;
        let n = subscript(&inp, "vout")?;
        vin.push((txid, n));
    }
    let JsonValue::Dict(pairs) = outputs else {
        return Err(other(
            "AttributeError",
            &format!("expected an object, got {}", outputs.type_name()),
        ));
    };
    let mut vout: Vec<(BigInt, Vec<u8>)> = Vec::new();
    for (address, amount) in pairs {
        let script =
            script_of(&JsonValue::Str(address.clone())).map_err(|e| failure_of(e, "TypeError"))?;
        let Some(script) = script else {
            return Err(RpcFailure::Value(text(&[
                &msg("Invalid address: "),
                address,
            ])));
        };
        let value = teno_of(amount)?;
        if value.is_negative() {
            return Err(RpcFailure::Value(msg(&format!(
                "TxOut value must be non-negative, got {value}"
            ))));
        }
        vout.push((value, script));
    }
    let mut raw: Vec<u8> = 1_u32.to_le_bytes().to_vec();
    raw.extend(varint(vin.len() as u64));
    for (txid, n) in &vin {
        let JsonValue::Str(t) = txid else {
            let shown = if matches!(txid, JsonValue::Null) {
                "None"
            } else {
                txid.type_name()
            };
            return Err(other(
                "TypeError",
                &format!("expected a hex string, got {shown}"),
            ));
        };
        let mut b = from_hex_spaced(t).map_err(|m| RpcFailure::Value(msg(&m)))?;
        b.reverse();
        raw.extend(b);
        let v = match num(n) {
            Some(Num::Int(i)) => i
                .to_u32()
                .ok_or_else(|| other("error", "'I' format requires 0 <= number <= 4294967295"))?,
            _ => return Err(other("error", "required argument is not an integer")),
        };
        raw.extend(v.to_le_bytes());
        raw.push(0);
        raw.extend(0xffff_ffff_u32.to_le_bytes());
    }
    raw.extend(varint(vout.len() as u64));
    for (value, script) in &vout {
        let v = value.to_u64().ok_or_else(|| {
            other(
                "error",
                "'Q' format requires 0 <= number <= 18446744073709551615",
            )
        })?;
        raw.extend(v.to_le_bytes());
        raw.extend(serialize_output_script(script));
    }
    raw.extend(0_u32.to_le_bytes());
    Ok(jstr(&hex_of(&raw)))
}

fn varint(n: u64) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut v = vec![0xfd];
        v.extend((n as u16).to_le_bytes());
        v
    } else if n <= 0xffff_ffff {
        let mut v = vec![0xfe];
        v.extend((n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![0xff];
        v.extend(n.to_le_bytes());
        v
    }
}
