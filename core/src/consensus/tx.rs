// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! *  **Lenient varints**: any encoding of a length is accepted, so the received bytes are NOT the hash input. `txid` / `wtxid`
//!   are computed from the **re-serialization** of the parsed object.
//! *  **Output flags**: the byte after the value is a flag when it is `0xC1..=0xC5`, an error when it is `0xC6..=0xCF`,
//!   otherwise the first byte of the script length. A standard script of 193..207 bytes is therefore always written with the
//!   `FD` form of the length.
//! *  **Witness**: detected only by `00 01` right after the version; all-empty witnesses are accepted.
//! *  **Trailing bytes**: `parse` returns the end offset and does not require the buffer to end there.
//! * **No allocation from a count**: a huge `vin`/`vout`/witness count fails with a truncation error long before memory is used.
//!
//! The Rust types cannot express them.

use super::error::ConsensusError;
use super::hash::sha256d;
use super::params::{
    COND_FLAG_FULL, COND_FLAG_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_TIMELOCK,
    COND_FLAG_TIMELOCK_HASHLOCK, MAX_LOCK_TIME, STD_SCRIPT_AMBIGUOUS_MAX, STD_SCRIPT_AMBIGUOUS_MIN,
    TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
};
use super::varint;

/// The two valid `time_mode` values of a conditional output (`0x00` is reserved and rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeMode {
    /// `TIMELOCK_MODE_HEIGHT` (`0x01`): the instants are block heights.
    Height,
    /// `TIMELOCK_MODE_TIMESTAMP` (`0x02`): the instants are Unix times.
    Timestamp,
}

impl TimeMode {
    /// `Some` for `0x01` and `0x02`.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            TIMELOCK_MODE_HEIGHT => Some(Self::Height),
            TIMELOCK_MODE_TIMESTAMP => Some(Self::Timestamp),
            _ => None,
        }
    }

    /// The wire byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Height => TIMELOCK_MODE_HEIGHT,
            Self::Timestamp => TIMELOCK_MODE_TIMESTAMP,
        }
    }
}

/// The condition of an output: none (standard) or one of the five native conditional forms `C1..C5`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// Standard output (flag `0x00` in the object, no flag byte on the wire).
    None,
    /// `C1` time lock.
    TimeLock { time_mode: TimeMode, lock_time: u64 },
    /// `C2` hash lock.
    HashLock { secret_hash: [u8; 32] },
    /// `C3` time lock and hash lock.
    TimeLockHashLock {
        time_mode: TimeMode,
        lock_time: u64,
        secret_hash: [u8; 32],
    },
    /// `C4` hash lock, expiry and refund.
    HashLockExpiry {
        secret_hash: [u8; 32],
        time_mode: TimeMode,
        expiry_time: u64,
        refund_script: Vec<u8>,
    },
    /// `C5` time lock, hash lock, expiry and refund.
    Full {
        time_mode: TimeMode,
        lock_time: u64,
        secret_hash: [u8; 32],
        expiry_time: u64,
        refund_script: Vec<u8>,
    },
}

/// A transaction input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    pub prev_txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

/// A transaction output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
    pub condition: Condition,
}

/// A transaction. `has_witness` decides whether the marker, the flag and the witness are serialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub vin: Vec<TxIn>,
    pub vout: Vec<TxOut>,
    pub locktime: u32,
    pub has_witness: bool,
}

/// Which output form an error message names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    C1,
    C3,
    C4,
    C5,
}

/// Every way parsing or building fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxError {
    /// A varint error (`varint offset out of range`, `varint truncated`).
    Varint(ConsensusError),
    /// `vin truncated`.
    Truncated(&'static str),
    /// `invalid time_mode 0x.. in <form> output`.
    InvalidTimeMode(Form, u8),
    /// `C4 output has empty refund_script` / `C5 output has empty refund_script` (parse time).
    EmptyRefundOnWire(Form),
    /// `C5 output has lock_time .. > expiry_time .. (empty redeem window)` (parse time).
    EmptyWindowOnWire { lock_time: u64, expiry_time: u64 },
    /// `unknown conditional output flag 0x..`.
    UnknownFlag(u8),
    /// `TxOut lock_time/expiry_time .. outside consensus range [0, 9223372036854775807]`.
    LockTimeRange(u64),
    /// `TxOut expiry_time .. outside consensus range [0, 9223372036854775807]`.
    ExpiryTimeRange(u64),
    /// `C4 output requires a non-empty refund_script (REFUND part)` / the `C5` form (build time).
    EmptyRefundScript(Form),
    /// `C5 output requires lock_time <= expiry_time (got .. > ..): the redeem window would be empty` (build time).
    EmptyRedeemWindow { lock_time: u64, expiry_time: u64 },
}

impl TxError {
    #[must_use]
    pub const fn error_kind(&self) -> &'static str {
        "ValueError"
    }

    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Varint(e) => e.to_string(),
            Self::Truncated(m) => (*m).to_string(),
            Self::InvalidTimeMode(form, b) => match form {
                Form::C1 => format!("invalid time_mode 0x{b:02x} in TIMELOCK output"),
                Form::C3 => format!("invalid time_mode 0x{b:02x} in C3 output"),
                Form::C4 => {
                    format!("invalid time_mode 0x{b:02x} in C4 output (0x00 is reserved/invalid)")
                }
                Form::C5 => {
                    format!("invalid time_mode 0x{b:02x} in C5 output (0x00 is reserved/invalid)")
                }
            },
            Self::EmptyRefundOnWire(form) => match form {
                Form::C5 => "C5 output has empty refund_script".to_string(),
                _ => "C4 output has empty refund_script".to_string(),
            },
            Self::EmptyWindowOnWire {
                lock_time,
                expiry_time,
            } => format!(
                "C5 output has lock_time {lock_time} > expiry_time {expiry_time} (empty redeem window)"
            ),
            Self::UnknownFlag(b) => format!("unknown conditional output flag 0x{b:02x}"),
            Self::LockTimeRange(v) => format!(
                "TxOut lock_time/expiry_time {v} outside consensus range [0, {MAX_LOCK_TIME}]"
            ),
            Self::ExpiryTimeRange(v) => {
                format!("TxOut expiry_time {v} outside consensus range [0, {MAX_LOCK_TIME}]")
            }
            Self::EmptyRefundScript(form) => match form {
                Form::C5 => "C5 output requires a non-empty refund_script (REFUND part)".to_string(),
                _ => "C4 output requires a non-empty refund_script (REFUND part)".to_string(),
            },
            Self::EmptyRedeemWindow {
                lock_time,
                expiry_time,
            } => format!(
                "C5 output requires lock_time <= expiry_time (got {lock_time} > {expiry_time}): the redeem window would be empty"
            ),
        }
    }
}

impl core::fmt::Display for TxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message())
    }
}

impl core::error::Error for TxError {}

impl From<ConsensusError> for TxError {
    fn from(e: ConsensusError) -> Self {
        Self::Varint(e)
    }
}

// ---------------------------------------------------------------------------------------------- building (TxOut constructors)

fn check_ranges(lock_time: Option<u64>, expiry_time: Option<u64>) -> Result<(), TxError> {
    if let Some(v) = lock_time {
        if v > MAX_LOCK_TIME {
            return Err(TxError::LockTimeRange(v));
        }
    }
    if let Some(v) = expiry_time {
        if v > MAX_LOCK_TIME {
            return Err(TxError::ExpiryTimeRange(v));
        }
    }
    Ok(())
}

impl TxOut {
    /// A standard output.
    #[must_use]
    pub fn standard(value: u64, script_pubkey: Vec<u8>) -> Self {
        Self {
            value,
            script_pubkey,
            condition: Condition::None,
        }
    }

    /// `C5`: `lock_time <= expiry_time`).
    ///
    /// # Errors
    /// [`TxError::LockTimeRange`], [`TxError::ExpiryTimeRange`], [`TxError::EmptyRefundScript`], [`TxError::EmptyRedeemWindow`].
    pub fn with_condition(
        value: u64,
        script_pubkey: Vec<u8>,
        condition: Condition,
    ) -> Result<Self, TxError> {
        match &condition {
            Condition::None | Condition::HashLock { .. } => {}
            Condition::TimeLock { lock_time, .. }
            | Condition::TimeLockHashLock { lock_time, .. } => {
                check_ranges(Some(*lock_time), None)?;
            }
            Condition::HashLockExpiry {
                expiry_time,
                refund_script,
                ..
            } => {
                check_ranges(Some(*expiry_time), None)?;
                if refund_script.is_empty() {
                    return Err(TxError::EmptyRefundScript(Form::C4));
                }
            }
            Condition::Full {
                lock_time,
                expiry_time,
                refund_script,
                ..
            } => {
                check_ranges(Some(*lock_time), Some(*expiry_time))?;
                if lock_time > expiry_time {
                    return Err(TxError::EmptyRedeemWindow {
                        lock_time: *lock_time,
                        expiry_time: *expiry_time,
                    });
                }
                if refund_script.is_empty() {
                    return Err(TxError::EmptyRefundScript(Form::C5));
                }
            }
        }
        Ok(Self {
            value,
            script_pubkey,
            condition,
        })
    }

    /// `is_conditional()`.
    #[must_use]
    pub const fn is_conditional(&self) -> bool {
        !matches!(self.condition, Condition::None)
    }

    /// `is_op_return()`: the script is not empty and starts with `OP_RETURN`.
    #[must_use]
    pub fn is_op_return(&self) -> bool {
        self.script_pubkey.first() == Some(&super::params::OP_RETURN)
    }

    #[must_use]
    pub const fn condition_flag(&self) -> u8 {
        self.condition.flag()
    }
}

impl Condition {
    /// The flag byte of the form (`0` for a standard output).
    #[must_use]
    pub const fn flag(&self) -> u8 {
        match self {
            Self::None => 0,
            Self::TimeLock { .. } => COND_FLAG_TIMELOCK,
            Self::HashLock { .. } => COND_FLAG_HASHLOCK,
            Self::TimeLockHashLock { .. } => COND_FLAG_TIMELOCK_HASHLOCK,
            Self::HashLockExpiry { .. } => COND_FLAG_HASHLOCK_EXPIRY,
            Self::Full { .. } => COND_FLAG_FULL,
        }
    }
}

// ---------------------------------------------------------------------------------------------- serialization

/// `serialize_script`: canonical varint length, then the bytes.
fn push_script(out: &mut Vec<u8>, script: &[u8]) {
    varint::encode_into(out, u64::try_from(script.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(script);
}

/// `serialize_output_script`: a standard script of 193..207 bytes is written with the `FD` 2-byte length form.
fn push_output_script(out: &mut Vec<u8>, script: &[u8]) {
    let n = script.len();
    let ambiguous = usize::from(STD_SCRIPT_AMBIGUOUS_MIN)..=usize::from(STD_SCRIPT_AMBIGUOUS_MAX);
    if ambiguous.contains(&n) {
        out.push(0xfd);
        // n <= 207, so the conversion cannot fail
        out.extend_from_slice(&u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(script);
    } else {
        push_script(out, script);
    }
}

/// `serialize_script` as a function of its own (used by tests and the oracle comparison).
#[must_use]
pub fn serialize_script(script: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(script.len().saturating_add(9));
    push_script(&mut out, script);
    out
}

/// `serialize_output_script`.
#[must_use]
pub fn serialize_output_script(script: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(script.len().saturating_add(9));
    push_output_script(&mut out, script);
    out
}

impl TxIn {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.prev_txid.iter().rev());
        out.extend_from_slice(&self.vout.to_le_bytes());
        push_script(out, &self.script_sig);
        out.extend_from_slice(&self.sequence.to_le_bytes());
    }

    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }
}

impl TxOut {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.value.to_le_bytes());
        match &self.condition {
            Condition::None => {
                push_output_script(out, &self.script_pubkey);
                return;
            }
            Condition::TimeLock {
                time_mode,
                lock_time,
            } => {
                out.push(COND_FLAG_TIMELOCK);
                out.push(time_mode.byte());
                out.extend_from_slice(&lock_time.to_le_bytes());
            }
            Condition::HashLock { secret_hash } => {
                out.push(COND_FLAG_HASHLOCK);
                out.extend_from_slice(secret_hash);
            }
            Condition::TimeLockHashLock {
                time_mode,
                lock_time,
                secret_hash,
            } => {
                out.push(COND_FLAG_TIMELOCK_HASHLOCK);
                out.push(time_mode.byte());
                out.extend_from_slice(&lock_time.to_le_bytes());
                out.extend_from_slice(secret_hash);
            }
            Condition::HashLockExpiry {
                secret_hash,
                time_mode,
                expiry_time,
                refund_script,
            } => {
                out.push(COND_FLAG_HASHLOCK_EXPIRY);
                out.extend_from_slice(secret_hash);
                out.push(time_mode.byte());
                out.extend_from_slice(&expiry_time.to_le_bytes());
                push_script(out, refund_script);
            }
            Condition::Full {
                time_mode,
                lock_time,
                secret_hash,
                expiry_time,
                refund_script,
            } => {
                out.push(COND_FLAG_FULL);
                out.push(time_mode.byte());
                out.extend_from_slice(&lock_time.to_le_bytes());
                out.extend_from_slice(secret_hash);
                out.extend_from_slice(&expiry_time.to_le_bytes());
                push_script(out, refund_script);
            }
        }
        // conditional outputs: the script follows other fields, so there is no ambiguity and the minimal length is used
        push_script(out, &self.script_pubkey);
    }

    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }
}

impl Transaction {
    fn write(&self, out: &mut Vec<u8>, with_witness: bool) {
        out.extend_from_slice(&self.version.to_le_bytes());
        if with_witness {
            out.extend_from_slice(&[0x00, 0x01]);
        }
        varint::encode_into(out, u64::try_from(self.vin.len()).unwrap_or(u64::MAX));
        for i in &self.vin {
            i.write(out);
        }
        varint::encode_into(out, u64::try_from(self.vout.len()).unwrap_or(u64::MAX));
        for o in &self.vout {
            o.write(out);
        }
        if with_witness {
            for i in &self.vin {
                varint::encode_into(out, u64::try_from(i.witness.len()).unwrap_or(u64::MAX));
                for item in &i.witness {
                    push_script(out, item);
                }
            }
        }
        out.extend_from_slice(&self.locktime.to_le_bytes());
    }

    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out, self.has_witness);
        out
    }

    /// The serialization `txid` is computed from: never with marker, flag or witness.
    #[must_use]
    pub fn serialize_for_txid(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out, false);
        out
    }

    #[must_use]
    pub fn txid(&self) -> [u8; 32] {
        reversed(sha256d(&self.serialize_for_txid()))
    }

    /// `wtxid()` in display order: `sha256d` of the full serialization.
    #[must_use]
    pub fn wtxid(&self) -> [u8; 32] {
        reversed(sha256d(&self.serialize()))
    }

    /// `is_coinbase()`: exactly one input whose previous txid is all zero. The `vout` index and the script are not checked.
    #[must_use]
    pub fn is_coinbase(&self) -> bool {
        match self.vin.as_slice() {
            [only] => only.prev_txid == [0_u8; 32],
            _ => false,
        }
    }
}

fn reversed(mut h: [u8; 32]) -> [u8; 32] {
    h.reverse();
    h
}

// ---------------------------------------------------------------------------------------------- parsing

/// A cursor over the buffer. Every read is bounds-checked; a failed read does not move the cursor.
struct Reader<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize, err: TxError) -> Result<&'a [u8], TxError> {
        let end = self.off.checked_add(n).ok_or(err)?;
        let s = self.buf.get(self.off..end).ok_or(err)?;
        self.off = end;
        Ok(s)
    }

    fn byte(&mut self, err: TxError) -> Result<u8, TxError> {
        let b = *self.buf.get(self.off).ok_or(err)?;
        self.off = self.off.checked_add(1).ok_or(err)?;
        Ok(b)
    }

    fn u32(&mut self, err: TxError) -> Result<u32, TxError> {
        let s = self.bytes(4, err)?;
        <[u8; 4]>::try_from(s)
            .map(u32::from_le_bytes)
            .map_err(|_| err)
    }

    fn u64(&mut self, err: TxError) -> Result<u64, TxError> {
        let s = self.bytes(8, err)?;
        <[u8; 8]>::try_from(s)
            .map(u64::from_le_bytes)
            .map_err(|_| err)
    }

    fn hash(&mut self, err: TxError) -> Result<[u8; 32], TxError> {
        let s = self.bytes(32, err)?;
        <[u8; 32]>::try_from(s).map_err(|_| err)
    }

    fn varint(&mut self) -> Result<u64, TxError> {
        let (v, next) = varint::decode(self.buf, self.off)?;
        self.off = next;
        Ok(v)
    }

    /// `parse_script`: a varint length, then that many bytes (`script truncated` when they are not there).
    fn script(&mut self) -> Result<Vec<u8>, TxError> {
        let n = self.varint()?;
        let err = TxError::Truncated("script truncated");
        let n = usize::try_from(n).map_err(|_| err)?;
        Ok(self.bytes(n, err)?.to_vec())
    }

    fn time_mode(&mut self, trunc: &'static str, form: Form) -> Result<TimeMode, TxError> {
        let b = self.byte(TxError::Truncated(trunc))?;
        TimeMode::from_byte(b).ok_or(TxError::InvalidTimeMode(form, b))
    }
}

const E_SECRET: TxError = TxError::Truncated("vout truncated (secret_hash)");
const E_LOCK: TxError = TxError::Truncated("vout truncated (lock_time)");
const E_EXPIRY: TxError = TxError::Truncated("vout truncated (expiry_time)");
const E_MODE: &str = "vout truncated (time_mode)";

/// A refund script: a varint length that must not be 0 (`empty_form`), then the bytes (`vout truncated (refund_script)`).
fn refund_script(r: &mut Reader<'_>, form: Form) -> Result<Vec<u8>, TxError> {
    let n = r.varint()?;
    if n == 0 {
        return Err(TxError::EmptyRefundOnWire(form));
    }
    let err = TxError::Truncated("vout truncated (refund_script)");
    let n = usize::try_from(n).map_err(|_| err)?;
    Ok(r.bytes(n, err)?.to_vec())
}

fn parse_output(r: &mut Reader<'_>) -> Result<TxOut, TxError> {
    let value = r.u64(TxError::Truncated("vout truncated"))?;
    let next = *r
        .buf
        .get(r.off)
        .ok_or(TxError::Truncated("vout truncated (after value)"))?;
    let (script_pubkey, condition) = match next {
        COND_FLAG_TIMELOCK => {
            r.off = r.off.saturating_add(1);
            let time_mode = r.time_mode(E_MODE, Form::C1)?;
            let lock_time = r.u64(E_LOCK)?;
            let script = r.script()?;
            check_ranges(Some(lock_time), None)?;
            (
                script,
                Condition::TimeLock {
                    time_mode,
                    lock_time,
                },
            )
        }
        COND_FLAG_HASHLOCK => {
            r.off = r.off.saturating_add(1);
            let secret_hash = r.hash(E_SECRET)?;
            let script = r.script()?;
            (script, Condition::HashLock { secret_hash })
        }
        COND_FLAG_TIMELOCK_HASHLOCK => {
            r.off = r.off.saturating_add(1);
            let time_mode = r.time_mode(E_MODE, Form::C3)?;
            let lock_time = r.u64(E_LOCK)?;
            let secret_hash = r.hash(E_SECRET)?;
            let script = r.script()?;
            check_ranges(Some(lock_time), None)?;
            (
                script,
                Condition::TimeLockHashLock {
                    time_mode,
                    lock_time,
                    secret_hash,
                },
            )
        }
        COND_FLAG_HASHLOCK_EXPIRY => {
            r.off = r.off.saturating_add(1);
            let secret_hash = r.hash(E_SECRET)?;
            let time_mode = r.time_mode(E_MODE, Form::C4)?;
            let expiry_time = r.u64(E_EXPIRY)?;
            let refund = refund_script(r, Form::C4)?;
            let script = r.script()?;
            check_ranges(Some(expiry_time), None)?;
            (
                script,
                Condition::HashLockExpiry {
                    secret_hash,
                    time_mode,
                    expiry_time,
                    refund_script: refund,
                },
            )
        }
        COND_FLAG_FULL => {
            r.off = r.off.saturating_add(1);
            let time_mode = r.time_mode(E_MODE, Form::C5)?;
            let lock_time = r.u64(E_LOCK)?;
            let secret_hash = r.hash(E_SECRET)?;
            let expiry_time = r.u64(E_EXPIRY)?;
            if lock_time > expiry_time {
                return Err(TxError::EmptyWindowOnWire {
                    lock_time,
                    expiry_time,
                });
            }
            let refund = refund_script(r, Form::C5)?;
            let script = r.script()?;
            check_ranges(Some(lock_time), Some(expiry_time))?;
            (
                script,
                Condition::Full {
                    time_mode,
                    lock_time,
                    secret_hash,
                    expiry_time,
                    refund_script: refund,
                },
            )
        }
        0xc6..=0xcf => return Err(TxError::UnknownFlag(next)),
        _ => (r.script()?, Condition::None),
    };
    Ok(TxOut {
        value,
        script_pubkey,
        condition,
    })
}

fn parse_input(r: &mut Reader<'_>) -> Result<TxIn, TxError> {
    let head = r.bytes(36, TxError::Truncated("vin truncated"))?;
    let (txid_wire, vout_bytes) = head.split_at(32);
    let mut prev_txid =
        <[u8; 32]>::try_from(txid_wire).map_err(|_| TxError::Truncated("vin truncated"))?;
    prev_txid.reverse();
    let vout = <[u8; 4]>::try_from(vout_bytes)
        .map(u32::from_le_bytes)
        .map_err(|_| TxError::Truncated("vin truncated"))?;
    let script_sig = r.script()?;
    let sequence = r.u32(TxError::Truncated("vin truncated (sequence)"))?;
    Ok(TxIn {
        prev_txid,
        vout,
        script_sig,
        sequence,
        witness: Vec::new(),
    })
}

/// `parse_tx_from_bytes(buf, off)`. Returns the transaction and the offset after it; bytes after it are ignored.
///
/// # Errors
pub fn parse_tx(buf: &[u8], off: usize) -> Result<(Transaction, usize), TxError> {
    let mut r = Reader { buf, off };
    let version = r.u32(TxError::Truncated("tx truncated (version)"))?;
    let marker = r.off.checked_add(2).and_then(|end| buf.get(r.off..end));
    let has_witness = marker == Some(&[0x00, 0x01][..]);
    if has_witness {
        r.off = r.off.saturating_add(2);
    }
    let vin_count = r.varint()?;
    let mut vin = Vec::new();
    for _ in 0..vin_count {
        vin.push(parse_input(&mut r)?);
    }
    let vout_count = r.varint()?;
    let mut vout = Vec::new();
    for _ in 0..vout_count {
        vout.push(parse_output(&mut r)?);
    }
    if has_witness {
        for input in &mut vin {
            let count = r.varint()?;
            let mut items = Vec::new();
            for _ in 0..count {
                let n = r.varint()?;
                let err = TxError::Truncated("witness item truncated");
                let n = usize::try_from(n).map_err(|_| err)?;
                items.push(r.bytes(n, err)?.to_vec());
            }
            input.witness = items;
        }
    }
    let locktime = r.u32(TxError::Truncated("tx truncated (locktime)"))?;
    Ok((
        Transaction {
            version,
            vin,
            vout,
            locktime,
            has_witness,
        },
        r.off,
    ))
}
