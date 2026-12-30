// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! 2. `C2`/`C3`: `validate_hashlock_spend` (preimage located by the shape of the SPENT script, size, SHA-256);
//!    `C4`: `validate_c4_spend`; `C5`: `validate_c5_spend` (path resolved from the shape of the spending data);
//! 3. the signature, `verify_input_signature`, against the owner script the path chose.
//!
//! Two push parsers exist on purpose: the signature verifiers drop a truncated push, the preimage locators below keep it
//! (truncated).

use super::expiry::{redeem_open, refund_open};
use super::hash::sha256;
use super::params::{HASHLOCK_MAX_PREIMAGE_SIZE, HASHLOCK_MIN_PREIMAGE_SIZE};
use super::script::{verify_input_signature, InputVerdict, SpentOutput};
use super::tx::{Condition, TimeMode, Transaction, TxIn};

const OP_0: u8 = 0x00;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;

/// What a spend is judged against: the output being spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spent {
    pub script_pubkey: Vec<u8>,
    pub value: u64,
    pub condition: Condition,
}

impl Spent {
    /// The part of the row the signature check reads.
    #[must_use]
    pub fn signature_view(&self) -> SpentOutput {
        SpentOutput {
            script_pubkey: self.script_pubkey.clone(),
            value: self.value,
            condition_flag: self.condition.flag(),
        }
    }
}

/// The clock of a spend. `height` and `block_time` are those of the block that holds the spend (block validation) or the tip's
/// (a mempool candidate); `c45_height` is the height `C4`/`C5` compare their instants with: the block's own height in block
/// validation, `tip + 1` for a candidate. `C1`/`C3` always use `height`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendContext {
    pub height: u64,
    pub c45_height: u64,
    pub block_time: u64,
}

impl SpendContext {
    /// Block validation: every rule uses the block's own height and timestamp.
    #[must_use]
    pub const fn in_block(height: u64, block_time: u64) -> Self {
        Self {
            height,
            c45_height: height,
            block_time,
        }
    }

    /// A mempool candidate: `C4`/`C5` are judged for the NEXT block (`tip + 1`), the timestamp is the tip's.
    #[must_use]
    pub const fn candidate(tip_height: u64, tip_time: u64) -> Self {
        Self {
            height: tip_height,
            c45_height: tip_height.saturating_add(1),
            block_time: tip_time,
        }
    }
}

/// Which of the two owners of `C4`/`C5` a spend takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Path {
    /// The item at the preimage position hashes to the secret hash: the owner is the output's own script.
    Redeem(Vec<u8>),
    /// No match (or nothing to test): the owner is the refund script.
    Refund,
}

/// The result of `validate_c4_spend` / `validate_c5_spend`: `(ok, reason, verify_script, is_hashlock)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathVerdict {
    pub ok: bool,
    pub reason: String,
    pub verify_script: Option<Vec<u8>>,
    pub is_hashlock: bool,
}

fn fail(reason: String, verify_script: Option<Vec<u8>>, is_hashlock: bool) -> PathVerdict {
    PathVerdict {
        ok: false,
        reason,
        verify_script,
        is_hashlock,
    }
}

// ------------------------------------------------------------------------------------------------ C1 and C3 time lock

fn unit(mode: TimeMode) -> &'static str {
    match mode {
        TimeMode::Height => "height",
        TimeMode::Timestamp => "timestamp",
    }
}

/// # Errors
/// The rejection reason (text).
pub fn validate_conditional_spend(
    condition: &Condition,
    current_height: u64,
    current_block_time: u64,
) -> Result<(), String> {
    match condition {
        Condition::TimeLock {
            time_mode,
            lock_time,
        } => match time_mode {
            TimeMode::Height => {
                if current_height < *lock_time {
                    return Err(format!(
                        "TIMELOCK not satisfied: height {current_height} < {lock_time}"
                    ));
                }
                Ok(())
            }
            TimeMode::Timestamp => {
                if current_block_time < *lock_time {
                    return Err(format!(
                        "TIMELOCK not satisfied: time {current_block_time} < {lock_time}"
                    ));
                }
                Ok(())
            }
        },
        Condition::TimeLockHashLock {
            time_mode,
            lock_time,
            ..
        } => match time_mode {
            TimeMode::Height => {
                if current_height < *lock_time {
                    return Err(format!(
                        "C3 TIMELOCK not satisfied: height {current_height} < {lock_time}"
                    ));
                }
                Ok(())
            }
            TimeMode::Timestamp => {
                if current_block_time < *lock_time {
                    return Err(format!(
                        "C3 TIMELOCK not satisfied: time {current_block_time} < {lock_time}"
                    ));
                }
                Ok(())
            }
        },
        // C2, C4, C5 and standard outputs: nothing to check here (C4/C5 decide at their own spend rule)
        _ => Ok(()),
    }
}

// ------------------------------------------------------------------------------------------------ preimage locators

/// The push parser of the preimage locators: like `parse_push_operations` but a push that runs past the end is KEPT, truncated;
/// a length field cut short ends the scan; a non-push opcode ends the scan.
fn locator_pushes(ss: &[u8]) -> Vec<Vec<u8>> {
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut i = 0_usize;
    while let Some(&op) = ss.get(i) {
        i = i.saturating_add(1);
        let n: usize = match op {
            OP_0 => {
                items.push(Vec::new());
                continue;
            }
            0x01..=0x4b => usize::from(op),
            OP_PUSHDATA1 => {
                let Some(&b) = ss.get(i) else {
                    break;
                };
                i = i.saturating_add(1);
                usize::from(b)
            }
            OP_PUSHDATA2 => {
                let Some(b) = ss.get(i..i.saturating_add(2)) else {
                    break;
                };
                i = i.saturating_add(2);
                let Ok(a) = <[u8; 2]>::try_from(b) else {
                    break;
                };
                usize::from(u16::from_le_bytes(a))
            }
            OP_PUSHDATA4 => {
                let Some(b) = ss.get(i..i.saturating_add(4)) else {
                    break;
                };
                i = i.saturating_add(4);
                let Ok(a) = <[u8; 4]>::try_from(b) else {
                    break;
                };
                let Ok(n) = usize::try_from(u32::from_le_bytes(a)) else {
                    break;
                };
                n
            }
            _ => break,
        };
        let end = i.saturating_add(n);
        let chunk = ss.get(i..end.min(ss.len())).unwrap_or(&[]);
        items.push(chunk.to_vec());
        i = end;
    }
    items
}

fn is_p2wsh_program(spk: &[u8]) -> bool {
    spk.len() == 34 && spk.first() == Some(&OP_0) && spk.get(1) == Some(&0x20)
}

fn is_p2sh_script(spk: &[u8]) -> bool {
    spk.len() == 23
        && spk.first() == Some(&OP_HASH160)
        && spk.get(1) == Some(&0x14)
        && spk.get(22) == Some(&OP_EQUAL)
}

fn is_nested_p2wsh_script_sig(ss: &[u8]) -> bool {
    ss.len() == 35
        && ss.first() == Some(&0x22)
        && ss.get(1) == Some(&OP_0)
        && ss.get(2) == Some(&0x20)
}

/// The witness of a P2WSH or P2SH-P2WSH spend carries the preimage second to last, otherwise last.
fn witness_is_p2wsh_like(spk: &[u8], txin: &TxIn) -> bool {
    is_p2wsh_program(spk) || (is_p2sh_script(spk) && is_nested_p2wsh_script_sig(&txin.script_sig))
}

fn input_at(tx: &Transaction, input_index: usize) -> Result<&TxIn, &'static str> {
    tx.vin.get(input_index).ok_or("IndexError")
}

pub fn find_hashlock_preimage(
    tx: &Transaction,
    input_index: usize,
    spk: &[u8],
) -> Result<Result<Vec<u8>, &'static str>, &'static str> {
    let txin = input_at(tx, input_index)?;
    if !txin.witness.is_empty() {
        let w = &txin.witness;
        if witness_is_p2wsh_like(spk, txin) {
            let pick = w.len().checked_sub(2).and_then(|k| w.get(k));
            return Ok(match pick {
                Some(p) => Ok(p.clone()),
                None => Err("HASHLOCK P2WSH: witness too short, preimage missing"),
            });
        }
        return Ok(match w.last() {
            Some(p) => Ok(p.clone()),
            None => Err("HASHLOCK: witness is empty, preimage missing"),
        });
    }
    if txin.script_sig.is_empty() {
        return Ok(Err("HASHLOCK: scriptSig is empty, preimage missing"));
    }
    let items = locator_pushes(&txin.script_sig);
    if items.is_empty() {
        return Ok(Err("HASHLOCK: no push items found in scriptSig"));
    }
    if is_p2sh_script(spk) {
        let pick = items.len().checked_sub(2).and_then(|k| items.get(k));
        return Ok(match pick {
            Some(p) => Ok(p.clone()),
            None => Err("HASHLOCK P2SH: scriptSig too short, preimage missing"),
        });
    }
    Ok(match items.last() {
        Some(p) => Ok(p.clone()),
        None => Err("HASHLOCK: no push items found in scriptSig"),
    })
}

/// `extract_hashlock_preimage`: the item the `C2`/`C3` rule would test, `None` when there is none.
///
/// # Errors
/// `Err("IndexError")` when `input_index` is not an input.
pub fn extract_hashlock_preimage(
    tx: &Transaction,
    input_index: usize,
    spk: &[u8],
) -> Result<Option<Vec<u8>>, &'static str> {
    Ok(find_hashlock_preimage(tx, input_index, spk)?.ok())
}

/// `None` when there is nothing to test. A standalone copy of the `C2`/`C3` locator on purpose.
fn c4_redeem_candidate(
    tx: &Transaction,
    input_index: usize,
    spk: &[u8],
) -> Result<Option<Vec<u8>>, &'static str> {
    let txin = input_at(tx, input_index)?;
    if !txin.witness.is_empty() {
        let w = &txin.witness;
        if witness_is_p2wsh_like(spk, txin) {
            return Ok(w.len().checked_sub(2).and_then(|k| w.get(k)).cloned());
        }
        return Ok(w.last().cloned());
    }
    if txin.script_sig.is_empty() {
        return Ok(None);
    }
    let items = locator_pushes(&txin.script_sig);
    if items.is_empty() {
        return Ok(None);
    }
    if is_p2sh_script(spk) {
        return Ok(items
            .len()
            .checked_sub(2)
            .and_then(|k| items.get(k))
            .cloned());
    }
    Ok(items.last().cloned())
}

/// `c4_redeem_candidate` as seen by the oracle test.
///
/// # Errors
/// `Err("IndexError")` when `input_index` is not an input.
pub fn extract_c4_redeem_candidate(
    tx: &Transaction,
    input_index: usize,
    spk: &[u8],
) -> Result<Option<Vec<u8>>, &'static str> {
    c4_redeem_candidate(tx, input_index, spk)
}

// ------------------------------------------------------------------------------------------------ C2 and C3

/// `validate_hashlock_spend`: `Ok(Ok(()))`, `Ok(Err(reason))`, or `Err("IndexError")`.
///
/// # Errors
/// `Err("IndexError")` when `input_index` is not an input.
pub fn validate_hashlock_spend(
    tx: &Transaction,
    input_index: usize,
    spk: &[u8],
    secret_hash: &[u8; 32],
) -> Result<Result<(), String>, &'static str> {
    let preimage = match find_hashlock_preimage(tx, input_index, spk)? {
        Ok(p) => p,
        Err(reason) => return Ok(Err(reason.to_string())),
    };
    if preimage.len() < HASHLOCK_MIN_PREIMAGE_SIZE {
        return Ok(Err(format!(
            "HASHLOCK: preimage is empty (min {HASHLOCK_MIN_PREIMAGE_SIZE} byte)"
        )));
    }
    if preimage.len() > HASHLOCK_MAX_PREIMAGE_SIZE {
        return Ok(Err(format!(
            "HASHLOCK: preimage too large ({} bytes, max {HASHLOCK_MAX_PREIMAGE_SIZE})",
            preimage.len()
        )));
    }
    if sha256(&preimage) != *secret_hash {
        return Ok(Err(
            "HASHLOCK: SHA256(preimage) does not match stored secret_hash".to_string(),
        ));
    }
    Ok(Ok(()))
}

// ------------------------------------------------------------------------------------------------ C4 and C5

/// `resolve_c4_spend_path`: which owner the spend takes.
///
/// # Errors
/// `Err("IndexError")` when `input_index` is not an input.
pub fn resolve_c4_spend_path(
    tx: &Transaction,
    input_index: usize,
    spk: &[u8],
    secret_hash: &[u8; 32],
    label: &str,
) -> Result<Result<Path, String>, &'static str> {
    let candidate = c4_redeem_candidate(tx, input_index, spk)?;
    if let Some(c) = candidate {
        if sha256(&c) == *secret_hash {
            if c.len() < HASHLOCK_MIN_PREIMAGE_SIZE || c.len() > HASHLOCK_MAX_PREIMAGE_SIZE {
                return Ok(Err(format!(
                    "{label} redeem preimage size {} bytes outside consensus bounds [{HASHLOCK_MIN_PREIMAGE_SIZE}, {HASHLOCK_MAX_PREIMAGE_SIZE}]",
                    c.len()
                )));
            }
            return Ok(Ok(Path::Redeem(c)));
        }
    }
    Ok(Ok(Path::Refund))
}

fn current_for(mode: TimeMode, ctx: &SpendContext) -> u64 {
    match mode {
        TimeMode::Height => ctx.c45_height,
        TimeMode::Timestamp => ctx.block_time,
    }
}

/// `validate_c4_spend`.
///
/// # Errors
/// `Err("IndexError")` when `input_index` is not an input.
pub fn validate_c4_spend(
    tx: &Transaction,
    input_index: usize,
    spent: &Spent,
    ctx: &SpendContext,
) -> Result<PathVerdict, &'static str> {
    let Condition::HashLockExpiry {
        secret_hash,
        time_mode,
        expiry_time,
        refund_script,
    } = &spent.condition
    else {
        return Err("not a C4 output");
    };
    let current = current_for(*time_mode, ctx);
    let u = unit(*time_mode);
    let path =
        match resolve_c4_spend_path(tx, input_index, &spent.script_pubkey, secret_hash, "C4")? {
            Ok(p) => p,
            Err(reason) => return Ok(fail(reason, None, false)),
        };
    match path {
        Path::Redeem(_) => {
            if !redeem_open(current, *expiry_time) {
                return Ok(fail(
                    format!(
                        "C4 REDEEM rejected: {u} {current} > expiry {expiry_time} (expired -- only REFUND is valid now; the expiry itself was the last redeem block)"
                    ),
                    Some(spent.script_pubkey.clone()),
                    true,
                ));
            }
            Ok(PathVerdict {
                ok: true,
                reason: String::new(),
                verify_script: Some(spent.script_pubkey.clone()),
                is_hashlock: true,
            })
        }
        Path::Refund => {
            if !refund_open(current, *expiry_time) {
                return Ok(fail(
                    format!(
                        "C4 REFUND rejected: {u} {current} <= expiry {expiry_time} (not yet expired -- only REDEEM is valid now, and no matching preimage was found for this spend)"
                    ),
                    Some(refund_script.clone()),
                    false,
                ));
            }
            Ok(PathVerdict {
                ok: true,
                reason: String::new(),
                verify_script: Some(refund_script.clone()),
                is_hashlock: false,
            })
        }
    }
}

/// `validate_c5_spend`: three zones (locked, redeem, refund) on one clock.
///
/// # Errors
/// `Err("IndexError")` when `input_index` is not an input.
pub fn validate_c5_spend(
    tx: &Transaction,
    input_index: usize,
    spent: &Spent,
    ctx: &SpendContext,
) -> Result<PathVerdict, &'static str> {
    let Condition::Full {
        time_mode,
        lock_time,
        secret_hash,
        expiry_time,
        refund_script,
    } = &spent.condition
    else {
        return Err("not a C5 output");
    };
    let current = current_for(*time_mode, ctx);
    let u = unit(*time_mode);
    let path =
        match resolve_c4_spend_path(tx, input_index, &spent.script_pubkey, secret_hash, "C5")? {
            Ok(p) => p,
            Err(reason) => return Ok(fail(reason, None, false)),
        };
    match path {
        Path::Redeem(_) => {
            if current < *lock_time {
                return Ok(fail(
                    format!(
                        "C5 REDEEM rejected: {u} {current} < lock_time {lock_time} (still LOCKED -- nothing is spendable until the lock opens)"
                    ),
                    Some(spent.script_pubkey.clone()),
                    true,
                ));
            }
            if !redeem_open(current, *expiry_time) {
                return Ok(fail(
                    format!(
                        "C5 REDEEM rejected: {u} {current} > expiry {expiry_time} (expired -- only REFUND is valid now; the expiry itself was the last redeem block)"
                    ),
                    Some(spent.script_pubkey.clone()),
                    true,
                ));
            }
            Ok(PathVerdict {
                ok: true,
                reason: String::new(),
                verify_script: Some(spent.script_pubkey.clone()),
                is_hashlock: true,
            })
        }
        Path::Refund => {
            if !refund_open(current, *expiry_time) {
                if current < *lock_time {
                    return Ok(fail(
                        format!(
                            "C5 REFUND rejected: {u} {current} <= expiry {expiry_time} (output is still in its LOCKED period until {lock_time}; REFUND only opens after the expiry)"
                        ),
                        Some(refund_script.clone()),
                        false,
                    ));
                }
                return Ok(fail(
                    format!(
                        "C5 REFUND rejected: {u} {current} <= expiry {expiry_time} (not yet expired -- only REDEEM is valid now, and no matching preimage was found for this spend)"
                    ),
                    Some(refund_script.clone()),
                    false,
                ));
            }
            Ok(PathVerdict {
                ok: true,
                reason: String::new(),
                verify_script: Some(refund_script.clone()),
                is_hashlock: false,
            })
        }
    }
}

// ------------------------------------------------------------------------------------------------ the per-input pipeline

/// What the rules that run before the signature decided for one input: which script must sign it and whether its unlocking
/// data carries a preimage (`None` for every output that is not `C4`/`C5`: the signature check then uses the output's own script).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendPath {
    pub sig_script: Option<Vec<u8>>,
    pub sig_hashlock: Option<bool>,
}

/// The block validator needs it on its own because the maturity rule sits between this part and the signature.
///
/// # Errors
pub fn check_spend_path(
    tx: &Transaction,
    input_index: usize,
    spent: &Spent,
    ctx: &SpendContext,
) -> Result<Result<SpendPath, String>, &'static str> {
    if let Err(reason) = validate_conditional_spend(&spent.condition, ctx.height, ctx.block_time) {
        return Ok(Err(reason));
    }
    let mut path = SpendPath {
        sig_script: None,
        sig_hashlock: None,
    };
    match &spent.condition {
        Condition::HashLock { secret_hash } | Condition::TimeLockHashLock { secret_hash, .. } => {
            if let Err(reason) =
                validate_hashlock_spend(tx, input_index, &spent.script_pubkey, secret_hash)?
            {
                return Ok(Err(reason));
            }
        }
        Condition::HashLockExpiry { .. } => {
            let v = validate_c4_spend(tx, input_index, spent, ctx)?;
            if !v.ok {
                return Ok(Err(v.reason));
            }
            path.sig_script = v.verify_script;
            path.sig_hashlock = Some(v.is_hashlock);
        }
        Condition::Full { .. } => {
            let v = validate_c5_spend(tx, input_index, spent, ctx)?;
            if !v.ok {
                return Ok(Err(v.reason));
            }
            path.sig_script = v.verify_script;
            path.sig_hashlock = Some(v.is_hashlock);
        }
        Condition::None | Condition::TimeLock { .. } => {}
    }
    Ok(Ok(path))
}

/// # Errors
pub fn verify_spend(
    tx: &Transaction,
    input_index: usize,
    spent: &Spent,
    ctx: &SpendContext,
) -> Result<InputVerdict, &'static str> {
    match check_spend_path(tx, input_index, spent, ctx)? {
        Err(reason) => Ok(InputVerdict {
            ok: false,
            reason: Some(reason),
        }),
        Ok(path) => verify_input_signature(
            tx,
            input_index,
            &spent.signature_view(),
            path.sig_script.as_deref(),
            path.sig_hashlock,
        ),
    }
}

// ------------------------------------------------------------------------------------------------ the secret an input reveals

fn secret_text(preimage: &[u8]) -> String {
    if preimage.iter().all(|b| (0x20..=0x7E).contains(b)) {
        preimage.iter().map(|b| char::from(*b)).collect()
    } else {
        preimage.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The preimage is located by the consensus functions above and shown only when its SHA-256 really is the output's secret hash
/// (and it is not empty), so the field never shows a wrong item.
///
/// # Errors
/// `Err("IndexError")` when `input_index` is not an input.
pub fn revealed_secret(
    tx: &Transaction,
    input_index: usize,
    spent: &Spent,
) -> Result<Option<String>, &'static str> {
    let spk = &spent.script_pubkey;
    let (preimage, secret_hash) = match &spent.condition {
        Condition::HashLock { secret_hash } | Condition::TimeLockHashLock { secret_hash, .. } => (
            find_hashlock_preimage(tx, input_index, spk)?.ok(),
            secret_hash,
        ),
        Condition::HashLockExpiry { secret_hash, .. } => {
            match resolve_c4_spend_path(tx, input_index, spk, secret_hash, "C4")? {
                Ok(Path::Redeem(p)) => (Some(p), secret_hash),
                _ => return Ok(None),
            }
        }
        Condition::Full { secret_hash, .. } => {
            match resolve_c4_spend_path(tx, input_index, spk, secret_hash, "C5")? {
                Ok(Path::Redeem(p)) => (Some(p), secret_hash),
                _ => return Ok(None),
            }
        }
        Condition::None | Condition::TimeLock { .. } => return Ok(None),
    };
    Ok(preimage
        .filter(|p| !p.is_empty() && sha256(p) == *secret_hash)
        .map(|p| secret_text(&p)))
}
