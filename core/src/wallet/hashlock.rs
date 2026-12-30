// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The rules that judge a coin are in [`super::locks`].

use super::locks::{preimage_matches, PrevOut, HASH_PART_FLAGS, SECRET_FLAGS};
use super::timelock::{self as tl, TimeLock, TimestampSelection};
use crate::consensus::hash::sha256;
use crate::consensus::params::{HASHLOCK_MAX_PREIMAGE_SIZE, HASHLOCK_MIN_PREIMAGE_SIZE};

pub use super::locks::{PATH_REDEEM, PATH_REFUND};

pub const ZONE_LOCKED: &str = "locked";
pub const MSG_SECRET_EMPTY: &str = "Enter the secret.";
pub const MSG_SECRETS_DIFFER: &str = "The two secrets are not identical.";
pub const MSG_SECRET_MISMATCH: &str = "This secret does not match the hash locked in this UTXO (SHA-256 of the secret is different).";
pub const MSG_EXPIRY_HEIGHT_FORMAT: &str = "Expiry height must be a positive whole number.";
pub const MSG_EXPIRY_HEIGHT_TOO_LARGE: &str = "Expiry height is too large.";
pub const MSG_EXPIRY_TIME_TOO_LARGE: &str = "Expiry time is too large.";

/// `HashlockError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashlockError(pub String);

impl std::fmt::Display for HashlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HashlockError {}

fn herr<T>(m: impl Into<String>) -> Result<T, HashlockError> {
    Err(HashlockError(m.into()))
}

/// Text typed by the user -> preimage bytes (strip, UTF-8, 1..64 bytes).
///
/// # Errors
/// [`HashlockError`] with the message.
pub fn secret_to_preimage(text: &str) -> Result<Vec<u8>, HashlockError> {
    let raw = text.trim();
    if raw.is_empty() {
        return herr(MSG_SECRET_EMPTY);
    }
    let enc = raw.as_bytes();
    if enc.len() < HASHLOCK_MIN_PREIMAGE_SIZE {
        return herr(format!("The secret is too short: minimum {HASHLOCK_MIN_PREIMAGE_SIZE} byte."));
    }
    if enc.len() > HASHLOCK_MAX_PREIMAGE_SIZE {
        return herr(format!("The secret is too long: {} bytes after UTF-8 encoding, maximum is {HASHLOCK_MAX_PREIMAGE_SIZE}.", enc.len()));
    }
    Ok(enc.to_vec())
}

/// SHA-256 of the preimage, one round (what the C2 output stores).
#[must_use]
pub fn secret_hash_of(preimage: &[u8]) -> [u8; 32] {
    sha256(preimage)
}

/// The secret the user typed for a hash-locked UTXO: the preimage bytes if SHA-256 of it equals the UTXO's secret_hash.
///
/// # Errors
/// [`HashlockError`] with the message.
pub fn check_secret_for_utxo(text: &str, p: &PrevOut) -> Result<Vec<u8>, HashlockError> {
    if !SECRET_FLAGS.contains(&p.condition_flag) {
        return herr("This UTXO is not hash-locked (C2, C3, C4 or C5).");
    }
    let Some(stored) = p.secret_hash.as_ref() else {
        return herr("This UTXO has no valid secret hash.");
    };
    let pre = secret_to_preimage(text)?;
    if !preimage_matches(&pre, Some(stored)) {
        return herr(MSG_SECRET_MISMATCH);
    }
    Ok(pre)
}

#[must_use]
pub fn is_hash_part_flag(flag: u8) -> bool {
    HASH_PART_FLAGS.contains(&flag)
}

/// The hash lock to put on the payment output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashLock {
    pub preimage: Vec<u8>,
}

impl HashLock {
    /// # Errors
    /// [`HashlockError`] when the secret is not 1..64 bytes.
    pub fn new(preimage: Vec<u8>) -> Result<Self, HashlockError> {
        if !(HASHLOCK_MIN_PREIMAGE_SIZE..=HASHLOCK_MAX_PREIMAGE_SIZE).contains(&preimage.len()) {
            return herr(format!("The secret must be {HASHLOCK_MIN_PREIMAGE_SIZE}-{HASHLOCK_MAX_PREIMAGE_SIZE} bytes, got {}.", preimage.len()));
        }
        Ok(Self { preimage })
    }

    /// # Errors
    /// [`HashlockError`] with the message of [`secret_to_preimage`].
    pub fn from_text(text: &str) -> Result<Self, HashlockError> {
        Self::new(secret_to_preimage(text)?)
    }

    #[must_use]
    pub fn secret_hash(&self) -> [u8; 32] {
        sha256(&self.preimage)
    }

    #[must_use]
    pub fn secret_text(&self) -> String {
        String::from_utf8_lossy(&self.preimage).into_owned()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn blocks(n: i64) -> String {
    format!("{n} block{}", if n == 1 { "" } else { "s" })
}

/// The refund lock (C4): the secret, the expiry and the address that gets the coins back after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefundLock {
    pub hash_lock: HashLock,
    pub expiry: TimeLock,
    pub refund_address: String,
}

impl RefundLock {
    /// # Errors
    /// [`HashlockError`] when the refund address is empty.
    pub fn new(hash_lock: HashLock, expiry: TimeLock, refund_address: &str) -> Result<Self, HashlockError> {
        if refund_address.trim().is_empty() {
            return herr("Enter the refund address.");
        }
        Ok(Self { hash_lock, expiry, refund_address: refund_address.to_owned() })
    }

    /// # Errors
    /// [`HashlockError`] unless the expiry is far enough ahead for a redeem to be possible at all.
    pub fn check_expiry_ahead(&self, current_height: i64, current_block_time: i64) -> Result<(), HashlockError> {
        if self.expiry.is_height() {
            if self.expiry.lock_time < current_height + 1 {
                return herr(format!(
                    "The expiry height must be the next block ({}) or later; otherwise the receiver could never redeem the coins.",
                    current_height + 1
                ));
            }
        } else if self.expiry.lock_time <= current_block_time {
            return herr("The expiry time must be later than the current time (the latest block's time).");
        }
        Ok(())
    }
}

/// The full lock (C5): start of the redeem window, its end, the secret and the refund address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullLock {
    pub hash_lock: HashLock,
    pub lock: TimeLock,
    pub expiry: TimeLock,
    pub refund_address: String,
}

impl FullLock {
    /// # Errors
    /// [`HashlockError`] for an empty refund address, mixed units, or a lock after the expiry.
    pub fn new(hash_lock: HashLock, lock: TimeLock, expiry: TimeLock, refund_address: &str) -> Result<Self, HashlockError> {
        if refund_address.trim().is_empty() {
            return herr("Enter the refund address.");
        }
        if lock.time_mode != expiry.time_mode {
            return herr("The lock and the expiry must use the same unit: both block heights or both dates/times (they are two points on ONE clock).");
        }
        if lock.lock_time > expiry.lock_time {
            return herr("The lock must not be after the expiry; otherwise there would be no time at all in which the receiver could redeem the coins.");
        }
        Ok(Self { hash_lock, lock, expiry, refund_address: refund_address.to_owned() })
    }

    #[must_use]
    pub fn time_mode(&self) -> u8 {
        self.expiry.time_mode
    }

    /// # Errors
    /// [`HashlockError`] unless the expiry is far enough ahead.
    pub fn check_window_ahead(&self, current_height: i64, current_block_time: i64) -> Result<(), HashlockError> {
        RefundLock { hash_lock: self.hash_lock.clone(), expiry: self.expiry, refund_address: self.refund_address.clone() }
            .check_expiry_ahead(current_height, current_block_time)
    }

    /// Same name as [`RefundLock::check_expiry_ahead`], so the send code treats the two alike.
    ///
    /// # Errors
    /// As [`Self::check_window_ahead`].
    pub fn check_expiry_ahead(&self, current_height: i64, current_block_time: i64) -> Result<(), HashlockError> {
        self.check_window_ahead(current_height, current_block_time)
    }
}

/// The text of the Expiry height box of a full lock.
///
/// # Errors
/// [`HashlockError`] with the message.
pub fn parse_expiry_height(text: &str, current_height: i64, lock_height: Option<i64>) -> Result<i64, HashlockError> {
    let t = tl::normalize_digits(text);
    let digits = t.trim_start_matches('0');
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) || digits.is_empty() {
        return herr(MSG_EXPIRY_HEIGHT_FORMAT);
    }
    let Ok(value) = digits.parse::<i64>() else { return herr(MSG_EXPIRY_HEIGHT_TOO_LARGE) };
    if let Some(lh) = lock_height {
        if value < lh {
            return herr(format!("The expiry must not be before the lock (block {lh}); otherwise there would be no time at all in which the receiver could redeem the coins."));
        }
    }
    if value < current_height + 1 {
        return herr(format!("The expiry height must be the next block ({}) or later; otherwise the receiver could never redeem the coins.", current_height + 1));
    }
    Ok(value)
}

/// A picked expiry moment: later than the latest block's time and, when the lock is known, not earlier than the lock.
///
/// # Errors
/// [`HashlockError`] with the message.
pub fn validate_expiry_timestamp(unix: i64, current_block_time: i64, lock_unix: Option<i64>) -> Result<i64, HashlockError> {
    if let Some(l) = lock_unix {
        if unix < l {
            return herr(format!(
                "The expiry must not be earlier than the lock ({}); otherwise there would be no time at all in which the receiver could redeem the coins.",
                tl::format_utc(l)
            ));
        }
    }
    if unix <= current_block_time {
        return herr("The expiry time must be later than the current time (the latest block's time).");
    }
    Ok(unix)
}

/// `Now: 12000 · Expires at 500 blocks later · redeem window: 400 blocks`.
#[must_use]
pub fn expiry_height_summary(current_height: i64, lock_height: Option<i64>, expiry: Option<i64>) -> String {
    let mut text = format!("Now: {current_height}");
    if let Some(e) = expiry {
        text.push_str(&format!(" \u{b7} Expires at {} later", blocks(e - current_height)));
        if let Some(l) = lock_height.filter(|l| e >= *l) {
            text.push_str(&format!(" \u{b7} redeem window: {}", blocks(e - l + 1)));
        }
    }
    text
}

/// `Now: <date> UTC · Expires at: <date> UTC · redeem window: 3 days`.
#[must_use]
pub fn expiry_time_summary(current_block_time: i64, lock_unix: Option<i64>, expiry_unix: Option<i64>) -> String {
    let mut text = format!("Now: {}", tl::format_utc(current_block_time));
    if let Some(e) = expiry_unix {
        text.push_str(&format!(" \u{b7} Expires at: {}", tl::format_utc(e)));
        if let Some(l) = lock_unix.filter(|l| e > *l) {
            text.push_str(&format!(" \u{b7} redeem window: {}", tl::format_remaining(l, e)));
        }
    }
    text
}

/// Assembles the full lock a Send tab entry describes and checks everything the node would.
///
/// # Errors
/// [`HashlockError`].
pub fn build_full_lock(hash_lock: HashLock, lock: TimeLock, expiry: TimeLock, refund_address: &str, current_height: i64, current_block_time: i64) -> Result<FullLock, HashlockError> {
    let full = FullLock::new(hash_lock, lock, expiry, refund_address)?;
    full.check_window_ahead(current_height, current_block_time)?;
    Ok(full)
}

fn selection_lines(sel: Option<&TimestampSelection>, unix: i64, local_suffix_utc: bool) -> String {
    let Some(s) = sel else { return String::new() };
    if s.is_utc {
        format!("\nSelected date and time: {} - entered as UTC, used as is.", s.entered)
    } else {
        let _ = local_suffix_utc;
        format!("\nSelected date and time: {} in YOUR LOCAL TIME ZONE ({}) - converted to UTC: {}.", s.entered, s.zone_description(), tl::format_utc(unix))
    }
}

fn when_text(t: &TimeLock, current_height: i64, current_block_time: i64, sel: Option<&TimestampSelection>) -> String {
    if t.is_height() {
        let n = t.lock_time - current_height;
        return format!("block height {} ({} from now; current block height: {current_height})", t.lock_time, blocks(n));
    }
    format!(
        "{} (unix timestamp {}; remaining: {}){}",
        tl::format_utc(t.lock_time),
        t.lock_time,
        tl::format_remaining(current_block_time, t.lock_time),
        selection_lines(sel, t.lock_time, true)
    )
}

/// The hash lock paragraph of the confirmation dialog: the secret in full, and a serious warning.
#[must_use]
pub fn confirmation_text(lock: &HashLock) -> String {
    format!(
        "HASH LOCK\nSecret (shown in full): {}\nSecret length: {} bytes (UTF-8)\nSHA-256 locked on-chain: {}\n\nWARNING - READ CAREFULLY:\nThese coins can ONLY be spent by someone who knows this exact secret AND controls the receiving address. If the secret is lost or written even slightly differently (upper/lower case, spaces, punctuation), there is NO way to spend these coins - not for you, not for the receiver, not for anybody. They will be lost forever.\nWrite the secret down and keep it safe BEFORE you confirm, and give it to the receiver over a secure channel: the receiver needs it to spend. The secret becomes public once the coins are spent.",
        lock.secret_text(),
        lock.preimage.len(),
        hex(&lock.secret_hash())
    )
}

/// The paragraph for a dual lock (C3).
#[must_use]
pub fn dual_confirmation_text(time_lock: &TimeLock, lock: &HashLock, current_height: i64, current_block_time: i64, sel: Option<&TimestampSelection>) -> String {
    format!(
        "DUAL LOCK (time lock + hash lock)\nThe coins can be spent only when BOTH conditions below are met: the time lock has been reached AND the secret is revealed by the spender. Losing either one - the secret, or the receiving key - means the coins can never be spent.\n\n{}\n\n{}",
        tl::confirmation_text(time_lock, current_height, current_block_time, sel),
        confirmation_text(lock)
    )
}

/// The paragraph for a refund lock (C4).
#[must_use]
pub fn refund_confirmation_text(lock: &RefundLock, redeem_address: &str, current_height: i64, current_block_time: i64, sel: Option<&TimestampSelection>) -> String {
    let when = when_text(&lock.expiry, current_height, current_block_time, sel);
    format!(
        "REFUND LOCK (hash lock + expiry + refund)\nThese coins have TWO possible owners and TWO mutually exclusive ways to spend them:\n\n1. REDEEM - {redeem_address}\n   Up to and INCLUDING the expiry block, and only with the secret below.\n2. REFUND - {}\n   Only AFTER the expiry block, and WITHOUT any secret.\n\nExpiry: {when}\nThe expiry is the LAST point at which the receiver can redeem. After it the redeem path is closed for good and the refund owner can take the coins back at any time - the receiver cannot stop that, and nobody can redeem after it. If the secret is never used up to the expiry, the coins return to the refund address.\n\n{}",
        lock.refund_address,
        confirmation_text(&lock.hash_lock)
    )
}

/// The paragraph for a full lock (C5).
#[must_use]
pub fn full_confirmation_text(lock: &FullLock, redeem_address: &str, current_height: i64, current_block_time: i64, lock_sel: Option<&TimestampSelection>, expiry_sel: Option<&TimestampSelection>) -> String {
    format!(
        "FULL LOCK (time lock + hash lock + expiry + refund)\nThese coins have TWO possible owners and THREE consecutive periods:\n\n1. LOCKED - until {}\n   Nobody can spend the coins, not even you.\n2. REDEEM - {redeem_address}\n   From the lock up to and INCLUDING the expiry, and only with the secret below.\n3. REFUND - {}\n   Only AFTER the expiry ({}), and WITHOUT any secret.\n\nThe expiry is the LAST point at which the receiver can redeem. After it the redeem path is closed for good and the refund owner can take the coins back at any time - the receiver cannot stop that, and nobody can redeem after it. If the secret is never used between the lock and the expiry, the coins return to the refund address.\n\n{}",
        when_text(&lock.lock, current_height, current_block_time, lock_sel),
        lock.refund_address,
        when_text(&lock.expiry, current_height, current_block_time, expiry_sel),
        confirmation_text(&lock.hash_lock)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets() {
        assert_eq!(secret_to_preimage("  abc ").unwrap(), b"abc");
        assert_eq!(secret_to_preimage("  ").unwrap_err().0, MSG_SECRET_EMPTY);
        assert!(secret_to_preimage(&"x".repeat(65)).unwrap_err().0.starts_with("The secret is too long: 65 bytes"));
        let l = HashLock::from_text("hello").unwrap();
        assert_eq!(hex(&l.secret_hash()), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
        assert!(HashLock::new(vec![]).is_err());
    }

    #[test]
    fn full_lock_rules() {
        let h = HashLock::from_text("s").unwrap();
        let a = TimeLock::new(1, 10).unwrap();
        let b = TimeLock::new(1, 20).unwrap();
        let t = TimeLock::new(2, 20).unwrap();
        assert!(FullLock::new(h.clone(), b, a, "addr").is_err());
        assert!(FullLock::new(h.clone(), a, t, "addr").is_err());
        assert!(FullLock::new(h.clone(), a, b, " ").is_err());
        let f = FullLock::new(h, a, b, "addr").unwrap();
        assert!(f.check_window_ahead(18, 0).is_ok());
        assert!(f.check_window_ahead(20, 0).is_err());
    }

    #[test]
    fn expiry_parsing() {
        assert_eq!(parse_expiry_height("۱۰۰", 50, Some(60)).unwrap(), 100);
        assert!(parse_expiry_height("55", 50, Some(60)).is_err());
        assert!(parse_expiry_height("50", 50, None).is_err());
        assert_eq!(parse_expiry_height("0", 1, None).unwrap_err().0, MSG_EXPIRY_HEIGHT_FORMAT);
        assert_eq!(expiry_height_summary(100, Some(110), Some(150)), "Now: 100 \u{b7} Expires at 50 blocks later \u{b7} redeem window: 41 blocks");
    }
}
