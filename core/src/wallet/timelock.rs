// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Pure functions (no I/O). Dates are computed from the proleptic Gregorian calendar without a date library.
//!
//! The picker that converts a LOCAL date/time uses the offset the caller (the GUI) obtained from the operating system; this module
//! only applies it ([`selection_to_unix_with_offset`]).

use crate::consensus::params::{COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP};

/// Outputs that carry a time lock: C1 and C3.
pub const TIME_PART_FLAGS: [u8; 2] = [COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK];
/// `lock_time` is a uint64 on the wire but the UTXO database keeps it in a signed 64-bit integer.
pub const MAX_LOCK_VALUE: i64 = i64::MAX;
pub const MIN_PICKER_YEAR: i64 = 1970;
pub const MAX_PICKER_YEAR: i64 = 2999;

pub const MSG_HEIGHT_FORMAT: &str = "Lock height must be a positive whole number.";
pub const MSG_HEIGHT_TOO_LARGE: &str = "Lock height is too large.";
pub const MSG_HEIGHT_NOT_FUTURE: &str = "Lock height must be greater than the current block height.";
pub const MSG_TIME_NOT_FUTURE: &str = "Lock time must be later than the current time (the latest block's time).";

/// `TimelockError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelockError(pub String);

impl std::fmt::Display for TimelockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TimelockError {}

fn terr<T>(m: impl Into<String>) -> Result<T, TimelockError> {
    Err(TimelockError(m.into()))
}

/// The lock to put on the payment output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeLock {
    pub time_mode: u8,
    pub lock_time: i64,
}

impl TimeLock {
    /// # Errors
    /// [`TimelockError`] for a bad mode or a non-positive value.
    pub fn new(time_mode: u8, lock_time: i64) -> Result<Self, TimelockError> {
        if time_mode != TIMELOCK_MODE_HEIGHT && time_mode != TIMELOCK_MODE_TIMESTAMP {
            return terr(format!("time_mode must be 0x01 (height) or 0x02 (timestamp), got {time_mode}"));
        }
        if lock_time <= 0 {
            return terr("lock_time must be a positive integer");
        }
        Ok(Self { time_mode, lock_time })
    }

    #[must_use]
    pub fn is_height(&self) -> bool {
        self.time_mode == TIMELOCK_MODE_HEIGHT
    }

    /// # Errors
    /// [`TimelockError`] unless the lock is still ahead of the chain.
    pub fn check_in_future(&self, current_height: i64, current_block_time: i64) -> Result<(), TimelockError> {
        if self.is_height() {
            if self.lock_time <= current_height {
                return terr(MSG_HEIGHT_NOT_FUTURE);
            }
        } else if self.lock_time <= current_block_time {
            return terr(MSG_TIME_NOT_FUTURE);
        }
        Ok(())
    }
}

/// The time fields of a UTXO as the wallet database keeps them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeFields {
    pub condition_flag: u8,
    pub time_mode: Option<u8>,
    pub lock_time: Option<i64>,
}

/// True for a C1 output (or the time part of C3) whose lock has NOT been reached yet.
#[must_use]
pub fn is_timelocked(u: &TimeFields, current_height: i64, current_block_time: i64) -> bool {
    if !TIME_PART_FLAGS.contains(&u.condition_flag) {
        return false;
    }
    let Some(lock_time) = u.lock_time else { return false };
    match u.time_mode {
        Some(TIMELOCK_MODE_HEIGHT) => current_height < lock_time,
        Some(TIMELOCK_MODE_TIMESTAMP) => current_block_time < lock_time,
        _ => false,
    }
}

/// True when a C1/C3 output has the time_mode and lock_time the node requires.
#[must_use]
pub fn has_valid_time_part(u: &TimeFields) -> bool {
    TIME_PART_FLAGS.contains(&u.condition_flag)
        && u.lock_time.is_some()
        && matches!(u.time_mode, Some(TIMELOCK_MODE_HEIGHT | TIMELOCK_MODE_TIMESTAMP))
}

/// True for a well-formed C1 (or C3) output whose lock HAS been reached.
#[must_use]
pub fn is_matured_timelock(u: &TimeFields, current_height: i64, current_block_time: i64) -> bool {
    has_valid_time_part(u) && !is_timelocked(u, current_height, current_block_time)
}

#[must_use]
pub fn normalize_digits(text: &str) -> String {
    text.trim()
        .chars()
        .map(|c| match c {
            '\u{0660}'..='\u{0669}' => char::from(b'0' + u8::try_from(u32::from(c) - 0x0660).unwrap_or(0)),
            '\u{06F0}'..='\u{06F9}' => char::from(b'0' + u8::try_from(u32::from(c) - 0x06F0).unwrap_or(0)),
            other => other,
        })
        .collect()
}

/// Validates the text of the "lock height" box.
///
/// # Errors
/// [`TimelockError`] with the message.
pub fn parse_lock_height(text: &str, current_height: i64) -> Result<i64, TimelockError> {
    let t = normalize_digits(text);
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return terr(MSG_HEIGHT_FORMAT);
    }
    let digits = t.trim_start_matches('0');
    // a number that does not fit an i64 is "too large"; zero is a format error
    if digits.is_empty() {
        return terr(MSG_HEIGHT_FORMAT);
    }
    let Ok(value) = digits.parse::<i64>() else {
        return terr(MSG_HEIGHT_TOO_LARGE);
    };
    if value <= current_height {
        return terr(MSG_HEIGHT_NOT_FUTURE);
    }
    Ok(value)
}

/// `Now: 12000` or `Now: 12000 · Unlock at 1000 blocks later`.
#[must_use]
pub fn height_summary(current_height: i64, target: Option<i64>) -> String {
    let mut text = format!("Now: {current_height}");
    if let Some(t) = target {
        let n = t - current_height;
        text.push_str(&format!(" \u{00b7} Unlock at {n} block{} later", if n == 1 { "" } else { "s" }));
    }
    text
}

// ---------------------------------------------------------------------------------------------------------------------------
// calendar arithmetic (proleptic Gregorian, UTC)
// ---------------------------------------------------------------------------------------------------------------------------

/// Days from 1970-01-01 of a civil date (Howard Hinnant's algorithm).
#[must_use]
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date `(year, month, day)` of a day count since 1970-01-01.
#[must_use]
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[must_use]
pub fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

#[must_use]
pub fn month_days(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
    }
}

/// `(year, month, day, hour, minute, second)` of a Unix time in UTC; `None` outside the years 1..9999 (where `datetime` raises).
#[must_use]
pub fn utc_fields(ts: i64) -> Option<(i64, i64, i64, i64, i64, i64)> {
    const MIN: i64 = -62_135_596_800;
    const MAX: i64 = 253_402_300_799;
    if !(MIN..=MAX).contains(&ts) {
        return None;
    }
    let days = ts.div_euclid(86_400);
    let rem = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    Some((y, m, d, rem / 3600, rem % 3600 / 60, rem % 60))
}

/// `2026-11-11 13:22:11 UTC`, or `timestamp N` when the date cannot be shown.
#[must_use]
pub fn format_utc(ts: i64) -> String {
    match utc_fields(ts) {
        Some((y, mo, d, h, mi, s)) => format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC"),
        None => format!("timestamp {ts}"),
    }
}

/// `Now: <date> UTC` or `Now: <date> UTC · Unlock at: <date> UTC`.
#[must_use]
pub fn timestamp_summary(now_ts: i64, target_ts: Option<i64>) -> String {
    let mut text = format!("Now: {}", format_utc(now_ts));
    if let Some(t) = target_ts {
        text.push_str(&format!(" \u{00b7} Unlock at: {}", format_utc(t)));
    }
    text
}

/// A date/time the user picked, resolved to a Unix timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampSelection {
    pub unix: i64,
    pub is_utc: bool,
    pub offset_label: String,
    pub tz_name: String,
    pub entered: String,
}

impl TimestampSelection {
    #[must_use]
    pub fn zone_description(&self) -> String {
        if self.is_utc {
            return "UTC".into();
        }
        if !self.tz_name.is_empty() && self.tz_name != self.offset_label && !self.tz_name.starts_with(['+', '-']) {
            return format!("{}, {}", self.offset_label, self.tz_name);
        }
        self.offset_label.clone()
    }
}

fn check_fields(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Result<(), TimelockError> {
    if !(1..=9999).contains(&y) || !(1..=12).contains(&mo) || d < 1 || d > month_days(y, mo) || !(0..24).contains(&h) || !(0..60).contains(&mi) || !(0..60).contains(&s) {
        return terr("This date and time is not valid.");
    }
    Ok(())
}

/// `selection_to_unix(naive, is_utc=True)`: the fields are UTC, nothing is converted.
///
/// # Errors
/// [`TimelockError`] for an impossible date.
pub fn selection_to_unix_utc(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Result<TimestampSelection, TimelockError> {
    check_fields(y, mo, d, h, mi, s)?;
    Ok(TimestampSelection {
        unix: days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s,
        is_utc: true,
        offset_label: "UTC".into(),
        tz_name: String::new(),
        entered: format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"),
    })
}

/// Label `UTC+04:00` of an offset in seconds east of UTC.
#[must_use]
pub fn format_offset(offset_seconds: i64) -> String {
    let sign = if offset_seconds >= 0 { '+' } else { '-' };
    let a = offset_seconds.abs();
    format!("UTC{sign}{:02}:{:02}", a / 3600, a % 3600 / 60)
}

/// The local-time branch of `selection_to_unix`: the caller (the GUI, from the operating system) says which UTC offset is in force on
/// THAT date; a time that does not exist or occurs twice must be refused by the caller with the messages in
/// [`MSG_LOCAL_NOT_EXIST`] and [`MSG_LOCAL_AMBIGUOUS`].
///
/// # Errors
/// [`TimelockError`] for an impossible date.
pub fn selection_to_unix_with_offset(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, offset_seconds: i64, tz_name: &str) -> Result<TimestampSelection, TimelockError> {
    check_fields(y, mo, d, h, mi, s)?;
    let naive = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s;
    Ok(TimestampSelection {
        unix: naive - offset_seconds,
        is_utc: false,
        offset_label: format_offset(offset_seconds),
        tz_name: tz_name.to_owned(),
        entered: format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"),
    })
}

pub const MSG_LOCAL_NOT_EXIST: &str = "This local time does not exist in your time zone (the clocks skip it when daylight saving time starts). Pick another time, or switch the UTC button on.";
pub const MSG_LOCAL_AMBIGUOUS: &str = "This local time happens twice in your time zone (the clocks go back when daylight saving time ends), so it is ambiguous. Pick another time, or switch the UTC button on.";
pub const MSG_LOCAL_CONVERSION_FAILED: &str = "This date and time could not be converted from your computer's time zone. Switch the UTC button on and enter the time in UTC instead.";

/// # Errors
/// [`TimelockError`] when the moment is not later than the latest block.
pub fn validate_lock_timestamp(unix: i64, current_block_time: i64) -> Result<i64, TimelockError> {
    if unix <= current_block_time {
        return terr(MSG_TIME_NOT_FUTURE);
    }
    Ok(unix)
}

fn add_months(y: i64, m: i64, d: i64, months: i64) -> (i64, i64, i64) {
    let total = y * 12 + (m - 1) + months;
    let (year, month0) = (total.div_euclid(12), total.rem_euclid(12));
    let month = month0 + 1;
    (year, month, d.min(month_days(year, month)))
}

/// `(years, months, days, hours, minutes)` from `start` to `end` (`end > start`, both Unix times read as UTC).
#[must_use]
pub fn calendar_diff(start_ts: i64, end_ts: i64) -> Option<(i64, i64, i64, i64, i64)> {
    let (sy, sm, sd, sh, smi, ss) = utc_fields(start_ts)?;
    let (ey, em, _, _, _, _) = utc_fields(end_ts)?;
    let secs_of = |y: i64, m: i64, d: i64| days_from_civil(y, m, d) * 86_400 + sh * 3600 + smi * 60 + ss;
    let mut total_months = (ey - sy) * 12 + em - sm;
    let (y1, m1, d1) = add_months(sy, sm, sd, total_months);
    if secs_of(y1, m1, d1) > end_ts {
        total_months -= 1;
    }
    let (y2, m2, d2) = add_months(sy, sm, sd, total_months);
    let rest = end_ts - secs_of(y2, m2, d2);
    let (years, months) = (total_months.div_euclid(12), total_months.rem_euclid(12));
    let days = rest.div_euclid(86_400);
    let r = rest.rem_euclid(86_400);
    Some((years, months, days, r / 3600, r % 3600 / 60))
}

/// `2 years 3 months 1 day 7 hours 12 minutes` (zero parts left out; seconds dropped).
#[must_use]
pub fn format_remaining(now_ts: i64, target_ts: i64) -> String {
    if target_ts <= now_ts {
        return "none (already unlocked)".into();
    }
    let Some(parts) = calendar_diff(now_ts, target_ts) else {
        return "a very long time".into();
    };
    let names = ["year", "month", "day", "hour", "minute"];
    let vals = [parts.0, parts.1, parts.2, parts.3, parts.4];
    let text: Vec<String> = vals
        .iter()
        .zip(names)
        .filter(|(n, _)| **n != 0)
        .map(|(n, name)| format!("{n} {name}{}", if *n == 1 { "" } else { "s" }))
        .collect();
    if text.is_empty() {
        "less than a minute".into()
    } else {
        text.join(" ")
    }
}

/// The time lock paragraph of the confirmation dialog.
#[must_use]
pub fn confirmation_text(lock: &TimeLock, current_height: i64, current_block_time: i64, selection: Option<&TimestampSelection>) -> String {
    if lock.is_height() {
        let n = lock.lock_time - current_height;
        return format!(
            "TIME LOCK - Block Height {lt}\nThe coins you send cannot be spent by anyone until the chain reaches block {lt}.\nCurrent block height: {current_height} ({n} block{s} from now).",
            lt = lock.lock_time,
            s = if n == 1 { "" } else { "s" }
        );
    }
    let mut lines = vec![format!("TIME LOCK - Unlock at {}", format_utc(lock.lock_time)), format!("Unix timestamp: {}", lock.lock_time)];
    if let Some(sel) = selection {
        if sel.is_utc {
            lines.push(format!("Selected date and time: {} - entered as UTC, used as is (no time zone conversion).", sel.entered));
        } else {
            lines.push(format!(
                "Selected date and time: {} in YOUR LOCAL TIME ZONE ({}) - converted to UTC: {}.",
                sel.entered,
                sel.zone_description(),
                format_utc(lock.lock_time)
            ));
        }
    }
    lines.push("The coins cannot be spent by anyone until the latest block's time reaches that moment.".into());
    lines.push(format!("Now: {} - remaining: {}.", format_utc(current_block_time), format_remaining(current_block_time, lock.lock_time)));
    lines.push("Pay close attention to the selected date and the time zone: a wrong date cannot be undone.".into());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip_and_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        for z in [-800_000_i64, -1, 0, 1, 11_016, 20_000, 2_932_896] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_000_000_000), "2001-09-09 01:46:40 UTC");
        assert_eq!(format_utc(253_402_300_800), "timestamp 253402300800");
    }

    #[test]
    fn height_parsing() {
        assert_eq!(parse_lock_height("۱۲۰۰۱", 12_000).unwrap(), 12_001);
        assert_eq!(parse_lock_height("١٢٠٠١", 12_000).unwrap(), 12_001);
        assert_eq!(parse_lock_height("12000", 12_000).unwrap_err().0, MSG_HEIGHT_NOT_FUTURE);
        assert_eq!(parse_lock_height("-5", 1).unwrap_err().0, MSG_HEIGHT_FORMAT);
        assert_eq!(parse_lock_height("0", 1).unwrap_err().0, MSG_HEIGHT_FORMAT);
        assert_eq!(parse_lock_height("99999999999999999999", 1).unwrap_err().0, MSG_HEIGHT_TOO_LARGE);
        assert_eq!(height_summary(12_000, Some(12_001)), "Now: 12000 \u{b7} Unlock at 1 block later");
    }

    #[test]
    fn locks() {
        let u = TimeFields { condition_flag: COND_FLAG_TIMELOCK, time_mode: Some(TIMELOCK_MODE_HEIGHT), lock_time: Some(100) };
        assert!(is_timelocked(&u, 99, 0) && !is_timelocked(&u, 100, 0));
        assert!(is_matured_timelock(&u, 100, 0));
        assert!(!is_timelocked(&TimeFields::default(), 0, 0));
        assert!(TimeLock::new(3, 5).is_err() && TimeLock::new(1, 0).is_err());
    }

    #[test]
    fn remaining() {
        let a = days_from_civil(2026, 1, 31) * 86_400;
        let b = days_from_civil(2028, 3, 1) * 86_400 + 7 * 3600 + 12 * 60;
        assert_eq!(format_remaining(a, b), "2 years 1 month 1 day 7 hours 12 minutes");
        assert_eq!(format_remaining(b, a), "none (already unlocked)");
        assert_eq!(format_remaining(a, a + 30), "less than a minute");
    }
}

#[must_use]
pub fn format_utc_minutes(ts: i128) -> Option<String> {
    let ts = i64::try_from(ts).ok()?;
    let (y, mo, d, h, mi, _s) = utc_fields(ts)?;
    Some(format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02} UTC"))
}
