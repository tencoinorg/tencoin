// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Small readers for the JSON values the node answers with.

use crate::rpc::json::JsonValue;
use num_traits::ToPrimitive;

/// `value[key]` of an object.
#[must_use]
pub fn get<'a>(v: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    match v {
        JsonValue::Dict(items) => items.iter().find(|(k, _)| k.len() == key.chars().count() && k.iter().zip(key.chars()).all(|(a, b)| *a == u32::from(b))).map(|(_, x)| x),
        _ => None,
    }
}

#[must_use]
pub fn text(v: &JsonValue) -> String {
    match v {
        JsonValue::Str(s) => s.iter().filter_map(|c| char::from_u32(*c)).collect(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => f.to_string(),
        JsonValue::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        _ => String::new(),
    }
}

#[must_use]
pub fn int(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Int(i) => i.to_i64(),
        JsonValue::Float(f) => Some(*f as i64),
        JsonValue::Bool(b) => Some(i64::from(*b)),
        _ => None,
    }
}

#[must_use]
pub fn float(v: &JsonValue) -> Option<f64> {
    match v {
        JsonValue::Int(i) => i.to_f64(),
        JsonValue::Float(f) => Some(*f),
        _ => None,
    }
}

#[must_use]
pub fn boolean(v: &JsonValue) -> bool {
    matches!(v, JsonValue::Bool(true))
}

#[must_use]
pub fn list(v: &JsonValue) -> &[JsonValue] {
    match v {
        JsonValue::List(l) => l,
        _ => &[],
    }
}

/// `value[key]` as text (`""` when absent).
#[must_use]
pub fn s(v: &JsonValue, key: &str) -> String {
    get(v, key).map(text).unwrap_or_default()
}

#[must_use]
pub fn i(v: &JsonValue, key: &str) -> i64 {
    get(v, key).and_then(int).unwrap_or(0)
}

#[must_use]
pub fn f(v: &JsonValue, key: &str) -> f64 {
    get(v, key).and_then(float).unwrap_or(0.0)
}

#[must_use]
pub fn utc_text(ts: i64) -> String {
    if ts <= 0 {
        return "\u{2014}".to_owned();
    }
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

#[must_use]
pub fn time_ago(timestamp: i64, now: i64) -> String {
    if timestamp <= 0 {
        return "\u{2014}".to_owned();
    }
    let delta = (now - timestamp).max(0);
    if delta < 45 {
        return "just now".to_owned();
    }
    if delta < 90 {
        return "a minute ago".to_owned();
    }
    let minutes = (delta as f64 / 60.0).round() as i64;
    if minutes < 45 {
        return format!("{minutes} minutes ago");
    }
    if minutes < 90 {
        return "an hour ago".to_owned();
    }
    let hours = (delta as f64 / 3600.0).round() as i64;
    if hours < 22 {
        return format!("{hours} hours ago");
    }
    if hours < 36 {
        return "a day ago".to_owned();
    }
    let days = (delta as f64 / 86_400.0).round() as i64;
    if days < 26 {
        return format!("{days} days ago");
    }
    if days < 45 {
        return "a month ago".to_owned();
    }
    let months = (days as f64 / 30.44).round() as i64;
    if months < 11 {
        return format!("{months} months ago");
    }
    if months < 18 {
        return "a year ago".to_owned();
    }
    format!("{} years ago", (days as f64 / 365.25).round() as i64)
}

#[must_use]
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}
