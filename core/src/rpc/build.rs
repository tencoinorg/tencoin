// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
use super::json::{JsonValue, Utext};
use num_bigint::BigInt;

/// A `str` as code points.
#[must_use]
pub fn cps(s: &str) -> Utext {
    s.chars().map(u32::from).collect()
}

/// A JSON string value.
#[must_use]
pub fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(cps(s))
}

/// A JSON integer value from a signed integer.
#[must_use]
pub fn jint(i: i64) -> JsonValue {
    JsonValue::Int(BigInt::from(i))
}

/// A JSON integer value from an unsigned integer.
#[must_use]
pub fn ju64(i: u64) -> JsonValue {
    JsonValue::Int(BigInt::from(i))
}

/// A JSON integer value from a 128-bit integer.
#[must_use]
pub fn ji128(i: i128) -> JsonValue {
    JsonValue::Int(BigInt::from(i))
}

/// A boolean.
#[must_use]
pub const fn jbool(b: bool) -> JsonValue {
    JsonValue::Bool(b)
}

#[must_use]
pub fn jhex(b: &[u8]) -> JsonValue {
    jstr(&hex_of(b))
}

/// Lower-case hex text.
#[must_use]
pub fn hex_of(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// A object with the given keys, in order.
#[must_use]
pub fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Dict(pairs.into_iter().map(|(k, v)| (cps(k), v)).collect())
}

/// `Some(text)` as a string, `None` as `null`.
#[must_use]
pub fn jopt_str(s: Option<String>) -> JsonValue {
    s.map_or(JsonValue::Null, |t| jstr(&t))
}

pub fn push(d: &mut JsonValue, key: &str, value: JsonValue) {
    if let JsonValue::Dict(pairs) = d {
        let k = cps(key);
        match pairs.iter_mut().find(|(name, _)| *name == k) {
            Some(slot) => slot.1 = value,
            None => pairs.push((k, value)),
        }
    }
}
