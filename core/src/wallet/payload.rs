// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use crate::rpc::json::{JsonValue, Utext};
use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

/// `Utext` (code points) of a Rust string.
#[must_use]
pub fn textfmt(s: &str) -> Utext {
    s.chars().map(u32::from).collect()
}

/// A Rust string of a `Utext`; a lone surrogate becomes U+FFFD.
#[must_use]
pub fn rust_str(s: &Utext) -> String {
    s.iter().map(|&c| char::from_u32(c).unwrap_or('\u{fffd}')).collect()
}

/// `JsonValue::Str`.
#[must_use]
pub fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(textfmt(s))
}

/// `JsonValue::Int`.
#[must_use]
pub fn jint(i: i64) -> JsonValue {
    JsonValue::Int(BigInt::from(i))
}

/// `JsonValue::Int` of an unsigned value.
#[must_use]
pub fn juint(i: u64) -> JsonValue {
    JsonValue::Int(BigInt::from(i))
}

#[must_use]
pub fn jbool(b: bool) -> JsonValue {
    JsonValue::Bool(b)
}

/// A object from `(key, value)` pairs, in order.
#[must_use]
pub fn jdict(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Dict(pairs.into_iter().map(|(k, v)| (textfmt(k), v)).collect())
}

#[must_use]
pub fn get<'a>(d: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    let JsonValue::Dict(pairs) = d else { return None };
    let k = textfmt(key);
    pairs.iter().find(|(pk, _)| *pk == k).map(|(_, v)| v)
}

/// Does nothing on a non-object.
pub fn set(d: &mut JsonValue, key: &str, value: JsonValue) {
    if let JsonValue::Dict(pairs) = d {
        let k = textfmt(key);
        match pairs.iter_mut().find(|(pk, _)| *pk == k) {
            Some(slot) => slot.1 = value,
            None => pairs.push((k, value)),
        }
    }
}

pub fn remove(d: &mut JsonValue, key: &str) -> Option<JsonValue> {
    let JsonValue::Dict(pairs) = d else { return None };
    let k = textfmt(key);
    let i = pairs.iter().position(|(pk, _)| *pk == k)?;
    Some(pairs.remove(i).1)
}

#[must_use]
pub fn get_str(d: &JsonValue, key: &str) -> Option<String> {
    match get(d, key)? {
        JsonValue::Str(s) => Some(rust_str(s)),
        _ => None,
    }
}

#[must_use]
pub fn get_int(d: &JsonValue, key: &str) -> Option<i64> {
    match get(d, key)? {
        JsonValue::Int(i) => i.to_i64(),
        _ => None,
    }
}

#[must_use]
pub fn truthy(v: &JsonValue) -> bool {
    match v {
        JsonValue::Null => false,
        JsonValue::Bool(b) => *b,
        JsonValue::Int(i) => !i.is_zero(),
        JsonValue::Float(f) => *f != 0.0,
        JsonValue::Str(s) => !s.is_empty(),
        JsonValue::List(l) => !l.is_empty(),
        JsonValue::Dict(d) => !d.is_empty(),
    }
}

#[must_use]
pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// # Errors
pub fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut hi: Option<u8> = None;
    for (i, c) in text.char_indices() {
        if hi.is_none() && matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') {
            continue;
        }
        let Some(d) = c.to_digit(16).and_then(|d| u8::try_from(d).ok()).filter(|_| c.is_ascii()) else {
            return Err(format!("non-hexadecimal number found in fromhex() arg at position {i}"));
        };
        match hi.take() {
            None => hi = Some(d),
            Some(h) => out.push((h << 4) | d),
        }
    }
    if hi.is_some() {
        return Err(format!("non-hexadecimal number found in fromhex() arg at position {}", text.len()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dict_ops() {
        let mut d = jdict(vec![("a", jint(1)), ("b", jstr("x"))]);
        assert_eq!(get_int(&d, "a"), Some(1));
        assert_eq!(get_str(&d, "b").as_deref(), Some("x"));
        set(&mut d, "a", jint(2));
        set(&mut d, "c", JsonValue::Null);
        assert_eq!(get_int(&d, "a"), Some(2));
        assert!(!truthy(get(&d, "c").unwrap()));
        assert_eq!(remove(&mut d, "b"), Some(jstr("x")));
        assert!(get(&d, "b").is_none());
    }

    #[test]
    fn hex() {
        assert_eq!(to_hex(&[0, 255, 16]), "00ff10");
        assert_eq!(from_hex("00 ff10").unwrap(), vec![0, 255, 16]);
        assert!(from_hex("0").is_err());
        assert!(from_hex("zz").is_err());
        assert!(truthy(&jstr("a")) && !truthy(&jstr("")) && !truthy(&jint(0)));
    }
}


/// A `serde_json::Value` as a [`JsonValue`] (object key order is serde's: sorted).
#[must_use]
pub fn from_serde(v: &serde_json::Value) -> JsonValue {
    match v {
        serde_json::Value::Null => JsonValue::Null,
        serde_json::Value::Bool(b) => JsonValue::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                JsonValue::Int(BigInt::from(i))
            } else if let Some(u) = n.as_u64() {
                JsonValue::Int(BigInt::from(u))
            } else {
                JsonValue::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => jstr(s),
        serde_json::Value::Array(a) => JsonValue::List(a.iter().map(from_serde).collect()),
        serde_json::Value::Object(o) => JsonValue::Dict(o.iter().map(|(k, v)| (textfmt(k), from_serde(v))).collect()),
    }
}

/// A [`JsonValue`] as a `serde_json::Value` (integers outside 64 bits become floats; NaN / infinity become null).
#[must_use]
pub fn to_serde(v: &JsonValue) -> serde_json::Value {
    match v {
        JsonValue::Null => serde_json::Value::Null,
        JsonValue::Bool(b) => serde_json::Value::Bool(*b),
        JsonValue::Int(i) => i
            .to_i64()
            .map(serde_json::Value::from)
            .or_else(|| i.to_u64().map(serde_json::Value::from))
            .or_else(|| i.to_f64().and_then(serde_json::Number::from_f64).map(serde_json::Value::Number))
            .unwrap_or(serde_json::Value::Null),
        JsonValue::Float(f) => serde_json::Number::from_f64(*f).map_or(serde_json::Value::Null, serde_json::Value::Number),
        JsonValue::Str(s) => serde_json::Value::String(rust_str(s)),
        JsonValue::List(l) => serde_json::Value::Array(l.iter().map(to_serde).collect()),
        JsonValue::Dict(d) => serde_json::Value::Object(d.iter().map(|(k, v)| (rust_str(k), to_serde(v))).collect()),
    }
}
