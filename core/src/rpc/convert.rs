// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Those accept things a naive port would reject (Persian and Arabic digits, `1_000`, `0x1f`, surrounding Unicode white space,
//! `nan`, `Infinity`) and refuse what a naive port would take (`010` in base 0, more than 4 300 decimal digits).

use num_bigint::BigInt;

use super::json::{loads, JsonErrorKind, JsonValue};
use super::spec::{get_spec, PType};
use super::unicode_tables::{DECIMAL_ZEROS, ISDIGIT_RANGES};
use crate::consensus::address::is_text_space;

/// A typed command-line value.
#[derive(Debug, Clone, PartialEq)]
pub enum Typed {
    Str(String),
    Int(BigInt),
    Float(f64),
    Bool(bool),
    /// `strlist` given as one bare word: a list of that one string.
    StrList(String),
    Json(JsonValue),
}

impl Typed {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        match self {
            Typed::Str(s) => JsonValue::Str(s.chars().map(u32::from).collect()),
            Typed::Int(i) => JsonValue::Int(i.clone()),
            Typed::Float(f) => JsonValue::Float(*f),
            Typed::Bool(b) => JsonValue::Bool(*b),
            Typed::StrList(s) => {
                JsonValue::List(vec![JsonValue::Str(s.chars().map(u32::from).collect())])
            }
            Typed::Json(v) => v.clone(),
        }
    }
}

/// A conversion that did not produce a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conv {
    Error(String),
    Raised(String),
}

fn json_word(word: &str) -> Result<JsonValue, Conv> {
    loads(word).map_err(|e| match e.kind {
        JsonErrorKind::Recursion => Conv::Raised(format!("RecursionError: {}", e.message)),
        JsonErrorKind::Decode | JsonErrorKind::Value => Conv::Error(e.message),
    })
}

fn json_or_word(word: &str) -> Result<Typed, Conv> {
    match json_word(word) {
        Ok(v) => Ok(Typed::Json(v)),
        Err(Conv::Error(_)) => Ok(Typed::Str(word.to_string())),
        Err(other) => Err(other),
    }
}

fn decimal_value(c: char) -> Option<u8> {
    let cp = u32::from(c);
    let idx = DECIMAL_ZEROS.partition_point(|z| *z <= cp);
    let zero = *DECIMAL_ZEROS.get(idx.checked_sub(1)?)?;
    let d = cp - zero;
    if d < 10 {
        u8::try_from(d).ok()
    } else {
        None
    }
}

pub(crate) fn is_digit_char(c: char) -> bool {
    let cp = u32::from(c);
    let idx = ISDIGIT_RANGES.partition_point(|r| r.0 <= cp);
    idx.checked_sub(1)
        .and_then(|i| ISDIGIT_RANGES.get(i))
        .is_some_and(|r| cp <= r.1)
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_digit_char)
}

fn to_ascii_numeric(word: &str) -> String {
    word.chars()
        .map(|c| {
            if c.is_ascii() {
                c
            } else if is_text_space(c) {
                ' '
            } else if let Some(d) = decimal_value(c) {
                char::from(b'0' + d)
            } else {
                '?'
            }
        })
        .collect()
}

fn strip_ascii_spaces(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r'))
}

/// Digits of a number with single underscores between digits (`1_000`); `None` when the shape is wrong. `allow_lead`
/// lets one underscore stand right after a base prefix (`0x_ff`).
fn digits_without_underscores(
    s: &str,
    is_digit: fn(char) -> bool,
    allow_lead: bool,
) -> Option<String> {
    let mut out = String::new();
    let mut prev_underscore = false;
    for (i, c) in s.chars().enumerate() {
        if c == '_' {
            if prev_underscore || (i == 0 && !allow_lead) {
                return None;
            }
            prev_underscore = true;
        } else if is_digit(c) {
            out.push(c);
            prev_underscore = false;
        } else {
            return None;
        }
    }
    if prev_underscore || out.is_empty() {
        return None;
    }
    Some(out)
}

fn is_dec(c: char) -> bool {
    c.is_ascii_digit()
}
fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}
fn is_oct(c: char) -> bool {
    matches!(c, '0'..='7')
}
fn is_bin(c: char) -> bool {
    matches!(c, '0' | '1')
}

const MAX_STR_DIGITS: usize = 4300;

pub(crate) fn parse_int_value(word: &str, base0: bool) -> Option<BigInt> {
    to_int_res(word, base0).ok()
}

pub(crate) fn to_int_res(word: &str, base0: bool) -> Result<BigInt, Option<usize>> {
    let t = to_ascii_numeric(word);
    let t = strip_ascii_spaces(&t);
    let (neg, body) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let lower = body.to_ascii_lowercase();
    let (radix, digits_src): (u32, &str) = if base0 {
        match lower.get(..2) {
            Some("0x") => (16, body.get(2..).ok_or(None)?),
            Some("0o") => (8, body.get(2..).ok_or(None)?),
            Some("0b") => (2, body.get(2..).ok_or(None)?),
            _ => (10, body),
        }
    } else {
        (10, body)
    };
    let (pred, lead): (fn(char) -> bool, bool) = match radix {
        16 => (is_hex, true),
        8 => (is_oct, true),
        2 => (is_bin, true),
        _ => (is_dec, false),
    };
    let digits = digits_without_underscores(digits_src, pred, lead).ok_or(None)?;
    if radix == 10 && digits.len() > MAX_STR_DIGITS {
        return Err(Some(digits.len()));
    }
    let v = BigInt::parse_bytes(digits.as_bytes(), radix).ok_or(None)?;
    Ok(if neg { -v } else { v })
}

fn to_int(word: &str) -> Option<BigInt> {
    parse_int_value(word, true)
}

pub(crate) fn to_float(word: &str) -> Option<f64> {
    let t = to_ascii_numeric(word);
    let t = strip_ascii_spaces(&t);
    // underscores only between two digits
    let chars: Vec<char> = t.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if *c == '_' {
            let before = i
                .checked_sub(1)
                .and_then(|j| chars.get(j))
                .is_some_and(|x| x.is_ascii_digit());
            let after = chars.get(i + 1).is_some_and(|x| x.is_ascii_digit());
            if !(before && after) {
                return None;
            }
        }
    }
    let clean: String = t.chars().filter(|c| *c != '_').collect();
    clean.parse::<f64>().ok()
}

fn strip_lower(word: &str) -> String {
    word.trim_matches(is_text_space).to_lowercase()
}

/// # Errors
pub fn convert_value(ptype: PType, word: &str) -> Result<Typed, Conv> {
    match ptype {
        PType::Str => Ok(Typed::Str(word.to_string())),
        PType::Int => to_int(word)
            .map(Typed::Int)
            .ok_or_else(|| Conv::Error(format!("expected an integer, got '{word}'"))),
        PType::Float => to_float(word)
            .map(Typed::Float)
            .ok_or_else(|| Conv::Error(format!("expected a number, got '{word}'"))),
        PType::Bool => {
            let low = strip_lower(word);
            if matches!(low.as_str(), "true" | "1" | "yes" | "on") {
                Ok(Typed::Bool(true))
            } else if matches!(low.as_str(), "false" | "0" | "no" | "off") {
                Ok(Typed::Bool(false))
            } else {
                Err(Conv::Error(format!("expected true or false, got '{word}'")))
            }
        }
        PType::Verbosity => {
            let low = strip_lower(word);
            if matches!(low.as_str(), "true" | "yes" | "on") {
                Ok(Typed::Bool(true))
            } else if matches!(low.as_str(), "false" | "no" | "off") {
                Ok(Typed::Bool(false))
            } else {
                to_int(word).map(Typed::Int).ok_or_else(|| {
                    Conv::Error(format!(
                        "expected a level 0-3, or true / false, got '{word}'"
                    ))
                })
            }
        }
        PType::StrList => {
            if word.trim_start_matches(is_text_space).starts_with('[') {
                match json_word(word)? {
                    v @ JsonValue::List(_) => Ok(Typed::Json(v)),
                    _ => Err(Conv::Error("expected a JSON array".to_string())),
                }
            } else {
                Ok(Typed::StrList(word.to_string()))
            }
        }
        PType::Json => json_word(word).map(Typed::Json),
    }
}

fn looks_like_height(word: &str) -> bool {
    all_digits(word) && word.chars().count() < 64
}

fn height_int(word: &str) -> Result<Typed, Conv> {
    parse_int_value(word, false)
        .map(Typed::Int)
        .ok_or_else(|| Conv::Error(format!("invalid integer: '{word}'")))
}

/// # Errors
/// See [`convert_value`]; the texts.
pub fn convert_arg(method: &str, index: usize, word: &str) -> Result<Typed, Conv> {
    let Some(spec) = get_spec(method) else {
        return json_or_word(word);
    };
    let Some(param) = spec.params.get(index) else {
        return Err(Conv::Error(format!(
            "too many arguments for '{}' (max {})",
            spec.name,
            spec.params.len()
        )));
    };
    if index == 0 && spec.hash_or_height && looks_like_height(word) {
        return height_int(word);
    }
    convert_value(param.ptype, word).map_err(|e| match e {
        Conv::Error(m) => Conv::Error(format!("argument {} ({}): {m}", index + 1, param.name)),
        other => other,
    })
}

/// # Errors
/// See [`convert_arg`].
pub fn convert_positional(method: &str, words: &[String]) -> Result<Vec<Typed>, Conv> {
    let Some(spec) = get_spec(method) else {
        return words.iter().map(|w| json_or_word(w)).collect();
    };
    if words.len() > spec.params.len() {
        return Err(Conv::Error(format!(
            "too many arguments for '{}' (max {})",
            spec.name,
            spec.params.len()
        )));
    }
    let mut out = Vec::with_capacity(words.len());
    for (idx, word) in words.iter().enumerate() {
        out.push(convert_arg(method, idx, word)?);
    }
    Ok(out)
}

/// # Errors
/// `<key>: <reason>` for a word of the wrong type, or [`Conv::Raised`].
pub fn convert_named(
    method: &str,
    pairs: &[(String, String)],
) -> Result<Vec<(String, Typed)>, Conv> {
    let mut words: Vec<(&str, &str)> = Vec::with_capacity(pairs.len());
    for (key, word) in pairs {
        match words.iter_mut().find(|(k, _)| *k == key.as_str()) {
            Some(slot) => slot.1 = word,
            None => words.push((key, word)),
        }
    }
    let spec = get_spec(method);
    let mut out: Vec<(String, Typed)> = Vec::with_capacity(words.len());
    for (key, word) in words {
        let ptype = spec.and_then(|m| m.params.iter().find(|p| p.name == key).map(|p| p.ptype));
        let v = match ptype {
            Some(pt) => convert_value(pt, word).map_err(|e| match e {
                Conv::Error(m) => Conv::Error(format!("{key}: {m}")),
                other => other,
            })?,
            None => json_or_word(word)?,
        };
        out.push((key.to_string(), v));
    }
    Ok(out)
}
