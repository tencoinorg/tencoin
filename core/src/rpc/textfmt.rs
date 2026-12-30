// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use num_bigint::BigInt;
use num_traits::Signed;

use super::json::{with_deep_stack, JsonValue, Utext, MAX_DEPTH, MAX_STR_DIGITS};
use super::unicode_tables::NONPRINTABLE_RANGES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuoteError {
    Value(String),
    /// `RecursionError`.
    Recursion(String),
}

/// Empty containers return before they enter the recursion.
pub const REPR_MAX_DEPTH: usize = MAX_DEPTH - 1;

#[must_use]
pub fn is_printable(c: u32) -> bool {
    NONPRINTABLE_RANGES
        .binary_search_by(|&(lo, hi)| {
            if c < lo {
                std::cmp::Ordering::Greater
            } else if c > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_err()
}

#[must_use]
pub fn str_repr(s: &[u32]) -> String {
    let has_single = s.contains(&0x27);
    let has_double = s.contains(&0x22);
    let quote: u32 = if has_single && !has_double {
        0x22
    } else {
        0x27
    };
    let mut out = String::new();
    out.extend(char::from_u32(quote));
    for &c in s {
        if c == quote || c == 0x5c {
            out.push('\\');
            out.extend(char::from_u32(c));
        } else if c == 0x09 {
            out.push_str("\\t");
        } else if c == 0x0a {
            out.push_str("\\n");
        } else if c == 0x0d {
            out.push_str("\\r");
        } else if (0x20..0x7f).contains(&c) {
            out.extend(char::from_u32(c));
        } else if c <= 0x7f {
            out.push_str(&format!("\\x{c:02x}"));
        } else if is_printable(c) {
            out.extend(char::from_u32(c));
        } else if c < 0x100 {
            out.push_str(&format!("\\x{c:02x}"));
        } else if c < 0x1_0000 {
            out.push_str(&format!("\\u{c:04x}"));
        } else {
            out.push_str(&format!("\\U{c:08x}"));
        }
    }
    out.extend(char::from_u32(quote));
    out
}

#[must_use]
pub fn float_repr(f: f64) -> String {
    if f.is_nan() {
        "nan".to_owned()
    } else if f.is_infinite() {
        if f > 0.0 { "inf" } else { "-inf" }.to_owned()
    } else {
        super::spec::float_from_str(f)
    }
}

/// # Errors
pub fn int_str(i: &BigInt) -> Result<String, QuoteError> {
    let digits = i.abs().to_string();
    if digits.len() > MAX_STR_DIGITS {
        return Err(QuoteError::Value(format!(
            "Exceeds the limit ({MAX_STR_DIGITS} digits) for integer string conversion; use sys.set_int_max_str_digits() to increase the limit"
        )));
    }
    Ok(if i.is_negative() {
        format!("-{digits}")
    } else {
        digits
    })
}

fn depth_error() -> QuoteError {
    QuoteError::Recursion(
        "maximum recursion depth exceeded while getting the repr of an object".to_owned(),
    )
}

fn repr_into(v: &JsonValue, out: &mut String) -> Result<(), QuoteError> {
    match v {
        JsonValue::Null => out.push_str("None"),
        JsonValue::Bool(b) => out.push_str(if *b { "True" } else { "False" }),
        JsonValue::Int(i) => out.push_str(&int_str(i)?),
        JsonValue::Float(f) => out.push_str(&float_repr(*f)),
        JsonValue::Str(s) => out.push_str(&str_repr(s)),
        JsonValue::List(items) => {
            out.push('[');
            for (k, it) in items.iter().enumerate() {
                if k > 0 {
                    out.push_str(", ");
                }
                repr_into(it, out)?;
            }
            out.push(']');
        }
        JsonValue::Dict(pairs) => {
            out.push('{');
            for (k, (key, val)) in pairs.iter().enumerate() {
                if k > 0 {
                    out.push_str(", ");
                }
                out.push_str(&str_repr(key));
                out.push_str(": ");
                repr_into(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn nesting(v: &JsonValue) -> usize {
    let mut max = 0;
    let mut stack = vec![(v, 0_usize)];
    while let Some((x, d)) = stack.pop() {
        match x {
            JsonValue::List(l) if !l.is_empty() => {
                max = max.max(d + 1);
                stack.extend(l.iter().map(|y| (y, d + 1)));
            }
            JsonValue::Dict(p) if !p.is_empty() => {
                max = max.max(d + 1);
                stack.extend(p.iter().map(|(_, y)| (y, d + 1)));
            }
            _ => {}
        }
    }
    max
}

fn repr_with_limit(v: &JsonValue, limit: usize) -> Result<String, QuoteError> {
    let n = nesting(v);
    if n > limit {
        return Err(depth_error());
    }
    with_deep_stack(n > 200, || {
        let mut out = String::new();
        repr_into(v, &mut out)?;
        Ok(out)
    })
}

/// # Errors
pub fn quoted_value(v: &JsonValue) -> Result<String, QuoteError> {
    repr_with_limit(v, REPR_MAX_DEPTH)
}

/// # Errors
/// As [`quoted_value`].
pub fn to_text(v: &JsonValue) -> Result<Utext, QuoteError> {
    match v {
        JsonValue::Str(s) => Ok(s.clone()),
        other => Ok(repr_with_limit(other, REPR_MAX_DEPTH + 1)?
            .chars()
            .map(u32::from)
            .collect()),
    }
}

/// `bool(value)`.
#[must_use]
pub fn is_truthy(v: &JsonValue) -> bool {
    match v {
        JsonValue::Null => false,
        JsonValue::Bool(b) => *b,
        JsonValue::Int(i) => i.sign() != num_bigint::Sign::NoSign,
        JsonValue::Float(f) => *f != 0.0,
        JsonValue::Str(s) => !s.is_empty(),
        JsonValue::List(l) => !l.is_empty(),
        JsonValue::Dict(d) => !d.is_empty(),
    }
}
