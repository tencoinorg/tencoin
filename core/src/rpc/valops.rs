// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
use super::build::cps;
use super::convert::to_int_res;
use super::dispatch::RpcFailure;
use super::json::JsonValue;
use super::textfmt::{quoted_value, str_repr, QuoteError};
use num_bigint::BigInt;
use num_traits::{FromPrimitive, Signed};

fn lossy(s: &[u32]) -> String {
    s.iter()
        .map(|&c| char::from_u32(c).unwrap_or('\u{fffd}'))
        .collect()
}

fn repr_of(v: &JsonValue) -> Result<String, RpcFailure> {
    quoted_value(v).map_err(|e| match e {
        QuoteError::Value(m) => RpcFailure::value(&m),
        QuoteError::Recursion(m) => RpcFailure::other("RecursionError", &m),
    })
}

fn int_error_message(text: &[u32], base: u32, digits: Option<usize>) -> String {
    match digits {
        Some(n) => format!(
            "Exceeds the limit (4300 digits) for integer string conversion: value has {n} digits; use sys.set_int_max_str_digits() to increase the limit"
        ),
        None => {
            let repr: String = str_repr(text).chars().take(200).collect();
            format!("invalid base {base} integer: {repr}")
        }
    }
}

/// # Errors
pub fn int_of(value: &JsonValue) -> Result<BigInt, RpcFailure> {
    match value {
        JsonValue::Bool(b) => Ok(BigInt::from(u8::from(*b))),
        JsonValue::Int(i) => Ok(i.clone()),
        JsonValue::Float(f) => {
            if f.is_nan() {
                Err(RpcFailure::value("cannot convert float NaN to integer"))
            } else if f.is_infinite() {
                Err(RpcFailure::other(
                    "OverflowError",
                    "cannot convert float infinity to integer",
                ))
            } else {
                Ok(BigInt::from_f64(f.trunc()).unwrap_or_default())
            }
        }
        JsonValue::Str(s) => to_int_res(&lossy(s), false)
            .map_err(|d| RpcFailure::Value(cps(&int_error_message(s, 10, d)))),
        other => Err(RpcFailure::other(
            "TypeError",
            &format!(
                "expected a number or a string, got '{}'",
                other.type_name()
            ),
        )),
    }
}

/// `true` / `false` (and "true" / "false") are 1 / 0.
///
/// # Errors
pub fn parse_verbosity(value: &JsonValue, default: i64, maximum: i64) -> Result<i64, RpcFailure> {
    parse_verbosity_what(value, default, maximum, "verbosity")
}

/// # Errors
/// As [`parse_verbosity`].
pub fn parse_verbosity_what(
    value: &JsonValue,
    default: i64,
    maximum: i64,
    what: &str,
) -> Result<i64, RpcFailure> {
    let generic = |v: &JsonValue| -> Result<RpcFailure, RpcFailure> {
        Ok(RpcFailure::Value(cps(&format!(
            "{what} must be a number from 0 to {maximum} (or true / false), got {}",
            repr_of(v)?
        ))))
    };
    let number: BigInt = match value {
        JsonValue::Null => return Ok(default),
        JsonValue::Str(s) if s.is_empty() => return Ok(default),
        JsonValue::Bool(b) => return Ok(i64::from(*b)),
        JsonValue::Str(s) => {
            let low = lossy(s)
                .trim_matches(crate::consensus::address::is_text_space)
                .to_lowercase();
            if matches!(low.as_str(), "true" | "yes" | "on") {
                return Ok(1);
            }
            if matches!(low.as_str(), "false" | "no" | "off") {
                return Ok(0);
            }
            match to_int_res(&low, true) {
                Ok(i) => i,
                Err(_) => return Err(generic(value)?),
            }
        }
        JsonValue::Float(f) => {
            let as_int = int_of(value)?;
            if f.fract() == 0.0 {
                as_int
            } else {
                return Err(generic(value)?);
            }
        }
        JsonValue::Int(i) => i.clone(),
        other => return Err(generic(other)?),
    };
    if number.is_negative() || number > BigInt::from(maximum) {
        return Err(RpcFailure::Value(cps(&format!(
            "{what} must be between 0 and {maximum}, got {number}"
        ))));
    }
    Ok(i64::try_from(&number).unwrap_or(0))
}
