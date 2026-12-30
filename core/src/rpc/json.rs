// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::collections::BTreeMap;

use num_bigint::BigInt;
use num_traits::{Signed, Zero};

pub type Utext = Vec<u32>;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(BigInt),
    Float(f64),
    Str(Utext),
    List(Vec<JsonValue>),
    Dict(Vec<(Utext, JsonValue)>),
}

impl JsonValue {
    /// Takes the pairs of a object (the value becomes `Null`), `None` for any other value.
    pub fn take_dict(&mut self) -> Option<Vec<(Utext, JsonValue)>> {
        if matches!(self, JsonValue::Dict(_)) {
            match std::mem::replace(self, JsonValue::Null) {
                JsonValue::Dict(d) => Some(d),
                _ => None,
            }
        } else {
            None
        }
    }

    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            JsonValue::Null => "null",
            JsonValue::Bool(_) => "boolean",
            JsonValue::Int(_) => "integer",
            JsonValue::Float(_) => "number",
            JsonValue::Str(_) => "string",
            JsonValue::List(_) => "array",
            JsonValue::Dict(_) => "object",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonErrorKind {
    Decode,
    Value,
    /// `RecursionError`.
    Recursion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub kind: JsonErrorKind,
    pub message: String,
}

impl JsonError {
    #[must_use]
    pub fn is_value_error(&self) -> bool {
        matches!(self.kind, JsonErrorKind::Decode | JsonErrorKind::Value)
    }

    #[must_use]
    pub fn class_name(&self) -> &'static str {
        match self.kind {
            JsonErrorKind::Decode => "JSONDecodeError",
            JsonErrorKind::Value => "ValueError",
            JsonErrorKind::Recursion => "RecursionError",
        }
    }
}

/// The caller's own depth is not reproducible.
pub const MAX_DEPTH: usize = if cfg!(windows) { 2_998 } else { 9_998 };
/// Digits of an integer above which `int` <-> `str` conversion fails (`sys.int_info.default_max_str_digits`).
pub const MAX_STR_DIGITS: usize = 4_300;

fn decode_error(msg: &str, doc: &[char], pos: usize) -> JsonError {
    let upto = doc.get(..pos).unwrap_or(doc);
    let lineno = upto.iter().filter(|c| **c == '\n').count() + 1;
    let colno = match upto.iter().rposition(|c| *c == '\n') {
        Some(i) => pos - i,
        None => pos + 1,
    };
    JsonError {
        kind: JsonErrorKind::Decode,
        message: format!("{msg}: line {lineno} column {colno} (char {pos})"),
    }
}

/// Why a scan stopped.
enum Stop {
    /// `StopIteration(idx)` of the scanner: "Expecting value" at `idx`.
    Value(usize),
    Err(JsonError),
}

impl From<JsonError> for Stop {
    fn from(e: JsonError) -> Self {
        Stop::Err(e)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadOptions {
    /// A number with a fraction or an exponent is returned as its source text (a [`JsonValue::Str`]).
    pub float_as_text: bool,
    pub reject_constants: bool,
    /// A repeated key keeps all its pairs, in order (instead of the last value in the first position).
    pub keep_duplicates: bool,
}

struct Scanner<'a> {
    s: &'a [char],
    depth: usize,
    opts: LoadOptions,
}

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn hex_digit(c: char) -> Option<u32> {
    c.to_digit(16).filter(|_| c.is_ascii())
}

impl Scanner<'_> {
    fn at(&self, i: usize) -> Option<char> {
        self.s.get(i).copied()
    }

    fn skip_ws(&self, mut i: usize) -> usize {
        while self.at(i).is_some_and(is_ws) {
            i += 1;
        }
        i
    }

    fn err(&self, msg: &str, pos: usize) -> Stop {
        Stop::Err(decode_error(msg, self.s, pos))
    }

    /// `scanstring_unicode` (strict): the string starting after the opening quote at `end`.
    fn string(&self, mut end: usize) -> Result<(Utext, usize), Stop> {
        let len = self.s.len();
        let begin = end - 1;
        let mut out: Utext = Vec::new();
        loop {
            let mut next = end;
            let mut c = '\0';
            while next < len {
                let d = self.s[next];
                c = d;
                if d == '"' || d == '\\' {
                    break;
                }
                if u32::from(d) <= 0x1f {
                    return Err(self.err("Invalid control character at", next));
                }
                next += 1;
            }
            if !(next < len && (c == '"' || c == '\\')) {
                return Err(self.err("Unterminated string starting at", begin));
            }
            out.extend(self.s[end..next].iter().map(|x| u32::from(*x)));
            next += 1;
            if c == '"' {
                return Ok((out, next));
            }
            if next == len {
                return Err(self.err("Unterminated string starting at", begin));
            }
            let e = self.s[next];
            if e == 'u' {
                next += 1;
                end = next + 4;
                if end >= len {
                    return Err(self.err("Invalid \\uXXXX escape", next - 1));
                }
                let mut cp: u32 = 0;
                for k in next..end {
                    match hex_digit(self.s[k]) {
                        Some(d) => cp = (cp << 4) | d,
                        None => return Err(self.err("Invalid \\uXXXX escape", end - 5)),
                    }
                }
                next = end;
                if (0xD800..=0xDBFF).contains(&cp)
                    && end + 6 < len
                    && self.s[next] == '\\'
                    && self.s[next + 1] == 'u'
                {
                    let end2 = end + 6;
                    let mut c2: u32 = 0;
                    for k in (next + 2)..end2 {
                        match hex_digit(self.s[k]) {
                            Some(d) => c2 = (c2 << 4) | d,
                            None => return Err(self.err("Invalid \\uXXXX escape", end2 - 5)),
                        }
                    }
                    if (0xDC00..=0xDFFF).contains(&c2) {
                        cp = 0x1_0000 + (((cp - 0xD800) << 10) | (c2 - 0xDC00));
                        end = end2;
                    }
                }
                out.push(cp);
            } else {
                end = next + 1;
                let ch = match e {
                    '"' => 0x22,
                    '\\' => 0x5c,
                    '/' => 0x2f,
                    'b' => 0x08,
                    'f' => 0x0c,
                    'n' => 0x0a,
                    'r' => 0x0d,
                    't' => 0x09,
                    _ => return Err(self.err("Invalid \\escape", end - 2)),
                };
                out.push(ch);
            }
        }
    }

    fn number(&self, start: usize) -> Result<(JsonValue, usize), Stop> {
        let len = self.s.len();
        let end_idx = len - 1;
        let digit = |i: usize| self.at(i).is_some_and(|c| c.is_ascii_digit());
        let mut idx = start;
        if self.at(idx) == Some('-') {
            idx += 1;
            if idx > end_idx {
                return Err(Stop::Value(start));
            }
        }
        match self.at(idx) {
            Some(c) if ('1'..='9').contains(&c) => {
                idx += 1;
                while idx <= end_idx && digit(idx) {
                    idx += 1;
                }
            }
            Some('0') => idx += 1,
            _ => return Err(Stop::Value(start)),
        }
        let mut is_float = false;
        if idx < end_idx && self.at(idx) == Some('.') && digit(idx + 1) {
            is_float = true;
            idx += 2;
            while idx <= end_idx && digit(idx) {
                idx += 1;
            }
        }
        if idx < end_idx && matches!(self.at(idx), Some('e' | 'E')) {
            let e_start = idx;
            idx += 1;
            if idx < end_idx && matches!(self.at(idx), Some('-' | '+')) {
                idx += 1;
            }
            while idx <= end_idx && digit(idx) {
                idx += 1;
            }
            if digit(idx - 1) {
                is_float = true;
            } else {
                idx = e_start;
            }
        }
        let text: String = self.s[start..idx].iter().collect();
        if is_float {
            if self.opts.float_as_text {
                return Ok((JsonValue::Str(text.chars().map(u32::from).collect()), idx));
            }
            let f = text.parse::<f64>().unwrap_or(f64::NAN);
            return Ok((JsonValue::Float(f), idx));
        }
        let digits = text.trim_start_matches('-').len();
        if digits > MAX_STR_DIGITS {
            return Err(Stop::Err(JsonError {
                kind: JsonErrorKind::Value,
                message: format!(
                    "Exceeds the limit ({MAX_STR_DIGITS} digits) for integer string conversion: value has {digits} digits; use sys.set_int_max_str_digits() to increase the limit"
                ),
            }));
        }
        let v: BigInt = text.parse().unwrap_or_default();
        Ok((JsonValue::Int(v), idx))
    }

    fn enter(&mut self, what: &str) -> Result<(), Stop> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Stop::Err(JsonError {
                kind: JsonErrorKind::Recursion,
                message: format!(
                    "maximum recursion depth exceeded while decoding a JSON {what} from a unicode string"
                ),
            }));
        }
        Ok(())
    }

    fn literal(&self, idx: usize, word: &str) -> bool {
        word.chars()
            .enumerate()
            .all(|(k, w)| self.at(idx + k) == Some(w))
    }

    /// `scan_once_unicode`.
    fn value(&mut self, idx: usize) -> Result<(JsonValue, usize), Stop> {
        let len = self.s.len();
        let Some(c) = self.at(idx) else {
            return Err(Stop::Value(idx));
        };
        match c {
            '"' => {
                let (s, n) = self.string(idx + 1)?;
                return Ok((JsonValue::Str(s), n));
            }
            '{' => {
                self.enter("object")?;
                let r = self.object(idx + 1);
                self.depth -= 1;
                return r;
            }
            '[' => {
                self.enter("array")?;
                let r = self.array(idx + 1);
                self.depth -= 1;
                return r;
            }
            'n' if idx + 3 < len && self.literal(idx, "null") => {
                return Ok((JsonValue::Null, idx + 4));
            }
            't' if idx + 3 < len && self.literal(idx, "true") => {
                return Ok((JsonValue::Bool(true), idx + 4));
            }
            'f' if idx + 4 < len && self.literal(idx, "false") => {
                return Ok((JsonValue::Bool(false), idx + 5));
            }
            'N' if idx + 2 < len && self.literal(idx, "NaN") => {
                if self.opts.reject_constants {
                    return Err(Stop::Err(JsonError { kind: JsonErrorKind::Value, message: "NaN is not valid JSON".to_owned() }));
                }
                return Ok((JsonValue::Float(f64::NAN), idx + 3));
            }
            'I' if idx + 7 < len && self.literal(idx, "Infinity") => {
                if self.opts.reject_constants {
                    return Err(Stop::Err(JsonError { kind: JsonErrorKind::Value, message: "Infinity is not valid JSON".to_owned() }));
                }
                return Ok((JsonValue::Float(f64::INFINITY), idx + 8));
            }
            '-' if idx + 8 < len && self.literal(idx, "-Infinity") => {
                if self.opts.reject_constants {
                    return Err(Stop::Err(JsonError { kind: JsonErrorKind::Value, message: "-Infinity is not valid JSON".to_owned() }));
                }
                return Ok((JsonValue::Float(f64::NEG_INFINITY), idx + 9));
            }
            _ => {}
        }
        self.number(idx)
    }

    fn array(&mut self, start: usize) -> Result<(JsonValue, usize), Stop> {
        let len = self.s.len();
        let end_idx = len.wrapping_sub(1);
        let mut idx = self.skip_ws(start);
        let mut values = Vec::new();
        if idx > end_idx || self.s[idx] != ']' {
            loop {
                let (v, next) = self.value(idx)?;
                values.push(v);
                idx = self.skip_ws(next);
                if idx <= end_idx && self.s[idx] == ']' {
                    break;
                }
                if idx > end_idx || self.s[idx] != ',' {
                    return Err(self.err("Expecting ',' delimiter", idx));
                }
                let comma = idx;
                idx = self.skip_ws(idx + 1);
                if idx <= end_idx && self.s[idx] == ']' {
                    return Err(self.err("Illegal trailing comma before end of array", comma));
                }
            }
        }
        Ok((JsonValue::List(values), idx + 1))
    }

    fn object(&mut self, start: usize) -> Result<(JsonValue, usize), Stop> {
        let len = self.s.len();
        let end_idx = len.wrapping_sub(1);
        let mut idx = self.skip_ws(start);
        let mut pairs: Vec<(Utext, JsonValue)> = Vec::new();
        let mut index: BTreeMap<Utext, usize> = BTreeMap::new();
        if idx > end_idx || self.s[idx] != '}' {
            loop {
                if idx > end_idx || self.s[idx] != '"' {
                    return Err(self.err("Expecting property name enclosed in double quotes", idx));
                }
                let (key, next) = self.string(idx + 1)?;
                idx = self.skip_ws(next);
                if idx > end_idx || self.s[idx] != ':' {
                    return Err(self.err("Expecting ':' delimiter", idx));
                }
                idx = self.skip_ws(idx + 1);
                let (v, next) = self.value(idx)?;
                // object assignment: a repeated key keeps its first position and takes the last value
                match index.get(&key) {
                    Some(&p) if !self.opts.keep_duplicates => pairs[p].1 = v,
                    Some(_) => pairs.push((key, v)),
                    None => {
                        index.insert(key.clone(), pairs.len());
                        pairs.push((key, v));
                    }
                }
                idx = self.skip_ws(next);
                if idx <= end_idx && self.s[idx] == '}' {
                    break;
                }
                if idx > end_idx || self.s[idx] != ',' {
                    return Err(self.err("Expecting ',' delimiter", idx));
                }
                let comma = idx;
                idx = self.skip_ws(idx + 1);
                if idx <= end_idx && self.s[idx] == '}' {
                    return Err(self.err("Illegal trailing comma before end of object", comma));
                }
            }
        }
        Ok((JsonValue::Dict(pairs), idx + 1))
    }
}

fn loads_chars(chars: &[char], opts: LoadOptions) -> Result<JsonValue, JsonError> {
    if chars.first() == Some(&'\u{feff}') {
        return Err(decode_error(
            "Unexpected UTF-8 BOM (decode using utf-8-sig)",
            chars,
            0,
        ));
    }
    let mut sc = Scanner { s: chars, depth: 0, opts };
    let start = sc.skip_ws(0);
    let (v, end) = match sc.value(start) {
        Ok(x) => x,
        Err(Stop::Value(p)) => return Err(decode_error("Expecting value", chars, p)),
        Err(Stop::Err(e)) => return Err(e),
    };
    let end = sc.skip_ws(end);
    if end != chars.len() {
        return Err(decode_error("Extra data", chars, end));
    }
    Ok(v)
}

/// Runs `f` on a thread with a stack large enough for [`MAX_DEPTH`] levels when the input could nest deeper than a few hundred levels.
pub(crate) fn with_deep_stack<T: Send>(deep: bool, f: impl FnOnce() -> T + Send) -> T {
    if !deep {
        return f();
    }
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(512 * 1024 * 1024)
            .spawn_scoped(s, f)
            .map_or_else(|_| panic!("cannot start the parser thread"), |h| h.join())
            .unwrap_or_else(|_| panic!("parser thread panicked"))
    })
}

/// # Errors
pub fn loads(text: &str) -> Result<JsonValue, JsonError> {
    let chars: Vec<char> = text.chars().collect();
    let brackets = chars.iter().filter(|c| matches!(c, '[' | '{')).count();
    with_deep_stack(brackets > 200, || loads_chars(&chars, LoadOptions::default()))
}

/// # Errors
pub fn loads_with(text: &str, opts: LoadOptions) -> Result<JsonValue, JsonError> {
    let chars: Vec<char> = text.chars().collect();
    let brackets = chars.iter().filter(|c| matches!(c, '[' | '{')).count();
    with_deep_stack(brackets > 200, || loads_chars(&chars, opts))
}

// ---------------------------------------------------------------------------------------------------------------- dumps

#[must_use]
pub fn quote_ascii(s: &[u32]) -> String {
    let mut out = String::from("\"");
    for &c in s {
        match c {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            0x20..=0x7e => out.extend(char::from_u32(c)),
            0x1_0000.. => {
                let v = c - 0x1_0000;
                out.push_str(&format!(
                    "\\u{:04x}\\u{:04x}",
                    0xd800 + (v >> 10),
                    0xdc00 + (v & 0x3ff)
                ));
            }
            _ => out.push_str(&format!("\\u{c:04x}")),
        }
    }
    out.push('"');
    out
}

#[must_use]
pub fn quote_raw(s: &[u32]) -> String {
    let mut out = String::from("\"");
    for &c in s {
        match c {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            0x00..=0x1f => out.push_str(&format!("\\u{c:04x}")),
            _ => match char::from_u32(c) {
                Some(ch) => out.push(ch),
                None => out.push_str(&format!("\\u{c:04x}")),
            },
        }
    }
    out.push('"');
    out
}

fn quote(s: &[u32], ascii: bool) -> String {
    if ascii {
        quote_ascii(s)
    } else {
        quote_raw(s)
    }
}

#[must_use]
pub fn float_json(f: f64) -> String {
    if f.is_nan() {
        "NaN".to_owned()
    } else if f.is_infinite() {
        if f > 0.0 { "Infinity" } else { "-Infinity" }.to_owned()
    } else {
        super::spec::float_from_str(f)
    }
}

fn int_json(i: &BigInt) -> Result<String, JsonError> {
    let s = i.abs().to_string();
    if s.len() > MAX_STR_DIGITS {
        return Err(JsonError {
            kind: JsonErrorKind::Value,
            message: format!(
                "Exceeds the limit ({MAX_STR_DIGITS} digits) for integer string conversion; use sys.set_int_max_str_digits() to increase the limit"
            ),
        });
    }
    Ok(if i.is_negative() && !i.is_zero() {
        format!("-{s}")
    } else {
        s
    })
}

/// The C encoder's recursion budget: the container at nesting `level` (0 = outermost) is the `level + 1`-th.
fn too_deep(level: usize) -> Result<(), JsonError> {
    if level >= MAX_DEPTH {
        return Err(JsonError {
            kind: JsonErrorKind::Recursion,
            message: "maximum recursion depth exceeded while encoding a JSON object".to_owned(),
        });
    }
    Ok(())
}

fn dump(
    v: &JsonValue,
    indent: Option<usize>,
    ascii: bool,
    level: usize,
    out: &mut String,
) -> Result<(), JsonError> {
    match v {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Int(i) => out.push_str(&int_json(i)?),
        JsonValue::Float(f) => out.push_str(&float_json(*f)),
        JsonValue::Str(s) => out.push_str(&quote(s, ascii)),
        JsonValue::List(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            too_deep(level)?;
            out.push('[');
            let pad = |lvl: usize| match indent {
                Some(n) => format!("\n{}", " ".repeat(n * lvl)),
                None => String::new(),
            };
            let sep = if indent.is_some() { "," } else { ", " };
            out.push_str(&pad(level + 1));
            for (k, it) in items.iter().enumerate() {
                if k > 0 {
                    out.push_str(sep);
                    out.push_str(&pad(level + 1));
                }
                dump(it, indent, ascii, level + 1, out)?;
            }
            out.push_str(&pad(level));
            out.push(']');
        }
        JsonValue::Dict(pairs) => {
            if pairs.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            too_deep(level)?;
            out.push('{');
            let pad = |lvl: usize| match indent {
                Some(n) => format!("\n{}", " ".repeat(n * lvl)),
                None => String::new(),
            };
            let sep = if indent.is_some() { "," } else { ", " };
            out.push_str(&pad(level + 1));
            for (k, (key, val)) in pairs.iter().enumerate() {
                if k > 0 {
                    out.push_str(sep);
                    out.push_str(&pad(level + 1));
                }
                out.push_str(&quote(key, ascii));
                out.push_str(": ");
                dump(val, indent, ascii, level + 1, out)?;
            }
            out.push_str(&pad(level));
            out.push('}');
        }
    }
    Ok(())
}

/// # Errors
pub fn dumps_with(
    v: &JsonValue,
    indent: Option<usize>,
    ascii: bool,
) -> Result<String, JsonError> {
    fn depth_of(v: &JsonValue) -> usize {
        let mut max = 0;
        let mut stack = vec![(v, 1_usize)];
        while let Some((x, d)) = stack.pop() {
            max = max.max(d);
            match x {
                JsonValue::List(l) => stack.extend(l.iter().map(|y| (y, d + 1))),
                JsonValue::Dict(p) => stack.extend(p.iter().map(|(_, y)| (y, d + 1))),
                _ => {}
            }
        }
        max
    }
    let deep = depth_of(v);
    with_deep_stack(deep > 200, || {
        let mut out = String::new();
        dump(v, indent, ascii, 0, &mut out)?;
        Ok(out)
    })
}

/// # Errors
/// As [`dumps_with`].
pub fn dumps(v: &JsonValue, indent: Option<usize>) -> Result<String, JsonError> {
    dumps_with(v, indent, true)
}
