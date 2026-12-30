// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! PURE: no wallet, no chain, no database. The text of a file becomes a [`TxFilePlan`], or the FIRST problem is returned as a
//! [`TxFileError`] (`locator: message`). The format follows the file extension, never a guess.

use super::hashlock::secret_to_preimage;
use super::textutil::strip;
use super::secret_engine::check_secret;
use super::send::Rate;
use crate::consensus::address::{is_text_space, validate_address, Network, Validation};
use crate::consensus::params::{DUST_LIMIT, MAX_LOCK_TIME};
use crate::rpc::json::{dumps, loads_with, JsonErrorKind, JsonValue, LoadOptions, Utext};
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};
use std::path::{Component, Path, PathBuf};

pub const NETWORK: &str = "main";
pub const SUPPORTED_VERSION: i64 = 1;
pub const MAX_DESCRIPTION_BYTES: usize = 256;
pub const MAX_TX_FILE_BYTES: usize = 32 << 20;
pub const MAX_FILE_OUTPUTS: usize = 500;
pub const GENERATE_NEW: &str = "<generate_new>";

/// The output types and the fields each requires (TXT names, in the order they are reported).
pub const OUTPUT_TYPES: [(&str, &[&str]); 6] = [
    ("payment", &["to", "amount_tenos"]),
    ("timelock", &["to", "amount_tenos", "time_mode", "lock_time"]),
    ("hashlock", &["to", "amount_tenos"]),
    ("conditional", &["to", "amount_tenos", "time_mode", "lock_time"]),
    ("hashlock_expiry", &["to", "refund_address", "amount_tenos", "time_mode", "expiry_time"]),
    ("timelock_hashlock_expiry", &["to", "refund_address", "amount_tenos", "time_mode", "lock_time", "expiry_time"]),
];
/// The outputs that carry a hash lock.
pub const SECRET_TYPES: [&str; 4] = ["hashlock", "conditional", "hashlock_expiry", "timelock_hashlock_expiry"];
const SECRET_FIELDS: [&str; 2] = ["secret_hash", "secret"];
const TXT_HEADERS: [&str; 6] = ["version", "network", "from", "fee", "change", "secrets_save"];
const JSON_KEYS: [&str; 7] = ["version", "network", "funding", "fee", "change", "secrets_save", "outputs"];

const MSG_SECRET_BOTH: &str = "give only one of secret_hash, secret (or secret=<generate_new>) for an output, never two of them";
const MSG_SECRET_NONE: &str = "needs exactly one of secret_hash, secret or secret=<generate_new>";

/// `TxFileError`: `message` is the reason, `locator` says where; `Display` is `locator: message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxFileError {
    pub message: String,
    pub locator: String,
}

impl TxFileError {
    fn new(message: impl Into<String>, locator: impl Into<String>) -> Self {
        Self { message: message.into(), locator: locator.into() }
    }

    #[must_use]
    pub fn text(&self) -> String {
        if self.locator.is_empty() {
            self.message.clone()
        } else {
            format!("{}: {}", self.locator, self.message)
        }
    }
}

impl core::fmt::Display for TxFileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.text())
    }
}

/// `with_field`: the reason continues the sentence that starts with the field name.
struct Bad {
    reason: String,
    with_field: bool,
}

fn bad(reason: impl Into<String>) -> Bad {
    Bad { reason: reason.into(), with_field: true }
}

fn bad_whole(reason: impl Into<String>) -> Bad {
    Bad { reason: reason.into(), with_field: false }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// `"address"` or `"label"`.
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FeeSpec {
    #[default]
    Auto,
    /// Teno per byte.
    Rate(Rate),
    /// Teno.
    Fixed(BigInt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputSpec {
    pub index: usize,
    pub otype: String,
    pub to: String,
    pub amount_tenos: BigInt,
    pub description: String,
    /// 64 lowercase hex digits.
    pub secret_hash: Option<String>,
    /// `"height"` or `"timestamp"`.
    pub time_mode: Option<String>,
    /// `lock_time` (timelock / conditional / timelock_hashlock_expiry) or `expiry_time` (hashlock_expiry).
    pub lock_time: Option<i64>,
    /// Which name the file used: `"lock_time"` or `"expiry_time"`.
    pub lock_field: Option<String>,
    /// timelock_hashlock_expiry (C5) only: the END of the redeem window.
    pub expiry_time: Option<i64>,
    /// `None` while only a label is known.
    pub refund_address: Option<String>,
    pub refund_label: Option<String>,
    /// The secret itself as written (stripped); never the hash.
    pub secret: Option<String>,
    /// `secret=<generate_new>`.
    pub generate_secret: bool,
    /// `file.txt line 9` or `$.outputs[2]`.
    pub locator: String,
    pub fmt: String,
}

impl OutputSpec {
    /// `where(field)`: the locator of this output, or of one of its fields (JSON paths go down to the field).
    #[must_use]
    pub fn where_(&self, field: Option<&str>) -> String {
        match field {
            Some(f) if self.fmt == "json" => format!("{}.{}", self.locator, if f == "to" { "to_address" } else { f }),
            _ => self.locator.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxFilePlan {
    pub format: String,
    pub version: i64,
    pub network: Option<String>,
    /// `None` = auto (the whole wallet).
    pub sources: Option<Vec<Source>>,
    pub fee: FeeSpec,
    /// `"auto"` or an address.
    pub change: String,
    /// `None` = not written in the file.
    pub secrets_save: Option<bool>,
    pub outputs: Vec<OutputSpec>,
}

impl TxFilePlan {
    fn new(format: &str) -> Self {
        Self { format: format.to_owned(), version: SUPPORTED_VERSION, network: None, sources: None, fee: FeeSpec::Auto, change: "auto".to_owned(), secrets_save: None, outputs: Vec::new() }
    }
}

// ------------------------------------------------------------------------------------------------------------ typed values

enum Val<'a> {
    Str(String),
    Int(&'a BigInt),
    Bool,
    Other,
}

fn lossy(s: &Utext) -> String {
    s.iter().map(|c| char::from_u32(*c).unwrap_or('\u{fffd}')).collect()
}

fn val_of(v: &JsonValue) -> Val<'_> {
    match v {
        JsonValue::Str(s) => Val::Str(lossy(s)),
        JsonValue::Int(i) => Val::Int(i),
        JsonValue::Bool(_) => Val::Bool,
        _ => Val::Other,
    }
}

fn is_valid_address(s: &str) -> bool {
    matches!(validate_address(s, &Network::MAINNET), Validation::Valid(_))
}

fn check_address(v: &Val<'_>) -> Result<String, Bad> {
    match v {
        Val::Str(s) if is_valid_address(s) => Ok(s.clone()),
        _ => Err(bad("is not a valid Tencoin address")),
    }
}

fn check_amount(v: &Val<'_>) -> Result<BigInt, Bad> {
    let Val::Int(i) = v else {
        return Err(bad("must be an integer"));
    };
    if **i < BigInt::from(DUST_LIMIT) {
        return Err(bad(format!("is below the dust limit ({DUST_LIMIT} Teno)")));
    }
    Ok((*i).clone())
}

fn is_hex64(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    body.len() == 64 && body.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check_secret_hash(v: &Val<'_>) -> Result<String, Bad> {
    match v {
        Val::Str(s) if is_hex64(s) => Ok(s.to_lowercase()),
        _ => Err(bad("must be exactly 64 hex digits")),
    }
}

/// A secret given in the file: the text whose UTF-8 bytes (ends stripped) are the preimage. Never echoed.
fn check_secret_value(v: &Val<'_>) -> Result<String, Bad> {
    let Val::Str(s) = v else {
        return Err(bad("must be a string"));
    };
    if strip(s).is_empty() {
        return Err(bad("must not be empty"));
    }
    let preimage = secret_to_preimage(s).map_err(|e| bad_whole(format!("secret: {}", e.0)))?;
    check_secret(s).map_err(|e| bad_whole(format!("secret: {}", e.0)))?;
    String::from_utf8(preimage).map_err(|_| bad_whole("secret: the secret is not valid UTF-8"))
}

fn check_time_mode(v: &Val<'_>) -> Result<String, Bad> {
    match v {
        Val::Str(s) if s == "height" || s == "timestamp" => Ok(s.clone()),
        _ => Err(bad("must be \"height\" or \"timestamp\"")),
    }
}

fn lock_range_error() -> Bad {
    bad(format!("must be a positive integer (1 to {MAX_LOCK_TIME})"))
}

fn lock_in_range(i: &BigInt) -> Result<i64, Bad> {
    if *i < BigInt::from(1) || *i > BigInt::from(MAX_LOCK_TIME) {
        return Err(lock_range_error());
    }
    i.to_i64().ok_or_else(lock_range_error)
}

fn check_lock_time(v: &Val<'_>) -> Result<i64, Bad> {
    match v {
        Val::Int(i) => lock_in_range(i),
        _ => Err(lock_range_error()),
    }
}

fn check_description(v: &Val<'_>) -> Result<String, Bad> {
    let Val::Str(s) = v else {
        return Err(bad("must be a string"));
    };
    if s.chars().any(|c| u32::from(c) < 0x20 || u32::from(c) == 0x7f) {
        return Err(bad_whole("description must not contain control characters"));
    }
    if s.len() > MAX_DESCRIPTION_BYTES {
        return Err(bad_whole(format!("description is longer than {MAX_DESCRIPTION_BYTES} bytes (it is {} bytes in UTF-8)", s.len())));
    }
    Ok(s.clone())
}

fn is_decimal(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let (int, frac) = match body.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (body, None),
    };
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    digits(int) && frac.is_none_or(digits)
}

fn gcd(a: &BigInt, b: &BigInt) -> BigInt {
    let (mut a, mut b) = (a.abs(), b.abs());
    while !b.is_zero() {
        let t = &a % &b;
        a = b;
        b = t;
    }
    a
}

fn parse_rate(text: &str) -> Result<Rate, Bad> {
    if !is_decimal(text) {
        return Err(bad("must be a positive decimal number such as 5 or 3.75"));
    }
    let body = text.trim_end_matches('\n');
    let (int, frac) = body.split_once('.').unwrap_or((body, ""));
    let digits: BigInt = format!("{int}{frac}").parse().unwrap_or_default();
    let den = num_traits::pow(BigInt::from(10), frac.len());
    let g = gcd(&digits, &den);
    let (n, d) = (&digits / &g, &den / &g);
    if n.is_zero() {
        return Err(bad("must be greater than zero"));
    }
    match (n.to_i128(), d.to_i128()) {
        (Some(n), Some(d)) => Rate::new(n, d).ok_or_else(|| bad("must be greater than zero")),
        _ => Err(bad_whole("fee rate is too large for this program")),
    }
}

fn parse_fixed_int(v: &Val<'_>) -> Result<BigInt, Bad> {
    match v {
        Val::Int(i) if i.is_positive() => Ok((*i).clone()),
        _ => Err(bad("must be a positive integer number of Tenos")),
    }
}

/// The values collected for one output.
#[derive(Default)]
struct Values {
    to: String,
    amount: BigInt,
    secret_hash: Option<String>,
    secret: Option<String>,
    generate_secret: bool,
    time_mode: Option<String>,
    refund_address: Option<String>,
    refund_label: Option<String>,
    lock_time: Option<i64>,
    expiry_time: Option<i64>,
}

fn build_output(index: usize, otype: &str, v: Values, description: String, locator: &str, fmt: &str) -> Result<OutputSpec, TxFileError> {
    let mut spec = OutputSpec {
        index,
        otype: otype.to_owned(),
        to: v.to,
        amount_tenos: v.amount,
        description,
        secret_hash: v.secret_hash,
        time_mode: v.time_mode,
        lock_time: None,
        lock_field: None,
        expiry_time: None,
        refund_address: v.refund_address,
        refund_label: v.refund_label,
        secret: v.secret,
        generate_secret: v.generate_secret,
        locator: locator.to_owned(),
        fmt: fmt.to_owned(),
    };
    if otype == "timelock_hashlock_expiry" {
        // two instants: lock_time is the START of the redeem window, expiry_time its END (one shared clock)
        let (lock, expiry) = (v.lock_time.unwrap_or(0), v.expiry_time.unwrap_or(0));
        spec.lock_time = Some(lock);
        spec.lock_field = Some("lock_time".to_owned());
        spec.expiry_time = Some(expiry);
        if lock > expiry {
            return Err(TxFileError::new(
                format!("lock_time ({lock}) must not be after expiry_time ({expiry}): otherwise the redeem window is empty and the receiver could never redeem the coins"),
                locator,
            ));
        }
        return Ok(spec);
    }
    if let Some(t) = v.lock_time {
        spec.lock_time = Some(t);
        spec.lock_field = Some("lock_time".to_owned());
    }
    if let Some(t) = v.expiry_time {
        spec.lock_time = Some(t);
        spec.lock_field = Some("expiry_time".to_owned());
    }
    Ok(spec)
}

fn required_of(otype: &str) -> Option<&'static [&'static str]> {
    OUTPUT_TYPES.iter().find(|(n, _)| *n == otype).map(|(_, r)| *r)
}

fn type_list() -> String {
    OUTPUT_TYPES.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
}

// ------------------------------------------------------------------------------------------------------------------- TXT

/// The text of a TXT description token: `"..."` with `\"` and `\\` as the only escapes.
fn unquote_description(token: &str) -> Result<String, Bad> {
    if !token.starts_with('"') {
        return Err(bad_whole("description must be quoted: description=\"text\""));
    }
    let chars: Vec<char> = token.chars().collect();
    let mut out = String::new();
    let mut i = 1;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            if i + 1 >= chars.len() {
                return Err(bad_whole("description has an invalid escape at the end"));
            }
            let nxt = chars[i + 1];
            if nxt == '"' || nxt == '\\' {
                out.push(nxt);
                i += 2;
                continue;
            }
            return Err(bad_whole(format!("description has an invalid escape \\{nxt} (only \\\" and \\\\ are allowed)")));
        }
        if c == '"' {
            let rest: String = chars[i + 1..].iter().collect();
            if strip(&rest).is_empty() {
                return Ok(out);
            }
            if rest.starts_with('|') {
                return Err(bad_whole("description must be the last field"));
            }
            return Err(bad_whole("description must be quoted: a \" inside it is written \\\""));
        }
        out.push(c);
        i += 1;
    }
    Err(bad_whole("description must be quoted: the closing \" is missing"))
}

fn txt_sources(value: &str) -> Result<Option<Vec<Source>>, Bad> {
    if strip(value).to_lowercase() == "auto" {
        return Ok(None);
    }
    let items: Vec<&str> = value.split(',').map(strip).collect();
    if items.iter().any(|i| i.to_lowercase() == "auto") {
        return Err(bad_whole("\"auto\" cannot be combined with other sources"));
    }
    let mut out = Vec::new();
    for item in items {
        let low = item.to_lowercase();
        if low.starts_with("address:") && !strip(tail(item, 8)).is_empty() {
            let a = strip(tail(item, 8));
            if is_valid_address(a) {
                out.push(Source { kind: "address".to_owned(), value: a.to_owned() });
            } else {
                return Err(bad_whole(format!("source \"{item}\": the address is not a valid Tencoin address")));
            }
        } else if low.starts_with("label:") && !strip(tail(item, 6)).is_empty() {
            out.push(Source { kind: "label".to_owned(), value: strip(tail(item, 6)).to_owned() });
        } else {
            return Err(bad_whole(
                "source must be address:<addr> or label:<name> (a label with a comma or spaces at its ends cannot be written in a .txt file: use address: or the .json format)",
            ));
        }
    }
    Ok(Some(out))
}

/// `s[n:]` for a string whose first `n` characters are ASCII-case variants of a prefix.
fn tail(s: &str, n: usize) -> &str {
    let idx = s.char_indices().nth(n).map_or(s.len(), |(i, _)| i);
    &s[idx..]
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn txt_fee(value: &str) -> Result<FeeSpec, Bad> {
    let low = strip(value);
    let lower = low.to_lowercase();
    if lower == "auto" {
        return Ok(FeeSpec::Auto);
    }
    if lower.starts_with("rate:") {
        return parse_rate(strip(tail(low, 5))).map(FeeSpec::Rate).map_err(|e| bad_whole(format!("fee rate {}", e.reason)));
    }
    if lower.starts_with("fixed:") {
        let text = strip(tail(low, 6));
        if !is_digits(text) {
            return Err(bad_whole("fixed fee must be a positive integer number of Tenos"));
        }
        let n: BigInt = text.parse().unwrap_or_default();
        return parse_fixed_int(&Val::Int(&n)).map(FeeSpec::Fixed).map_err(|e| bad_whole(format!("fixed fee {}", e.reason)));
    }
    Err(bad_whole("fee must be auto, rate:<teno_per_byte> or fixed:<tenos>"))
}

fn txt_header_value(key: &str, value: &str, plan: &mut TxFilePlan) -> Result<(), Bad> {
    match key {
        "version" => {
            if value != SUPPORTED_VERSION.to_string() {
                return Err(bad_whole("version must be 1"));
            }
            plan.version = SUPPORTED_VERSION;
        }
        "network" => {
            if value != NETWORK {
                return Err(bad_whole(format!("network \"{value}\" does not match this node (\"{NETWORK}\")")));
            }
            plan.network = Some(value.to_owned());
        }
        "from" => plan.sources = txt_sources(value)?,
        "fee" => plan.fee = txt_fee(value)?,
        "secrets_save" => {
            let l = value.to_lowercase();
            if l != "true" && l != "false" {
                return Err(bad_whole("secrets_save must be true or false"));
            }
            plan.secrets_save = Some(l == "true");
        }
        "change" => {
            if value.to_lowercase() == "auto" {
                plan.change = "auto".to_owned();
            } else {
                plan.change = check_address(&Val::Str(value.to_owned())).map_err(|_| bad_whole("change must be \"auto\" or a valid Tencoin address"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn bad_to_error(e: Bad, field: &str, loc: &str) -> TxFileError {
    TxFileError::new(if e.with_field { format!("{field} {}", e.reason) } else { e.reason }, loc)
}

fn check_refund_text(value: &str) -> Result<(Option<String>, Option<String>), Bad> {
    let low = value.to_lowercase();
    if low.starts_with("label:") {
        let name = strip(tail(value, 6));
        if name.is_empty() {
            return Err(bad("label: needs a label name, such as label:refund-wallet"));
        }
        return Ok((None, Some(name.to_owned())));
    }
    let text = if low.starts_with("address:") { strip(tail(value, 8)) } else { value };
    check_address(&Val::Str(text.to_owned())).map(|a| (Some(a), None)).map_err(|_| bad("is not a valid Tencoin address (write address:<addr> or label:<name>)"))
}

fn parse_txt(text: &str, name: &str) -> Result<TxFilePlan, TxFileError> {
    let mut plan = TxFilePlan::new("txt");
    let mut seen_headers: Vec<String> = Vec::new();
    let mut version_seen = false;
    for (n, raw) in text.split('\n').enumerate() {
        let loc = format!("{name} line {}", n + 1);
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let stripped = strip(line);
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let first_eq = stripped.find('=');
        let before_eq = first_eq.map_or(stripped, |i| &stripped[..i]);
        let is_header_shape = first_eq.is_some() && !before_eq.contains('|');
        if is_header_shape {
            let key = strip(before_eq);
            let value = strip(&stripped[first_eq.unwrap_or(0) + 1..]);
            if !TXT_HEADERS.contains(&key) {
                return Err(TxFileError::new(format!("unknown header \"{key}\" (the header fields are {})", TXT_HEADERS.join(", ")), loc));
            }
            if !plan.outputs.is_empty() {
                return Err(TxFileError::new("header fields must come before the first output", loc));
            }
            if seen_headers.iter().any(|h| h == key) {
                return Err(TxFileError::new(format!("duplicate header \"{key}\""), loc));
            }
            seen_headers.push(key.to_owned());
            txt_header_value(key, value, &mut plan).map_err(|e| bad_to_error(e, key, &loc))?;
            if key == "version" {
                version_seen = true;
            }
            continue;
        }
        if !version_seen {
            return Err(TxFileError::new("version is required (put version=1 before the first output)", loc));
        }
        let index = plan.outputs.len();
        plan.outputs.push(parse_txt_output(stripped, index, &loc)?);
        if plan.outputs.len() > MAX_FILE_OUTPUTS {
            return Err(TxFileError::new(format!("at most {MAX_FILE_OUTPUTS} outputs are allowed"), loc));
        }
    }
    if !version_seen {
        return Err(TxFileError::new("version is required (put version=1 at the top)", name));
    }
    if plan.outputs.is_empty() {
        return Err(TxFileError::new("at least one output is required", name));
    }
    Ok(plan)
}

fn parse_txt_output(line: &str, index: usize, loc: &str) -> Result<OutputSpec, TxFileError> {
    let marker = "|description=";
    let at = line.find(marker);
    let head = at.map_or(line, |i| &line[..i]);
    let parts: Vec<&str> = head.split('|').collect();
    let otype = strip(parts[0]);
    let Some(required) = required_of(otype) else {
        return Err(TxFileError::new(format!("unknown output type \"{otype}\" (use {})", type_list()), loc));
    };
    let secret_type = SECRET_TYPES.contains(&otype);
    let mut raw_values: Vec<(String, String)> = Vec::new();
    for piece in &parts[1..] {
        let piece = strip(piece);
        if piece.is_empty() {
            continue;
        }
        let Some((k, v)) = piece.split_once('=') else {
            return Err(TxFileError::new(format!("field \"{piece}\" must be written name=value"), loc));
        };
        let (key, value) = (strip(k), strip(v));
        if key == "description" {
            return Err(TxFileError::new("description must be the last field", loc));
        }
        if !(required.contains(&key) || (secret_type && SECRET_FIELDS.contains(&key))) {
            return Err(TxFileError::new(format!("unknown field \"{key}\" for output type \"{otype}\""), loc));
        }
        if raw_values.iter().any(|(rk, _)| rk == key) {
            return Err(TxFileError::new(format!("duplicate field \"{key}\""), loc));
        }
        if value.is_empty() {
            return Err(TxFileError::new(format!("field \"{key}\" has no value"), loc));
        }
        raw_values.push((key.to_owned(), value.to_owned()));
    }
    let raw = |k: &str| raw_values.iter().find(|(rk, _)| rk == k).map(|(_, v)| v.as_str());

    let mut description = String::new();
    if let Some(at) = at {
        let rest = line[at + marker.len()..].trim_start_matches(is_text_space);
        description = unquote_description(rest).and_then(|d| check_description(&Val::Str(d))).map_err(|e| bad_to_error(e, "description", loc))?;
    }

    let mut values = Values::default();
    for key in required {
        let Some(text) = raw(key) else {
            return Err(TxFileError::new(format!("missing required field \"{key}\""), loc));
        };
        let r: Result<(), Bad> = (|| {
            match *key {
                "amount_tenos" | "lock_time" | "expiry_time" => {
                    if !is_digits(text) {
                        return Err(if *key == "amount_tenos" { bad("must be an integer") } else { lock_range_error() });
                    }
                    let n: BigInt = text.parse().unwrap_or_default();
                    if *key == "amount_tenos" {
                        values.amount = check_amount(&Val::Int(&n))?;
                    } else if *key == "lock_time" {
                        values.lock_time = Some(lock_in_range(&n)?);
                    } else {
                        values.expiry_time = Some(lock_in_range(&n)?);
                    }
                }
                "refund_address" => (values.refund_address, values.refund_label) = check_refund_text(text)?,
                "to" => values.to = check_address(&Val::Str(text.to_owned()))?,
                "time_mode" => values.time_mode = Some(check_time_mode(&Val::Str(text.to_owned()))?),
                _ => {}
            }
            Ok(())
        })();
        r.map_err(|e| bad_to_error(e, key, loc))?;
    }

    if secret_type {
        let (has_hash, has_secret) = (raw("secret_hash").is_some(), raw("secret").is_some());
        if has_hash && has_secret {
            return Err(TxFileError::new(MSG_SECRET_BOTH, loc));
        }
        if !has_hash && !has_secret {
            return Err(TxFileError::new(MSG_SECRET_NONE, loc));
        }
        let r: Result<(), Bad> = if let Some(h) = raw("secret_hash") {
            check_secret_hash(&Val::Str(h.to_owned())).map(|h| values.secret_hash = Some(h))
        } else if raw("secret") == Some(GENERATE_NEW) {
            values.generate_secret = true;
            Ok(())
        } else {
            check_secret_value(&Val::Str(raw("secret").unwrap_or_default().to_owned())).map(|s| values.secret = Some(s))
        };
        r.map_err(|e| bad_to_error(e, if has_hash { "secret_hash" } else { "secret" }, loc))?;
    }
    build_output(index, otype, values, description, loc, "txt")
}

// ------------------------------------------------------------------------------------------------------------------ JSON

type Pairs = [(Utext, JsonValue)];

fn key_is(k: &Utext, name: &str) -> bool {
    k.len() == name.chars().count() && k.iter().zip(name.chars()).all(|(a, b)| *a == u32::from(b))
}

fn dget<'a>(o: &'a Pairs, key: &str) -> Option<&'a JsonValue> {
    o.iter().rev().find(|(k, _)| key_is(k, key)).map(|(_, v)| v)
}

fn jerr(path: &str, reason: impl Into<String>) -> TxFileError {
    TxFileError::new(reason, path)
}

fn no_dups(o: &Pairs, path: &str) -> Result<(), TxFileError> {
    for (i, (k, _)) in o.iter().enumerate() {
        if o[..i].iter().any(|(p, _)| p == k) {
            return Err(jerr(path, format!("duplicate key \"{}\"", lossy(k))));
        }
    }
    Ok(())
}

fn no_unknown(o: &Pairs, allowed: &[&str], path: &str) -> Result<(), TxFileError> {
    for (k, _) in o {
        if !allowed.iter().any(|a| key_is(k, a)) {
            let key = lossy(k);
            return Err(jerr(&if path == "$" { format!("$.{key}") } else { format!("{path}.{key}") }, format!("unknown key \"{key}\"")));
        }
    }
    Ok(())
}

fn jcheck<T>(r: Result<T, Bad>, path: &str) -> Result<T, TxFileError> {
    r.map_err(|e| jerr(path, e.reason))
}

fn as_dict(v: &JsonValue) -> Option<&Pairs> {
    match v {
        JsonValue::Dict(d) => Some(d),
        _ => None,
    }
}

fn is_str(v: Option<&JsonValue>, s: &str) -> bool {
    matches!(v, Some(JsonValue::Str(x)) if key_is(x, s))
}

fn parse_json(text: &str, name: &str) -> Result<TxFilePlan, TxFileError> {
    let opts = LoadOptions { float_as_text: true, reject_constants: true, keep_duplicates: true };
    let doc = loads_with(text, opts).map_err(|e| match e.kind {
        JsonErrorKind::Decode => {
            // "<msg>: line L column C (char P)"
            let full = e.message.as_str();
            let at = full.rfind(": line ").unwrap_or(full.len());
            let (msg, rest) = full.split_at(at);
            let rest = rest.trim_start_matches(": line ");
            let (lineno, colno) = rest.split_once(" column ").map_or(("1", "1"), |(l, c)| (l, c.split(' ').next().unwrap_or("1")));
            TxFileError::new(format!("not valid JSON: {msg}"), format!("{name} line {lineno} column {colno}"))
        }
        _ => TxFileError::new(format!("not valid JSON: {}", e.message), name),
    })?;
    let Some(doc) = as_dict(&doc) else {
        return Err(jerr("$", "the file must contain one JSON object"));
    };
    no_dups(doc, "$")?;
    no_unknown(doc, &JSON_KEYS, "$")?;
    let mut plan = TxFilePlan::new("json");
    let Some(version) = dget(doc, "version") else {
        return Err(jerr("$", "version is required"));
    };
    if !matches!(version, JsonValue::Int(i) if *i == BigInt::from(SUPPORTED_VERSION)) {
        return Err(jerr("$.version", "version must be 1"));
    }
    if let Some(net) = dget(doc, "network") {
        if !is_str(Some(net), NETWORK) {
            let shown = match net {
                JsonValue::Str(s) => lossy(s),
                other => dumps(other, None).unwrap_or_default(),
            };
            return Err(jerr("$.network", format!("network \"{shown}\" does not match this node (\"{NETWORK}\")")));
        }
        plan.network = Some(NETWORK.to_owned());
    }
    if let Some(f) = dget(doc, "funding") {
        plan.sources = json_funding(f)?;
    }
    if let Some(f) = dget(doc, "fee") {
        plan.fee = json_fee(f)?;
    }
    if let Some(c) = dget(doc, "change") {
        plan.change = json_change(c)?;
    }
    if let Some(s) = dget(doc, "secrets_save") {
        let JsonValue::Bool(b) = s else {
            return Err(jerr("$.secrets_save", "secrets_save must be true or false (a JSON boolean)"));
        };
        plan.secrets_save = Some(*b);
    }
    let outputs = dget(doc, "outputs");
    match outputs {
        None | Some(JsonValue::Null) => return Err(jerr("$.outputs", "at least one output is required")),
        Some(JsonValue::List(l)) if l.is_empty() => return Err(jerr("$.outputs", "at least one output is required")),
        Some(JsonValue::List(l)) => {
            if l.len() > MAX_FILE_OUTPUTS {
                return Err(jerr("$.outputs", format!("at most {MAX_FILE_OUTPUTS} outputs are allowed")));
            }
            for (i, item) in l.iter().enumerate() {
                plan.outputs.push(json_output(item, i)?);
            }
        }
        Some(_) => return Err(jerr("$.outputs", "must be a list of outputs")),
    }
    Ok(plan)
}

fn json_funding(value: &JsonValue) -> Result<Option<Vec<Source>>, TxFileError> {
    let path = "$.funding";
    let Some(obj) = as_dict(value) else {
        return Err(jerr(path, "must be an object such as {\"sources\": \"auto\"}"));
    };
    no_dups(obj, path)?;
    no_unknown(obj, &["sources"], path)?;
    let Some(sources) = dget(obj, "sources") else {
        return Err(jerr(path, "sources is required (use \"auto\" or a list)"));
    };
    let path = "$.funding.sources";
    if is_str(Some(sources), "auto") {
        return Ok(None);
    }
    let JsonValue::List(list) = sources else {
        return Err(jerr(path, "must be \"auto\" or a list of {\"type\", \"value\"} items"));
    };
    if list.is_empty() {
        return Err(jerr(path, "sources must not be empty (use \"auto\")"));
    }
    let mut out = Vec::new();
    for (i, item) in list.iter().enumerate() {
        let ipath = format!("{path}[{i}]");
        if let JsonValue::Str(s) = item {
            if strip(&lossy(s)).to_lowercase() == "auto" {
                return Err(jerr(&ipath, "\"auto\" cannot be combined with other sources"));
            }
        }
        let Some(o) = as_dict(item) else {
            return Err(jerr(&ipath, "must be an object {\"type\": \"address\" | \"label\", \"value\": \"...\"}"));
        };
        no_dups(o, &ipath)?;
        no_unknown(o, &["type", "value"], &ipath)?;
        let (kind, val) = (dget(o, "type"), dget(o, "value"));
        let kind = if is_str(kind, "address") {
            "address"
        } else if is_str(kind, "label") {
            "label"
        } else {
            return Err(jerr(&format!("{ipath}.type"), "source must be address:<addr> or label:<name> (type \"address\" or \"label\")"));
        };
        let val = match val {
            Some(JsonValue::Str(s)) if !strip(&lossy(s)).is_empty() => lossy(s),
            _ => return Err(jerr(&format!("{ipath}.value"), "must be a non-empty string")),
        };
        let val = if kind == "address" {
            let v = strip(&val).to_owned();
            if !is_valid_address(&v) {
                return Err(jerr(&format!("{ipath}.value"), "is not a valid Tencoin address"));
            }
            v
        } else {
            val
        };
        out.push(Source { kind: kind.to_owned(), value: val });
    }
    Ok(Some(out))
}

fn json_fee(value: &JsonValue) -> Result<FeeSpec, TxFileError> {
    let path = "$.fee";
    let Some(obj) = as_dict(value) else {
        return Err(jerr(path, "must be an object such as {\"mode\": \"auto\"}"));
    };
    no_dups(obj, path)?;
    no_unknown(obj, &["mode", "value"], path)?;
    let mode = dget(obj, "mode");
    if is_str(mode, "auto") {
        if dget(obj, "value").is_some() {
            return Err(jerr(&format!("{path}.value"), "is not allowed with mode \"auto\""));
        }
        return Ok(FeeSpec::Auto);
    }
    if is_str(mode, "rate") {
        let Some(v) = dget(obj, "value") else {
            return Err(jerr(path, "mode \"rate\" needs a value (Teno per byte)"));
        };
        let text = match v {
            JsonValue::Str(s) => lossy(s),
            JsonValue::Int(i) => i.to_string(),
            _ => return Err(jerr(&format!("{path}.value"), "must be a decimal string such as \"5\" or \"3.75\"")),
        };
        return jcheck(parse_rate(&text), &format!("{path}.value")).map(FeeSpec::Rate);
    }
    if is_str(mode, "fixed") {
        let Some(v) = dget(obj, "value") else {
            return Err(jerr(path, "mode \"fixed\" needs a value (Tenos)"));
        };
        return jcheck(parse_fixed_int(&val_of(v)), &format!("{path}.value")).map(FeeSpec::Fixed);
    }
    Err(jerr(&format!("{path}.mode"), "must be \"auto\", \"rate\" or \"fixed\""))
}

fn json_change(value: &JsonValue) -> Result<String, TxFileError> {
    let path = "$.change";
    let Some(obj) = as_dict(value) else {
        return Err(jerr(path, "must be an object such as {\"address\": \"auto\"}"));
    };
    no_dups(obj, path)?;
    no_unknown(obj, &["address"], path)?;
    match dget(obj, "address") {
        None => Ok("auto".to_owned()),
        Some(a) if is_str(Some(a), "auto") => Ok("auto".to_owned()),
        Some(JsonValue::Str(s)) if is_valid_address(&lossy(s)) => Ok(lossy(s)),
        Some(_) => Err(jerr(&format!("{path}.address"), "must be \"auto\" or a valid Tencoin address")),
    }
}

/// `{"type": "address" | "label", "value": "..."}` or a plain address string -> (address, label).
fn json_refund(value: &JsonValue, path: &str) -> Result<(Option<String>, Option<String>), TxFileError> {
    if let JsonValue::Str(s) = value {
        return jcheck(check_address(&Val::Str(lossy(s))), path).map(|a| (Some(a), None));
    }
    let Some(obj) = as_dict(value) else {
        return Err(jerr(path, "must be {\"type\": \"address\" | \"label\", \"value\": \"...\"} or an address"));
    };
    no_dups(obj, path)?;
    for (k, _) in obj {
        if !key_is(k, "type") && !key_is(k, "value") {
            let key = lossy(k);
            let hint = if key == "wallet" { " (a label is looked up in the open wallet only)" } else { "" };
            return Err(jerr(&format!("{path}.{key}"), format!("unknown key \"{key}\"{hint}")));
        }
    }
    let (kind, val) = (dget(obj, "type"), dget(obj, "value"));
    let is_label = if is_str(kind, "address") {
        false
    } else if is_str(kind, "label") {
        true
    } else {
        return Err(jerr(&format!("{path}.type"), "must be \"address\" or \"label\""));
    };
    let val = match val {
        Some(JsonValue::Str(s)) if !strip(&lossy(s)).is_empty() => lossy(s),
        _ => return Err(jerr(&format!("{path}.value"), "must be a non-empty string")),
    };
    if is_label {
        return Ok((None, Some(strip(&val).to_owned())));
    }
    jcheck(check_address(&Val::Str(strip(&val).to_owned())), &format!("{path}.value")).map(|a| (Some(a), None))
}

fn json_output(item: &JsonValue, index: usize) -> Result<OutputSpec, TxFileError> {
    let path = format!("$.outputs[{index}]");
    let Some(obj) = as_dict(item) else {
        return Err(jerr(&path, "must be an object"));
    };
    no_dups(obj, &path)?;
    let otype_v = dget(obj, "type");
    let known = match otype_v {
        Some(JsonValue::Str(s)) => OUTPUT_TYPES.iter().find(|(n, _)| key_is(s, n)).map(|(n, r)| (*n, *r)),
        _ => None,
    };
    let Some((otype, required)) = known else {
        let msg = match otype_v {
            Some(JsonValue::Str(s)) => format!("unknown output type \"{}\" (use {})", lossy(s), type_list()),
            _ => format!("type is required (use {})", type_list()),
        };
        return Err(jerr(&format!("{path}.type"), msg));
    };
    let secret_type = SECRET_TYPES.contains(&otype);
    let json_names: Vec<(&str, &str)> = required.iter().map(|k| (if *k == "to" { "to_address" } else { *k }, *k)).collect();
    for (k, _) in obj {
        let ok = key_is(k, "type")
            || key_is(k, "description")
            || json_names.iter().any(|(j, _)| key_is(k, j))
            || (secret_type && SECRET_FIELDS.iter().any(|s| key_is(k, s)));
        if !ok {
            let key = lossy(k);
            return Err(jerr(&format!("{path}.{key}"), format!("unknown field \"{key}\" for output type \"{otype}\"")));
        }
    }
    let mut values = Values::default();
    for (jname, key) in &json_names {
        let Some(v) = dget(obj, jname) else {
            return Err(jerr(&path, format!("missing required field \"{jname}\"")));
        };
        let p = format!("{path}.{jname}");
        match *key {
            "refund_address" => (values.refund_address, values.refund_label) = json_refund(v, &p)?,
            "to" => values.to = jcheck(check_address(&val_of(v)), &p)?,
            "amount_tenos" => values.amount = jcheck(check_amount(&val_of(v)), &p)?,
            "time_mode" => values.time_mode = Some(jcheck(check_time_mode(&val_of(v)), &p)?),
            "lock_time" => values.lock_time = Some(jcheck(check_lock_time(&val_of(v)), &p)?),
            "expiry_time" => values.expiry_time = Some(jcheck(check_lock_time(&val_of(v)), &p)?),
            _ => {}
        }
    }
    if secret_type {
        let (h, s) = (dget(obj, "secret_hash"), dget(obj, "secret"));
        if h.is_some() && s.is_some() {
            return Err(jerr(&path, MSG_SECRET_BOTH));
        }
        if h.is_none() && s.is_none() {
            return Err(jerr(&path, MSG_SECRET_NONE));
        }
        if let Some(h) = h {
            values.secret_hash = Some(jcheck(check_secret_hash(&val_of(h)), &format!("{path}.secret_hash"))?);
        } else if let Some(s) = s {
            if is_str(Some(s), GENERATE_NEW) {
                values.generate_secret = true;
            } else {
                values.secret = Some(jcheck(check_secret_value(&val_of(s)), &format!("{path}.secret"))?);
            }
        }
    }
    let mut description = String::new();
    if let Some(d) = dget(obj, "description") {
        description = jcheck(check_description(&val_of(d)), &format!("{path}.description"))?;
    }
    build_output(index, otype, values, description, &path, "json")
}

// --------------------------------------------------------------------------------------------------------- entry points

/// `format_for_path(path)`: `"txt"` or `"json"` from the file extension (case-insensitive).
///
/// # Errors
/// An unsupported extension.
pub fn format_for_path(path: &str) -> Result<&'static str, TxFileError> {
    let ext = suffix_of(path);
    match ext.to_lowercase().as_str() {
        ".txt" => Ok("txt"),
        ".json" => Ok("json"),
        _ => Err(TxFileError::new(format!("unsupported file type \"{ext}\" (use .txt or .json)"), "")),
    }
}

fn suffix_of(path: &str) -> String {
    let name = file_name_of(path);
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => name[i..].to_owned(),
        _ => String::new(),
    }
}

/// `Path(path).name`.
#[must_use]
pub fn file_name_of(path: &str) -> String {
    path.split('/').rfind(|c| !c.is_empty() && *c != ".").unwrap_or("").to_owned()
}

/// `parse_text(text, fmt, name)`.
///
/// # Errors
/// [`TxFileError`] at the first problem.
pub fn parse_text(text: &str, fmt: &str, name: &str) -> Result<TxFilePlan, TxFileError> {
    match fmt {
        "txt" => parse_txt(text, name),
        "json" => parse_json(text, name),
        _ => Err(TxFileError::new(format!("unsupported file type \"{fmt}\" (use .txt or .json)"), "")),
    }
}

/// `decode_bytes(raw)`: UTF-8, a leading BOM ignored.
///
/// # Errors
/// A file over the size limit, or not UTF-8.
pub fn decode_bytes(raw: &[u8]) -> Result<String, TxFileError> {
    if raw.len() > MAX_TX_FILE_BYTES {
        return Err(TxFileError::new(format!("the file is larger than {} MiB", MAX_TX_FILE_BYTES / (1 << 20)), ""));
    }
    let body = raw.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(raw);
    String::from_utf8(body.to_vec()).map_err(|_| TxFileError::new("the file is not valid UTF-8 text", ""))
}

fn expand_user(path: &str) -> PathBuf {
    if path == "~" || path.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(path.trim_start_matches('~').trim_start_matches('/'));
        }
    }
    PathBuf::from(path)
}

fn absolute_of(p: &Path) -> PathBuf {
    if let Ok(c) = p.canonicalize() {
        return c;
    }
    let joined = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `read_file(path)`: the text and the absolute path, with clear errors.
///
/// # Errors
/// A missing file, a directory, no permission, a size over the limit, not UTF-8.
pub fn read_file(path: &str) -> Result<(String, PathBuf), TxFileError> {
    let p = expand_user(path);
    let absolute = absolute_of(&p);
    let shown = absolute.display();
    if !p.exists() {
        return Err(TxFileError::new(format!("cannot read \"{shown}\": no such file"), ""));
    }
    if !p.is_file() {
        return Err(TxFileError::new(format!("cannot read \"{shown}\": it is not a file"), ""));
    }
    let raw = {
        use std::io::Read;
        let mut f = std::fs::File::open(&p).map_err(|e| open_error(&e, &shown.to_string()))?;
        let mut buf = Vec::new();
        f.by_ref().take(MAX_TX_FILE_BYTES as u64 + 1).read_to_end(&mut buf).map_err(|e| open_error(&e, &shown.to_string()))?;
        buf
    };
    Ok((decode_bytes(&raw)?, absolute))
}

fn open_error(e: &std::io::Error, shown: &str) -> TxFileError {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return TxFileError::new(format!("cannot read \"{shown}\": permission denied"), "");
    }
    let text = super::textutil::os_error_text(e, shown, None);
    let strerror = text.split_once("] ").map_or(text.clone(), |(_, rest)| rest.split(": ").next().unwrap_or("").to_owned());
    TxFileError::new(format!("cannot read \"{shown}\": {strerror}"), "")
}

/// `parse_file(path)`: read and parse a `.txt` / `.json` file.
///
/// # Errors
/// [`TxFileError`].
pub fn parse_file(path: &str) -> Result<(TxFilePlan, PathBuf), TxFileError> {
    let fmt = format_for_path(path)?;
    let (text, absolute) = read_file(path)?;
    Ok((parse_text(&text, fmt, &file_name_of(path))?, absolute))
}
