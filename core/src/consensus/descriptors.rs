// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! P2PK and descriptor checksum (P1-07b).
//!
//! It needs WIF private-key parsing ([`super::wif`]) and the public key of a secret ([`super::ecdsa::pubkey_from_private`]).
//!
//! Pure: no I/O, no clock, no randomness (R8).

use num_bigint::BigUint;

use super::address::{is_text_space, validate_address, AddressKind, Network, Validation};
use super::ecdsa::pubkey_from_private;
use super::wif::{parse_private_key, KeySource};

// ---------------------------------------------------------------------------------------------- errors

/// `DescriptorError`: the input is not a usable descriptor / public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorError {
    /// `parse_pubkey_hex("")`.
    KeyEmpty,
    /// `parse_p2pk_input("")`.
    EnterKey,
    KeyNotHex,
    KeyOddDigits,
    /// A 33-byte key whose first byte is not 02 / 03 (the byte found).
    CompressedPrefix(u8),
    Hybrid,
    /// A 65-byte key whose first byte is not 04 (the byte found).
    UncompressedPrefix(u8),
    /// Neither 33 nor 65 bytes: (bytes, hex digits).
    KeyLength(usize, usize),
    XOutsideField,
    NotOnCurve,
    ChecksumFormat,
    ChecksumWrong,
    WriteAs,
    InnerParens,
    /// `p2pk_script` with a key of another length.
    ScriptKeyLength,
}

impl DescriptorError {
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::KeyEmpty => "The public key is empty.".to_string(),
            Self::EnterKey => "Enter a public key as  pk(<public_key_hex>)  or as <public_key_hex>.".to_string(),
            Self::KeyNotHex => {
                "A public key is written in hexadecimal (digits 0-9 and letters a-f only).".to_string()
            }
            Self::KeyOddDigits => {
                "A public key has an even number of hex digits; this one has an odd number.".to_string()
            }
            Self::CompressedPrefix(b) => format!(
                "A 33-byte (compressed) public key must start with 02 or 03, this one starts with {b:02x}."
            ),
            Self::Hybrid => "Hybrid public keys (prefix 06 / 07) are not accepted.".to_string(),
            Self::UncompressedPrefix(b) => format!(
                "A 65-byte (uncompressed) public key must start with 04, this one starts with {b:02x}."
            ),
            Self::KeyLength(bytes, digits) => format!(
                "A public key is 33 bytes (66 hex digits, compressed) or 65 bytes (130 hex digits, uncompressed); \
                 this one has {bytes} bytes ({digits} digits)."
            ),
            Self::XOutsideField => {
                "This is not a valid public key: its X coordinate is outside the curve's field.".to_string()
            }
            Self::NotOnCurve => {
                "This is not a valid public key: it is not a point on the secp256k1 curve.".to_string()
            }
            Self::ChecksumFormat => {
                "The checksum after '#' must be exactly 8 characters (letters and digits).".to_string()
            }
            Self::ChecksumWrong => {
                "The descriptor checksum is wrong: the text was mistyped or damaged.".to_string()
            }
            Self::WriteAs => "Write it as  pk(<public_key_hex>)  - lower-case  pk,  one pair of parentheses and \
                              nothing else inside."
                .to_string(),
            Self::InnerParens => "Only a plain public key is allowed inside pk( ... ).".to_string(),
            Self::ScriptKeyLength => "A public key is 33 or 65 bytes long.".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------------------------- BIP-380 checksum

const INPUT_CHARSET: &str =
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS: [(u64, u64); 5] = [
    (1, 0x00f5_dee5_1989),
    (2, 0x00a9_fdca_3312),
    (4, 0x001b_ab10_e32d),
    (8, 0x0037_06b1_677a),
    (16, 0x0064_4d62_6ffd),
];

fn polymod(symbols: &[u64]) -> u64 {
    let mut chk: u64 = 1;
    for value in symbols {
        let top = chk >> 35;
        chk = ((chk & 0x7_ffff_ffff) << 5) ^ *value;
        for (mask, generator) in GENERATORS {
            if top & mask != 0 {
                chk ^= generator;
            }
        }
    }
    chk
}

fn expand(text: &str) -> Option<Vec<u64>> {
    let mut groups: Vec<u64> = Vec::with_capacity(3);
    let mut symbols: Vec<u64> = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let v = u64::try_from(INPUT_CHARSET.chars().position(|c| c == ch)?).ok()?;
        symbols.push(v & 31);
        groups.push(v >> 5);
        if groups.len() == 3 {
            let (a, b, c) = (*groups.first()?, *groups.get(1)?, *groups.get(2)?);
            symbols.push(
                a.checked_mul(9)?
                    .checked_add(b.checked_mul(3)?)?
                    .checked_add(c)?,
            );
            groups.clear();
        }
    }
    match groups.len() {
        1 => symbols.push(*groups.first()?),
        2 => symbols.push(
            groups
                .first()?
                .checked_mul(3)?
                .checked_add(*groups.get(1)?)?,
        ),
        _ => {}
    }
    Some(symbols)
}

/// `descriptor_checksum`: the 8-character checksum of a descriptor WITHOUT its `#checksum` part; `None` if it has a
/// character that may not appear in a descriptor.
#[must_use]
pub fn descriptor_checksum(text: &str) -> Option<String> {
    let mut symbols = expand(text)?;
    symbols.extend([0u64; 8]);
    let checksum = polymod(&symbols) ^ 1;
    let table: Vec<char> = CHECKSUM_CHARSET.chars().collect();
    let mut out = String::with_capacity(8);
    for shift in [35u32, 30, 25, 20, 15, 10, 5, 0] {
        let idx = usize::try_from(checksum.checked_shr(shift)? & 31).ok()?;
        out.push(*table.get(idx)?);
    }
    Some(out)
}

/// `split_checksum`: `(body, checksum_or_None)`. A `#` that is not followed by exactly 8 checksum characters is an
/// error. The split is at the LAST `#` (`rpartition`).
///
/// # Errors
/// [`DescriptorError::ChecksumFormat`].
pub fn split_checksum(text: &str) -> Result<(&str, Option<&str>), DescriptorError> {
    let Some(pos) = text.rfind('#') else {
        return Ok((text, None));
    };
    let body = text.get(..pos).ok_or(DescriptorError::ChecksumFormat)?;
    let check = text
        .get(pos.checked_add(1).ok_or(DescriptorError::ChecksumFormat)?..)
        .ok_or(DescriptorError::ChecksumFormat)?;
    if check.chars().count() != 8 || check.chars().any(|c| !CHECKSUM_CHARSET.contains(c)) {
        return Err(DescriptorError::ChecksumFormat);
    }
    Ok((body, Some(check)))
}

// ---------------------------------------------------------------------------------------------- public keys

/// The secp256k1 field prime, big-endian.
const FIELD_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFC, 0x2F,
];

fn trim_text(s: &str) -> &str {
    s.trim_matches(is_text_space)
}

fn hex_digit(c: char) -> Option<u8> {
    u8::try_from(c.to_digit(16)?).ok()
}

/// `parse_pubkey_hex`: a public key given as hex, checked completely (length, prefix byte, point on the curve).
///
/// # Errors
/// The exact reason, as a [`DescriptorError`].
pub fn parse_pubkey_hex(text: &str) -> Result<Vec<u8>, DescriptorError> {
    let s = trim_text(text);
    if s.is_empty() {
        return Err(DescriptorError::KeyEmpty);
    }
    // `[0-9a-fA-F]` only: ASCII (`char::to_digit` accepts exactly these for radix 16).
    let digits: Vec<u8> = s
        .chars()
        .map(hex_digit)
        .collect::<Option<Vec<u8>>>()
        .ok_or(DescriptorError::KeyNotHex)?;
    if !digits.len().is_multiple_of(2) {
        return Err(DescriptorError::KeyOddDigits);
    }
    let raw: Vec<u8> = digits
        .chunks(2)
        .map(|p| match p {
            [hi, lo] => hi.wrapping_mul(16).wrapping_add(*lo),
            _ => 0,
        })
        .collect();
    let first = raw.first().copied().unwrap_or(0);
    match raw.len() {
        33 => {
            if first != 0x02 && first != 0x03 {
                return Err(DescriptorError::CompressedPrefix(first));
            }
        }
        65 => {
            if first == 0x06 || first == 0x07 {
                return Err(DescriptorError::Hybrid);
            }
            if first != 0x04 {
                return Err(DescriptorError::UncompressedPrefix(first));
            }
        }
        n => return Err(DescriptorError::KeyLength(n, digits.len())),
    }
    let p = BigUint::from_bytes_be(&FIELD_P);
    let x = BigUint::from_bytes_be(raw.get(1..33).ok_or(DescriptorError::NotOnCurve)?);
    if x >= p {
        return Err(DescriptorError::XOutsideField);
    }
    let rhs = (&x * &x * &x + BigUint::from(7u32)) % &p;
    if raw.len() == 33 {
        // y = rhs^((p+1)/4) mod p is a square root of rhs exactly when rhs is a quadratic residue (p = 3 mod 4).
        let exp = (&p + BigUint::from(1u32)) / BigUint::from(4u32);
        let y = rhs.modpow(&exp, &p);
        if (&y * &y) % &p != rhs {
            return Err(DescriptorError::NotOnCurve);
        }
    } else {
        let y = BigUint::from_bytes_be(raw.get(33..).ok_or(DescriptorError::NotOnCurve)?);
        if y >= p || (&y * &y) % &p != rhs {
            return Err(DescriptorError::NotOnCurve);
        }
    }
    Ok(raw)
}

/// `is_compressed_pubkey`.
#[must_use]
pub fn is_compressed_pubkey(pubkey: &[u8]) -> bool {
    pubkey.len() == 33
}

/// `p2pk_script`: `<push pubkey> OP_CHECKSIG` (35 bytes for a compressed key, 67 for an uncompressed one).
///
/// # Errors
/// [`DescriptorError::ScriptKeyLength`] for a key that is not 33 or 65 bytes.
pub fn p2pk_script(pubkey: &[u8]) -> Result<Vec<u8>, DescriptorError> {
    let len = u8::try_from(pubkey.len()).map_err(|_| DescriptorError::ScriptKeyLength)?;
    if len != 33 && len != 65 {
        return Err(DescriptorError::ScriptKeyLength);
    }
    let mut s = Vec::with_capacity(pubkey.len().saturating_add(2));
    s.push(len);
    s.extend_from_slice(pubkey);
    s.push(0xac);
    Ok(s)
}

/// `pubkey_from_p2pk_script`: the key of a P2PK scriptPubKey, or `None` (shape only, no curve check).
#[must_use]
pub fn pubkey_from_p2pk_script(script: &[u8]) -> Option<Vec<u8>> {
    let last = script.last().copied()?;
    let first = script.first().copied()?;
    let second = script.get(1).copied()?;
    let shape_ok = match script.len() {
        35 => first == 0x21 && last == 0xac && (second == 0x02 || second == 0x03),
        67 => first == 0x41 && last == 0xac && second == 0x04,
        _ => false,
    };
    if !shape_ok {
        return None;
    }
    script
        .get(1..script.len().checked_sub(1)?)
        .map(<[u8]>::to_vec)
}

/// `p2pk_address`: the canonical text of a P2PK "address", `pk(<lower-case hex>)`.
#[must_use]
pub fn p2pk_address(pubkey: &[u8]) -> String {
    let mut out = String::from("pk(");
    for b in pubkey {
        out.push_str(&format!("{b:02x}"));
    }
    out.push(')');
    out
}

// ---------------------------------------------------------------------------------------------- Pay To input

/// `PK_WORD`: `^pk\s*\(` case-insensitive, Unicode (U+212A KELVIN SIGN counts as `k`), on an already stripped text.
fn starts_with_pk_word(s: &str) -> bool {
    super::address::starts_with_pk_word(s)
}

/// `parse_p2pk_input`: the public key of a P2PK destination typed as `pk(<public_key_hex>)` (optionally followed by
/// `#checksum`, which must then be right) or as `<public_key_hex>`.
///
/// That case cannot be reached: the text is stripped first, and a body ending in a newline can only come from a text with a
/// `#`, whose checksum then fails (a newline is not in the descriptor charset) before the pattern is tried.
///
/// # Errors
/// The exact reason, as a [`DescriptorError`].
pub fn parse_p2pk_input(text: &str) -> Result<Vec<u8>, DescriptorError> {
    let s = trim_text(text);
    if s.is_empty() {
        return Err(DescriptorError::EnterKey);
    }
    if starts_with_pk_word(s) {
        let (body, check) = split_checksum(s)?;
        if let Some(check) = check {
            if descriptor_checksum(body).as_deref() != Some(check) {
                return Err(DescriptorError::ChecksumWrong);
            }
        }
        let inner = body
            .strip_prefix("pk(")
            .and_then(|r| r.strip_suffix(')'))
            .ok_or(DescriptorError::WriteAs)?;
        if inner.contains('(') || inner.contains(')') {
            return Err(DescriptorError::InnerParens);
        }
        return parse_pubkey_hex(inner);
    }
    parse_pubkey_hex(s)
}


/// The result of `descriptor_info`: `{descriptor, checksum, isrange, issolvable, hasprivatekeys}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorInfo {
    /// The canonical descriptor with its `#checksum`.
    pub descriptor: String,
    pub checksum: String,
    /// Always false: ranges are refused.
    pub is_range: bool,
    pub is_solvable: bool,
    pub has_private_keys: bool,
}

fn quoted_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        if c == quote || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push(quote);
    out
}

/// The text never holds a newline here (the charset check has run), so the `$` subtlety does not arise.
fn split_function(body: &str) -> Option<(&str, &str)> {
    let open = body.find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))?;
    if open == 0 || body.get(open..=open) != Some("(") || !body.ends_with(')') {
        return None;
    }
    let name = body.get(..open)?;
    let inner = body.get(open.checked_add(1)?..body.len().checked_sub(1)?)?;
    Some((name, inner))
}

fn is_hex_text(t: &str) -> bool {
    !t.is_empty() && t.chars().all(|c| c.is_ascii_hexdigit())
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn strip_private_key(token: &str) -> Result<(String, bool), String> {
    let token = trim_text(token);
    if is_hex_text(token) {
        return parse_pubkey_hex(token)
            .map(|k| (hex_lower(&k), false))
            .map_err(|e| e.message());
    }
    let parsed = parse_private_key(token).map_err(|e| {
        format!(
            "Not a public key and not a private key either: {}",
            e.message()
        )
    })?;
    if parsed.source != KeySource::Wif {
        return Err("A private key inside a descriptor must be in WIF form.".to_string());
    }
    let pubkey = pubkey_from_private(&parsed.key, parsed.compressed)
        .ok_or_else(|| "A private key inside a descriptor must be in WIF form.".to_string())?;
    Ok((hex_lower(&pubkey), true))
}

/// `key_part` of `descriptor_info`: one key token, written back as a public key in lower-case hex.
fn key_part(token: &str, had_private: &mut bool) -> Result<String, String> {
    if token.chars().any(|c| "[]/*".contains(c)) {
        return Err(
            "Key origins, derivation paths and ranges are not supported; give a single public key."
                .to_string(),
        );
    }
    let head4: String = token.chars().take(4).collect::<String>().to_lowercase();
    let head2: String = token.chars().take(2).collect();
    if matches!(head4.as_str(), "xpub" | "xprv" | "tpub" | "tprv") || head2 == "tp" || head2 == "xp"
    {
        return Err(
            "Extended keys (xpub / xprv) are not supported here; give a single public key."
                .to_string(),
        );
    }
    let (pubkey, was_private) = strip_private_key(token)?;
    *had_private = *had_private || was_private;
    Ok(pubkey)
}

const WPKH_NEEDS_COMPRESSED: &str =
    "wpkh() needs a compressed public key (SegWit does not allow uncompressed keys).";

/// `descriptor_info`: the analysis of a descriptor (with or without `#checksum`), on the main network.
///
/// # Errors
pub fn descriptor_info(text: &str) -> Result<DescriptorInfo, String> {
    let s = trim_text(text);
    if s.is_empty() {
        return Err("Descriptor is empty.".to_string());
    }
    let (body, given) = split_checksum(s).map_err(|e| e.message())?;
    if expand(body).is_none() {
        return Err(
            "The descriptor contains a character that is not allowed in a descriptor.".to_string(),
        );
    }
    let computed = descriptor_checksum(body).unwrap_or_default();
    if let Some(given) = given {
        if computed != given {
            return Err(format!(
                "Provided checksum '{given}' does not match computed checksum '{computed}'."
            ));
        }
    }
    let mut had_private = false;
    let mut solvable = true;
    let Some((func, inner)) = split_function(body) else {
        return Err(format!(
            "'{body}' is not a descriptor: expected a function such as pk(KEY)."
        ));
    };
    let canonical = match func {
        "pk" => format!("pk({})", key_part(inner, &mut had_private)?),
        "pkh" => format!("pkh({})", key_part(inner, &mut had_private)?),
        "wpkh" => {
            let pubkey = key_part(inner, &mut had_private)?;
            if pubkey.len() != 66 {
                return Err(WPKH_NEEDS_COMPRESSED.to_string());
            }
            format!("wpkh({pubkey})")
        }
        "sh" => {
            let Some(("wpkh", wp_inner)) = split_function(inner) else {
                return Err("Only sh(wpkh(KEY)) is supported inside sh().".to_string());
            };
            let pubkey = key_part(wp_inner, &mut had_private)?;
            if pubkey.len() != 66 {
                return Err(WPKH_NEEDS_COMPRESSED.to_string());
            }
            format!("sh(wpkh({pubkey}))")
        }
        "addr" => {
            let valid = match validate_address(inner, &Network::MAINNET) {
                Validation::Valid(d) => d.kind != AddressKind::P2pk,
                _ => false,
            };
            if !valid {
                return Err(format!("Address is not valid: {}", quoted_str(inner)));
            }
            solvable = false;
            format!("addr({inner})")
        }
        "raw" => {
            if !is_hex_text(inner) || inner.len() % 2 != 0 {
                return Err("raw() needs an even number of hex digits.".to_string());
            }
            solvable = false;
            format!("raw({})", inner.to_ascii_lowercase())
        }
        other => {
            return Err(format!(
                "Unsupported descriptor function '{other}'. Supported: pk, pkh, wpkh, sh(wpkh), addr, raw."
            ));
        }
    };
    let checksum = descriptor_checksum(&canonical).ok_or_else(|| {
        "The descriptor contains a character that is not allowed in a descriptor.".to_string()
    })?;
    Ok(DescriptorInfo {
        descriptor: format!("{canonical}#{checksum}"),
        checksum,
        is_range: false,
        is_solvable: solvable,
        has_private_keys: had_private,
    })
}
