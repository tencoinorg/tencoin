// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Pure: no I/O, no clock, no randomness (R8).
//!
//! `destination_error` and `normalize_destination` are at the end of this file. `descriptor_info` (the `getdescriptorinfo` RPC)
//! is not here (see `descriptors.rs`).

use num_bigint::BigUint;
use num_traits::Zero;

use super::descriptors::{
    is_compressed_pubkey as _is_compressed, p2pk_address, p2pk_script, parse_p2pk_input,
    parse_pubkey_hex, DescriptorError,
};
use super::hash::sha256d;
use super::{params, params_testnet};

/// The three constants a network contributes to addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub p2pkh_version: u8,
    pub p2sh_version: u8,
    pub hrp: &'static str,
}

impl Network {
    pub const MAINNET: Network = Network {
        p2pkh_version: params::P2PKH_VERSION,
        p2sh_version: params::P2SH_VERSION,
        hrp: params::HRP,
    };
    /// The owner's testnet: 0x7F, 0x01, "tt".
    pub const TESTNET: Network = Network {
        p2pkh_version: params_testnet::TESTNET_P2PKH_VERSION,
        p2sh_version: params_testnet::TESTNET_P2SH_VERSION,
        hrp: params_testnet::TESTNET_HRP,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    OutOfDomain,
    UnknownAddressType,
    InvalidAddress,
}


/// It is NOT `char::is_whitespace`: it also contains U+001C to U+001F.
#[must_use]
pub fn is_text_space(c: char) -> bool {
    matches!(u32::from(c),
        0x09..=0x0D | 0x1C..=0x20 | 0x85 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000)
}

fn trim_text(s: &str) -> &str {
    s.trim_matches(is_text_space)
}

fn trim_end_text(s: &str) -> &str {
    s.trim_end_matches(is_text_space)
}

// ---------------------------------------------------------------------------------------------- Base58

const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Why `crypto.decode_base58` raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base58Error {
    NonAscii,
    InvalidCharacter(char),
}

impl Base58Error {
    #[must_use]
    pub fn error_kind(self) -> &'static str {
        match self {
            Base58Error::NonAscii => "UnicodeEncodeError",
            Base58Error::InvalidCharacter(_) => "ValueError",
        }
    }

    /// `None` for `NonAscii`, whose message names positions and is not reproduced.
    #[must_use]
    pub fn value_error_message(self) -> Option<String> {
        match self {
            Base58Error::NonAscii => None,
            Base58Error::InvalidCharacter(c) => {
                Some(format!("Invalid character {}", quoted_ascii_char(c)))
            }
        }
    }
}

fn quoted_ascii_char(c: char) -> String {
    match c {
        '\'' => "\"'\"".to_string(),
        '\\' => "'\\\\'".to_string(),
        '\n' => "'\\n'".to_string(),
        '\r' => "'\\r'".to_string(),
        '\t' => "'\\t'".to_string(),
        c if u32::from(c) < 0x20 || u32::from(c) == 0x7F => format!("'\\x{:02x}'", u32::from(c)),
        c => format!("'{c}'"),
    }
}

/// `crypto.encode_base58` = `base58.b58encode`: each leading zero byte becomes `'1'`, the rest is the big-endian
/// integer in base 58 (nothing for zero).
#[must_use]
pub fn b58_encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|b| **b == 0).count();
    let rest = data.get(zeros..).unwrap_or(&[]);
    let acc = BigUint::from_bytes_be(rest);
    let mut out = String::new();
    for _ in 0..zeros {
        out.push('1');
    }
    if !acc.is_zero() {
        for d in acc.to_radix_be(58) {
            if let Some(b) = B58_ALPHABET.get(usize::from(d)) {
                out.push(char::from(*b));
            }
        }
    }
    out
}

/// # Errors
/// [`Base58Error::NonAscii`] when the stripped text has a non-ASCII character (checked before any alphabet check),
/// otherwise [`Base58Error::InvalidCharacter`] for the first character outside the alphabet.
pub fn b58_decode(text: &str) -> Result<Vec<u8>, Base58Error> {
    let s = trim_end_text(text);
    if !s.is_ascii() {
        return Err(Base58Error::NonAscii);
    }
    let zeros = s.bytes().take_while(|b| *b == b'1').count();
    let mut digits: Vec<u8> = Vec::new();
    for c in s.chars().skip(zeros) {
        let pos = u8::try_from(c)
            .ok()
            .and_then(|b| B58_ALPHABET.iter().position(|a| *a == b))
            .and_then(|p| u8::try_from(p).ok());
        match pos {
            Some(d) => digits.push(d),
            None => return Err(Base58Error::InvalidCharacter(c)),
        }
    }
    let mut out = vec![0u8; zeros];
    if !digits.is_empty() {
        if let Some(acc) = BigUint::from_radix_be(&digits, 58) {
            if !acc.is_zero() {
                out.extend(acc.to_bytes_be());
            }
        }
    }
    Ok(out)
}

#[must_use]
pub fn hash160_to_p2pkh_address(hash160: &[u8], net: &Network) -> String {
    base58check(net.p2pkh_version, hash160)
}

/// `hash160_to_p2sh_address`.
#[must_use]
pub fn hash160_to_p2sh_address(hash160: &[u8], net: &Network) -> String {
    base58check(net.p2sh_version, hash160)
}

fn base58check(version: u8, payload: &[u8]) -> String {
    let mut buf = Vec::with_capacity(payload.len().saturating_add(5));
    buf.push(version);
    buf.extend_from_slice(payload);
    let ck = sha256d(&buf);
    buf.extend(ck.iter().take(4));
    b58_encode(&buf)
}

#[must_use]
pub fn decode_base58_address(text: &str) -> Option<(u8, [u8; 20])> {
    let d = b58_decode(text).ok()?;
    if d.len() != 25 {
        return None;
    }
    let body = d.get(..21)?;
    let checksum = d.get(21..25)?;
    let expected = sha256d(body);
    if expected.get(..4)? != checksum {
        return None;
    }
    let version = *body.first()?;
    let payload: [u8; 20] = body.get(1..21)?.try_into().ok()?;
    Some((version, payload))
}

// ---------------------------------------------------------------------------------------------- Bech32

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATORS: [(u32, u32); 5] = [
    (1, 0x3b6a_57b2),
    (2, 0x2650_8e6d),
    (4, 0x1ea1_19fa),
    (8, 0x3d42_33dd),
    (16, 0x2a14_62b3),
];

fn shl(x: u32, n: u32) -> u32 {
    x.checked_shl(n).unwrap_or(0)
}

fn shr(x: u32, n: u32) -> u32 {
    x.checked_shr(n).unwrap_or(0)
}

fn bech32_polymod(values: &[u32]) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ *v;
        for (mask, generator) in BECH32_GENERATORS {
            if top & mask != 0 {
                chk ^= generator;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u32> {
    let mut v: Vec<u32> = hrp.chars().map(|c| u32::from(c) >> 5).collect();
    v.push(0);
    v.extend(hrp.chars().map(|c| u32::from(c) & 31));
    v
}

fn hrp_is_encodable(hrp: &str) -> bool {
    hrp.chars().all(|c| (33..=126).contains(&u32::from(c)))
}

/// `bech32_encode`: `hrp + "1" + data + 6-digit checksum`. `data` are 5-bit values.
///
/// # Errors
/// [`AddressError::OutOfDomain`] for a value above 31 or an HRP character outside printable ASCII (33 to 126).
pub fn bech32_encode(hrp: &str, data: &[u8]) -> Result<String, AddressError> {
    if !hrp_is_encodable(hrp) || data.iter().any(|d| *d > 31) {
        return Err(AddressError::OutOfDomain);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend(data.iter().map(|d| u32::from(*d)));
    values.extend([0u32; 6]);
    let polymod = bech32_polymod(&values) ^ 1;
    let mut out = String::from(hrp);
    out.push('1');
    let checksum = [25u32, 20, 15, 10, 5, 0]
        .into_iter()
        .map(|sh| shr(polymod, sh) & 31);
    for d in data.iter().map(|d| u32::from(*d)).chain(checksum) {
        let idx = usize::try_from(d).map_err(|_| AddressError::OutOfDomain)?;
        let c = BECH32_CHARSET.get(idx).ok_or(AddressError::OutOfDomain)?;
        out.push(char::from(*c));
    }
    Ok(out)
}

/// `bech32_decode`: `(lower-cased HRP, witness program bytes)`, or `None`.
///
/// An empty program is returned as an empty vector.
#[must_use]
pub fn bech32_decode(text: &str) -> Option<(String, Vec<u8>)> {
    if text.is_empty() || text.chars().any(|c| !(33..=126).contains(&u32::from(c))) {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let pos = lower.rfind('1')?;
    if pos < 1 || pos.checked_add(7)? > lower.len() {
        return None;
    }
    let hrp = lower.get(..pos)?;
    let data_chars = lower.get(pos.checked_add(1)?..)?;
    let mut data: Vec<u8> = Vec::with_capacity(data_chars.len());
    for ch in data_chars.bytes() {
        let idx = BECH32_CHARSET.iter().position(|c| *c == ch)?;
        data.push(u8::try_from(idx).ok()?);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend(data.iter().map(|d| u32::from(*d)));
    if bech32_polymod(&values) != 1 {
        return None;
    }
    let keep = data.len().checked_sub(6)?;
    let no_checksum = data.get(..keep)?;
    if no_checksum.is_empty() {
        return None;
    }
    let program5 = no_checksum.get(1..)?;
    let program = convert_5_to_8_no_pad(program5)?;
    Some((hrp.to_string(), program))
}

/// `convert_bits(data, 5, 8, False)`: `None` when a value is above 31 or stray bits remain.
#[must_use]
pub fn convert_5_to_8_no_pad(data: &[u8]) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for value in data {
        if *value > 31 {
            return None;
        }
        acc = (shl(acc, 5) | u32::from(*value)) & 0x0fff;
        bits = bits.checked_add(5)?;
        while bits >= 8 {
            bits = bits.checked_sub(8)?;
            out.push(u8::try_from(shr(acc, bits) & 0xff).ok()?);
        }
    }
    if bits >= 5 || shl(acc, 8u32.checked_sub(bits)?) & 0xff != 0 {
        return None;
    }
    Some(out)
}

/// Regroups 8-bit bytes into 5-bit values; never fails for bytes.
#[must_use]
pub fn convert_8_to_5_pad(data: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for value in data {
        acc = (shl(acc, 8) | u32::from(*value)) & 0x0fff;
        bits = bits.saturating_add(8);
        while bits >= 5 {
            bits = bits.saturating_sub(5);
            out.push(u8::try_from(shr(acc, bits) & 31).unwrap_or(0));
        }
    }
    if bits != 0 {
        out.push(u8::try_from(shl(acc, 5u32.saturating_sub(bits)) & 31).unwrap_or(0));
    }
    out
}

/// `hash160_to_bech32_tc(hash160, hrp, witver)`: the witness version is one 5-bit value in front of the regrouped bytes.
///
/// # Errors
/// [`AddressError::OutOfDomain`] for `witver` above 31 or an HRP outside printable ASCII.
pub fn hash160_to_bech32(hash160: &[u8], hrp: &str, witver: u8) -> Result<String, AddressError> {
    if witver > 31 {
        return Err(AddressError::OutOfDomain);
    }
    let mut data = vec![witver];
    data.extend(convert_8_to_5_pad(hash160));
    bech32_encode(hrp, &data)
}

// ---------------------------------------------------------------------------------------------- classification

/// The four address types the non-P2PK part of `validate_address` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressKind {
    P2pkh,
    P2sh,
    P2wpkh,
    P2wsh,
    /// `pk(<hex>)` or a bare public key; the payload is the public key (33 or 65 bytes).
    P2pk,
}

/// A valid address: its type and the 20 (hash160) or 32 (witness program) byte payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAddress {
    pub kind: AddressKind,
    pub program: Vec<u8>,
}

/// The result of `validate_address`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validation {
    /// Valid; for [`AddressKind::P2pk`] the program is the public key.
    Valid(DecodedAddress),
    P2pkError(DescriptorError),
    Invalid,
}

impl DecodedAddress {
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self.kind {
            AddressKind::P2pkh => "p2pkh",
            AddressKind::P2sh => "p2sh",
            AddressKind::P2wpkh => "p2wpkh",
            AddressKind::P2wsh => "p2wsh",
            AddressKind::P2pk => "p2pk",
        }
    }

    /// `iscompressed` of a P2PK result.
    #[must_use]
    pub fn is_compressed(&self) -> bool {
        _is_compressed(&self.program)
    }
}

/// `descriptors.looks_like_p2pk_input`: after `strip()`, the text starts with `pk`, optional whitespace and `(`
/// (case-insensitive, Unicode: U+212A KELVIN SIGN counts as `k`), or it has 66 or 130 characters and no ASCII space.
#[must_use]
pub fn looks_like_p2pk_input(text: &str) -> bool {
    let s = trim_text(text);
    if starts_with_pk_word(s) {
        return true;
    }
    let n = s.chars().count();
    (n == 66 || n == 130) && !s.contains(' ')
}

pub(super) fn starts_with_pk_word(s: &str) -> bool {
    let mut it = s.chars();
    if !matches!(it.next(), Some('p' | 'P')) {
        return false;
    }
    if !matches!(it.next(), Some('k' | 'K' | '\u{212A}')) {
        return false;
    }
    for c in it {
        if c == '(' {
            return true;
        }
        if !is_text_space(c) {
            return false;
        }
    }
    false
}

/// `validate_address`, non-P2PK part.
#[must_use]
pub fn validate_address(text: &str, net: &Network) -> Validation {
    if looks_like_p2pk_input(text) {
        return match parse_p2pk_input(text) {
            Ok(pubkey) => Validation::Valid(DecodedAddress {
                kind: AddressKind::P2pk,
                program: pubkey,
            }),
            Err(e) => Validation::P2pkError(e),
        };
    }
    if let Some((version, payload)) = decode_base58_address(text) {
        let kind = if version == net.p2pkh_version {
            Some(AddressKind::P2pkh)
        } else if version == net.p2sh_version {
            Some(AddressKind::P2sh)
        } else {
            None
        };
        return match kind {
            Some(kind) => Validation::Valid(DecodedAddress {
                kind,
                program: payload.to_vec(),
            }),
            None => Validation::Invalid,
        };
    }
    if let Some((hrp, data)) = bech32_decode(text) {
        if hrp == net.hrp {
            let kind = match data.len() {
                20 => Some(AddressKind::P2wpkh),
                32 => Some(AddressKind::P2wsh),
                _ => None,
            };
            if let Some(kind) = kind {
                return Validation::Valid(DecodedAddress {
                    kind,
                    program: data,
                });
            }
        }
    }
    Validation::Invalid
}

/// The result of `script_for_address`, non-P2PK part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptLookup {
    Script(Vec<u8>),
    NotAnAddress,
}

/// `script_for_address`, non-P2PK part. Unlike `validate_address`, a Base58 text with an unknown version byte falls through to
/// the Bech32 attempt.
#[must_use]
pub fn script_for_address(text: &str, net: &Network) -> ScriptLookup {
    if looks_like_p2pk_input(text) {
        return match parse_p2pk_input(text).and_then(|k| p2pk_script(&k)) {
            Ok(script) => ScriptLookup::Script(script),
            Err(_) => ScriptLookup::NotAnAddress,
        };
    }
    if let Some((version, payload)) = decode_base58_address(text) {
        if version == net.p2pkh_version {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(&payload);
            s.extend_from_slice(&[0x88, 0xac]);
            return ScriptLookup::Script(s);
        }
        if version == net.p2sh_version {
            let mut s = vec![0xa9, 0x14];
            s.extend_from_slice(&payload);
            s.push(0x87);
            return ScriptLookup::Script(s);
        }
    }
    if let Some((hrp, data)) = bech32_decode(text) {
        if hrp == net.hrp {
            match data.len() {
                20 => {
                    let mut s = vec![0x00, 0x14];
                    s.extend_from_slice(&data);
                    return ScriptLookup::Script(s);
                }
                32 => {
                    let mut s = vec![0x00, 0x20];
                    s.extend_from_slice(&data);
                    return ScriptLookup::Script(s);
                }
                _ => {}
            }
        }
    }
    ScriptLookup::NotAnAddress
}

/// `decode_address`, non-P2PK part.
///
/// # Errors
pub fn decode_address(text: &str, net: &Network) -> Result<(AddressKind, Vec<u8>), AddressError> {
    match validate_address(text, net) {
        Validation::Invalid | Validation::P2pkError(_) => Err(AddressError::InvalidAddress),
        Validation::Valid(d) => Ok((d.kind, d.program)),
    }
}

/// The three types `hash160_to_address` accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressType {
    P2pkh,
    P2sh,
    P2wpkh,
}

impl AddressType {
    #[must_use]
    pub fn parse(s: &str) -> Option<AddressType> {
        match s {
            "p2pkh" => Some(AddressType::P2pkh),
            "p2sh" => Some(AddressType::P2sh),
            "p2wpkh" => Some(AddressType::P2wpkh),
            _ => None,
        }
    }
}

/// `hash160_to_address`.
///
/// # Errors
/// [`AddressError::OutOfDomain`] when the network's HRP cannot be encoded.
pub fn hash160_to_address(
    hash160: &[u8],
    ty: AddressType,
    net: &Network,
) -> Result<String, AddressError> {
    match ty {
        AddressType::P2pkh => Ok(hash160_to_p2pkh_address(hash160, net)),
        AddressType::P2sh => Ok(hash160_to_p2sh_address(hash160, net)),
        AddressType::P2wpkh => hash160_to_bech32(hash160, net.hrp, 0),
    }
}

/// `extract_hash160_from_script`. Only the length and the leading bytes are checked, not the trailing opcodes: a 25-byte script
/// `76 a9 14 <20 bytes> xx yy` is accepted for any `xx yy`.
#[must_use]
pub fn extract_hash160_from_script(script: &[u8]) -> Option<[u8; 20]> {
    let slice = match (script.len(), script.get(..3), script.get(..2)) {
        (25, Some([0x76, 0xa9, 0x14]), _) => script.get(3..23)?,
        (23, _, Some([0xa9, 0x14])) => script.get(2..22)?,
        (22, _, Some([0x00, 0x14])) => script.get(2..22)?,
        _ => return None,
    };
    slice.try_into().ok()
}

// ---------------------------------------------------------------------------------------------- destinations

/// Why `destination_error` refuses a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationError {
    /// Blank text.
    Empty,
    /// A P2PK parser reason (from `validate_address`'s `error`, or from the hex-only public-key test).
    Key(DescriptorError),
    /// "That doesn't look like a valid address."
    NotAnAddress,
}

impl DestinationError {
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Empty => {
                "Enter an address, or a public key as pk(<public_key_hex>) or <public_key_hex>."
                    .to_string()
            }
            Self::Key(e) => e.message(),
            Self::NotAnAddress => "That doesn't look like a valid address.".to_string(),
        }
    }
}

/// `destination_error`: `None` when `text` is a usable destination (an address, `pk(<hex>)` or a bare public key), else the
/// reason. A text that is plain hexadecimal is judged as a public key (so a mistyped key says what is wrong with it).
#[must_use]
pub fn destination_error(text: &str, net: &Network) -> Option<DestinationError> {
    let s = trim_text(text);
    if s.is_empty() {
        return Some(DestinationError::Empty);
    }
    match validate_address(s, net) {
        Validation::Valid(_) => return None,
        Validation::P2pkError(e) => return Some(DestinationError::Key(e)),
        Validation::Invalid => {}
    }
    // `s` has no trailing newline after the strip).
    if s.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Err(e) = parse_pubkey_hex(s) {
            return Some(DestinationError::Key(e));
        }
    }
    Some(DestinationError::NotAnAddress)
}

/// `normalize_destination`: a P2PK input becomes the canonical `pk(<lower-case hex>)`; every other text is only
/// stripped. Independent of the network.
///
/// # Errors
pub fn normalize_destination(text: &str) -> Result<String, DescriptorError> {
    let s = trim_text(text);
    if looks_like_p2pk_input(s) {
        return parse_p2pk_input(s).map(|k| p2pk_address(&k));
    }
    Ok(s.to_string())
}
