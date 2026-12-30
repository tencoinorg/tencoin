// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Pure (R8): no I/O. Not constant time and not meant to handle secrets in production code paths.

use super::address::{b58_decode, is_text_space};
use super::hash::sha256d;
use super::params::WIF_VERSION;
use num_bigint::BigUint;
use num_traits::Zero;

const ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// Where the key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Wif,
    Hex,
}

/// `ParsedPrivateKey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPrivateKey {
    pub key: [u8; 32],
    pub compressed: bool,
    pub source: KeySource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateKeyError {
    Empty,
    /// All-hex text of another length (the number of characters).
    HexLength(usize),
    NotKey,
    NotBase58,
    TooShort,
    Checksum,
    /// A version byte of a known other network (its name).
    ForeignNetwork(&'static str),
    /// Any other version byte.
    OtherVersion(u8),
    BadLength,
    OutOfRange,
}

impl PrivateKeyError {
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Empty => "Enter the private key (WIF or 64 hex digits).".to_string(),
            Self::HexLength(n) => format!(
                "A hex private key must be exactly 64 hex digits (32 bytes); this one has {n}."
            ),
            Self::NotKey => "This is not a private key. Enter a WIF key (Base58, 51-52 characters) or exactly 64 hex digits.".to_string(),
            Self::NotBase58 => "This is not a valid Base58 string, so it cannot be a WIF private key.".to_string(),
            Self::TooShort => "This WIF private key is too short.".to_string(),
            Self::Checksum => "The WIF checksum is wrong: the key was mistyped or damaged.".to_string(),
            Self::ForeignNetwork(name) => format!(
                "This key belongs to another network ({name}), not Tencoin. It was not imported."
            ),
            Self::OtherVersion(v) => format!(
                "This key belongs to another network (WIF version byte 0x{v:02x}), not Tencoin. It was not imported."
            ),
            Self::BadLength => "This WIF key has an unexpected length / compression flag, so it cannot be used.".to_string(),
            Self::OutOfRange => "This is not a valid private key: its value is outside the allowed range of the secp256k1 curve (it must be at least 1 and less than the curve order).".to_string(),
        }
    }
}

/// `FOREIGN_WIF_VERSIONS` without the active version (never reported as foreign: it is accepted before this lookup).
const fn foreign_network(version: u8) -> Option<&'static str> {
    match version {
        0xEF => Some("Bitcoin testnet / regtest"),
        0xB0 => Some("Litecoin"),
        0x9E => Some("Dogecoin"),
        0xCC => Some("Dash"),
        _ => None,
    }
}

fn is_hex_char(c: char) -> bool {
    c.is_ascii_hexdigit()
}

fn is_base58_char(c: char) -> bool {
    matches!(c, '1'..='9' | 'A'..='H' | 'J'..='N' | 'P'..='Z' | 'a'..='k' | 'm'..='z')
}

fn check_range(key: &[u8]) -> Result<(), PrivateKeyError> {
    let k = BigUint::from_bytes_be(key);
    if k.is_zero() || k >= BigUint::from_bytes_be(&ORDER_N) {
        return Err(PrivateKeyError::OutOfRange);
    }
    Ok(())
}

fn key_32(bytes: &[u8]) -> Result<[u8; 32], PrivateKeyError> {
    bytes.try_into().map_err(|_| PrivateKeyError::BadLength)
}

/// `parse_private_key`.
///
/// # Errors
/// The reason, as a [`PrivateKeyError`].
pub fn parse_private_key(text: &str) -> Result<ParsedPrivateKey, PrivateKeyError> {
    let s = text.trim_matches(is_text_space);
    if s.is_empty() {
        return Err(PrivateKeyError::Empty);
    }
    let chars = s.chars().count();
    if chars == 64 && s.chars().all(is_hex_char) {
        let raw: Vec<u8> = s
            .as_bytes()
            .chunks(2)
            .map(|p| match p {
                [hi, lo] => {
                    let d = |b: u8| {
                        char::from(b)
                            .to_digit(16)
                            .and_then(|v| u8::try_from(v).ok())
                            .unwrap_or(0)
                    };
                    d(*hi).wrapping_mul(16).wrapping_add(d(*lo))
                }
                _ => 0,
            })
            .collect();
        check_range(&raw)?;
        return Ok(ParsedPrivateKey {
            key: key_32(&raw)?,
            compressed: true,
            source: KeySource::Hex,
        });
    }
    if s.chars().all(is_hex_char) {
        return Err(PrivateKeyError::HexLength(chars));
    }
    if !s.chars().all(is_base58_char) {
        return Err(PrivateKeyError::NotKey);
    }
    let raw = b58_decode(s).map_err(|_| PrivateKeyError::NotBase58)?;
    if raw.len() < 5 {
        return Err(PrivateKeyError::TooShort);
    }
    let split = raw.len().saturating_sub(4);
    let (body, checksum) = raw.split_at(split);
    if sha256d(body).get(..4) != Some(checksum) {
        return Err(PrivateKeyError::Checksum);
    }
    let (version, payload) = match body.split_first() {
        Some((v, rest)) => (*v, rest),
        None => return Err(PrivateKeyError::TooShort),
    };
    if version != WIF_VERSION {
        return Err(foreign_network(version).map_or(
            PrivateKeyError::OtherVersion(version),
            PrivateKeyError::ForeignNetwork,
        ));
    }
    let (key, compressed): (&[u8], bool) = if payload.len() == 33 && payload.last() == Some(&0x01) {
        (payload.get(..32).ok_or(PrivateKeyError::BadLength)?, true)
    } else if payload.len() == 32 {
        (payload, false)
    } else {
        return Err(PrivateKeyError::BadLength);
    };
    check_range(key)?;
    Ok(ParsedPrivateKey {
        key: key_32(key)?,
        compressed,
        source: KeySource::Wif,
    })
}
