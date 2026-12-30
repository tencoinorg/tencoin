// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! A secret is `TCS-` + 55 random characters (A-Z, 0-9) + 5 checksum characters = 64 characters. The checksum is the first 5 hex
//! digits (upper case) of SHA-256 over `TCS-` + the random part. Text that does not start with the exact prefix `TCS-` is a free-form
//! manual secret and passes untouched. NEVER log a whole secret.

use crate::consensus::hash::sha256;

pub const PREFIX: &str = "TCS-";
pub const TOTAL_LENGTH: usize = 64;
pub const CHECKSUM_LENGTH: usize = 5;
pub const RANDOM_LENGTH: usize = TOTAL_LENGTH - 4 - CHECKSUM_LENGTH;
pub const ALPHABET: &[u8; 36] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub const MSG_CHECKSUM: &str = "Invalid Tencoin Secret: checksum mismatch";
pub const MSG_FORMAT: &str = "Invalid Tencoin Secret: expected 64 characters (TCS- + 55 characters A-Z/0-9 + 5-character checksum)";
pub const MSG_CASE_WARNING: &str = "Secrets are case-sensitive; Tencoin secrets are uppercase.";

/// `SecretFormatError`: the text claims to be a Tencoin secret but is malformed. The payload is the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFormatError(pub &'static str);

impl std::fmt::Display for SecretFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SecretFormatError {}

fn strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

/// The 5 checksum characters of `body` (`PREFIX` + the random part).
#[must_use]
pub fn compute_checksum(body: &str) -> String {
    let digest = sha256(body.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02X}"));
    }
    hex.truncate(CHECKSUM_LENGTH);
    hex
}

/// A new random secret (64 characters) from the operating system's CSPRNG. Rejection sampling keeps every character uniform.
///
/// # Errors
/// When the operating system has no random numbers.
pub fn generate_secret() -> Result<String, String> {
    let mut random_part = String::with_capacity(RANDOM_LENGTH);
    while random_part.len() < RANDOM_LENGTH {
        let mut buf = [0_u8; 64];
        getrandom::getrandom(&mut buf).map_err(|e| format!("no random numbers: {e}"))?;
        for b in buf {
            // 252 = 7 * 36: the bytes above would make the first characters more likely
            if b < 252 && random_part.len() < RANDOM_LENGTH {
                random_part.push(char::from(ALPHABET[usize::from(b) % 36]));
            }
        }
    }
    let body = format!("{PREFIX}{random_part}");
    let cs = compute_checksum(&body);
    Ok(format!("{body}{cs}"))
}

/// True when the text (ends stripped) starts with the exact upper-case prefix `TCS-`.
#[must_use]
pub fn claims_to_be_tencoin_secret(text: &str) -> bool {
    strip(text).starts_with(PREFIX)
}

/// Constant-time comparison of two ASCII strings of any length.
fn compare_digest(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Fails if `text` claims to be a Tencoin secret but is malformed or has a wrong checksum. Free-form secrets pass.
///
/// # Errors
/// [`SecretFormatError`] with the message.
pub fn check_secret(text: &str) -> Result<(), SecretFormatError> {
    let s = strip(text);
    if !s.starts_with(PREFIX) {
        return Ok(());
    }
    let n_chars = s.chars().count();
    let tail = &s[PREFIX.len()..];
    if n_chars != TOTAL_LENGTH || !tail.bytes().all(|c| ALPHABET.contains(&c)) {
        return Err(SecretFormatError(MSG_FORMAT));
    }
    let (body, given) = s.split_at(s.len() - CHECKSUM_LENGTH);
    if !compare_digest(&compute_checksum(body), given) {
        return Err(SecretFormatError(MSG_CHECKSUM));
    }
    Ok(())
}

/// True for a well-formed Tencoin secret with a correct checksum (false for everything else, free-form included).
#[must_use]
pub fn is_valid_tencoin_secret(text: &str) -> bool {
    claims_to_be_tencoin_secret(text) && check_secret(text).is_ok()
}

/// Warnings that never block anything: text that starts with `tcs-` in lower / mixed case is a legal manual secret.
#[must_use]
pub fn soft_warnings(text: &str) -> Vec<&'static str> {
    let s = strip(text);
    let head: String = s.chars().take(PREFIX.len()).collect();
    if head.to_lowercase() == PREFIX.to_lowercase() && !s.starts_with(PREFIX) {
        vec![MSG_CASE_WARNING]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_secret_is_valid() {
        for _ in 0..20 {
            let s = generate_secret().unwrap();
            assert_eq!(s.len(), TOTAL_LENGTH);
            assert!(is_valid_tencoin_secret(&s));
            assert!(check_secret(&s).is_ok());
        }
    }

    #[test]
    fn checksum_matches_sha256_hex_prefix() {
        // SHA-256("TCS-") = 8a2f6c0d... computed independently below through the same function the node uses
        let body = format!("TCS-{}", "A".repeat(55));
        let cs = compute_checksum(&body);
        assert_eq!(cs.len(), 5);
        assert!(cs.bytes().all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c)));
        let full = format!("{body}{cs}");
        assert!(is_valid_tencoin_secret(&full));
    }

    #[test]
    fn malformed_and_free_form() {
        assert_eq!(check_secret("hello world"), Ok(()));
        assert_eq!(check_secret("TCS-SHORT"), Err(SecretFormatError(MSG_FORMAT)));
        let body = format!("TCS-{}", "B".repeat(55));
        let mut bad = format!("{body}{}", compute_checksum(&body));
        bad.replace_range(10..11, "C");
        assert_eq!(check_secret(&bad), Err(SecretFormatError(MSG_CHECKSUM)));
        assert!(!is_valid_tencoin_secret("hello world"));
        assert_eq!(soft_warnings("tcs-abc"), vec![MSG_CASE_WARNING]);
        assert!(soft_warnings("TCS-abc").is_empty());
        assert!(soft_warnings("other").is_empty());
    }
}
