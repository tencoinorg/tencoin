// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use super::bip39_wordlist::BIP39_ENGLISH_WORDS;
use super::hmac::pbkdf2_hmac_sha512;
use crate::consensus::address::is_text_space;
use crate::consensus::hash::sha256;
use num_bigint::BigUint;
use num_traits::{ToPrimitive, Zero};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bip39Error(pub String);

impl std::fmt::Display for Bip39Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Bip39Error {}

fn err<T>(msg: String) -> Result<T, Bip39Error> {
    Err(Bip39Error(msg))
}

/// `generate_entropy(bits)` with the operating system's random generator (`getrandom`: `/dev/urandom` or `getrandom(2)` on Unix,
/// `BCryptGenRandom` on Windows).
///
/// # Errors
/// An invalid size, or the operating system could not supply random bytes.
pub fn generate_entropy(bits: usize) -> Result<Vec<u8>, Bip39Error> {
    if ![128, 160, 192, 224, 256].contains(&bits) {
        return err(format!("Invalid entropy size: {bits}"));
    }
    let mut buf = vec![0_u8; bits / 8];
    fill_random(&mut buf)?;
    Ok(buf)
}

fn fill_random(buf: &mut [u8]) -> Result<(), Bip39Error> {
    getrandom::getrandom(buf).map_err(|e| Bip39Error(format!("no system randomness: {e}")))
}

/// The `n` bits of the SHA-256 checksum, as an integer.
fn checksum_bits(entropy: &[u8], n: usize) -> BigUint {
    let hash = sha256(entropy);
    (BigUint::from_bytes_be(&hash) >> (256 - n)) & ((BigUint::from(1_u8) << n) - BigUint::from(1_u8))
}

/// `entropy_to_mnemonic`.
///
/// # Errors
/// `Invalid entropy length: N`.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String, Bip39Error> {
    if ![16, 20, 24, 28, 32].contains(&entropy.len()) {
        return err(format!("Invalid entropy length: {}", entropy.len()));
    }
    let cs = entropy.len() / 4;
    let combined = (BigUint::from_bytes_be(entropy) << cs) | checksum_bits(entropy, cs);
    let word_count = (entropy.len() * 8 + cs) / 11;
    let mask = BigUint::from(0x7FF_u32);
    let mut words = Vec::with_capacity(word_count);
    for i in 0..word_count {
        let idx = ((&combined >> ((word_count - i - 1) * 11)) & &mask).to_usize().unwrap_or(0);
        words.push(BIP39_ENGLISH_WORDS[idx]);
    }
    Ok(words.join(" "))
}

fn split_text(s: &str) -> Vec<&str> {
    s.split(is_text_space).filter(|w| !w.is_empty()).collect()
}

/// `mnemonic_to_entropy`.
///
/// # Errors
/// `Invalid word count: N`, `Invalid word: W`, `Invalid checksum`.
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<Vec<u8>, Bip39Error> {
    let trimmed = mnemonic.trim_matches(is_text_space);
    let words = split_text(trimmed);
    if ![12, 15, 18, 21, 24].contains(&words.len()) {
        return err(format!("Invalid word count: {}", words.len()));
    }
    let mut combined = BigUint::zero();
    for w in &words {
        let Some(index) = BIP39_ENGLISH_WORDS.iter().position(|x| x == w) else {
            return err(format!("Invalid word: {w}"));
        };
        combined = (combined << 11) | BigUint::from(index);
    }
    let cs = words.len() / 3;
    let entropy_len_bits = words.len() * 11 - cs;
    let entropy_int = &combined >> cs;
    let mut bytes = entropy_int.to_bytes_be();
    let want = entropy_len_bits / 8;
    if bytes.len() < want {
        let mut padded = vec![0_u8; want - bytes.len()];
        padded.extend_from_slice(&bytes);
        bytes = padded;
    }
    let extracted = &combined & ((BigUint::from(1_u8) << cs) - BigUint::from(1_u8));
    if checksum_bits(&bytes, cs) != extracted {
        return err("Invalid checksum".to_owned());
    }
    Ok(bytes)
}

/// `mnemonic_to_seed(mnemonic, passphrase)`: PBKDF2-HMAC-SHA512, 2048 rounds, salt `"mnemonic" + passphrase`.
#[must_use]
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Vec<u8> {
    let salt = format!("mnemonic{passphrase}");
    pbkdf2_hmac_sha512(mnemonic.as_bytes(), salt.as_bytes(), 2048, 64)
}

/// `validate_mnemonic`.
#[must_use]
pub fn validate_mnemonic(mnemonic: &str) -> bool {
    mnemonic_to_entropy(mnemonic).is_ok()
}

/// `generate_mnemonic(strength)`.
///
/// # Errors
/// As [`generate_entropy`].
pub fn generate_mnemonic(strength: usize) -> Result<String, Bip39Error> {
    entropy_to_mnemonic(&generate_entropy(strength)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn official_vectors() {
        let cases = [
            ("00000000000000000000000000000000",
             "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"),
            ("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
             "legal winner thank year wave sausage worth useful legal winner thank yellow"),
            ("80808080808080808080808080808080",
             "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"),
            ("ffffffffffffffffffffffffffffffff", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"),
            ("0000000000000000000000000000000000000000000000000000000000000000",
             "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"),
        ];
        for (ent, words) in cases {
            assert_eq!(entropy_to_mnemonic(&unhex(ent)).unwrap(), words);
            assert_eq!(mnemonic_to_entropy(words).unwrap(), unhex(ent));
            assert!(validate_mnemonic(words));
        }
    }

    #[test]
    fn seed_with_passphrase() {
        let m = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = mnemonic_to_seed(m, "TREZOR");
        assert_eq!(&seed[..4], &[0xc5, 0x52, 0x57, 0xc3]);
    }

    #[test]
    fn errors_have_the_reference_texts() {
        assert_eq!(entropy_to_mnemonic(&[0; 15]).unwrap_err().0, "Invalid entropy length: 15");
        assert_eq!(mnemonic_to_entropy("abandon abandon").unwrap_err().0, "Invalid word count: 2");
        let bad_word = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zzzz";
        assert_eq!(mnemonic_to_entropy(bad_word).unwrap_err().0, "Invalid word: zzzz");
        let bad_sum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert_eq!(mnemonic_to_entropy(bad_sum).unwrap_err().0, "Invalid checksum");
        assert_eq!(generate_entropy(100).unwrap_err().0, "Invalid entropy size: 100");
    }

    #[test]
    fn unicode_white_space_is_recognized() {
        let m = "  abandon\tabandon abandon\u{a0}abandon abandon abandon abandon abandon abandon abandon abandon about\n";
        assert!(validate_mnemonic(m));
    }
}
