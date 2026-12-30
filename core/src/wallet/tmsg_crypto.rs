// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Payload: `"TMSG"` | version `0x01` | 33-byte ephemeral public key | 12-byte nonce | ciphertext + 16-byte GCM tag. The AES key is
//! SHA-256 of the compressed ECDH point (`02/03 || x`).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};

use crate::consensus::ecdsa::{point_mul_compressed, public_point, pubkey_from_private};
use crate::consensus::hash::sha256;
use crate::consensus::params::{OP_RETURN_MAX_SIZE, TMSG_MAGIC, TMSG_MAX_MESSAGE_BYTES, TMSG_PAYLOAD_OVERHEAD, TMSG_VERSION};
use num_bigint::BigUint;

pub const MAGIC: [u8; 4] = TMSG_MAGIC;
pub const VERSION: u8 = TMSG_VERSION;
pub const EPHEMERAL_PUB_LEN: usize = 33;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
const OP_RETURN: u8 = 0x6a;

/// `TmsgError`: the text is meant for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmsgError(pub String);

impl std::fmt::Display for TmsgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TmsgError {}

fn err<T>(m: impl Into<String>) -> Result<T, TmsgError> {
    Err(TmsgError(m.into()))
}

const MSG_BAD_KEY: &str = "That is not a valid secp256k1 public key.";

fn order() -> BigUint {
    crate::wallet::ec::order()
}

fn check_private(private_key: &[u8]) -> Result<(), TmsgError> {
    if private_key.len() != 32 {
        return err("A private key must be 32 bytes.");
    }
    let k = BigUint::from_bytes_be(private_key);
    if k < BigUint::from(1_u8) || k >= order() {
        return err("Invalid private key.");
    }
    Ok(())
}

/// A 33-byte compressed key from a 33- or 65-byte public key (validated to be on the curve).
///
/// # Errors
/// [`TmsgError`] with the message.
pub fn compress_pubkey(pubkey: &[u8]) -> Result<Vec<u8>, TmsgError> {
    if pubkey.len() != 33 && pubkey.len() != 65 {
        return err("A public key must be 33 bytes (compressed) or 65 bytes (uncompressed).");
    }
    let Some((x, y)) = public_point(pubkey) else {
        return err(MSG_BAD_KEY);
    };
    let xb = x.to_bytes_be();
    let mut out = Vec::with_capacity(33);
    out.push(if y.bit(0) { 3 } else { 2 });
    out.extend(std::iter::repeat(0_u8).take(32usize.saturating_sub(xb.len())));
    out.extend_from_slice(&xb);
    Ok(out)
}

/// Parses a user-entered public key (hex, optional `0x`) and returns it COMPRESSED.
///
/// # Errors
/// [`TmsgError`] with the message.
pub fn pubkey_from_hex(text: &str) -> Result<Vec<u8>, TmsgError> {
    let t = text.trim();
    let t = if t.len() >= 2 && t[..2].eq_ignore_ascii_case("0x") { &t[2..] } else { t };
    let Some(raw) = decode_hex(t) else {
        return err("The public key must be a hexadecimal string.");
    };
    compress_pubkey(&raw)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Compressed public key of a 32-byte private key.
///
/// # Errors
/// [`TmsgError`] for a key that is not in `1..n-1`.
pub fn public_key_for_private(private_key: &[u8]) -> Result<Vec<u8>, TmsgError> {
    check_private(private_key)?;
    match pubkey_from_private(private_key, true) {
        Some(p) => Ok(p),
        None => err("Invalid private key."),
    }
}

fn shared_secret(private_key: &[u8], other_pubkey: &[u8]) -> Result<[u8; 32], TmsgError> {
    let Some(shared) = point_mul_compressed(other_pubkey, private_key) else {
        return err("Invalid key (the shared point is at infinity).");
    };
    Ok(sha256(&shared))
}

/// UTF-8 size of a message in bytes.
#[must_use]
pub fn message_size(text: &str) -> usize {
    text.len()
}

/// `text` cut after the last whole character that still fits in `limit` UTF-8 bytes.
#[must_use]
pub fn fit_message(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0_usize;
    for ch in text.chars() {
        let n = ch.len_utf8();
        if used + n > limit {
            break;
        }
        out.push(ch);
        used += n;
    }
    out
}

fn random_bytes<const N: usize>() -> Result<[u8; N], TmsgError> {
    let mut b = [0_u8; N];
    getrandom::getrandom(&mut b).map_err(|e| TmsgError(format!("no random numbers: {e}")))?;
    Ok(b)
}

/// Encrypts `plaintext` for the owner of `recipient_pubkey` and returns the TMSG payload. `ephemeral_private` is only for tests.
///
/// # Errors
/// [`TmsgError`] for an empty or too long message, a bad key or no random numbers.
pub fn encrypt_message(plaintext: &[u8], recipient_pubkey: &[u8], ephemeral_private: Option<&[u8]>) -> Result<Vec<u8>, TmsgError> {
    if plaintext.is_empty() {
        return err("The message is empty.");
    }
    if plaintext.len() > TMSG_MAX_MESSAGE_BYTES {
        return err(format!(
            "The message is {} bytes; the most a TMSG can carry is {TMSG_MAX_MESSAGE_BYTES}.",
            plaintext.len()
        ));
    }
    let recipient = compress_pubkey(recipient_pubkey)?;
    let eph: Vec<u8> = match ephemeral_private {
        Some(e) => {
            check_private(e).map_err(|_| TmsgError("Invalid ephemeral private key.".into()))?;
            e.to_vec()
        }
        None => loop {
            let c = random_bytes::<32>()?;
            if check_private(&c).is_ok() {
                break c.to_vec();
            }
        },
    };
    let ephemeral_pub = public_key_for_private(&eph)?;
    let key = shared_secret(&eph, &recipient)?;
    let nonce = random_bytes::<NONCE_LEN>()?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .map_err(|_| TmsgError("Encryption failed.".into()))?;
    let mut payload = Vec::with_capacity(plaintext.len() + TMSG_PAYLOAD_OVERHEAD);
    payload.extend_from_slice(&MAGIC);
    payload.push(VERSION);
    payload.extend_from_slice(&ephemeral_pub);
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&ct);
    debug_assert_eq!(payload.len(), plaintext.len() + TMSG_PAYLOAD_OVERHEAD);
    Ok(payload)
}

/// `(ephemeral_pubkey, nonce, ciphertext + tag)` of a TMSG payload.
///
/// # Errors
/// [`TmsgError`] with the message.
pub fn parse_payload(payload: &[u8]) -> Result<(&[u8], &[u8], &[u8]), TmsgError> {
    if payload.get(..4) != Some(&MAGIC[..]) {
        return err("Not a TMSG payload (wrong magic).");
    }
    if payload.len() < 5 || payload.get(4) != Some(&VERSION) {
        return err("Unsupported TMSG version.");
    }
    let body = &payload[5..];
    if body.len() < EPHEMERAL_PUB_LEN + NONCE_LEN + TAG_LEN {
        return err("The TMSG payload is too short.");
    }
    Ok((&body[..33], &body[33..45], &body[45..]))
}

#[must_use]
pub fn is_valid_payload(payload: &[u8]) -> bool {
    parse_payload(payload).is_ok()
}

/// Decrypts a TMSG payload with a 32-byte private key.
///
/// # Errors
/// [`TmsgError`] when the key is wrong or the data damaged.
pub fn decrypt_payload(payload: &[u8], private_key: &[u8]) -> Result<Vec<u8>, TmsgError> {
    let (eph_pub, nonce, ct) = parse_payload(payload)?;
    check_private(private_key)?;
    if public_point(eph_pub).is_none() {
        return err(MSG_BAD_KEY);
    }
    let key = shared_secret(private_key, eph_pub)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| TmsgError("Could not decrypt: wrong key, or this message was not encrypted for this address.".into()))
}

/// `OP_RETURN <push payload>` with the shortest push opcode that fits.
///
/// # Errors
/// [`TmsgError`] when the payload is too large.
pub fn op_return_script(payload: &[u8]) -> Result<Vec<u8>, TmsgError> {
    let n = payload.len();
    let mut script = Vec::with_capacity(n + 4);
    script.push(OP_RETURN);
    if n <= 0x4B {
        script.push(u8::try_from(n).unwrap_or(0));
    } else if n <= 0xFF {
        script.push(0x4C);
        script.push(u8::try_from(n).unwrap_or(0));
    } else if n <= 0xFFFF {
        script.push(0x4D);
        script.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
    } else {
        return err("The payload is too large for an OP_RETURN output.");
    }
    script.extend_from_slice(payload);
    if script.len() - 1 > OP_RETURN_MAX_SIZE {
        return err(format!(
            "This message would make an OP_RETURN of {} bytes; the limit is {OP_RETURN_MAX_SIZE}.",
            script.len() - 1
        ));
    }
    Ok(script)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> [u8; 32] {
        let mut k = [0_u8; 32];
        k[31] = n;
        k[0] = 0x11;
        k
    }

    #[test]
    fn roundtrip() {
        let sk = key(7);
        let pk = public_key_for_private(&sk).unwrap();
        let payload = encrypt_message("سلام Tencoin ✓".as_bytes(), &pk, Some(&key(9))).unwrap();
        assert_eq!(&payload[..5], b"TMSG\x01");
        assert_eq!(payload.len(), "سلام Tencoin ✓".len() + TMSG_PAYLOAD_OVERHEAD);
        assert!(is_valid_payload(&payload));
        assert_eq!(decrypt_payload(&payload, &sk).unwrap(), "سلام Tencoin ✓".as_bytes());
        assert!(decrypt_payload(&payload, &key(8)).is_err());
    }

    #[test]
    fn ecdh_is_symmetric() {
        let (a, b) = (key(3), key(5));
        let (pa, pb) = (public_key_for_private(&a).unwrap(), public_key_for_private(&b).unwrap());
        assert_eq!(shared_secret(&a, &pb).unwrap(), shared_secret(&b, &pa).unwrap());
    }

    #[test]
    fn errors_and_scripts() {
        assert!(encrypt_message(b"", &public_key_for_private(&key(1)).unwrap(), None).is_err());
        assert_eq!(pubkey_from_hex("zz").unwrap_err().0, "The public key must be a hexadecimal string.");
        assert!(parse_payload(b"XXXX").is_err());
        let s = op_return_script(&[0xAA; 300]).unwrap();
        assert_eq!(&s[..4], &[0x6a, 0x4d, 0x2c, 0x01]);
        assert_eq!(op_return_script(&[1, 2, 3]).unwrap(), vec![0x6a, 3, 1, 2, 3]);
        assert_eq!(fit_message("aé", 2), "a");
    }
}
