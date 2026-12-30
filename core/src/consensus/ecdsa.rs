// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! This module reproduces exactly that verdict with `BigUint`, with no new dependency. It is a verifier only: no secret value
//! is ever handled here, so no constant-time property is needed.
//!
//! * **Signature** = DER `SEQUENCE { INTEGER r, INTEGER s }` without the sighash byte: tag `30`, minimal DER length (long
//!   form allowed only when needed), nothing after the sequence, two integers with tag `02`, non-zero length, no negative
//!   value (first byte `< 0x80`), no needless leading zero, nothing after `s`. `r` and `s` must be in `1..n-1`.
//!   **High `s` is valid** (no low-S rule).
//! *  Both coordinates must be `< p` and the point must be on the curve. Hybrid (`06`/`07`) and any other length are invalid.
//!
//! Arithmetic: Jacobian coordinates on `y^2 = x^3 + 7` over `GF(p)`; `u1*G + u2*Q` by double and add. `BigUint` cannot
//! overflow, so the R8 arithmetic lint accepts it (`clippy.toml`).

use num_bigint::BigUint;
use num_traits::{One, Zero};

const P_HEX: &[u8] = b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";
const N_HEX: &[u8] = b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
const GX_HEX: &[u8] = b"79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
const GY_HEX: &[u8] = b"483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8";

fn hex_const(h: &[u8]) -> BigUint {
    // The constants above are fixed; a wrong one is caught by the tests (the generator must be on the curve).
    BigUint::parse_bytes(h, 16).unwrap_or_default()
}

fn order_n() -> BigUint {
    hex_const(N_HEX)
}

/// Why a public key could not be decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCompressedKey;

impl InvalidCompressedKey {
    /// The exact exception text.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        "Invalid compressed public key"
    }

    #[must_use]
    pub const fn error_kind(&self) -> &'static str {
        "ValueError"
    }
}

impl core::fmt::Display for InvalidCompressedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for InvalidCompressedKey {}

fn to_32(v: &BigUint) -> Vec<u8> {
    let b = v.to_bytes_be();
    let mut out = vec![0_u8; 32_usize.saturating_sub(b.len())];
    out.extend_from_slice(&b);
    out
}

/// `decompress_pubkey`, bug for bug.
///
/// * 65 bytes starting with `04`: returned unchanged.
/// * Otherwise it must be 33 bytes starting with `02` or `03`, else `Invalid compressed public key`.
///
/// # Errors
/// [`InvalidCompressedKey`] for any other length or prefix.
pub fn decompress_pubkey(pubkey: &[u8]) -> Result<Vec<u8>, InvalidCompressedKey> {
    if pubkey.len() == 65 && pubkey.first() == Some(&0x04) {
        return Ok(pubkey.to_vec());
    }
    let prefix = pubkey.first().copied().ok_or(InvalidCompressedKey)?;
    if pubkey.len() != 33 || !(prefix == 0x02 || prefix == 0x03) {
        return Err(InvalidCompressedKey);
    }
    let p = hex_const(P_HEX);
    let x_bytes = pubkey.get(1..).ok_or(InvalidCompressedKey)?;
    let x = BigUint::from_bytes_be(x_bytes);
    let y_squared = (x.modpow(&BigUint::from(3_u8), &p) + BigUint::from(7_u8)) % &p;
    let exp = (&p + BigUint::one()) >> 2_usize;
    let mut y = y_squared.modpow(&exp, &p);
    let y_odd = !(&y % BigUint::from(2_u8)).is_zero();
    if (!y_odd && prefix == 0x03) || (y_odd && prefix == 0x02) {
        y = &p - &y;
    }
    let mut out = Vec::with_capacity(65);
    out.push(0x04);
    out.extend_from_slice(&to_32(&x));
    out.extend_from_slice(&to_32(&y));
    Ok(out)
}

// ------------------------------------------------------------------------------------------------------ DER

fn read_length(s: &[u8]) -> Option<(BigUint, usize)> {
    let first = *s.first()?;
    if first & 0x80 == 0 {
        return Some((BigUint::from(first), 1));
    }
    let llen = usize::from(first & 0x7f);
    if llen == 0 || llen > s.len().saturating_sub(1) {
        return None;
    }
    let msb = *s.get(1)?;
    if msb == 0 || (llen == 1 && msb < 0x80) {
        return None; // not the minimal encoding
    }
    let raw = s.get(1..llen.checked_add(1)?)?;
    Some((BigUint::from_bytes_be(raw), llen.checked_add(1)?))
}

fn remove_sequence(s: &[u8]) -> Option<(&[u8], &[u8])> {
    if s.first() != Some(&0x30) {
        return None;
    }
    let (len, llen) = read_length(s.get(1..)?)?;
    let avail = s.len().saturating_sub(1).saturating_sub(llen);
    if len > BigUint::from(avail) {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    let start = llen.checked_add(1)?;
    let end = start.checked_add(len)?;
    Some((s.get(start..end)?, s.get(end..)?))
}

fn remove_integer(s: &[u8]) -> Option<(BigUint, &[u8])> {
    if s.first() != Some(&0x02) {
        return None;
    }
    let (len, llen) = read_length(s.get(1..)?)?;
    let avail = s.len().saturating_sub(1).saturating_sub(llen);
    if len > BigUint::from(avail) {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    if len == 0 {
        return None;
    }
    let start = llen.checked_add(1)?;
    let end = start.checked_add(len)?;
    let num = s.get(start..end)?;
    let rest = s.get(end..)?;
    let msb = *num.first()?;
    if msb >= 0x80 {
        return None; // negative
    }
    if len > 1 && msb == 0 && *num.get(1)? < 0x80 {
        return None; // needless leading zero
    }
    Some((BigUint::from_bytes_be(num), rest))
}

#[must_use]
pub fn parse_der_signature(sig: &[u8]) -> Option<(BigUint, BigUint)> {
    let (content, rest) = remove_sequence(sig)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, rest) = remove_integer(content)?;
    let (s, rest) = remove_integer(rest)?;
    if !rest.is_empty() {
        return None;
    }
    Some((r, s))
}

// ------------------------------------------------------------------------------------------------------ curve

#[derive(Clone)]
struct Jac {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl Jac {
    fn infinity() -> Self {
        Self {
            x: BigUint::one(),
            y: BigUint::one(),
            z: BigUint::zero(),
        }
    }

    fn affine(x: &BigUint, y: &BigUint) -> Self {
        Self {
            x: x.clone(),
            y: y.clone(),
            z: BigUint::one(),
        }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }
}

fn sub_mod(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    ((a % p) + p - (b % p)) % p
}

fn dbl(a: &Jac, p: &BigUint) -> Jac {
    if a.is_infinity() || a.y.is_zero() {
        return Jac::infinity();
    }
    let xx = (&a.x * &a.x) % p;
    let yy = (&a.y * &a.y) % p;
    let yyyy = (&yy * &yy) % p;
    let s = (BigUint::from(4_u8) * ((&a.x * &yy) % p)) % p;
    let m = (BigUint::from(3_u8) * &xx) % p;
    let x3 = sub_mod(&((&m * &m) % p), &((BigUint::from(2_u8) * &s) % p), p);
    let y3 = sub_mod(
        &((&m * sub_mod(&s, &x3, p)) % p),
        &((BigUint::from(8_u8) * &yyyy) % p),
        p,
    );
    let z3 = (BigUint::from(2_u8) * &a.y * &a.z) % p;
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn add(a: &Jac, b: &Jac, p: &BigUint) -> Jac {
    if a.is_infinity() {
        return b.clone();
    }
    if b.is_infinity() {
        return a.clone();
    }
    let z1z1 = (&a.z * &a.z) % p;
    let z2z2 = (&b.z * &b.z) % p;
    let u1 = (&a.x * &z2z2) % p;
    let u2 = (&b.x * &z1z1) % p;
    let s1 = (&a.y * &b.z % p * &z2z2) % p;
    let s2 = (&b.y * &a.z % p * &z1z1) % p;
    if u1 == u2 {
        return if s1 == s2 { dbl(a, p) } else { Jac::infinity() };
    }
    let h = sub_mod(&u2, &u1, p);
    let r = sub_mod(&s2, &s1, p);
    let hh = (&h * &h) % p;
    let hhh = (&h * &hh) % p;
    let v = (&u1 * &hh) % p;
    let x3 = sub_mod(
        &sub_mod(&((&r * &r) % p), &hhh, p),
        &((BigUint::from(2_u8) * &v) % p),
        p,
    );
    let y3 = sub_mod(&((&r * sub_mod(&v, &x3, p)) % p), &((&s1 * &hhh) % p), p);
    let z3 = (&a.z * &b.z % p * &h) % p;
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// `u1*G + u2*Q` (Shamir's trick). Returns the affine `x`, or `None` for the point at infinity.
fn mul_add_x(u1: &BigUint, g: &Jac, u2: &BigUint, q: &Jac, p: &BigUint) -> Option<BigUint> {
    let gq = add(g, q, p);
    let bits = u1.bits().max(u2.bits());
    let mut acc = Jac::infinity();
    let mut i = bits;
    while i > 0 {
        i = i.saturating_sub(1);
        acc = dbl(&acc, p);
        match (u1.bit(i), u2.bit(i)) {
            (true, true) => acc = add(&acc, &gq, p),
            (true, false) => acc = add(&acc, g, p),
            (false, true) => acc = add(&acc, q, p),
            (false, false) => {}
        }
    }
    if acc.is_infinity() {
        return None;
    }
    let zi = acc.z.modpow(&(p - BigUint::from(2_u8)), p);
    Some((&acc.x * &zi % p * &zi) % p)
}

/// `k * G` by double and add, as affine `(x, y)`; `None` for the point at infinity.
fn mul_g(k: &BigUint, p: &BigUint) -> Option<(BigUint, BigUint)> {
    let g = Jac::affine(&hex_const(GX_HEX), &hex_const(GY_HEX));
    let mut acc = Jac::infinity();
    let mut i = k.bits();
    while i > 0 {
        i = i.saturating_sub(1);
        acc = dbl(&acc, p);
        if k.bit(i) {
            acc = add(&acc, &g, p);
        }
    }
    if acc.is_infinity() {
        return None;
    }
    let zi = acc.z.modpow(&(p - BigUint::from(2_u8)), p);
    let zi2 = (&zi * &zi) % p;
    Some(((&acc.x * &zi2) % p, (&acc.y * &zi2 % p * &zi) % p))
}

/// `keys.ec.privkey_to_pubkey(privkey, compressed)`: the 33-byte (`02`/`03` + x) or 65-byte (`04` + x + y) public key of a
/// 32-byte secret. Not constant time: this port serves descriptor analysis (`getdescriptorinfo`), which must be given keys that
/// are being shown on a screen anyway, and is never used to sign.
#[must_use]
pub fn pubkey_from_private(secret: &[u8], compressed: bool) -> Option<Vec<u8>> {
    if secret.len() != 32 {
        return None;
    }
    let k = BigUint::from_bytes_be(secret);
    if k.is_zero() || k >= order_n() {
        return None;
    }
    let (x, y) = mul_g(&k, &hex_const(P_HEX))?;
    let mut out = Vec::with_capacity(65);
    if compressed {
        out.push(if y.bit(0) { 0x03 } else { 0x02 });
        out.extend_from_slice(&to_32(&x));
    } else {
        out.push(0x04);
        out.extend_from_slice(&to_32(&x));
        out.extend_from_slice(&to_32(&y));
    }
    Some(out)
}

/// Is `(x, y)` on `y^2 = x^3 + 7` with both coordinates below `p`?
fn on_curve(x: &BigUint, y: &BigUint, p: &BigUint) -> bool {
    if x >= p || y >= p {
        return false;
    }
    let lhs = (y * y) % p;
    let rhs = (x.modpow(&BigUint::from(3_u8), p) + BigUint::from(7_u8)) % p;
    lhs == rhs
}

/// The public key rules of `verify_signature`: 33 bytes `02/03` (via [`decompress_pubkey`]), 65 bytes `04`, 64 raw bytes.
/// `None` when the key is not accepted (wrong shape, a coordinate `>= p`, not on the curve).
#[must_use]
pub fn public_point(pubkey: &[u8]) -> Option<(BigUint, BigUint)> {
    let raw: Vec<u8> = if pubkey.len() == 33 && matches!(pubkey.first(), Some(0x02 | 0x03)) {
        decompress_pubkey(pubkey).ok()?.get(1..)?.to_vec()
    } else if pubkey.len() == 65 && pubkey.first() == Some(&0x04) {
        pubkey.get(1..)?.to_vec()
    } else if pubkey.len() == 64 {
        pubkey.to_vec()
    } else {
        return None;
    };
    let x = BigUint::from_bytes_be(raw.get(..32)?);
    let y = BigUint::from_bytes_be(raw.get(32..)?);
    on_curve(&x, &y, &hex_const(P_HEX)).then_some((x, y))
}

/// `transaction.signature.verify_signature(signature_der, pubkey, message_digest)` for a 32-byte digest.
///
/// Computed with the fixed-limb arithmetic of [`super::fastec`] (the same verdict as [`verify_signature_reference`], checked by
/// `tests/ecdsa_fast.rs`; the `BigUint` version needed milliseconds per signature).
#[must_use]
pub fn verify_signature(signature_der: &[u8], pubkey: &[u8], digest: &[u8; 32]) -> bool {
    let started = std::time::Instant::now();
    let verdict = verify_signature_fast(signature_der, pubkey, digest);
    crate::storage::metrics::stage_end(crate::storage::metrics::STAGE_ECDSA, started);
    verdict
}

fn verify_signature_fast(signature_der: &[u8], pubkey: &[u8], digest: &[u8; 32]) -> bool {
    let Some((qx, qy)) = super::fastec::public_point(pubkey) else {
        return false;
    };
    let Some((r, s)) = parse_der_signature(signature_der) else {
        return false;
    };
    let n = order_n();
    let one = BigUint::one();
    if r < one || r >= n || s < one || s >= n {
        return false;
    }
    let (Some(r_fe), Some(s_fe), Some(e_fe)) = (super::fastec::fe_from_big(&r), super::fastec::fe_from_big(&s), super::fastec::fe_from_be32(digest)) else {
        return false;
    };
    super::fastec::verify_rs(&r_fe, &s_fe, &e_fe, qx, qy)
}

#[doc(hidden)]
#[must_use]
pub fn verify_signature_reference(signature_der: &[u8], pubkey: &[u8], digest: &[u8; 32]) -> bool {
    let Some((qx, qy)) = public_point(pubkey) else {
        return false;
    };
    let Some((r, s)) = parse_der_signature(signature_der) else {
        return false;
    };
    let n = order_n();
    let one = BigUint::one();
    if r < one || r >= n || s < one || s >= n {
        return false;
    }
    let p = hex_const(P_HEX);
    let e = BigUint::from_bytes_be(digest);
    // n is prime, so the inverse is s^(n-2).
    let c = s.modpow(&(&n - BigUint::from(2_u8)), &n);
    let u1 = (&e * &c) % &n;
    let u2 = (&r * &c) % &n;
    let g = Jac::affine(&hex_const(GX_HEX), &hex_const(GY_HEX));
    let q = Jac::affine(&qx, &qy);
    match mul_add_x(&u1, &g, &u2, &q, &p) {
        Some(x) => (x % &n) == r,
        None => false,
    }
}

/// `point(il) + parent` as a compressed public key: the public child step of BIP-32 (`CKDpub`). `None` when `il` is not
/// below the group order or the sum is the point at infinity (BIP-32: the caller tries the next index).
#[must_use]
pub fn ckd_pub_point(parent_pubkey: &[u8], il: &[u8]) -> Option<Vec<u8>> {
    let p = hex_const(P_HEX);
    let il = BigUint::from_bytes_be(il);
    if il >= order_n() {
        return None;
    }
    let (px, py) = public_point(parent_pubkey)?;
    let parent = Jac::affine(&px, &py);
    let il_point = match mul_g(&il, &p) {
        Some((x, y)) => Jac::affine(&x, &y),
        None => Jac::infinity(),
    };
    let sum = add(&il_point, &parent, &p);
    if sum.is_infinity() {
        return None;
    }
    let zi = sum.z.modpow(&(&p - BigUint::from(2_u8)), &p);
    let zi2 = (&zi * &zi) % &p;
    let x = (&sum.x * &zi2) % &p;
    let y = (&sum.y * &zi2 % &p * &zi) % &p;
    let mut out = Vec::with_capacity(33);
    out.push(if y.bit(0) { 0x03 } else { 0x02 });
    out.extend_from_slice(&to_32(&x));
    Some(out)
}

/// `k * Q` for a public key `Q` (33, 64 or 65 bytes, validated by [`public_point`]) and a scalar `k` in `1..n-1` (32 bytes), as
/// a compressed public key. `None` for an invalid key, an out-of-range scalar or the point at infinity. Not constant time (see
/// `wallet/mod.rs`).
#[must_use]
pub fn point_mul_compressed(pubkey: &[u8], scalar: &[u8]) -> Option<Vec<u8>> {
    if scalar.len() != 32 {
        return None;
    }
    let k = BigUint::from_bytes_be(scalar);
    if k.is_zero() || k >= order_n() {
        return None;
    }
    let p = hex_const(P_HEX);
    let (qx, qy) = public_point(pubkey)?;
    let q = Jac::affine(&qx, &qy);
    let mut acc = Jac::infinity();
    let mut i = k.bits();
    while i > 0 {
        i = i.saturating_sub(1);
        acc = dbl(&acc, &p);
        if k.bit(i) {
            acc = add(&acc, &q, &p);
        }
    }
    if acc.is_infinity() {
        return None;
    }
    let zi = acc.z.modpow(&(&p - BigUint::from(2_u8)), &p);
    let zi2 = (&zi * &zi) % &p;
    let x = (&acc.x * &zi2) % &p;
    let y = (&acc.y * &zi2 % &p * &zi) % &p;
    let mut out = Vec::with_capacity(33);
    out.push(if y.bit(0) { 0x03 } else { 0x02 });
    out.extend_from_slice(&to_32(&x));
    Some(out)
}

/// `k * P` by double and add (Jacobian).
fn mul_point(k: &BigUint, base: &Jac, p: &BigUint) -> Jac {
    let mut acc = Jac::infinity();
    let mut i = k.bits();
    while i > 0 {
        i = i.saturating_sub(1);
        acc = dbl(&acc, p);
        if k.bit(i) {
            acc = add(&acc, base, p);
        }
    }
    acc
}

/// Recovers the public key that produced `(r, s)` over `digest` with recovery id `0..=3` (SEC 1, 4.1.6), serialized compressed
/// or uncompressed. Used by `signmessage` / `verifymessage`. Not constant time.
#[must_use]
pub fn recover_pubkey(digest: &[u8; 32], r: &BigUint, s: &BigUint, recovery_id: u8, compressed: bool) -> Option<Vec<u8>> {
    let n = order_n();
    let p = hex_const(P_HEX);
    let one = BigUint::one();
    if *r < one || *r >= n || *s < one || *s >= n || recovery_id > 3 {
        return None;
    }
    let x = r + BigUint::from(u32::from(recovery_id >> 1)) * &n;
    if x >= p {
        return None;
    }
    let y_sq = (x.modpow(&BigUint::from(3_u8), &p) + BigUint::from(7_u8)) % &p;
    let mut y = y_sq.modpow(&((&p + BigUint::one()) >> 2), &p);
    if (&y * &y) % &p != y_sq {
        return None;
    }
    if y.bit(0) != (recovery_id & 1 == 1) {
        y = &p - &y;
    }
    let big_r = Jac::affine(&x, &y);
    let e = BigUint::from_bytes_be(digest) % &n;
    let r_inv = r.modpow(&(&n - BigUint::from(2_u8)), &n);
    // Q = r^-1 * (s*R - e*G) = (s*r^-1) * R + (-e*r^-1) * G
    let u2 = (s * &r_inv) % &n;
    let u1 = ((&n - &e) % &n * &r_inv) % &n;
    let g = Jac::affine(&hex_const(GX_HEX), &hex_const(GY_HEX));
    let q = add(&mul_point(&u1, &g, &p), &mul_point(&u2, &big_r, &p), &p);
    if q.is_infinity() {
        return None;
    }
    let zi = q.z.modpow(&(&p - BigUint::from(2_u8)), &p);
    let zi2 = (&zi * &zi) % &p;
    let qx = (&q.x * &zi2) % &p;
    let qy = (&q.y * &zi2 % &p * &zi) % &p;
    let mut out = Vec::with_capacity(65);
    if compressed {
        out.push(if qy.bit(0) { 0x03 } else { 0x02 });
        out.extend_from_slice(&to_32(&qx));
    } else {
        out.push(0x04);
        out.extend_from_slice(&to_32(&qx));
        out.extend_from_slice(&to_32(&qy));
    }
    Some(out)
}
