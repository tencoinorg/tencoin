// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Fast secp256k1 signature verification: the same verdict as the `BigUint` implementation of [`super::ecdsa`], computed with fixed
//! 4 x 64-bit limb arithmetic instead of arbitrary-precision integers with a division per multiplication, and with the techniques of
//! libsecp256k1 (the library of Bitcoin Core), written again in safe Rust:
//!
//! * the GLV endomorphism: `k*P = k1*P + k2*(lambda*P)` with `lambda*P = (beta*x, y)` and `k1`, `k2` of about 128 bits, so a
//!   multiplication needs 128 doublings instead of 256;
//! * windowed non-adjacent form (wNAF) digits, a table of odd multiples of the generator built once (window 8) and one of the public
//!   key per verification (window 5), the four half-size scalars processed together (Strauss/Shamir);
//! * scalar arithmetic modulo `n` in Montgomery form (the inverse of `s` by Fermat's little theorem, no big-integer division).
//!
//! The old verifier allocated and divided for every one of the ~5000 field multiplications of a verification (several milliseconds
//! per signature, the dominant cost of block processing). Here a field element is `[u64; 4]`, kept fully reduced
//! (`0 <= a < p`), multiplication is a 4x4 limb schoolbook product folded with the special form of `p = 2^256 - 2^32 - 977`.
//!
//! Nothing here changes WHAT is accepted: the key and signature rules stay in [`super::ecdsa`]; this module only computes `u1*G
//! + u2*Q` and compares its x coordinate with `r` (`x mod n == r`, which for `x < p` means `x == r` or `x == r + n` when `r + n
//! < p`) without the final inversion: `X == r * Z^2` or `X == (r + n) * Z^2`. Only verification: no secret is handled, no
//! constant time is needed.

use std::sync::OnceLock;

use num_bigint::{BigInt, BigUint, Sign};

/// A field element: little-endian limbs, always `< p`.
pub type Fe = [u64; 4];

/// `2^256 - p = 2^32 + 977`.
const C: u64 = 0x1_0000_03D1;
const P0: u64 = 0xFFFF_FFFE_FFFF_FC2F;
const ZERO: Fe = [0, 0, 0, 0];
const ONE: Fe = [1, 0, 0, 0];
/// `(p + 1) / 4`, the exponent of the square root (`p = 3 mod 4`).
const SQRT_EXP: Fe = [0xFFFF_FFFF_BFFF_FF0C, u64::MAX, u64::MAX, 0x3FFF_FFFF_FFFF_FFFF];
const GX: Fe = [0x59F2_815B_16F8_1798, 0x029B_FCDB_2DCE_28D9, 0x55A0_6295_CE87_0B07, 0x79BE_667E_F9DC_BBAC];
const GY: Fe = [0x9C47_D08F_FB10_D4B8, 0xFD17_B448_A685_5419, 0x5DA4_FBFC_0E11_08A8, 0x483A_DA77_26A3_C465];

fn geq_p(a: &Fe) -> bool {
    a[3] == u64::MAX && a[2] == u64::MAX && a[1] == u64::MAX && a[0] >= P0
}

/// `a + c` modulo `2^256` (the carry out is dropped: `a + C` without carry is `a - p` for `a >= p`).
fn add_small(a: &Fe, c: u64) -> Fe {
    let mut out = ZERO;
    let mut carry = u128::from(c);
    for i in 0..4 {
        let v = u128::from(a[i]) + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    out
}

/// `a - c` modulo `2^256`.
fn sub_small(a: &Fe, c: u64) -> Fe {
    let mut out = ZERO;
    let mut borrow = c;
    for i in 0..4 {
        let (d, b) = a[i].overflowing_sub(borrow);
        out[i] = d;
        borrow = u64::from(b);
    }
    out
}

/// `a < p` (for a value read from bytes).
#[must_use]
pub fn is_reduced(a: &Fe) -> bool {
    !geq_p(a)
}

#[must_use]
pub fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = ZERO;
    let mut carry = 0_u128;
    for i in 0..4 {
        let v = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    if carry != 0 || geq_p(&out) {
        add_small(&out, C)
    } else {
        out
    }
}

#[must_use]
pub fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut out = ZERO;
    let mut borrow = 0_u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 || b2);
    }
    if borrow != 0 {
        sub_small(&out, C)
    } else {
        out
    }
}

#[must_use]
pub fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // 512-bit product
    let mut t = [0_u64; 8];
    for i in 0..4 {
        let mut carry = 0_u128;
        for j in 0..4 {
            let v = u128::from(t[i + j]) + u128::from(a[i]) * u128::from(b[j]) + carry;
            t[i + j] = v as u64;
            carry = v >> 64;
        }
        t[i + 4] = carry as u64;
    }
    // fold the high half: hi * 2^256 = hi * C (mod p)
    let c128 = u128::from(C);
    let mut r = [0_u64; 5];
    let mut carry = 0_u128;
    for i in 0..4 {
        let v = u128::from(t[i]) + u128::from(t[4 + i]) * c128 + carry;
        r[i] = v as u64;
        carry = v >> 64;
    }
    r[4] = carry as u64;
    // fold the (at most 34-bit) overflow limb the same way
    let mut carry = u128::from(r[4]) * c128;
    let mut out = ZERO;
    for i in 0..4 {
        let v = u128::from(r[i]) + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    if carry != 0 {
        // the sum wrapped: the wrapped value is tiny, adding C cannot wrap again
        out = add_small(&out, C);
    }
    if geq_p(&out) {
        out = add_small(&out, C);
    }
    out
}

#[must_use]
pub fn fe_sqr(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_is_zero(a: &Fe) -> bool {
    *a == ZERO
}

/// `a^e` for a fixed exponent given as limbs.
fn fe_pow(a: &Fe, e: &Fe) -> Fe {
    let mut r = ONE;
    for i in (0..256_usize).rev() {
        r = fe_sqr(&r);
        if (e[i / 64] >> (i % 64)) & 1 == 1 {
            r = fe_mul(&r, a);
        }
    }
    r
}

/// 32 big-endian bytes as limbs (not reduced).
#[must_use]
pub fn fe_from_be32(b: &[u8]) -> Option<Fe> {
    if b.len() != 32 {
        return None;
    }
    let mut out = ZERO;
    for (i, limb) in out.iter_mut().enumerate() {
        let end = 32 - 8 * i;
        let chunk: [u8; 8] = b.get(end - 8..end)?.try_into().ok()?;
        *limb = u64::from_be_bytes(chunk);
    }
    Some(out)
}

/// A `BigUint` below `2^256` as limbs.
#[must_use]
pub fn fe_from_big(v: &BigUint) -> Option<Fe> {
    let d = v.to_u64_digits();
    if d.len() > 4 {
        return None;
    }
    let mut out = ZERO;
    for (i, x) in d.iter().enumerate() {
        out[i] = *x;
    }
    Some(out)
}

fn curve_rhs(x: &Fe) -> Fe {
    let x3 = fe_mul(&fe_sqr(x), x);
    fe_add(&x3, &[7, 0, 0, 0])
}

/// `None` when the key is not accepted.
#[must_use]
pub fn public_point(pubkey: &[u8]) -> Option<(Fe, Fe)> {
    if pubkey.len() == 33 && matches!(pubkey.first(), Some(0x02 | 0x03)) {
        let prefix = *pubkey.first()?;
        let x = fe_from_be32(pubkey.get(1..)?)?;
        if !is_reduced(&x) {
            return None;
        }
        let rhs = curve_rhs(&x);
        let mut y = fe_pow(&rhs, &SQRT_EXP);
        let odd = y[0] & 1 == 1;
        if (!odd && prefix == 0x03) || (odd && prefix == 0x02) {
            if fe_is_zero(&y) {
                return None; // p - 0 = p would not be a coordinate
            }
            y = fe_sub(&ZERO, &y);
        }
        return (fe_sqr(&y) == rhs).then_some((x, y));
    }
    let raw: &[u8] = if pubkey.len() == 65 && pubkey.first() == Some(&0x04) {
        pubkey.get(1..)?
    } else if pubkey.len() == 64 {
        pubkey
    } else {
        return None;
    };
    let x = fe_from_be32(raw.get(..32)?)?;
    let y = fe_from_be32(raw.get(32..)?)?;
    if !is_reduced(&x) || !is_reduced(&y) {
        return None;
    }
    (fe_sqr(&y) == curve_rhs(&x)).then_some((x, y))
}

// ------------------------------------------------------------------------------------------------------- the group

#[derive(Clone, Copy)]
struct Jac {
    x: Fe,
    y: Fe,
    z: Fe,
}

const INFINITY: Jac = Jac { x: ONE, y: ONE, z: ZERO };

impl Jac {
    fn affine(x: Fe, y: Fe) -> Self {
        Self { x, y, z: ONE }
    }

    fn is_infinity(&self) -> bool {
        fe_is_zero(&self.z)
    }
}

fn dbl(a: &Jac) -> Jac {
    if a.is_infinity() || fe_is_zero(&a.y) {
        return INFINITY;
    }
    let xx = fe_sqr(&a.x);
    let yy = fe_sqr(&a.y);
    let yyyy = fe_sqr(&yy);
    let t = fe_mul(&a.x, &yy);
    let t2 = fe_add(&t, &t);
    let s = fe_add(&t2, &t2); // 4 * x * y^2
    let m = fe_add(&fe_add(&xx, &xx), &xx); // 3 * x^2
    let x3 = fe_sub(&fe_sqr(&m), &fe_add(&s, &s));
    let e2 = fe_add(&yyyy, &yyyy);
    let e4 = fe_add(&e2, &e2);
    let e8 = fe_add(&e4, &e4); // 8 * y^4
    let y3 = fe_sub(&fe_mul(&m, &fe_sub(&s, &x3)), &e8);
    let yz = fe_mul(&a.y, &a.z);
    let z3 = fe_add(&yz, &yz);
    Jac { x: x3, y: y3, z: z3 }
}

fn add(a: &Jac, b: &Jac) -> Jac {
    if a.is_infinity() {
        return *b;
    }
    if b.is_infinity() {
        return *a;
    }
    let z1z1 = fe_sqr(&a.z);
    let z2z2 = fe_sqr(&b.z);
    let u1 = fe_mul(&a.x, &z2z2);
    let u2 = fe_mul(&b.x, &z1z1);
    let s1 = fe_mul(&fe_mul(&a.y, &b.z), &z2z2);
    let s2 = fe_mul(&fe_mul(&b.y, &a.z), &z1z1);
    if u1 == u2 {
        return if s1 == s2 { dbl(a) } else { INFINITY };
    }
    let h = fe_sub(&u2, &u1);
    let r = fe_sub(&s2, &s1);
    let hh = fe_sqr(&h);
    let hhh = fe_mul(&h, &hh);
    let v = fe_mul(&u1, &hh);
    let x3 = fe_sub(&fe_sub(&fe_sqr(&r), &hhh), &fe_add(&v, &v));
    let y3 = fe_sub(&fe_mul(&r, &fe_sub(&v, &x3)), &fe_mul(&s1, &hhh));
    let z3 = fe_mul(&fe_mul(&a.z, &b.z), &h);
    Jac { x: x3, y: y3, z: z3 }
}

fn bit(k: &Fe, i: usize) -> bool {
    (k[i / 64] >> (i % 64)) & 1 == 1
}

fn bit_length(k: &Fe) -> usize {
    for i in (0..4_usize).rev() {
        if k[i] != 0 {
            return i * 64 + (64 - k[i].leading_zeros() as usize);
        }
    }
    0
}

/// `u1*G + u2*Q` by Shamir's trick with plain double-and-add (the simple method; used when the GLV split does not apply).
fn shamir(k1: &Fe, k2: &Fe, q: &Jac) -> Jac {
    let g = Jac::affine(GX, GY);
    let gq = add(&g, q);
    let bits = bit_length(k1).max(bit_length(k2));
    let mut acc = INFINITY;
    for i in (0..bits).rev() {
        acc = dbl(&acc);
        match (bit(k1, i), bit(k2, i)) {
            (true, true) => acc = add(&acc, &gq),
            (true, false) => acc = add(&acc, &g),
            (false, true) => acc = add(&acc, q),
            (false, false) => {}
        }
    }
    acc
}

// -------------------------------------------------------------------------------------------- scalars modulo n (Montgomery)

/// The group order `n`.
const N: Fe = [0xBFD2_5E8C_D036_4141, 0xBAAE_DCE6_AF48_A03B, 0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF_FFFF_FFFF];
/// `-n^-1 mod 2^64`.
const N_PRIME: u64 = 0x4B0D_FF66_5588_B13F;
/// `2^512 mod n` (converts into Montgomery form).
const R2: Fe = [0x896C_F214_67D7_D140, 0x7414_96C2_0E7C_F878, 0xE697_F5E4_5BCD_07C6, 0x9D67_1CD5_81C6_9BC5];
/// `2^256 mod n` (the number one in Montgomery form).
const R_MOD_N: Fe = [0x402D_A173_2FC9_BEBF, 0x4551_2319_50B7_5FC4, 1, 0];
/// `n - 2`, the exponent of the inverse.
const N_MINUS_2: Fe = [0xBFD2_5E8C_D036_413F, 0xBAAE_DCE6_AF48_A03B, 0xFFFF_FFFF_FFFF_FFFE, 0xFFFF_FFFF_FFFF_FFFF];
/// The cube root of one in the field, `beta` of the endomorphism `(x, y) -> (beta * x, y)`.
const BETA: Fe = [0xC139_6C28_7195_01EE, 0x9CF0_4975_12F5_8995, 0x6E64_479E_AC34_34E9, 0x7AE9_6A2B_657C_0710];

fn lt_n(a: &Fe) -> bool {
    for i in (0..4_usize).rev() {
        if a[i] != N[i] {
            return a[i] < N[i];
        }
    }
    false
}

/// `a - n` modulo `2^256`.
fn sub_n(a: &Fe) -> Fe {
    let mut out = ZERO;
    let mut borrow = 0_u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(N[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 || b2);
    }
    out
}

/// Montgomery product `a * b / 2^256 mod n` (CIOS), for `a`, `b` below `n`.
fn mont_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0_u64; 6];
    for i in 0..4 {
        let mut carry = 0_u128;
        for j in 0..4 {
            let v = u128::from(t[j]) + u128::from(a[j]) * u128::from(b[i]) + carry;
            t[j] = v as u64;
            carry = v >> 64;
        }
        let v = u128::from(t[4]) + carry;
        t[4] = v as u64;
        t[5] = (v >> 64) as u64;
        let m = t[0].wrapping_mul(N_PRIME);
        let v = u128::from(t[0]) + u128::from(m) * u128::from(N[0]);
        let mut carry = v >> 64;
        for j in 1..4 {
            let v = u128::from(t[j]) + u128::from(m) * u128::from(N[j]) + carry;
            t[j - 1] = v as u64;
            carry = v >> 64;
        }
        let v = u128::from(t[4]) + carry;
        t[3] = v as u64;
        carry = v >> 64;
        t[4] = t[5] + carry as u64;
        t[5] = 0;
    }
    let res = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || !lt_n(&res) {
        sub_n(&res)
    } else {
        res
    }
}

/// `s^(n-2)` in Montgomery form (`s` in `1..n`): the inverse of `s` times `2^256`.
fn sc_inv_mont(s: &Fe) -> Fe {
    let base = mont_mul(s, &R2);
    let mut r = R_MOD_N;
    for i in (0..256_usize).rev() {
        r = mont_mul(&r, &r);
        if bit(&N_MINUS_2, i) {
            r = mont_mul(&r, &base);
        }
    }
    r
}

// ------------------------------------------------------------------------------------------------------------- GLV + wNAF

struct Glv {
    a1: BigInt,
    /// `-b1` of the lattice basis.
    nb1: BigInt,
    a2: BigInt,
    n: BigInt,
}

fn glv() -> &'static Glv {
    static G: OnceLock<Glv> = OnceLock::new();
    G.get_or_init(|| {
        let hex = |h: &[u8]| BigInt::parse_bytes(h, 16).unwrap_or_default();
        Glv {
            a1: hex(b"3086D221A7D46BCDE86C90E49284EB15"),
            nb1: hex(b"E4437ED6010E88286F547FA90ABFE4C3"),
            a2: hex(b"114CA50F7A8E2F3F657C1108D9D44CFD8"),
            n: hex(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
        }
    })
}

fn to_bigint(a: &Fe) -> BigInt {
    let mut bytes = [0_u8; 32];
    for i in 0..4 {
        bytes[8 * i..8 * i + 8].copy_from_slice(&a[i].to_le_bytes());
    }
    BigInt::from_bytes_le(Sign::Plus, &bytes)
}

/// Sign (true = negative) and magnitude; `None` when it needs more than 192 bits.
fn signed_limbs(x: &BigInt) -> Option<(bool, Fe)> {
    let (sign, digits) = x.to_u64_digits();
    if digits.len() > 3 {
        return None;
    }
    let mut out = ZERO;
    for (i, d) in digits.iter().enumerate() {
        out[i] = *d;
    }
    Some((sign == Sign::Minus, out))
}

/// `k = k1 + k2 * lambda (mod n)` with `|k1|`, `|k2|` of about 128 bits (the lattice reduction of the GLV method).
fn split(k: &Fe) -> Option<((bool, Fe), (bool, Fe))> {
    let g = glv();
    let kb = to_bigint(k);
    let d = &g.n + &g.n;
    let t1 = &g.a1 * &kb;
    let t2 = &g.nb1 * &kb;
    let c1 = (&t1 + &t1 + &g.n) / &d; // round(b2 * k / n), b2 = a1
    let c2 = (&t2 + &t2 + &g.n) / &d; // round(-b1 * k / n)
    let k1 = &kb - &c1 * &g.a1 - &c2 * &g.a2;
    let k2 = &c1 * &g.nb1 - &c2 * &g.a1; // -c1 * b1 - c2 * b2
    Some((signed_limbs(&k1)?, signed_limbs(&k2)?))
}

const WG: u32 = 8;
const WQ: u32 = 5;
const MAX_DIGITS: usize = 264;

/// The wNAF digits of `mag` (odd digits below `2^(w-1)` in absolute value, at least `w - 1` zeros between non-zero ones); the number
/// of digits, or `None` when they do not fit.
fn wnaf(mag: &Fe, w: u32, out: &mut [i8; MAX_DIGITS]) -> Option<usize> {
    let mut k = *mag;
    let mut len = 0_usize;
    let mask = (1_u64 << w) - 1;
    while k != ZERO {
        if len >= MAX_DIGITS {
            return None;
        }
        let mut digit = 0_i64;
        if k[0] & 1 == 1 {
            let m = (k[0] & mask) as i64;
            digit = if m >= (1_i64 << (w - 1)) { m - (1_i64 << w) } else { m };
            // k -= digit
            if digit > 0 {
                let mut borrow = digit as u64;
                for limb in k.iter_mut() {
                    let (d, b) = limb.overflowing_sub(borrow);
                    *limb = d;
                    borrow = u64::from(b);
                }
            } else {
                let mut carry = digit.unsigned_abs();
                for limb in k.iter_mut() {
                    let (d, c) = limb.overflowing_add(carry);
                    *limb = d;
                    carry = u64::from(c);
                }
            }
        }
        out[len] = i8::try_from(digit).ok()?;
        len += 1;
        // k >>= 1
        for i in 0..4 {
            let high = if i < 3 { k[i + 1] << 63 } else { 0 };
            k[i] = (k[i] >> 1) | high;
        }
    }
    Some(len)
}

/// `count` odd multiples `P, 3P, 5P, ...`.
fn odd_multiples(p: &Jac, count: usize) -> Vec<Jac> {
    let p2 = dbl(p);
    let mut t: Vec<Jac> = Vec::with_capacity(count);
    t.push(*p);
    for i in 1..count {
        let next = add(&t[i - 1], &p2);
        t.push(next);
    }
    t
}

fn g_table() -> &'static Vec<Jac> {
    static T: OnceLock<Vec<Jac>> = OnceLock::new();
    T.get_or_init(|| odd_multiples(&Jac::affine(GX, GY), 1 << (WG - 2)))
}

/// `u1*G + u2*Q` with the GLV split and wNAF; `None` when the split does not fit (never for scalars below `n`).
fn mul_add_glv(u1: &Fe, u2: &Fe, q: &Jac) -> Option<Jac> {
    let (a1, b1) = split(u1)?;
    let (a2, b2) = split(u2)?;
    let negs = [a1.0, b1.0, a2.0, b2.0];
    let mags = [a1.1, b1.1, a2.1, b2.1];
    let widths = [WG, WG, WQ, WQ];
    let mut digits = [[0_i8; MAX_DIGITS]; 4];
    let mut lens = [0_usize; 4];
    for j in 0..4 {
        lens[j] = wnaf(&mags[j], widths[j], &mut digits[j])?;
    }
    let gt = g_table();
    let qt = odd_multiples(q, 1 << (WQ - 2));
    let top = lens.iter().copied().max().unwrap_or(0);
    let mut acc = INFINITY;
    for i in (0..top).rev() {
        acc = dbl(&acc);
        for j in 0..4 {
            if i >= lens[j] {
                continue;
            }
            let digit = digits[j][i];
            if digit == 0 {
                continue;
            }
            let table = if j < 2 { gt } else { &qt };
            let idx = (usize::from(digit.unsigned_abs()) - 1) / 2;
            let mut pt = *table.get(idx)?;
            if j % 2 == 1 {
                pt.x = fe_mul(&BETA, &pt.x); // lambda * P = (beta * x, y)
            }
            if (digit < 0) != negs[j] {
                pt.y = fe_sub(&ZERO, &pt.y);
            }
            acc = add(&acc, &pt);
        }
    }
    Some(acc)
}

/// Is the x coordinate of `acc` equal to `r` modulo `n`? `false` for the point at infinity. (`x < p`, so `x mod n == r` means `x == r`,
/// or `x == r + n` when `r + n < p`.)
fn check_x(acc: &Jac, r: &Fe) -> bool {
    if acc.is_infinity() {
        return false;
    }
    let z2 = fe_sqr(&acc.z);
    if acc.x == fe_mul(r, &z2) {
        return true;
    }
    let mut sum = ZERO;
    let mut carry = 0_u128;
    for i in 0..4 {
        let v = u128::from(r[i]) + u128::from(N[i]) + carry;
        sum[i] = v as u64;
        carry = v >> 64;
    }
    if carry == 0 && is_reduced(&sum) {
        return acc.x == fe_mul(&sum, &z2);
    }
    false
}

/// The ECDSA verification equation for `1 <= r, s < n`, the digest `e` (any 256-bit value) and the public point `(qx, qy)` on the curve:
/// `u1 = e / s`, `u2 = r / s`, and the x coordinate of `u1*G + u2*Q` must equal `r` modulo `n`.
#[must_use]
pub fn verify_rs(r: &Fe, s: &Fe, e: &Fe, qx: Fe, qy: Fe) -> bool {
    let c = sc_inv_mont(s); // 1/s in Montgomery form: mont_mul(x, c) = x / s
    let e_red = if lt_n(e) { *e } else { sub_n(e) }; // e < 2^256 < 2n
    let u1 = mont_mul(&e_red, &c);
    let u2 = mont_mul(r, &c);
    let q = Jac::affine(qx, qy);
    let acc = mul_add_glv(&u1, &u2, &q).unwrap_or_else(|| shamir(&u1, &u2, &q));
    check_x(&acc, r)
}
