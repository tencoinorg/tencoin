// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Exhaustive check, over EVERY `u32` value of `bits`, that the integer rule (written out here independently)
//!     accept  iff  target != 0  and  2 * target <= bits_to_target(DIFFICULTY_1_BITS)
//! gives the same verdict as BOTH the consensus function (`consensus::difficulty::meets_minimum_difficulty`) and the Rust port
//! of the Python float rule (`difficulty_display::meets_minimum_difficulty_float`), which in turn is differential-tested against
//! the Python reference. It proves equality of the Rust implementations, NOT equality with Python on each value. It is an
//! analysis tool for the R8 decision (R8_EXCEPTIONS.md, option B, chosen 2026-10-27), not a test of the CI and not part of the
//! consensus module. It does not use the oracle.
//!
//! Usage: cargo run --locked --release --example prove_min_difficulty_u32 [-- THREADS]
use num_bigint::BigUint;
use num_traits::Zero;
use tencoin_core::consensus::difficulty::meets_minimum_difficulty;
use tencoin_core::consensus::params::DIFFICULTY_1_BITS;
use tencoin_core::consensus::pow::bits_to_target;
use tencoin_core::difficulty_display::meets_minimum_difficulty_float;

fn main() {
    let threads: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let unit = bits_to_target(DIFFICULTY_1_BITS);
    let total: u64 = 1 << 32;
    let chunk = total / threads;
    let mut handles = vec![];
    for t in 0..threads {
        let unit = unit.clone();
        handles.push(std::thread::spawn(move || {
            let (lo, hi) = (
                t * chunk,
                if t + 1 == threads {
                    total
                } else {
                    (t + 1) * chunk
                },
            );
            let (mut accepted, mut rejected, mut diff, mut first) = (0u64, 0u64, 0u64, None);
            for v in lo..hi {
                let bits = v as u32;
                let target = bits_to_target(bits);
                let integer_rule = !target.is_zero() && (&target * BigUint::from(2u32)) <= unit;
                if integer_rule != meets_minimum_difficulty(bits)
                    || integer_rule != meets_minimum_difficulty_float(bits)
                {
                    diff += 1;
                    first.get_or_insert(bits);
                }
                if integer_rule {
                    accepted += 1;
                } else {
                    rejected += 1;
                }
            }
            (accepted, rejected, diff, first)
        }));
    }
    let (mut a, mut r, mut d, mut first) = (0u64, 0u64, 0u64, None);
    for h in handles {
        let (x, y, z, f) = h.join().expect("thread");
        a += x;
        r += y;
        d += z;
        first = first.or(f);
    }
    println!("checked {} values of bits (0..=0xffffffff): integer rule accepts {a}, rejects {r}; disagreements of the independent integer rule with the consensus function or the float port: {d}; first: {first:?}", a + r);
    std::process::exit(i32::from(d != 0));
}
