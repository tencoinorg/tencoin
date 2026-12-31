// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! No I/O, no threads, no clock, no randomness. Hostile input returns an error value and never aborts the process. Arithmetic
//! is checked, or done in big integers.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

pub mod address;
pub mod block;
pub mod descriptors;
pub mod difficulty;
pub mod ecdsa;
pub mod fastec;
pub mod sigcheck;
pub mod error;
pub mod expiry;
pub mod genesis;
pub mod guard;
pub mod hash;
pub mod merkle;
pub mod params;
pub mod params_testnet;
pub mod pow;
pub mod retarget;
pub mod reward;
pub mod script;
pub mod sighash;
pub mod spend;
pub mod strict;
pub mod tmsg;
pub mod tx;
pub mod validation;
pub mod varint;
pub mod wif;
