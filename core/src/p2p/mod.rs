// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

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

pub mod addrman;
pub mod ban;
pub mod book;
pub mod identity;
pub mod messages;
pub mod netaddr;
pub mod node;
pub mod protocol;
pub mod registry;
pub mod relay;
pub mod session;
pub mod shadow;
pub mod tcp;
pub mod util;
pub mod wire;
