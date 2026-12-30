// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! NOT part of the pure consensus module (it does I/O), but it keeps the same discipline where it can: no `unsafe`, no
//! `HashMap` (ordered maps only: the UTXO digest and every iteration order must be reproducible), and a damaged file is an
//! error value, never a panic.
//!
//! The index and the chainstate are the node's own.

pub mod blockfile;
pub mod blockstore;
pub mod chainselect;
pub mod chainstate;
pub mod chainstate_store;
pub mod codec;
pub mod digest;
pub mod fault;
pub mod metrics;
pub mod node;
pub mod reindex;
pub mod undo;
