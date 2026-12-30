// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Tencoin Core: full node and wallet library.
#![forbid(unsafe_code)]

pub mod consensus;
/// Binary64 difficulty display helpers (not consensus-critical).
pub mod difficulty_display;
/// Mempool policy, orphan pool, fee estimation and block-template assembly.
pub mod mempool;
pub mod node;
/// P2P wire protocol and peer handling.
pub mod p2p;
/// JSON-RPC server, method table and CLI conversion.
pub mod rpc;
/// Block files, chainstate and undo data.
pub mod storage;
pub mod wallet;
#[cfg(feature = "gui")]
pub mod gui;
