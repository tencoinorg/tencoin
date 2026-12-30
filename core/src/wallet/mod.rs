// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Built so far: [`hmac`] (HMAC and PBKDF2 over `sha2`), [`bip39`] (+ [`bip39_wordlist`]), [`ec`] (private key to public key, deterministic
//! ECDSA signing), [`bip32`] (extended private keys, derivation, `xpub` / `xprv`). Not built yet: the wallet files (`.tcw`, `.tcb`),
//! the HD database, transaction construction and signing of whole transactions, the wallet RPC. See `HANDOFF_2026-12-11.md`.
//!
//! Security note: the arithmetic is `num-bigint`, which is NOT constant time. Do not expose the signing functions to an
//! attacker who can time them (a remote service); for a local wallet the risk is small, but it is a known limit until a
//! constant-time implementation replaces it.

pub mod bip32;
pub mod bip39;
pub mod bip39_wordlist;
pub mod ec;
pub mod hd;
pub mod balances;
pub mod bip21;
pub mod casefold_table;
pub mod console_core;
pub mod cf_table;
pub mod manager;
pub mod textutil;
pub mod payload;
pub mod privkey;
pub mod qr;
pub mod rawsign;
pub mod rescan;
pub mod restore;
pub mod message_signing;
pub mod schemas;
pub mod hashlock;
pub mod hd_db;
pub mod hd_wallet;
pub mod imported;
pub mod importprivkey_cmd;
pub mod keyring;
pub mod locks;
pub mod db;
pub mod dumpkey_cmd;
pub mod hmac;
pub mod secret;
pub mod secret_watcher;
pub mod secrets_view;
pub mod secret_engine;
pub mod tmsg_crypto;
pub mod send;
pub mod signing;
pub mod tcb;
pub mod tcm;
pub mod tcs;
pub mod tcw;
pub mod createtx;
pub mod history;
pub mod tmsg_inbox;
pub mod tmsg_send;
pub mod txfile;
pub mod timelock;
pub mod utxo_view;
pub mod wallet_admin;
pub mod xpub;
