// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! The egui application (`tencoin-qt`), behind the `gui` cargo feature.

pub mod app;
pub mod dialogs;
pub mod host;
pub mod overview;
pub mod receive;
pub mod send;
pub mod send_lock;
pub mod txs;
pub mod tools;
pub mod widgets;
pub mod inbox;
mod localtime;
pub mod jv;
pub mod rpc;
pub mod splash;
pub mod theme;
pub mod units;
pub mod wallet;

pub const NA: &str = "N/A";

pub const PRODUCT_NAME: &str = "Tencoin Core";
pub const COPYRIGHT_YEARS: &str = "2026-2027";
pub const COPYRIGHT_HOLDER: &str = "A.Sh";
pub const WEBSITE_URL: &str = "https://tencoin.org/";
pub const SOURCE_URL: &str = "https://github.com/tencoinorg/tencoin";
