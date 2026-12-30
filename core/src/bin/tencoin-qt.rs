// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! `tencoin-qt`: the graphical wallet (egui) with the node inside. Build with `cargo build --release --features gui`.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    if let Err(e) = tencoin_core::gui::app::run() {
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("tencoin-qt: {e}\n"));
        std::process::exit(1);
    }
}
