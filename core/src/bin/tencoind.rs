// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! `tencoind`: the Tencoin full node daemon. See `tencoin_core::node::daemon`.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match tencoin_core::node::daemon::parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("tencoind: error: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = tencoin_core::node::daemon::run(&opts) {
        eprintln!("tencoind: {e}");
        std::process::exit(1);
    }
}
