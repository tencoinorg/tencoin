// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! All behaviour is in `tencoin_core::rpc::cli::run_cli`; this file only connects it to the process (arguments, environment,
//! standard streams, exit status).

use std::io::{Read, Write};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let env = tencoin_core::rpc::cli::CliEnv::from_process();
    let mut read_stdin = || {
        let mut text = String::new();
        let _ = std::io::stdin().read_to_string(&mut text);
        text
    };
    let out = tencoin_core::rpc::cli::run_cli(&argv, &env, &mut read_stdin);
    let _ = std::io::stdout().write_all(out.stdout.as_bytes());
    let _ = std::io::stderr().write_all(out.stderr.as_bytes());
    std::process::exit(out.code);
}
