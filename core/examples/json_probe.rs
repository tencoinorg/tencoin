// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
// Probe used while building src/rpc/json.rs: classes of loads/dumps/repr/str for nested arrays and objects of the given depths.
use tencoin_core::rpc::json::{dumps, loads};
use tencoin_core::rpc::pystr::{py_repr, py_str};

fn main() {
    let depths: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    for kind in ['[', '{'] {
        for &d in &depths {
            let t = if kind == '[' {
                format!("{}{}", "[".repeat(d), "]".repeat(d))
            } else {
                format!("{}1{}", "{\"a\":".repeat(d), "}".repeat(d))
            };
            let t2 = t.clone();
            let h = std::thread::Builder::new()
                .stack_size(512 << 20)
                .spawn(move || {
                    let c = |ok: bool| if ok { "ok" } else { "ERR" };
                    match loads(&t2) {
                        Err(_) => "loads ERR".to_string(),
                        Ok(v) => format!(
                            "loads ok dumps {} repr {} str {}",
                            c(dumps(&v, None).is_ok()),
                            c(py_repr(&v).is_ok()),
                            c(py_str(&v).is_ok())
                        ),
                    }
                })
                .unwrap();
            println!("{kind} {d}: {}", h.join().unwrap());
        }
    }
}
