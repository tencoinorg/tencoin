// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh
//! Embeds `assets/tencoin.ico` as the icon of the Windows programs. Nothing here may fail the build: without a resource compiler the
//! programs are simply built without the icon.

fn main() {
    println!("cargo:rerun-if-changed=assets/tencoin.ico");
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/tencoin.ico");
        res.set("ProductName", "Tencoin Core");
        res.set("FileDescription", "Tencoin Core");
        res.set("LegalCopyright", "Copyright (C) 2026-2027 A.Sh");
        if let Err(e) = res.compile() {
            println!("cargo:warning=the icon could not be embedded: {e}");
        }
    }
}
