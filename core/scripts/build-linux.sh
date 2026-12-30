#!/usr/bin/env bash
# Build Tencoin Core on Linux: target/release/{tencoind,tencoin-cli,tencoin-qt}.
#   scripts/build-linux.sh            # node + CLI + the graphical wallet
#   scripts/build-linux.sh --no-gui   # node + CLI only (no X11 / OpenGL libraries needed)
# Needs: Rust (rustup; the toolchain of rust-toolchain.toml). The GUI needs libx11, libxcb, libxkbcommon, libGL.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" == "--no-gui" ]]; then
  cargo build --release
else
  cargo build --release --features gui
fi
mkdir -p dist
tar -C target/release -czf "dist/tencoin-core-$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)-linux-x86_64.tar.gz" \
  $(ls target/release/tencoind target/release/tencoin-cli target/release/tencoin-qt 2>/dev/null | xargs -n1 basename)
echo "done: $(ls dist/*.tar.gz)"
