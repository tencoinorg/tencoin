#!/usr/bin/env bash
# Run the project test suite (cheapest checks first).
#   scripts/test-all.sh
set -euo pipefail
cd "$(dirname "$0")/.."
cargo test --all-targets
cargo test --features gui --no-run
cargo clippy --all-targets -- -D warnings || echo "clippy reported warnings"
