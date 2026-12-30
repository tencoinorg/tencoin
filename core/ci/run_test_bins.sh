#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026-2027 A.Sh
# Restartable full-suite run: every test binary of `cargo test --release` is run on its own and its output kept in
# $OUT/<binary>.log; a binary whose log already ends in a passing result is skipped, so a run that was killed (background
# processes die when the session pauses) can simply be started again. Usage: setsid nohup ci/run_test_bins.sh > /dev/null 2>&1 &
# Summary: look at $OUT/_progress.txt (line ALLDONE at the end) and grep "^test result" in the logs.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT:-$ROOT/../test_bins_logs}
mkdir -p "$OUT"
cd "$ROOT" || exit 1
cargo test --release --no-run --message-format=json 2>/dev/null | python3 -c '
import sys, json
seen = set()
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("profile", {}).get("test"):
        seen.add(m["executable"])
print("\n".join(sorted(seen)))
' > "$OUT/_bins.txt"
while read -r bin; do
  name=$(basename "$bin")
  if grep -q "^test result: ok" "$OUT/$name.log" 2>/dev/null; then continue; fi
  "$bin" > "$OUT/$name.log" 2>&1
  echo "$name exit=$?" >> "$OUT/_progress.txt"
done < "$OUT/_bins.txt"
echo ALLDONE >> "$OUT/_progress.txt"
