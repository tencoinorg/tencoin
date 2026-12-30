#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Find and remove Rust comment lines under src/ that mention .py files.

Scans //. /// and //! comments (and any line whose first non-space token starts
with //). Shows every hit, then asks for confirmation before rewriting files.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SRC = ROOT / "src"

# A .py path/name: blockchain.py, wallet/send.py, ci/gen_rpc_spec.py, etc.
PY_MENTION = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9_])"
    r"(?:[\w./\\-]+/)?"
    r"[\w.-]+\.py\b"
)

# Line is a Rust line-comment (covers //, ///, //!, ////...)
COMMENT_PREFIX = re.compile(r"^(\s*)//(.*)$")


@dataclass(frozen=True)
class Hit:
    path: Path
    line_no: int  # 1-based
    text: str


def is_comment_line(line: str) -> bool:
    return COMMENT_PREFIX.match(line) is not None


def mentions_py_file(line: str) -> bool:
    return PY_MENTION.search(line) is not None


def collect_hits(src_dir: Path) -> list[Hit]:
    hits: list[Hit] = []
    files = sorted(src_dir.rglob("*.rs"))
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            if is_comment_line(line) and mentions_py_file(line):
                hits.append(Hit(path=path, line_no=i, text=line.rstrip("\n")))
    return hits


def show_hits(hits: list[Hit], src_dir: Path) -> None:
    if not hits:
        print("No matching comment lines found.")
        return

    by_file: dict[Path, list[Hit]] = {}
    for h in hits:
        by_file.setdefault(h.path, []).append(h)

    print(f"Found {len(hits)} comment line(s) in {len(by_file)} file(s):\n")
    for path in sorted(by_file, key=lambda p: str(p)):
        rel = path.relative_to(src_dir.parent) if src_dir.parent in path.parents else path
        print(f"=== {rel} ===")
        for h in by_file[path]:
            print(f"  {h.line_no:>6}: {h.text}")
        print()


def strip_file(path: Path, line_nos: set[int]) -> tuple[int, str]:
    """Return (removed_count, new_text). Preserves final newline if original had one."""
    original = path.read_text(encoding="utf-8")
    had_trailing_nl = original.endswith("\n")
    lines = original.splitlines()
    kept: list[str] = []
    removed = 0
    for i, line in enumerate(lines, start=1):
        if i in line_nos:
            removed += 1
            continue
        kept.append(line)
    new_text = "\n".join(kept)
    if had_trailing_nl or kept:
        new_text += "\n"
    # Avoid leaving a lone empty file without newline consistency for empty result
    if not kept:
        new_text = ""
    return removed, new_text


def apply_hits(hits: list[Hit]) -> None:
    by_file: dict[Path, set[int]] = {}
    for h in hits:
        by_file.setdefault(h.path, set()).add(h.line_no)

    total = 0
    for path, line_nos in sorted(by_file.items(), key=lambda kv: str(kv[0])):
        removed, new_text = strip_file(path, line_nos)
        path.write_text(new_text, encoding="utf-8", newline="\n")
        total += removed
        print(f"  updated {path}: removed {removed} line(s)")
    print(f"\nDone. Removed {total} line(s) from {len(by_file)} file(s).")


def confirm(prompt: str) -> bool:
    try:
        answer = input(prompt).strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Strip Rust // comments under src/ that mention .py files."
    )
    parser.add_argument(
        "--src",
        type=Path,
        default=DEFAULT_SRC,
        help=f"Source tree to scan (default: {DEFAULT_SRC})",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Apply removals without interactive confirmation (still prints the list first).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Only list matches; never rewrite files.",
    )
    args = parser.parse_args()

    src_dir = args.src.resolve()
    if not src_dir.is_dir():
        print(f"error: source directory not found: {src_dir}", file=sys.stderr)
        return 1

    hits = collect_hits(src_dir)
    show_hits(hits, src_dir)
    if not hits:
        return 0
    if args.dry_run:
        print("Dry run: no files changed.")
        return 0

    if not args.yes:
        print("These entire lines will be deleted from the listed files.")
        if not confirm("Proceed with deletion? [y/N] "):
            print("Aborted. No files changed.")
            return 2

    apply_hits(hits)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
