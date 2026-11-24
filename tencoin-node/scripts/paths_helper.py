#!/usr/bin/env python3
"""Shared path helpers for install/run scripts."""

import sys
from pathlib import Path

# Allow importing tencoin before pip install (from repo root)
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tencoin.utils.paths import (  # noqa: E402
    get_default_data_dir,
    resolve_data_dir,
    ensure_data_layout,
    get_project_root,
    is_frozen,
)

__all__ = [
    "ROOT",
    "get_default_data_dir",
    "resolve_data_dir",
    "ensure_data_layout",
    "get_project_root",
    "is_frozen",
]
