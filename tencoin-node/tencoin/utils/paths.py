"""
Path resolution for Tencoin Core (dev, installed, and PyInstaller bundle).
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Optional, Tuple

from .constants import CHAINSTATE_DIR, DATADIR_POINTER_FILE, DEFAULT_BLK

BLOCKS_DIR_NAME = "blocks"


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def get_bundle_dir() -> Optional[Path]:
    meipass = getattr(sys, "_MEIPASS", None)
    return Path(meipass) if meipass else None


def get_project_root() -> Path:
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def get_default_data_dir() -> Path:
    """
    OS default location (used for the datadir pointer).
    Windows: %APPDATA%\\Tencoin
    Linux/macOS: ~/.tencoin
    Override: TENCOIN_DATADIR environment variable
    """
    override = os.environ.get("TENCOIN_DATADIR")
    if override:
        return Path(override).expanduser().resolve()

    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home()
        return (base / "Tencoin").resolve()
    return (Path.home() / ".tencoin").resolve()


def _pointer_path() -> Path:
    return get_default_data_dir() / DATADIR_POINTER_FILE


def read_datadir_pointer() -> Optional[Path]:
    ptr = _pointer_path()
    if not ptr.exists():
        return None
    try:
        text = ptr.read_text(encoding="utf-8").strip()
        if not text:
            return None
        p = Path(text).expanduser()
        return p.resolve() if p.exists() else p
    except OSError:
        return None


def write_datadir_pointer(data_dir: Path) -> None:
    default = get_default_data_dir()
    default.mkdir(parents=True, exist_ok=True)
    _pointer_path().write_text(str(Path(data_dir).resolve()), encoding="utf-8")


def resolve_data_dir(datadir: Optional[str] = None) -> Path:
    """CLI --datadir wins; else pointer file; else OS default."""
    if datadir:
        return Path(datadir).expanduser().resolve()
    pointed = read_datadir_pointer()
    if pointed:
        return Path(pointed).expanduser().resolve()
    return get_default_data_dir()


def get_blocks_dir(data_dir) -> Path:
    """<data_dir>/blocks -- where the block files (blk*.dat) live. Nothing is created or moved."""
    return Path(data_dir) / BLOCKS_DIR_NAME


def ensure_blocks_dir(data_dir) -> Path:
    """
    Create <data_dir>/blocks and, once, move a block file an older version left directly in
    <data_dir> into it (os.replace on the same drive: atomic, nothing is copied or rewritten).
    A legacy file is never moved over a file that already exists in blocks/.
    Returns the blocks directory.
    """
    data_dir = Path(data_dir)
    blocks = get_blocks_dir(data_dir)
    blocks.mkdir(parents=True, exist_ok=True)
    for name in (DEFAULT_BLK, DEFAULT_BLK + ".invalid"):
        legacy, target = data_dir / name, blocks / name
        if legacy.is_file() and not target.exists():
            try:
                os.replace(str(legacy), str(target))
            except OSError:
                pass  # leave it where it is; the node then just starts from what it can read
    return blocks


def ensure_data_layout(data_dir: Path, create_config: bool = True) -> Path:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "indexes").mkdir(exist_ok=True)
    ensure_blocks_dir(data_dir)

    if create_config:
        conf = data_dir / "tencoin.conf"
        if not conf.exists():
            example = get_project_root() / "scripts" / "tencoin.conf.example"
            if example.exists():
                conf.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
            else:
                conf.write_text(
                    "\n".join([
                        "# Tencoin Core",
                        "p2p_port=10110",
                        "rpc_port=10111",
                        "rpc_bind=127.0.0.1",
                        "max_connections=8",
                        f"data_dir={data_dir}",
                        "log_level=INFO",
                        "log_file_enabled=1",
                        "gui_enabled=1",
                    ]),
                    encoding="utf-8",
                )

    return data_dir


DATA_FILE_NAMES = (
    "tencoin.conf",
    "config.json",
    "auth.json",
    "blk00000.dat",              # legacy single-file layout (<= 1.5.x); blocks/ is copied as a directory below
    "utxo.db",
    "utxo.db-wal",
    "utxo.db-shm",
    "mempool.db",
    "mempool.db-wal",
    "mempool.db-shm",
    "peers.db",
    "peers.db-wal",
    "peers.db-shm",
    "tencoin.log",
)


def migrate_data_dir(src: Path, dst: Path) -> Tuple[bool, str]:
    """
    Copy all node data to dst, verify, then remove src files.
    Never cut first. Pointer at the OS default location is updated last.
    """
    src = Path(src).resolve()
    dst = Path(dst).resolve()
    if src == dst:
        write_datadir_pointer(dst)
        return True, "Data directory unchanged"

    dst.mkdir(parents=True, exist_ok=True)
    (dst / "indexes").mkdir(exist_ok=True)
    (dst / BLOCKS_DIR_NAME).mkdir(exist_ok=True)

    copied = []
    try:
        for name in DATA_FILE_NAMES:
            s = src / name
            if s.exists() and s.is_file():
                d = dst / name
                shutil.copy2(s, d)
                if s.stat().st_size != d.stat().st_size:
                    return False, f"Copy size mismatch for {name}"
                copied.append(name)

        for sub in ("indexes", BLOCKS_DIR_NAME, CHAINSTATE_DIR, "legacy-backup"):
            src_sub = src / sub
            if not src_sub.is_dir():
                continue
            for root, _dirs, files in os.walk(src_sub):
                rel = Path(root).relative_to(src)
                (dst / rel).mkdir(parents=True, exist_ok=True)
                for f in files:
                    s = Path(root) / f
                    d = dst / rel / f
                    shutil.copy2(s, d)
                    if s.stat().st_size != d.stat().st_size:
                        return False, f"Copy size mismatch for {rel / f}"
                    copied.append(str(rel / f))
    except Exception as e:
        return False, f"Copy failed: {e}"

    write_datadir_pointer(dst)

    default = get_default_data_dir()
    try:
        for name in copied:
            p = src / name
            if p.is_file() and p.resolve() != _pointer_path().resolve():
                try:
                    p.unlink()
                except OSError:
                    pass
        if src != default:
            for sub in ("indexes", BLOCKS_DIR_NAME, CHAINSTATE_DIR, "legacy-backup"):
                if (src / sub).is_dir():
                    shutil.rmtree(src / sub, ignore_errors=True)
            try:
                if src.exists() and not any(src.iterdir()):
                    src.rmdir()
            except OSError:
                pass
        else:
            for sub in ("indexes", BLOCKS_DIR_NAME, CHAINSTATE_DIR, "legacy-backup"):
                if (src / sub).is_dir() and dst != src:
                    shutil.rmtree(src / sub, ignore_errors=True)
    except OSError as e:
        return True, f"Copied and verified, cleanup warning: {e}"

    return True, f"Migrated {len(copied)} files to {dst}"
