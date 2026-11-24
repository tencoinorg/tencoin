"""Application icon and static resources."""

from pathlib import Path
from typing import Optional

try:
    from PyQt5.QtGui import QIcon
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False


def _icon_search_paths() -> list:
    root = Path(__file__).resolve().parent.parent.parent
    return [
        root / "TenCoin.ico",
        root / "tencoin.ico",  # the file ships in lower case (matters on Linux / macOS)
        root / "assets" / "TenCoin.ico",
        root / "assets" / "tencoin.ico",
        Path(__file__).resolve().parent / "TenCoin.ico",
        Path(__file__).resolve().parent / "tencoin.ico",
    ]


def find_icon_path() -> Optional[Path]:
    for p in _icon_search_paths():
        if p.is_file():
            return p
    return None


def get_app_icon():
    if not QT_AVAILABLE:
        return None
    path = find_icon_path()
    if path:
        return QIcon(str(path))
    return None
