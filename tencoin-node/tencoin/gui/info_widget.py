"""
Information tab: current facts about the node and the chain, laid out like the
"Information" page of Bitcoin Core (General / Network / Block chain / Memory Pool,
plus a button that opens the debug log file).

Everything is read from the running NodeController; the values refresh while the
tab is visible (main_window calls refresh()).
"""

import time
from datetime import datetime, timezone
from pathlib import Path

try:
    from PyQt5.QtWidgets import (
        QWidget, QLabel, QPushButton, QGridLayout, QVBoxLayout, QHBoxLayout,
        QScrollArea, QFrame, QMessageBox,
    )
    from PyQt5.QtCore import Qt, QUrl
    from PyQt5.QtGui import QDesktopServices, QFont
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..utils.constants import NODE_VERSION, USER_AGENT, MAX_MEMPOOL_SIZE_MB
from ..utils.paths import get_blocks_dir

_TIME_FORMAT = "%a %b %d %H:%M:%S %Y"
_NA = "\u2014"


def _fmt_time(timestamp) -> str:
    if not timestamp:
        return _NA
    try:
        return datetime.fromtimestamp(int(timestamp)).strftime(_TIME_FORMAT)
    except (OverflowError, OSError, ValueError):
        return _NA


def _fmt_time_utc(timestamp) -> str:
    """A block timestamp is a UTC instant: show it in UTC, not in this computer's time zone."""
    if not timestamp:
        return _NA
    try:
        return datetime.fromtimestamp(int(timestamp), tz=timezone.utc).strftime(_TIME_FORMAT) + " UTC"
    except (OverflowError, OSError, ValueError):
        return _NA


class InformationWidget(QWidget):
    def __init__(self, node_controller=None, parent=None):
        super().__init__(parent)
        self.node_controller = node_controller
        self._startup_ts = None
        self.values = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(scroll)

        page = QWidget()
        scroll.setWidget(page)
        page_row = QHBoxLayout(page)
        page_row.setContentsMargins(16, 8, 16, 12)

        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(7)
        grid.setColumnMinimumWidth(0, 190)
        grid.setColumnStretch(1, 1)
        self._grid = grid
        self._row = 0

        self._section("General")
        self._field("version", "Client version")
        self._field("agent", "User Agent", indent=True)
        self._field("datadir", "Datadir", mono=True)
        self._field("blocksdir", "Blocksdir", mono=True)
        self._field("startup", "Startup time")

        self._section("Network")
        self._field("network", "Name")
        self._field("connections", "Number of connections")
        self._field("addresses", "Local Addresses")

        self._section("Block chain")
        self._field("height", "Current block height")
        self._field("blocktime", "Last block time")
        self._field("besthash", "Best block hash", mono=True)
        self._field("difficulty", "Difficulty")

        self._section("Memory Pool")
        self._field("mempool_count", "Current number of transactions")
        self._field("mempool_usage", "Memory usage")

        grid.setRowStretch(self._row, 1)
        page_row.addLayout(grid, 1)

        side = QVBoxLayout()
        side.setSpacing(4)
        side.addWidget(QLabel("Debug log file"), 0, Qt.AlignHCenter)
        self.open_log_btn = QPushButton("Open")
        self.open_log_btn.setToolTip("Open the debug log file with the default program")
        self.open_log_btn.clicked.connect(self._open_log)
        side.addWidget(self.open_log_btn)
        side.addStretch(1)
        page_row.addLayout(side)

        self.refresh()

    # ------------------------------------------------------------------ layout helpers
    def _section(self, title: str):
        label = QLabel(title)
        label.setObjectName("infoSection")
        self._grid.addWidget(label, self._row, 0, 1, 2)
        self._row += 1

    def _field(self, key: str, caption: str, indent: bool = False, mono: bool = False):
        name = QLabel(("    " if indent else "") + caption)
        name.setObjectName("infoKey")
        value = QLabel(_NA)
        value.setTextInteractionFlags(Qt.TextSelectableByMouse)
        value.setWordWrap(True)
        if mono:
            value.setFont(QFont("Consolas", 9))
        self._grid.addWidget(name, self._row, 0, Qt.AlignTop)
        self._grid.addWidget(value, self._row, 1)
        self.values[key] = value
        self._row += 1

    def _set(self, key: str, text):
        label = self.values[key]
        text = str(text)
        if label.text() != text:  # do not disturb a selection the user is making
            label.setText(text)

    # ------------------------------------------------------------------ data
    def set_node_controller(self, node_controller):
        self.node_controller = node_controller
        self._startup_ts = None
        self.refresh()

    def _rpc(self, method: str):
        try:
            result = self.node_controller.rpc_call(method, {})
        except Exception:
            return None
        if isinstance(result, dict) and result.get("error"):
            return None
        return result

    def refresh(self, status: dict = None):
        nc = self.node_controller
        if nc is None:
            return
        if status is None:
            try:
                status = nc.get_status()
            except Exception:
                return

        # General
        self._set("version", f"v{NODE_VERSION}")
        self._set("agent", USER_AGENT)
        data_dir = Path(nc.data_dir).resolve()
        self._set("datadir", data_dir)
        self._set("blocksdir", get_blocks_dir(data_dir))  # <datadir>/blocks, where blk*.dat live
        started = int(time.time() - float(status.get("uptime", 0)))
        if self._startup_ts is None or abs(started - self._startup_ts) > 3:  # ignore 1-2 s rounding jitter
            self._startup_ts = started
        self._set("startup", _fmt_time(self._startup_ts))

        # Network
        self._set("network", "main")
        conns = status.get("connections", 0)
        net = self._rpc("getnetworkinfo")
        if isinstance(net, dict) and "connections_in" in net:
            self._set("connections", f"{conns} (In: {net['connections_in']} / Out: {net['connections_out']})")
        else:
            self._set("connections", conns)
        addresses = []
        if isinstance(net, dict):
            for entry in net.get("localaddresses") or []:
                addresses.append(f"{entry.get('address')}:{entry.get('port')}")
        self._set("addresses", ", ".join(addresses) if addresses else "None")

        # Block chain
        self._set("height", f"{status.get('height', 0)}")
        self._set("blocktime", _fmt_time_utc(status.get("best_block_time")))
        self._set("besthash", status.get("best_block_hash") or _NA)
        self._set("difficulty", f"{status.get('difficulty', 0):.4f}")

        # Memory pool
        pool = self._rpc("getmempoolinfo")
        if isinstance(pool, dict) and "bytes" in pool:
            count, used = pool.get("size", 0), pool.get("bytes", 0)
        else:
            count, used = status.get("mempool_count", 0), status.get("mempool_size_kb", 0) * 1024
        self._set("mempool_count", count)
        self._set("mempool_usage", f"{used / 1024:.2f} kB / {MAX_MEMPOOL_SIZE_MB:.2f} MB")

    # ------------------------------------------------------------------ debug log
    def _log_path(self) -> Path:
        name = "tencoin.log"
        try:
            name = self.node_controller.config.get("log_file_name", name)
        except Exception:
            pass
        return Path(self.node_controller.data_dir) / name

    def _open_log(self):
        if self.node_controller is None:
            return
        path = self._log_path()
        if not path.is_file():
            QMessageBox.information(self, "Debug log file", f"The log file does not exist yet:\n{path}")
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
            QMessageBox.warning(self, "Debug log file", f"Could not open the log file:\n{path}")
