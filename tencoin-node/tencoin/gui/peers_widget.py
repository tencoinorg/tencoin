"""
Peers widget — table + right-side detail panel (Bitcoin Core style).
"""

from datetime import datetime
from typing import List, Dict, Any, Optional

# Ban durations offered by the right-click menu: (menu text, seconds)
BAN_DURATIONS = [
    ("Ban for 1 hour", 3600),
    ("Ban for 1 day", 24 * 3600),
    ("Ban for 1 week", 7 * 24 * 3600),
    ("Ban for 1 year", 365 * 24 * 3600),
]

try:
    from PyQt5.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QTableWidget,
        QTableWidgetItem, QHeaderView, QPushButton, QLabel,
        QGroupBox, QMessageBox, QSplitter, QScrollArea,
        QFormLayout, QFrame, QMenu, QApplication, QStackedWidget,
    )
    from PyQt5.QtCore import Qt, pyqtSignal
    from PyQt5.QtGui import QFont
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False


def _read_only_item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(str(text))
    item.setFlags(Qt.ItemIsSelectable | Qt.ItemIsEnabled)
    return item


def _fmt_time(ts) -> str:
    if ts is None:
        return "—"
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return "—"
    if ts <= 0:
        return "—"
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_bytes(n) -> str:
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "0 B"
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.2f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def _fmt_ping(ping) -> str:
    if ping is None:
        return "—"
    try:
        return f"{float(ping) * 1000:.1f} ms"
    except (TypeError, ValueError):
        return "—"


class PeerDetailPanel(QFrame):
    """Right-side peer details panel with formatted fields (not raw JSON)."""

    closed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFrameShape(QFrame.StyledPanel)
        self.setMinimumWidth(300)
        self.setMaximumWidth(420)
        self._labels: Dict[str, QLabel] = {}
        self._setup_ui()
        self.hide()

    def _setup_ui(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(8, 8, 8, 8)
        outer.setSpacing(6)

        header = QHBoxLayout()
        self.title_label = QLabel("Peer details")
        self.title_label.setFont(QFont("Segoe UI", 10, QFont.Bold))
        header.addWidget(self.title_label)
        header.addStretch()
        close_btn = QPushButton("×")
        close_btn.setObjectName("peerCloseBtn")
        close_btn.setToolTip("Close")
        close_btn.clicked.connect(self._close)
        header.addWidget(close_btn)
        outer.addLayout(header)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        content = QWidget()
        self._content_layout = QVBoxLayout(content)
        self._content_layout.setSpacing(10)
        scroll.setWidget(content)
        outer.addWidget(scroll)

    def _add_section(self, title: str, fields: List[tuple]) -> None:
        box = QGroupBox(title)
        form = QFormLayout(box)
        form.setLabelAlignment(Qt.AlignRight | Qt.AlignVCenter)
        form.setFormAlignment(Qt.AlignLeft | Qt.AlignTop)
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(6)
        for key, label_text in fields:
            value = QLabel("—")
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)
            value.setWordWrap(True)
            if key in ("addr", "addrbind", "addrlocal", "subver"):
                value.setFont(QFont("Consolas", 9))
            form.addRow(f"{label_text}:", value)
            self._labels[key] = value
        self._content_layout.addWidget(box)

    def _clear_layout(self):
        while self._content_layout.count():
            item = self._content_layout.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()
        self._labels.clear()

    def show_peer(self, peer: Dict[str, Any]):
        self._clear_layout()
        addr = peer.get("addr", "?")
        self.title_label.setText(f"Peer — {addr}")

        direction = peer.get("connection_type") or ("inbound" if peer.get("inbound") else "outbound")
        self._add_section("General", [
            ("id", "Node id"),
            ("addr", "Address"),
            ("addrbind", "Bind address"),
            ("addrlocal", "Local address"),
            ("connection_type", "Connection type"),
            ("network", "Network"),
            ("inbound", "Inbound"),
            ("addnode", "Added manually"),
            ("whitelisted", "Whitelisted"),
        ])

        self._add_section("Version", [
            ("version", "Protocol version"),
            ("subver", "User agent"),
            ("relaytxes", "Relay transactions"),
        ])

        self._add_section("Ping", [
            ("pingtime", "Ping time"),
            ("minping", "Min ping"),
            ("timeoffset", "Time offset"),
        ])

        self._add_section("Time", [
            ("conntime", "Connected since"),
            ("lastsend", "Last send"),
            ("lastrecv", "Last receive"),
        ])

        self._add_section("Traffic", [
            ("bytessent", "Bytes sent"),
            ("bytesrecv", "Bytes received"),
            ("minfee_filter", "Min fee filter"),
        ])

        self._add_section("Blockchain", [
            ("startingheight", "Starting height"),
            ("synced_headers", "Headers synced"),
            ("synced_blocks", "Blocks synced"),
            ("banscore", "Ban score"),
        ])

        # Populate values
        self._set("id", str(peer.get("id", "—")))
        self._set("addr", peer.get("addr", "—"))
        self._set("addrbind", peer.get("addrbind", "—"))
        self._set("addrlocal", peer.get("addrlocal", "—"))
        self._set("connection_type", direction)
        self._set("network", peer.get("network", "—"))
        self._set("inbound", "Yes" if peer.get("inbound") else "No")
        self._set("addnode", "Yes" if peer.get("addnode") else "No")
        self._set("whitelisted", "Yes" if peer.get("whitelisted") else "No")
        self._set("version", str(peer.get("version", 0)))
        self._set("subver", peer.get("subver", "—"))
        self._set("relaytxes", "Yes" if peer.get("relaytxes") else "No")
        self._set("pingtime", _fmt_ping(peer.get("pingtime")))
        self._set("minping", _fmt_ping(peer.get("minping")))
        self._set("timeoffset", f"{peer.get('timeoffset', 0)} s")
        self._set("conntime", _fmt_time(peer.get("conntime")))
        self._set("lastsend", _fmt_time(peer.get("lastsend")))
        self._set("lastrecv", _fmt_time(peer.get("lastrecv")))
        self._set("bytessent", _fmt_bytes(peer.get("bytessent", 0)))
        self._set("bytesrecv", _fmt_bytes(peer.get("bytesrecv", 0)))
        self._set("minfee_filter", str(peer.get("minfee_filter", 0)))
        self._set("startingheight", str(peer.get("startingheight", 0)))
        self._set("synced_headers", "Yes" if peer.get("synced_headers") else "No")
        self._set("synced_blocks", "Yes" if peer.get("synced_blocks") else "No")
        self._set("banscore", str(peer.get("banscore", 0)))

        details = peer.get("servicedetails") or []
        names = peer.get("servicesnames") or []
        if details or names:
            svc_box = QGroupBox(f"Services (0x{str(peer.get('services', '0')).lstrip('0') or '0'})")
            svc_layout = QVBoxLayout(svc_box)
            if details:
                for d in details:
                    lbl = QLabel(f"<b>{d.get('name', '?')}</b> &mdash; {d.get('description', '')}")
                    lbl.setWordWrap(True)
                    lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
                    svc_layout.addWidget(lbl)
            else:
                lbl = QLabel(", ".join(names))
                lbl.setWordWrap(True)
                svc_layout.addWidget(lbl)
            self._content_layout.addWidget(svc_box)

        sent_per = peer.get("bytessent_per_msg") or {}
        recv_per = peer.get("bytesrecv_per_msg") or {}
        if sent_per or recv_per:
            msg_box = QGroupBox("Messages")
            msg_form = QFormLayout(msg_box)
            msg_form.setLabelAlignment(Qt.AlignRight)
            if sent_per:
                sent_lines = "\n".join(f"{k}: {_fmt_bytes(v)}" for k, v in sorted(sent_per.items()))
                sent_lbl = QLabel(sent_lines)
                sent_lbl.setFont(QFont("Consolas", 9))
                sent_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
                msg_form.addRow("Sent:", sent_lbl)
            if recv_per:
                recv_lines = "\n".join(f"{k}: {_fmt_bytes(v)}" for k, v in sorted(recv_per.items()))
                recv_lbl = QLabel(recv_lines)
                recv_lbl.setFont(QFont("Consolas", 9))
                recv_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
                msg_form.addRow("Received:", recv_lbl)
            self._content_layout.addWidget(msg_box)

        perms = peer.get("permissions") or []
        if perms:
            perm_lbl = QLabel(", ".join(str(p) for p in perms))
            perm_lbl.setWordWrap(True)
            perm_box = QGroupBox("Permissions")
            pl = QVBoxLayout(perm_box)
            pl.addWidget(perm_lbl)
            self._content_layout.addWidget(perm_box)

        self._content_layout.addStretch()
        self.show()

    def _set(self, key: str, value: str):
        if key in self._labels:
            self._labels[key].setText(str(value))

    def _close(self):
        self.hide()
        self.closed.emit()


class PeersWidget(QWidget):
    """
    The peers the node is connected to (no manual add box: the node finds its own peers) and, in a
    second view, the banned addresses. Everything else is on the right-click menu of a row:

      Peers view   Disconnect, Ban for 1 hour / 1 day / 1 week / 1 year, Copy address
      Banned view  Unban, Unban all
    """

    def __init__(self, node_controller=None, parent=None):
        if not QT_AVAILABLE:
            raise ImportError("PyQt5 is required for GUI mode")
        super().__init__(parent)
        self.node_controller = node_controller
        self._peers: List[Dict[str, Any]] = []
        self._banned: List[Dict[str, Any]] = []
        self._setup_ui()

    # ------------------------------------------------------------------ UI
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(8)

        views = QHBoxLayout()
        self.peers_btn = QPushButton("Peers")
        self.banned_btn = QPushButton("Banned")
        for b in (self.peers_btn, self.banned_btn):
            b.setCheckable(True)
            b.setAutoExclusive(True)
            views.addWidget(b)
        self.peers_btn.setChecked(True)
        self.peers_btn.clicked.connect(lambda: self._show_view(0))
        self.banned_btn.clicked.connect(lambda: self._show_view(1))
        views.addStretch()
        layout.addLayout(views)

        self.stack = QStackedWidget()

        # ---- connected peers
        splitter = QSplitter(Qt.Horizontal)
        self.peers_table = QTableWidget()
        self.peers_table.setColumnCount(8)
        self.peers_table.setHorizontalHeaderLabels([
            "Address", "Type", "Height", "Client", "Services", "Ping", "Sent", "Received",
        ])
        header = self.peers_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 8):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.peers_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.peers_table.setSelectionMode(QTableWidget.SingleSelection)
        self.peers_table.setAlternatingRowColors(True)
        self.peers_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.peers_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.peers_table.customContextMenuRequested.connect(self._peers_menu)
        self.peers_table.itemSelectionChanged.connect(self._on_peer_selected)
        splitter.addWidget(self.peers_table)

        self.detail_panel = PeerDetailPanel()
        self.detail_panel.closed.connect(self._clear_selection)
        splitter.addWidget(self.detail_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.stack.addWidget(splitter)

        # ---- banned addresses
        self.banned_table = QTableWidget()
        self.banned_table.setColumnCount(4)
        self.banned_table.setHorizontalHeaderLabels(["Address / subnet", "Banned until", "Time left", "Reason"])
        bh = self.banned_table.horizontalHeader()
        bh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        bh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        bh.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        bh.setSectionResizeMode(3, QHeaderView.Stretch)
        self.banned_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.banned_table.setSelectionMode(QTableWidget.SingleSelection)
        self.banned_table.setAlternatingRowColors(True)
        self.banned_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.banned_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.banned_table.customContextMenuRequested.connect(self._banned_menu)
        self.stack.addWidget(self.banned_table)

        layout.addWidget(self.stack, 1)

        bottom = QHBoxLayout()
        self.status_label = QLabel("Connected peers: 0")
        bottom.addWidget(self.status_label)
        bottom.addStretch()
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh_peers)
        bottom.addWidget(refresh_btn)
        layout.addLayout(bottom)

    def _show_view(self, index: int):
        self.stack.setCurrentIndex(index)
        self.refresh_peers()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh_peers()

    # ------------------------------------------------------------------ data
    @staticmethod
    def _normalize(peers_data) -> List[Dict[str, Any]]:
        if isinstance(peers_data, list):
            return peers_data
        if isinstance(peers_data, dict):
            if peers_data.get("error"):
                return []
            return peers_data.get("peers", [])
        return []

    def refresh_peers(self):
        if not self.node_controller:
            return
        try:
            self._peers = self._normalize(self.node_controller.rpc_call("getpeerinfo", {}))
            self._banned = self._normalize(self.node_controller.rpc_call("listbanned", {}))
            self._fill_table(self._peers)
            self._fill_banned(self._banned)
            self.peers_btn.setText(f"Peers ({len(self._peers)})")
            self.banned_btn.setText(f"Banned ({len(self._banned)})")
            if self.stack.currentIndex() == 0:
                self.status_label.setText(f"Connected peers: {len(self._peers)}")
            else:
                self.status_label.setText(f"Banned addresses: {len(self._banned)}")
        except Exception:
            pass

    @staticmethod
    def _short_services(peer: Dict[str, Any]) -> str:
        names = peer.get("servicesnames") or []
        return ", ".join(names)

    def _fill_table(self, peers: List[Dict[str, Any]]):
        selected_addr = self._selected_addr()
        self.peers_table.setRowCount(len(peers))
        for i, peer in enumerate(peers):
            addr = peer.get("addr", "?")
            direction = peer.get("connection_type") or ("inbound" if peer.get("inbound") else "outbound")
            height = peer.get("currentheight") or peer.get("startingheight", 0)
            self.peers_table.setItem(i, 0, _read_only_item(addr))
            self.peers_table.setItem(i, 1, _read_only_item(direction))
            self.peers_table.setItem(i, 2, _read_only_item(height))
            self.peers_table.setItem(i, 3, _read_only_item(peer.get("subver", peer.get("version", ""))))
            svc_item = _read_only_item(self._short_services(peer))
            svc_item.setToolTip("\n".join(f"{d.get('name')}: {d.get('description')}"
                                          for d in (peer.get("servicedetails") or [])))
            self.peers_table.setItem(i, 4, svc_item)
            self.peers_table.setItem(i, 5, _read_only_item(_fmt_ping(peer.get("pingtime"))))
            self.peers_table.setItem(i, 6, _read_only_item(_fmt_bytes(peer.get("bytessent", 0))))
            self.peers_table.setItem(i, 7, _read_only_item(_fmt_bytes(peer.get("bytesrecv", 0))))

        if selected_addr:
            for row in range(self.peers_table.rowCount()):
                if self.peers_table.item(row, 0).text() == selected_addr:
                    self.peers_table.selectRow(row)
                    break

    @staticmethod
    def _fmt_left(seconds) -> str:
        try:
            seconds = int(seconds)
        except (TypeError, ValueError):
            return "—"
        d, rem = divmod(max(0, seconds), 86400)
        h, rem = divmod(rem, 3600)
        m = rem // 60
        if d:
            return f"{d}d {h}h"
        if h:
            return f"{h}h {m}m"
        return f"{m}m"

    def _fill_banned(self, banned: List[Dict[str, Any]]):
        self.banned_table.setRowCount(len(banned))
        for i, b in enumerate(banned):
            self.banned_table.setItem(i, 0, _read_only_item(b.get("address", "?")))
            self.banned_table.setItem(i, 1, _read_only_item(_fmt_time(b.get("banned_until"))))
            self.banned_table.setItem(i, 2, _read_only_item(self._fmt_left(b.get("time_remaining"))))
            self.banned_table.setItem(i, 3, _read_only_item(b.get("ban_reason", "")))

    # ------------------------------------------------------------------ selection
    def _selected_addr(self) -> Optional[str]:
        rows = self.peers_table.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.peers_table.item(rows[0].row(), 0)
        return item.text() if item else None

    def _on_peer_selected(self):
        rows = self.peers_table.selectionModel().selectedRows()
        if not rows:
            self.detail_panel.hide()
            return
        idx = rows[0].row()
        if 0 <= idx < len(self._peers):
            self.detail_panel.show_peer(self._peers[idx])

    def _clear_selection(self):
        self.peers_table.clearSelection()
        self.detail_panel.hide()

    # ------------------------------------------------------------------ right-click menus
    def _row_at(self, table: "QTableWidget", pos) -> Optional[int]:
        row = table.rowAt(pos.y())
        if row < 0:
            return None
        table.selectRow(row)
        return row

    def _peers_menu(self, pos):
        row = self._row_at(self.peers_table, pos)
        if row is None:
            return
        addr = self.peers_table.item(row, 0).text()
        ip = addr.rsplit(":", 1)[0]
        menu = QMenu(self)
        menu.addAction("Disconnect").triggered.connect(lambda: self._disconnect(addr))
        menu.addSeparator()
        for text, seconds in BAN_DURATIONS:
            menu.addAction(text).triggered.connect(lambda _=False, s=seconds, t=text: self._ban(ip, s, t))
        menu.addSeparator()
        menu.addAction("Copy address").triggered.connect(lambda: QApplication.clipboard().setText(addr))
        menu.exec_(self.peers_table.viewport().mapToGlobal(pos))

    def _banned_menu(self, pos):
        row = self._row_at(self.banned_table, pos)
        menu = QMenu(self)
        if row is not None:
            address = self.banned_table.item(row, 0).text()
            menu.addAction("Unban").triggered.connect(lambda: self._unban(address))
        unban_all = menu.addAction("Unban all")
        unban_all.setEnabled(self.banned_table.rowCount() > 0)
        unban_all.triggered.connect(self._unban_all)
        menu.exec_(self.banned_table.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------------ actions
    def _call(self, method: str, params: Dict[str, Any]) -> bool:
        result = self.node_controller.rpc_call(method, params)
        if isinstance(result, dict) and result.get("error"):
            QMessageBox.critical(self, "Error", str(result["error"]))
            return False
        return True

    def _disconnect(self, addr: str):
        if self._call("disconnectnode", {"node": addr}):
            self._clear_selection()
            self.refresh_peers()

    def _ban(self, ip: str, seconds: int, label: str):
        if QMessageBox.question(
                self, "Ban", f"{label.replace('Ban', 'Ban ' + ip, 1)}?\n\n"
                              f"Every connection from {ip} is closed now and new ones are refused until the ban ends. "
                              f"You can lift it any time in the Banned view.") != QMessageBox.Yes:
            return
        if self._call("setban", {"subnet": ip, "command": "add", "bantime": seconds}):
            self._clear_selection()
            self.refresh_peers()

    def _unban(self, address: str):
        if self._call("setban", {"subnet": address, "command": "remove"}):
            self.refresh_peers()

    def _unban_all(self):
        if QMessageBox.question(self, "Unban all", "Remove every address from the ban list?") != QMessageBox.Yes:
            return
        if self._call("clearbanned", {}):
            self.refresh_peers()
