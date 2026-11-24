"""
File > My Secrets: the hash-lock secrets the open wallet has saved (its .tcs file), one row per output.

Created (local time, UTC in the tooltip), transaction ID, output number, the secret in full, the locked
amount when the chain knows it, and a status computed live (wallet/secrets_view.py). Newest first, every
column sortable. Right-click a row: Copy Secret, Copy TXID, Delete Secret -- deleting asks the user to type
DELETE SECRET, because a lost secret means coins nobody can unlock.

The file is watched: the node removes a secret by itself once its coins are spent (wallet/secret_watcher.py)
and the table follows within a few seconds, without reopening the window. Needs no wallet password: the .tcs
is a plain file, like the .tcb.

The .tcs file is NOT encrypted and is not part of "Export backup file": copy it together with the .tcw
if the secrets should be backed up.
"""

import time

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QMessageBox,
        QTableWidget, QTableWidgetItem, QHeaderView, QMenu, QApplication, QWidget,
    )
    from PyQt5.QtCore import Qt, QTimer
    from PyQt5.QtGui import QFont, QColor, QFontDatabase
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..wallet import tcs as tcs_module
from ..wallet import secrets_view as sv
from ..wallet import timelock as tl
from ..utils import units

COLUMNS = ["Created", "TXID", "Vout", "Secret", "Amount (TEC)", "Status"]


def _column_labels():
    """The column headers; the Amount column is named after the unit chosen in Settings > Display."""
    labels = list(COLUMNS)
    labels[COL_AMOUNT] = f"Amount ({units.unit_label()})"
    return labels
COL_CREATED, COL_TXID, COL_VOUT, COL_SECRET, COL_AMOUNT, COL_STATUS = range(6)

REFRESH_MS = 3000
CONFIRM_PHRASE = "DELETE SECRET"

_STATUS_COLORS = {
    sv.STATUS_PENDING: "#d98c1f", sv.STATUS_LOCKED: "#2e8b57", sv.STATUS_SPENT: "#888888",
    sv.STATUS_NOT_ON_CHAIN: "#d9534f", sv.STATUS_MISMATCH: "#d9534f",
}
_DELETE_WARNING = (
    "This permanently removes the saved secret from this wallet's .tcs file. If the receiver has not "
    "spent the coins yet and you lose the secret, nobody can unlock them."
)


def _local_text(timestamp: int) -> str:
    """A Unix time as this computer's local date and time (blank for 0 = unknown)."""
    if not timestamp:
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
    except (OverflowError, OSError, ValueError):
        return str(timestamp)


class _SortItem(QTableWidgetItem):
    """A table item that sorts by a number (stored under Qt.UserRole) instead of by its text."""

    def __lt__(self, other):
        a, b = self.data(Qt.UserRole), other.data(Qt.UserRole)
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return a < b
        return super().__lt__(other)


class DeleteSecretDialog(QDialog):
    """Asks the user to type DELETE SECRET before one saved secret is removed. Cancel is the default."""

    def __init__(self, txid: str, vout: int, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Delete Secret")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)

        outpoint = QLabel(f"{txid}:{vout}")
        outpoint.setTextInteractionFlags(Qt.TextSelectableByMouse)
        outpoint.setWordWrap(True)
        layout.addWidget(outpoint)

        warning = QLabel(_DELETE_WARNING)
        warning.setWordWrap(True)
        layout.addWidget(warning)

        self.confirm_input = QLineEdit()
        self.confirm_input.setPlaceholderText(f"Type {CONFIRM_PHRASE} to confirm")
        self.confirm_input.textChanged.connect(self._on_text_changed)
        layout.addWidget(self.confirm_input)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        self.delete_btn = QPushButton("Delete")
        self.delete_btn.setEnabled(False)
        self.delete_btn.setAutoDefault(False)
        self.delete_btn.clicked.connect(self.accept)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setDefault(True)
        self.cancel_btn.clicked.connect(self.reject)
        buttons.addWidget(self.delete_btn)
        buttons.addWidget(self.cancel_btn)
        layout.addLayout(buttons)

    def _on_text_changed(self, text):
        # exactly the phrase; blanks around it are forgiven, anything else (case, inner spaces) is not
        self.delete_btn.setEnabled(text.strip() == CONFIRM_PHRASE)


class SecretsDialog(QDialog):
    def __init__(self, main_window, parent=None):
        super().__init__(parent or (main_window if isinstance(main_window, QWidget) else None))
        self.main_window = main_window
        self.rows = []
        self._state_key = None
        self.setWindowTitle("My Secrets")
        self.resize(1150, 420)

        layout = QVBoxLayout(self)
        self.summary_label = QLabel("")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.table = QTableWidget()
        self.table.setColumnCount(len(COLUMNS))
        self.table.setHorizontalHeaderLabels(_column_labels())
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        header = self.table.horizontalHeader()
        for col in range(len(COLUMNS)):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header.setStretchLastSection(False)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(COL_CREATED, Qt.DescendingOrder)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_context_menu)
        layout.addWidget(self.table)

        self.empty_label = QLabel(sv.EMPTY_TEXT)
        self.empty_label.setWordWrap(True)
        self.empty_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.empty_label)

        note = QLabel("The .tcs file is not encrypted and is not included in \"Export backup file\": "
                      "copy it together with the .tcw if you want these secrets backed up.")
        note.setWordWrap(True)
        layout.addWidget(note)

        bottom = QHBoxLayout()
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        bottom.addWidget(self.refresh_btn)
        bottom.addStretch(1)
        bottom.addWidget(close_btn)
        layout.addLayout(bottom)

        self.refresh()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._poll)
        self._timer.start(REFRESH_MS)

    # ------------------------------------------------------------------ data
    def _wallet_ready(self):
        wallet = self.main_window.current_wallet
        node_controller = getattr(self.main_window, "node_controller", None)
        path = tcs_module.tcs_path_of(wallet)
        if path is None:
            return None, "No wallet is open. Open or create a wallet first (File > Wallet)."
        if not node_controller:
            return None, "The node is not running."
        return (path, node_controller), ""

    def _store(self):
        ready, _ = self._wallet_ready()
        return tcs_module.TcsStore(ready[0]) if ready else None

    def _chain_marker(self):
        node_controller = getattr(self.main_window, "node_controller", None)
        try:
            return node_controller.blockchain.get_height(), node_controller.mempool.count()
        except Exception:
            return None

    def _poll(self):
        """Every few seconds: reload when the file changed (the node cleaned it) or the chain / mempool moved."""
        store = self._store()
        key = (store.signature() if store else None, self._chain_marker())
        if key != self._state_key:
            self.refresh()

    def refresh(self):
        ready, message = self._wallet_ready()
        if ready is None:
            self._set_rows([], message)
            return
        path, node_controller = ready
        store = tcs_module.TcsStore(path)
        saved = store.list_entries()
        rows = sv.build_rows(saved, node_controller.blockchain, node_controller.mempool)
        self._state_key = (store.signature(), self._chain_marker())
        self._set_rows(rows, "")
        notices = store.take_notices()
        if notices:
            QMessageBox.warning(self, "Secrets File Problem", "\n\n".join(notices))
        if any(r.status == sv.STATUS_SPENT for r in rows):
            watcher = getattr(node_controller, "secret_watcher", None)
            if watcher is not None:
                watcher.request_reconcile()           # the watcher removes them; the next poll drops the rows

    def _set_rows(self, rows, message):
        self.rows = list(rows)
        sort_col = self.table.horizontalHeader().sortIndicatorSection()
        sort_order = self.table.horizontalHeader().sortIndicatorOrder()
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(self.rows))
        mono = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        for r, row in enumerate(self.rows):
            created = _SortItem(_local_text(row.created_at))
            created.setData(Qt.UserRole, row.created_at)
            created.setToolTip(tl.format_utc(row.created_at) if row.created_at else "")
            self.table.setItem(r, COL_CREATED, created)
            self.table.setItem(r, COL_TXID, self._text_item(row.txid))
            vout = _SortItem(str(row.vout))
            vout.setData(Qt.UserRole, row.vout)
            self.table.setItem(r, COL_VOUT, vout)
            secret = self._text_item(row.secret)
            secret.setFont(mono)
            self.table.setItem(r, COL_SECRET, secret)
            amount = _SortItem("" if row.value is None else units.format_number(row.value))
            amount.setData(Qt.UserRole, row.value if row.value is not None else -1)
            amount.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table.setItem(r, COL_AMOUNT, amount)
            status = self._text_item(row.status_text)
            status.setForeground(QColor(_STATUS_COLORS[row.status]))
            self.table.setItem(r, COL_STATUS, status)
            for col in range(len(COLUMNS)):
                item = self.table.item(r, col)
                item.setData(Qt.UserRole + 1, (row.txid, row.vout))     # which secret this row is
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(sort_col, sort_order)
        has_rows = bool(self.rows)
        self.table.setVisible(has_rows)
        self.empty_label.setVisible(not has_rows and not message)
        self.empty_label.setText(sv.EMPTY_TEXT)
        if message:
            self.summary_label.setText(message)
        else:
            n = len(self.rows)
            self.summary_label.setText(f"{n} saved secret(s)" if n else "")

    @staticmethod
    def _text_item(text):
        item = QTableWidgetItem(str(text))
        item.setFlags(item.flags() | Qt.ItemIsSelectable)
        return item

    # ------------------------------------------------------------------ right-click menu
    def _row_at(self, pos):
        index = self.table.indexAt(pos)
        if not index.isValid():
            return None
        item = self.table.item(index.row(), COL_TXID)
        if item is None:
            return None
        txid, vout = item.data(Qt.UserRole + 1)
        return next((r for r in self.rows if r.txid == txid and r.vout == vout), None), index.row()

    def _show_context_menu(self, pos):
        found = self._row_at(pos)
        if not found or found[0] is None:
            return
        row, table_row = found
        self.table.selectRow(table_row)
        menu = QMenu(self)
        menu.addAction("Copy Secret", lambda: self.copy_secret(row))
        menu.addAction("Copy TXID", lambda: self.copy_txid(row))
        menu.addAction("Delete Secret", lambda: self.delete_secret(row))
        menu.exec_(self.table.viewport().mapToGlobal(pos))

    def copy_secret(self, row):
        QApplication.clipboard().setText(row.secret)

    def copy_txid(self, row):
        QApplication.clipboard().setText(row.txid)

    def delete_secret(self, row):
        """Delete Secret: confirm by typing DELETE SECRET, then remove just this (txid, vout)."""
        dialog = DeleteSecretDialog(row.txid, row.vout, self)
        if not dialog.exec_():
            return
        store = self._store()
        if store is None:
            return
        try:
            store.remove_secret(row.txid, row.vout)
        except tcs_module.TcsError as e:
            QMessageBox.critical(self, "Delete Failed", str(e))
            return
        watcher = getattr(getattr(self.main_window, "node_controller", None), "secret_watcher", None)
        if watcher is not None:
            try:
                watcher.refresh_index()
            except Exception:
                pass
        self.refresh()

    def done(self, result):
        self._timer.stop()
        super().done(result)
