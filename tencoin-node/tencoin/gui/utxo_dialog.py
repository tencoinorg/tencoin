"""
File > UTXOs: every UTXO of the open wallet, of every kind (normal, time lock, hash lock, ...).

A hash-locked coin (C2, a C3 dual lock, or the REDEEM side of a C4 refund lock) whose secret the wallet does not
have shows a "Spend" button. It opens a
small window asking for the secret; the wallet checks that SHA-256 of it equals the hash stored in
the UTXO. If it does, the secret is saved in the wallet's .tcb next to that UTXO, the coin moves
from Locked to Available, and from then on the wallet spends it like any other coin and puts the
secret into the transaction by itself -- the user is never asked again.

A refund lock (C4) has two owners. The row says which path is open: the redeem owner spends the coin before the
expiry (with the secret), the refund owner after the expiry (no secret, so no Spend button -- the coin just
turns "Available - refundable" and is spent like any other coin from the Send tab).

Needs no wallet password: only the (public) .tcb file is read and written. What it shows is built
by wallet/utxo_view.py.
"""

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QMessageBox,
        QTableWidget, QTableWidgetItem, QHeaderView,
    )
    from PyQt5.QtCore import Qt
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..wallet import tcb, hd_wallet
from ..wallet import hashlock as hl
from ..wallet import secret_engine as se
from ..wallet import timelock as tl
from ..wallet import utxo_view as uv
from ..utils import units

COLUMNS = ["Type", "Amount (TEC)", "Status", "Details", "Address", "Confirmations", "TXID:vout", ""]
COL_ACTION = len(COLUMNS) - 1


def _column_labels():
    """The column headers; the Amount column is named after the unit chosen in Settings > Display."""
    labels = list(COLUMNS)
    labels[1] = f"Amount ({units.unit_label()})"
    return labels

_STATUS_COLORS = {uv.STATUS_AVAILABLE: "#2e8b57", uv.STATUS_LOCKED: "#d98c1f", uv.STATUS_IMMATURE: "#888888"}
_ERROR_STYLE = "color: #d9534f;"


class SecretDialog(QDialog):
    """Asks for the secret of one hash-locked UTXO and verifies it before accepting."""

    def __init__(self, utxo: dict, parent=None):
        super().__init__(parent)
        self.utxo = utxo
        self.preimage = None
        self.setWindowTitle("Enter the secret")
        self.setMinimumWidth(560)

        layout = QVBoxLayout(self)
        sh = hl.utxo_secret_hash(utxo)
        dual = hl.utxo_kind(utxo) == hl.KIND_TIMELOCK_HASHLOCK
        refund = hl.utxo_kind(utxo) == hl.KIND_HASHLOCK_EXPIRY
        full = hl.utxo_kind(utxo) == hl.KIND_FULL
        if full:
            after = (
                "If they match, the secret is saved with this UTXO. The coins are a FULL LOCK: nobody can spend them "
                "before the lock is reached; from then up to and including the expiry the wallet will spend them like "
                "any other coins (REDEEM) and add the secret to the transaction by itself. After the expiry the "
                "redeem path is closed for good and only the refund address can spend these coins."
            )
        elif refund:
            after = (
                "If they match, the secret is saved with this UTXO and the coins become available to REDEEM: the "
                "wallet will spend them like any other coins and add the secret to the transaction by itself. "
                "This only works up to and including the expiry block; after it the redeem path is closed for good and "
                "only the refund address can spend these coins."
            )
        elif dual:
            after = (
                "If they match, the secret is saved with this UTXO. The coins also have a TIME LOCK, so they "
                "stay Locked until that time arrives; from then on the wallet will spend them like any other "
                "coins and add the secret to the transaction by itself."
            )
        else:
            after = (
                "If they match, the secret is saved with this UTXO and the coins become available: the wallet "
                "will spend them like any other coins and add the secret to the transaction by itself."
            )
        info = QLabel(
            f"UTXO {utxo['txid']}:{utxo['vout']} ({units.format_amount(utxo['value'])}) was sent to one of "
            f"your addresses with a "
            f"{'full lock (time lock + hash lock + expiry + refund address)' if full else 'refund lock (hash lock + expiry + refund address)' if refund else 'dual lock (time lock + hash lock)' if dual else 'hash lock'}.\n\n"
            f"Enter the original secret. The wallet hashes it with SHA-256 and compares the result with the "
            f"hash stored in this UTXO:\n{sh.hex() if sh else '(invalid)'}\n\n" + after
        )
        info.setWordWrap(True)
        info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(info)

        self.secret_input = QLineEdit()
        self.secret_input.setPlaceholderText(f"Secret (text, 1-{hl.HASHLOCK_MAX_PREIMAGE_SIZE} bytes)")
        self.secret_input.returnPressed.connect(self._accept)
        layout.addWidget(self.secret_input)

        self.error_label = QLabel("")
        self.error_label.setWordWrap(True)
        self.error_label.setStyleSheet(_ERROR_STYLE)
        layout.addWidget(self.error_label)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        self.ok_btn = QPushButton("Verify and save")
        self.ok_btn.clicked.connect(self._accept)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        buttons.addWidget(self.ok_btn)
        buttons.addWidget(cancel)
        layout.addLayout(buttons)

    def _accept(self):
        try:
            se.check_secret(self.secret_input.text())      # a TCS- secret with a typo is caught before it is hashed
            self.preimage = hl.check_secret_for_utxo(self.secret_input.text(), self.utxo)
        except (se.SecretFormatError, hl.HashlockError) as e:
            self.error_label.setText(str(e))
            return
        self.accept()


class UtxosDialog(QDialog):
    def __init__(self, main_window, parent=None):
        super().__init__(parent or main_window)
        self.main_window = main_window
        self.rows = []
        self.setWindowTitle("Wallet UTXOs")
        self.resize(1200, 460)

        layout = QVBoxLayout(self)
        self.summary_label = QLabel("")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.table = QTableWidget()
        self.table.setColumnCount(len(COLUMNS))
        self.table.setHorizontalHeaderLabels(_column_labels())
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        header = self.table.horizontalHeader()
        for col in range(len(COLUMNS)):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header.setStretchLastSection(False)
        layout.addWidget(self.table)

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

    # ------------------------------------------------------------------ data
    def _wallet_ready(self):
        wallet = self.main_window.current_wallet
        node_controller = getattr(self.main_window, "node_controller", None)
        if not wallet or not wallet.get("_tcb_path"):
            return None, "No wallet is open. Open or create a wallet first (File > Wallet)."
        if not node_controller:
            return None, "The node is not running."
        return (wallet, node_controller), ""

    def refresh(self):
        ready, message = self._wallet_ready()
        self.table.setRowCount(0)
        self.rows = []
        if ready is None:
            self.summary_label.setText(message)
            return
        wallet, node_controller = ready
        conn = tcb.open_tcb(wallet["_tcb_path"])
        try:
            blockchain = node_controller.blockchain
            height, block_time = tl.chain_reference(blockchain)
            utxos = hd_wallet.wallet_utxos(conn, blockchain.utxo_set)
        finally:
            conn.close()
        self.rows = uv.build_rows(utxos, height, block_time)
        self._fill_table()
        t = uv.totals(self.rows)
        self.summary_label.setText(
            f"{len(self.rows)} UTXO(s) \u00b7 Available: {units.format_amount(t[uv.STATUS_AVAILABLE])} \u00b7 "
            f"Locked: {units.format_amount(t[uv.STATUS_LOCKED])}"
            + (f" \u00b7 Immature: {units.format_amount(t[uv.STATUS_IMMATURE])}" if t[uv.STATUS_IMMATURE] else "")
            + f"\nChain tip: block {height}, block time {tl.format_utc(block_time) if block_time else '-'}"
        )

    def _item(self, text, color=None):
        item = QTableWidgetItem(str(text))
        if color:
            try:
                from PyQt5.QtGui import QColor
                item.setForeground(QColor(color))
            except Exception:
                pass
        return item

    def _fill_table(self):
        self.table.setRowCount(len(self.rows))
        for r, row in enumerate(self.rows):
            self.table.setItem(r, 0, self._item(row.kind_label))
            amount = self._item(units.format_number(row.value))
            amount.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table.setItem(r, 1, amount)
            self.table.setItem(r, 2, self._item(row.status_text, _STATUS_COLORS.get(row.status)))
            self.table.setItem(r, 3, self._item(row.detail))
            self.table.setItem(r, 4, self._item(row.address))
            self.table.setItem(r, 5, self._item(row.confirmations))
            self.table.setItem(r, 6, self._item(row.outpoint))
            if row.needs_secret:
                btn = QPushButton("Spend")
                btn.setToolTip("Enter the secret of this hash lock to unlock these coins")
                btn.clicked.connect(lambda _checked=False, row=row: self._spend(row))
                self.table.setCellWidget(r, COL_ACTION, btn)

    # ------------------------------------------------------------------ Spend (enter the secret)
    def _spend(self, row):
        dialog = SecretDialog(row.utxo, self)
        if not dialog.exec_():
            return
        wallet = self.main_window.current_wallet
        conn = tcb.open_tcb(wallet["_tcb_path"])
        try:
            uv.enter_secret(conn, row.utxo, dialog.secret_input.text())
        except hl.HashlockError as e:
            QMessageBox.warning(self, "Wrong Secret", str(e))
            return
        finally:
            conn.close()
        self.refresh()
        now = next((r for r in self.rows if r.outpoint == row.outpoint), None)
        if now is not None and now.status != uv.STATUS_AVAILABLE and row.kind == hl.KIND_FULL:
            # a full lock (C5): still LOCKED (before its lock), or expired while the dialog was open
            QMessageBox.information(
                self, "Secret Saved",
                f"The secret matches and is saved, but {units.format_amount(row.value)} from {row.outpoint} is not "
                f"redeemable right now ({now.status_text}).",
            )
        elif now is not None and now.status != uv.STATUS_AVAILABLE and row.kind == hl.KIND_HASHLOCK_EXPIRY:
            # a refund lock (C4) that expired while the dialog was open: the redeem path is closed
            QMessageBox.information(
                self, "Secret Saved",
                f"The secret matches and is saved, but {units.format_amount(row.value)} from {row.outpoint} can no longer be "
                f"redeemed ({now.status_text}).",
            )
        elif now is not None and now.status != uv.STATUS_AVAILABLE:
            # a dual lock (C3) whose time has not arrived: the secret is saved, the coins stay Locked
            QMessageBox.information(
                self, "Secret Saved",
                f"The secret matches and is saved. {units.format_amount(row.value)} from {row.outpoint} stays Locked until "
                f"its time lock is reached ({now.status_text}). After that the wallet will spend it like any "
                f"other coins and add the secret to the transaction by itself.",
            )
        else:
            QMessageBox.information(
                self, "Secret Saved",
                f"The secret matches. {units.format_amount(row.value)} from {row.outpoint} is now Available: the wallet will "
                f"spend it like any other coins and add the secret to the transaction by itself.",
            )
        refresh_balances = getattr(self.main_window, "_refresh_balances", None)
        if callable(refresh_balances):
            refresh_balances()
