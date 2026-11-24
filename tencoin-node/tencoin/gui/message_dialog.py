"""
Sign / Verify Message dialog (File -> Sign Message / Verify Message).

One window with two tabs. It opens whether or not a wallet is decrypted;
the wallet password is asked for only when "Sign Message" is clicked and no
decrypted wallet is open. Verifying needs no wallet at all.

Signing is limited to the wallet's Legacy (P2PKH) addresses -- the signer's
public key is recovered from the signature and compared as a P2PKH address.
"""

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QHBoxLayout, QTabWidget, QWidget, QLabel,
        QLineEdit, QPlainTextEdit, QPushButton, QMessageBox, QTableWidget,
        QTableWidgetItem, QHeaderView, QDialogButtonBox,
    )
    from PyQt5.QtCore import Qt, QRectF, QSize
    from PyQt5.QtGui import QColor, QFont, QIcon, QPainter, QPen, QPixmap
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..utils.addresses import validate_address
from ..wallet import tcb, hd_wallet, wallet_path
from ..wallet import privkey as wallet_privkey
from ..wallet.message_signing import (
    MessageSigningError, sign_message_for_wallet_address, verify_message,
)
from .wallet_dialogs import OpenWalletDialog, ChooseWalletDialog
from . import themes
from .resources import get_app_icon

TAB_SIGN = 0
TAB_VERIFY = 1

ADDRESS_PLACEHOLDER = "Enter a Tencoin address"
SIGN_MESSAGE_PLACEHOLDER = "Enter the message you want to sign here"
SIGNATURE_PLACEHOLDER = 'Click "Sign Message" to generate signature'
VERIFY_MESSAGE_PLACEHOLDER = "The signed message to verify"
VERIFY_SIGNATURE_PLACEHOLDER = "The signature given when the message was signed"

_OK_STYLE = "color: #2e8b57; font-weight: bold;"
_FAIL_STYLE = "color: #cc3333; font-weight: bold;"


def _icon_color() -> "QColor":
    """Colour of the address-book icon: light on the dark theme, dark on the light theme."""
    return QColor("#e4e6ea") if themes.is_dark() else QColor("#1f2328")


def _address_book_icon(color) -> "QIcon":
    """A small notebook icon (cover, spine rings and text lines), drawn in `color`."""
    size = 64
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    pen = QPen(color)
    pen.setWidthF(4.5)
    pen.setCapStyle(Qt.RoundCap)
    painter.setPen(pen)
    painter.setBrush(Qt.NoBrush)
    painter.drawRoundedRect(QRectF(14, 6, 38, 52), 6, 6)           # cover
    for y in (16, 29, 42):                                         # spiral rings
        painter.drawLine(8, y, 20, y)
    pen.setWidthF(3.5)
    painter.setPen(pen)
    painter.drawLine(28, 20, 44, 20)                               # text lines
    painter.drawLine(28, 31, 44, 31)
    painter.drawLine(28, 42, 38, 42)
    painter.end()
    return QIcon(pixmap)


class AddressPickerDialog(QDialog):
    """Lists the wallet's labeled Legacy (P2PKH) receiving addresses; the chosen one lands in `selected`."""

    def __init__(self, rows, parent=None):
        super().__init__(parent)
        self.selected: str = None

        self.setWindowTitle("Choose Address")
        self.setMinimumWidth(560)
        self.setMinimumHeight(360)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Labeled Legacy (P2PKH) receiving addresses of this wallet:"))

        self.table = QTableWidget(len(rows), 2)
        self.table.setHorizontalHeaderLabels(["Label", "Address"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setFont(QFont("Consolas", 9))
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        for i, row in enumerate(rows):
            self.table.setItem(i, 0, QTableWidgetItem((row["label"] or "").strip() or "(no label)"))
            self.table.setItem(i, 1, QTableWidgetItem(row["address"]))
        if rows:
            self.table.selectRow(0)
        self.table.itemDoubleClicked.connect(lambda _item: self._on_select())
        layout.addWidget(self.table, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.select_btn = QPushButton("Select")
        self.select_btn.setDefault(True)
        self.select_btn.setEnabled(bool(rows))
        buttons.addButton(self.select_btn, QDialogButtonBox.AcceptRole)
        buttons.rejected.connect(self.reject)
        self.select_btn.clicked.connect(self._on_select)
        layout.addWidget(buttons)

    def _on_select(self):
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 1)
        if item is None:
            return
        self.selected = item.text()
        self.accept()


class MessageDialog(QDialog):
    """Sign / Verify Message: ONE independent window with two tabs.

    It has no parent (and is not modal), exactly like the Information / Peers / Mempool / Console window.
    A window that has a parent is an "owned" window and on Windows always stays on top of its owner, so
    the main window could not be brought to the front while this one was open. MainWindow keeps the
    reference and re-opens the same window on the requested tab (see open_tab).
    """

    def __init__(self, main_window, initial_tab: int = TAB_SIGN, parent=None):
        super().__init__(parent, Qt.Window)              # Qt.Window: a real top-level window, not a dialog of `parent`
        self.main_window = main_window
        icon = get_app_icon()
        if icon:
            self.setWindowIcon(icon)
        self._browse_wallet_name = None  # wallet whose addresses were browsed while none was open
        self._keep_inputs = 0            # >0 while this window itself is opening a wallet to sign with

        self.setWindowTitle("Sign / Verify Message")
        self.setMinimumSize(640, 520)

        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_sign_tab(), "Sign Message")
        self.tabs.addTab(self._build_verify_tab(), "Verify Message")
        layout.addWidget(self.tabs)
        self.tabs.setCurrentIndex(TAB_VERIFY if initial_tab == TAB_VERIFY else TAB_SIGN)

        # Enter inside a text box must not fire whichever button Qt would pick as the default.
        for button in self.findChildren(QPushButton):
            button.setAutoDefault(False)

    # ------------------------------------------------------------------ window
    def open_tab(self, tab: int):
        """Show the window on the Sign (TAB_SIGN) or Verify (TAB_VERIFY) tab and bring it to the front.

        A window that was closed starts empty when it is opened again; one that is already open just
        switches tab and keeps what is typed in it."""
        if not self.isVisible():
            self.reset()
        self.tabs.setCurrentIndex(TAB_VERIFY if tab == TAB_VERIFY else TAB_SIGN)
        self.show()
        if self.isMinimized():
            self.showNormal()
        self.raise_()
        self.activateWindow()

    def reset(self):
        """Empty both tabs (address, message, signature, verification result)."""
        self._browse_wallet_name = None
        self._on_sign_clear()
        self._on_verify_clear()

    def on_wallet_changed(self):
        """The open wallet was replaced by another one: what the Sign tab shows (address, message and
        above all the signature) belongs to the previous wallet, so it must not stay on screen."""
        if self._keep_inputs:
            return
        self._browse_wallet_name = None
        self._on_sign_clear()

    def on_theme_changed(self):
        """Called by themes.apply_theme (the window stays alive between openings)."""
        self.choose_address_btn.setIcon(_address_book_icon(_icon_color()))

    # ------------------------------------------------------------------ UI
    def _build_sign_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        address_row = QHBoxLayout()
        self.sign_address = QLineEdit()
        self.sign_address.setPlaceholderText(ADDRESS_PLACEHOLDER)
        address_row.addWidget(self.sign_address, 1)
        self.choose_address_btn = QPushButton()
        self.choose_address_btn.setIcon(_address_book_icon(_icon_color()))
        self.choose_address_btn.setIconSize(QSize(18, 18))
        self.choose_address_btn.setFixedWidth(self.sign_address.sizeHint().height() + 12)
        self.choose_address_btn.setToolTip("Address book")
        self.choose_address_btn.clicked.connect(self._on_choose_address)
        address_row.addWidget(self.choose_address_btn)
        layout.addLayout(address_row)

        self.sign_message = QPlainTextEdit()
        self.sign_message.setPlaceholderText(SIGN_MESSAGE_PLACEHOLDER)
        layout.addWidget(self.sign_message, 1)

        layout.addWidget(QLabel("Signature"))
        self.sign_signature = QPlainTextEdit()
        self.sign_signature.setReadOnly(True)
        self.sign_signature.setPlaceholderText(SIGNATURE_PLACEHOLDER)
        self.sign_signature.setFont(QFont("Consolas", 9))
        self.sign_signature.setMaximumHeight(90)
        layout.addWidget(self.sign_signature)

        buttons = QHBoxLayout()
        self.sign_btn = QPushButton("Sign Message")
        self.sign_btn.setObjectName("primaryBtn")
        self.sign_btn.clicked.connect(self._on_sign)
        buttons.addWidget(self.sign_btn)
        self.sign_clear_btn = QPushButton("Clear All")
        self.sign_clear_btn.clicked.connect(self._on_sign_clear)
        buttons.addWidget(self.sign_clear_btn)
        buttons.addStretch()
        layout.addLayout(buttons)
        return tab

    def _build_verify_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.verify_address = QLineEdit()
        self.verify_address.setPlaceholderText(ADDRESS_PLACEHOLDER)
        layout.addWidget(self.verify_address)

        self.verify_message_edit = QPlainTextEdit()
        self.verify_message_edit.setPlaceholderText(VERIFY_MESSAGE_PLACEHOLDER)
        layout.addWidget(self.verify_message_edit, 1)

        self.verify_signature = QLineEdit()
        self.verify_signature.setPlaceholderText(VERIFY_SIGNATURE_PLACEHOLDER)
        layout.addWidget(self.verify_signature)

        buttons = QHBoxLayout()
        self.verify_btn = QPushButton("Verify Message")
        self.verify_btn.setObjectName("primaryBtn")
        self.verify_btn.clicked.connect(self._on_verify)
        buttons.addWidget(self.verify_btn)
        self.verify_clear_btn = QPushButton("Clear All")
        self.verify_clear_btn.clicked.connect(self._on_verify_clear)
        buttons.addWidget(self.verify_clear_btn)
        self.verify_result = QLabel("")
        buttons.addWidget(self.verify_result)
        buttons.addStretch()
        layout.addLayout(buttons)

        # An old result must never stay on screen after an input changes.
        self.verify_address.textChanged.connect(self._clear_verify_result)
        self.verify_message_edit.textChanged.connect(self._clear_verify_result)
        self.verify_signature.textChanged.connect(self._clear_verify_result)
        return tab

    # ---------------------------------------------------------- wallet state
    def _unlocked_wallet(self):
        wallet = self.main_window.current_wallet
        if wallet and wallet_privkey.can_sign(wallet) and wallet.get("_tcb_path"):
            return wallet
        return None

    def _ensure_unlocked(self):
        """The decrypted wallet, asking for its password first if none is open. None if cancelled."""
        wallet = self._unlocked_wallet()
        if wallet:
            return wallet

        dialog = OpenWalletDialog(self.main_window.data_dir, self, main_window=self.main_window)
        if self._browse_wallet_name:
            for i in range(dialog.wallet_list.count()):
                if dialog.wallet_list.item(i).text() == self._browse_wallet_name:
                    dialog.wallet_list.setCurrentRow(i)
                    break
        if not dialog.exec_() or not dialog.opened:
            return None

        opened = dialog.opened
        self._keep_inputs += 1               # the user is in the middle of signing: keep what they typed
        try:
            self.main_window.current_wallet = opened
        finally:
            self._keep_inputs -= 1
        self.main_window.status_label.setText(f"Wallet '{opened.get('_name', '')}' opened")
        self.main_window._sync_current_wallet()
        if not wallet_privkey.can_sign(opened):
            QMessageBox.warning(
                self, "Cannot Sign",
                "This wallet has no seed or private key to sign with.",
            )
            return None
        return opened

    # --------------------------------------------------------- address picker
    def _address_book_tcb_path(self):
        """Path of the .tcb whose addresses to list. No password is needed (public data only)."""
        wallet = self.main_window.current_wallet
        if wallet and wallet.get("_tcb_path"):
            self._browse_wallet_name = None
            return wallet["_tcb_path"]

        data_dir = self.main_window.data_dir
        chooser = ChooseWalletDialog(data_dir, "Choose Wallet", self)
        if not chooser.exec_() or not chooser.chosen:
            return None
        path = wallet_path(data_dir, chooser.chosen).with_suffix(".tcb")
        if not path.exists():
            QMessageBox.warning(
                self, "No Address Data",
                f"No address file was found for wallet \"{chooser.chosen}\".\n"
                "Open the wallet once with its password (File \u2192 Wallet \u2192 Open Wallet) first.",
            )
            return None
        self._browse_wallet_name = chooser.chosen
        return str(path)

    def _on_choose_address(self):
        path = self._address_book_tcb_path()
        if not path:
            return
        try:
            conn = tcb.open_tcb(path)
            try:
                # Receiving addresses with a label, plus the addresses of imported private keys whether or
                # not they have a label: a wallet made from a private key cannot create or label others.
                rows = [
                    r for r in tcb.list_addresses(conn, "p2pkh")
                    if r["chain"] == hd_wallet.CHAIN_IMPORTED
                    or (r["chain"] == hd_wallet.CHAIN_EXTERNAL and (r.get("label") or "").strip())
                ]
            finally:
                conn.close()
        except Exception as e:
            QMessageBox.critical(self, "Could Not Read Addresses", str(e))
            return

        if not rows:
            QMessageBox.information(
                self, "No Labeled Addresses",
                "This wallet has no labeled Legacy (P2PKH) receiving addresses yet.\n"
                "In the Receive tab, enter a Label, choose the type \"Base58 (Legacy)\" "
                "and create a new receiving address.",
            )
            return

        picker = AddressPickerDialog(rows, self)
        if picker.exec_() and picker.selected:
            self.sign_address.setText(picker.selected)

    # ------------------------------------------------------------------ sign
    def _on_sign(self):
        address = self.sign_address.text().strip()
        message = self.sign_message.toPlainText()

        if not address:
            QMessageBox.warning(self, "Sign Message", "Enter a Tencoin address.")
            return
        info = validate_address(address)
        if not info.get("isvalid"):
            QMessageBox.warning(self, "Invalid Address", "That is not a valid Tencoin address.")
            return
        if info.get("type") != "p2pkh":
            QMessageBox.warning(
                self, "Unsupported Address",
                "Message signing only works with Legacy (P2PKH) addresses, "
                "the Base58 addresses that start with 'T'.",
            )
            return
        if not message:
            QMessageBox.warning(self, "Sign Message", "Enter the message you want to sign.")
            return

        wallet = self._ensure_unlocked()
        if wallet is None:
            return

        try:
            conn = tcb.open_tcb(wallet["_tcb_path"])
            try:
                signature = sign_message_for_wallet_address(
                    conn, wallet_privkey.signing_secret(wallet), address, message
                )
            finally:
                conn.close()
        except MessageSigningError as e:
            QMessageBox.warning(self, "Could Not Sign", str(e))
            return
        except Exception as e:
            QMessageBox.critical(self, "Signing Failed", str(e))
            return

        self.sign_signature.setPlainText(signature)

    def _on_sign_clear(self):
        self.sign_address.clear()
        self.sign_message.clear()
        self.sign_signature.clear()

    # ---------------------------------------------------------------- verify
    def _on_verify(self):
        address = self.verify_address.text().strip()
        message = self.verify_message_edit.toPlainText()
        signature = self.verify_signature.text().strip()

        try:
            ok = verify_message(address, message, signature)
        except MessageSigningError:
            ok = False

        if ok:
            self.verify_result.setStyleSheet(_OK_STYLE)
            self.verify_result.setText("Message verified")
        else:
            self.verify_result.setStyleSheet(_FAIL_STYLE)
            self.verify_result.setText("Message verification failed")

    def _clear_verify_result(self):
        self.verify_result.clear()

    def _on_verify_clear(self):
        self.verify_address.clear()
        self.verify_message_edit.clear()
        self.verify_signature.clear()
        self.verify_result.clear()
