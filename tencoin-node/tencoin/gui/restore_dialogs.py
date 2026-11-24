"""
Restore Wallet GUI (File > Wallet > Restore Wallet):

    RestoreFromFileDialog    pick the .tcw, optionally its .tcb, enter the wallet password
    RestoreFromPhraseDialog  wallet name, 24-word recovery phrase, new password
    run_with_progress()      runs the (slow) restore in a background thread behind a
                             progress window with a Cancel button, so the GUI never freezes

All the real work lives in tencoin/wallet/restore.py; this module only draws it.
"""

from collections import namedtuple
from pathlib import Path

from ..wallet import privkey as wallet_privkey

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QHBoxLayout, QFormLayout, QLineEdit, QPlainTextEdit,
        QPushButton, QLabel, QFileDialog, QProgressBar, QMessageBox, QDialogButtonBox,
        QComboBox, QCheckBox,
    )
    from PyQt5.QtCore import Qt, QThread, pyqtSignal
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

FileParams = namedtuple("FileParams", "tcw tcb password")
PhraseParams = namedtuple("PhraseParams", "name phrase password")
KeyParams = namedtuple("KeyParams", "name private_key addr_type password")


def _path_row(line_edit, browse_text, on_browse):
    row = QHBoxLayout()
    row.addWidget(line_edit, 1)
    button = QPushButton(browse_text)
    button.clicked.connect(on_browse)
    row.addWidget(button)
    return row


class RestoreFromFileDialog(QDialog):
    """Step 1 .tcw file, step 2 .tcb file (optional), step 3 password."""

    def __init__(self, parent=None, start_dir=None):
        super().__init__(parent)
        self.params: FileParams = None
        self._start_dir = str(start_dir or Path.home())

        self.setWindowTitle("Restore Wallet from File")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)

        intro = QLabel(
            "Choose the wallet file (.tcw). If you still have the matching address file (.tcb), "
            "choose it too \u2014 it keeps your labels and request history. Without it, the wallet "
            "is rebuilt by scanning the blockchain (labels are numbered 1, 2, 3 \u2026 and you can "
            "rename them afterwards)."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        self.tcw_input = QLineEdit()
        self.tcw_input.setPlaceholderText("Wallet file (.tcw) \u2014 required")
        form.addRow("Wallet file:", _path_row(self.tcw_input, "Browse\u2026", self._browse_tcw))

        self.tcb_input = QLineEdit()
        self.tcb_input.setPlaceholderText("Address file (.tcb) \u2014 optional, leave empty if you do not have it")
        form.addRow("Address file:", _path_row(self.tcb_input, "Browse\u2026", self._browse_tcb))

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        form.addRow("Wallet password:", self.password_input)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #c0392b;")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Restore")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse_tcw(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Wallet File", self._start_dir, "Tencoin Wallet (*.tcw);;All files (*)")
        if path:
            self.tcw_input.setText(path)
            self._start_dir = str(Path(path).parent)

    def _browse_tcb(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Address File", self._start_dir, "Tencoin Wallet Data (*.tcb);;All files (*)")
        if path:
            self.tcb_input.setText(path)

    def _on_accept(self):
        tcw = self.tcw_input.text().strip().strip('"')
        tcb_path = self.tcb_input.text().strip().strip('"')
        password = self.password_input.text()
        if not tcw:
            self.error_label.setText("Choose the wallet file (.tcw).")
            return
        if not Path(tcw).is_file():
            self.error_label.setText("The wallet file was not found.")
            return
        if tcb_path and not Path(tcb_path).is_file():
            self.error_label.setText("The address file (.tcb) was not found. Fix the path or clear the field.")
            return
        if not password:
            self.error_label.setText("Enter the wallet password.")
            return
        self.params = FileParams(tcw, tcb_path or None, password)
        self.accept()

    def done(self, result):
        self.password_input.clear()      # do not keep the password in the widget
        super().done(result)


class RestoreFromPhraseDialog(QDialog):
    """Name + recovery phrase + the password the restored wallet file will be encrypted with."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.params: PhraseParams = None

        self.setWindowTitle("Restore Wallet from Recovery Phrase")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)

        intro = QLabel(
            "Enter the recovery phrase (the 24 words). The wallet is rebuilt by scanning the "
            "blockchain; its addresses are labelled 1, 2, 3 \u2026 and you can rename them afterwards."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("e.g. MyWallet")
        form.addRow("Wallet name:", self.name_input)

        self.phrase_input = QPlainTextEdit()
        self.phrase_input.setPlaceholderText("word1 word2 word3 \u2026")
        self.phrase_input.setFixedHeight(90)
        form.addRow("Recovery phrase:", self.phrase_input)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        form.addRow("New password:", self.password_input)
        self.confirm_input = QLineEdit()
        self.confirm_input.setEchoMode(QLineEdit.Password)
        form.addRow("Confirm password:", self.confirm_input)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #c0392b;")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Restore")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _on_accept(self):
        name = self.name_input.text().strip()
        phrase = self.phrase_input.toPlainText()
        password = self.password_input.text()
        if not name:
            self.error_label.setText("Enter a name for the wallet.")
            return
        if not phrase.strip():
            self.error_label.setText("Enter the recovery phrase.")
            return
        if password != self.confirm_input.text():
            self.error_label.setText("The two passwords do not match.")
            return
        if len(password) < 8:
            self.error_label.setText("The password must be at least 8 characters.")
            return
        self.params = PhraseParams(name, phrase, password)
        self.accept()

    def done(self, result):
        # do not leave the phrase / passwords lying in the widgets
        self.phrase_input.clear()
        self.password_input.clear()
        self.confirm_input.clear()
        super().done(result)


class RestoreFromPrivateKeyDialog(QDialog):
    """Wallet name + private key (WIF or Hex) + wallet type + the password the new wallet file is encrypted with."""

    TYPES = (
        ("p2wpkh", "p2wpkh \u2014 Native SegWit (tc1\u2026)"),
        ("p2sh", "p2sh \u2014 P2SH-SegWit (M\u2026)"),
        ("p2pkh", "p2pkh \u2014 Legacy (T\u2026)"),
        ("p2pk", "p2pk \u2014 Pay-to-Public-Key (pk(\u2026))"),
    )

    def __init__(self, parent=None):
        super().__init__(parent)
        self.params: KeyParams = None

        self.setWindowTitle("Restore Wallet from Private Key")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)

        intro = QLabel(
            "Enter a private key (WIF, or 64 hex digits) and choose the wallet type. A wallet made "
            "from a single key is not an HD wallet: it has this one address only, and whatever is "
            "left over by a payment returns to that same address."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("e.g. MyWallet")
        form.addRow("Wallet name:", self.name_input)

        self.key_input = QLineEdit()
        self.key_input.setEchoMode(QLineEdit.Password)
        self.key_input.setPlaceholderText("WIF or 64 hex digits")
        self.key_input.textChanged.connect(self._update_preview)
        form.addRow("Private key:", self.key_input)
        self.show_key_check = QCheckBox("Show the key")
        self.show_key_check.toggled.connect(
            lambda on: self.key_input.setEchoMode(QLineEdit.Normal if on else QLineEdit.Password))
        form.addRow("", self.show_key_check)

        self.type_combo = QComboBox()
        for addr_type, text in self.TYPES:
            self.type_combo.addItem(text, addr_type)
        self.type_combo.currentIndexChanged.connect(self._update_preview)
        form.addRow("Wallet type:", self.type_combo)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        form.addRow("New password:", self.password_input)
        self.confirm_input = QLineEdit()
        self.confirm_input.setEchoMode(QLineEdit.Password)
        form.addRow("Confirm password:", self.confirm_input)
        layout.addLayout(form)

        # what the key was recognised as, and the address it gives (so a wrong type is noticed before restoring)
        self.preview_label = QLabel("")
        self.preview_label.setWordWrap(True)
        self.preview_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.preview_label)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #c0392b;")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Restore")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _update_preview(self, *_):
        text = self.key_input.text().strip()
        self.error_label.setText("")
        if not text:
            self.preview_label.setText("")
            return
        try:
            parsed = wallet_privkey.parse_private_key(text)
            address, _script, _pub = wallet_privkey.derive_address(parsed, self.type_combo.currentData())
        except wallet_privkey.PrivateKeyError as e:
            self.preview_label.setText("")
            self.error_label.setText(str(e))
            return
        self.preview_label.setText(f"{parsed.description}\nAddress: {address}")

    def _on_accept(self):
        name = self.name_input.text().strip()
        key = self.key_input.text().strip()
        password = self.password_input.text()
        if not name:
            self.error_label.setText("Enter a name for the wallet.")
            return
        if not key:
            self.error_label.setText("Enter the private key.")
            return
        try:
            parsed = wallet_privkey.parse_private_key(key)
            wallet_privkey.derive_address(parsed, self.type_combo.currentData())
        except wallet_privkey.PrivateKeyError as e:
            self.error_label.setText(str(e))
            return
        if password != self.confirm_input.text():
            self.error_label.setText("The two passwords do not match.")
            return
        if len(password) < 8:
            self.error_label.setText("The password must be at least 8 characters.")
            return
        self.params = KeyParams(name, key, self.type_combo.currentData(), password)
        self.accept()

    def done(self, result):
        # do not leave the key / passwords lying in the widgets
        self.key_input.clear()
        self.password_input.clear()
        self.confirm_input.clear()
        self.preview_label.clear()
        super().done(result)


if QT_AVAILABLE:

    class _RestoreWorker(QThread):
        progress = pyqtSignal(str)
        succeeded = pyqtSignal(object)
        failed = pyqtSignal(object)

        def __init__(self, task, parent=None):
            super().__init__(parent)
            self._task = task
            self._cancel = False

        def cancel(self):
            self._cancel = True

        def run(self):
            try:
                self.succeeded.emit(self._task(self.progress.emit, lambda: self._cancel))
            except BaseException as exc:          # delivered to the GUI thread, never lost
                self.failed.emit(exc)


    class RestoreProgressDialog(QDialog):
        """A busy window: current step + Cancel. Closing it cancels the restore."""

        def __init__(self, title, task, parent=None):
            super().__init__(parent)
            self.result_value = None
            self.error = None
            self.setWindowTitle(title)
            self.setMinimumWidth(460)
            self.setModal(True)
            layout = QVBoxLayout(self)
            self.step_label = QLabel("Starting \u2026")
            self.step_label.setWordWrap(True)
            layout.addWidget(self.step_label)
            bar = QProgressBar()
            bar.setRange(0, 0)               # busy indicator
            layout.addWidget(bar)
            self.cancel_button = QPushButton("Cancel")
            self.cancel_button.clicked.connect(self.reject)
            layout.addWidget(self.cancel_button, 0, Qt.AlignRight)

            self.worker = _RestoreWorker(task, self)
            self.worker.progress.connect(self.step_label.setText)
            self.worker.succeeded.connect(self._on_success)
            self.worker.failed.connect(self._on_failure)

        def exec_(self):
            self.worker.start()
            super().exec_()
            self.worker.wait()
            return self.result_value, self.error

        def _on_success(self, value):
            self.result_value = value
            self.accept()

        def _on_failure(self, exc):
            self.error = exc
            self.accept()

        def reject(self):
            if self.worker.isRunning():
                self.worker.cancel()
                self.cancel_button.setEnabled(False)
                self.step_label.setText("Cancelling \u2026")
                return                       # the worker ends the dialog when it stops
            super().reject()


    def run_with_progress(parent, title, task):
        """
        Run task(progress, cancel) in a background thread behind a progress window.
        Returns (result, error); exactly one of them is not None.
        """
        return RestoreProgressDialog(title, task, parent).exec_()
