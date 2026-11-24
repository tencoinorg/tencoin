"""
Wallet GUI dialogs: Create, Open, and a mnemonic-backup display.

Address/public-key derivation from the seed is not implemented yet (see
tencoin/wallet/manager.py); these dialogs only cover create/open/backup/
export-mnemonic, per the current scope.
"""

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QHBoxLayout, QGridLayout, QFormLayout,
        QLineEdit, QPushButton, QLabel, QListWidget, QListWidgetItem,
        QMessageBox, QFrame, QApplication, QDialogButtonBox, QMenu, QInputDialog,
    )
    from PyQt5.QtCore import Qt
    from PyQt5.QtGui import QFont, QKeySequence
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..wallet import (
    list_wallets, create_wallet, open_wallet,
    WalletManagerError, TCWAuthError, TCWFormatError, TCWVersionError, TCWError,
)
from ..wallet import wallet_admin


def _friendly_open_error(exc: Exception) -> str:
    if isinstance(exc, TCWAuthError):
        return "Wrong password, or the file is corrupted."
    if isinstance(exc, TCWVersionError):
        return str(exc)
    if isinstance(exc, TCWFormatError):
        return f"This is not a valid wallet file.\n\n{exc}"
    if isinstance(exc, WalletManagerError):
        return str(exc)
    return str(exc)


class CreateWalletDialog(QDialog):
    """Prompts for a wallet name + password, then creates the .tcw file."""

    def __init__(self, data_dir, parent=None):
        super().__init__(parent)
        self.data_dir = data_dir
        self.created: dict = None  # {"path", "name", "mnemonic"} once accepted

        self.setWindowTitle("Create Wallet")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)

        intro = QLabel(
            "A new 24-word recovery phrase will be generated automatically.\n"
            "You can view and back it up afterwards from File \u2192 Wallet \u2192 Export Mnemonic."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        form = QFormLayout()
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("e.g. My Wallet")
        form.addRow("Wallet name:", self.name_input)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("At least 8 characters")
        form.addRow("Password:", self.password_input)

        self.confirm_input = QLineEdit()
        self.confirm_input.setEchoMode(QLineEdit.Password)
        self.confirm_input.setPlaceholderText("Retype password")
        form.addRow("Confirm password:", self.confirm_input)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #cc3333;")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.create_btn = QPushButton("Create")
        self.create_btn.setDefault(True)
        buttons.addButton(self.create_btn, QDialogButtonBox.AcceptRole)
        buttons.rejected.connect(self.reject)
        self.create_btn.clicked.connect(self._on_create)
        layout.addWidget(buttons)

        self.name_input.setFocus()

    def _on_create(self):
        name = self.name_input.text().strip()
        password = self.password_input.text()
        confirm = self.confirm_input.text()

        if not name:
            self.error_label.setText("Please enter a wallet name.")
            return
        if password != confirm:
            self.error_label.setText("Passwords do not match.")
            return
        if len(password) < 8:
            self.error_label.setText("Password must be at least 8 characters.")
            return

        try:
            self.created = create_wallet(self.data_dir, name, password)
        except (WalletManagerError, ValueError, TCWError) as e:
            self.error_label.setText(str(e))
            return
        except Exception as e:
            self.error_label.setText(f"Could not create wallet: {e}")
            return

        self.accept()


class ChangePasswordDialog(QDialog):
    """Asks for the wallet's current password, the new one and the new one again, then changes it."""

    def __init__(self, data_dir, wallet_name: str, parent=None):
        super().__init__(parent)
        self.data_dir = data_dir
        self.wallet_name = wallet_name
        self.setWindowTitle(f"Change Password \u2014 {wallet_name}")
        self.setMinimumWidth(420)

        layout = QVBoxLayout(self)
        intro = QLabel(
            f"Change the password of the wallet \"{wallet_name}\".\n"
            "The wallet is re-encrypted into a new file and checked before the old one is removed.")
        intro.setWordWrap(True)
        layout.addWidget(intro)
        form = QFormLayout()
        self.old_input, self.new_input, self.repeat_input = QLineEdit(), QLineEdit(), QLineEdit()
        for field in (self.old_input, self.new_input, self.repeat_input):
            field.setEchoMode(QLineEdit.Password)
        self.repeat_input.returnPressed.connect(self._on_change)
        form.addRow("Current password:", self.old_input)
        form.addRow("New password:", self.new_input)
        form.addRow("Repeat new password:", self.repeat_input)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #cc3333;")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.change_btn = QPushButton("Change Password")
        self.change_btn.setMinimumWidth(160)
        self.change_btn.setDefault(True)
        buttons.addButton(self.change_btn, QDialogButtonBox.AcceptRole)
        buttons.rejected.connect(self.reject)
        self.change_btn.clicked.connect(self._on_change)
        layout.addWidget(buttons)
        self.old_input.setFocus()

    def _on_change(self):
        old, new, again = self.old_input.text(), self.new_input.text(), self.repeat_input.text()
        if not old:
            self.error_label.setText("Enter the wallet's current password.")
            return
        if not new:
            self.error_label.setText("Enter the new password.")
            return
        if new != again:
            self.error_label.setText("The new password and its repetition are not the same.")
            return
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            wallet_admin.change_password(self.data_dir, self.wallet_name, old, new)
        except TCWAuthError:
            self.error_label.setText("The current password is wrong.")
            return
        except ValueError as e:                     # too weak
            self.error_label.setText(str(e))
            return
        except Exception as e:
            self.error_label.setText(f"The password was not changed: {e}")
            return
        finally:
            QApplication.restoreOverrideCursor()
        for field in (self.old_input, self.new_input, self.repeat_input):
            field.clear()
        self.accept()


if QT_AVAILABLE:
    class _TypedOnlyLineEdit(QLineEdit):
        """A line edit that must be typed into by hand: pasting and dropping text are ignored."""

        def keyPressEvent(self, event):
            if event.matches(QKeySequence.Paste) or (
                    event.key() == Qt.Key_Insert and event.modifiers() & Qt.ShiftModifier):
                event.ignore()
                return
            super().keyPressEvent(event)

        def contextMenuEvent(self, event):
            event.ignore()

        def insertFromMimeData(self, source):       # not used by QLineEdit, kept for completeness
            pass

        def dropEvent(self, event):
            event.ignore()


class DeleteWalletDialog(QDialog):
    """A clear warning, and the wallet is only deleted once DELETE_<name> has been typed exactly."""

    def __init__(self, wallet_name: str, is_open: bool = False, parent=None):
        super().__init__(parent)
        self.wallet_name = wallet_name
        self.required = wallet_admin.delete_confirmation_text(wallet_name)
        self.setWindowTitle(f"Delete Wallet \u2014 {wallet_name}")
        self.setMinimumWidth(500)

        layout = QVBoxLayout(self)
        warning = QLabel(
            f"<p><b style='color:#cc3333; font-size:15px'>Delete the wallet \u201c{wallet_name}\u201d?</b></p>"
            "<p>This <b>permanently deletes</b> the wallet and all of its files "
            "(.tcw, .tcb, .tcm, .tcs and .tch) from this computer. It <b>cannot be undone</b>.</p>"
            "<p><b>Make sure you have a backup first:</b> the 24-word recovery phrase (or, for a wallet made "
            "from a private key, the private key itself) written down and kept somewhere safe. "
            "<b>Without a backup, every coin in this wallet is lost forever.</b></p>")
        warning.setWordWrap(True)
        warning.setTextFormat(Qt.RichText)
        layout.addWidget(warning)
        if is_open:
            note = QLabel("This wallet is open at the moment; it will be closed first.")
            note.setWordWrap(True)
            layout.addWidget(note)

        prompt = QLabel(f"To confirm, type exactly:  <b>{self.required}</b>")
        prompt.setTextFormat(Qt.RichText)
        layout.addWidget(prompt)
        self.confirm_input = _TypedOnlyLineEdit()
        self.confirm_input.setPlaceholderText("Type it here (pasting is not possible)")
        self.confirm_input.textChanged.connect(self._on_text)
        layout.addWidget(self.confirm_input)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.delete_btn = QPushButton("Delete Wallet")
        self.delete_btn.setMinimumWidth(140)
        self.delete_btn.setEnabled(False)
        buttons.addButton(self.delete_btn, QDialogButtonBox.AcceptRole)
        buttons.rejected.connect(self.reject)
        self.delete_btn.clicked.connect(self.accept)
        layout.addWidget(buttons)
        self.confirm_input.setFocus()

    def _on_text(self, text: str):
        self.delete_btn.setEnabled(text.strip() == self.required)


class OpenWalletDialog(QDialog):
    """Lists existing wallets; on Open, decrypts the chosen one with the given password.

    Right click on a wallet: Change Password, Rename Wallet, Delete Wallet. `main_window` (found from the
    parent when not given) lets Rename / Delete close the wallet first if it is the one that is open."""

    def __init__(self, data_dir, parent=None, main_window=None):
        super().__init__(parent)
        self.data_dir = data_dir
        self.opened: dict = None  # decrypted payload dict once accepted
        self._main = main_window or getattr(parent, "main_window", None) or (
            parent if hasattr(parent, "current_wallet") else None)

        self.setWindowTitle("Open Wallet")
        self.setMinimumWidth(420)
        self.setMinimumHeight(360)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Select a wallet:"))

        self.wallet_list = QListWidget()
        names = list_wallets(data_dir)
        for name in names:
            self.wallet_list.addItem(QListWidgetItem(name))
        if names:
            self.wallet_list.setCurrentRow(0)
        self.wallet_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.wallet_list.customContextMenuRequested.connect(self._on_wallet_menu)
        layout.addWidget(self.wallet_list, 1)

        form = QFormLayout()
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.returnPressed.connect(self._on_open)
        form.addRow("Password:", self.password_input)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet("color: #cc3333;")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.open_btn = QPushButton("Open")
        self.open_btn.setDefault(True)
        self.open_btn.setEnabled(bool(names))
        buttons.addButton(self.open_btn, QDialogButtonBox.AcceptRole)
        buttons.rejected.connect(self.reject)
        self.open_btn.clicked.connect(self._on_open)
        layout.addWidget(buttons)

        if not names:
            self.error_label.setText("No wallets found yet. Use File \u2192 Wallet \u2192 Create first.")
        else:
            self.password_input.setFocus()

    def selected_name(self):
        item = self.wallet_list.currentItem()
        return item.text() if item else None

    # ---------------------------------------------------------------- right click: change password / rename / delete
    def _on_wallet_menu(self, pos):
        item = self.wallet_list.itemAt(pos)
        if item is None:
            return
        self.wallet_list.setCurrentItem(item)
        name = item.text()
        menu = QMenu(self)
        change = menu.addAction("Change Password")
        rename = menu.addAction("Rename Wallet")
        delete = menu.addAction("Delete Wallet")
        chosen = menu.exec_(self.wallet_list.viewport().mapToGlobal(pos))
        if chosen is change:
            self._change_password(name)
        elif chosen is rename:
            self._rename_wallet(name)
        elif chosen is delete:
            self._delete_wallet(name)

    def _wallet_is_open(self, name: str) -> bool:
        wallet = getattr(self._main, "current_wallet", None) if self._main is not None else None
        return bool(wallet) and wallet.get("_name") == name

    def _release_wallet(self, name: str):
        """Close the wallet if it is the one that is open: its files must not be in use while they change."""
        if self._wallet_is_open(name):
            self._main.close_open_wallet()

    def _reload_list(self, select: str = None):
        names = list_wallets(self.data_dir)
        self.wallet_list.clear()
        for n in names:
            self.wallet_list.addItem(QListWidgetItem(n))
        for i in range(self.wallet_list.count()):
            if select and self.wallet_list.item(i).text() == select:
                self.wallet_list.setCurrentRow(i)
                break
        else:
            if names:
                self.wallet_list.setCurrentRow(0)
        self.open_btn.setEnabled(bool(names))
        self.error_label.setText("" if names else "No wallets found yet. Use File \u2192 Wallet \u2192 Create first.")
        self.password_input.clear()

    def _tell_watcher(self):
        """The wallets' .tcs files changed: let the node's secret watcher look at them again."""
        try:
            self._main.node_controller.secret_watcher.refresh_index()
        except Exception:
            pass

    def _change_password(self, name: str):
        dialog = ChangePasswordDialog(self.data_dir, name, self)
        if dialog.exec_():
            QMessageBox.information(
                self, "Password Changed",
                f"The password of the wallet \"{name}\" was changed.\n\n"
                "The wallet was re-encrypted into a new file, checked, and only then was the old file removed.")

    def _rename_wallet(self, name: str):
        new_name, ok = QInputDialog.getText(
            self, "Rename Wallet", f"New name for the wallet \"{name}\":", QLineEdit.Normal, name)
        if not ok:
            return
        new_name = new_name.strip()
        if new_name == name:
            return
        try:
            wallet_admin._validate_name(new_name)
        except WalletManagerError as e:
            QMessageBox.warning(self, "Rename Wallet", str(e))
            return
        if self._wallet_is_open(name):
            if QMessageBox.question(
                    self, "Rename Wallet",
                    f"The wallet \"{name}\" is open at the moment. It will be closed to rename it "
                    "(open it again afterwards). Continue?",
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes) != QMessageBox.Yes:
                return
            self._release_wallet(name)
        try:
            renamed = wallet_admin.rename_wallet(self.data_dir, name, new_name)
        except Exception as e:
            QMessageBox.warning(self, "Rename Wallet", f"The wallet was not renamed.\n\n{e}")
            self._reload_list(select=name)
            return
        self._tell_watcher()
        self._reload_list(select=renamed)
        QMessageBox.information(
            self, "Wallet Renamed",
            f"The wallet \"{name}\" is now called \"{renamed}\".\n\n"
            "All of its files (.tcw, .tcb, .tcm, .tcs and .tch) were renamed.")

    def _delete_wallet(self, name: str):
        dialog = DeleteWalletDialog(name, is_open=self._wallet_is_open(name), parent=self)
        if not dialog.exec_():
            return
        self._release_wallet(name)
        try:
            wallet_admin.delete_wallet(self.data_dir, name)
        except Exception as e:
            QMessageBox.warning(self, "Delete Wallet", f"The wallet was not deleted completely.\n\n{e}")
            self._reload_list()
            return
        self._tell_watcher()
        self._reload_list()
        QMessageBox.information(self, "Wallet Deleted", f"The wallet \"{name}\" was deleted.")

    def _on_open(self):
        name = self.selected_name()
        if not name:
            self.error_label.setText("Select a wallet from the list.")
            return
        password = self.password_input.text()
        if not password:
            self.error_label.setText("Enter the wallet's password.")
            return
        try:
            self.opened = open_wallet(self.data_dir, name, password)
        except Exception as e:
            self.error_label.setText(_friendly_open_error(e))
            return
        self.accept()


class ChooseWalletDialog(QDialog):
    """Simple 'pick a wallet by name' list, no password (used for backup export)."""

    def __init__(self, data_dir, title="Choose Wallet", parent=None):
        super().__init__(parent)
        self.chosen: str = None

        self.setWindowTitle(title)
        self.setMinimumWidth(360)
        self.setMinimumHeight(300)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Select a wallet:"))

        self.wallet_list = QListWidget()
        names = list_wallets(data_dir)
        for name in names:
            self.wallet_list.addItem(QListWidgetItem(name))
        if names:
            self.wallet_list.setCurrentRow(0)
        self.wallet_list.itemDoubleClicked.connect(lambda _: self._on_accept())
        layout.addWidget(self.wallet_list, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        self.ok_btn = QPushButton("Select")
        self.ok_btn.setDefault(True)
        self.ok_btn.setEnabled(bool(names))
        buttons.addButton(self.ok_btn, QDialogButtonBox.AcceptRole)
        buttons.rejected.connect(self.reject)
        self.ok_btn.clicked.connect(self._on_accept)
        layout.addWidget(buttons)

        if not names:
            layout.addWidget(QLabel("No wallets found yet."))

    def _on_accept(self):
        item = self.wallet_list.currentItem()
        if not item:
            return
        self.chosen = item.text()
        self.accept()


class MnemonicDialog(QDialog):
    """Displays a 24-word recovery phrase as a numbered grid, with a copy button."""

    def __init__(self, wallet_name: str, mnemonic: str, parent=None):
        super().__init__(parent)
        self.mnemonic = mnemonic

        self.setWindowTitle(f"Recovery Phrase \u2014 {wallet_name}")
        self.setMinimumWidth(480)

        layout = QVBoxLayout(self)

        warning = QLabel(
            "\u26a0 Anyone with these words can spend this wallet's funds.\n"
            "Write them down and store them offline. Never share them or type them "
            "into a website."
        )
        warning.setWordWrap(True)
        warning.setStyleSheet(
            "color: #a15c00; background-color: #fff3cd; border: 1px solid #ffe08a; "
            "border-radius: 6px; padding: 10px;"
        )
        layout.addWidget(warning)

        grid_frame = QFrame()
        grid_frame.setFrameShape(QFrame.StyledPanel)
        grid = QGridLayout(grid_frame)
        grid.setSpacing(8)
        words = mnemonic.split()
        columns = 4
        mono = QFont("Consolas", 11)
        for i, word in enumerate(words):
            row, col = divmod(i, columns)
            cell = QLabel(f"{i + 1}. {word}")
            cell.setFont(mono)
            cell.setStyleSheet(
                "background-color: rgba(127,127,127,0.12); border-radius: 4px; padding: 6px;"
            )
            grid.addWidget(cell, row, col)
        layout.addWidget(grid_frame)

        button_row = QHBoxLayout()
        copy_btn = QPushButton("Copy to Clipboard")
        copy_btn.clicked.connect(self._copy)
        button_row.addWidget(copy_btn)
        button_row.addStretch()
        close_btn = QPushButton("Close")
        close_btn.setDefault(True)
        close_btn.clicked.connect(self.accept)
        button_row.addWidget(close_btn)
        layout.addLayout(button_row)

    def _copy(self):
        QApplication.clipboard().setText(self.mnemonic)
