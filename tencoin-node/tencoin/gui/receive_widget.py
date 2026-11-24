"""
Receive tab: create new receiving addresses, build payment requests (with a
BIP-21 QR code), and browse recent requests.

Needs an open wallet (main_window.current_wallet) -- shows a prompt instead
of the form when none is open.
"""

try:
    from PyQt5.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QLabel, QLineEdit,
        QComboBox, QPushButton, QListWidget, QListWidgetItem, QSplitter,
        QMessageBox, QFrame, QInputDialog, QMenu,
    )
    from PyQt5.QtCore import Qt
    from PyQt5.QtGui import QPixmap, QPainter, QColor, QFont
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..wallet import tcb, hd_wallet
from ..wallet import privkey as wallet_privkey
from ..wallet.bip21 import build_payment_uri
from ..wallet.qr import build_qr_matrix
from ..utils.constants import TENOS_PER_TEC
from ..utils import units

# How many entries "Recent requests" lists (a restored wallet can have more than the 100 default).
REQUEST_LIST_LIMIT = 1000

TYPE_LABELS = [
    ("p2wpkh", "Bech32 (SegWit)"),
    ("p2pkh", "Base58 (Legacy)"),
    ("p2sh", "Base58 (P2SH)"),
]


def _tec_to_teno(text: str):
    """The Amount box (in the unit chosen in Settings > Display) -> Teno, or None when it is empty."""
    text = (text or "").strip()
    if not text:
        return None
    try:
        return units.parse_number(text, allow_zero=True)
    except ValueError:
        raise ValueError("Amount must be a number that is not negative") from None


def _matrix_to_pixmap(matrix, module_px: int = 6):
    size = len(matrix)
    pixmap = QPixmap(size * module_px, size * module_px)
    pixmap.fill(QColor("white"))
    painter = QPainter(pixmap)
    painter.setPen(Qt.NoPen)
    painter.setBrush(QColor("black"))
    for y, row in enumerate(matrix):
        for x, dark in enumerate(row):
            if dark:
                painter.drawRect(x * module_px, y * module_px, module_px, module_px)
    painter.end()
    return pixmap


class ReceiveWidget(QWidget):
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.current_address = None  # the address the QR/Copy buttons currently act on
        self._shown_unit = units.current_unit()   # the unit the Amount box is written in (see refresh_units)
        self._setup_ui()
        self.refresh()

    # ------------------------------------------------------------------ UI
    def _setup_ui(self):
        outer = QVBoxLayout(self)

        self.locked_label = QLabel("Open or create a wallet first (File \u2192 Wallet).")
        self.locked_label.setAlignment(Qt.AlignCenter)
        outer.addWidget(self.locked_label)

        self.body = QWidget()
        outer.addWidget(self.body)
        body_layout = QHBoxLayout(self.body)

        # --- left: the request form ---
        form_panel = QWidget()
        form_layout = QVBoxLayout(form_panel)
        form = QFormLayout()

        self.label_input = QLineEdit()
        form.addRow("Label:", self.label_input)

        self.amount_input = QLineEdit()
        self.amount_input.setPlaceholderText(f"Optional, in {units.unit_label()}")
        form.addRow("Amount:", self.amount_input)

        self.type_combo = QComboBox()
        for addr_type, label in TYPE_LABELS:
            self.type_combo.addItem(label, addr_type)
        form.addRow("Type:", self.type_combo)

        self.message_input = QLineEdit()
        self.message_input.setPlaceholderText("Optional")
        form.addRow("Message:", self.message_input)

        form_layout.addLayout(form)

        btn_row1 = QHBoxLayout()
        self.create_address_btn = QPushButton("Create new receiving address")
        self.create_address_btn.setObjectName("primaryBtn")
        self.create_address_btn.clicked.connect(self._on_create_address)
        btn_row1.addWidget(self.create_address_btn)
        self.rescan_btn = QPushButton("Rescan")
        self.rescan_btn.setToolTip(
            "Look the blockchain up again for every address of this wallet and add the ones it "
            "did not know yet (coins sent to addresses this wallet never created). Nothing is "
            "removed or renamed.")
        self.rescan_btn.clicked.connect(lambda: self.main_window._wallet_rescan())
        btn_row1.addWidget(self.rescan_btn)
        form_layout.addLayout(btn_row1)

        btn_row2 = QHBoxLayout()
        self.request_btn = QPushButton("Request payment")
        self.request_btn.clicked.connect(self._on_request_payment)
        btn_row2.addWidget(self.request_btn)
        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self._on_clear)
        btn_row2.addWidget(self.clear_btn)
        form_layout.addLayout(btn_row2)

        self.address_display = QLineEdit()
        self.address_display.setReadOnly(True)
        self.address_display.setPlaceholderText("No address generated yet")
        form_layout.addWidget(self.address_display)

        btn_row3 = QHBoxLayout()
        self.copy_btn = QPushButton("Copy address")
        self.copy_btn.clicked.connect(self._on_copy)
        btn_row3.addWidget(self.copy_btn)
        self.show_qr_btn = QPushButton("Show QR Code")
        self.show_qr_btn.clicked.connect(self._on_show_qr)
        btn_row3.addWidget(self.show_qr_btn)
        form_layout.addLayout(btn_row3)

        self.qr_label = QLabel()
        self.qr_label.setAlignment(Qt.AlignCenter)
        self.qr_label.setMinimumHeight(180)
        form_layout.addWidget(self.qr_label, 1)

        body_layout.addWidget(form_panel, 1)

        # --- right: recent requests ---
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.addWidget(QLabel("Recent requests"))
        self.requests_list = QListWidget()
        self.requests_list.itemClicked.connect(self._on_select_request)
        self.requests_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.requests_list.customContextMenuRequested.connect(self._on_list_context_menu)
        right_layout.addWidget(self.requests_list, 1)
        body_layout.addWidget(right_panel, 1)

    # --------------------------------------------------------------- state
    def _tcb_conn(self):
        wallet = self.main_window.current_wallet
        if not wallet or not wallet.get("_tcb_path"):
            return None
        return tcb.open_tcb(wallet["_tcb_path"])

    def refresh_units(self):
        """Settings > Display changed the unit: re-label the Amount box (converting what is typed) and the list."""
        old_unit = getattr(self, "_shown_unit", units.DEFAULT_UNIT)
        self._shown_unit = units.current_unit()
        text = self.amount_input.text().strip()
        if text and old_unit != self._shown_unit:
            try:
                self.amount_input.setText(units.teno_to_unit_text(units.parse_number(text, old_unit, allow_zero=True)))
            except ValueError:
                pass
        self.amount_input.setPlaceholderText(f"Optional, in {units.unit_label()}")
        if self._tcb_conn() is not None:
            self._reload_requests()

    def refresh(self):
        has_wallet = self._tcb_conn() is not None
        self.locked_label.setVisible(not has_wallet)
        self.body.setVisible(has_wallet)
        if has_wallet:
            self._reload_requests()

    def _reload_requests(self):
        conn = self._tcb_conn()
        if not conn:
            return
        try:
            self.requests_list.clear()
            for req in tcb.list_requests(conn, limit=REQUEST_LIST_LIMIT):
                amount_str = units.format_amount(req["amount"]) if req["amount"] else ""
                text = f"{req['address']}"
                if req["label"]:
                    text += f"  ({req['label']})"
                if amount_str:
                    text += f"  {amount_str}"
                item = QListWidgetItem(text)
                item.setData(Qt.UserRole, req) if hasattr(item, "setData") else None
                self._attach_request(item, req)
                self.requests_list.addItem(item)
        finally:
            conn.close()

    def _attach_request(self, item, req):
        item._request = req  # plain attribute avoids relying on Qt's data roles in the stub

    # ------------------------------------------------------------- actions
    def _read_request_fields(self):
        """(label, amount in Teno or None, message), or None (after telling the user) if the amount is invalid."""
        try:
            amount_teno = _tec_to_teno(self.amount_input.text())
        except ValueError as e:
            QMessageBox.warning(self, "Invalid Amount", str(e))
            return None
        return self.label_input.text().strip(), amount_teno, self.message_input.text().strip()

    def _refuse_duplicate(self, duplicate: dict, amount_teno) -> None:
        """Tell the user that this label + amount already exists and show that address instead."""
        amount_text = units.format_amount(amount_teno) if amount_teno else "no amount"
        label = duplicate.get("label") or "(no label)"
        QMessageBox.information(
            self, "Already Exists",
            f"A receiving address with the label \"{label}\" and {amount_text} already exists:\n\n"
            f"{duplicate['address']}\n\n"
            f"Change the label or the amount to create another one.")
        self.current_address = duplicate["address"]
        self.address_display.setText(duplicate["address"])
        self.qr_label.clear()

    def _new_address_for_form(self, conn, label: str, amount_teno, message: str):
        """
        Derive the next receiving address for the form's label / amount, unless one with the same
        label and amount exists already (then it is shown and None is returned). A labelled or
        amount-bearing address also gets an entry in "Recent requests", which is what lets the
        next click recognise it as a duplicate.
        """
        if label or amount_teno:
            duplicate = tcb.find_duplicate_request(conn, label, amount_teno)
            if duplicate:
                self._refuse_duplicate(duplicate, amount_teno)
                return None
        wanted_type = self.type_combo.currentData()
        if not wallet_privkey.wallet_has_hd_tree(conn):
            # A wallet made from a private key has no HD tree: it cannot make new addresses, it
            # only has the address(es) of its imported key(s). Show that one instead.
            row = wallet_privkey.pick_imported_receive_address(conn, wanted_type)
            if row is None:
                raise ValueError("This wallet has no address to receive on.")
            if row["addr_type"] != wanted_type:
                QMessageBox.information(
                    self, "Single-Key Wallet",
                    "This wallet was made from a private key, so it cannot create new addresses. "
                    f"Its address is of type {row['addr_type']}; that address is shown.")
        else:
            row = hd_wallet.get_or_create_next_address(conn, wanted_type,
                                                        hd_wallet.CHAIN_EXTERNAL, label=label)
        if label or amount_teno:
            tcb.add_request(conn, row["address"], label, amount_teno, message)
        self.current_address = row["address"]
        self.address_display.setText(row["address"])
        self.qr_label.clear()
        return row

    def _on_create_address(self):
        conn = self._tcb_conn()
        if not conn:
            return
        try:
            fields = self._read_request_fields()
            if fields is None:
                return
            if self._new_address_for_form(conn, *fields) is not None:
                self._reload_requests()
        except Exception as e:
            QMessageBox.critical(self, "Could Not Create Address", str(e))
        finally:
            conn.close()

    def _on_request_payment(self):
        conn = self._tcb_conn()
        if not conn:
            return
        try:
            fields = self._read_request_fields()
            if fields is None:
                return
            label, amount_teno, message = fields

            if not self.current_address:
                # no address chosen yet: make one (refused if this label + amount exists already)
                if self._new_address_for_form(conn, label, amount_teno, message) is None:
                    return
                if not (label or amount_teno):      # a plain request still gets its history entry
                    tcb.add_request(conn, self.current_address, label, amount_teno, message)
            elif not tcb.has_identical_request(conn, self.current_address, label, amount_teno, message):
                tcb.add_request(conn, self.current_address, label, amount_teno, message)
            # (an identical request is not stored twice; the QR code is still shown)

            self._render_qr(build_payment_uri(self.current_address, amount_teno, label, message))
            self._reload_requests()
        except Exception as e:
            QMessageBox.critical(self, "Could Not Create Request", str(e))
        finally:
            conn.close()

    def _on_copy(self):
        if not self.current_address:
            QMessageBox.information(self, "Nothing to Copy",
                                     "Create an address or select a recent request first.")
            return
        from PyQt5.QtWidgets import QApplication
        QApplication.clipboard().setText(self.current_address)

    def _on_show_qr(self):
        if not self.current_address:
            QMessageBox.information(self, "Nothing to Show",
                                     "Create an address or select a recent request first.")
            return
        uri = build_payment_uri(self.current_address)
        self._render_qr(uri)

    def _render_qr(self, uri: str):
        matrix = build_qr_matrix(uri)
        self.qr_label.setPixmap(_matrix_to_pixmap(matrix))

    def _on_clear(self):
        self.label_input.clear()
        self.amount_input.clear()
        self.message_input.clear()
        self.address_display.clear()
        self.qr_label.clear()
        self.current_address = None

    # ---------------------------------------------------------- edit label
    def _on_list_context_menu(self, pos):
        """Right-click on an entry: Edit label / Delete label."""
        item = self.requests_list.itemAt(pos)
        req = getattr(item, "_request", None) if item is not None else None
        if not req:
            return
        self.requests_list.setCurrentItem(item)
        self._on_select_request(item)
        menu = QMenu(self)
        edit_action = menu.addAction("Edit label")
        delete_action = menu.addAction("Delete label")
        delete_action.setEnabled(bool((req.get("label") or "").strip()))
        chosen = menu.exec_(self.requests_list.viewport().mapToGlobal(pos))
        if chosen is edit_action:
            self._on_edit_label(item)
        elif chosen is delete_action:
            self._on_delete_label(item)

    def _on_edit_label(self, item):
        """Ask for a new label for the address of the list entry and save it."""
        req = getattr(item, "_request", None) if item is not None else None
        if not req:
            return
        address = req["address"]
        new_label, ok = QInputDialog.getText(
            self, "Edit Label", f"Label for {address}:", QLineEdit.Normal, req.get("label") or "")
        if not ok:
            return
        new_label = new_label.strip()
        if new_label == (req.get("label") or ""):
            return
        self._save_label(address, new_label, "Edit Label")

    def _on_delete_label(self, item):
        """Remove the label of the address of the list entry (the address itself stays)."""
        req = getattr(item, "_request", None) if item is not None else None
        if not req or not (req.get("label") or "").strip():
            return
        self._save_label(req["address"], "", "Delete Label")

    def _save_label(self, address, new_label, title):
        conn = self._tcb_conn()
        if not conn:
            return
        try:
            if not tcb.set_address_label(conn, address, new_label):
                QMessageBox.warning(self, title, "This address does not belong to the open wallet.")
                return
        except Exception as e:
            QMessageBox.critical(self, f"Could Not Save Label", str(e))
            return
        finally:
            conn.close()

        self._reload_requests()
        for i in range(self.requests_list.count()):          # keep the same entry selected
            entry = self.requests_list.item(i)
            if getattr(entry, "_request", {}).get("address") == address:
                self.requests_list.setCurrentRow(i)
                self._on_select_request(entry)
                break
        if self.current_address == address:
            self.label_input.setText(new_label)

    def _on_select_request(self, item):
        req = getattr(item, "_request", None)
        if not req:
            return
        self.current_address = req["address"]
        self.address_display.setText(req["address"])
        self.label_input.setText(req.get("label") or "")
        if req.get("amount"):
            self.amount_input.setText(units.format_number(req['amount']))
        self.message_input.setText(req.get("message") or "")
        self.qr_label.clear()
