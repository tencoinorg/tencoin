"""
The message composer of the Inbox tab: one dialog for both ways of sending.

    mode "new"   the New Message button: To address, the recipient's public key (typed in, or found by
                 the magnifier button -- the node's `getpublickey`), the message, and an Advanced section
    mode "chat"  the send button inside a chat: the recipient and (if the node could find it) the public key
                 are already filled in and the text is the one just written; the dialog shows the details
                 and the Advanced section so the Amount can still be changed before sending

Both show a live UTF-8 byte counter (n/955) that stops the text from going over the limit, and -- under
Advanced -- the Amount (never below 1 Teno) and the fixed-rate fee of exactly this message.
"""

from decimal import Decimal, InvalidOperation
from types import SimpleNamespace

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QHBoxLayout, QFormLayout, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
        QToolButton, QFrame, QMessageBox, QDialogButtonBox, QApplication,
    )
    from PyQt5.QtCore import Qt, QTimer
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..utils.constants import TENOS_PER_TEC, TMSG_MAX_MESSAGE_BYTES, TMSG_MIN_AMOUNT, TMSG_FEE_RATE
from ..utils import units
from ..wallet import tmsg_inbox as inbox
from ..wallet.tmsg_crypto import TmsgError, fit_message, message_size, pubkey_from_hex
from ..wallet.tmsg_send import check_message_address
from .restore_dialogs import run_with_progress


def format_tec(teno: int) -> str:
    """Teno -> the number in the unit chosen in Settings > Display (no unit suffix; the caller adds it)."""
    return units.format_number(teno)


def parse_amount(text: str) -> int:
    """Text in the display unit -> Teno; ValueError unless it is a whole number of Teno, at least 1 Teno."""
    try:
        value = Decimal((text or "").strip().replace(",", "."))
    except InvalidOperation:
        raise ValueError("The amount is not a number.")
    if not value.is_finite():
        raise ValueError("The amount is not a number.")
    scaled = value * units.teno_per_unit()
    teno = int(scaled.to_integral_value())
    if scaled != teno:
        places = units.decimals()
        raise ValueError("The amount can have at most %d decimal place%s." % (places, "" if places == 1 else "s"))
    if teno < TMSG_MIN_AMOUNT:
        raise ValueError(f"The amount cannot be less than {units.format_amount(TMSG_MIN_AMOUNT)}.")
    return teno


class TmsgComposeDialog(QDialog):
    """
    estimate(text, to_address, amount_teno) -> TmsgPlan        (raises SendError while the form is incomplete)
    lookup(address) -> bytes                                   (the magnifier: the node's getpublickey)
    send(params)                                               (does the sending; raises on failure so the dialog stays open)
    """

    def __init__(self, parent, from_label: str, from_address: str, estimate, lookup, send,
                 mode: str = "new", to_address: str = "", pubkey_hex: str = "", text: str = "",
                 pubkey_note: str = ""):
        super().__init__(parent)
        self._estimate, self._lookup, self._send = estimate, lookup, send
        self._mode = mode
        self._from_address = from_address
        self.sent = False
        self._busy = False

        self.setWindowTitle("New Message" if mode == "new" else "Send Message")
        self.setMinimumWidth(660)
        layout = QVBoxLayout(self)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignRight)
        from_text = f"{from_label}  \u2014  {from_address}" if from_label else from_address
        self.from_value = QLabel(from_text)
        self.from_value.setTextInteractionFlags(Qt.TextSelectableByMouse)
        form.addRow("From:", self.from_value)

        self.to_input = QLineEdit(to_address)
        self.to_input.setPlaceholderText("Recipient address (P2PKH or P2WPKH)")
        self.to_input.setReadOnly(mode == "chat")
        form.addRow("To:", self.to_input)

        key_row = QHBoxLayout()
        self.key_input = QLineEdit(pubkey_hex)
        self.key_input.setPlaceholderText("Recipient public key (hex) \u2014 or press the magnifier to look it up")
        self.key_input.setReadOnly(bool(pubkey_hex) and mode == "chat")
        key_row.addWidget(self.key_input, 1)
        self.lookup_button = QToolButton()
        self.lookup_button.setText("\U0001F50D")
        self.lookup_button.setToolTip("Find the public key of this address with the node (getpublickey)")
        self.lookup_button.setEnabled(not self.key_input.isReadOnly())
        self.lookup_button.clicked.connect(self._on_lookup)
        key_row.addWidget(self.lookup_button)
        form.addRow("Public key:", key_row)
        layout.addLayout(form)

        self.key_note = QLabel(pubkey_note)
        self.key_note.setWordWrap(True)
        self.key_note.setStyleSheet("color: #b9770e;")
        self.key_note.setVisible(bool(pubkey_note))
        layout.addWidget(self.key_note)

        layout.addWidget(QLabel("Message:"))
        self.text_input = QPlainTextEdit()
        self.text_input.setPlaceholderText("Write your message \u2026")
        self.text_input.setPlainText(text)
        self.text_input.setReadOnly(mode == "chat")
        self.text_input.textChanged.connect(self._on_text_changed)
        layout.addWidget(self.text_input)

        self.counter = QLabel()
        self.counter.setAlignment(Qt.AlignRight)
        layout.addWidget(self.counter)

        self.advanced_button = QPushButton("Advanced \u25B8")
        self.advanced_button.setFlat(True)
        self.advanced_button.setCheckable(True)
        self.advanced_button.setStyleSheet("text-align: left; padding: 2px;")
        self.advanced_button.toggled.connect(self._on_advanced)
        layout.addWidget(self.advanced_button, 0, Qt.AlignLeft)

        self.advanced_frame = QFrame()
        adv = QFormLayout(self.advanced_frame)
        adv.setContentsMargins(0, 0, 0, 0)
        self.amount_input = QLineEdit(format_tec(TMSG_MIN_AMOUNT))
        self.amount_input.setToolTip(f"Sent to the recipient together with the message (at least {units.format_amount(TMSG_MIN_AMOUNT)})")
        self.amount_input.textChanged.connect(self._schedule_fee)
        self.amount_input.editingFinished.connect(self._fix_amount)
        adv.addRow(f"Amount ({units.unit_label()}):", self.amount_input)
        self.fee_label = QLabel("")
        self.fee_label.setWordWrap(True)
        adv.addRow("Fee:", self.fee_label)
        self.advanced_frame.setVisible(False)
        layout.addWidget(self.advanced_frame)

        self.error_label = QLabel("")
        self.error_label.setWordWrap(True)
        self.error_label.setStyleSheet("color: #c0392b;")
        layout.addWidget(self.error_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.send_button = buttons.button(QDialogButtonBox.Ok)
        self.send_button.setText("Send")
        buttons.accepted.connect(self._on_send)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

        self._fee_timer = QTimer(self)
        self._fee_timer.setSingleShot(True)
        self._fee_timer.setInterval(250)
        self._fee_timer.timeout.connect(self._update_fee)
        self.to_input.textChanged.connect(self._schedule_fee)
        self._last_ok_text = ""
        self._on_text_changed()
        if mode == "new":
            self.to_input.setFocus()
        else:
            self.send_button.setFocus()

    # ------------------------------------------------------------ text / counter
    def _on_text_changed(self):
        text = self.text_input.toPlainText()
        if message_size(text) > TMSG_MAX_MESSAGE_BYTES:
            # typing or pasting past the limit: keep the longest part that still fits (never half a character)
            self.text_input.blockSignals(True)
            self.text_input.setPlainText(fit_message(text))
            self.text_input.moveCursor(self.text_input.textCursor().End)
            self.text_input.blockSignals(False)
            text = self.text_input.toPlainText()
        size = message_size(text)
        self.counter.setText(f"{size}/{TMSG_MAX_MESSAGE_BYTES}")
        self.counter.setStyleSheet("color: #c0392b;" if size >= TMSG_MAX_MESSAGE_BYTES else "")
        lines = max(1, self.text_input.document().size().height())
        height = int(lines * self.text_input.fontMetrics().lineSpacing() + 22)
        self.text_input.setFixedHeight(max(96, min(height, 260)))
        self._schedule_fee()

    # ------------------------------------------------------------ advanced: amount + fee
    def _on_advanced(self, shown: bool):
        self.advanced_button.setText("Advanced \u25BE" if shown else "Advanced \u25B8")
        self.advanced_frame.setVisible(shown)
        self.adjustSize()
        if shown:
            self._update_fee()

    def _fix_amount(self):
        try:
            parse_amount(self.amount_input.text())
        except ValueError:
            self.amount_input.setText(format_tec(TMSG_MIN_AMOUNT))   # never 0, never invalid

    def _schedule_fee(self):
        if self.advanced_frame.isVisible():
            self._fee_timer.start()

    def _amount_teno(self) -> int:
        try:
            return parse_amount(self.amount_input.text())
        except ValueError:
            return TMSG_MIN_AMOUNT

    def _update_fee(self):
        text = self.text_input.toPlainText()
        if not text.strip():
            self.fee_label.setText(f"{units.format_amount(0)} \u2014 write a message to see its fee")
            return
        try:
            plan = self._estimate(text, self.to_input.text().strip(), self._amount_teno())
        except Exception as e:
            self.fee_label.setText(str(e))
            return
        self.fee_label.setText(
            f"{units.format_amount(plan.fee)}  ({TMSG_FEE_RATE} Teno/byte \u00D7 {plan.size} bytes, "
            f"{len(plan.utxos)} input{'s' if len(plan.utxos) != 1 else ''})")

    # ------------------------------------------------------------ the magnifier
    def _on_lookup(self):
        address = self.to_input.text().strip()
        self.error_label.setText("")
        try:
            check_message_address(address, "recipient address")
        except Exception as e:
            self.error_label.setText(str(e))
            return

        def task(progress, cancel):
            progress("Searching the blockchain for the public key of\n" + address + " \u2026")
            return self._lookup(address)
        key, error = run_with_progress(self, "Public Key Lookup", task)
        if error is not None:
            self.error_label.setText(str(error))
            return
        self.key_input.setText(key.hex())
        self.key_note.setVisible(False)

    # ------------------------------------------------------------ send
    def _on_send(self):
        if self._busy:
            return
        self.error_label.setText("")
        try:
            to_address = self.to_input.text().strip()
            check_message_address(to_address, "recipient address")
            if not self.key_input.text().strip():
                raise TmsgError("Enter the recipient's public key, or press the magnifier to look it up.")
            pubkey = pubkey_from_hex(self.key_input.text())
            text = self.text_input.toPlainText()
            inbox.check_text(text)
            amount = parse_amount(self.amount_input.text())
        except Exception as e:
            self.error_label.setText(str(e))
            return

        if not inbox.pubkey_matches_address(pubkey, to_address):
            answer = QMessageBox.warning(
                self, "Public Key Does Not Match",
                "This public key does not belong to the recipient address.\n\n"
                "Only the owner of the matching private key will be able to read this message. If that is "
                "not what you intend, the recipient will never be able to decrypt it.\n\nSend anyway?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                return

        try:
            plan = self._estimate(text, to_address, amount)
        except Exception as e:
            self.error_label.setText(str(e))
            return
        if self._mode == "new":
            answer = QMessageBox.question(
                self, "Send Message",
                f"Send this encrypted message ({message_size(text)} bytes)?\n\n"
                f"To:  {to_address}\nAmount:  {units.format_amount(amount)}\nFee:  {units.format_amount(plan.fee)}",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
            if answer != QMessageBox.Yes:
                return

        self._busy = True
        self.send_button.setEnabled(False)
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            self._send(SimpleNamespace(to_address=to_address, pubkey=pubkey, text=text, amount=amount))
        except Exception as e:
            self.error_label.setText(str(e))
            return
        finally:
            QApplication.restoreOverrideCursor()
            self._busy = False
            self.send_button.setEnabled(True)
        self.sent = True
        self.accept()


class MessageDetailsDialog(QDialog):
    """Everything known about one message: the transaction, who, when, where in the chain, and its payload."""

    def __init__(self, parent, msg: dict, chat: dict, account_label: str = "", live: dict = None):
        super().__init__(parent)
        from datetime import datetime
        live = live or {}
        sent = msg["direction"] == "sent"
        self.setWindowTitle("Message Details")
        self.setMinimumWidth(680)
        layout = QVBoxLayout(self)

        def stamp(value):
            return datetime.fromtimestamp(value).strftime("%Y-%m-%d  %H:%M:%S") if value else "\u2014"

        confirmations = live.get("confirmations")
        if msg["status"] == "confirmed":
            status = "Confirmed" + (f" \u2014 {confirmations} confirmation{'s' if confirmations != 1 else ''}"
                                    if confirmations else "")
        elif msg["status"] == "failed":
            status = "Failed \u2014 the transaction was never confirmed and is no longer in the mempool"
        else:
            status = "Pending \u2014 waiting in the mempool (0 confirmations)"

        if msg["decrypted"]:
            text_size = f"{message_size(msg['plaintext'] or '')} bytes of text"
            encryption = "Decrypted" if not sent else "Encrypted for the recipient (you wrote it)"
        else:
            text_size = f"{max(0, len(msg['payload_hex']) // 2 - 66)} bytes of text once decrypted"
            encryption = "Encrypted \u2014 not decrypted yet"

        sender = msg["sender_address"] or "\u2014"
        recipient = msg["recipient_address"] or "\u2014"
        if sender == "unknown":
            sender = "Unknown sender"
        rows = [
            ("Direction", "Sent" if sent else "Received", False),
            ("Status", status, False),
            ("Transaction ID", msg["txid"], True),
            ("From", sender, True),
            ("To", recipient, True),
            ("Your address", (f"{account_label}  \u2014  " if account_label else "") + chat["account_address"], True),
            ("Sent at" if sent else "Received at", stamp(msg.get("received_at") or msg["timestamp"]), False),
            ("Transaction time", stamp(msg["timestamp"]), False),
            ("Block height", str(msg["height"]) if msg["height"] is not None else "\u2014 (not in a block yet)", False),
            ("Block hash", live.get("blockhash") or "\u2014", True),
            ("Amount", units.format_amount(msg["amount"]) if msg["amount"] is not None else "\u2014", False),
            ("Fee", units.format_amount(msg["fee"]) if msg["fee"] is not None else "\u2014", False),
            ("Transaction size", f"{live['size']} bytes" if live.get("size") else "\u2014", False),
            ("Message", text_size, False),
            ("Protection", encryption + "  \u00B7  TMSG v1, ECDH secp256k1 + AES-256-GCM", False),
        ]
        self._plain = "\n".join(f"{name}: {value}" for name, value, _ in rows)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignRight | Qt.AlignTop)
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(7)
        for name, value, mono in rows:
            label = QLabel(value)
            label.setTextInteractionFlags(Qt.TextSelectableByMouse)
            label.setWordWrap(True)
            if mono:
                label.setStyleSheet("font-family: Consolas, 'DejaVu Sans Mono', monospace;")
            caption = QLabel(name + ":")
            caption.setStyleSheet("font-weight: 600;")
            form.addRow(caption, label)
        layout.addLayout(form)

        layout.addWidget(QLabel("Payload (exactly as stored in the OP_RETURN output):"))
        payload = QPlainTextEdit(msg["payload_hex"])
        payload.setReadOnly(True)
        payload.setFixedHeight(76)
        payload.setStyleSheet("font-family: Consolas, 'DejaVu Sans Mono', monospace; font-size: 9pt;")
        layout.addWidget(payload)

        buttons = QHBoxLayout()
        copy_txid = QPushButton("Copy TXID")
        copy_txid.clicked.connect(lambda: QApplication.clipboard().setText(msg["txid"]))
        copy_all = QPushButton("Copy all details")
        copy_all.clicked.connect(lambda: QApplication.clipboard().setText(self._plain))
        close = QPushButton("Close")
        close.setDefault(True)
        close.clicked.connect(self.accept)
        buttons.addWidget(copy_txid)
        buttons.addWidget(copy_all)
        buttons.addStretch(1)
        buttons.addWidget(close)
        layout.addLayout(buttons)
