"""
Send tab: one or more recipients (destination address + amount, each with its own optional lock) and a
fee rate-or-fixed choice (mutually exclusive). Coin selection favours this wallet's own change
UTXOs first, then its smallest UTXOs, across whichever of its address
types (p2pkh/p2sh/p2wpkh) are needed to cover the amount; change goes to
a freshly reserved native-SegWit (BIP-84) address.

"Add recipient" adds another Pay to / Amount / Advance block (RecipientRow) below the current one, and
Send and the fee choice move down below the last block. A "-" in front of the Pay to box of an added block removes
it. Every recipient has its OWN Advance panel: the locks of different recipients are never combined, each
output of the transaction carries only the lock of its own block.

"Use available balance" (only while there is a single recipient) empties the wallet: the Amount box gets
everything the wallet can spend right now minus the fee, where the fee is worked out from the real size of the
transaction (all those inputs, this one output, no change) and the chosen fee rate -- or the fixed fee. It keeps
following the fee choice and the lock of the recipient (a lock makes the transaction bigger) until the user types
an amount by hand; then the button pops back out and the amount is the user's again. The coin selection and
the arithmetic live in wallet/send.py (plan_sweep / create_sweep_transaction).

"Advance" opens the optional time lock (C1) panel: the coins being sent can be
locked until a block height, or until a date/time (a Unix timestamp, entered
either in this computer's time zone or directly as UTC). The lock is judged the
way the node judges it -- against the chain height and the latest block's
timestamp -- so it is only offered while the node is fully synchronized. All of
the rules and texts live in wallet/timelock.py.

The same panel offers a hash lock (C2) instead: the user types a Secret (twice),
the wallet locks SHA-256(secret) in the paid output, and the confirmation dialog
shows the secret in full with a serious warning that nobody can spend the coins
without it. A hash lock does not depend on chain time, so it does not need a
synchronized node. Rules and texts live in wallet/hashlock.py. A button next to the Secret box generates a random
Tencoin secret (TCS-..., with a checksum -- wallet/secret_engine.py), and a Tencoin-looking secret
is checked for typos as it is typed. When a hash-locked payment is confirmed the dialog offers
"Save Secret" (on by default): the secret is then stored with the transaction ID in the wallet's
.tcs file (wallet/tcs.py), where File > My Secrets lists it.

"Dual Lock" combines both (C3): the Block Height / Timestamp choice and boxes are exactly
those of a time lock, followed by the Secret boxes of a hash lock. The coins can only be
spent once the time has been reached AND with the secret, so it needs a synchronized node
(for the time part) and the confirmation dialog shows both conditions.

"Refund Lock" (C4) is a hash lock with an EXPIRY and a second owner: the Block Height / Timestamp
boxes give the expiry, then come the Secret boxes, then the Refund address. "Pay to" is the
REDEEM owner: it can spend the coins up to and including the expiry block, with the secret. After it only the
refund address can spend them, without any secret. Like the dual lock it needs a synchronized node,
and the confirmation dialog spells out both owners and both paths (wallet/hashlock.py).

"Full Lock" (C5) is a refund lock with a START: the coins are locked for everybody until the Lock, the receiver ("Pay to")
can redeem them with the secret from then up to and including the Expiry, and after the Expiry only the Refund address can take them
back, without any secret. Lock and Expiry are two points on ONE clock, so the Block Height / Timestamp choice (and the UTC
button) is shared by both; the Expiry has its own box (ExpiryPointBox) under the Lock. The rules (expiry not before the lock and
not before the next block) live in wallet/hashlock.py (parse_expiry_height, build_full_lock), and the confirmation dialog shows the
three periods LOCKED / REDEEM / REFUND with both owners and the secret in full.
"""

from datetime import datetime, timezone
from decimal import Decimal
from types import SimpleNamespace

try:
    from PyQt5.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QLabel, QLineEdit,
        QComboBox, QPushButton, QRadioButton, QButtonGroup, QMessageBox,
        QGroupBox, QCheckBox, QDateTimeEdit, QScrollArea, QFrame, QStyle,
        QDialog, QDialogButtonBox, QListWidget, QListWidgetItem,
    )
    from PyQt5.QtCore import Qt, QDateTime, QDate, QTime, QTimer, pyqtSignal
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..wallet import tcb, hd_wallet, send as wallet_send
from ..wallet import privkey as wallet_privkey
from ..wallet import timelock as tl
from ..wallet import hashlock as hl
from ..wallet import secret_engine as se
from ..wallet import tcs as tcs_module
from ..utils.constants import TENOS_PER_TEC, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP
from ..utils import units
from ..mempool.fee import estimate_fee_from_chain
from ..utils.addresses import validate_address, script_for_address, destination_error, normalize_destination
from ..utils.descriptors import looks_like_p2pk_input

RATE_PRESETS = [("Low", "low"), ("Normal", "normal"), ("High", "high"), ("Custom", "custom")]
MAX_RECIPIENTS = 50      # a sanity limit for the form (the node itself has no output-count rule)

_DEST_PLACEHOLDER = "Destination address"
_ERROR_STYLE = "color: #d9534f;"
_NOTE_STYLE = "color: #d98c1f;"


def parse_tec(text: str) -> int:
    """
    An amount typed in the display unit (Settings > Display; TEC unless changed) -> Teno, exactly (no
    floating point). A fraction of a Teno is rounded to the nearest Teno. ValueError("...") for anything
    that is not a positive number.
    """
    return units.parse_number(text)


def format_teno(teno: int) -> str:
    """Teno -> the number in the display unit, exactly ('N.NNNNNNNN' for TEC, 8 decimals). No unit suffix."""
    return units.format_number(teno)


class AutoHideLabel(QLabel):
    """A label that takes no room while it has nothing to say (empty text), so the empty
    error / info lines of the lock panel do not push the real fields apart."""

    def __init__(self, text="", parent=None):
        super().__init__(text, parent)
        self.setVisible(bool(text))

    def setText(self, text):
        super().setText(text)
        self.setVisible(bool(text))


ADDRESS_TYPE_NAMES = {"p2wpkh": "Native SegWit", "p2pkh": "Legacy", "p2sh": "P2SH", "p2pk": "Public key (P2PK)"}


def describe_address_row(row: dict) -> str:
    """One line of the address picker: the address, its kind, its label, and whether it was used already."""
    kind = ADDRESS_TYPE_NAMES.get(row.get("addr_type"), str(row.get("addr_type")))
    label = (row.get("label") or "").strip()
    return f"{row['address']}    {kind}" + (f", {label}" if label else "") + ("    (already used)" if row.get("used") else "")


class RefundAddressDialog(QDialog):
    """The "My wallet" list of the refund lock: this wallet's receiving addresses, one to pick."""

    def __init__(self, rows, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Choose a Refund Address")
        self.resize(680, 380)
        layout = QVBoxLayout(self)
        hint = QLabel("Pick one of this wallet's receiving addresses (unused ones first). The coins come back to it "
                      "after the expiry.\nYou do not have to use one of these: close this window and type any other "
                      "address in the Refund address box, even one that is not in this wallet.")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.list = QListWidget()
        for r in rows:
            item = QListWidgetItem(describe_address_row(r))
            item.setData(Qt.UserRole, r["address"])
            self.list.addItem(item)
        self.list.setCurrentRow(0)
        self.list.itemDoubleClicked.connect(lambda *_: self.accept())
        layout.addWidget(self.list, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def chosen_address(self):
        item = self.list.currentItem()
        return item.data(Qt.UserRole) if item is not None else None


# ======================================================================================== the expiry of a full lock
class ExpiryPointBox(QWidget):
    """
    The EXPIRY of a Full Lock (C5): the second of its two points on the one clock the Block Height / Timestamp
    buttons of the Lock panel choose. It is where the redeem window closes and the refund path opens. It shows a
    Block Height box or a date/time picker (the picker is read in the time zone the UTC button of the Lock box says),
    the redeem window it leaves the receiver, and what is wrong with it. The rules and the texts live in
    wallet/hashlock.py (parse_expiry_height, validate_expiry_timestamp, expiry_*_summary); this class only draws them.
    """

    changed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.title_label = QLabel("Expiry - the redeem window closes here and the refund address can take the coins back:")
        self.title_label.setWordWrap(True)
        self.title_label.setStyleSheet("font-weight: bold;")
        layout.addWidget(self.title_label)

        # --- block height ---
        self.height_box = QWidget()
        hv = QVBoxLayout(self.height_box)
        hv.setContentsMargins(0, 0, 0, 0)
        self.height_input = QLineEdit()
        self.height_input.setPlaceholderText("Block height of the expiry, e.g. 13500")
        self.height_input.textChanged.connect(lambda *_: self.changed.emit())
        hv.addWidget(self.height_input)
        self.height_info_label = QLabel("Now: \u2014")
        self.height_info_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.height_info_label.setWordWrap(True)
        hv.addWidget(self.height_info_label)
        self.height_error_label = AutoHideLabel("")
        self.height_error_label.setWordWrap(True)
        self.height_error_label.setStyleSheet(_ERROR_STYLE)
        hv.addWidget(self.height_error_label)
        layout.addWidget(self.height_box)

        # --- timestamp ---
        self.time_box = QWidget()
        tv = QVBoxLayout(self.time_box)
        tv.setContentsMargins(0, 0, 0, 0)
        self.datetime_input = QDateTimeEdit()
        self.datetime_input.setCalendarPopup(True)
        self.datetime_input.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        self.datetime_input.setTimeSpec(Qt.UTC)          # only an editor: the zone conversion is wallet/timelock.py's
        self.datetime_input.setMinimumDateTime(QDateTime(QDate(tl.MIN_PICKER_YEAR, 1, 1), QTime(0, 0, 0), Qt.UTC))
        self.datetime_input.setMaximumDateTime(QDateTime(QDate(tl.MAX_PICKER_YEAR, 12, 31), QTime(23, 59, 59), Qt.UTC))
        self.datetime_input.dateTimeChanged.connect(lambda *_: self.changed.emit())
        tv.addWidget(self.datetime_input)
        self.zone_note_label = QLabel("Read in the same time zone as the Lock above (see the UTC button there).")
        self.zone_note_label.setStyleSheet("color: #888888;")
        self.zone_note_label.setWordWrap(True)
        tv.addWidget(self.zone_note_label)
        self.unix_label = QLabel("Unix Timestamp: \u2014")
        self.unix_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        tv.addWidget(self.unix_label)
        self.time_info_label = QLabel("Now: \u2014")
        self.time_info_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.time_info_label.setWordWrap(True)
        tv.addWidget(self.time_info_label)
        self.time_error_label = AutoHideLabel("")
        self.time_error_label.setWordWrap(True)
        self.time_error_label.setStyleSheet(_ERROR_STYLE)
        tv.addWidget(self.time_error_label)
        layout.addWidget(self.time_box)

        self.datetime_initialized = False
        self.set_clock(True)

    # ------------------------------------------------------------------ state
    def set_clock(self, is_height: bool):
        """Block Height or Timestamp (the choice of the Lock panel; the two points always share it)."""
        self.height_box.setVisible(bool(is_height))
        self.time_box.setVisible(not is_height)

    def selected_naive(self):
        """The date/time shown in the picker, as plain numbers (no zone attached)."""
        dt = self.datetime_input.dateTime()
        d, t = dt.date(), dt.time()
        return datetime(d.year(), d.month(), d.day(), t.hour(), t.minute(), t.second())

    def init_default(self, block_time, is_utc: bool):
        """Start the picker two days after the network's current time (the Lock starts one day after it)."""
        self.datetime_initialized = True            # set first: setDateTime() re-enters the change handlers
        base = (block_time or int(datetime.now(timezone.utc).timestamp())) + 2 * 86400
        base = -(-base // 60) * 60
        if is_utc:
            naive = datetime.fromtimestamp(base, timezone.utc).replace(tzinfo=None)
        else:
            naive = datetime.fromtimestamp(base)
        self.datetime_input.setDateTime(QDateTime(
            QDate(naive.year, naive.month, naive.day), QTime(naive.hour, naive.minute, 0), Qt.UTC))

    def update_height(self, current_height, lock_height):
        text = self.height_input.text()
        self.height_error_label.setText("")
        self.height_info_label.setText(hl.expiry_height_summary(current_height, None, None))
        if not text.strip():
            return
        try:
            value = hl.parse_expiry_height(text, current_height, lock_height)
        except hl.HashlockError as e:
            self.height_error_label.setText(str(e))
            return
        self.height_info_label.setText(hl.expiry_height_summary(current_height, lock_height, value))

    def update_timestamp(self, block_time, is_utc, lock_unix):
        self.time_error_label.setText("")
        self.time_info_label.setText(hl.expiry_time_summary(block_time, None, None) if block_time else "Now: \u2014")
        try:
            sel = tl.selection_to_unix(self.selected_naive(), is_utc)
        except (tl.TimelockError, ValueError) as e:
            self.unix_label.setText("Unix Timestamp: \u2014")
            self.time_error_label.setText(str(e))
            return
        self.unix_label.setText(f"Unix Timestamp: {sel.unix}")
        try:
            hl.validate_expiry_timestamp(sel.unix, block_time, lock_unix)
        except hl.HashlockError as e:
            self.time_error_label.setText(str(e))
            return
        self.time_info_label.setText(hl.expiry_time_summary(block_time, lock_unix, sel.unix))

    def reset(self):
        self.height_input.clear()
        self.datetime_initialized = False


# ======================================================================================== one recipient
class RecipientRow(QWidget):
    """
    One recipient of the send: Pay to (with a "-" that removes the block when there are several), Amount
    (with "Use available balance" while it is the only one) and its own Advance panel. The block holds the
    state and the reading / checking of ITS lock; SendWidget owns the list of blocks, the fee and the Send button.
    """

    changed = pyqtSignal()               # something that can change the size of the transaction was edited
    remove_clicked = pyqtSignal(object)  # the "-" button; the argument is this row

    def __init__(self, owner, parent=None):
        super().__init__(parent)
        self.owner = owner
        self.main_window = owner.main_window
        self.prefix = ""                 # "Recipient 2: " in front of messages while there are several recipients
        self._setup_ui()

    # ------------------------------------------------------------------ UI
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.top_line = QFrame()
        self.top_line.setFrameShape(QFrame.HLine)
        self.top_line.setFrameShadow(QFrame.Sunken)
        self.top_line.setVisible(False)
        layout.addWidget(self.top_line)
        self.title_label = QLabel("")
        self.title_label.setStyleSheet("font-weight: bold;")
        self.title_label.setVisible(False)
        layout.addWidget(self.title_label)

        form = QFormLayout()

        address_row = QHBoxLayout()
        address_row.setContentsMargins(0, 0, 0, 0)
        self.address_input = QLineEdit()
        self.address_input.setPlaceholderText(_DEST_PLACEHOLDER)
        self.address_input.setToolTip(
            "An address, or the public key of a pay-to-public-key (P2PK) output:\n"
            "  pk(<public_key_hex>)   or just   <public_key_hex>\n"
            "The key can be compressed (66 hex digits) or uncompressed (130 hex digits).")
        self.address_input.textChanged.connect(lambda *_: self.changed.emit())
        self.address_input.textChanged.connect(lambda *_: self._update_address_note())
        address_row.addWidget(self.address_input, 1)
        self.remove_btn = QPushButton("-")
        self.remove_btn.setFixedWidth(32)
        self.remove_btn.setToolTip("Remove this recipient")
        self.remove_btn.clicked.connect(lambda *_: self.remove_clicked.emit(self))
        self.remove_btn.setVisible(False)
        address_row.addWidget(self.remove_btn)
        form.addRow("Pay to:", address_row)

        amount_row = QHBoxLayout()
        amount_row.setContentsMargins(0, 0, 0, 0)
        self.amount_input = QLineEdit()
        self.amount_input.setPlaceholderText(f"Amount in {units.unit_label()}")
        amount_row.addWidget(self.amount_input, 1)
        self.use_max_btn = QPushButton("Use available balance")
        self.use_max_btn.setCheckable(True)
        self.use_max_btn.setToolTip(
            "Send the whole available balance: the Amount becomes everything the wallet can spend right now "
            "minus the fee, so the wallet is emptied.\n"
            "The amount keeps following the fee and the lock settings until you type an amount yourself.")
        amount_row.addWidget(self.use_max_btn)
        form.addRow("Amount:", amount_row)
        layout.addLayout(form)

        # Says what a typed public key is (P2PK, compressed / uncompressed) or what is wrong with it.
        self.address_note_label = AutoHideLabel("")
        self.address_note_label.setWordWrap(True)
        layout.addWidget(self.address_note_label)

        self.amount_note_label = AutoHideLabel("")
        self.amount_note_label.setWordWrap(True)
        layout.addWidget(self.amount_note_label)

        # --- advanced: the lock of THIS recipient ---
        advance_row = QHBoxLayout()
        self.advance_btn = QPushButton("Advance")
        self.advance_btn.setCheckable(True)
        self.advance_btn.setToolTip("Advanced options: lock the coins you send until a block height or a date")
        self.advance_btn.toggled.connect(self._on_advance_toggled)
        advance_row.addWidget(self.advance_btn)
        self.advance_state_label = QLabel("")
        self.advance_state_label.setStyleSheet("font-weight: bold;")
        advance_row.addWidget(self.advance_state_label)
        advance_row.addStretch(1)
        layout.addLayout(advance_row)

        self.advance_panel = self._build_timelock_panel()
        self.advance_panel.setVisible(False)
        layout.addWidget(self.advance_panel)

        self._datetime_initialized = False
        self._lock_ui_ready = True

    def _tcb_conn(self):
        return self.owner._tcb_conn()

    def _warn(self, title, text):
        """A warning box about THIS recipient (named, when there are several)."""
        QMessageBox.warning(self, title, self.prefix + text)

    def set_position(self, index: int, total: int):
        """Tell the block where it sits: block 0 has no separator / no '-'; with several blocks each gets a title."""
        self.prefix = f"Recipient {index + 1}: " if total > 1 else ""
        self.title_label.setText(f"Recipient {index + 1}")
        self.title_label.setVisible(total > 1)
        self.top_line.setVisible(index > 0)
        self.remove_btn.setVisible(index > 0)
        self.use_max_btn.setVisible(total == 1)

    def _update_address_note(self):
        """Live feedback for a public key typed in Pay to (nothing is shown for an ordinary address)."""
        self.address_note_label.setText("")
        text = self.address_input.text().strip()
        if not text or not looks_like_p2pk_input(text):
            return
        problem = destination_error(text)
        if problem:
            self.address_note_label.setStyleSheet(_ERROR_STYLE)
            self.address_note_label.setText(problem)
            return
        info = validate_address(text)
        self.address_note_label.setStyleSheet(_NOTE_STYLE)
        self.address_note_label.setText(
            "Pay to public key (P2PK), " + ("compressed" if info.get("iscompressed") else "uncompressed")
            + " key. The coins can be spent only by the holder of this key.")

    def set_amount_note(self, text: str, error: bool = False):
        self.amount_note_label.setStyleSheet(_ERROR_STYLE if error else _NOTE_STYLE)
        self.amount_note_label.setText(text)

    # ------------------------------------------------------------------ what the owner needs
    def lock_kind_or_none(self):
        """None (a plain payment), or 'time' / 'hash' / 'dual' / 'refund' / 'full' when this recipient's lock is switched on."""
        return self._lock_kind() if self.lock_enable_check.isChecked() else None

    def sweep_template(self):
        """A stand-in output with the size of THIS recipient's real output, for working out the fee of a send-everything."""
        address, refund = self.address_input.text().strip(), self.refund_address_input.text().strip()
        dest = script_for_address(address) if address else None
        refund_script = script_for_address(refund) if (refund and self.lock_kind_or_none() in ("refund", "full")) else None
        return wallet_send.preview_output(self.lock_kind_or_none(), dest, refund_script)

    def read_basic(self, need_amount: bool = True):
        """The address and the amount (Teno). Returns (address, amount_or_None), or None after telling the user why not."""
        address = self.address_input.text().strip()
        problem = destination_error(address)
        if problem:
            self._warn("Invalid Public Key" if looks_like_p2pk_input(address) else "Invalid Address", problem)
            return None
        address = normalize_destination(address)         # pk(<hex>) / bare key -> the canonical pk(<hex>)
        if not need_amount:
            return address, None
        try:
            amount = parse_tec(self.amount_input.text())
        except ValueError:
            self._warn("Invalid Amount", f"Enter a positive amount in {units.unit_label()}.")
            return None
        return address, amount

    def refresh_units(self, old_unit: str):
        """The display unit changed: re-label the box and convert what is typed (same Teno, new unit)."""
        self.amount_input.setPlaceholderText(f"Amount in {units.unit_label()}")
        text = self.amount_input.text().strip()
        if text:
            try:
                teno = units.parse_number(text, old_unit)
            except ValueError:
                return
            self.amount_input.setText(units.teno_to_unit_text(teno))

    def read_locks(self, height, block_time):
        """
        This recipient's lock as it will be paid. Returns a SimpleNamespace(timelock, hashlock, refundlock,
        secret_lock, selection_info, expiry_selection), or None after telling the user why not. `secret_lock` is the
        secret to offer "Save Secret" for (the hash lock, or the one inside a refund / full lock). A full lock (C5)
        comes back as `refundlock` (a hashlock.FullLock goes through the same argument of wallet/send.py as a C4
        RefundLock); `selection_info` is then the date picked for its LOCK and `expiry_selection` the one for its EXPIRY.
        """
        ok, timelock, selection_info = self._collect_timelock(height, block_time)
        if not ok:
            return None
        hashlock = None
        if self.lock_enable_check.isChecked() and self._uses_hash():
            ok, hashlock = self._collect_hashlock()
            if not ok:
                return None
        # Refund lock (C4): the expiry (read above like a time lock) and the secret are not separate
        # locks here -- they become the parts of ONE refund lock; the secret is kept for "Save Secret".
        refundlock = None
        secret_lock = hashlock
        expiry_selection = None
        if self.lock_enable_check.isChecked() and self._uses_refund():
            if self._is_full_kind():
                # Full lock (C5): `timelock` read above is its LOCK; the EXPIRY is the second point on the same clock.
                ok, expiry, expiry_selection = self._collect_expiry(timelock, height, block_time)
                if not ok:
                    return None
                ok, refundlock = self._collect_fulllock(timelock, expiry, hashlock, height, block_time)
            else:
                ok, refundlock = self._collect_refundlock(timelock, hashlock, height, block_time)
            if not ok:
                return None
            timelock, hashlock = None, None
        return SimpleNamespace(timelock=timelock, hashlock=hashlock, refundlock=refundlock,
                               secret_lock=secret_lock, selection_info=selection_info,
                               expiry_selection=expiry_selection)

    def reset(self):
        """After a send: nothing of this payment (address, amount, lock) may carry over to the next one."""
        self.address_input.clear()
        self.amount_input.clear()
        self.amount_note_label.setText("")
        self.advance_btn.setChecked(False)
        self._reset_timelock()

    # ------------------------------------------------------------------ the lock panel (one per recipient)
    def _build_timelock_panel(self):
        box = QGroupBox("Lock")
        v = QVBoxLayout(box)

        self.lock_enable_check = QCheckBox("Lock the coins I send (time, hash, dual, refund or full lock)")
        self.lock_enable_check.toggled.connect(self._update_lock_ui)
        v.addWidget(self.lock_enable_check)

        self.lock_note_label = QLabel("")
        self.lock_note_label.setWordWrap(True)
        self.lock_note_label.setStyleSheet(_NOTE_STYLE)
        v.addWidget(self.lock_note_label)

        self.lock_inputs = QWidget()
        iv = QVBoxLayout(self.lock_inputs)
        iv.setContentsMargins(0, 0, 0, 0)

        # choose the kind of lock: time lock (C1) or hash lock (C2)
        kind_row = QHBoxLayout()
        self.kind_time_btn = QPushButton("Time lock")
        self.kind_hash_btn = QPushButton("Hash lock")
        self.kind_dual_btn = QPushButton("Dual Lock")
        self.kind_dual_btn.setToolTip("Time lock AND hash lock together: spendable only after the chosen "
                                      "height / date, and only with the secret")
        self.kind_refund_btn = QPushButton("Refund Lock")
        self.kind_refund_btn.setToolTip(
            "Hash lock with an expiry and a refund address: the receiver can spend the coins up to and including the expiry "
            "with the secret; after the expiry only the refund address can spend them, without a secret")
        self.kind_full_btn = QPushButton("Full Lock")
        self.kind_full_btn.setToolTip(
            "Time lock + hash lock + expiry + refund address: nobody can spend the coins until the Lock; from then "
            "up to and including the Expiry the receiver can spend them with the secret; after the Expiry only the refund "
            "address can spend them, without a secret")
        self.lock_kind_group = QButtonGroup(self)
        self.lock_kind_group.setExclusive(True)
        for btn in (self.kind_time_btn, self.kind_hash_btn, self.kind_dual_btn, self.kind_refund_btn, self.kind_full_btn):
            btn.setCheckable(True)
            self.lock_kind_group.addButton(btn)
            kind_row.addWidget(btn)
        kind_row.addStretch(1)
        self.kind_time_btn.setChecked(True)
        self.kind_time_btn.toggled.connect(self._update_lock_ui)
        self.kind_dual_btn.toggled.connect(self._update_lock_ui)
        self.kind_refund_btn.toggled.connect(self._update_lock_ui)
        self.kind_full_btn.toggled.connect(self._update_lock_ui)
        iv.addLayout(kind_row)

        self.timelock_box = QWidget()
        tbv = QVBoxLayout(self.timelock_box)
        tbv.setContentsMargins(0, 0, 0, 0)

        # what the time below is, when it is not a plain time lock (a full lock has TWO points: lock and expiry)
        self.time_title_label = QLabel("")
        self.time_title_label.setWordWrap(True)
        self.time_title_label.setStyleSheet("font-weight: bold;")
        self.time_title_label.setVisible(False)
        tbv.addWidget(self.time_title_label)

        # choose how the time lock is expressed
        mode_row = QHBoxLayout()
        self.mode_height_btn = QPushButton("Block Height")
        self.mode_time_btn = QPushButton("Timestamp")
        self.lock_mode_group = QButtonGroup(self)
        self.lock_mode_group.setExclusive(True)
        for btn in (self.mode_height_btn, self.mode_time_btn):
            btn.setCheckable(True)
            self.lock_mode_group.addButton(btn)
            mode_row.addWidget(btn)
        mode_row.addStretch(1)
        self.mode_height_btn.setChecked(True)
        self.mode_height_btn.toggled.connect(self._update_lock_ui)
        tbv.addLayout(mode_row)

        # --- block height ---
        self.height_box = QWidget()
        hv = QVBoxLayout(self.height_box)
        hv.setContentsMargins(0, 0, 0, 0)
        self.lock_height_input = QLineEdit()
        self.lock_height_input.setPlaceholderText("Block height to unlock at, e.g. 13000")
        self._height_placeholder_lock = "Block height to unlock at, e.g. 13000"
        self._height_placeholder_expiry = "Block height of the expiry, e.g. 13000"
        self._height_placeholder_full = "Block height the lock ends at (the redeem window opens), e.g. 13000"
        self.lock_height_input.textChanged.connect(self._update_lock_ui)
        hv.addWidget(self.lock_height_input)
        self.height_now_label = QLabel("Now: \u2014")
        self.height_now_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        hv.addWidget(self.height_now_label)
        self.height_error_label = AutoHideLabel("")
        self.height_error_label.setWordWrap(True)
        self.height_error_label.setStyleSheet(_ERROR_STYLE)
        hv.addWidget(self.height_error_label)
        tbv.addWidget(self.height_box)

        # --- timestamp ---
        self.time_box = QWidget()
        tv = QVBoxLayout(self.time_box)
        tv.setContentsMargins(0, 0, 0, 0)
        dt_row = QHBoxLayout()
        self.lock_datetime_input = QDateTimeEdit()
        self.lock_datetime_input.setCalendarPopup(True)
        self.lock_datetime_input.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        # The widget is only a date/time *editor*: Qt.UTC keeps it from applying any
        # DST adjustment of its own -- the conversion to UTC is done in wallet/timelock.py.
        self.lock_datetime_input.setTimeSpec(Qt.UTC)
        self.lock_datetime_input.setMinimumDateTime(
            QDateTime(QDate(tl.MIN_PICKER_YEAR, 1, 1), QTime(0, 0, 0), Qt.UTC))
        self.lock_datetime_input.setMaximumDateTime(
            QDateTime(QDate(tl.MAX_PICKER_YEAR, 12, 31), QTime(23, 59, 59), Qt.UTC))
        self.lock_datetime_input.dateTimeChanged.connect(self._update_lock_ui)
        dt_row.addWidget(self.lock_datetime_input, 1)
        self.utc_btn = QPushButton("UTC")
        self.utc_btn.setCheckable(True)
        self.utc_btn.setChecked(False)  # off by default: the date is read in this computer's time zone
        self.utc_btn.setToolTip(
            "Off: the date and time are in this computer's local time zone and are converted to UTC.\n"
            "On: the date and time you entered are already UTC and are used exactly as typed.")
        self.utc_btn.toggled.connect(self._update_lock_ui)
        dt_row.addWidget(self.utc_btn)
        tv.addLayout(dt_row)
        self.unix_label = QLabel("Unix Timestamp: \u2014")
        self.unix_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        tv.addWidget(self.unix_label)
        self.time_now_label = QLabel("Now: \u2014")
        self.time_now_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        tv.addWidget(self.time_now_label)
        self.time_remaining_label = AutoHideLabel("")
        self.time_remaining_label.setWordWrap(True)
        tv.addWidget(self.time_remaining_label)
        self.time_error_label = AutoHideLabel("")
        self.time_error_label.setWordWrap(True)
        self.time_error_label.setStyleSheet(_ERROR_STYLE)
        tv.addWidget(self.time_error_label)
        tbv.addWidget(self.time_box)

        # --- the expiry of a full lock: the second point on the same clock ---
        self.expiry_box = ExpiryPointBox()
        self.expiry_box.changed.connect(self._update_lock_ui)
        self.expiry_box.setVisible(False)
        tbv.addWidget(self.expiry_box)
        iv.addWidget(self.timelock_box)

        # --- hash lock ---
        self.hashlock_box = QWidget()
        hbv = QVBoxLayout(self.hashlock_box)
        hbv.setContentsMargins(0, 0, 0, 0)
        secret_row = QHBoxLayout()
        secret_row.setContentsMargins(0, 0, 0, 0)
        self.secret_input = QLineEdit()
        self.secret_input.setPlaceholderText(f"Secret (text, 1-{hl.HASHLOCK_MAX_PREIMAGE_SIZE} bytes)")
        self.secret_input.textChanged.connect(self._update_lock_ui)
        secret_row.addWidget(self.secret_input, 1)
        self.generate_secret_btn = QPushButton()
        self.generate_secret_btn.setIcon(self.style().standardIcon(QStyle.SP_BrowserReload))
        side = self.secret_input.sizeHint().height()
        self.generate_secret_btn.setFixedSize(side, side)
        self.generate_secret_btn.setToolTip("Generate a random Tencoin secret (TCS-..., with a checksum)")
        self.generate_secret_btn.clicked.connect(self._on_generate_secret)
        secret_row.addWidget(self.generate_secret_btn)
        hbv.addLayout(secret_row)
        self.secret_confirm_input = QLineEdit()
        self.secret_confirm_input.setPlaceholderText("Repeat the secret")
        self.secret_confirm_input.textChanged.connect(self._update_lock_ui)
        hbv.addWidget(self.secret_confirm_input)
        self.secret_info_label = AutoHideLabel("")
        self.secret_info_label.setWordWrap(True)
        self.secret_info_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        hbv.addWidget(self.secret_info_label)
        self.secret_note_label = AutoHideLabel("")
        self.secret_note_label.setWordWrap(True)
        self.secret_note_label.setStyleSheet(_NOTE_STYLE)
        hbv.addWidget(self.secret_note_label)
        self.secret_error_label = AutoHideLabel("")
        self.secret_error_label.setWordWrap(True)
        self.secret_error_label.setStyleSheet(_ERROR_STYLE)
        hbv.addWidget(self.secret_error_label)
        self.secret_warning_label = QLabel(
            "Keep this secret safe. The receiver needs it to spend these coins, and if it is lost "
            "nobody can ever spend them.")
        self.secret_warning_label.setWordWrap(True)
        self.secret_warning_label.setStyleSheet(_NOTE_STYLE)
        hbv.addWidget(self.secret_warning_label)
        iv.addWidget(self.hashlock_box)

        # --- refund address (C4 only) ---
        self.refund_box = QWidget()
        rbv = QVBoxLayout(self.refund_box)
        rbv.setContentsMargins(0, 0, 0, 0)
        self._refund_hint_refund = (
            "Up to and including the expiry block the address you pay to can spend these coins, with the secret. "
            "After it only the refund address below can spend them (no secret needed) - the receiver can no longer "
            "redeem. Use an address you control.")
        self._refund_hint_full = (
            "Until the lock nobody can spend these coins. From the lock up to and including the expiry the address you pay to can "
            "spend them, with the secret. After the expiry only the refund address below can spend them (no secret "
            "needed) - the receiver can no longer redeem. Use an address you control.")
        self.refund_hint_label = QLabel(self._refund_hint_refund)
        self.refund_hint_label.setWordWrap(True)
        self.refund_hint_label.setStyleSheet(_NOTE_STYLE)
        rbv.addWidget(self.refund_hint_label)
        refund_row = QHBoxLayout()
        refund_row.setContentsMargins(0, 0, 0, 0)
        self.refund_address_input = QLineEdit()
        self.refund_address_input.setPlaceholderText(
            "Refund address (gets the coins back after the expiry), or a public key as pk(<hex>)")
        self.refund_address_input.textChanged.connect(self._update_lock_ui)
        refund_row.addWidget(self.refund_address_input, 1)
        self.refund_mine_btn = QPushButton("My wallet")
        self.refund_mine_btn.setToolTip("Choose one of this wallet's addresses. Or type any other address in the box "
                                        "(it does not have to belong to this wallet).")
        self.refund_mine_btn.clicked.connect(self._on_refund_use_mine)
        refund_row.addWidget(self.refund_mine_btn)
        rbv.addLayout(refund_row)
        self.refund_info_label = AutoHideLabel("")
        self.refund_info_label.setWordWrap(True)
        rbv.addWidget(self.refund_info_label)
        self.refund_error_label = AutoHideLabel("")
        self.refund_error_label.setWordWrap(True)
        self.refund_error_label.setStyleSheet(_ERROR_STYLE)
        rbv.addWidget(self.refund_error_label)
        iv.addWidget(self.refund_box)

        v.addWidget(self.lock_inputs)
        return box

    # ---------------------------------------------------------- time lock state
    def _chain_ref(self):
        """(tip height, tip block timestamp) -- what the node judges time locks against -- or None."""
        node_controller = getattr(self.main_window, "node_controller", None)
        if not node_controller:
            return None
        try:
            return tl.chain_reference(node_controller.blockchain)
        except Exception:
            return None

    def _lock_kind(self):
        """'time' (C1), 'hash' (C2), 'dual' (C3 = both), 'refund' (C4 = hash lock + expiry + refund) or
        'full' (C5 = time lock + hash lock + expiry + refund)."""
        if self.kind_full_btn.isChecked():
            return "full"
        if self.kind_refund_btn.isChecked():
            return "refund"
        if self.kind_dual_btn.isChecked():
            return "dual"
        return "hash" if self.kind_hash_btn.isChecked() else "time"

    def _is_hash_kind(self):
        """True when ONLY a hash lock is chosen (a dual lock has its own time part too)."""
        return self._lock_kind() == "hash"

    def _uses_time(self):
        # the refund lock's EXPIRY (and the full lock's LOCK) is entered exactly like a time lock
        return self._lock_kind() in ("time", "dual", "refund", "full")

    def _uses_hash(self):
        return self._lock_kind() in ("hash", "dual", "refund", "full")

    def _uses_refund(self):
        """True for both two-owner locks: the refund lock (C4) and the full lock (C5)."""
        return self._lock_kind() in ("refund", "full")

    def _is_full_kind(self):
        return self._lock_kind() == "full"

    def _timelock_readiness(self):
        """(ready, message). A time lock is only offered on a connected, fully synchronized node.
        (A hash lock does not depend on chain time; see _lock_readiness.)"""
        node_controller = getattr(self.main_window, "node_controller", None)
        if not node_controller:
            return False, "The node is not running."
        try:
            synced = node_controller.is_fully_synced()
        except Exception:
            synced = False
        if not synced:
            return False, ("A time lock needs a fully synchronized node. Wait until the node is connected "
                           "and has finished syncing (see the Overview tab).")
        return True, ""

    def _selected_naive(self):
        """The date/time shown in the picker, as plain numbers (no zone attached)."""
        dt = self.lock_datetime_input.dateTime()
        d, t = dt.date(), dt.time()
        return datetime(d.year(), d.month(), d.day(), t.hour(), t.minute(), t.second())

    def _init_default_datetime(self, block_time):
        """Start the picker one day after the network's current time (in the zone the UTC button says)."""
        self._datetime_initialized = True  # set first: setDateTime() re-enters _update_lock_ui
        base = (block_time or int(datetime.now(timezone.utc).timestamp())) + 86400
        base = -(-base // 60) * 60  # round up to a whole minute: the picker shows seconds, so "tomorrow" stays >= 1 day
        if self.utc_btn.isChecked():
            naive = datetime.fromtimestamp(base, timezone.utc).replace(tzinfo=None)
        else:
            naive = datetime.fromtimestamp(base)
        self.lock_datetime_input.setDateTime(QDateTime(
            QDate(naive.year, naive.month, naive.day), QTime(naive.hour, naive.minute, 0), Qt.UTC))

    def _on_advance_toggled(self, checked):
        self.advance_panel.setVisible(checked)
        self._update_lock_ui()

    def _update_lock_ui(self, *_):
        """Re-evaluate the lock panel, then tell the tab: a lock changes the size of the transaction."""
        self._refresh_lock_panel()
        if getattr(self, "_lock_ui_ready", False):
            self.changed.emit()

    def _refresh_lock_panel(self):
        """Re-evaluate everything in the time lock panel (called on every edit and on each refresh)."""
        if not getattr(self, "_lock_ui_ready", False):
            return
        is_hash = self._is_hash_kind()
        if is_hash:  # (a dual lock needs the synchronized node for its time part, like a time lock)
            ready, note = (getattr(self.main_window, "node_controller", None) is not None), ""
            if not ready:
                note = "The node is not running."
        else:
            ready, note = self._timelock_readiness()
        enabled = self.lock_enable_check.isChecked()
        self.lock_enable_check.setEnabled(True)
        self.lock_note_label.setText(note if enabled else "")
        self.lock_note_label.setVisible(bool(note) and enabled)
        self.lock_inputs.setEnabled(True)
        self.kind_time_btn.setEnabled(enabled)
        self.kind_hash_btn.setEnabled(enabled)
        self.kind_dual_btn.setEnabled(enabled)
        self.kind_refund_btn.setEnabled(enabled)
        self.kind_full_btn.setEnabled(enabled)
        self.timelock_box.setVisible(self._uses_time())
        self.hashlock_box.setVisible(self._uses_hash())
        self.refund_box.setVisible(self._uses_refund())
        self.timelock_box.setEnabled(enabled and ready)
        self.hashlock_box.setEnabled(enabled and ready)
        self.refund_box.setEnabled(enabled and ready)
        refund_on = enabled and self._uses_refund()
        full_on = enabled and self._is_full_kind()
        self.lock_height_input.setPlaceholderText(
            self._height_placeholder_full if full_on else
            self._height_placeholder_expiry if refund_on else self._height_placeholder_lock)
        self.address_input.setPlaceholderText(
            "Redeem address (the receiver, needs the secret between the lock and the expiry)" if full_on else
            "Redeem address (the receiver, needs the secret up to the expiry)" if refund_on else _DEST_PLACEHOLDER)
        self.refund_hint_label.setText(self._refund_hint_full if full_on else self._refund_hint_refund)
        self.time_title_label.setText(
            "Lock - until then nobody can spend the coins; the redeem window opens here:" if full_on else "")
        self.time_title_label.setVisible(full_on)
        self.expiry_box.setVisible(full_on)

        is_height = self.mode_height_btn.isChecked()
        self.height_box.setVisible(is_height)
        self.time_box.setVisible(not is_height)

        # When the panel is folded away, still say so if a lock is going to be applied.
        kind = self._lock_kind()
        self.advance_state_label.setText(
            {"hash": "Hash lock: ON", "dual": "Dual lock: ON", "time": "Time lock: ON",
             "refund": "Refund lock: ON", "full": "Full lock: ON"}[kind]
            if (enabled and not self.advance_panel.isVisible()) else "")

        if self._uses_hash():
            self._update_hash_lock()
        if self._uses_refund():
            self._update_refund_address()
        if is_hash:
            return

        ref = self._chain_ref()
        if ref is None:
            self.height_now_label.setText("Now: \u2014")
            self.time_now_label.setText("Now: \u2014")
            return
        height, block_time = ref

        if not self._datetime_initialized:
            self._init_default_datetime(block_time)

        if is_height:
            self._update_height_lock(height)
        else:
            self._update_timestamp_lock(block_time)

        if full_on:
            self._update_expiry_box(height, block_time, is_height)

    def _update_hash_lock(self):
        """Live feedback for the Secret boxes: size in bytes, the hash that will be locked, or what is wrong."""
        text, again = self.secret_input.text(), self.secret_confirm_input.text()
        self.secret_info_label.setText("")
        self.secret_error_label.setText("")
        self.secret_note_label.setText("")
        if not text.strip():
            return
        try:
            se.check_secret(text)             # a TCS- secret is checked first: its own message beats "too long"
            lock = hl.HashLock.from_text(text)
        except (se.SecretFormatError, hl.HashlockError) as e:
            self.secret_error_label.setText(str(e))
            return
        info = f"Secret: {len(lock.preimage)} bytes \u00b7 SHA-256 locked on-chain: {lock.secret_hash.hex()}"
        if se.is_valid_tencoin_secret(text):
            info = "Tencoin secret \u00b7 checksum OK\n" + info
        self.secret_info_label.setText(info)
        self.secret_note_label.setText("\n".join(se.soft_warnings(text)))
        if again.strip() and again.strip() != text.strip():
            self.secret_error_label.setText(hl.MSG_SECRETS_DIFFER)

    def _update_refund_address(self):
        """Live feedback for the Refund address box: is it valid, and is it one of this wallet's own."""
        self.refund_info_label.setText("")
        self.refund_error_label.setText("")
        text = self.refund_address_input.text().strip()
        if not text:
            return
        problem = destination_error(text)
        if problem:
            self.refund_error_label.setText(problem)
            return
        text = normalize_destination(text)
        conn = self._tcb_conn()
        mine = False
        if conn is not None:
            try:
                mine = tcb.get_address_row(conn, text) is not None
            finally:
                conn.close()
        self.refund_info_label.setText(
            "This is an address of this wallet." if mine else
            "This address is NOT in this wallet: only whoever holds its key can take the coins back.")

    def _on_refund_use_mine(self, *_):
        """"My wallet": list this wallet's receiving addresses and put the chosen one in the Refund address box."""
        conn = self._tcb_conn()
        if conn is None:
            return
        try:
            rows = hd_wallet.refund_address_choices(conn)
        finally:
            conn.close()
        if not rows:
            QMessageBox.information(
                self, "No Address",
                "This wallet has no receiving address yet. Create one in the Receive tab first, "
                "or type any address in the Refund address box.")
            return
        dialog = RefundAddressDialog(rows, self)
        if dialog.exec_() != QDialog.Accepted:
            return
        address = dialog.chosen_address()
        if address:
            self.refund_address_input.setText(address)

    def _on_generate_secret(self):
        """Fill both Secret boxes with a new random Tencoin secret (asking first if they already hold something)."""
        if self.secret_input.text().strip() or self.secret_confirm_input.text().strip():
            if QMessageBox.question(
                self, "Replace Secret",
                "The Secret boxes already contain text. Replace it with a newly generated secret?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            ) != QMessageBox.Yes:
                return
        secret = se.generate_secret()
        self.secret_input.setText(secret)
        self.secret_confirm_input.setText(secret)

    def _update_height_lock(self, height):
        text = self.lock_height_input.text()
        self.height_error_label.setText("")
        if not text.strip():
            self.height_now_label.setText(tl.height_summary(height))
            return
        try:
            target = tl.parse_lock_height(text, height)
        except tl.TimelockError as e:
            self.height_now_label.setText(tl.height_summary(height))
            self.height_error_label.setText(str(e))
            return
        self.height_now_label.setText(tl.height_summary(height, target))

    def _update_timestamp_lock(self, block_time):
        self.time_error_label.setText("")
        self.time_remaining_label.setText("")
        now_text = tl.timestamp_summary(block_time) if block_time else "Now: \u2014"
        self.time_now_label.setText(now_text)
        try:
            sel = tl.selection_to_unix(self._selected_naive(), self.utc_btn.isChecked())
        except (tl.TimelockError, ValueError) as e:
            self.unix_label.setText("Unix Timestamp: \u2014")
            self.time_error_label.setText(str(e))
            return
        self.unix_label.setText(f"Unix Timestamp: {sel.unix}")
        try:
            tl.validate_lock_timestamp(sel.unix, block_time)
        except tl.TimelockError as e:
            self.time_error_label.setText(str(e))
            return
        self.time_now_label.setText(tl.timestamp_summary(block_time, sel.unix))
        self.time_remaining_label.setText(f"Remaining: {tl.format_remaining(block_time, sel.unix)}")

    def _lock_point(self, height, block_time):
        """The LOCK of a full lock as it stands in the boxes (a height, or a unix time), or None while it is empty or wrong."""
        try:
            if self.mode_height_btn.isChecked():
                return tl.parse_lock_height(self.lock_height_input.text(), height)
            sel = tl.selection_to_unix(self._selected_naive(), self.utc_btn.isChecked())
            return tl.validate_lock_timestamp(sel.unix, block_time)
        except (tl.TimelockError, ValueError):
            return None

    def _update_expiry_box(self, height, block_time, is_height):
        """Live feedback of the Expiry box of a full lock: its own errors, and the redeem window it leaves after the lock."""
        box = self.expiry_box
        box.set_clock(is_height)
        lock = self._lock_point(height, block_time)
        if is_height:
            box.update_height(height, lock)
            return
        if not box.datetime_initialized:
            box.init_default(block_time, self.utc_btn.isChecked())
        box.update_timestamp(block_time, self.utc_btn.isChecked(), lock)

    def _collect_hashlock(self):
        """
        Read the hash lock for a send. Returns (ok, HashLock-or-None); ok=False means the send
        must stop (the user has already been told why).
        """
        try:
            text, again = self.secret_input.text(), self.secret_confirm_input.text()
            se.check_secret(text)             # SecretFormatError is a ValueError: reported below like any bad secret
            lock = hl.HashLock.from_text(text)
            if again.strip() != text.strip():
                raise hl.HashlockError(hl.MSG_SECRETS_DIFFER)
            return True, lock
        except (hl.HashlockError, ValueError) as e:
            self._warn("Invalid Secret", str(e))
            return False, None

    def _read_refund_address(self):
        """The Refund address box, checked and normalised; None after telling the user what is wrong."""
        address = self.refund_address_input.text().strip()
        if not address:
            self._warn("Refund Address Missing", "Enter the refund address.")
            return None
        problem = destination_error(address)
        if problem:
            self._warn("Invalid Refund Address", problem)
            return None
        return normalize_destination(address)

    def _collect_expiry(self, lock, height, block_time):
        """
        The EXPIRY of a full lock. `lock` is the TimeLock of its LOCK (read by _collect_timelock): the expiry uses the
        same clock, must be after it and after the next block. Returns (ok, TimeLock-or-None, TimestampSelection-or-None);
        ok=False means the send must stop (the user has already been told why).
        """
        try:
            if lock.is_height:
                value = hl.parse_expiry_height(self.expiry_box.height_input.text(), height, lock.lock_time)
                return True, tl.TimeLock(TIMELOCK_MODE_HEIGHT, value), None
            sel = tl.selection_to_unix(self.expiry_box.selected_naive(), self.utc_btn.isChecked())
            hl.validate_expiry_timestamp(sel.unix, block_time, lock.lock_time)
            return True, tl.TimeLock(TIMELOCK_MODE_TIMESTAMP, sel.unix), sel
        except (hl.HashlockError, tl.TimelockError, ValueError) as e:
            self._warn("Invalid Expiry", str(e))
            return False, None, None

    def _collect_fulllock(self, lock, expiry, hashlock, height, block_time):
        """
        Assemble the full lock (C5) of a send from the lock and the expiry (read by _collect_timelock /
        _collect_expiry), the secret (`hashlock`) and the Refund address box. Returns (ok, FullLock-or-None); ok=False
        means the send must stop (the user has already been told why).
        """
        address = self._read_refund_address()
        if address is None:
            return False, None
        try:
            return True, hl.build_full_lock(hashlock, lock, expiry, address, height, block_time)
        except hl.HashlockError as e:
            self._warn("Invalid Full Lock", str(e))
            return False, None

    def _collect_refundlock(self, timelock, hashlock, height, block_time):
        """
        Assemble the refund lock (C4) of a send from the expiry (`timelock`, read by _collect_timelock),
        the secret (`hashlock`) and the Refund address box. Returns (ok, RefundLock-or-None); ok=False means
        the send must stop (the user has already been told why).
        """
        address = self._read_refund_address()
        if address is None:
            return False, None
        try:
            lock = hl.RefundLock(hashlock, timelock, address)
            lock.check_expiry_ahead(height, block_time)
        except hl.HashlockError as e:
            self._warn("Invalid Refund Lock", str(e))
            return False, None
        return True, lock

    def _collect_timelock(self, height, block_time):
        """
        Read the time lock for a send. Returns (ok, TimeLock-or-None, TimestampSelection-or-None);
        ok=False means the send must stop (the user has already been told why).
        """
        if not self.lock_enable_check.isChecked() or not self._uses_time():
            return True, None, None
        ready, note = self._timelock_readiness()
        if not ready:
            self._warn("Node Not Synchronized", note)
            return False, None, None
        try:
            if self.mode_height_btn.isChecked():
                value = tl.parse_lock_height(self.lock_height_input.text(), height)
                return True, tl.TimeLock(TIMELOCK_MODE_HEIGHT, value), None
            sel = tl.selection_to_unix(self._selected_naive(), self.utc_btn.isChecked())
            tl.validate_lock_timestamp(sel.unix, block_time)
            return True, tl.TimeLock(TIMELOCK_MODE_TIMESTAMP, sel.unix), sel
        except (tl.TimelockError, ValueError) as e:
            self._warn("Invalid Time Lock", str(e))
            return False, None, None

    def _reset_timelock(self):
        """After a send: never let one payment's lock carry over to the next one."""
        self.lock_enable_check.setChecked(False)
        self.lock_height_input.clear()
        self.secret_input.clear()
        self.secret_confirm_input.clear()
        self.refund_address_input.clear()
        self.expiry_box.reset()
        self._update_lock_ui()


# ======================================================================================== the tab
class SendWidget(QWidget):
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.rows = []                   # the recipients, top to bottom
        self._shown_unit = units.current_unit()   # the unit the amount boxes are written in (see refresh_units)
        self._max_mode = False           # "Use available balance" is on: the Amount follows the fee and the lock
        self._setup_ui()
        self.refresh()

    def __getattr__(self, name):
        """
        Compatibility: the widgets and helpers of the FIRST recipient (address_input, amount_input, advance_btn,
        lock_enable_check, _collect_timelock ...) used to be attributes of the tab itself, and other code
        (and the tests) still reach them there. Only called for names the tab does not have.
        """
        rows = self.__dict__.get("rows")
        if rows and not name.startswith("__"):
            try:
                return getattr(rows[0], name)
            except AttributeError:
                pass
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")

    # ------------------------------------------------------------------ UI
    def _setup_ui(self):
        outer = QVBoxLayout(self)

        self.locked_label = QLabel("Open or create a wallet first (File \u2192 Wallet).")
        self.locked_label.setAlignment(Qt.AlignCenter)
        outer.addWidget(self.locked_label)

        # The whole form lives in a scroll area: in a small window it scrolls instead of
        # squeezing the input boxes (secret, date, ...) on top of each other.
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.body = QWidget()
        self.scroll.setWidget(self.body)
        outer.addWidget(self.scroll)
        layout = QVBoxLayout(self.body)

        self.balance_label = QLabel("Balance: --")
        self.balance_label.setObjectName("balanceLabel")
        layout.addWidget(self.balance_label)

        # --- the recipients: Pay to / Amount / Advance, one block each ---
        self.rows_layout = QVBoxLayout()
        layout.addLayout(self.rows_layout)

        add_row = QHBoxLayout()
        self.add_recipient_btn = QPushButton("Add recipient")
        self.add_recipient_btn.setToolTip("Pay another address in the same transaction")
        self.add_recipient_btn.clicked.connect(lambda *_: self._add_recipient())
        add_row.addWidget(self.add_recipient_btn)
        add_row.addStretch(1)
        layout.addLayout(add_row)

        # --- fee: rate vs fixed, mutually exclusive (one fee for the whole transaction) ---
        fee_group_box = QVBoxLayout()
        fee_row1 = QHBoxLayout()
        self.rate_radio = QRadioButton("Fee rate")
        self.fixed_radio = QRadioButton("Fixed fee")
        self.rate_radio.setChecked(True)
        self.fee_mode_group = QButtonGroup(self)
        self.fee_mode_group.addButton(self.rate_radio)
        self.fee_mode_group.addButton(self.fixed_radio)
        self.rate_radio.toggled.connect(self._on_fee_mode_changed)
        fee_row1.addWidget(self.rate_radio)
        fee_row1.addWidget(self.fixed_radio)
        fee_group_box.addLayout(fee_row1)

        fee_row2 = QHBoxLayout()
        self.rate_preset_combo = QComboBox()
        for label, key in RATE_PRESETS:
            self.rate_preset_combo.addItem(label, key)
        self.rate_preset_combo.setCurrentIndex(self.rate_preset_combo.findData("normal"))   # default: Normal
        self.rate_preset_combo.currentIndexChanged.connect(self._on_rate_preset_changed)
        fee_row2.addWidget(self.rate_preset_combo)
        self.rate_custom_input = QLineEdit()
        self.rate_custom_input.setPlaceholderText("Teno/byte")
        self.rate_custom_input.setEnabled(False)
        self.rate_custom_input.textChanged.connect(self._on_fee_inputs_changed)
        fee_row2.addWidget(self.rate_custom_input)
        self.fixed_fee_input = QLineEdit()
        self.fixed_fee_input.setPlaceholderText(f"Fixed fee, in {units.unit_label()} (e.g. {units.teno_to_unit_text(10_000)})")
        self.fixed_fee_input.setEnabled(False)
        self.fixed_fee_input.textChanged.connect(self._on_fee_inputs_changed)
        fee_row2.addWidget(self.fixed_fee_input)
        fee_group_box.addLayout(fee_row2)
        # What Low / Normal / High are right now (from the node's estimatefee), so the choice is not blind.
        self.fee_info_label = QLabel("")
        self.fee_info_label.setWordWrap(True)
        self.fee_info_label.setStyleSheet("color: #888888;")
        fee_group_box.addWidget(self.fee_info_label)
        layout.addLayout(fee_group_box)

        self.send_btn = QPushButton("Send")
        self.send_btn.setObjectName("primaryBtn")
        self.send_btn.clicked.connect(self._on_send)
        layout.addWidget(self.send_btn)

        self.status_label = AutoHideLabel("")
        layout.addWidget(self.status_label)
        layout.addStretch(1)

        self._add_recipient(scroll_to=False)

    # ------------------------------------------------------------------ the list of recipients
    def _add_recipient(self, scroll_to: bool = True):
        if len(self.rows) >= MAX_RECIPIENTS:
            return None
        row = RecipientRow(self)
        row.changed.connect(self._on_inputs_changed)
        row.remove_clicked.connect(self._remove_recipient)
        row.use_max_btn.toggled.connect(self._on_use_max_toggled)
        row.amount_input.textEdited.connect(self._on_amount_edited)
        self.rows.append(row)
        self.rows_layout.addWidget(row)
        self._rows_changed()
        if scroll_to and len(self.rows) > 1:
            QTimer.singleShot(0, lambda r=row: self.scroll.ensureWidgetVisible(r))
        return row

    def _remove_recipient(self, row):
        if row not in self.rows or row is self.rows[0]:      # the first block is the form itself: it stays
            return
        self.rows.remove(row)
        self.rows_layout.removeWidget(row)
        row.hide()
        row.deleteLater()
        self._rows_changed()

    def _rows_changed(self):
        """A block was added or removed: renumber them, and let 'Use available balance' exist only for one."""
        total = len(self.rows)
        for index, row in enumerate(self.rows):
            row.set_position(index, total)
        self.add_recipient_btn.setEnabled(total < MAX_RECIPIENTS)
        if total > 1 and self._max_mode:
            self._set_max_mode(False)        # the amount stays as it is, it just stops following the fee
        if total > 1:
            self.rows[0].set_amount_note("")

    # ------------------------------------------------------------------ Use available balance
    def _set_max_mode(self, on: bool):
        first = self.rows[0]
        self._max_mode = bool(on)
        if first.use_max_btn.isChecked() != self._max_mode:
            first.use_max_btn.setChecked(self._max_mode)       # (re-enters _on_use_max_toggled, harmlessly)
        if not self._max_mode:
            first.set_amount_note("")

    def _on_use_max_toggled(self, checked):
        if len(self.rows) != 1:
            self._max_mode = False
            return
        self._max_mode = bool(checked)
        if self._max_mode:
            self._recompute_max()
        else:
            self.rows[0].set_amount_note("")

    def _on_amount_edited(self, *_):
        """The user typed an amount: the wallet is no longer being emptied; the amount is theirs."""
        if self._max_mode:
            self._set_max_mode(False)

    def _on_inputs_changed(self):
        """The address or the lock of a recipient changed: with 'Use available balance' on, the amount follows."""
        if self._max_mode:
            self._recompute_max()

    def _on_fee_inputs_changed(self, *_):
        if self._max_mode:
            self._recompute_max()

    def _set_amount_text(self, text: str):
        first = self.rows[0]
        if first.amount_input.text() != text:
            first.amount_input.setText(text)       # setText is not an edit by the user (no textEdited)

    def _recompute_max(self):
        """
        Fill the Amount box with the whole spendable balance minus the fee, for the fee choice and the lock
        as they are right NOW. Anything that stops it (no coins, a fee that is not filled in, a fee that eats
        the balance) empties the box and says why under it; the button stays on, so fixing the cause brings the
        amount back by itself.
        """
        first = self.rows[0]
        first.set_amount_note("")
        node_controller = getattr(self.main_window, "node_controller", None)
        conn = self._tcb_conn()
        if conn is None or not node_controller:
            self._set_amount_text("")
            first.set_amount_note("The node is not running." if conn is not None else "", error=True)
            return
        try:
            try:
                fee_rate, fixed_fee = self._fee_choice()
            except ValueError as e:
                self._set_amount_text("")
                first.set_amount_note(str(e), error=True)
                return
            blockchain = node_controller.blockchain
            height, block_time = tl.chain_reference(blockchain)
            utxos = hd_wallet.wallet_utxos(conn, blockchain.utxo_set)
            try:
                plan = wallet_send.plan_sweep(utxos, first.sweep_template(), height, block_time,
                                              fee_rate=fee_rate, fixed_fee=fixed_fee)
            except wallet_send.SendError as e:
                self._set_amount_text("")
                first.set_amount_note(str(e), error=True)
                return
        finally:
            conn.close()
        self._set_amount_text(format_teno(plan.amount))
        note = f"Whole available balance minus the {units.format_amount(plan.selection.fee)} fee."
        if plan.skipped:
            note += (f" {plan.skipped} more coin{'s' if plan.skipped != 1 else ''} did not fit in one transaction "
                     f"and stay in the wallet; send again for those.")
        first.set_amount_note(note)

    # ---------------------------------------------------------------- fee
    def _on_fee_mode_changed(self, checked):
        self.rate_preset_combo.setEnabled(self.rate_radio.isChecked())
        self.rate_custom_input.setEnabled(self.rate_radio.isChecked() and self.rate_preset_combo.currentData() == "custom")
        self.fixed_fee_input.setEnabled(self.fixed_radio.isChecked())
        self._on_fee_inputs_changed()

    def _on_rate_preset_changed(self, index):
        self.rate_custom_input.setEnabled(self.rate_radio.isChecked() and self.rate_preset_combo.currentData() == "custom")
        self._on_fee_inputs_changed()

    def _chain(self):
        """The node's blockchain, or None while the node is not running."""
        return getattr(getattr(self.main_window, "node_controller", None), "blockchain", None)

    def _update_fee_info(self):
        """Show the Low / Normal / High rates the presets stand for at the current chain tip."""
        chain = self._chain()
        if chain is None:
            self.fee_info_label.setText("Node not running: the default fee rates are used "
                                        "(Low / Normal / High are worked out from the node's estimate).")
            return
        estimate = estimate_fee_from_chain(chain)
        rates = wallet_send.recommended_fee_rates(chain)
        fmt = wallet_send.format_fee_rate
        text = (f"Teno/byte:  Low {fmt(rates['low'])}  |  Normal {fmt(rates['normal'])}  |  High {fmt(rates['high'])}.  ")
        if estimate.fallback:
            text += "No recent blocks with transactions yet: the default rate is used as Normal."
        else:
            text += (f"Normal is the node's estimate from the last {estimate.blocks_used} block"
                     f"{'s' if estimate.blocks_used != 1 else ''} with transactions ({estimate.txs} tx). "
                     f"Low = Normal x 0.75, High = Normal x 1.5.")
        self.fee_info_label.setText(text)

    # --------------------------------------------------------------- state
    def _tcb_conn(self):
        wallet = self.main_window.current_wallet
        if not wallet or not wallet.get("_tcb_path"):
            return None
        return tcb.open_tcb(wallet["_tcb_path"])

    def refresh_units(self):
        """Settings > Display changed the unit: re-label and convert the amount boxes, redraw the balance."""
        old_unit = getattr(self, "_shown_unit", units.DEFAULT_UNIT)
        self._shown_unit = units.current_unit()
        if old_unit != self._shown_unit:
            for row in self.rows:
                row.refresh_units(old_unit)
            text = self.fixed_fee_input.text().strip()
            if text:
                try:
                    self.fixed_fee_input.setText(units.teno_to_unit_text(units.parse_number(text, old_unit)))
                except ValueError:
                    pass
        self.fixed_fee_input.setPlaceholderText(
            f"Fixed fee, in {units.unit_label()} (e.g. {units.teno_to_unit_text(10_000)})")
        if self._tcb_conn() is not None:
            self._refresh_balance()
            if self._max_mode:
                self._recompute_max()

    def refresh(self):
        has_wallet = self._tcb_conn() is not None
        self.locked_label.setVisible(not has_wallet)
        self.scroll.setVisible(has_wallet)
        if has_wallet:
            self._refresh_balance()
            self._update_fee_info()
            for row in self.rows:
                row._update_lock_ui()        # also tells _on_inputs_changed, which re-fills 'Use available balance'

    def _refresh_balance(self):
        conn = self._tcb_conn()
        node_controller = getattr(self.main_window, "node_controller", None)
        if not conn or not node_controller:
            return
        try:
            blockchain = node_controller.blockchain
            height, block_time = tl.chain_reference(blockchain)
            available, _locked = hd_wallet.wallet_balances(conn, blockchain.utxo_set, height, block_time)
            self.balance_label.setText(f"Balance: {units.format_amount(available)}")
        finally:
            conn.close()

    def _fee_choice(self):
        """Returns (fee_rate_or_None, fixed_fee_or_None)."""
        if self.rate_radio.isChecked():
            key = self.rate_preset_combo.currentData()
            if key == "custom":
                text = self.rate_custom_input.text().strip()
                if not text:
                    raise ValueError("Enter a custom fee rate (Teno/byte)")
                return int(float(text)), None
            return wallet_send.recommended_fee_rates(self._chain())[key], None
        else:
            text = self.fixed_fee_input.text().strip()
            if not text:
                raise ValueError(f"Enter a fixed fee amount ({units.unit_label()})")
            try:
                fee_teno = units.parse_number(text)
            except ValueError:
                raise ValueError("Fixed fee must be a positive number") from None
            return None, fee_teno

    # ------------------------------------------------------------- saving the secret
    def _note_in_history(self, txid: str) -> None:
        """This program made the transaction: file it in the wallet's history at once (it is then not mistaken
        for a spend from another device)."""
        worker = getattr(self.main_window, "history", None)
        if worker is not None:
            try:
                worker.note_local_tx(txid)
                self.main_window.refresh_history_views()
            except Exception:
                pass

    def _confirm_with_save_option(self, title, message, wallet):
        """
        The confirmation dialog of a hash-locked (dual-, refund- or full-locked) send, with a "Save Secret" check box
        (on by default). Returns (confirmed, save_secret).
        """
        name = wallet.get("_name") or wallet.get("name") or "the wallet"
        box = QMessageBox(QMessageBox.Question, title, message, QMessageBox.Yes | QMessageBox.No, self)
        box.setDefaultButton(QMessageBox.No)
        box.setInformativeText(
            f"Saves the transaction ID and this secret in {name}.tcs (not encrypted). "
            "Turn this off for confidential transactions.")
        check = QCheckBox("Save Secret")
        check.setChecked(True)
        box.setCheckBox(check)
        return box.exec_() == QMessageBox.Yes, check.isChecked()

    def _save_secret(self, wallet, tx, hashlock, node_controller):
        """
        Put the secret of the hash-locked output(s) of the accepted transaction `tx` into the wallet's
        .tcs. Never undoes the send: if saving fails the user is told, and shown the secret, since this
        window is then the only place that still has it.
        """
        path = tcs_module.tcs_path_of(wallet)
        try:
            if path is None:
                raise tcs_module.TcsError("This wallet has no secrets file.")
            secrets_by_vout = {
                index: hashlock.secret_text
                for index, out in enumerate(tx.vout)
                if int(getattr(out, "condition_flag", 0) or 0) in hl.SECRET_FLAGS
                and getattr(out, "secret_hash", None) is not None
                and bytes(out.secret_hash) == hashlock.secret_hash
            }
            tcs_module.TcsStore(path).add_entry(tx.txid(), secrets_by_vout)
        except Exception as e:                      # TcsError, or anything unexpected: the send itself is done
            box = QMessageBox(
                QMessageBox.Warning, "Secret Not Saved",
                f"The transaction was sent, but its secret could not be saved:\n{e}\n\n"
                f"Write the secret down now, it cannot be recovered later:\n{hashlock.secret_text}",
                QMessageBox.Ok, self)
            box.setTextInteractionFlags(Qt.TextSelectableByMouse)      # so it can be copied by hand
            box.exec_()
            return
        watcher = getattr(node_controller, "secret_watcher", None)
        if watcher is not None:
            try:
                watcher.refresh_index()            # so a spend in the very next block is already watched
            except Exception:
                pass

    def _save_secrets(self, wallet, tx, locks, node_controller):
        """Save the secret of every recipient that has one (the same secret used twice is saved once)."""
        done = set()
        for lock in locks:
            if lock is not None and lock.secret_text not in done:
                done.add(lock.secret_text)
                self._save_secret(wallet, tx, lock, node_controller)

    # ------------------------------------------------------------- the confirmation
    @staticmethod
    def _lock_title_and_text(entry, destination, height, block_time):
        """(dialog title, lock paragraph, has a secret) for ONE recipient's lock -- the texts of a single send."""
        if isinstance(entry.refundlock, hl.FullLock):
            return ("Confirm Full-Locked Send",
                    hl.full_confirmation_text(entry.refundlock, destination, height, block_time,
                                              entry.selection_info, getattr(entry, "expiry_selection", None)), True)
        if entry.timelock is not None and entry.hashlock is not None:
            return ("Confirm Dual-Locked Send",
                    hl.dual_confirmation_text(entry.timelock, entry.hashlock, height, block_time, entry.selection_info), True)
        if entry.timelock is not None:
            return ("Confirm Time-Locked Send",
                    tl.confirmation_text(entry.timelock, height, block_time, entry.selection_info), False)
        if entry.refundlock is not None:
            return ("Confirm Refund-Locked Send",
                    hl.refund_confirmation_text(entry.refundlock, destination, height, block_time, entry.selection_info), True)
        if entry.hashlock is not None:
            return ("Confirm Hash-Locked Send", hl.confirmation_text(entry.hashlock), True)
        return "Confirm Send", "", False

    def _confirm_send(self, wallet, tx, selection, destinations, amounts, entries, height, block_time, plan=None):
        """Ask the user to confirm. Returns (confirmed, save_secret)."""
        if len(destinations) == 1:
            title, lock_text, has_secret = self._lock_title_and_text(entries[0], destinations[0], height, block_time)
            message = (
                f"Send {units.format_amount(amounts[0])} to {destinations[0]}?\n"
                f"Fee: {units.format_amount(selection.fee)}\n"
                f"Inputs used: {len(selection.utxos)}"
            )
            if plan is not None:
                message += ("\n\nThis is your ENTIRE available balance (minus the fee): the wallet will have "
                            "nothing left to spend afterwards.")
                if plan.skipped:
                    message += f"\n{plan.skipped} more coin(s) did not fit in this transaction and stay in the wallet."
            if lock_text:
                message += "\n\n" + lock_text
            if has_secret:
                return self._confirm_with_save_option(title, message, wallet)
            if title == "Confirm Send":
                return QMessageBox.question(self, title, message) == QMessageBox.Yes, False
            return QMessageBox.question(self, title, message, QMessageBox.Yes | QMessageBox.No,
                                        QMessageBox.No) == QMessageBox.Yes, False

        total = sum(amounts)
        lines = [f"Send {units.format_amount(total)} to {len(destinations)} recipients?", ""]
        any_secret = False
        for number, (destination, amount, entry) in enumerate(zip(destinations, amounts, entries), 1):
            kind = ("Dual lock" if entry.timelock is not None and entry.hashlock is not None else
                    "Time lock" if entry.timelock is not None else
                    "Full lock" if isinstance(entry.refundlock, hl.FullLock) else
                    "Refund lock" if entry.refundlock is not None else
                    "Hash lock" if entry.hashlock is not None else "")
            lines.append(f"{number}. {units.format_amount(amount)}  ->  {destination}" + (f"   [{kind}]" if kind else ""))
        lines += ["", f"Fee: {units.format_amount(selection.fee)}", f"Inputs used: {len(selection.utxos)}"]
        for number, (destination, entry) in enumerate(zip(destinations, entries), 1):
            _title, lock_text, has_secret = self._lock_title_and_text(entry, destination, height, block_time)
            if lock_text:
                lines += ["", f"--- Recipient {number} ---", lock_text]
            any_secret = any_secret or has_secret
        message = "\n".join(lines)
        if any_secret:
            return self._confirm_with_save_option("Confirm Send", message, wallet)
        return QMessageBox.question(self, "Confirm Send", message, QMessageBox.Yes | QMessageBox.No,
                                    QMessageBox.No) == QMessageBox.Yes, False

    # ------------------------------------------------------------- actions
    def _on_send(self):
        self.status_label.setText("")
        wallet = self.main_window.current_wallet
        if not wallet or not wallet.get("_tcb_path"):
            QMessageBox.warning(self, "No Wallet Open", "Open or create a wallet first.")
            return
        if not wallet_privkey.can_sign(wallet):
            QMessageBox.warning(
                self, "Wallet Locked",
                "This wallet needs to be unlocked (opened with its password) before sending.",
            )
            return

        rows = list(self.rows)
        sweep = self._max_mode and len(rows) == 1       # "Use available balance": the amount is worked out, not typed

        basics = []
        for row in rows:
            basic = row.read_basic(need_amount=not sweep)
            if basic is None:
                row.address_input.setFocus()
                return
            basics.append(basic)
        destinations = [b[0] for b in basics]

        try:
            fee_rate, fixed_fee = self._fee_choice()
        except ValueError as e:
            QMessageBox.warning(self, "Invalid Fee", str(e))
            return

        if fee_rate is not None:
            high = wallet_send.recommended_fee_rates(self._chain())["high"]
            if fee_rate > high * wallet_send.HIGH_FEE_WARNING_MULTIPLE:
                if QMessageBox.question(
                    self, "Unusually High Fee",
                    f"{wallet_send.format_fee_rate(fee_rate)} Teno/byte is much higher than the usual "
                    f"high-priority rate ({wallet_send.format_fee_rate(high)} Teno/byte). Send anyway?",
                ) != QMessageBox.Yes:
                    return

        node_controller = getattr(self.main_window, "node_controller", None)
        if not node_controller:
            QMessageBox.critical(self, "Not Connected", "Node is not running.")
            return

        # Time locks are judged against the chain's tip height and the tip block's
        # timestamp (what the node validates with) -- never this computer's clock.
        height, block_time = tl.chain_reference(node_controller.blockchain)
        entries = []
        for row in rows:
            entry = row.read_locks(height, block_time)
            if entry is None:
                return
            entries.append(entry)

        conn = self._tcb_conn()
        try:
            seed = wallet_privkey.signing_secret(wallet)    # HD seed, or a KeyRing when keys were imported
            utxo_set = node_controller.blockchain.utxo_set
            utxos = hd_wallet.wallet_utxos(conn, utxo_set)

            plan = None
            if sweep:
                # the whole spendable balance, minus the fee, in one output and no change
                only = entries[0]
                tx, plan = wallet_send.create_sweep_transaction(
                    conn, seed, utxos, destinations[0], height, block_time,
                    fee_rate=fee_rate, fixed_fee=fixed_fee,
                    timelock=only.timelock, hashlock=only.hashlock, refundlock=only.refundlock,
                )
                selection, change_row, amounts = plan.selection, None, [plan.amount]
                self._set_amount_text(format_teno(plan.amount))     # exactly what is about to be sent
            elif len(rows) == 1:
                only = entries[0]
                amounts = [basics[0][1]]
                tx, selection, change_row = wallet_send.create_send_transaction(
                    conn, seed, utxos, destinations[0], amounts[0],
                    current_height=height, current_time=block_time,
                    fee_rate=fee_rate, fixed_fee=fixed_fee,
                    timelock=only.timelock, hashlock=only.hashlock, refundlock=only.refundlock,
                )
            else:
                amounts = [b[1] for b in basics]
                payments = [
                    wallet_send.Payment(address, amount, timelock=e.timelock, hashlock=e.hashlock, refundlock=e.refundlock)
                    for address, amount, e in zip(destinations, amounts, entries)
                ]
                tx, selection, change_row = wallet_send.create_multi_send_transaction(
                    conn, seed, utxos, payments, height, block_time, fee_rate=fee_rate, fixed_fee=fixed_fee,
                )

            confirmed, save_secret = self._confirm_send(
                wallet, tx, selection, destinations, amounts, entries, height, block_time, plan)
            if not confirmed:
                if change_row:
                    tcb.remove_address(conn, change_row["address"])
                return

            ok, reason = node_controller.mempool.add_transaction(tx, utxo_set, height, current_block_time=block_time)
            if not ok:
                if change_row:
                    tcb.remove_address(conn, change_row["address"])
                QMessageBox.critical(self, "Transaction Rejected", str(reason))
                return

            node_controller.p2p_node.broadcast_transaction(tx)
            self._note_in_history(tx.txid())
            self.status_label.setText(f"Sent. Transaction ID: {tx.txid()}")
            if save_secret:
                self._save_secrets(wallet, tx, [e.secret_lock for e in entries], node_controller)
            self._reset_form()
            self._refresh_balance()

        except wallet_send.SendError as e:
            QMessageBox.warning(self, "Could Not Send", str(e))
        except Exception as e:
            QMessageBox.critical(self, "Send Failed", str(e))
        finally:
            conn.close()

    def _reset_form(self):
        """After a send: back to ONE empty recipient, and nothing of this payment (amount, lock, mode) is kept."""
        self._set_max_mode(False)
        for row in list(self.rows[1:]):
            self._remove_recipient(row)
        self.rows[0].reset()
