"""
Transaction history in the GUI (the data comes from the wallet's .tch, see wallet/history.py).

RecentTransactionsBox   Overview: "Recent transactions" -- the newest few, each with an icon, date, description
                        and amount (negative amounts red), like Bitcoin Core.
TransactionsWidget      The Transactions tab: every transaction, sortable, with filters (type, date, address /
                        label / comment / txid, minimum amount) and a right-click menu (copy txid, edit comment,
                        details). Double click opens the details.
TxDetailsDialog         One transaction in full: status, amounts, fee, block, comment, inputs and outputs.

Icons are painted with QPainter (like BlockIcon) so both themes (themes.py) are covered. The ring around the
arrow fills up with the confirmations 0..6 (a mined coin: up to COINBASE_MATURITY, "immature" until then).
"""

import time
from datetime import datetime, timedelta
from pathlib import Path

from PyQt5.QtCore import (
    Qt, QAbstractListModel, QAbstractTableModel, QModelIndex, QPointF, QRectF, QSize, QSortFilterProxyModel, QTimer,
)
from PyQt5.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PyQt5.QtWidgets import (
    QAbstractItemView, QApplication, QComboBox, QDialog, QDialogButtonBox, QGroupBox, QHBoxLayout, QHeaderView,
    QInputDialog, QLabel, QLineEdit, QListView, QMenu, QMessageBox, QPushButton, QSizePolicy, QStackedLayout,
    QStyle, QStyledItemDelegate, QTableView, QTextEdit, QVBoxLayout, QWidget,
)

from . import themes
from ..transaction.script import extract_address_from_script
from ..utils.constants import COINBASE_MATURITY, TENOS_PER_TEC
from ..utils import units
from ..wallet import history
from ..wallet.balances import wallet_scripts

CONFIRMED_AT = 6                   # the ring is complete at this many confirmations
RECENT_ROWS = 5                    # rows shown before the box has a real size (and the usual count)
MAX_RECENT_ROWS = 10               # the most rows a tall window shows
ROW_HEIGHT = 58                    # a row's normal height
MIN_ROW_HEIGHT = 44                # rows are squeezed this far before one is dropped
ICON_SIZE = 36

ROLE_ROW = Qt.UserRole             # the .tch row (dict)
ROLE_SORT = Qt.UserRole + 1        # what a column sorts by
ROLE_TIP = Qt.UserRole + 2


# --------------------------------------------------------------------------------------------- formatting
def fit_rows(available: int, max_rows: int = MAX_RECENT_ROWS, row_height: int = ROW_HEIGHT,
             min_height: int = MIN_ROW_HEIGHT):
    """
    How many recent-transaction rows fit in `available` pixels, and how tall each is: (rows, row_height).

    Whole rows of the normal height while there is room (at most `max_rows`); in a small window fewer rows,
    never less than two when two squeezed rows (>= `min_height` each) fit, so the list never needs a scroll
    bar and never shows half a row. `available` <= 0 means "not laid out yet": the usual RECENT_ROWS.
    """
    if available <= 0:
        return min(RECENT_ROWS, max_rows), row_height
    rows = min(max_rows, available // row_height)
    if rows >= 2:
        return rows, row_height
    rows = max(1, min(2, available // min_height))
    return rows, min(row_height, max(min_height, available // rows))


def format_amount(net: int, plus: bool = True) -> str:
    return units.format_amount(net, plus=plus)      # in the unit chosen in Settings > Display


def format_time(timestamp: int, with_seconds: bool = False) -> str:
    if not timestamp:
        return "\u2014"
    try:
        return datetime.fromtimestamp(int(timestamp)).strftime("%Y-%m-%d %H:%M:%S" if with_seconds else "%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return "\u2014"


def status_text(row: dict, tip: int) -> str:
    status = row.get("status")
    if status == history.STATUS_CONFLICTED:
        return "Conflicted: this transaction can no longer be confirmed"
    if status == history.STATUS_PENDING:
        return "Unconfirmed (waiting in the mempool)"
    conf = history.confirmations(row, tip)
    if history.is_immature(row, tip):
        return f"Immature: {conf} of {COINBASE_MATURITY + 1} confirmations (mined coins can be spent after that)"
    return f"{conf:,} confirmation{'s' if conf != 1 else ''}"


def amount_color(row: dict, tip: int) -> QColor:
    dark = themes.is_dark()
    if row.get("status") == history.STATUS_CONFLICTED or history.is_immature(row, tip):
        return QColor("#8a8f98")
    if int(row.get("net", 0)) < 0:
        return QColor("#ff6b6b" if dark else "#d92d20")
    return QColor("#e4e6ea" if dark else "#1f2328")


# --------------------------------------------------------------------------------------------- the icon
def paint_tx_icon(p: QPainter, rect: QRectF, row: dict, tip: int) -> None:
    """Arrow in a ring: receive = arrow pointing in (down-right), send = out (up-left), self = two arrows, mined = cube."""
    dark = themes.is_dark()
    fg = QColor("#e4e6ea" if dark else "#1f2328")
    dim = QColor("#4b4e55" if dark else "#d0d5dd")
    accent = QColor("#8b83f5" if dark else "#5b4bdb")
    kind = row.get("kind")
    status = row.get("status")
    conf = history.confirmations(row, tip)
    need = (COINBASE_MATURITY + 1) if kind == history.KIND_MINED else CONFIRMED_AT
    done = status == history.STATUS_CONFIRMED and conf >= need
    frac = 1.0 if done else (min(1.0, conf / need) if status == history.STATUS_CONFIRMED else 0.0)

    p.save()
    p.setRenderHint(QPainter.Antialiasing)
    side = min(rect.width(), rect.height()) - 4
    c = rect.center()
    r = side / 2.0
    ring = QRectF(c.x() - r, c.y() - r, side, side)
    if status == history.STATUS_CONFLICTED:
        fg = QColor("#8a8f98")
        dim = QColor("#8a8f98")

    pen = QPen(fg if done else dim)
    pen.setWidthF(2.0)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    p.drawEllipse(ring)
    if not done and frac > 0:
        arc = QPen(accent)
        arc.setWidthF(2.6)
        arc.setCapStyle(Qt.RoundCap)
        p.setPen(arc)
        p.drawArc(ring, 90 * 16, -int(frac * 360 * 16))

    glyph = QPen(fg)
    glyph.setWidthF(2.2)
    glyph.setCapStyle(Qt.RoundCap)
    glyph.setJoinStyle(Qt.RoundJoin)
    p.setPen(glyph)
    a = r * 0.42

    def arrow(tip_x, tip_y, tail_x, tail_y):
        """A line from the tail to the tip with a head at the tip."""
        path = QPainterPath()
        path.moveTo(tail_x, tail_y)
        path.lineTo(tip_x, tip_y)
        dx, dy = tip_x - tail_x, tip_y - tail_y
        length = max((dx * dx + dy * dy) ** 0.5, 1e-6)
        ux, uy = dx / length, dy / length
        head = a * 0.85
        for angle in (0.7, -0.7):
            import math
            cs, sn = math.cos(angle), math.sin(angle)
            hx = -(ux * cs - uy * sn) * head
            hy = -(ux * sn + uy * cs) * head
            path.moveTo(tip_x, tip_y)
            path.lineTo(tip_x + hx, tip_y + hy)
        p.drawPath(path)

    if kind == history.KIND_SEND:
        arrow(c.x() - a, c.y() - a, c.x() + a, c.y() + a)
    elif kind == history.KIND_RECEIVE:
        arrow(c.x() + a, c.y() + a, c.x() - a, c.y() - a)
    elif kind == history.KIND_SELF:
        arrow(c.x() + a, c.y() - a * 0.45, c.x() - a, c.y() - a * 0.45)
        arrow(c.x() - a, c.y() + a * 0.45, c.x() + a, c.y() + a * 0.45)
    else:                                                    # mined: a small cube
        k = a * 0.9
        top = QPolygonF([QPointF(c.x(), c.y() - k), QPointF(c.x() + k, c.y() - k / 2),
                         QPointF(c.x(), c.y()), QPointF(c.x() - k, c.y() - k / 2)])
        left = QPolygonF([QPointF(c.x() - k, c.y() - k / 2), QPointF(c.x(), c.y()),
                          QPointF(c.x(), c.y() + k), QPointF(c.x() - k, c.y() + k / 2)])
        right = QPolygonF([QPointF(c.x() + k, c.y() - k / 2), QPointF(c.x(), c.y()),
                           QPointF(c.x(), c.y() + k), QPointF(c.x() + k, c.y() + k / 2)])
        p.setBrush(Qt.NoBrush)
        for poly in (top, left, right):
            p.drawPolygon(poly)
    if status == history.STATUS_CONFLICTED:                  # struck through
        strike = QPen(QColor("#d92d20"))
        strike.setWidthF(2.2)
        p.setPen(strike)
        p.drawLine(QPointF(c.x() - r * 0.7, c.y() + r * 0.7), QPointF(c.x() + r * 0.7, c.y() - r * 0.7))
    p.restore()


# --------------------------------------------------------------------------------------------- data access
def load_rows(tch_path, limit=None):
    if not tch_path or not Path(tch_path).exists():
        return []
    conn = history.open_tch(tch_path)
    try:
        return history.list_transactions(conn, limit=limit)
    finally:
        conn.close()


def current_tip(main_window) -> int:
    controller = getattr(main_window, "node_controller", None)
    try:
        return int(controller.blockchain.get_height()) if controller else -1
    except Exception:
        return -1


def edit_comment(parent, tch_path, row: dict) -> bool:
    """Ask for a new comment and save it. True if it was changed."""
    text, ok = QInputDialog.getText(parent, "Edit comment", "Comment for this transaction:", QLineEdit.Normal,
                                    row.get("comment") or "")
    if not ok:
        return False
    conn = history.open_tch(tch_path)
    try:
        history.set_comment(conn, row["txid"], text)
    finally:
        conn.close()
    return True


# --------------------------------------------------------------------------------------------- the table model
COL_ICON, COL_DATE, COL_TYPE, COL_LABEL, COL_AMOUNT = range(5)
HEADERS = ["", "Date", "Type", "Label", "Amount"]


class TransactionsModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows = []
        self._tip = -1
        self._labels = {}

    def set_data(self, rows, tip, labels):
        self.beginResetModel()
        self._rows, self._tip, self._labels = list(rows), int(tip), dict(labels)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(HEADERS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return HEADERS[section]
        if orientation == Qt.Horizontal and role == Qt.TextAlignmentRole and section == COL_AMOUNT:
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None

    def row_at(self, index):
        return self._rows[index.row()] if index.isValid() and 0 <= index.row() < len(self._rows) else None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or not (0 <= index.row() < len(self._rows)):
            return None
        row, col = self._rows[index.row()], index.column()
        if role == ROLE_ROW:
            return row
        if role == ROLE_TIP:
            return self._tip
        if role == ROLE_SORT:
            if col == COL_ICON:
                return history.confirmations(row, self._tip)
            if col == COL_DATE:
                return history.row_time(row)
            if col == COL_AMOUNT:
                return int(row["net"])
            if col == COL_TYPE:
                return history.kind_title(row)
            return history.describe(row, self._labels).lower()
        if role == Qt.DisplayRole:
            if col == COL_DATE:
                return format_time(history.row_time(row))
            if col == COL_TYPE:
                return history.kind_title(row)
            if col == COL_LABEL:
                return history.describe(row, self._labels)
            if col == COL_AMOUNT:
                return format_amount(int(row["net"]), plus=True)
            return None
        if role == Qt.ToolTipRole:
            return status_text(row, self._tip) + f"\n{row['txid']}"
        if role == Qt.ForegroundRole and col == COL_AMOUNT:
            return amount_color(row, self._tip)
        if role == Qt.TextAlignmentRole and col == COL_AMOUNT:
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role == Qt.FontRole and col == COL_AMOUNT:
            font = QFont("Consolas")
            font.setStyleHint(QFont.Monospace)
            return font
        return None


class TxFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSortRole(ROLE_SORT)
        self.kinds = None            # None = all, else a set of kinds
        self.since = 0               # unix time (0 = no lower bound)
        self.until = 0               # unix time (0 = no upper bound)
        self.needle = ""
        self.min_amount = 0          # Teno, compared with |net|
        self.labels = {}

    def configure(self, kinds=None, since=0, until=0, needle="", min_amount=0):
        self.kinds, self.since, self.until = kinds, int(since), int(until)
        self.needle, self.min_amount = (needle or "").strip().lower(), int(min_amount)
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        model = self.sourceModel()
        row = model.row_at(model.index(source_row, 0, source_parent))
        if row is None:
            return False
        if self.kinds is not None and row["kind"] not in self.kinds:
            return False
        when = history.row_time(row)
        if self.since and when < self.since:
            return False
        if self.until and when >= self.until:
            return False
        if self.min_amount and abs(int(row["net"])) < self.min_amount:
            return False
        if self.needle:
            hay = " ".join([row["txid"], row.get("comment") or "", history.describe(row, self.labels),
                            row.get("from_addrs") or "", row.get("to_addrs") or "", row.get("wallet_addrs") or ""]
                           + [self.labels.get(a, "") for a in history.json_list(row.get("wallet_addrs"))]).lower()
            if self.needle not in hay:
                return False
        return True


class IconDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        if option.state & QStyle.State_Selected:
            painter.save()
            painter.fillRect(option.rect, QColor("#264f78" if themes.is_dark() else "#dbeafe"))
            painter.restore()
        row = index.data(ROLE_ROW)
        if row:
            paint_tx_icon(painter, QRectF(option.rect), row, index.data(ROLE_TIP))

    def sizeHint(self, option, index):
        return QSize(40, 34)


# --------------------------------------------------------------------------------------------- details
class TxDetailsDialog(QDialog):
    def __init__(self, main_window, row, labels, tip, parent=None):
        super().__init__(parent or main_window)
        self.setWindowTitle("Transaction details")
        self.resize(760, 560)
        layout = QVBoxLayout(self)
        view = QTextEdit()
        view.setReadOnly(True)
        view.setLineWrapMode(QTextEdit.NoWrap)
        view.setFont(QFont("Consolas", 9))
        view.setPlainText(self._text(main_window, row, labels, tip))
        layout.addWidget(view)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        copy = buttons.addButton("Copy txid", QDialogButtonBox.ActionRole)
        copy.clicked.connect(lambda: QApplication.clipboard().setText(row["txid"]))
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    @staticmethod
    def _chain_tx(main_window, txid):
        controller = getattr(main_window, "node_controller", None)
        if controller is None:
            return None, None
        try:
            found = controller.blockchain.find_transaction(txid)
            if found:
                return found[2], found[1]
            tx = controller.mempool.get_transaction(txid)
            return tx, None
        except Exception:
            return None, None

    def _text(self, main_window, row, labels, tip) -> str:
        lines = [
            f"Transaction ID : {row['txid']}",
            f"Status         : {status_text(row, tip)}",
            f"Date           : {format_time(history.row_time(row), True)}",
            f"Type           : {history.kind_title(row)}" + ("   (carries a TMSG message)" if row.get("is_tmsg") else ""),
            f"Amount         : {format_amount(int(row['net']))}"
            + ("   (what the wallet received minus what it spent; for a send this includes the fee)"
               if row["kind"] in (history.KIND_SEND, history.KIND_SELF) else ""),
            "Fee            : " + (units.format_amount(int(row['fee'])) if row.get("fee") is not None
                                   else "not known (some inputs belong to someone else)"),
        ]
        if row.get("height") is not None:
            lines.append(f"Block          : height {row['height']:,}   {row.get('block_hash') or ''}")
        if (row.get("comment") or "").strip():
            lines.append(f"Comment        : {row['comment']}")
        own = history.json_list(row.get("wallet_addrs"))
        if own:
            lines.append("To the wallet  : " + ", ".join(
                f"{a} ({labels[a]})" if labels.get(a) else a for a in own))
        sources = history.json_list(row.get("from_addrs"))
        if sources:
            lines.append("From           : " + ", ".join(sources))
        targets = history.json_list(row.get("to_addrs"))
        if targets:
            lines.append("To             : " + ", ".join(targets))

        tx, _height = self._chain_tx(main_window, row["txid"])
        if tx is not None:
            controller = main_window.node_controller
            scripts = wallet_scripts(main_window.current_wallet)
            lines += ["", f"Inputs ({len(tx.vin)})"]
            for i, txin in enumerate(tx.vin):
                if tx.is_coinbase():
                    lines.append(f"  {i}: coinbase")
                    continue
                address, value = "?", None
                try:
                    found = controller.blockchain.find_transaction(txin.prev_txid)
                    prev = found[2] if found else controller.mempool.get_transaction(txin.prev_txid)
                    if prev is not None:
                        out = prev.vout[txin.vout]
                        address = history.script_to_address(out.script_pubkey) or "(no address)"
                        value = int(out.value)
                except Exception:
                    pass
                amount = units.format_amount(value) if value is not None else "amount unknown"
                lines.append(f"  {i}: {address}   {amount}   <- {txin.prev_txid[:16]}...:{txin.vout}")
            lines += ["", f"Outputs ({len(tx.vout)})"]
            for n, out in enumerate(tx.vout):
                if out.is_op_return():
                    lines.append(f"  {n}: OP_RETURN (data, {len(out.script_pubkey)} bytes)")
                    continue
                address = history.script_to_address(out.script_pubkey) or "(no address)"
                mine = "   [wallet]" if bytes(out.script_pubkey) in scripts else ""
                cond = ""
                if getattr(out, "condition_flag", 0):
                    cond = f"   [conditional output 0x{int(out.condition_flag):02X}]"
                lines.append(f"  {n}: {address}   {units.format_amount(int(out.value))}{mine}{cond}")
        else:
            lines += ["", "(The transaction itself is not in this node's blockchain or mempool right now.)"]
        return "\n".join(lines)


# --------------------------------------------------------------------------------------------- Transactions tab
DATE_FILTERS = ["All", "Today", "This week", "This month", "Last month", "This year"]
KIND_FILTERS = [("All", None), ("Received", {history.KIND_RECEIVE}), ("Sent", {history.KIND_SEND}),
                ("To yourself", {history.KIND_SELF}), ("Mined", {history.KIND_MINED})]


def date_range(name: str):
    now = datetime.now()
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if name == "Today":
        return midnight.timestamp(), 0
    if name == "This week":
        return (midnight - timedelta(days=midnight.weekday())).timestamp(), 0
    if name == "This month":
        return midnight.replace(day=1).timestamp(), 0
    if name == "Last month":
        first = midnight.replace(day=1)
        previous = (first - timedelta(days=1)).replace(day=1)
        return previous.timestamp(), first.timestamp()
    if name == "This year":
        return midnight.replace(month=1, day=1).timestamp(), 0
    return 0, 0


class TransactionsWidget(QWidget):
    def __init__(self, main_window, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self._signature = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        self.kind_box = QComboBox()
        for title, _kinds in KIND_FILTERS:
            self.kind_box.addItem(title)
        self.date_box = QComboBox()
        self.date_box.addItems(DATE_FILTERS)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Address, label, comment or transaction ID")
        self.search.setClearButtonEnabled(True)
        self.minimum = QLineEdit()
        self.minimum.setPlaceholderText(f"Min amount ({units.unit_label()})")
        self.minimum.setMaximumWidth(150)
        for widget in (self.kind_box, self.date_box):
            bar.addWidget(widget)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.minimum)
        layout.addLayout(bar)

        self.model = TransactionsModel(self)
        self.proxy = TxFilterProxy(self)
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setItemDelegateForColumn(COL_ICON, IconDelegate(self.table))
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(36)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(COL_ICON, QHeaderView.Fixed)
        header.setSectionResizeMode(COL_DATE, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(COL_TYPE, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(COL_LABEL, QHeaderView.Stretch)
        header.setSectionResizeMode(COL_AMOUNT, QHeaderView.ResizeToContents)
        self.table.setColumnWidth(COL_ICON, 44)
        self.table.sortByColumn(COL_DATE, Qt.DescendingOrder)
        layout.addWidget(self.table, 1)

        self.empty = QLabel("")
        self.empty.setObjectName("infoHint")
        layout.addWidget(self.empty)

        self.kind_box.currentIndexChanged.connect(self._filters_changed)
        self.date_box.currentIndexChanged.connect(self._filters_changed)
        self.search.textChanged.connect(self._filters_changed)
        self.minimum.textChanged.connect(self._filters_changed)
        self.table.customContextMenuRequested.connect(self._menu)
        self.table.doubleClicked.connect(lambda _index: self.show_details())

    # ------------------------------------------------------------ data
    def refresh(self, force: bool = False):
        self.minimum.setPlaceholderText(f"Min amount ({units.unit_label()})")
        window = self.main_window
        worker = getattr(window, "history", None)
        path = worker.tch_path if worker is not None else None
        tip = current_tip(window)
        signature = (path, getattr(worker, "version", 0), tip)
        if signature == self._signature and not force:
            return
        self._signature = signature
        rows = load_rows(path)
        labels = history.address_labels(window.current_wallet["_tcb_path"]) if window.current_wallet else {}
        self.proxy.labels = labels
        self.model.set_data(rows, tip, labels)
        self._filters_changed()
        if not window.current_wallet:
            self.empty.setText("No wallet is open. Open or create one with File \u2192 Wallet.")
        elif not rows:
            self.empty.setText("No transactions yet.")
        else:
            self.empty.setText("")

    def _filters_changed(self):
        _title, kinds = KIND_FILTERS[self.kind_box.currentIndex()]
        since, until = date_range(self.date_box.currentText())
        try:
            minimum = units.parse_number(self.minimum.text(), allow_zero=True) if self.minimum.text().strip() else 0
        except ValueError:
            minimum = 0
        self.proxy.configure(kinds, since, until, self.search.text(), max(0, minimum))

    # ------------------------------------------------------------ actions
    def _selected(self):
        index = self.table.currentIndex()
        if not index.isValid():
            return None
        return self.model.row_at(self.proxy.mapToSource(index))

    def show_details(self):
        row = self._selected()
        if row is not None:
            TxDetailsDialog(self.main_window, row, self.proxy.labels, current_tip(self.main_window), self).exec_()

    def edit_comment(self):
        row = self._selected()
        worker = getattr(self.main_window, "history", None)
        if row is not None and worker is not None and worker.tch_path and edit_comment(self, worker.tch_path, row):
            self.main_window.refresh_history_views(force=True)

    def _menu(self, pos):
        if self._selected() is None:
            return
        menu = QMenu(self)
        copy = menu.addAction("Copy transaction ID")
        comment = menu.addAction("Edit comment")
        details = menu.addAction("Show transaction details")
        chosen = menu.exec_(self.table.viewport().mapToGlobal(pos))
        if chosen is copy:
            QApplication.clipboard().setText(self._selected()["txid"])
        elif chosen is comment:
            self.edit_comment()
        elif chosen is details:
            self.show_details()


# --------------------------------------------------------------------------------------------- Overview box
class RecentModel(QAbstractListModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows = []
        self._tip = -1
        self._labels = {}

    def set_data(self, rows, tip, labels):
        self.beginResetModel()
        self._rows, self._tip, self._labels = list(rows), int(tip), dict(labels)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._rows)

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or not (0 <= index.row() < len(self._rows)):
            return None
        row = self._rows[index.row()]
        if role == ROLE_ROW:
            return row
        if role == ROLE_TIP:
            return self._tip
        if role == Qt.UserRole + 3:
            return history.describe(row, self._labels)
        if role == Qt.ToolTipRole:
            return status_text(row, self._tip) + f"\n{row['txid']}"
        return None


class RecentDelegate(QStyledItemDelegate):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.row_height = ROW_HEIGHT        # the box makes rows shorter in a small window (see fit_rows)

    def paint(self, painter, option, index):
        row = index.data(ROLE_ROW)
        if not row:
            return
        tip = index.data(ROLE_TIP)
        dark = themes.is_dark()
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        rect = option.rect
        if option.state & QStyle.State_Selected:
            painter.fillRect(rect, QColor("#264f78" if dark else "#dbeafe"))
        sep = QColor("#2f3136" if dark else "#e5e7eb")
        painter.setPen(sep)
        painter.drawLine(rect.left() + 6, rect.bottom(), rect.right() - 6, rect.bottom())

        paint_tx_icon(painter, QRectF(rect.left() + 8, rect.top() + (rect.height() - ICON_SIZE) / 2.0,
                                      ICON_SIZE, ICON_SIZE), row, tip)

        text_color = QColor("#e4e6ea" if dark else "#1f2328")
        muted = QColor("#9aa0aa" if dark else "#6b7280")
        left = rect.left() + ICON_SIZE + 24
        amount = format_amount(int(row["net"]))
        base = painter.font()

        mono = QFont("Consolas")
        mono.setStyleHint(QFont.Monospace)
        mono.setPointSizeF(max(base.pointSizeF(), 9.0) + 1.0)
        painter.setFont(mono)
        painter.setPen(amount_color(row, tip))
        pad = max(2, min(6, (rect.height() - 38) // 3))     # less air above / below the text in a squeezed row
        amount_rect = rect.adjusted(0, pad, -14, -rect.height() // 2)
        painter.drawText(amount_rect, Qt.AlignRight | Qt.AlignVCenter, amount)
        amount_width = painter.fontMetrics().horizontalAdvance(amount)

        when = format_time(history.row_time(row))
        small = QFont(base)
        small.setPointSizeF(max(base.pointSizeF(), 9.0))
        painter.setFont(small)
        painter.setPen(text_color)
        painter.drawText(rect.adjusted(left - rect.left(), pad, -amount_width - 30, -rect.height() // 2),
                         Qt.AlignLeft | Qt.AlignVCenter, when)

        desc = index.data(Qt.UserRole + 3) or ""
        note = ""
        if row["status"] == history.STATUS_PENDING:
            note = "  (unconfirmed)"
        elif row["status"] == history.STATUS_CONFLICTED:
            note = "  (conflicted)"
        elif history.is_immature(row, tip):
            note = "  (immature)"
        painter.setPen(muted if note else text_color)
        metrics = painter.fontMetrics()
        space = rect.width() - (left - rect.left()) - 14
        painter.drawText(rect.adjusted(left - rect.left(), rect.height() // 2 - 2, -14, -pad),
                         Qt.AlignLeft | Qt.AlignVCenter, metrics.elidedText(desc + note, Qt.ElideRight, space))
        painter.restore()

    def sizeHint(self, option, index):
        return QSize(option.rect.width(), self.row_height)


class RecentTransactionsBox(QGroupBox):
    """
    The Overview's "Recent transactions": the newest few. It takes whatever height the Overview gives it and
    shows as many whole rows as fit (fit_rows) -- two in a small window, more in a tall one -- squeezing the
    rows a little before dropping one, so it never needs a scroll bar and never overlaps the box above it.
    """

    def __init__(self, main_window, parent=None):
        super().__init__("Recent transactions", parent)
        self.setObjectName("recentBox")
        self.main_window = main_window
        self._signature = None
        self._shown_rows, self._row_height = fit_rows(0)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 18, 10, 10)

        self.model = RecentModel(self)
        self.delegate = RecentDelegate(self)
        self.list = QListView()
        self.list.setObjectName("recentList")
        self.list.setModel(self.model)
        self.list.setItemDelegate(self.delegate)
        self.list.setSelectionMode(QAbstractItemView.SingleSelection)
        self.list.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.list.setUniformItemSizes(False)            # the row height changes with the window
        self.list.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setFrameShape(QListView.NoFrame)
        self.list.setMinimumHeight(0)
        self.list.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Ignored)    # its own size hint must not push
        self.list.doubleClicked.connect(self._open)

        self.message = QLabel("")
        self.message.setObjectName("infoHint")
        self.message.setAlignment(Qt.AlignCenter)
        self.message.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Ignored)

        self.stack = QStackedLayout()
        self.stack.addWidget(self.list)
        self.stack.addWidget(self.message)
        self.holder = QWidget()
        self.holder.setLayout(self.stack)
        self.holder.setMinimumHeight(MIN_ROW_HEIGHT)     # room for at least one row; it takes all the rest
        self.holder.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        outer.addWidget(self.holder, 1)

    # ---- how many rows fit
    def _available_height(self) -> int:
        """The room for the rows, or 0 while the box is not on screen (then the usual RECENT_ROWS)."""
        return self.holder.height() if self.holder.isVisible() else 0

    def _fit(self):
        """Re-count the rows that fit; reload (fewer / more rows) or just re-measure (squeezed rows)."""
        count, height = fit_rows(self._available_height())
        if count == self._shown_rows and height == self._row_height:
            return
        recount = count != self._shown_rows
        self._shown_rows, self._row_height = count, height
        self.delegate.row_height = height
        if recount:
            self.refresh(force=True)
        else:
            self.list.doItemsLayout()
            self.list.viewport().update()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._fit()

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, self._fit)                 # once the layout has given the box its real size

    def refresh(self, force: bool = False):
        window = self.main_window
        worker = getattr(window, "history", None)
        path = worker.tch_path if worker is not None else None
        tip = current_tip(window)
        wanted = self._shown_rows
        signature = (path, getattr(worker, "version", 0), tip, wanted)
        if signature == self._signature and not force:
            return
        self._signature = signature
        rows = [r for r in load_rows(path, limit=wanted + 5) if r["status"] != history.STATUS_CONFLICTED][:wanted]
        labels = history.address_labels(window.current_wallet["_tcb_path"]) if window.current_wallet else {}
        self.model.set_data(rows, tip, labels)
        if not window.current_wallet:
            self.message.setText("No wallet is open.")
        elif not rows:
            self.message.setText("No transactions yet.")
        self.stack.setCurrentIndex(0 if rows else 1)

    def _open(self, index):
        row = self.model.data(index, ROLE_ROW)
        if row:
            TxDetailsDialog(self.main_window, row, self.model._labels, self.model._tip, self).exec_()
