"""
Building blocks of the Overview tab.

SyncCard      Percent synchronized (eased, never jumps), status, logo, the latest blocks
              and a Manage link that opens the Information tab.
BlockList     The latest blocks. A new block slides in from the top while the others slide
              down (and the oldest slides out), like a feed.
BlockIcon     A round badge with a shaded 3D cube and the line to the neighbouring blocks.

All colours come from the theme (themes.py). Fonts are set through the stylesheet because
the application stylesheet overrides QWidget.setFont().
"""

import time

try:
    from PyQt5.QtWidgets import (
        QFrame, QWidget, QLabel, QPushButton, QVBoxLayout, QHBoxLayout,
        QGraphicsOpacityEffect, QSizePolicy,
    )
    from PyQt5.QtCore import (
        Qt, QPoint, QPointF, QTimer, QPropertyAnimation, QEasingCurve,
        pyqtProperty, pyqtSignal,
    )
    from PyQt5.QtGui import (
        QColor, QPainter, QPen, QPolygonF, QPixmap, QFont,
        QLinearGradient, QRadialGradient,
    )
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from .resources import get_app_icon

RECENT_BLOCKS = 3
ROW_H = 76               # height of one block row (px)
SLIDE_MS = 460           # slide-down duration
FADE_MS = 380
LOGO_SIZE = 56
STATE_SYNCING = "syncing"
STATE_RUNNING = "running"


# ----------------------------------------------------------------------------- helpers
def time_ago(timestamp, now=None) -> str:
    """'a minute ago', '3 hours ago', '5 months ago' ..."""
    if not timestamp:
        return "\u2014"
    delta = max(0, int((now if now is not None else time.time()) - timestamp))
    if delta < 45:
        return "just now"
    if delta < 90:
        return "a minute ago"
    minutes = round(delta / 60)
    if minutes < 45:
        return f"{minutes} minutes ago"
    if minutes < 90:
        return "an hour ago"
    hours = round(delta / 3600)
    if hours < 22:
        return f"{hours} hours ago"
    if hours < 36:
        return "a day ago"
    days = round(delta / 86400)
    if days < 26:
        return f"{days} days ago"
    if days < 45:
        return "a month ago"
    months = round(days / 30.44)
    if months < 11:
        return f"{months} months ago"
    if months < 18:
        return "a year ago"
    return f"{round(days / 365.25)} years ago"


def format_percent(value: float) -> str:
    return "100%" if value >= 99.995 else f"{value:.2f}%"


def _fallback_logo(size: int) -> "QPixmap":
    """Dark rounded square with a white T, used only when the .ico cannot be loaded."""
    pix = QPixmap(size, size)
    pix.fill(Qt.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.Antialiasing)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor("#111827"))
    p.drawRoundedRect(0, 0, size, size, size * 0.22, size * 0.22)
    p.setPen(QColor("#ffffff"))
    p.setFont(QFont("Segoe UI", int(size * 0.42), QFont.Bold))
    p.drawText(pix.rect(), Qt.AlignCenter, "T")
    p.end()
    return pix


# ----------------------------------------------------------------------------- block icon
class BlockIcon(QWidget):
    """A round badge with a shaded isometric cube, plus the line to the neighbouring blocks."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._circle = QColor("#eef2ff")
        self._cube = QColor("#5b4bdb")
        self._line = QColor("#d0d5dd")
        self.line_top = False
        self.line_bottom = False
        self.latest = False
        self.setFixedWidth(54)

    # colours: set by the stylesheet (qproperty-...) so both themes are covered
    def _get_circle(self):
        return self._circle

    def _set_circle(self, color):
        self._circle = QColor(color)
        self.update()

    def _get_cube(self):
        return self._cube

    def _set_cube(self, color):
        self._cube = QColor(color)
        self.update()

    def _get_line(self):
        return self._line

    def _set_line(self, color):
        self._line = QColor(color)
        self.update()

    circleColor = pyqtProperty(QColor, _get_circle, _set_circle)
    cubeColor = pyqtProperty(QColor, _get_cube, _set_cube)
    lineColor = pyqtProperty(QColor, _get_line, _set_line)

    def set_slot(self, top: bool, bottom: bool, latest: bool):
        if (top, bottom, latest) != (self.line_top, self.line_bottom, self.latest):
            self.line_top, self.line_bottom, self.latest = top, bottom, latest
            self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy, radius = w / 2.0, h / 2.0, 25.0

        # the chain: a line that runs from badge to badge
        line_pen = QPen(self._line)
        line_pen.setWidthF(2.0)
        line_pen.setCapStyle(Qt.FlatCap)
        p.setPen(line_pen)
        if self.line_top:
            p.drawLine(QPointF(cx, 0), QPointF(cx, cy - radius))
        if self.line_bottom:
            p.drawLine(QPointF(cx, cy + radius), QPointF(cx, h))

        # badge: soft radial fill and a ring (stronger on the newest block)
        fill = QRadialGradient(QPointF(cx, cy - radius * 0.4), radius * 1.5)
        fill.setColorAt(0.0, self._circle.lighter(118))
        fill.setColorAt(1.0, self._circle)
        ring = QColor(self._cube)
        ring.setAlpha(190 if self.latest else 80)
        ring_pen = QPen(ring)
        ring_pen.setWidthF(2.0 if self.latest else 1.2)
        p.setPen(ring_pen)
        p.setBrush(fill)
        p.drawEllipse(QPointF(cx, cy), radius, radius)

        # cube: three shaded faces with a light edge
        s = 15.0
        k = 0.866 * s

        def poly(*pts):
            return QPolygonF([QPointF(cx + x, cy + y) for x, y in pts])

        def shade(x0, y0, x1, y1, c0, c1):
            g = QLinearGradient(QPointF(cx + x0, cy + y0), QPointF(cx + x1, cy + y1))
            g.setColorAt(0.0, c0)
            g.setColorAt(1.0, c1)
            return g

        edge = QPen(QColor(255, 255, 255, 105))
        edge.setWidthF(0.9)
        edge.setJoinStyle(Qt.RoundJoin)
        p.setPen(edge)

        top = poly((0, -s), (k, -s / 2), (0, 0), (-k, -s / 2))
        left = poly((-k, -s / 2), (0, 0), (0, s), (-k, s / 2))
        right = poly((0, 0), (k, -s / 2), (k, s / 2), (0, s))
        p.setBrush(shade(0, -s, 0, 0, self._cube.lighter(185), self._cube.lighter(140)))
        p.drawPolygon(top)
        p.setBrush(shade(-k, -s / 2, 0, s, self._cube.lighter(112), self._cube.darker(112)))
        p.drawPolygon(left)
        p.setBrush(shade(k, -s / 2, 0, s, self._cube.darker(108), self._cube.darker(165)))
        p.drawPolygon(right)
        p.end()


# ----------------------------------------------------------------------------- block rows
class BlockRow(QWidget):
    """One block: badge, 'Block N', 'x transactions', and how long ago it was found."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.key = None
        self.timestamp = 0
        self.pos_anim = None
        self.fade_anim = None

        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)

        self.icon = BlockIcon()
        row.addWidget(self.icon)

        text = QVBoxLayout()
        text.setSpacing(2)
        text.addStretch(1)
        self.title_label = QLabel("Block \u2014")
        self.title_label.setObjectName("blockTitle")
        self.sub_label = QLabel("")
        self.sub_label.setObjectName("blockSub")
        text.addWidget(self.title_label)
        text.addWidget(self.sub_label)
        text.addStretch(1)
        row.addLayout(text, 1)

        self.time_label = QLabel("")
        self.time_label.setObjectName("blockTime")
        self.time_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        row.addWidget(self.time_label)

    def set_block(self, block):
        height, key, tx_count, timestamp = block
        self.key = key
        self.timestamp = timestamp
        self.title_label.setText(f"Block {height:,}")
        self.sub_label.setText(f"{tx_count:,} transaction" + ("" if tx_count == 1 else "s"))
        self.refresh_time()

    def refresh_time(self):
        self.time_label.setText(time_ago(self.timestamp))


class BlockList(QWidget):
    """
    The latest blocks, newest first. When blocks arrive, the new ones slide in from the top
    while the existing ones slide down by the same distance and the oldest slides out of
    view (fading), so the whole feed moves as one piece. Rows are plain child widgets that
    are moved with QPropertyAnimation, so they keep the theme and need no extra scene.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(ROW_H * RECENT_BLOCKS)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self._rows = []          # rows in view, newest first
        self._leaving = set()    # rows sliding out; they delete themselves

    # ------------------------------------------------------------------ public
    def set_blocks(self, blocks):
        """blocks: [(height, hash, tx_count, timestamp), ...] newest first."""
        blocks = list(blocks)[:RECENT_BLOCKS]
        if not self._rows:
            self._fill(blocks)
            return
        old = {row.key: row for row in self._rows}
        new_count = sum(1 for b in blocks if b[1] not in old)
        if new_count == 0 and [b[1] for b in blocks] == [r.key for r in self._rows]:
            return  # nothing changed
        if new_count >= RECENT_BLOCKS:
            self._fill(blocks)  # a whole page of new blocks (fast sync): no point in sliding
            return

        keep, rows = set(), []
        for slot, block in enumerate(blocks):
            row = old.get(block[1])
            if row is None:
                row = self._make_row(block)
                row.move(0, (slot - new_count) * ROW_H)   # waiting above the view
                self._fade(row, 0.0, 1.0)
            else:
                keep.add(block[1])
            self._slide(row, slot * ROW_H)
            rows.append(row)

        for index, row in enumerate(self._rows):
            if row.key not in keep:
                self._rows_leave(row, (index + new_count) * ROW_H)

        self._rows = rows
        self._apply_slots()

    def refresh_times(self):
        for row in self._rows:
            row.refresh_time()

    # ------------------------------------------------------------------ internals
    def _make_row(self, block) -> BlockRow:
        row = BlockRow(self)
        row.set_block(block)
        row.resize(max(self.width(), 1), ROW_H)
        row.show()
        return row

    def _fill(self, blocks):
        for row in list(self._rows) + list(self._leaving):
            self._discard(row)
        self._rows = []
        for slot, block in enumerate(blocks):
            row = self._make_row(block)
            row.move(0, slot * ROW_H)
            self._rows.append(row)
        self._apply_slots()

    def _apply_slots(self):
        count = len(self._rows)
        for index, row in enumerate(self._rows):
            row.icon.set_slot(top=index > 0, bottom=index < count - 1, latest=index == 0)

    def _slide(self, row, y):
        if row.pos_anim is not None:
            row.pos_anim.stop()
            row.pos_anim = None
        target = QPoint(0, y)
        if row.pos() == target:
            return
        anim = QPropertyAnimation(row, b"pos", row)
        anim.setDuration(SLIDE_MS)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        anim.setStartValue(row.pos())
        anim.setEndValue(target)
        row.pos_anim = anim
        anim.start()

    def _fade(self, row, start, end, on_done=None):
        effect_now = row.graphicsEffect()
        if start is None:
            start = effect_now.opacity() if effect_now is not None else 1.0
        if row.fade_anim is not None:
            row.fade_anim.stop()
            row.fade_anim = None
        effect = QGraphicsOpacityEffect(row)
        effect.setOpacity(start)
        row.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity", row)
        anim.setDuration(FADE_MS)
        anim.setStartValue(start)
        anim.setEndValue(end)
        anim.setEasingCurve(QEasingCurve.OutCubic)

        def finished(a=anim):
            if row.fade_anim is not a:
                return
            row.fade_anim = None
            if end >= 1.0:
                row.setGraphicsEffect(None)
            if on_done is not None:
                on_done()

        anim.finished.connect(finished)
        row.fade_anim = anim
        anim.start()

    def _rows_leave(self, row, y):
        """The row keeps sliding down (clipped by this widget) while it fades out, then it is deleted."""
        self._leaving.add(row)
        self._slide(row, y)
        self._fade(row, None, 0.0, on_done=lambda: self._discard(row))

    def _discard(self, row):
        self._leaving.discard(row)
        if row.pos_anim is not None:
            row.pos_anim.stop()
        if row.fade_anim is not None:
            row.fade_anim.stop()
        row.fade_anim = None
        row.hide()
        row.deleteLater()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        for row in list(self._rows) + list(self._leaving):
            row.resize(self.width(), ROW_H)


# ----------------------------------------------------------------------------- sync card
class SyncCard(QFrame):
    """Percent synchronized, status, the latest blocks and a Manage link."""

    manage_clicked = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("syncCard")
        self._shown = None      # what the label currently shows (eased towards _target)
        self._target = None
        self._state = None

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 22, 24, 16)
        root.setSpacing(10)

        top = QHBoxLayout()
        left = QVBoxLayout()
        left.setSpacing(0)
        self.percent_label = QLabel("0%")
        self.percent_label.setObjectName("syncPercent")
        self.caption_label = QLabel("Synchronized")
        self.caption_label.setObjectName("syncCaption")
        self.status_label = QLabel("")
        self.status_label.setObjectName("syncCaption")
        self.status_label.setTextFormat(Qt.RichText)
        left.addWidget(self.percent_label)
        left.addWidget(self.caption_label)
        left.addSpacing(6)
        left.addWidget(self.status_label)
        top.addLayout(left, 1)

        self.logo_label = QLabel()
        self.logo_label.setFixedSize(LOGO_SIZE, LOGO_SIZE)
        self.logo_label.setPixmap(self._logo_pixmap())
        top.addWidget(self.logo_label, 0, Qt.AlignTop)
        root.addLayout(top)
        root.addSpacing(8)

        self.block_list = BlockList()
        root.addWidget(self.block_list)

        self.manage_btn = QPushButton("Manage")
        self.manage_btn.setObjectName("manageBtn")
        self.manage_btn.setCursor(Qt.PointingHandCursor)
        self.manage_btn.setFlat(True)
        self.manage_btn.setToolTip("Open the Information tab")
        self.manage_btn.clicked.connect(self.manage_clicked)
        root.addWidget(self.manage_btn, 0, Qt.AlignLeft)
        root.addStretch(1)

        # ~60 fps easing of the percent; runs only while the number is moving
        self._ease = QTimer(self)
        self._ease.setInterval(16)
        self._ease.timeout.connect(self._ease_step)

        self.set_state(STATE_SYNCING)

    @staticmethod
    def _logo_pixmap():
        icon = get_app_icon()
        if icon is not None:
            pix = icon.pixmap(LOGO_SIZE, LOGO_SIZE)
            if not pix.isNull():
                return pix
        return _fallback_logo(LOGO_SIZE)

    # ----------------------------------------------------------- progress / status
    def set_progress(self, percent: float):
        """Set the real value (0..100). The label glides towards it instead of jumping."""
        self._target = max(0.0, min(100.0, float(percent)))
        if self._shown is None:  # first value: show it right away
            self._shown = self._target
            self.percent_label.setText(format_percent(self._shown))
            return
        if self._shown != self._target and not self._ease.isActive():
            self._ease.start()

    def _ease_step(self):
        diff = self._target - self._shown
        if abs(diff) < 0.004:
            self._shown = self._target
            self._ease.stop()
        else:
            self._shown += diff * 0.16
        self.percent_label.setText(format_percent(self._shown))

    def set_state(self, state: str):
        if state == self._state:
            return
        self._state = state
        if state == STATE_SYNCING:
            self.status_label.setText('<span style="color:#e0a030;">\u25cf</span>&nbsp; Synchronizing')
        else:
            self.status_label.setText('<span style="color:#2fb36d;">\u25cf</span>&nbsp; Running')

    # ----------------------------------------------------------- latest blocks
    def set_blocks(self, blocks):
        """blocks: [(height, hash, tx_count, timestamp), ...] newest first."""
        self.block_list.set_blocks(blocks)

    def refresh_times(self):
        self.block_list.refresh_times()
