"""
Start-up window: shown while the node starts, and tells what it is doing RIGHT NOW.

Like Bitcoin Core's, the line at the bottom is not a fixed text: every start-up step (loading the block
index, the chainstate, the blocks, the mempool, the P2P addresses, the banlist...) reports itself through
report(), see tencoin/utils/startup.py. Long steps add a percentage ("Loading blocks... 42%").

The window is drawn by hand (no images): a dark circle cut by the window's left edge with the T of the logo
on it, the name, the version and the copyright on the right, and the current step at the bottom.

Closing the window while the node is starting abandons the start-up (report() raises StartupAborted at the
next step, which is at most a fraction of a second away).
"""

from .. import release
from ..utils.startup import StartupAborted

try:
    from PyQt5.QtWidgets import QWidget, QApplication
    from PyQt5.QtCore import Qt, QPointF, QRectF
    from PyQt5.QtGui import (
        QPainter, QColor, QFont, QFontMetrics, QPainterPath, QLinearGradient, QRadialGradient, QBrush, QPen,
    )
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

# The window is exactly the size of Bitcoin Core's splash screen (480 x 320, see its splashscreen.cpp).
WIDTH, HEIGHT = 480, 320
# Everything below is laid out on a 740 x 490 design canvas that paintEvent scales down to the window.
DESIGN_WIDTH, DESIGN_HEIGHT = 740, 490
CIRCLE = (118.0, 142.0, 265.0)               # centre x, centre y, radius (the circle is cut by the left edge)
# The T of the logo, clockwise from the top-left corner of its bar.
T_SHAPE = [(27.5, 73.0), (277.5, 43.5), (263.5, 98.5), (169.5, 108.5),
           (123.5, 303.0), (59.0, 326.5), (107.5, 117.0), (14.5, 126.5)]
T_ROUNDING = 3.0

BACKGROUND = "#fafafa"
INK = "#0f1114"
MUTED = "#4b5563"
STATUS = "#1f2937"
FONT_FAMILIES = ["Segoe UI", "Helvetica Neue", "Noto Sans", "DejaVu Sans", "Arial", "sans-serif"]


def status_text(message: str, percent=None) -> str:
    """The line shown at the bottom: the step, and its percentage when it has one."""
    if percent is None:
        return message
    return f"{message} {int(percent)}%"


def copyright_line() -> str:
    return f"\u00a9 {release.COPYRIGHT_YEARS} {release.COPYRIGHT_HOLDER}"


if QT_AVAILABLE:

    def _rounded_polygon(points, radius: float) -> QPainterPath:
        """A closed polygon whose corners are rounded a little."""
        path = QPainterPath()
        n = len(points)
        for i, (x, y) in enumerate(points):
            px, py = points[i - 1]
            nx, ny = points[(i + 1) % n]
            dp = ((px - x) ** 2 + (py - y) ** 2) ** 0.5
            dn = ((nx - x) ** 2 + (ny - y) ** 2) ** 0.5
            before = QPointF(x + (px - x) / dp * radius, y + (py - y) / dp * radius)
            after = QPointF(x + (nx - x) / dn * radius, y + (ny - y) / dn * radius)
            if i == 0:
                path.moveTo(before)
            else:
                path.lineTo(before)
            path.quadTo(QPointF(x, y), after)
        path.closeSubpath()
        return path

    def _font(pixel_size: int, bold: bool = False) -> QFont:
        font = QFont()
        if hasattr(font, "setFamilies"):
            font.setFamilies(FONT_FAMILIES)
        else:
            font.setFamily(FONT_FAMILIES[0])
        font.setPixelSize(pixel_size)
        if bold:
            font.setWeight(QFont.Medium)
        return font

    class StartupWindow(QWidget):
        def __init__(self):
            super().__init__(None, Qt.Window | Qt.WindowTitleHint | Qt.WindowSystemMenuHint
                             | Qt.WindowMinimizeButtonHint | Qt.WindowCloseButtonHint)
            self.setWindowTitle(release.PRODUCT_NAME)
            self.setFixedSize(WIDTH, HEIGHT)
            try:
                from .resources import get_app_icon
                icon = get_app_icon()
                if icon:
                    self.setWindowIcon(icon)
            except Exception:
                pass
            self._message = "Loading..."
            self._percent = None
            self._finished = False
            self._abort_requested = False

        # ----------------------------------------------------------------- showing
        def show_centered(self):
            """Show the window in the middle of the screen and paint it at once."""
            try:
                screen = QApplication.primaryScreen()
                if screen is not None:
                    geometry = screen.availableGeometry()
                    self.move(geometry.center() - self.rect().center())
            except Exception:
                pass
            self.show()
            QApplication.processEvents()

        def report(self, message: str, percent=None) -> None:
            """What the node is doing now (the start-up progress callback). Raises StartupAborted if the
            user closed the window."""
            if self._finished:
                return
            self._message = message
            self._percent = percent
            try:
                self.repaint()
                QApplication.processEvents()
            except Exception:
                pass
            if self._abort_requested:
                raise StartupAborted()

        def finish(self) -> None:
            """Start-up is over (or abandoned): remove the window."""
            self._finished = True
            self.close()
            self.deleteLater()

        # ----------------------------------------------------------------- closing
        def closeEvent(self, event):
            if self._finished:
                event.accept()
                return
            self._abort_requested = True
            self._message = "Shutting down..."
            self._percent = None
            self.update()
            event.ignore()

        # ----------------------------------------------------------------- painting
        def paintEvent(self, _event):
            p = QPainter(self)
            p.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing | QPainter.SmoothPixmapTransform)
            scale = self.width() / DESIGN_WIDTH
            p.scale(scale, scale)
            p.fillRect(QRectF(0, 0, DESIGN_WIDTH, self.height() / scale + 1), QColor(BACKGROUND))
            self._paint_circle(p)
            self._paint_t(p)
            self._paint_texts(p)
            p.end()

        def _paint_circle(self, p: QPainter):
            cx, cy, r = CIRCLE
            # a soft shadow on the side that faces the text
            shadow = QRadialGradient(QPointF(cx + 8, cy + 10), r + 26)
            shadow.setColorAt(0.0, QColor(0, 0, 0, 0))
            shadow.setColorAt(r / (r + 26) - 0.02, QColor(0, 0, 0, 40))
            shadow.setColorAt(1.0, QColor(0, 0, 0, 0))
            p.setPen(Qt.NoPen)
            p.setBrush(QBrush(shadow))
            p.drawEllipse(QPointF(cx + 8, cy + 10), r + 26, r + 26)
            fill = QLinearGradient(QPointF(0, 0), QPointF(cx + r, cy + r))
            fill.setColorAt(0.0, QColor("#16181d"))
            fill.setColorAt(1.0, QColor("#0d0e11"))
            p.setBrush(QBrush(fill))
            p.drawEllipse(QPointF(cx, cy), r, r)

        def _paint_t(self, p: QPainter):
            p.setPen(Qt.NoPen)
            p.setBrush(QColor("#ffffff"))
            p.drawPath(_rounded_polygon(T_SHAPE, T_ROUNDING))

        def _fit(self, text: str, pixel_size: int, max_width: float, bold: bool = False) -> QFont:
            """The font, made smaller if the text would not fit in max_width."""
            font = _font(pixel_size, bold)
            while pixel_size > 10 and QFontMetrics(font).horizontalAdvance(text) > max_width:
                pixel_size -= 1
                font = _font(pixel_size, bold)
            return font

        def _paint_texts(self, p: QPainter):
            left, right_margin = 401.0, 22.0
            room = DESIGN_WIDTH - left - right_margin

            title = release.PRODUCT_NAME
            p.setFont(self._fit(title, 46, room, bold=True))
            p.setPen(QColor(INK))
            p.drawText(QPointF(left, 83.0), title)

            version = f"Version {release.VERSION}"
            p.setFont(self._fit(version, 24, room))
            p.setPen(QColor(MUTED))
            p.drawText(QPointF(left, 119.0), version)

            line = copyright_line()
            p.setFont(self._fit(line, 17, room))
            p.drawText(QPointF(left, 158.0), line)

            text = status_text(self._message, self._percent)
            p.setFont(self._fit(text, 17, DESIGN_WIDTH - 40))
            p.setPen(QColor(STATUS))
            p.drawText(QRectF(20, 424, DESIGN_WIDTH - 40, 36), Qt.AlignHCenter | Qt.AlignVCenter, text)
