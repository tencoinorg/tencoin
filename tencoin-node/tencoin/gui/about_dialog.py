"""
Help > About Tencoin Core: plain and classic, like Bitcoin Core's.

The logo on the left, then the version, the copyright, where to contribute and the license. Everything comes
from tencoin/release.py, so a new version only needs that file to change.
"""

from html import escape

from .. import release

try:
    from PyQt5.QtWidgets import QDialog, QVBoxLayout, QHBoxLayout, QLabel, QDialogButtonBox
    from PyQt5.QtCore import Qt
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False


def _link(url: str) -> str:
    return f'<a href="{escape(url, quote=True)}">{escape(url)}</a>'


def about_html() -> str:
    """The text of the dialog (pure function, no Qt)."""
    name = escape(release.PRODUCT_NAME)
    return (
        f"{name} version {escape(release.VERSION)}"
        f"<br><br>{escape(release.COPYRIGHT)}"
        f"<br><br>Please contribute if you find {name} useful. "
        f"Visit {_link(release.WEBSITE_URL)} for further information about the software."
        f"<br>The source code is available from {_link(release.SOURCE_URL)}."
        f"<br><br>This is experimental software."
        f"<br>Distributed under the {escape(release.LICENSE)} software license, "
        f"see the accompanying file COPYING or {_link(release.LICENSE_URL)}"
    )


if QT_AVAILABLE:

    class AboutDialog(QDialog):
        def __init__(self, parent=None):
            super().__init__(parent)
            self.setWindowTitle(f"About {release.PRODUCT_NAME}")
            self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)
            self.setMinimumWidth(780)

            layout = QVBoxLayout(self)

            row = QHBoxLayout()
            row.setSpacing(24)
            logo = QLabel()
            try:
                from .resources import get_app_icon
                icon = get_app_icon()
                if icon:
                    logo.setPixmap(icon.pixmap(96, 96))
            except Exception:
                pass
            row.addWidget(logo, 0, Qt.AlignTop)

            text = QLabel(about_html())
            text.setTextFormat(Qt.RichText)
            text.setWordWrap(True)
            text.setOpenExternalLinks(True)
            text.setTextInteractionFlags(Qt.TextBrowserInteraction | Qt.TextSelectableByMouse)
            row.addWidget(text, 1, Qt.AlignTop)
            layout.addLayout(row)

            layout.addStretch(1)
            buttons = QDialogButtonBox(QDialogButtonBox.Ok)
            buttons.accepted.connect(self.accept)
            layout.addWidget(buttons)
