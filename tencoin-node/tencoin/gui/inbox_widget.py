"""
Inbox tab: encrypted on-chain messages (TMSG) as a chat app.

    top bar     the wallet address the Inbox is "logged in" as -- one of the wallet's labelled P2PKH /
                P2WPKH receiving addresses. Click it to switch address. Every address is a separate
                account with its own chats, like different accounts in a chat app.
    left        search, the chats of that address (the contact's name is its address), and New Message
    right       the conversation, with a Message... box and a send button under it

Messages live in the wallet's .tcm file. Received messages are never decrypted on their own: click
one, confirm, and it is decrypted with the address's key and shown that way from then on.
Right-click a message for Details (TXID, times, block, ...), Copy text or Delete message; right-click a
chat to delete it (both only from this wallet's Inbox -- nothing is ever removed from the blockchain).

The colours follow the application theme (light / dark) and change with it.
"""

import hashlib
import time
from datetime import datetime, timedelta
from pathlib import Path

try:
    from PyQt5.QtWidgets import (
        QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QListWidget, QListWidgetItem, QSplitter,
        QFrame, QScrollArea, QPlainTextEdit, QMenu, QMessageBox, QApplication, QSizePolicy, QToolButton,
        QLineEdit, QToolTip,
    )
    from PyQt5.QtCore import Qt, pyqtSignal, QTimer, QSize, QPointF
    from PyQt5.QtGui import QFontMetrics, QCursor, QPainter, QColor, QPainterPath
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..utils.constants import TENOS_PER_TEC, TMSG_MAX_MESSAGE_BYTES, TMSG_PAYLOAD_OVERHEAD
from ..wallet import tcb, tcm, hd_wallet, timelock as tl, tmsg_inbox as inbox
from ..wallet import privkey as wallet_privkey
from ..wallet.send import SendError
from ..wallet.tmsg_crypto import TmsgError, fit_message, message_size
from ..utils import links as lp
from .link_widgets import open_link_with_confirmation
from .restore_dialogs import run_with_progress
from .themes import is_dark
from .tmsg_dialogs import TmsgComposeDialog, MessageDetailsDialog

TYPE_NAMES = {"p2pkh": "P2PKH (Legacy)", "p2wpkh": "P2WPKH (Native SegWit)", "p2sh": "P2SH"}
TYPE_SHORT = {"p2pkh": "P2PKH", "p2wpkh": "P2WPKH", "p2sh": "P2SH"}
SCAN_INTERVAL_SECONDS = 5


def _short(address: str, width: int = 22) -> str:
    return address if len(address) <= width else address[: width // 2 - 1] + "\u2026" + address[-(width // 2 - 2):]


def _time_text(stamp: int, with_date: bool) -> str:
    when = datetime.fromtimestamp(stamp)
    if not with_date:
        return when.strftime("%H:%M") if when.date() == datetime.now().date() else when.strftime("%b %d")
    return when.strftime("%H:%M") if when.date() == datetime.now().date() else when.strftime("%b %d, %H:%M")


def _day_text(stamp: int) -> str:
    day = datetime.fromtimestamp(stamp).date()
    today = datetime.now().date()
    if day == today:
        return "Today"
    if day == today - timedelta(days=1):
        return "Yesterday"
    return day.strftime("%B %d, %Y")


def _palette(dark: bool) -> dict:
    """Colours taken from the application's own light / dark themes (gui/themes.py)."""
    if dark:
        return dict(window="#26272b", panel="#1f2023", panel_alt="#2a2b2f", line="#3a3c42", text="#e4e6ea",
                    muted="#9aa0aa", accent="#3b7df0", accent_hover="#2f6fdd", accent_off="#43454c",
                    sent="#2f6fdd", sent_text="#ffffff", recv="#2f3136", recv_text="#e4e6ea", input_bg="#18191c",
                    hover="#383a40", select="#264f78", pill="#383a40", lock="#9aa0aa")
    return dict(window="#f3f4f6", panel="#ffffff", panel_alt="#f8f9fb", line="#d0d5dd", text="#1f2328",
                muted="#6b7280", accent="#2563eb", accent_hover="#1d4ed8", accent_off="#c4c9d1",
                sent="#2563eb", sent_text="#ffffff", recv="#eceff3", recv_text="#1f2328", input_bg="#ffffff",
                hover="#eef2f6", select="#dbeafe", pill="#e5e7eb", lock="#6b7280")


def _avatar_color(seed: str) -> str:
    colors = ["#e57373", "#f06292", "#ba68c8", "#7986cb", "#4fc3f7", "#4db6ac", "#81c784", "#ffb74d", "#a1887f", "#90a4ae"]
    return colors[int(hashlib.sha256(seed.encode()).hexdigest(), 16) % len(colors)]


def _style_avatar(label, seed: str, text: str, size: int) -> None:
    label.setText(text)
    label.setFixedSize(size, size)
    label.setAlignment(Qt.AlignCenter)
    label.setStyleSheet(f"background:{_avatar_color(seed)}; color:white; border-radius:{size // 2}px; "
                        f"font-weight:600; font-size:{max(11, size // 3)}px;")


if QT_AVAILABLE:

    class Avatar(QLabel):
        def __init__(self, seed: str, text: str, size: int = 44, parent=None):
            super().__init__(parent)
            _style_avatar(self, seed, text, size)

    class SendButton(QToolButton):
        """A round accent button with a drawn paper plane; it brightens on hover and greys out when disabled."""

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setFixedSize(46, 46)
            self.setCursor(QCursor(Qt.PointingHandCursor))
            self.setToolTip("Send (Enter)")
            self._hover = False
            self._colors = ("#2563eb", "#1d4ed8", "#c4c9d1")

        def set_colors(self, normal: str, hover: str, off: str):
            self._colors = (normal, hover, off)
            self.update()

        def enterEvent(self, event):
            self._hover = True
            self.update()
            super().enterEvent(event)

        def leaveEvent(self, event):
            self._hover = False
            self.update()
            super().leaveEvent(event)

        def paintEvent(self, event):
            painter = QPainter(self)
            painter.setRenderHint(QPainter.Antialiasing)
            normal, hover, off = self._colors
            if not self.isEnabled():
                fill = off
            elif self.isDown():
                fill = hover
            else:
                fill = hover if self._hover else normal
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(fill))
            painter.drawEllipse(self.rect().adjusted(1, 1, -1, -1))

            # paper plane (the Material "send" outline, scaled to the button)
            points = [(2.0, 21.0), (23.0, 12.0), (2.0, 3.0), (2.0, 10.0), (17.0, 12.0), (2.0, 14.0)]
            scale = self.width() * 0.50 / 21.0
            cx, cy = self.width() / 2.0, self.height() / 2.0
            path = QPainterPath()
            for i, (x, y) in enumerate(points):
                point = QPointF(cx + (x - 12.5) * scale, cy + (y - 12.0) * scale)
                path.moveTo(point) if i == 0 else path.lineTo(point)
            path.closeSubpath()
            painter.setBrush(QColor("#ffffff" if self.isEnabled() else "#f1f2f4"))
            painter.drawPath(path)

    class ComposerEdit(QPlainTextEdit):
        """The Message... box: Enter sends, Shift+Enter starts a new line."""
        sendRequested = pyqtSignal()

        def keyPressEvent(self, event):
            if event.key() in (Qt.Key_Return, Qt.Key_Enter) and not (event.modifiers() & Qt.ShiftModifier):
                if self.isEnabled():
                    self.sendRequested.emit()
                return
            super().keyPressEvent(event)

    class AccountBar(QFrame):
        """The "who am I" card on top: avatar, label, address, address type; click to switch address."""
        clicked = pyqtSignal()

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setObjectName("accountBar")
            self.setCursor(QCursor(Qt.PointingHandCursor))
            self.setToolTip("Choose which of your addresses to chat as")
            self._text = ""
            lay = QHBoxLayout(self)
            lay.setContentsMargins(12, 8, 14, 8)
            lay.setSpacing(12)
            self.avatar = QLabel()
            lay.addWidget(self.avatar)
            col = QVBoxLayout()
            col.setSpacing(0)
            self.title = QLabel()
            self.title.setObjectName("accountTitle")
            self.sub = QLabel()
            self.sub.setObjectName("accountSub")
            self.sub.setTextInteractionFlags(Qt.NoTextInteraction)
            col.addWidget(self.title)
            col.addWidget(self.sub)
            lay.addLayout(col, 1)
            self.pill = QLabel()
            self.pill.setObjectName("pill")
            lay.addWidget(self.pill)
            self.badge = QLabel()
            self.badge.setObjectName("badge")
            self.badge.setAlignment(Qt.AlignCenter)
            lay.addWidget(self.badge)
            self.caret = QLabel("\u25BE")
            self.caret.setObjectName("accountSub")
            lay.addWidget(self.caret)

        def set_content(self, label: str, address: str, type_text: str, others_unread: int):
            _style_avatar(self.avatar, address, (label[:1] or "?").upper(), 40)
            self.title.setText(label or "(no label)")
            self.sub.setText(address)
            self.pill.setText(type_text)
            self.badge.setVisible(bool(others_unread))
            self.badge.setText(f"+{others_unread} unread")
            self._text = f"{label}   \u00B7   {_short(address, 46)}" + (f"      (+{others_unread} unread)" if others_unread else "")

        def text(self) -> str:
            return self._text

        def mousePressEvent(self, event):
            if event.button() == Qt.LeftButton:
                self.clicked.emit()
            super().mousePressEvent(event)

    class ChatListItem(QWidget):
        def __init__(self, chat: dict, colors: dict, parent=None):
            super().__init__(parent)
            peer = chat["peer_address"]
            unknown = peer == inbox.UNKNOWN_PEER
            row = QHBoxLayout(self)
            row.setContentsMargins(12, 9, 12, 9)
            row.setSpacing(12)
            row.addWidget(Avatar(peer, "?" if unknown else peer[:2].upper(), 46))

            col = QVBoxLayout()
            col.setSpacing(3)
            title = QLabel()
            title.setStyleSheet(f"font-weight:600; color:{colors['text']};")
            title.setMinimumWidth(10)
            title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            title.setToolTip(peer)
            self._title, self._title_text = title, ("Unknown sender" if unknown else peer)
            if chat["last_text"] is not None:
                prefix = "You: " if chat["last_direction"] == "sent" else ""
                preview = prefix + chat["last_text"].replace("\n", " ")
            elif chat["last_encrypted"]:
                preview = "\U0001F512 Encrypted message"
            else:
                preview = "No messages yet"
            sub = QLabel()
            sub.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            unread = bool(chat["unread"])
            sub.setStyleSheet(f"color:{colors['text'] if unread else colors['muted']}; "
                              f"font-weight:{'600' if unread else '400'}; font-size:12px;")
            self._sub, self._sub_text = sub, preview
            col.addWidget(title)
            col.addWidget(sub)
            row.addLayout(col, 1)

            side = QVBoxLayout()
            side.setSpacing(5)
            when = QLabel(_time_text(chat["last_timestamp"], False))
            when.setStyleSheet(f"color:{colors['accent'] if unread else colors['muted']}; font-size:11px;")
            when.setAlignment(Qt.AlignRight)
            side.addWidget(when)
            if unread:
                badge = QLabel(str(chat["unread"]))
                badge.setAlignment(Qt.AlignCenter)
                badge.setMinimumWidth(20)
                badge.setFixedHeight(20)
                badge.setStyleSheet(f"background:{colors['accent']}; color:white; border-radius:10px; "
                                    f"padding:0 6px; font-size:11px; font-weight:600;")
                side.addWidget(badge, 0, Qt.AlignRight)
            else:
                side.addStretch(1)
            row.addLayout(side)

        def resizeEvent(self, event):
            super().resizeEvent(event)
            width = max(40, self._title.width())
            self._title.setText(QFontMetrics(self._title.font()).elidedText(self._title_text, Qt.ElideMiddle, width))
            self._sub.setText(QFontMetrics(self._sub.font()).elidedText(self._sub_text, Qt.ElideRight, width))

    class MessageBubble(QFrame):
        clicked = pyqtSignal(int)
        deleteRequested = pyqtSignal(int)
        detailsRequested = pyqtSignal(int)
        linkOpenRequested = pyqtSignal(str, str)           # url, kind -- the Inbox asks for confirmation

        def __init__(self, msg: dict, colors: dict, parent=None):
            super().__init__(parent)
            self.msg = msg
            self.encrypted = msg["direction"] == "received" and not msg["decrypted"]
            sent = msg["direction"] == "sent"
            bg, fg = (colors["sent"], colors["sent_text"]) if sent else (colors["recv"], colors["recv_text"])
            corners = ("border-top-left-radius:16px; border-top-right-radius:16px; "
                       + ("border-bottom-left-radius:16px; border-bottom-right-radius:4px;" if sent
                          else "border-bottom-left-radius:4px; border-bottom-right-radius:16px;"))
            border = f"border:1px dashed {colors['accent']};" if self.encrypted else "border:none;"
            self.setObjectName("bubble")
            self.setStyleSheet(f"#bubble {{ background:{bg}; {border} {corners} }} "
                               f"QLabel {{ background:transparent; color:{fg}; font-size:13px; }}")
            lay = QVBoxLayout(self)
            lay.setContentsMargins(13, 9, 13, 6)
            lay.setSpacing(3)

            if self.encrypted:
                size = max(0, len(msg["payload_hex"]) // 2 - TMSG_PAYLOAD_OVERHEAD)
                head = QLabel("\U0001F512  Encrypted message")
                head.setStyleSheet(f"font-weight:600; color:{fg}; font-size:13px;")
                hint = QLabel(f"{size} bytes \u00B7 click to decrypt")
                hint.setStyleSheet(f"color:{colors['muted']}; font-size:11px;")
                lay.addWidget(head)
                lay.addWidget(hint)
                self.setCursor(QCursor(Qt.PointingHandCursor))
            else:
                text = msg["plaintext"] or ""
                urls = lp.extract_urls(text)
                body = QLabel()
                if urls:
                    # links are clickable, but a click only asks for confirmation (see link_widgets)
                    body.setTextFormat(Qt.RichText)
                    body.setText(lp.linkify_html(text, fg))
                    body.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.LinksAccessibleByMouse)
                    body.setOpenExternalLinks(False)
                    body.linkActivated.connect(lambda u: self.linkOpenRequested.emit(u, lp.classify_url(u)))
                    body.linkHovered.connect(self._on_link_hovered)
                else:
                    body.setTextFormat(Qt.PlainText)           # message text is never interpreted as HTML
                    body.setText(text)
                    body.setTextInteractionFlags(Qt.TextSelectableByMouse)
                body.setWordWrap(True)
                body.setContextMenuPolicy(Qt.NoContextMenu)       # the bubble's own menu handles right-clicks
                lay.addWidget(body)
                self.body = body

            meta_text = _time_text(msg["timestamp"], True)
            if sent:
                meta_text += {"pending": "   \u23F3 pending", "confirmed": "   \u2713 confirmed",
                              "failed": "   \u2717 failed"}.get(msg["status"], "")
            elif msg["status"] == "pending":
                meta_text += "   \u23F3 unconfirmed"
            meta = QLabel(meta_text)
            meta.setAlignment(Qt.AlignRight)
            meta_color = fg if not self.encrypted else colors["muted"]
            meta.setStyleSheet(f"color:{meta_color}; font-size:10px;")
            lay.addWidget(meta)
            self.setToolTip(f"Transaction {msg['txid']}")

        @staticmethod
        def _on_link_hovered(url: str):
            if url:
                QToolTip.showText(QCursor.pos(), url)
            else:
                QToolTip.hideText()

        def mousePressEvent(self, event):
            if event.button() == Qt.LeftButton and self.encrypted:
                self.clicked.emit(self.msg["id"])
            super().mousePressEvent(event)

        def contextMenuEvent(self, event):
            menu = QMenu(self)
            details_action = menu.addAction("Details")
            copy_action = menu.addAction("Copy text")
            copy_action.setEnabled(not self.encrypted)
            menu.addSeparator()
            delete_action = menu.addAction("Delete message")
            chosen = menu.exec_(event.globalPos())
            if chosen is details_action:
                self.detailsRequested.emit(self.msg["id"])
            elif chosen is copy_action:
                QApplication.clipboard().setText(self.msg["plaintext"] or "")
            elif chosen is delete_action:
                self.deleteRequested.emit(self.msg["id"])


class InboxWidget(QWidget):
    unreadChanged = pyqtSignal(int)

    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.account = None                 # address of the selected Inbox account
        self.chat_id = None
        self._wallet_key = None
        self._accounts = []
        self._last_scan = 0.0
        self._bubbles = []
        self._unread_sent = -1
        self.setObjectName("inbox")
        self._build()
        self._apply_style()
        self.refresh()

    # ------------------------------------------------------------------ UI
    def _build(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # message shown instead of everything while there is no wallet / no usable address
        self.placeholder = QLabel()
        self.placeholder.setAlignment(Qt.AlignCenter)
        self.placeholder.setWordWrap(True)
        outer.addWidget(self.placeholder, 1)

        self.body = QWidget()
        body = QVBoxLayout(self.body)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        outer.addWidget(self.body, 1)

        # ---- top bar: which of my addresses am I
        self.top_bar = QFrame()
        self.top_bar.setObjectName("topBar")
        top = QHBoxLayout(self.top_bar)
        top.setContentsMargins(12, 10, 12, 10)
        self.account_button = AccountBar()
        self.account_button.clicked.connect(self._show_account_menu)
        top.addWidget(self.account_button, 1)
        body.addWidget(self.top_bar)

        # ---- main area
        self.splitter = QSplitter(Qt.Horizontal)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setHandleWidth(1)
        body.addWidget(self.splitter, 1)

        left = QFrame()
        left.setObjectName("leftPanel")
        left_lay = QVBoxLayout(left)
        left_lay.setContentsMargins(0, 0, 0, 0)
        left_lay.setSpacing(0)
        search_box = QFrame()
        search_box.setObjectName("searchBox")
        search_lay = QHBoxLayout(search_box)
        search_lay.setContentsMargins(12, 10, 12, 10)
        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Search chats")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _: self._reload_chats())
        search_lay.addWidget(self.search)
        left_lay.addWidget(search_box)
        self.chat_list = QListWidget()
        self.chat_list.setObjectName("chatList")
        self.chat_list.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        self.chat_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.chat_list.customContextMenuRequested.connect(self._on_chat_context_menu)
        self.chat_list.currentItemChanged.connect(self._on_chat_selected)
        left_lay.addWidget(self.chat_list, 1)
        self.no_chats = QLabel("No chats yet.\nPress New Message to start one.")
        self.no_chats.setAlignment(Qt.AlignCenter)
        left_lay.addWidget(self.no_chats, 1)
        self.new_button = QPushButton("\u270E   New Message")
        self.new_button.setObjectName("newButton")
        self.new_button.setCursor(QCursor(Qt.PointingHandCursor))
        self.new_button.clicked.connect(self._on_new_message)
        left_lay.addWidget(self.new_button)
        left.setMinimumWidth(270)
        self.splitter.addWidget(left)

        right = QFrame()
        right.setObjectName("rightPanel")
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(0)

        self.empty_right = QLabel("\U0001F512\n\nYour messages are end-to-end encrypted\n"
                                  "Select a chat, or press New Message")
        self.empty_right.setAlignment(Qt.AlignCenter)
        right_lay.addWidget(self.empty_right, 1)

        self.conversation = QWidget()
        conv = QVBoxLayout(self.conversation)
        conv.setContentsMargins(0, 0, 0, 0)
        conv.setSpacing(0)
        self.chat_header = QFrame()
        self.chat_header.setObjectName("chatHeader")
        head = QHBoxLayout(self.chat_header)
        head.setContentsMargins(16, 10, 16, 10)
        head.setSpacing(12)
        self.peer_avatar = QLabel()
        head.addWidget(self.peer_avatar)
        head_col = QVBoxLayout()
        head_col.setSpacing(2)
        self.peer_title = QLabel()
        self.peer_title.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.peer_sub = QLabel()
        head_col.addWidget(self.peer_title)
        head_col.addWidget(self.peer_sub)
        head.addLayout(head_col, 1)
        self.peer_lock = QLabel("\U0001F512  End-to-end encrypted")
        head.addWidget(self.peer_lock)
        conv.addWidget(self.chat_header)

        self.scroll = QScrollArea()
        self.scroll.setObjectName("messageScroll")
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.message_host = QWidget()
        self.message_host.setObjectName("messageHost")
        self.message_layout = QVBoxLayout(self.message_host)
        self.message_layout.setContentsMargins(20, 14, 20, 14)
        self.message_layout.setSpacing(0)
        self.message_layout.addStretch(1)
        self.scroll.setWidget(self.message_host)
        conv.addWidget(self.scroll, 1)

        self.composer_frame = QFrame()
        self.composer_frame.setObjectName("composer")
        comp = QVBoxLayout(self.composer_frame)
        comp.setContentsMargins(14, 10, 14, 8)
        comp.setSpacing(4)
        row = QHBoxLayout()
        row.setSpacing(10)
        self.composer_box = QFrame()
        self.composer_box.setObjectName("composerBox")
        box = QHBoxLayout(self.composer_box)
        box.setContentsMargins(14, 2, 8, 2)
        self.composer = ComposerEdit()
        self.composer.setObjectName("composerInput")
        self.composer.setPlaceholderText("Message...")
        self.composer.setFrameShape(QFrame.NoFrame)
        self.composer.textChanged.connect(self._on_composer_changed)
        self.composer.sendRequested.connect(self._on_chat_send)
        self.composer.setFixedHeight(42)
        self.composer.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        box.addWidget(self.composer)
        row.addWidget(self.composer_box, 1)
        self.send_button = SendButton()
        self.send_button.setObjectName("sendButton")
        self.send_button.clicked.connect(self._on_chat_send)
        row.addWidget(self.send_button, 0, Qt.AlignBottom)
        comp.addLayout(row)
        foot = QHBoxLayout()
        self.composer_hint = QLabel("Enter to send  \u00B7  Shift+Enter for a new line")
        foot.addWidget(self.composer_hint)
        foot.addStretch(1)
        self.composer_note = QLabel()
        self.composer_note.setWordWrap(True)
        foot.addWidget(self.composer_note)
        comp.addLayout(foot)
        conv.addWidget(self.composer_frame)

        right_lay.addWidget(self.conversation, 1)
        self.splitter.addWidget(right)
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)
        self.splitter.setSizes([330, 700])

    def _apply_style(self):
        c = self._colors = _palette(is_dark())
        self.setStyleSheet(f"""
            #inbox, #messageScroll, #messageHost, #rightPanel, #leftPanel, #chatList {{ background:{c['panel']}; }}
            #topBar {{ background:{c['panel_alt']}; border-bottom:1px solid {c['line']}; }}
            #accountBar {{ background:{c['panel']}; border:1px solid {c['line']}; border-radius:10px; }}
            #accountBar:hover {{ background:{c['hover']}; }}
            #accountTitle {{ font-weight:600; font-size:13px; color:{c['text']}; }}
            #accountSub {{ color:{c['muted']}; font-size:11px; }}
            #pill {{ background:{c['pill']}; color:{c['muted']}; border-radius:9px; padding:3px 10px; font-size:11px; }}
            #badge {{ background:{c['accent']}; color:white; border-radius:9px; padding:3px 9px; font-size:11px; font-weight:600; }}
            #leftPanel {{ border-right:1px solid {c['line']}; }}
            #searchBox {{ background:{c['panel']}; border-bottom:1px solid {c['line']}; }}
            #search {{ background:{c['input_bg']}; color:{c['text']}; border:1px solid {c['line']}; border-radius:15px; padding:6px 12px; }}
            #chatList {{ border:none; outline:0; }}
            #chatList::item {{ border-bottom:1px solid {c['line']}; }}
            #chatList::item:hover {{ background:{c['hover']}; }}
            #chatList::item:selected {{ background:{c['select']}; }}
            #newButton {{ background:{c['accent']}; color:white; border:none; padding:13px; font-weight:600; font-size:13px; }}
            #newButton:hover {{ background:{c['accent_hover']}; }}
            #chatHeader {{ background:{c['panel_alt']}; border-bottom:1px solid {c['line']}; }}
            #composer {{ background:{c['panel_alt']}; border-top:1px solid {c['line']}; }}
            #composerBox {{ background:{c['input_bg']}; border:1px solid {c['line']}; border-radius:22px; }}
            #composerInput {{ background:transparent; color:{c['text']}; border:none; padding:6px 0; }}
            #dayPill {{ background:{c['pill']}; color:{c['muted']}; border-radius:10px; padding:3px 12px; font-size:11px; }}
            QSplitter::handle {{ background:{c['line']}; }}
        """)
        for label in (self.placeholder, self.no_chats):
            label.setStyleSheet(f"color:{c['muted']}; font-size:14px; padding:24px;")
        self.empty_right.setStyleSheet(f"color:{c['muted']}; font-size:15px; padding:24px;")
        self.peer_title.setStyleSheet(f"font-weight:600; font-size:14px; color:{c['text']};")
        self.peer_sub.setStyleSheet(f"color:{c['muted']}; font-size:11px;")
        self.peer_lock.setStyleSheet(f"color:{c['muted']}; font-size:11px;")
        self.composer_hint.setStyleSheet(f"color:{c['muted']}; font-size:10px;")
        self.composer_note.setStyleSheet(f"color:{c['muted']}; font-size:11px;")
        self.send_button.set_colors(c["accent"], c["accent_hover"], c["accent_off"])

    def on_theme_changed(self):
        """Called by themes.apply_theme: re-colour for the new light / dark theme and rebuild what is on screen."""
        self._apply_style()
        try:
            self.refresh()
        except Exception:
            pass          # e.g. the wallet's files are gone; the colours are already updated

    def showEvent(self, event):
        super().showEvent(event)
        self._apply_style()
        self.refresh()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._fit_bubbles()

    def _fit_bubbles(self):
        width = int(self.scroll.viewport().width() * 0.72) if self.scroll.viewport().width() else 400
        for bubble in self._bubbles:
            bubble.setMaximumWidth(max(240, width))

    # ------------------------------------------------------------------ wallet / data access
    def _wallet(self):
        wallet = getattr(self.main_window, "current_wallet", None)
        if wallet and wallet.get("_tcb_path"):
            return wallet
        return None

    def _tcm_path(self, wallet):
        return wallet.get("_tcm_path") or str(Path(wallet["_tcb_path"]).with_suffix(".tcm"))

    def _open(self):
        """(tcb connection, tcm connection) of the open wallet; the caller closes both."""
        wallet = self._wallet()
        return tcb.open_tcb(wallet["_tcb_path"]), tcm.open_tcm(self._tcm_path(wallet))

    def _seed(self):
        wallet = self._wallet()
        return wallet_privkey.signing_secret(wallet) if wallet else None

    def _node(self):
        return getattr(self.main_window, "node_controller", None)

    def _chain_ref(self):
        return tl.chain_reference(self._node().blockchain)

    def _account_row(self):
        return next((r for r in self._accounts if r["address"] == self.account), None)

    # ------------------------------------------------------------------ refresh / scan
    def refresh(self):
        """Rebuild everything from the .tcm / .tcb of the open wallet."""
        if not hasattr(self, "_colors"):
            self._apply_style()
        wallet = self._wallet()
        if wallet is None:
            self._wallet_key = None
            self._show_placeholder("Open or create a wallet to use the Inbox.")
            self._emit_unread(0)
            return
        key = wallet["_tcb_path"]
        if key != self._wallet_key:
            self._wallet_key, self.account, self.chat_id = key, None, None
        conn_b, conn_m = self._open()
        try:
            self._accounts = inbox.list_accounts(conn_b)
            addresses = [r["address"] for r in self._accounts]
            unread = tcm.unread_by_account(conn_m)
            if self.account not in addresses:
                # open on the account with unread messages, else the one with the most recent chat, else the first
                self.account = self._default_account(conn_m, addresses, unread)
                self.chat_id = None
        finally:
            conn_b.close()
            conn_m.close()
        self._emit_unread(sum(unread.values()))
        if not self._accounts:
            self._show_placeholder(
                "No address to chat from yet.\n\nOpen the Receive tab, create a P2PKH or P2WPKH address and give "
                "it a label \u2014 it then appears here as an account.")
            return
        self.placeholder.setVisible(False)
        self.body.setVisible(True)
        self._refresh_account_button(unread)
        self._reload_chats()

    @staticmethod
    def _default_account(conn_m, addresses, unread):
        if not addresses:
            return None
        def key(address):
            row = conn_m.execute("SELECT MAX(last_activity) FROM chats WHERE account_address = ?", (address,)).fetchone()
            return (unread.get(address, 0), row[0] or 0)
        best = max(addresses, key=key)
        return best if key(best) != (0, 0) else addresses[0]

    def _show_placeholder(self, text):
        self.placeholder.setText(text)
        self.placeholder.setVisible(True)
        self.body.setVisible(False)

    def _emit_unread(self, total):
        if total != self._unread_sent:
            self._unread_sent = total
            self.unreadChanged.emit(total)

    def tick(self):
        """Called by the main window's timer: look for new messages and refresh what changed."""
        wallet, node = self._wallet(), self._node()
        if not wallet or not node or time.time() - self._last_scan < SCAN_INTERVAL_SECONDS:
            return
        self._last_scan = time.time()
        try:
            conn_b, conn_m = self._open()
            try:
                get_tx = inbox.rpc_get_tx(node)
                result = inbox.scan_inbox(conn_b, conn_m, node.blockchain.utxo_set, get_tx,
                                          inbox.mempool_tmsg_txids(node.mempool))
                changed = inbox.refresh_pending(conn_m, get_tx)
            finally:
                conn_b.close()
                conn_m.close()
        except Exception:
            return          # best effort -- a hiccup must never disturb the GUI
        if result.new_messages or changed:
            if result.new_messages and hasattr(self.main_window, "status_label"):
                self.main_window.status_label.setText(
                    f"New message{'s' if len(result.new_messages) > 1 else ''} in the Inbox")
            self.refresh()

    # ------------------------------------------------------------------ accounts
    def _refresh_account_button(self, unread):
        row = self._account_row()
        others = sum(n for addr, n in unread.items() if addr != self.account)
        self.account_button.set_content((row["label"] or "").strip(), row["address"],
                                        TYPE_NAMES.get(row["addr_type"], row["addr_type"]), others)

    def _show_account_menu(self):
        if not self._accounts:
            return
        conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
        try:
            unread = tcm.unread_by_account(conn_m)
        finally:
            conn_m.close()
        menu = QMenu(self)
        last_type = None
        for row in self._accounts:
            if row["addr_type"] != last_type:
                last_type = row["addr_type"]
                menu.addSection(TYPE_NAMES.get(last_type, last_type))
            text = f"{(row['label'] or '').strip() or '(no label)'}   \u2014   {row['address']}"
            if unread.get(row["address"]):
                text += f"   ({unread[row['address']]} unread)"
            action = menu.addAction(text)
            action.setCheckable(True)
            action.setChecked(row["address"] == self.account)
            action.setData(row["address"])
        chosen = menu.exec_(self.account_button.mapToGlobal(self.account_button.rect().bottomLeft()))
        if chosen is not None and chosen.data() != self.account:
            self.account, self.chat_id = chosen.data(), None
            self.refresh()

    # ------------------------------------------------------------------ chats
    def _reload_chats(self, select_chat_id=None):
        if select_chat_id is not None:
            self.chat_id = select_chat_id
        conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
        try:
            # the chat that is open and on screen counts as read
            if self.chat_id is not None and self.isVisible():
                tcm.mark_chat_read(conn_m, self.chat_id)
            all_chats = tcm.list_chats(conn_m, self.account)
            unread = tcm.unread_by_account(conn_m)
        finally:
            conn_m.close()
        query = self.search.text().strip().lower()
        chats = [c for c in all_chats
                 if not query or query in c["peer_address"].lower() or query in (c["last_text"] or "").lower()]
        self.no_chats.setText("No chats match your search." if all_chats else
                              "No chats yet.\nPress New Message to start one.")
        self.chat_list.blockSignals(True)
        self.chat_list.clear()
        selected_row = -1
        for i, chat in enumerate(chats):
            item = QListWidgetItem()
            item.setData(Qt.UserRole, chat["id"])
            widget = ChatListItem(chat, self._colors)
            item.setSizeHint(QSize(100, 68))
            self.chat_list.addItem(item)
            self.chat_list.setItemWidget(item, widget)
            if chat["id"] == self.chat_id:
                selected_row = i
        if selected_row >= 0:
            self.chat_list.setCurrentRow(selected_row)
        self.chat_list.blockSignals(False)
        self.chat_list.setVisible(bool(chats))
        self.no_chats.setVisible(not chats)
        if selected_row < 0:
            self.chat_id = None
        self._emit_unread(sum(unread.values()))
        if self._account_row():
            self._refresh_account_button(unread)
        self._render_conversation()

    def _on_chat_selected(self, current, previous):
        self.chat_id = current.data(Qt.UserRole) if current is not None else None
        QTimer.singleShot(0, self._reload_chats)     # rebuilding the list from inside its own signal is not safe

    def _on_chat_context_menu(self, pos):
        item = self.chat_list.itemAt(pos)
        if item is None:
            return
        menu = QMenu(self)
        delete_action = menu.addAction("Delete chat")
        if menu.exec_(self.chat_list.viewport().mapToGlobal(pos)) is delete_action:
            self._delete_chat(item.data(Qt.UserRole))

    def _delete_chat(self, chat_id):
        answer = QMessageBox.warning(
            self, "Delete Chat",
            "Delete this chat and all of its messages?\n\n"
            "This only removes the conversation from this wallet's Inbox (the message file on this computer). "
            "The messages themselves can never be deleted from the blockchain: they stay there permanently, "
            "and the recipient can read them whenever they want.\n\nThis cannot be undone.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
        try:
            tcm.delete_chat(conn_m, chat_id)
        finally:
            conn_m.close()
        if self.chat_id == chat_id:
            self.chat_id = None
        self.refresh()

    # ------------------------------------------------------------------ the conversation
    @classmethod
    def _dispose(cls, item):
        """Take a layout item out for good: hide it and detach it right away (deleteLater alone leaves it painted)."""
        widget = item.widget()
        if widget is not None:
            widget.hide()
            widget.setParent(None)
            widget.deleteLater()
        layout = item.layout()
        if layout is not None:
            while layout.count():
                cls._dispose(layout.takeAt(0))

    def _render_conversation(self):
        self._bubbles = []
        while self.message_layout.count() > 1:          # the last item is the stretch that keeps messages at the bottom
            self._dispose(self.message_layout.takeAt(0))

        if self.chat_id is None:
            self.conversation.setVisible(False)
            self.empty_right.setVisible(True)
            return
        conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
        try:
            chat = tcm.get_chat(conn_m, self.chat_id)
            if chat is None:
                self.chat_id = None
                self.conversation.setVisible(False)
                self.empty_right.setVisible(True)
                return
            messages = tcm.list_messages(conn_m, self.chat_id)
        finally:
            conn_m.close()

        self.empty_right.setVisible(False)
        self.conversation.setVisible(True)
        peer = chat["peer_address"]
        unknown = peer == inbox.UNKNOWN_PEER
        _style_avatar(self.peer_avatar, peer, "?" if unknown else peer[:2].upper(), 38)
        self.peer_title.setText("Unknown sender" if unknown else peer)
        can_reply = (not unknown) and chat["peer_type"] in inbox.MESSAGE_ADDRESS_TYPES
        sub = TYPE_NAMES.get(chat["peer_type"], chat["peer_type"] or "unknown address type")
        sub += "  \u00B7  public key known" if chat["peer_pubkey"] else "  \u00B7  public key not known yet"
        self.peer_sub.setText(sub)

        previous = None
        for msg in messages:
            day = datetime.fromtimestamp(msg["timestamp"]).date()
            if previous is None or datetime.fromtimestamp(previous["timestamp"]).date() != day:
                pill = QLabel(_day_text(msg["timestamp"]))
                pill.setObjectName("dayPill")
                pill.setAlignment(Qt.AlignCenter)
                sep = QHBoxLayout()
                sep.setContentsMargins(0, 8 if previous is None else 16, 0, 8)
                sep.addStretch(1)
                sep.addWidget(pill)
                sep.addStretch(1)
                self.message_layout.insertLayout(self.message_layout.count() - 1, sep)

            bubble = MessageBubble(msg, self._colors)
            bubble.linkOpenRequested.connect(self._on_open_link)
            bubble.clicked.connect(self._on_bubble_clicked)
            bubble.deleteRequested.connect(self._delete_message)
            bubble.detailsRequested.connect(self._on_details)
            row = QHBoxLayout()
            same_run = previous is not None and previous["direction"] == msg["direction"] \
                and datetime.fromtimestamp(previous["timestamp"]).date() == day
            row.setContentsMargins(0, 3 if same_run else 10, 0, 0)
            if msg["direction"] == "sent":
                row.addStretch(1)
                row.addWidget(bubble)
            else:
                row.addWidget(bubble)
                row.addStretch(1)
            self.message_layout.insertLayout(self.message_layout.count() - 1, row)
            self._bubbles.append(bubble)
            previous = msg
        self._fit_bubbles()

        self.composer.setEnabled(can_reply)
        self.send_button.setEnabled(can_reply and bool(self.composer.toPlainText().strip()))
        if not can_reply:
            self.composer_note.setText(
                "You cannot reply here: this sender's address type (or an unknown sender) does not reveal a "
                "public key that an encrypted reply could be sent to.")
            self.composer_note.setAlignment(Qt.AlignLeft)
            self.composer_note.setVisible(True)
            self.composer_hint.setVisible(False)
        else:
            self._on_composer_changed()
        QTimer.singleShot(0, self._scroll_to_bottom)

    def _config(self):
        controller = getattr(self.main_window, "node_controller", None)
        return getattr(controller, "config", None)

    def _on_open_link(self, url: str, kind: str):
        open_link_with_confirmation(self, url, kind)

    def _scroll_to_bottom(self):
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _on_composer_changed(self):
        text = self.composer.toPlainText()
        if message_size(text) > TMSG_MAX_MESSAGE_BYTES:
            self.composer.blockSignals(True)
            self.composer.setPlainText(fit_message(text))
            self.composer.moveCursor(self.composer.textCursor().End)
            self.composer.blockSignals(False)
            text = self.composer.toPlainText()
        size = message_size(text)
        lines = max(1, int(self.composer.document().size().height()))
        height = lines * self.composer.fontMetrics().lineSpacing() + 22
        self.composer.setFixedHeight(max(42, min(height, 130)))
        self.composer.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff if height <= 130 else Qt.ScrollBarAsNeeded)
        self.send_button.setEnabled(self.composer.isEnabled() and bool(text.strip()))
        if self.composer.isEnabled():
            self.composer_note.setText(f"{size}/{TMSG_MAX_MESSAGE_BYTES}")
            self.composer_note.setAlignment(Qt.AlignRight)
            self.composer_note.setVisible(bool(text))
            self.composer_hint.setVisible(True)

    # ------------------------------------------------------------------ one message
    def _on_bubble_clicked(self, message_id):
        seed = self._seed()
        if seed is None:
            QMessageBox.information(self, "Decrypt Message",
                                    "This wallet has no private keys (watch-only), so it cannot decrypt messages.")
            return
        answer = QMessageBox.question(
            self, "Decrypt Message",
            "Do you want to decrypt this message?\n\n"
            "It will be decrypted with the private key of the address it was sent to. Once decrypted, the text is "
            "saved in this wallet's message file and shown that way from then on.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        conn_b, conn_m = self._open()
        try:
            inbox.decrypt_message(conn_b, conn_m, seed, message_id)
        except (TmsgError, Exception) as e:
            QMessageBox.warning(self, "Could Not Decrypt", str(e))
            return
        finally:
            conn_b.close()
            conn_m.close()
        self._reload_chats()

    def _on_details(self, message_id):
        """Right-click > Details: everything about the message and its transaction."""
        conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
        try:
            msg = tcm.get_message(conn_m, message_id)
            chat = tcm.get_chat(conn_m, msg["chat_id"]) if msg else None
        finally:
            conn_m.close()
        if not msg or not chat:
            return
        live = None
        node = self._node()
        if node is not None:
            try:
                live = inbox.rpc_get_tx(node)(msg["txid"])        # block hash, confirmations, size ... if the node has it
            except Exception:
                live = None
        row = next((r for r in self._accounts if r["address"] == chat["account_address"]), None)
        MessageDetailsDialog(self, msg, chat, (row["label"] or "").strip() if row else "", live).exec_()

    def _delete_message(self, message_id):
        answer = QMessageBox.question(
            self, "Delete Message",
            "Delete this message for yourself?\n\nIt is only removed from this wallet's Inbox. It stays on the "
            "blockchain and the other person can still read it.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
        try:
            tcm.delete_message(conn_m, message_id)
        finally:
            conn_m.close()
        self._reload_chats()

    # ------------------------------------------------------------------ sending
    def _check_ready_to_send(self):
        if self._node() is None:
            QMessageBox.warning(self, "Inbox", "The node is not running, so a message cannot be sent.")
            return False
        if self._seed() is None:
            QMessageBox.warning(self, "Inbox", "This wallet has no private keys (watch-only), so it cannot send messages.")
            return False
        return True

    def _estimate(self, text, to_address, amount):
        conn_b, conn_m = self._open()
        try:
            node = self._node()
            height, block_time = self._chain_ref()
            return inbox.preview_plan(conn_b, conn_m, node.blockchain.utxo_set, node.mempool,
                                      self.account, to_address, text, amount, height, block_time)
        finally:
            conn_b.close()
            conn_m.close()

    def _lookup(self, address):
        """The magnifier / automatic lookup (runs in a worker thread, so it opens its own connections)."""
        conn_b, conn_m = self._open()
        try:
            return inbox.resolve_public_key(address, conn_b, self._seed(), conn_m, self.account,
                                            self._node().rpc_call if self._node() else None)
        finally:
            conn_b.close()
            conn_m.close()

    def _perform_send(self, params):
        node = self._node()
        conn_b, conn_m = self._open()
        try:
            height, block_time = self._chain_ref()
            prepared = inbox.prepare_message(
                conn_b, conn_m, self._seed(), node.blockchain.utxo_set, node.mempool, self.account,
                params.to_address, params.pubkey, params.text, params.amount, height, block_time)
            done = inbox.submit_message(prepared, conn_b, conn_m, node.mempool, node.blockchain.utxo_set,
                                        node.p2p_node, height, block_time)
        finally:
            conn_b.close()
            conn_m.close()
        self._last_sent = done
        worker = getattr(self.main_window, "history", None)
        if worker is not None:                       # a message is a transaction too: it belongs in the history
            try:
                worker.note_local_tx(done["txid"])
            except Exception:
                pass
        if hasattr(self.main_window, "status_label"):
            self.main_window.status_label.setText(f"Message sent. Transaction ID: {done['txid']}")

    def _account_label(self):
        row = self._account_row()
        return (row["label"] or "").strip() if row else ""

    def _on_new_message(self):
        if not self._check_ready_to_send():
            return
        dialog = TmsgComposeDialog(self, self._account_label(), self.account, self._estimate, self._lookup,
                                   self._perform_send, mode="new")
        if dialog.exec_() and dialog.sent:
            self._after_send()

    def _on_chat_send(self):
        if self.chat_id is None or not self._check_ready_to_send():
            return
        text = self.composer.toPlainText()
        if not text.strip():
            return
        conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
        try:
            chat = tcm.get_chat(conn_m, self.chat_id)
        finally:
            conn_m.close()
        if chat is None:
            return
        pubkey_hex, note = chat["peer_pubkey"], ""
        if not pubkey_hex:
            # no questions asked: the node finds the key by itself (getpublickey)
            def task(progress, cancel):
                progress("Looking up the recipient's public key \u2026")
                return self._lookup(chat["peer_address"])
            key, error = run_with_progress(self, "Public Key Lookup", task)
            if error is None:
                pubkey_hex = key.hex()
                conn_m = tcm.open_tcm(self._tcm_path(self._wallet()))
                try:
                    tcm.set_peer_pubkey(conn_m, chat["id"], pubkey_hex)
                finally:
                    conn_m.close()
            else:
                note = (f"The public key could not be found automatically: {error}\n"
                        "Enter it manually below (the recipient can give it to you).")
        dialog = TmsgComposeDialog(self, self._account_label(), self.account, self._estimate, self._lookup,
                                   self._perform_send, mode="chat", to_address=chat["peer_address"],
                                   pubkey_hex=pubkey_hex, text=text, pubkey_note=note)
        if dialog.exec_() and dialog.sent:
            self.composer.clear()
            self._after_send()

    def _after_send(self):
        done = getattr(self, "_last_sent", None)
        self.refresh()
        if done:
            self._reload_chats(select_chat_id=done["chat_id"])
