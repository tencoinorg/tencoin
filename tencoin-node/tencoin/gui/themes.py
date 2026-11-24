"""Qt stylesheets for Tencoin Core GUI (Bitcoin Core–inspired)."""

LIGHT_STYLE = """
/* ---- base ---- */
QMainWindow, QDialog, QWidget#toolsWindow {
    background-color: #f3f4f6;
}
QWidget {
    color: #1f2328;
    font-family: "Segoe UI", sans-serif;
    font-size: 10pt;
}
QWidget:disabled {
    color: #9aa0aa;
}
/* Plain containers and labels never draw their own box or background. */
QLabel {
    background: transparent;
    border: none;
    padding: 0;
}
QFrame {
    border: none;
}
QToolTip {
    background-color: #ffffff;
    color: #1f2328;
    border: 1px solid #d0d5dd;
    padding: 4px 6px;
}

/* ---- tabs ---- */
QTabWidget::pane {
    border: 1px solid #d0d5dd;
    border-radius: 6px;
    background: #ffffff;
    top: -1px;
}
QTabBar {
    background: transparent;
}
QTabBar::tab {
    background: transparent;
    color: #6b7280;
    padding: 7px 16px;
    margin-right: 2px;
    border: none;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:hover {
    color: #1f2328;
    background: #dde1e7;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}
QTabBar::tab:selected {
    color: #1f2328;
    border-bottom: 2px solid #2563eb;
}

QLabel#balanceLabel {
    font-size: 13pt;
    font-weight: 600;
    padding: 2px 0 6px 0;
}

QFrame#balanceSeparator {
    background-color: #d0d5dd;
    border: none;
}

/* ---- group boxes ---- */
QGroupBox {
    background-color: #ffffff;
    border: 1px solid #e5e7eb;
    border-radius: 6px;
    margin-top: 12px;
    padding: 14px 10px 10px 10px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 4px;
    color: #374151;
}
QGroupBox QLabel {
    font-weight: normal;
}

/* ---- inputs ---- */
QLineEdit, QSpinBox, QComboBox, QTextEdit, QPlainTextEdit {
    background-color: #ffffff;
    color: #1f2328;
    border: 1px solid #c4c9d1;
    border-radius: 4px;
    padding: 4px 8px;
    selection-background-color: #dbeafe;
    selection-color: #111827;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QTextEdit:focus, QPlainTextEdit:focus {
    border: 1px solid #2563eb;
}
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled {
    background-color: #f1f2f4;
    color: #9aa0aa;
}
QLineEdit:read-only {
    background-color: #f8f9fb;
}
QComboBox QAbstractItemView {
    background-color: #ffffff;
    color: #1f2328;
    border: 1px solid #d0d5dd;
    selection-background-color: #dbeafe;
    selection-color: #111827;
    outline: none;
}
QRadioButton, QCheckBox {
    background: transparent;
    spacing: 8px;
}
QRadioButton::indicator, QCheckBox::indicator {
    width: 14px;
    height: 14px;
    background: #ffffff;
    border: 1px solid #c4c9d1;
}
QRadioButton::indicator {
    border-radius: 8px;
}
QCheckBox::indicator {
    border-radius: 3px;
}
QRadioButton::indicator:hover, QCheckBox::indicator:hover {
    border-color: #2563eb;
}
QRadioButton::indicator:checked {
    border-color: #2563eb;
    background: qradialgradient(cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5,
        stop:0 #2563eb, stop:0.5 #2563eb, stop:0.6 #ffffff, stop:1 #ffffff);
}
QCheckBox::indicator:checked {
    background: #2563eb;
    border-color: #2563eb;
}
QRadioButton::indicator:disabled, QCheckBox::indicator:disabled {
    background: #f1f2f4;
    border-color: #c4c9d1;
}

/* ---- buttons: neutral by default, accent only for primary actions ---- */
QPushButton {
    background-color: #ffffff;
    color: #1f2328;
    border: 1px solid #c4c9d1;
    border-radius: 4px;
    padding: 3px 12px;
    min-height: 20px;
}
QPushButton:hover {
    background-color: #eef2ff;
    border-color: #2563eb;
}
QPushButton:pressed {
    background-color: #dde5fb;
}
QPushButton:disabled {
    background-color: #f1f2f4;
    color: #9aa0aa;
    border-color: #e5e7eb;
}
QPushButton:default, QPushButton#primaryBtn {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #2563eb;
    font-weight: 600;
}
QPushButton:default:hover, QPushButton#primaryBtn:hover {
    background-color: #1d4ed8;
    border-color: #1d4ed8;
}
QPushButton:default:pressed, QPushButton#primaryBtn:pressed {
    background-color: #1e40af;
}
QPushButton:default:disabled, QPushButton#primaryBtn:disabled {
    background-color: #f1f2f4;
    color: #9aa0aa;
    border-color: #e5e7eb;
}
QPushButton#peerCloseBtn {
    background-color: transparent;
    color: #6b7280;
    border: none;
    font-size: 14pt;
    font-weight: bold;
    padding: 0 6px;
    min-height: 20px;
    max-width: 28px;
}
QPushButton#peerCloseBtn:hover {
    color: #cc0000;
    background-color: #eceef1;
}

/* ---- toggle buttons (Time lock / Hash lock / Block Height / UTC ...): the chosen one is solid accent ---- */
QPushButton:checked {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #2563eb;
}
QPushButton:checked:hover {
    background-color: #1d4ed8;
    border-color: #1d4ed8;
}
QPushButton:checked:pressed {
    background-color: #1e40af;
}
QPushButton:checked:disabled {
    background-color: #a9bcf0;
    color: #ffffff;
    border-color: #a9bcf0;
}

/* ---- tables and lists ---- */
QTableWidget, QTableView, QListWidget, QListView {
    background-color: #ffffff;
    alternate-background-color: #f8f9fb;
    color: #1f2328;
    gridline-color: #e5e7eb;
    border: 1px solid #e5e7eb;
    border-radius: 4px;
    selection-background-color: #dbeafe;
    selection-color: #111827;
    outline: none;
}
QTableWidget::item, QTableView::item {
    padding: 3px 6px;
}
QListWidget::item, QListView::item {
    padding: 4px 6px;
}
QListView#recentList {
    background: transparent;
    border: none;
    alternate-background-color: transparent;
}
QHeaderView {
    background: transparent;
}
QHeaderView::section {
    background-color: #eef0f3;
    color: #1f2328;
    padding: 5px 8px;
    border: none;
    border-right: 1px solid #e5e7eb;
    border-bottom: 1px solid #d0d5dd;
    font-weight: 600;
}
QTableCornerButton::section {
    background-color: #eef0f3;
    border: none;
}
QSplitter::handle {
    background: transparent;
}

/* ---- menus and status bar ---- */
QMenuBar {
    background-color: #f3f4f6;
    color: #1f2328;
}
QMenuBar::item {
    background: transparent;
    padding: 4px 10px;
}
QMenuBar::item:selected {
    background-color: #dbeafe;
    border-radius: 4px;
}
QMenu {
    background-color: #ffffff;
    color: #1f2328;
    border: 1px solid #d0d5dd;
    padding: 4px;
}
QMenu::item {
    padding: 5px 26px 5px 22px;
    border-radius: 3px;
}
QMenu::item:selected {
    background-color: #dbeafe;
}
QMenu::separator {
    height: 1px;
    background: #e5e7eb;
    margin: 4px 6px;
}
QStatusBar {
    background-color: #e9ebef;
    color: #1f2328;
    border-top: 1px solid #d0d5dd;
}
QStatusBar QLabel {
    color: #1f2328;
    padding: 0 8px;
}
QStatusBar::item {
    border: none;
}

/* ---- scrolling ---- */
QScrollArea {
    border: none;
    background: transparent;
}
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 0;
}
QScrollBar::handle:vertical {
    background: #c3c8d0;
    min-height: 24px;
    border-radius: 5px;
}
QScrollBar::handle:vertical:hover {
    background: #a9afb9;
}
QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 0;
}
QScrollBar::handle:horizontal {
    background: #c3c8d0;
    min-width: 24px;
    border-radius: 5px;
}
QScrollBar::handle:horizontal:hover {
    background: #a9afb9;
}
QScrollBar::add-line, QScrollBar::sub-line {
    width: 0;
    height: 0;
}
QScrollBar::add-page, QScrollBar::sub-page {
    background: transparent;
}

/* ---- inputs never collapse below one text line, even in a small window ---- */
QLineEdit, QSpinBox, QComboBox, QDateTimeEdit {
    min-height: 20px;
}
QDateTimeEdit {
    background-color: #ffffff;
    color: #1f2328;
    border: 1px solid #c4c9d1;
    border-radius: 4px;
    padding: 4px 8px;
    selection-background-color: #dbeafe;
    selection-color: #111827;
}
QDateTimeEdit:focus {
    border: 1px solid #2563eb;
}
QDateTimeEdit:disabled {
    color: #6b7280;
}
QDateTimeEdit::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: center right;
    width: 22px;
    border: none;
}
QCalendarWidget QWidget#qt_calendar_navigationbar {
    background-color: #eef0f3;
}
QCalendarWidget QAbstractItemView:enabled {
    background-color: #ffffff;
    color: #1f2328;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
    outline: none;
}
QCalendarWidget QAbstractItemView:disabled {
    color: #6b7280;
}
QCalendarWidget QToolButton {
    color: #1f2328;
    background: transparent;
}
/* the area a tab puts inside a scroll area must not paint its own (different) background */
QScrollArea > QWidget > QWidget {
    background: transparent;
}

/* ---- Overview: synchronization card ---- */
QFrame#syncCard {
    background-color: #ffffff;
    border: 1px solid #e5e7eb;
    border-radius: 10px;
}
QLabel#syncPercent {
    font-size: 30pt;
    font-weight: 700;
}
QLabel#syncCaption {
    color: #6b7280;
    font-size: 10pt;
}
QLabel#blockTitle {
    font-size: 11pt;
    font-weight: 600;
}
QLabel#blockSub, QLabel#blockTime {
    color: #6b7280;
    font-size: 9pt;
}
QPushButton#manageBtn {
    background: transparent;
    border: none;
    color: #5b4bdb;
    font-weight: 600;
    padding: 4px 0;
    text-align: left;
}
QPushButton#manageBtn:hover {
    background: transparent;
    text-decoration: underline;
}
QPushButton#manageBtn:pressed {
    background: transparent;
}
BlockIcon {
    qproperty-circleColor: #eef2ff;
    qproperty-cubeColor: #5b4bdb;
    qproperty-lineColor: #e5e7eb;
}

/* ---- Information tab ---- */
QLabel#infoSection {
    font-weight: 700;
    padding-top: 8px;
}
QLabel#infoKey {
    color: #1f2328;
}
QLabel#infoHint {
    color: #6b7280;
}

/* ---- Overview: classic Balances box (a little larger, Total largest) ---- */
QGroupBox#balancesBox {
    font-size: 12pt;
}
QLabel#balanceCaption {
    font-size: 11pt;
}
QLabel#balanceValue {
    font-family: Consolas, "Cascadia Mono", "DejaVu Sans Mono", monospace;
    font-size: 12pt;
}
QLabel#balanceTotalCaption {
    font-size: 14pt;
    font-weight: 600;
}
QLabel#balanceTotal {
    font-family: Consolas, "Cascadia Mono", "DejaVu Sans Mono", monospace;
    font-size: 17pt;
    font-weight: 700;
}
"""

DARK_STYLE = """
/* ---- base ---- */
QMainWindow, QDialog, QWidget#toolsWindow {
    background-color: #26272b;
}
QWidget {
    color: #e4e6ea;
    font-family: "Segoe UI", sans-serif;
    font-size: 10pt;
}
QWidget:disabled {
    color: #6b6f78;
}
/* Plain containers and labels never draw their own box or background. */
QLabel {
    background: transparent;
    border: none;
    padding: 0;
}
QFrame {
    border: none;
}
QToolTip {
    background-color: #26272b;
    color: #e4e6ea;
    border: 1px solid #3a3c42;
    padding: 4px 6px;
}

/* ---- tabs ---- */
QTabWidget::pane {
    border: 1px solid #3a3c42;
    border-radius: 6px;
    background: #1f2023;
    top: -1px;
}
QTabBar {
    background: transparent;
}
QTabBar::tab {
    background: transparent;
    color: #9aa0aa;
    padding: 7px 16px;
    margin-right: 2px;
    border: none;
    border-bottom: 2px solid transparent;
}
QTabBar::tab:hover {
    color: #e4e6ea;
    background: #383a40;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}
QTabBar::tab:selected {
    color: #e4e6ea;
    border-bottom: 2px solid #2f6fdd;
}

QLabel#balanceLabel {
    font-size: 13pt;
    font-weight: 600;
    padding: 2px 0 6px 0;
}

QFrame#balanceSeparator {
    background-color: #3a3c42;
    border: none;
}

/* ---- group boxes ---- */
QGroupBox {
    background-color: #1f2023;
    border: 1px solid #2f3136;
    border-radius: 6px;
    margin-top: 12px;
    padding: 14px 10px 10px 10px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 4px;
    color: #9cc3f5;
}
QGroupBox QLabel {
    font-weight: normal;
}

/* ---- inputs ---- */
QLineEdit, QSpinBox, QComboBox, QTextEdit, QPlainTextEdit {
    background-color: #18191c;
    color: #e4e6ea;
    border: 1px solid #43454c;
    border-radius: 4px;
    padding: 4px 8px;
    selection-background-color: #264f78;
    selection-color: #ffffff;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QTextEdit:focus, QPlainTextEdit:focus {
    border: 1px solid #4c9aff;
}
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled {
    background-color: #2a2b2f;
    color: #6b6f78;
}
QLineEdit:read-only {
    background-color: #232427;
}
QComboBox QAbstractItemView {
    background-color: #18191c;
    color: #e4e6ea;
    border: 1px solid #3a3c42;
    selection-background-color: #264f78;
    selection-color: #ffffff;
    outline: none;
}
QRadioButton, QCheckBox {
    background: transparent;
    spacing: 8px;
}
QRadioButton::indicator, QCheckBox::indicator {
    width: 14px;
    height: 14px;
    background: #18191c;
    border: 1px solid #43454c;
}
QRadioButton::indicator {
    border-radius: 8px;
}
QCheckBox::indicator {
    border-radius: 3px;
}
QRadioButton::indicator:hover, QCheckBox::indicator:hover {
    border-color: #2f6fdd;
}
QRadioButton::indicator:checked {
    border-color: #2f6fdd;
    background: qradialgradient(cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5,
        stop:0 #2f6fdd, stop:0.5 #2f6fdd, stop:0.6 #18191c, stop:1 #18191c);
}
QCheckBox::indicator:checked {
    background: #2f6fdd;
    border-color: #2f6fdd;
}
QRadioButton::indicator:disabled, QCheckBox::indicator:disabled {
    background: #2a2b2f;
    border-color: #43454c;
}

/* ---- buttons: neutral by default, accent only for primary actions ---- */
QPushButton {
    background-color: #32343a;
    color: #e4e6ea;
    border: 1px solid #4a4d55;
    border-radius: 4px;
    padding: 3px 12px;
    min-height: 20px;
}
QPushButton:hover {
    background-color: #3b3e45;
    border-color: #4c9aff;
}
QPushButton:pressed {
    background-color: #2a2c31;
}
QPushButton:disabled {
    background-color: #2a2b2f;
    color: #6b6f78;
    border-color: #2f3136;
}
QPushButton:default, QPushButton#primaryBtn {
    background-color: #2f6fdd;
    color: #ffffff;
    border: 1px solid #2f6fdd;
    font-weight: 600;
}
QPushButton:default:hover, QPushButton#primaryBtn:hover {
    background-color: #3b7df0;
    border-color: #3b7df0;
}
QPushButton:default:pressed, QPushButton#primaryBtn:pressed {
    background-color: #2459b8;
}
QPushButton:default:disabled, QPushButton#primaryBtn:disabled {
    background-color: #2a2b2f;
    color: #6b6f78;
    border-color: #2f3136;
}
QPushButton#peerCloseBtn {
    background-color: transparent;
    color: #9aa0aa;
    border: none;
    font-size: 14pt;
    font-weight: bold;
    padding: 0 6px;
    min-height: 20px;
    max-width: 28px;
}
QPushButton#peerCloseBtn:hover {
    color: #f48771;
    background-color: #383a40;
}

/* ---- toggle buttons (Time lock / Hash lock / Block Height / UTC ...): the chosen one is solid accent ---- */
QPushButton:checked {
    background-color: #2f6fdd;
    color: #ffffff;
    border: 1px solid #2f6fdd;
}
QPushButton:checked:hover {
    background-color: #3b7df0;
    border-color: #3b7df0;
}
QPushButton:checked:pressed {
    background-color: #2459b8;
}
QPushButton:checked:disabled {
    background-color: #2b3f66;
    color: #7f8aa0;
    border-color: #2b3f66;
}

/* ---- tables and lists ---- */
QTableWidget, QTableView, QListWidget, QListView {
    background-color: #18191c;
    alternate-background-color: #232427;
    color: #e4e6ea;
    gridline-color: #2f3136;
    border: 1px solid #2f3136;
    border-radius: 4px;
    selection-background-color: #264f78;
    selection-color: #ffffff;
    outline: none;
}
QTableWidget::item, QTableView::item {
    padding: 3px 6px;
}
QListWidget::item, QListView::item {
    padding: 4px 6px;
}
QListView#recentList {
    background: transparent;
    border: none;
    alternate-background-color: transparent;
}
QHeaderView {
    background: transparent;
}
QHeaderView::section {
    background-color: #2c2e33;
    color: #e4e6ea;
    padding: 5px 8px;
    border: none;
    border-right: 1px solid #2f3136;
    border-bottom: 1px solid #3a3c42;
    font-weight: 600;
}
QTableCornerButton::section {
    background-color: #2c2e33;
    border: none;
}
QSplitter::handle {
    background: transparent;
}

/* ---- menus and status bar ---- */
QMenuBar {
    background-color: #26272b;
    color: #e4e6ea;
}
QMenuBar::item {
    background: transparent;
    padding: 4px 10px;
}
QMenuBar::item:selected {
    background-color: #264f78;
    border-radius: 4px;
}
QMenu {
    background-color: #26272b;
    color: #e4e6ea;
    border: 1px solid #3a3c42;
    padding: 4px;
}
QMenu::item {
    padding: 5px 26px 5px 22px;
    border-radius: 3px;
}
QMenu::item:selected {
    background-color: #264f78;
}
QMenu::separator {
    height: 1px;
    background: #2f3136;
    margin: 4px 6px;
}
QStatusBar {
    background-color: #2b2d32;
    color: #c9ccd2;
    border-top: 1px solid #3a3c42;
}
QStatusBar QLabel {
    color: #c9ccd2;
    padding: 0 8px;
}
QStatusBar::item {
    border: none;
}

/* ---- scrolling ---- */
QScrollArea {
    border: none;
    background: transparent;
}
QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 0;
}
QScrollBar::handle:vertical {
    background: #4a4d55;
    min-height: 24px;
    border-radius: 5px;
}
QScrollBar::handle:vertical:hover {
    background: #5d616a;
}
QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 0;
}
QScrollBar::handle:horizontal {
    background: #4a4d55;
    min-width: 24px;
    border-radius: 5px;
}
QScrollBar::handle:horizontal:hover {
    background: #5d616a;
}
QScrollBar::add-line, QScrollBar::sub-line {
    width: 0;
    height: 0;
}
QScrollBar::add-page, QScrollBar::sub-page {
    background: transparent;
}

/* ---- inputs never collapse below one text line, even in a small window ---- */
QLineEdit, QSpinBox, QComboBox, QDateTimeEdit {
    min-height: 20px;
}
QDateTimeEdit {
    background-color: #18191c;
    color: #e4e6ea;
    border: 1px solid #43454c;
    border-radius: 4px;
    padding: 4px 8px;
    selection-background-color: #264f78;
    selection-color: #ffffff;
}
QDateTimeEdit:focus {
    border: 1px solid #2f6fdd;
}
QDateTimeEdit:disabled {
    color: #9aa0aa;
}
QDateTimeEdit::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: center right;
    width: 22px;
    border: none;
}
QCalendarWidget QWidget#qt_calendar_navigationbar {
    background-color: #2b2d32;
}
QCalendarWidget QAbstractItemView:enabled {
    background-color: #18191c;
    color: #e4e6ea;
    selection-background-color: #2f6fdd;
    selection-color: #ffffff;
    outline: none;
}
QCalendarWidget QAbstractItemView:disabled {
    color: #9aa0aa;
}
QCalendarWidget QToolButton {
    color: #e4e6ea;
    background: transparent;
}
/* the area a tab puts inside a scroll area must not paint its own (different) background */
QScrollArea > QWidget > QWidget {
    background: transparent;
}

/* ---- Overview: synchronization card ---- */
QFrame#syncCard {
    background-color: #1f2023;
    border: 1px solid #2f3136;
    border-radius: 10px;
}
QLabel#syncPercent {
    font-size: 30pt;
    font-weight: 700;
}
QLabel#syncCaption {
    color: #9aa0aa;
    font-size: 10pt;
}
QLabel#blockTitle {
    font-size: 11pt;
    font-weight: 600;
}
QLabel#blockSub, QLabel#blockTime {
    color: #9aa0aa;
    font-size: 9pt;
}
QPushButton#manageBtn {
    background: transparent;
    border: none;
    color: #a39bff;
    font-weight: 600;
    padding: 4px 0;
    text-align: left;
}
QPushButton#manageBtn:hover {
    background: transparent;
    text-decoration: underline;
}
QPushButton#manageBtn:pressed {
    background: transparent;
}
BlockIcon {
    qproperty-circleColor: #2b2d3a;
    qproperty-cubeColor: #8b83f5;
    qproperty-lineColor: #2f3136;
}

/* ---- Information tab ---- */
QLabel#infoSection {
    font-weight: 700;
    padding-top: 8px;
}
QLabel#infoKey {
    color: #e4e6ea;
}
QLabel#infoHint {
    color: #9aa0aa;
}

/* ---- Overview: classic Balances box (a little larger, Total largest) ---- */
QGroupBox#balancesBox {
    font-size: 12pt;
}
QLabel#balanceCaption {
    font-size: 11pt;
}
QLabel#balanceValue {
    font-family: Consolas, "Cascadia Mono", "DejaVu Sans Mono", monospace;
    font-size: 12pt;
}
QLabel#balanceTotalCaption {
    font-size: 14pt;
    font-weight: 600;
}
QLabel#balanceTotal {
    font-family: Consolas, "Cascadia Mono", "DejaVu Sans Mono", monospace;
    font-size: 17pt;
    font-weight: 700;
}
"""


_DARK_MODE = False


def is_dark() -> bool:
    """True while the dark theme is the one applied (the stylesheet does not change the palette, so ask here)."""
    return _DARK_MODE


def apply_theme(app, dark_mode: bool):
    """Apply light or dark theme to the QApplication."""
    global _DARK_MODE
    _DARK_MODE = bool(dark_mode)
    app.setStyleSheet(DARK_STYLE if dark_mode else LIGHT_STYLE)
    # widgets that style themselves (the Inbox) re-colour themselves for the new theme
    for widget in app.allWidgets():
        handler = getattr(widget, "on_theme_changed", None)
        if callable(handler):
            try:
                handler()
            except Exception:
                pass  # a widget that cannot re-colour itself must never stop the theme from being applied
