"""
The shared window of Information, Peers, Mempool and Console (Windows menu).

One independent top-level window with a tab for each page. Clicking Information, Peers, Mempool or
Console in the Windows menu opens this window on that tab (or, if it is already open, just switches
to the tab and brings the window to the front). It works the same way as the Sign / Verify Message
window under File.

The window has NO parent. A top-level window that has a parent is an "owned" window; on Windows an
owned window always stays on top of its owner, so the main window could not be brought to the front.
MainWindow keeps the reference that stops this window being garbage-collected and hides it when the
program exits.
"""

try:
    from PyQt5.QtWidgets import QWidget, QVBoxLayout, QTabWidget
    from PyQt5.QtCore import Qt
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

WINDOW_TITLE = "Tencoin Core - Debug window"


class ToolsWindow(QWidget):
    def __init__(self, pages, size=(1000, 640), icon=None):
        """pages: [(key, title, widget, on_show_callable_or_None), ...] in tab order."""
        super().__init__(None, Qt.Window)
        # The stylesheets colour this window's background through this name; without it a plain
        # top-level QWidget keeps the system's light background, and in the dark theme the light-grey
        # tab titles (Information, Peers, Mempool, Console) almost disappear on it.
        self.setObjectName("toolsWindow")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setWindowTitle(WINDOW_TITLE)
        if icon:
            self.setWindowIcon(icon)
        self.setMinimumSize(720, 460)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        self._keys = []
        self._on_show = {}
        for key, title, widget, on_show in pages:
            self._keys.append(key)
            self._on_show[key] = on_show
            self.tabs.addTab(widget, title)
        self.resize(*size)
        self.tabs.currentChanged.connect(self._tab_changed)

    # ------------------------------------------------------------------ API
    def keys(self):
        return list(self._keys)

    def current_key(self) -> str:
        index = self.tabs.currentIndex()
        return self._keys[index] if 0 <= index < len(self._keys) else ""

    def visible_key(self) -> str:
        """The page being looked at right now ('' while the window is hidden)."""
        return self.current_key() if self.isVisible() else ""

    def open(self, key: str):
        """Show the window on the tab `key` and bring it to the front."""
        if key not in self._keys:
            raise KeyError(key)
        self.tabs.blockSignals(True)               # activate once, below, not twice
        self.tabs.setCurrentIndex(self._keys.index(key))
        self.tabs.blockSignals(False)
        self.show()
        if self.isMinimized():
            self.showNormal()
        self.raise_()
        self.activateWindow()
        self._activate(key)

    # ------------------------------------------------------------------ internals
    def _tab_changed(self, index: int):
        if self.isVisible() and 0 <= index < len(self._keys):
            self._activate(self._keys[index])

    def _activate(self, key: str):
        callback = self._on_show.get(key)
        if callback:
            callback()
