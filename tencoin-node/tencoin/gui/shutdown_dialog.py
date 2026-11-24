"""
Shutdown progress dialog — safe node stop before exit.
"""

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QLabel, QProgressBar, QPushButton, QHBoxLayout,
    )
    from PyQt5.QtCore import Qt, QThread, pyqtSignal
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False


if QT_AVAILABLE:

    class ShutdownWorker(QThread):
        progress = pyqtSignal(str, int)
        finished_ok = pyqtSignal(bool)

        def __init__(self, controller):
            super().__init__()
            self.controller = controller

        def run(self):
            def on_progress(msg, pct):
                self.progress.emit(msg, pct)

            ok = self.controller.shutdown_gracefully(on_progress)
            self.finished_ok.emit(ok)


    class ShutdownDialog(QDialog):
        """Window shown while the node shuts down safely.

        It is meant to be created WITHOUT a parent: a window with a parent is owned by it, and on
        Windows an owned window always stays on top of its owner and follows it (hidden, minimized...).
        This one must be a window of its own, like Bitcoin Core's shutdown window.
        """

        def __init__(self, controller, parent=None):
            super().__init__(parent)
            self.controller = controller
            self._success = False
            self._may_close = False      # only a finished (or forced) shutdown lets the window go

            self.setWindowTitle("Shutting down Tencoin Core")
            self.setModal(True)
            self.setFixedSize(480, 160)
            # a plain top-level window with a title bar and no buttons (no close/minimize/maximize)
            self.setWindowFlags(Qt.Window | Qt.CustomizeWindowHint | Qt.WindowTitleHint)

            layout = QVBoxLayout(self)
            self.message_label = QLabel(
                "Please wait while Tencoin Core saves data and disconnects from the network.\n"
                "Do not force-close — this prevents database corruption."
            )
            self.message_label.setWordWrap(True)
            layout.addWidget(self.message_label)

            self.status_label = QLabel("Preparing shutdown…")
            layout.addWidget(self.status_label)

            self.progress_bar = QProgressBar()
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(0)
            layout.addWidget(self.progress_bar)

            btn_row = QHBoxLayout()
            btn_row.addStretch()
            self.cancel_btn = QPushButton("Force quit (unsafe)")
            self.cancel_btn.clicked.connect(self._force_quit)
            btn_row.addWidget(self.cancel_btn)
            layout.addLayout(btn_row)

            self.worker = ShutdownWorker(controller)
            self.worker.progress.connect(self._on_progress)
            self.worker.finished_ok.connect(self._on_finished)
            self.worker.start()

        def _on_progress(self, message: str, percent: int):
            self.status_label.setText(message)
            self.progress_bar.setValue(percent)

        def _on_finished(self, ok: bool):
            self._success = ok
            self.progress_bar.setValue(100)
            self.status_label.setText(
                "Shutdown complete." if ok else "Shutdown finished with warnings."
            )
            self.cancel_btn.setEnabled(False)
            self.worker.wait(3000)       # the worker is just returning; never quit with it still running
            self._may_close = True
            self.accept()

        def _force_quit(self):
            try:
                self.controller.stop()
            except Exception:
                pass
            self._success = False
            self._may_close = True
            self.reject()

        def reject(self):
            # Esc must not close the window (and so quit the application) in the middle of the shutdown.
            if self._may_close:
                super().reject()

        def closeEvent(self, event):
            if self._may_close:
                super().closeEvent(event)
            else:
                event.ignore()

        @property
        def success(self) -> bool:
            return self._success
