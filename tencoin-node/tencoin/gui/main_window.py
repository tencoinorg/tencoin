"""
Main window for Tencoin Core GUI
"""

import json
from datetime import datetime
from pathlib import Path

try:
    from PyQt5.QtWidgets import (
        QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QTabWidget,
        QLabel, QPushButton, QFormLayout, QFrame, QApplication,
        QMessageBox, QAction, QStatusBar, QTableWidget, QTableWidgetItem,
        QHeaderView, QGroupBox, QSplitter, QTextEdit, QGridLayout,
        QFileDialog,
    )
    from PyQt5.QtCore import Qt, QTimer, QThread, pyqtSignal
    from PyQt5.QtGui import QFont
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

import shutil

from .console_widget import ConsoleWidget
from .peers_widget import PeersWidget
from .settings_dialog import SettingsDialog
from .wallet_dialogs import (
    CreateWalletDialog, OpenWalletDialog, ChooseWalletDialog, MnemonicDialog, _friendly_open_error,
)
from .restore_dialogs import (
    RestoreFromFileDialog, RestoreFromPhraseDialog, RestoreFromPrivateKeyDialog, run_with_progress,
)
from .inbox_widget import InboxWidget
from .message_dialog import MessageDialog, TAB_SIGN, TAB_VERIFY
from .tools_window import ToolsWindow
from .utxo_dialog import UtxosDialog
from .secrets_dialog import SecretsDialog
from .history_widgets import RecentTransactionsBox, TransactionsWidget
from .receive_widget import ReceiveWidget
from .send_widget import SendWidget
from .overview_widgets import SyncCard, STATE_SYNCING, STATE_RUNNING
from .info_widget import InformationWidget
from .about_dialog import AboutDialog
from .themes import apply_theme
from .resources import get_app_icon
from ..utils.constants import TENOS_PER_TEC
from ..utils import units
from ..wallet import wallet_path, tcb, hd_wallet
from ..wallet import restore as wallet_restore
from ..wallet import imported as wallet_imported
from ..wallet import privkey as wallet_privkey
from ..wallet import rescan as wallet_rescan
from ..wallet import history as wallet_history
from ..wallet.balances import overview_balances
from ..wallet.timelock import chain_reference


class NodeThread(QThread):
    status_update = pyqtSignal(dict)
    error_occurred = pyqtSignal(str)

    def __init__(self, node_controller):
        super().__init__()
        self.node_controller = node_controller
        self.running = True

    def run(self):
        try:
            while self.running:
                self.status_update.emit(self.node_controller.get_status())
                self.msleep(2000)
        except Exception as e:
            self.error_occurred.emit(str(e))

    def stop(self):
        self.running = False


class MainWindow(QMainWindow):
    # Emitted (from any thread) when the node is asked to shut down: the "stop" RPC / console command,
    # Ctrl+C or SIGTERM in the terminal. The shutdown itself always runs on the GUI thread.
    shutdown_requested = pyqtSignal()

    def __init__(self, node_controller=None, data_dir: str = "data"):
        if not QT_AVAILABLE:
            raise ImportError("PyQt5 is required for GUI mode")

        super().__init__()
        self.node_controller = node_controller
        # the display unit (Settings > Display) must be known before any widget formats an amount
        if node_controller is not None and getattr(node_controller, "config", None):
            units.set_unit(node_controller.config.get(units.CONFIG_KEY, units.DEFAULT_UNIT))
        self.data_dir = Path(node_controller.data_dir if node_controller else data_dir)
        self.node_thread = None
        self._current_wallet = None  # decrypted payload dict of the last created/opened wallet (see current_wallet)
        self._message_window = None  # the Sign / Verify Message window (created the first time it is opened)
        self._shutting_down = False
        # keeps the open wallet's transaction history (.tch) up to date, from the chain and the mempool
        self.history = wallet_history.HistoryWorker(lambda: self.node_controller)

        self.setWindowTitle("Tencoin Core")
        self.setMinimumSize(960, 640)
        self.resize(1050, 720)

        icon = get_app_icon()
        if icon:
            self.setWindowIcon(icon)

        self._setup_menu_bar()
        self._setup_status_bar()
        self._setup_central_widget()
        self._setup_timers()

        if self.node_controller:
            self._start_node_thread()
            self._apply_saved_theme()
        self.history.start()

    @staticmethod
    def _wallet_identity(wallet):
        """Which wallet this is (opening the same wallet again gives a new dict, but the same wallet)."""
        if not wallet:
            return None
        return wallet.get("_tcb_path") or wallet.get("_name")

    @property
    def current_wallet(self):
        return self._current_wallet

    @current_wallet.setter
    def current_wallet(self, wallet):
        previous = self._current_wallet
        self._current_wallet = wallet
        history_worker = getattr(self, "history", None)
        if history_worker is not None and (
                self._wallet_identity(previous) != self._wallet_identity(wallet) or wallet is None
                or (wallet or {}).get("_tcb_path") != (previous or {}).get("_tcb_path")):
            history_worker.set_wallet(wallet)
            if hasattr(self, "overview_tab"):
                self.refresh_history_views(force=True)
        if previous and self._wallet_identity(previous) != self._wallet_identity(wallet):
            window = getattr(self, "_message_window", None)
            if window is not None:
                window.on_wallet_changed()
        if wallet:
            # a wallet was opened / created / restored: have its saved secrets checked against the chain
            watcher = getattr(self.node_controller, "secret_watcher", None)
            if watcher is not None:
                try:
                    watcher.request_reconcile()
                except Exception:
                    pass

    def _apply_saved_theme(self):
        if self.node_controller and self.node_controller.config:
            apply_theme(QApplication.instance(), bool(self.node_controller.config.get("gui_dark_mode", False)))
            units.set_unit(self.node_controller.config.get(units.CONFIG_KEY, units.DEFAULT_UNIT))

    def _apply_display_unit(self, unit_name=None):
        """Switch the unit amounts are shown in and redraw everything that shows an amount."""
        if unit_name is not None:
            units.set_unit(unit_name)
        self.mempool_table.setHorizontalHeaderItem(2, QTableWidgetItem(f"Fee ({units.unit_label()})"))
        self._refresh_balances()
        self._refresh_mempool()
        for name in ("recent_box", "history_tab", "transactions_tab"):
            widget = getattr(self, name, None)
            if widget is not None and hasattr(widget, "refresh"):
                try:
                    widget.refresh(force=True)
                except Exception:
                    pass
        for name in ("send_tab", "receive_tab"):
            widget = getattr(self, name, None)
            if widget is not None and hasattr(widget, "refresh_units"):
                try:
                    widget.refresh_units()
                except Exception:
                    pass

    def _setup_menu_bar(self):
        menubar = self.menuBar()
        file_menu = menubar.addMenu("&File")
        wallet_menu = file_menu.addMenu("Wallet")
        wallet_menu.addAction("Create", self._wallet_create)
        wallet_menu.addAction("Open Wallet", self._wallet_open)
        restore_menu = wallet_menu.addMenu("Restore Wallet")
        restore_menu.addAction("Restore from file", self._wallet_restore_from_file)
        restore_menu.addAction("Restore from Recovery Phrase", self._wallet_restore_from_phrase)
        restore_menu.addAction("Restore from private key", self._wallet_restore_from_private_key)
        wallet_menu.addAction("Rescan", self._wallet_rescan)
        wallet_menu.addAction("Export backup file", self._wallet_export_backup)
        wallet_menu.addAction("Export Mnemonic", self._wallet_export_mnemonic)
        file_menu.addAction("UTXOs", self._open_utxos)
        file_menu.addAction("My Secrets", self._open_my_secrets)
        file_menu.addSeparator()
        file_menu.addAction("Sign Message", self._open_sign_message)
        file_menu.addAction("Verify Message", self._open_verify_message)
        file_menu.addSeparator()
        file_menu.addAction("Settings...", self._open_settings)
        file_menu.addSeparator()
        exit_action = QAction("E&xit", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        windows_menu = menubar.addMenu("&Windows")
        for key, text in (("information", "Information"), ("peers", "Peers"),
                          ("mempool", "Mempool"), ("console", "Console")):
            windows_menu.addAction(text, lambda checked=False, k=key: self._open_window(k))
        help_menu = menubar.addMenu("&Help")
        help_menu.addAction("&About Tencoin Core", self._show_about)

    def _setup_status_bar(self):
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_label = QLabel("Starting...")
        self.status_bar.addWidget(self.status_label)
        self.blocks_label = QLabel("Blocks: 0")
        self.status_bar.addPermanentWidget(self.blocks_label)
        self.connections_status = QLabel("Connections: 0")
        self.status_bar.addPermanentWidget(self.connections_status)

    def _setup_central_widget(self):
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        self.tab_widget = QTabWidget()

        self.overview_tab = self._create_overview_tab()
        self.tab_widget.addTab(self.overview_tab, "Overview")

        # Information, Peers, Mempool and Console are windows (Windows menu), not tabs
        self.info_tab = InformationWidget(self.node_controller)
        self.peers_tab = PeersWidget(self.node_controller)
        self.mempool_tab = self._create_mempool_tab()
        self.console_tab = ConsoleWidget(self.node_controller)
        self.console_tab.wallet_provider = lambda: self.current_wallet   # for the console-only getxpub / importprivkey
        self.console_tab.data_dir_provider = lambda: self.data_dir
        self.console_tab.utxo_set_provider = (
            lambda: self.node_controller.blockchain.utxo_set if self.node_controller else None)
        self.console_tab.wallet_updated = self._on_wallet_key_imported   # importprivkey changed the open wallet
        # One independent window (no parent) with a tab for each of the four pages; the Windows menu opens it
        # on the tab that was clicked.
        self.tools_window = ToolsWindow([
            ("information", "Information", self.info_tab, self.info_tab.refresh),
            ("peers", "Peers", self.peers_tab, self.peers_tab.refresh_peers),
            ("mempool", "Mempool", self.mempool_tab, self._refresh_mempool),
            ("console", "Console", self.console_tab, self.console_tab.focus_input),
        ], (1000, 640), get_app_icon())

        self.receive_tab = ReceiveWidget(self)
        self.tab_widget.addTab(self.receive_tab, "Receive")

        self.send_tab = SendWidget(self)
        self.tab_widget.addTab(self.send_tab, "Send")

        self.transactions_tab = TransactionsWidget(self)
        self.tab_widget.addTab(self.transactions_tab, "Transactions")

        self.inbox_tab = InboxWidget(self)
        self._inbox_tab_index = self.tab_widget.addTab(self.inbox_tab, "Inbox")
        self.inbox_tab.unreadChanged.connect(self._on_inbox_unread)

        layout.addWidget(self.tab_widget)

    def _open_window(self, key: str):
        self.tools_window.open(key)

    def _window_visible(self, key: str) -> bool:
        """True while the shared window is on screen AND showing the tab `key` (hidden tabs are not refreshed)."""
        window = getattr(self, "tools_window", None)
        return window is not None and window.visible_key() == key

    def _mempool_item(self, text: str) -> QTableWidgetItem:
        item = QTableWidgetItem(str(text))
        item.setFlags(Qt.ItemIsSelectable | Qt.ItemIsEnabled)
        return item

    def _show_information_tab(self):
        self._open_window("information")

    def _create_overview_tab(self) -> QWidget:
        tab = QWidget()
        grid = QGridLayout(tab)
        grid.setContentsMargins(16, 16, 16, 16)
        grid.setSpacing(16)

        self.sync_card = SyncCard()
        self.sync_card.manage_clicked.connect(self._show_information_tab)

        # Left column: the balances, and under them the recent transactions, which take ALL the height that is
        # left (they show as many rows as fit, see RecentTransactionsBox). Right column: the synchronization
        # card over the full height. Nothing is stacked below the tall card, so in a small window the boxes
        # can no longer run into each other.
        self.recent_box = RecentTransactionsBox(self)
        grid.addWidget(self._create_balances_box(), 0, 0, Qt.AlignTop)
        grid.addWidget(self.recent_box, 1, 0)
        grid.addWidget(self.sync_card, 0, 1, 2, 1, Qt.AlignTop)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setRowStretch(0, 0)
        grid.setRowStretch(1, 1)
        return tab

    def _create_balances_box(self) -> QGroupBox:
        box = QGroupBox("Balances")
        box.setObjectName("balancesBox")
        grid = QGridLayout(box)
        grid.setContentsMargins(18, 22, 18, 18)
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(12)
        grid.setColumnStretch(0, 0)
        grid.setColumnStretch(1, 0)
        grid.setColumnStretch(2, 1)  # spare width goes to the right, so labels and amounts stay together

        self.available_label = QLabel(self._format_tec(0))
        self.pending_label = QLabel(self._format_tec(0))
        self.locked_label = QLabel(self._format_tec(0))
        self.total_label = QLabel(self._format_tec(0))
        for value in (self.available_label, self.pending_label, self.locked_label):
            value.setObjectName("balanceValue")
        self.total_label.setObjectName("balanceTotal")
        for value in (self.available_label, self.pending_label, self.locked_label, self.total_label):
            value.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            value.setMinimumWidth(260)  # fixed width + right alignment keeps the decimals in one column
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)

        def caption(text, name="balanceCaption"):
            label = QLabel(text)
            label.setObjectName(name)
            return label

        separator = QFrame()
        separator.setObjectName("balanceSeparator")
        separator.setFixedHeight(1)

        locked_caption = caption("Locked:")
        locked_caption.setToolTip(
            "Coins in your wallet that cannot be spent yet: time-lock coins whose block height / time "
            "has not been reached (they become Available by themselves), hash-lock coins whose "
            "secret you have not entered yet (File > UTXOs > Spend), and dual-lock coins until the "
            "time has been reached AND you have entered the secret.")
        self.locked_label.setToolTip(locked_caption.toolTip())

        grid.addWidget(caption("Available:"), 0, 0)
        grid.addWidget(self.available_label, 0, 1)
        grid.addWidget(caption("Pending:"), 1, 0)
        grid.addWidget(self.pending_label, 1, 1)
        grid.addWidget(locked_caption, 2, 0)
        grid.addWidget(self.locked_label, 2, 1)
        grid.addWidget(separator, 3, 0, 1, 2)
        grid.addWidget(caption("Total:", "balanceTotalCaption"), 4, 0)
        grid.addWidget(self.total_label, 4, 1)
        return box

    @staticmethod
    def _format_tec(teno: int) -> str:
        """Teno -> text in the unit chosen in Settings > Display (name kept for old callers)."""
        return units.format_amount(teno)


    def _refresh_balances(self):
        if not self.node_controller:
            return
        try:
            blockchain = self.node_controller.blockchain
            height, block_time = chain_reference(blockchain)  # what time locks are judged against
            available, pending, locked, total = overview_balances(
                self.data_dir,
                self.current_wallet,
                blockchain.utxo_set,
                self.node_controller.mempool,
                height, block_time,
            )
        except Exception:
            return  # best-effort; keep the last values shown
        self.available_label.setText(self._format_tec(available))
        self.pending_label.setText(self._format_tec(pending))
        self.locked_label.setText(self._format_tec(locked))
        self.total_label.setText(self._format_tec(total))

    def _create_mempool_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        info = QHBoxLayout()
        self.mempool_count_label = QLabel("Transactions: 0")
        self.mempool_size_label = QLabel("Size: 0 KB")
        self.mempool_fee_label = QLabel("Min fee: 0")
        info.addWidget(self.mempool_count_label)
        info.addWidget(self.mempool_size_label)
        info.addWidget(self.mempool_fee_label)
        info.addStretch()
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self._refresh_mempool)
        info.addWidget(refresh)
        layout.addLayout(info)
        self.mempool_table = QTableWidget()
        self.mempool_table.setColumnCount(4)
        self.mempool_table.setHorizontalHeaderLabels(["TXID", "Size (bytes)", f"Fee ({units.unit_label()})", "Time"])
        self.mempool_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.mempool_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.mempool_table.setAlternatingRowColors(True)
        self.mempool_table.setFont(QFont("Consolas", 9))
        mh = self.mempool_table.horizontalHeader()
        mh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        mh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        mh.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        mh.setSectionResizeMode(3, QHeaderView.Stretch)
        layout.addWidget(self.mempool_table)
        return tab

    def _setup_timers(self):
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self._periodic_refresh)
        self.update_timer.start(5000)

        # a light poll (a few times per second) keeps the synchronization percent and the
        # block list live; the heavier status snapshot above only runs every few seconds
        self._last_tip = None
        self.sync_timer = QTimer()
        self.sync_timer.timeout.connect(self._poll_sync)
        self.sync_timer.start(250)

        self.shutdown_requested.connect(self._begin_shutdown, Qt.QueuedConnection)
        self._watch_node_shutdown_requests()

    def _watch_node_shutdown_requests(self):
        if self.node_controller:
            self.node_controller.add_shutdown_listener(self.shutdown_requested.emit)

    def _start_node_thread(self):
        self.node_thread = NodeThread(self.node_controller)
        self.node_thread.status_update.connect(self._on_status_update)
        self.node_thread.error_occurred.connect(self._on_node_error)
        self.node_thread.start()

    def _sync_current_wallet(self):
        wallet = self.current_wallet
        if not wallet or not wallet.get("_tcb_path") or not self.node_controller:
            return
        try:
            conn = tcb.open_tcb(wallet["_tcb_path"])
            try:
                hd_wallet.sync_wallet(conn, self.node_controller.blockchain.utxo_set)
            finally:
                conn.close()
        except Exception:
            pass  # best-effort; a sync hiccup shouldn't interrupt the GUI
        if hasattr(self, "receive_tab"):
            self.receive_tab.refresh()
        if hasattr(self, "send_tab"):
            self.send_tab.refresh()
        if hasattr(self, "inbox_tab"):
            self.inbox_tab.tick()

    def _on_inbox_unread(self, count: int):
        self.tab_widget.setTabText(self._inbox_tab_index, f"Inbox ({count})" if count else "Inbox")

    def refresh_history_views(self, force: bool = False):
        """Re-read the .tch into the Overview box and the Transactions tab (only when something changed)."""
        for name in ("recent_box", "transactions_tab"):
            widget = getattr(self, name, None)
            if widget is None:
                continue
            try:
                widget.refresh(force)
            except Exception:
                pass            # best-effort, like the balances

    def _periodic_refresh(self):
        self._sync_current_wallet()
        self._refresh_balances()
        self.refresh_history_views()
        if self.node_controller:
            self._on_status_update(self.node_controller.get_status())
        if self._window_visible("peers"):
            self.peers_tab.refresh_peers()
        if self._window_visible("mempool"):
            self._refresh_mempool()

    def _poll_sync(self):
        """Fast, cheap refresh of the Overview's synchronization card."""
        if not self.node_controller:
            return
        try:
            info = self.node_controller.get_sync_progress()
        except Exception:
            return
        syncing = bool(info["syncing"])
        self.sync_card.set_progress(99.99 if syncing and info["progress"] >= 0.9999 else info["progress"] * 100.0)
        self.sync_card.set_state(STATE_SYNCING if syncing else STATE_RUNNING)
        self.refresh_history_views()          # cheap: re-reads the .tch only when it, or the tip, changed
        tip = (info["height"], info["tip_hash"])
        if tip != self._last_tip:
            self._last_tip = tip
            self._refresh_recent_blocks(info["height"])

    def _on_status_update(self, status: dict):
        height = status.get("height", 0)
        syncing = bool(status.get("syncing"))
        conn = status.get("connections", 0)

        # status bar
        self.status_label.setText("Synchronizing with network\u2026" if syncing else "Node running")
        self.connections_status.setText(f"Connections: {conn}")
        self.blocks_label.setText(f"Blocks: {height:,}")

        self.sync_card.refresh_times()  # "3 minutes ago" keeps counting

        # Information window (only while it is on screen)
        if self._window_visible("information"):
            self.info_tab.refresh(status)

        self.mempool_count_label.setText(f"Transactions: {status.get('mempool_count', 0)}")
        self.mempool_size_label.setText(f"Size: {status.get('mempool_size_kb', 0)} KB")

    def _refresh_recent_blocks(self, height: int):
        """The newest blocks (height, hash, transaction count, time) for the Overview card."""
        if not self.node_controller or height < 0:
            return
        blockchain = self.node_controller.blockchain
        blocks = []
        for h in range(height, max(height - 3, -1), -1):
            block = blockchain.get_block_at_height(h)
            if block is None:
                break
            blocks.append((h, block.hash(), block.get_transaction_count(), block.header.timestamp))
        self.sync_card.set_blocks(blocks)

    def _refresh_mempool(self):
        if not self.node_controller:
            return
        try:
            info = self.node_controller.rpc_call("getmempoolinfo", {})
            if isinstance(info, dict) and not info.get("error"):
                self.mempool_count_label.setText(f"Transactions: {info.get('size', 0)}")
                self.mempool_size_label.setText(f"Size: {info.get('bytes', 0) // 1024} KB")
                self.mempool_fee_label.setText(f"Min fee: {info.get('mempoolminfee', 0)}")
            txs = self.node_controller.rpc_call("getrawmempool", {"verbose": True})
            if isinstance(txs, dict) and txs.get("error"):
                return
            items = txs if isinstance(txs, dict) else {}
            self.mempool_table.setRowCount(len(items))
            for row, (txid, meta) in enumerate(items.items()):
                self.mempool_table.setItem(row, 0, self._mempool_item(txid))
                self.mempool_table.setItem(row, 1, self._mempool_item(meta.get("size", 0)))
                self.mempool_table.setItem(row, 2, self._mempool_item(units.format_number(round(float(meta.get('fee', 0) or 0) * TENOS_PER_TEC))))
                ts = meta.get("time", 0)
                tstr = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "—"
                self.mempool_table.setItem(row, 3, self._mempool_item(tstr))
        except Exception:
            pass

    def _wallet_create(self):
        dialog = CreateWalletDialog(self.data_dir, self)
        if not dialog.exec_() or not dialog.created:
            return
        self.current_wallet = dict(dialog.created)
        self._refresh_balances()
        self.inbox_tab.refresh()
        self.status_label.setText(f"Wallet '{dialog.created['name']}' created")
        QMessageBox.information(
            self, "Wallet Created",
            f"Wallet \"{dialog.created['name']}\" was created.\n\n"
            f"Use File \u2192 Wallet \u2192 Export Mnemonic to back up its recovery phrase.",
        )

    def close_open_wallet(self):
        """Close the wallet that is open (File > Wallet > Open Wallet > Rename / Delete need its files free)."""
        self.current_wallet = None
        self._refresh_balances()
        for tab in (self.receive_tab, self.send_tab):
            tab.refresh()
        self.inbox_tab.refresh()
        self.status_label.setText("Wallet closed")

    def _wallet_open(self):
        dialog = OpenWalletDialog(self.data_dir, self, main_window=self)
        if not dialog.exec_() or not dialog.opened:
            return
        self.current_wallet = dialog.opened
        self._refresh_balances()
        self.inbox_tab.refresh()
        name = dialog.opened.get("_name", "")
        self.status_label.setText(f"Wallet '{name}' opened")
        QMessageBox.information(self, "Wallet Opened", f"Wallet \"{name}\" is now open.")

    # ------------------------------------------------------------ restore
    def _wallet_restore_from_file(self):
        dialog = RestoreFromFileDialog(self, start_dir=self.data_dir)
        if not dialog.exec_() or not dialog.params:
            return
        p = dialog.params
        self._run_restore(
            lambda scan_fn, utxo_set, progress, cancel: wallet_restore.restore_from_file(
                self.data_dir, p.tcw, p.password, scan_fn, utxo_set,
                tcb_source=p.tcb, progress=progress, cancel=cancel),
            needs_scan=not p.tcb,
        )

    def _wallet_restore_from_phrase(self):
        dialog = RestoreFromPhraseDialog(self)
        if not dialog.exec_() or not dialog.params:
            return
        p = dialog.params
        self._run_restore(
            lambda scan_fn, utxo_set, progress, cancel: wallet_restore.restore_from_mnemonic(
                self.data_dir, p.name, p.password, p.phrase, scan_fn, utxo_set,
                progress=progress, cancel=cancel),
            needs_scan=True,
        )

    def _wallet_restore_from_private_key(self):
        dialog = RestoreFromPrivateKeyDialog(self)
        if not dialog.exec_() or not dialog.params:
            return
        p = dialog.params
        # no scan: the wallet has one known address, whose coins are read straight from the UTXO set
        self._run_restore(
            lambda scan_fn, utxo_set, progress, cancel: wallet_imported.restore_from_private_key(
                self.data_dir, p.name, p.password, p.private_key, p.addr_type, utxo_set,
                progress=progress, cancel=cancel),
            needs_scan=False,
        )

    def _on_wallet_key_imported(self, wallet: dict):
        """importprivkey (console) saved a key into the open wallet: switch to the updated wallet and refresh."""
        self.current_wallet = wallet
        self._refresh_balances()
        for tab in ("receive_tab", "send_tab"):
            if hasattr(self, tab):
                getattr(self, tab).refresh()
        self.inbox_tab.refresh()

    def _run_restore(self, make_task, needs_scan: bool):
        """Run a restore in the background, then open the restored wallet and report what was found."""
        if not self.node_controller:
            QMessageBox.warning(
                self, "Restore Wallet",
                "The node is not running. Restoring a wallet needs the node's blockchain data "
                "(to scan for addresses and to find your UTXOs).")
            return
        if needs_scan and not self.node_controller.is_fully_synced():
            answer = QMessageBox.question(
                self, "Node Not Synchronized",
                "The node is still synchronizing with the network. Addresses used in blocks the "
                "node has not downloaded yet cannot be found, so the restored wallet could be "
                "incomplete.\n\nIt is best to wait until the node is fully synchronized.\n\n"
                "Restore anyway?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                return

        scan_fn = wallet_restore.make_rpc_scan_fn(self.node_controller)
        utxo_set = self.node_controller.blockchain.utxo_set
        result, error = run_with_progress(
            self, "Restoring Wallet",
            lambda progress, cancel: make_task(scan_fn, utxo_set, progress, cancel))

        if error is not None:
            if isinstance(error, wallet_restore.RestoreCancelled):
                self.status_label.setText("Restore cancelled")
                return
            QMessageBox.critical(self, "Restore Failed", _friendly_open_error(error))
            return

        # next step of a restore: look through the WHOLE blockchain for what the restored addresses sent and
        # received, and keep it in the wallet's history (.tch), so the history is complete from the start
        history_note = self._build_history(result.wallet.get("_tcb_path"), result.wallet.get("_tch_path"))

        self.current_wallet = result.wallet
        self._refresh_balances()
        if hasattr(self, "receive_tab"):
            self.receive_tab.refresh()
        if hasattr(self, "send_tab"):
            self.send_tab.refresh()
        self.inbox_tab.refresh()
        self.refresh_history_views(force=True)
        self.status_label.setText(f"Wallet '{result.name}' restored")
        QMessageBox.information(self, "Wallet Restored", result.describe() + history_note)

    def _build_history(self, tcb_path, tch_path) -> str:
        """
        Scan the whole chain for the wallet (progress window, cancellable) and fill its .tch.
        Returns a line for the final message. A cancelled or failed scan is not fatal: the history worker
        continues from the chain as soon as the wallet is open.
        """
        if not tcb_path or not tch_path or not self.node_controller:
            return ""
        node = self.node_controller
        result, error = run_with_progress(
            self, "Building Transaction History",
            lambda progress, cancel: wallet_history.rebuild_history(
                node.blockchain, node.mempool, node.blockchain.utxo_set, tcb_path, tch_path,
                progress=progress, cancel=cancel))
        if error is not None:
            if isinstance(error, wallet_history.HistoryCancelled):
                return "\nThe transaction history scan was cancelled; it continues in the background."
            return f"\nThe transaction history could not be built yet ({error}); it is retried in the background."
        return f"\nTransaction history: {wallet_history.count_in_file(tch_path):,} transaction(s) found on the blockchain."

    # ------------------------------------------------------------ rescan
    def _wallet_rescan(self):
        """
        Rescan: look the blockchain up again for every address of the wallet's HD tree and merge
        what is found into the wallet's .tcb (nothing is removed or renamed). Finds coins that
        were sent to addresses the wallet never created itself. Needs no password: the xpubs
        come from the .tcb.
        """
        if not self.node_controller:
            QMessageBox.warning(
                self, "Rescan Wallet",
                "The node is not running. A rescan needs the node's blockchain data.")
            return

        wallet = self.current_wallet
        tcb_path = wallet.get("_tcb_path") if wallet else None
        if not tcb_path:
            chooser = ChooseWalletDialog(self.data_dir, "Choose Wallet to Rescan", self)
            if not chooser.exec_() or not chooser.chosen:
                return
            tcb_path = str(Path(wallet_path(self.data_dir, chooser.chosen)).with_suffix(".tcb"))
        if not Path(tcb_path).exists():
            QMessageBox.critical(self, "Rescan Wallet", f"The wallet's address file was not found:\n{tcb_path}")
            return

        if not self.node_controller.is_fully_synced():
            answer = QMessageBox.question(
                self, "Node Not Synchronized",
                "The node is still synchronizing with the network. Payments in blocks the node has "
                "not downloaded yet cannot be found, so the rescan could miss some.\n\n"
                "It is best to wait until the node is fully synchronized.\n\n"
                "Rescan anyway?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                return

        scan_fn = wallet_restore.make_rpc_scan_fn(self.node_controller)
        utxo_set = self.node_controller.blockchain.utxo_set
        result, error = run_with_progress(
            self, "Rescanning Wallet",
            lambda progress, cancel: wallet_rescan.rescan_wallet(
                tcb_path, scan_fn, utxo_set, progress=progress, cancel=cancel))

        if error is not None:
            if isinstance(error, wallet_restore.RestoreCancelled):
                self.status_label.setText("Rescan cancelled (nothing was changed)")
                return
            QMessageBox.critical(self, "Rescan Failed", _friendly_open_error(error))
            return

        # what the user sees follows what the .tcb now holds
        self._refresh_balances()
        if hasattr(self, "receive_tab"):
            self.receive_tab.refresh()
        if hasattr(self, "send_tab"):
            self.send_tab.refresh()
        # addresses the rescan found have a past: back-fill it into the wallet's history (.tch)
        history_note = self._backfill_history(tcb_path)
        self.status_label.setText(
            f"Rescan finished: {result.new_addresses} new address(es), {result.utxo_count} UTXO(s)")
        QMessageBox.information(self, "Rescan Finished", result.describe() + history_note)

    def _backfill_history(self, tcb_path) -> str:
        node = self.node_controller
        tch_path = str(Path(tcb_path).with_suffix(".tch"))
        is_open = bool(self.current_wallet) and self.current_wallet.get("_tcb_path") == str(tcb_path)

        def task(progress, cancel):
            if is_open:                                  # the worker may be scanning this very wallet: take turns
                return self.history.run_now(progress, cancel)
            return wallet_history.HistoryEngine(node.blockchain, node.mempool, node.blockchain.utxo_set,
                                                tcb_path, tch_path).run_pass(progress=progress, cancel=cancel,
                                                                              allow_rescan=False)

        result, error = run_with_progress(self, "Updating Transaction History", task)
        if error is not None and not isinstance(error, wallet_history.HistoryCancelled):
            return f"\nThe transaction history could not be updated yet ({error}); it is retried in the background."
        if isinstance(error, wallet_history.HistoryCancelled):
            return "\nThe transaction history update was cancelled; it continues in the background."
        self.refresh_history_views(force=True)
        return "\nTransaction history updated from the blockchain."

    def _wallet_export_backup(self):
        name = None
        if self.current_wallet:
            name = self.current_wallet.get("_name") or self.current_wallet.get("name")
        if not name:
            chooser = ChooseWalletDialog(self.data_dir, "Choose Wallet to Back Up", self)
            if not chooser.exec_() or not chooser.chosen:
                return
            name = chooser.chosen

        src = wallet_path(self.data_dir, name)
        if not src.exists():
            QMessageBox.critical(self, "Backup Failed", f"Wallet file not found:\n{src}")
            return

        dest, _ = QFileDialog.getSaveFileName(
            self, "Export Wallet Backup", f"{name}.tcw", "Tencoin Wallet (*.tcw)"
        )
        if not dest:
            return
        try:
            shutil.copyfile(str(src), dest)
        except OSError as e:
            QMessageBox.critical(self, "Backup Failed", f"Could not write backup file:\n{e}")
            return
        extra = ""
        tch_src = Path(src).with_suffix(".tch")
        if tch_src.exists():
            # the transaction history comes with it: the chain can rebuild it, but not the user's comments
            try:
                history_conn = wallet_history.open_tch(tch_src)
                try:
                    history_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                finally:
                    history_conn.close()
                shutil.copyfile(str(tch_src), str(Path(dest).with_suffix(".tch")))
                extra = f"\n\nThe transaction history (with your comments) was saved next to it:\n{Path(dest).with_suffix('.tch')}"
            except (OSError, Exception) as e:
                extra = f"\n\nThe transaction history could not be saved with it ({e}). It can be rebuilt from the blockchain, but your comments would be lost."
        QMessageBox.information(self, "Backup Saved", f"Encrypted wallet backup saved to:\n{dest}{extra}")

    def _wallet_export_mnemonic(self):
        wallet = self.current_wallet
        if not wallet or (not wallet.get("mnemonic") and not wallet_privkey.can_sign(wallet)):
            dialog = OpenWalletDialog(self.data_dir, self, main_window=self)
            if not dialog.exec_() or not dialog.opened:
                return
            wallet = dialog.opened
            self.current_wallet = wallet
        name = wallet.get("_name") or wallet.get("name") or "Wallet"
        mnemonic = wallet.get("mnemonic")
        if not mnemonic:
            QMessageBox.warning(
                self, "No Recovery Phrase",
                "This wallet has no recovery phrase to export (it was made from a private key, "
                "not from a mnemonic). Keep the private key itself, or a backup of the wallet file, safe.",
            )
            return
        MnemonicDialog(name, mnemonic, self).exec_()

    def _open_utxos(self):
        UtxosDialog(self).exec_()

    def _open_my_secrets(self):
        SecretsDialog(self).exec_()

    def _open_message_window(self, tab: int):
        """Sign / Verify Message: one independent window, opened on the requested tab."""
        if self._message_window is None:
            self._message_window = MessageDialog(self, tab)
        self._message_window.open_tab(tab)

    def _open_sign_message(self):
        self._open_message_window(TAB_SIGN)

    def _open_verify_message(self):
        self._open_message_window(TAB_VERIFY)

    def _open_settings(self):
        dialog = SettingsDialog(self.node_controller, self.data_dir, self)
        if not dialog.exec_():
            return
        apply_theme(QApplication.instance(), dialog.dark_mode_enabled())
        self._apply_display_unit(dialog.display_unit())          # no restart needed for the unit
        msg = "Apply settings and restart the node?"
        if dialog.datadir_changed:
            msg = (
                f"Data directory will change to:\n{dialog.saved_data_dir()}\n\n"
                "The node must restart. Continue?"
            )
        if QMessageBox.question(self, "Restart Node", msg, QMessageBox.Yes | QMessageBox.No) == QMessageBox.Yes:
            self._full_restart(dialog.saved_data_dir())

    def _full_restart(self, new_data_dir: Path = None):
        restart_dir = Path(new_data_dir) if new_data_dir else Path(self.data_dir)
        if not new_data_dir and self.node_controller:
            restart_dir = Path(self.node_controller.data_dir)

        if self.node_thread:
            self.node_thread.stop()
            self.node_thread.wait(5000)
            self.node_thread = None

        if self.node_controller:
            self.node_controller.shutdown_gracefully()
            self.node_controller = None

        from ..utils.paths import ensure_data_layout
        from ..node.config import ConfigManager
        from ..node.node_controller import NodeController

        target = ensure_data_layout(restart_dir, create_config=False)
        config = ConfigManager(target)
        self.data_dir = target
        self.node_controller = NodeController(target, config)
        self._watch_node_shutdown_requests()
        self.peers_tab.node_controller = self.node_controller
        self.console_tab.node_controller = self.node_controller
        self.info_tab.set_node_controller(self.node_controller)
        self.node_controller.start()
        self._start_node_thread()
        self.peers_tab.refresh_peers()
        self.status_label.setText("Node restarted")

    def _on_node_error(self, error: str):
        self.status_label.setText(f"Error: {error}")
        QMessageBox.critical(self, "Node Error", error)

    def _show_about(self):
        AboutDialog(self).exec_()

    def closeEvent(self, event):
        # Like Bitcoin Core: closing the window shuts the node down, no question asked.
        event.ignore()
        self._begin_shutdown()

    def _begin_shutdown(self):
        """Close button, "stop" RPC, Ctrl+C / SIGTERM: all end here, and only the first one counts."""
        if self._shutting_down:
            return
        self._shutting_down = True
        self._shutdown_and_exit()

    def _shutdown_and_exit(self):
        self.sync_timer.stop()
        self.history.stop()
        if self.node_thread:
            self.node_thread.stop()
            self.node_thread.wait(5000)
        # The windows go away and the shutdown window takes over on its own, so the application must
        # not quit just because the last *visible* window was hidden.
        QApplication.setQuitOnLastWindowClosed(False)
        for window in (self.tools_window, self._message_window, self):
            if window is not None:
                window.hide()
        if self.node_controller:
            from .shutdown_dialog import ShutdownDialog
            from ..utils.console import restore_stdio
            ShutdownDialog(self.node_controller).exec_()      # no parent: a window of its own
            restore_stdio()
        QApplication.instance().quit()
