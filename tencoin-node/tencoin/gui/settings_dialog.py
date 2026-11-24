"""
Settings dialog for node configuration
"""

import secrets
from pathlib import Path

try:
    from PyQt5.QtWidgets import (
        QDialog, QVBoxLayout, QHBoxLayout, QFormLayout,
        QLineEdit, QSpinBox, QCheckBox, QPushButton,
        QFileDialog, QMessageBox, QTabWidget, QWidget,
        QLabel, QComboBox,
    )
    from PyQt5.QtCore import Qt
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..utils import units



class SettingsDialog(QDialog):
    def __init__(self, node_controller=None, data_dir: Path = None, parent=None):
        if not QT_AVAILABLE:
            raise ImportError("PyQt5 is required for GUI mode")

        super().__init__(parent)
        self.node_controller = node_controller
        self.data_dir = Path(data_dir) if data_dir else Path("data")
        self.config = node_controller.config if node_controller else None
        self._saved_data_dir = self.data_dir
        self.datadir_changed = False

        self.setWindowTitle("Tencoin Core Settings")
        self.setMinimumWidth(560)
        self._setup_ui()
        self._load_settings()

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        tabs = QTabWidget()
        tabs.addTab(self._create_network_tab(), "Network")
        tabs.addTab(self._create_rpc_tab(), "RPC")
        tabs.addTab(self._create_data_tab(), "Data")
        tabs.addTab(self._create_display_tab(), "Display")
        tabs.addTab(self._create_advanced_tab(), "Advanced")
        layout.addWidget(tabs)

        row = QHBoxLayout()
        row.addStretch()
        save_btn = QPushButton("Save")
        save_btn.clicked.connect(self._save_settings)
        row.addWidget(save_btn)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        row.addWidget(cancel_btn)
        layout.addLayout(row)

    def _create_network_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)
        self.p2p_port_input = QSpinBox()
        self.p2p_port_input.setRange(1024, 65535)
        form.addRow("P2P Port:", self.p2p_port_input)
        self.max_connections_input = QSpinBox()
        self.max_connections_input.setRange(1, 50)
        form.addRow("Max Connections:", self.max_connections_input)
        self.dns_seed_input = QLineEdit()
        form.addRow("DNS Seed:", self.dns_seed_input)
        form.addRow(QLabel("Network port changes require a full node restart."))
        return tab

    def _create_rpc_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)

        self.rpc_port_input = QSpinBox()
        self.rpc_port_input.setRange(1024, 65535)
        form.addRow("RPC Port:", self.rpc_port_input)

        self.rpc_bind_input = QLineEdit()
        form.addRow("RPC Bind:", self.rpc_bind_input)

        self.rpc_auth_combo = QComboBox()
        self.rpc_auth_combo.addItems(["token", "userpass"])
        self.rpc_auth_combo.currentTextChanged.connect(self._on_auth_type_changed)
        form.addRow("Auth Type:", self.rpc_auth_combo)

        token_row = QHBoxLayout()
        self.rpc_token_input = QLineEdit()
        self.rpc_token_input.setReadOnly(True)
        token_row.addWidget(self.rpc_token_input)
        regen_btn = QPushButton("Regenerate")
        regen_btn.clicked.connect(self._regenerate_token)
        token_row.addWidget(regen_btn)
        form.addRow("RPC Token:", token_row)

        self.rpc_user_input = QLineEdit()
        form.addRow("RPC User:", self.rpc_user_input)
        self.rpc_password_input = QLineEdit()
        self.rpc_password_input.setEchoMode(QLineEdit.Password)
        form.addRow("RPC Password:", self.rpc_password_input)
        return tab

    def _create_data_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)
        row = QHBoxLayout()
        self.data_dir_input = QLineEdit()
        row.addWidget(self.data_dir_input)
        browse = QPushButton("Browse...")
        browse.clicked.connect(self._browse_data_dir)
        row.addWidget(browse)
        form.addRow("Data Directory:", row)
        note = QLabel(
            "Changing the data directory switches blockchain files to the new folder.\n"
            "A full node restart is required."
        )
        note.setWordWrap(True)
        form.addRow(note)
        self.prune_checkbox = QCheckBox("Enable pruning")
        form.addRow("", self.prune_checkbox)
        self.prune_size_input = QSpinBox()
        self.prune_size_input.setRange(1000, 100000)
        self.prune_size_input.setSuffix(" MB")
        self.prune_checkbox.toggled.connect(self.prune_size_input.setEnabled)
        form.addRow("Prune size:", self.prune_size_input)
        return tab

    def _create_display_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)
        # Only how amounts are SHOWN and typed; the node, wallet and RPC always work in Teno.
        self.unit_combo = QComboBox()
        self.unit_combo.addItems(list(units.UNIT_NAMES))      # TEC, mTEC, uTEC (bits), Teno
        self.unit_combo.setToolTip(
            "TEC = 100,000,000 Teno\n"
            "mTEC = 100,000 Teno\n"
            "uTEC (bits) = 100 Teno\n"
            "Teno = the smallest unit")
        form.addRow("Unit to show amounts in:", self.unit_combo)
        unit_note = QLabel("Applies at once to balances, history, Send, Receive and the mempool list.")
        unit_note.setWordWrap(True)
        form.addRow(unit_note)
        self.dark_mode_checkbox = QCheckBox("Enable dark mode")
        form.addRow("Theme:", self.dark_mode_checkbox)
        return tab

    def _create_advanced_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)
        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        form.addRow("Log Level:", self.log_level_combo)
        self.max_mempool_input = QSpinBox()
        self.max_mempool_input.setRange(50, 1000)
        self.max_mempool_input.setSuffix(" MB")
        form.addRow("Max Mempool:", self.max_mempool_input)
        self.tx_expiry_input = QSpinBox()
        self.tx_expiry_input.setRange(12, 168)
        self.tx_expiry_input.setSuffix(" h")
        form.addRow("Tx Expiry:", self.tx_expiry_input)
        return tab

    def _on_auth_type_changed(self, auth_type: str):
        token_mode = auth_type == "token"
        self.rpc_token_input.setEnabled(token_mode)
        self.rpc_user_input.setEnabled(not token_mode)
        self.rpc_password_input.setEnabled(not token_mode)

    def _regenerate_token(self):
        self.rpc_token_input.setText(secrets.token_hex(16))

    def _browse_data_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Data Directory", self.data_dir_input.text())
        if d:
            self.data_dir_input.setText(d)

    def _load_settings(self):
        if not self.config:
            return
        self.p2p_port_input.setValue(int(self.config.get("p2p_port", 10110)))
        self.rpc_port_input.setValue(int(self.config.get("rpc_port", 10111)))
        self.rpc_bind_input.setText(str(self.config.get("rpc_bind", "127.0.0.1")))
        self.max_connections_input.setValue(int(self.config.get("max_connections", 8)))
        self.dns_seed_input.setText(str(self.config.get("dns_seed", "")))
        self.data_dir_input.setText(str(self.config.get("data_dir", self.data_dir)))
        self.prune_checkbox.setChecked(bool(self.config.get("prune_enabled", False)))
        self.prune_size_input.setValue(int(self.config.get("prune_size_mb", 10000)))
        self.prune_size_input.setEnabled(self.prune_checkbox.isChecked())
        self.log_level_combo.setCurrentText(str(self.config.get("log_level", "INFO")))
        self.max_mempool_input.setValue(int(self.config.get("max_mempool_size_mb", 300)))
        self.tx_expiry_input.setValue(int(self.config.get("mempool_expiry_hours", 72)))
        self.dark_mode_checkbox.setChecked(bool(self.config.get("gui_dark_mode", False)))
        self.unit_combo.setCurrentText(units.normalize_unit(self.config.get(units.CONFIG_KEY, units.DEFAULT_UNIT)))
        auth = str(self.config.get("rpc_auth_type", "token"))
        self.rpc_auth_combo.setCurrentText(auth)
        self.rpc_token_input.setText(str(self.config.get("rpc_token", "")))
        self.rpc_user_input.setText(str(self.config.get("rpc_user", "tencoin")))
        self.rpc_password_input.setText(str(self.config.get("rpc_password", "")))
        self._on_auth_type_changed(auth)

    def _save_settings(self):
        new_dir = Path(self.data_dir_input.text().strip())
        if not new_dir.exists():
            if QMessageBox.question(
                self, "Create Directory", f"Create '{new_dir}'?", QMessageBox.Yes | QMessageBox.No
            ) != QMessageBox.Yes:
                return
            new_dir.mkdir(parents=True, exist_ok=True)

        old_dir = Path(self.config.get("data_dir", self.data_dir)).resolve() if self.config else self.data_dir.resolve()
        self.datadir_changed = new_dir.resolve() != old_dir

        if self.datadir_changed:
            from ..node.config import ConfigManager
            merged = self.config.config.copy() if self.config else {}
            self.config = ConfigManager(new_dir)
            self.config.config.update(merged)

        self.config.config["p2p_port"] = self.p2p_port_input.value()
        self.config.config["rpc_port"] = self.rpc_port_input.value()
        self.config.config["rpc_bind"] = self.rpc_bind_input.text().strip() or "127.0.0.1"
        self.config.config["max_connections"] = self.max_connections_input.value()
        self.config.config["dns_seed"] = self.dns_seed_input.text().strip()
        self.config.config["data_dir"] = str(new_dir.resolve())
        self.config.config["prune_enabled"] = self.prune_checkbox.isChecked()
        self.config.config["prune_size_mb"] = self.prune_size_input.value()
        self.config.config["log_level"] = self.log_level_combo.currentText()
        self.config.config["max_mempool_size_mb"] = self.max_mempool_input.value()
        self.config.config["mempool_expiry_hours"] = self.tx_expiry_input.value()
        self.config.config["gui_dark_mode"] = self.dark_mode_checkbox.isChecked()
        self.config.config[units.CONFIG_KEY] = self.unit_combo.currentText()
        self.config.config["rpc_auth_type"] = self.rpc_auth_combo.currentText()
        self.config.config["rpc_token"] = self.rpc_token_input.text().strip()
        self.config.config["rpc_user"] = self.rpc_user_input.text().strip() or "tencoin"
        self.config.config["rpc_password"] = self.rpc_password_input.text().strip()
        self.config.save()

        self._saved_data_dir = new_dir.resolve()
        QMessageBox.information(
            self, "Settings Saved",
            "Settings saved.\nRestart the node to apply data directory or network changes.",
        )
        self.accept()

    def saved_data_dir(self) -> Path:
        return Path(self._saved_data_dir)

    def dark_mode_enabled(self) -> bool:
        return self.dark_mode_checkbox.isChecked()

    def display_unit(self) -> str:
        return self.unit_combo.currentText()
