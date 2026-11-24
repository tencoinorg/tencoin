"""
Configuration management for Tencoin node.
Secrets live in auth.json and are generated once, never on every start.
"""

import json
import secrets
from pathlib import Path
from typing import Dict, Any, Optional, List
from datetime import datetime

from ..utils.console import is_gui_mode, node_print
from ..utils.constants import (
    DEFAULT_P2P_PORT,
    DEFAULT_RPC_PORT,
    MAX_PEER_CONNECTIONS,
    DEFAULT_DNS_SEED,
    OBSOLETE_DNS_SEEDS,
    MAX_MEMPOOL_SIZE_MB,
    MEMPOOL_EXPIRY_SECONDS,
    AUTH_FILE,
)
from ..utils.paths import write_datadir_pointer


def generate_rpc_token() -> str:
    return secrets.token_hex(16)


def generate_rpc_password() -> str:
    return secrets.token_urlsafe(18)


class ConfigManager:
    SENSITIVE_KEYS = ("rpc_token", "rpc_password")

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = Path(data_dir) if data_dir else Path("data")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_file = self.data_dir / "tencoin.conf"
        self.json_config_file = self.data_dir / "config.json"
        self.auth_file = self.data_dir / AUTH_FILE
        self.config: Dict[str, Any] = {}
        self._defaults = self._get_defaults()
        self.load()

    def _get_defaults(self) -> Dict[str, Any]:
        return {
            "p2p_port": DEFAULT_P2P_PORT,
            "rpc_port": DEFAULT_RPC_PORT,
            "rpc_bind": "127.0.0.1",
            "max_connections": MAX_PEER_CONNECTIONS,
            "dns_seed": DEFAULT_DNS_SEED,
            "dns_seed_enabled": True,
            "rpc_auth_type": "token",
            "rpc_token": "",
            "rpc_user": "tencoin",
            "rpc_password": "",
            "rpc_allow_ip": ["127.0.0.1"],
            "rpc_public_enabled": True,
            "data_dir": str(self.data_dir.absolute()),
            "prune_enabled": False,
            "prune_size_mb": 10000,
            "max_mempool_size_mb": MAX_MEMPOOL_SIZE_MB,
            "max_mempool_tx_count": 50000,
            "mempool_expiry_hours": MEMPOOL_EXPIRY_SECONDS / 3600,
            "min_relay_fee": 0,
            "log_level": "INFO",
            "log_file_enabled": True,
            "log_file_name": "tencoin.log",
            "log_file_level": "DEBUG",
            "log_max_mb": 10,
            "log_backups": 5,
            "gui_enabled": True,
            "gui_auto_start": True,
            "gui_minimize_to_tray": False,
            "gui_dark_mode": False,
            "gui_display_unit": "TEC",          # Settings > Display: TEC | mTEC | uTEC (bits) | Teno
            "daemon": False,
            "testnet": False,
            "debug": False,
            "disable_wallet": True,
            "check_blocks": 100,
            "check_level": 3,
            "max_orphan_blocks": 100,
            "max_orphan_txs": 1000,
            "service_network": True,
            "service_p2p_v1": True,
            "service_relay_tx": True,
            "service_relay_block": True,
            "service_witness": True,
            "service_c1": True,
            "service_c2": True,
            "service_c3": True,
            "service_c4": True,
            "service_c5": True,
            "service_p2pk": True,
            "service_p2wsh": True,
            "service_tmsg": True,
            "service_mempool": True,
            "service_p2p_v2": True,
            "created_at": int(datetime.now().timestamp()),
        }

    def load(self):
        self.config = self._defaults.copy()
        if self.config_file.exists():
            try:
                self._load_conf_file()
                node_print(f"Loaded config from {self.config_file}")
            except Exception as e:
                node_print(f"Error loading tencoin.conf: {e}", level="error")
        if self.json_config_file.exists():
            try:
                with open(self.json_config_file, "r", encoding="utf-8") as f:
                    self.config.update(json.load(f))
                node_print(f"Loaded config from {self.json_config_file}")
            except Exception as e:
                node_print(f"Error loading JSON config: {e}", level="error")
        # 1.5.7 and older stored the link-preview / privacy-proxy settings; they no longer exist.
        for stale_key in ("privacy_link_previews", "privacy_use_proxy", "privacy_proxy_url"):
            self.config.pop(stale_key, None)
        self._migrate_p2p_settings()
        self._load_or_create_auth()
        data_dir = Path(self.config.get("data_dir", self.data_dir))
        if "datadir" in self.config and not self.config.get("data_dir"):
            data_dir = Path(self.config["datadir"])
        data_dir.mkdir(parents=True, exist_ok=True)
        self.config["data_dir"] = str(data_dir.absolute())
        self.data_dir = data_dir
        self.config_file = self.data_dir / "tencoin.conf"
        self.json_config_file = self.data_dir / "config.json"
        self.auth_file = self.data_dir / AUTH_FILE
        self._apply_log_level()

    def _migrate_p2p_settings(self):
        """
        Settings that an earlier release saved to config.json / tencoin.conf and that are wrong now:
          * dns_seed  seed.tenoscan.io was a mistake (that is the block explorer); the seed is
                      seed.tencoin.org
          * max_connections  8 was the old default (it counted outbound + inbound); it is 40 now, and
                      with 8 the node would have no inbound slot left
        """
        if str(self.config.get("dns_seed", "")).strip() in OBSOLETE_DNS_SEEDS or not self.config.get("dns_seed"):
            self.config["dns_seed"] = DEFAULT_DNS_SEED
        try:
            if int(self.config.get("max_connections", MAX_PEER_CONNECTIONS)) == 8:
                self.config["max_connections"] = MAX_PEER_CONNECTIONS
        except (TypeError, ValueError):
            self.config["max_connections"] = MAX_PEER_CONNECTIONS

    def _load_or_create_auth(self):
        auth = {}
        if self.auth_file.exists():
            try:
                auth = json.loads(self.auth_file.read_text(encoding="utf-8"))
            except Exception as e:
                node_print(f"Error loading auth.json: {e}", level="error")
        if auth.get("rpc_token"):
            self.config["rpc_token"] = auth["rpc_token"]
        if auth.get("rpc_password"):
            self.config["rpc_password"] = auth["rpc_password"]
        if auth.get("rpc_user"):
            self.config["rpc_user"] = auth["rpc_user"]
        if auth.get("rpc_auth_type"):
            self.config["rpc_auth_type"] = auth["rpc_auth_type"]
        changed = False
        if not self.config.get("rpc_token"):
            self.config["rpc_token"] = generate_rpc_token()
            changed = True
        if not self.config.get("rpc_password"):
            self.config["rpc_password"] = generate_rpc_password()
            changed = True
        if not self.config.get("rpc_user"):
            self.config["rpc_user"] = "tencoin"
            changed = True
        if changed or not self.auth_file.exists():
            self._save_auth()

    def _save_auth(self):
        payload = {
            "rpc_auth_type": self.config.get("rpc_auth_type", "token"),
            "rpc_token": self.config.get("rpc_token", ""),
            "rpc_user": self.config.get("rpc_user", "tencoin"),
            "rpc_password": self.config.get("rpc_password", ""),
        }
        self.auth_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _load_conf_file(self):
        with open(self.config_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip().lower()
                value = value.strip()
                if key == "datadir":
                    key = "data_dir"
                if key in self.SENSITIVE_KEYS:
                    continue
                if value.lower() in ("true", "yes", "1"):
                    value = True
                elif value.lower() in ("false", "no", "0"):
                    value = False
                elif value.isdigit():
                    value = int(value)
                elif self._is_ip_address(value):
                    pass
                elif self._is_float(value):
                    value = float(value)
                self.config[key] = value

    def _is_ip_address(self, value: str) -> bool:
        parts = value.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False

    def _is_float(self, value: str) -> bool:
        try:
            float(value)
            return "." in value
        except ValueError:
            return False

    def save(self):
        try:
            with open(self.config_file, "w", encoding="utf-8") as f:
                f.write("# Tencoin Core Configuration\n")
                f.write(f"# Generated: {datetime.now()}\n\n")
                for key, value in self.config.items():
                    if key in self.SENSITIVE_KEYS:
                        continue
                    if isinstance(value, bool):
                        value = "1" if value else "0"
                    elif isinstance(value, list):
                        value = ",".join(str(x) for x in value)
                    f.write(f"{key}={value}\n")
            if not is_gui_mode():
                node_print(f"Saved config to {self.config_file}")
        except Exception as e:
            node_print(f"Error saving tencoin.conf: {e}", level="error")

        try:
            save_config = {k: v for k, v in self.config.items() if k not in self.SENSITIVE_KEYS}
            with open(self.json_config_file, "w", encoding="utf-8") as f:
                json.dump(save_config, f, indent=2)
        except Exception as e:
            node_print(f"Error saving JSON config: {e}", level="error")

        self._save_auth()
        try:
            write_datadir_pointer(Path(self.config.get("data_dir", self.data_dir)))
        except Exception:
            pass

    def _apply_log_level(self):
        import logging
        log_level = str(self.config.get("log_level", "INFO")).upper()
        levels = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL,
        }
        logging.getLogger().setLevel(levels.get(log_level, logging.INFO))
        # Note: the "Tencoin" logger always passes everything; log_level only
        # controls the console, log_file_level controls tencoin.log.

    def get(self, key: str, default=None) -> Any:
        return self.config.get(key, default)

    def set(self, key: str, value: Any):
        self.config[key] = value
        self.save()

    def get_rpc_auth(self) -> Dict[str, Any]:
        auth_type = self.config.get("rpc_auth_type", "token")
        if auth_type == "token":
            return {"type": "token", "token": self.config.get("rpc_token")}
        return {
            "type": "userpass",
            "user": self.config.get("rpc_user", "tencoin"),
            "password": self.config.get("rpc_password"),
        }

    def is_allowed_rpc_ip(self, ip: str) -> bool:
        allowed = self.config.get("rpc_allow_ip", ["127.0.0.1"])
        return ip in allowed or "0.0.0.0" in allowed or "*" in allowed

    def get_data_path(self, filename: str = "") -> Path:
        data_dir = Path(self.config.get("data_dir", "data"))
        return data_dir / filename if filename else data_dir

    def reset_to_defaults(self):
        token = self.config.get("rpc_token")
        password = self.config.get("rpc_password")
        self.config = self._defaults.copy()
        if token:
            self.config["rpc_token"] = token
        if password:
            self.config["rpc_password"] = password
        self.save()

    def validate(self) -> List[str]:
        errors = []
        p2p_port = self.config.get("p2p_port", DEFAULT_P2P_PORT)
        if not (1024 <= int(p2p_port) <= 65535):
            errors.append(f"Invalid P2P port: {p2p_port}")
        rpc_port = self.config.get("rpc_port", DEFAULT_RPC_PORT)
        if not (1024 <= int(rpc_port) <= 65535):
            errors.append(f"Invalid RPC port: {rpc_port}")
        if int(p2p_port) == int(rpc_port):
            errors.append("P2P and RPC ports must be different")
        return errors
