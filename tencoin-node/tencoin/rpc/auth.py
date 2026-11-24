"""
RPC Authentication handling
Supports token-based and username/password authentication (node1 compatible).
"""

import hmac
import secrets
import time
from typing import Dict, Any, Optional, Tuple
from collections import defaultdict


class RPCAuthenticator:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.auth_type = config.get("rpc_auth_type", "token")
        self.token = config.get("rpc_token") or secrets.token_hex(16)
        self.user = config.get("rpc_user") or "tencoin"
        self.password = config.get("rpc_password") or ""
        self.allowed_ips = config.get("rpc_allow_ip", ["127.0.0.1"])
        self.rate_limit_enabled = config.get("rpc_rate_limit", False)
        self.rate_limit_requests = config.get("rpc_rate_limit_requests", 100)
        self.rate_limit_seconds = config.get("rpc_rate_limit_seconds", 60)
        self._request_history: Dict[str, list] = defaultdict(list)

    def authenticate(self, request_data: Dict[str, Any], client_ip: str) -> Tuple[bool, Optional[str]]:
        # rpc_bind only controls which network interface is listened on; it must
        # NOT relax which client IPs may authenticate. To allow any IP, add "*" or
        # "0.0.0.0" to rpc_allow_ip explicitly (see _is_ip_allowed).
        if not self._is_ip_allowed(client_ip):
            return False, f"IP {client_ip} not allowed for RPC access"
        if self.rate_limit_enabled and not self._check_rate_limit(client_ip):
            return False, "Rate limit exceeded"
        if self.auth_type == "token":
            token = str(request_data.get("token") or "")
            if not hmac.compare_digest(token, str(self.token or "")):
                return False, "Invalid token"
        else:
            user = str(request_data.get("user") or request_data.get("username") or "")
            password = str(request_data.get("password") or "")
            user_ok = hmac.compare_digest(user, str(self.user or ""))
            pass_ok = hmac.compare_digest(password, str(self.password or ""))
            if not (user_ok and pass_ok):
                return False, "Invalid username or password"
        return True, None

    def _is_ip_allowed(self, ip: str) -> bool:
        if "*" in self.allowed_ips or "0.0.0.0" in self.allowed_ips:
            return True
        if ip in ("127.0.0.1", "::1"):
            return True
        return ip in self.allowed_ips

    def _check_rate_limit(self, client_ip: str) -> bool:
        now = time.time()
        history = self._request_history[client_ip]
        while history and history[0] < now - self.rate_limit_seconds:
            history.pop(0)
        if len(history) >= self.rate_limit_requests:
            return False
        history.append(now)
        return True

    def get_auth_info(self) -> Dict[str, Any]:
        if self.auth_type == "token":
            t = self.token or ""
            return {"type": "token", "token": (t[:8] + "..." + t[-8:]) if len(t) > 16 else t}
        return {"type": "userpass", "user": self.user}
