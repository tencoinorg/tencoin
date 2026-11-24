"""
JSON-RPC server for Tencoin node.
Public HTTP RPC can be disabled; GUI/console still uses the in-process dispatcher.
"""

import json
import threading
import socketserver
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, Optional
from urllib.parse import urlparse
import base64

from .commands import RPCMethods
from .dispatcher import execute_rpc, UnknownCommand
from .. import rpc_spec
from .auth import RPCAuthenticator
from ..utils.constants import NODE_VERSION


class RPCRequestHandler(BaseHTTPRequestHandler):
    server_version = f"TencoinRPC/{NODE_VERSION}"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _send_json(self, status_code: int, data: dict):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/status"):
            self._send_json(200, {"status": "running", "version": NODE_VERSION})
        else:
            self._send_json(404, {"error": "Not Found"})

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/" and not parsed.path.startswith("/wallet/"):
            self._send_json(404, {"error": "Not Found"})
            return

        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 10 * 1024 * 1024:
            self._send_json(413, {"error": "Request too large"})
            return

        body = self.rfile.read(content_length)
        try:
            request = json.loads(body.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json(400, {"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}, "id": None})
            return

        client_ip = self.client_address[0] if self.client_address else "0.0.0.0"
        self._inject_basic_auth(request)

        authenticator = getattr(self.server, "authenticator", None)
        if authenticator:
            ok, err = authenticator.authenticate(request, client_ip)
            if not ok:
                self._send_json(403, {"jsonrpc": "2.0", "error": {"code": -18, "message": err or "Auth failed"}, "id": request.get("id")})
                return

        request_id = request.get("id")
        method = request.get("method") or request.get("command")
        params = request.get("params")
        try:
            if params is None:
                params = {}
            elif isinstance(params, list):
                params = self._list_params(method, params)
            result = execute_rpc(method, params, self.server.rpc_methods)
            self._send_json(200, {"jsonrpc": "2.0", "result": result, "id": request_id})
        except UnknownCommand as e:
            self._send_json(200, {"jsonrpc": "2.0", "error": {"code": -32601, "message": str(e)}, "id": request_id})
        except ValueError as e:
            self._send_json(200, {"jsonrpc": "2.0", "error": {"code": -32602, "message": str(e)}, "id": request_id})
        except Exception as e:
            self._send_json(200, {"jsonrpc": "2.0", "error": {"code": -32603, "message": f"Internal error: {e}"}, "id": request_id})

    def _inject_basic_auth(self, request: dict):
        header = self.headers.get("Authorization", "")
        if not header.lower().startswith("basic "):
            return
        try:
            decoded = base64.b64decode(header.split(" ", 1)[1]).decode("utf-8")
            user, password = decoded.split(":", 1)
            request.setdefault("user", user)
            request.setdefault("password", password)
        except Exception:
            pass

    @staticmethod
    def _list_params(method: str, params: list) -> dict:
        """Positional (bitcoin-cli style) params -> named params, from rpc_spec."""
        return rpc_spec.positional_to_named((method or "").lower(), params)


class ThreadedHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32


class RPCServer:
    def __init__(self, blockchain, mempool, peer_manager, p2p_node, config,
                 bind_addr: str = "127.0.0.1", port: int = 10111):
        self.blockchain = blockchain
        self.mempool = mempool
        self.peer_manager = peer_manager
        self.p2p_node = p2p_node
        self.config = config
        self.bind_addr = bind_addr
        self.port = port
        self.httpd: Optional[ThreadedHTTPServer] = None
        self.running = False
        self.actual_port = None
        self.shutdown_callback = None       # set by NodeController: what the "stop" RPC calls

    def start(self):
        if not self.config.get("rpc_public_enabled", True):
            print("Public HTTP RPC is disabled (GUI console remains available)")
            return
        for port_offset in range(11):
            try_port = self.port + port_offset
            try:
                self.httpd = ThreadedHTTPServer((self.bind_addr, try_port), RPCRequestHandler)
                cfg = self.config.config if hasattr(self.config, "config") else self.config
                self.httpd.authenticator = RPCAuthenticator(cfg)
                self.httpd.rpc_methods = RPCMethods(
                    self.blockchain, self.mempool, self.peer_manager,
                    self.p2p_node, self.config,
                )
                self.httpd.rpc_methods.shutdown_callback = self.shutdown_callback
                self.actual_port = try_port
                self.running = True
                self._write_port_file()
                threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
                print(f"RPC server listening on {self.bind_addr}:{self.actual_port}")
                return
            except OSError:
                if port_offset == 10:
                    print(f"Failed to start RPC server on any port from {self.port} to {self.port + 10}")
                    raise

    def _port_file(self):
        from pathlib import Path
        cfg = self.config.config if hasattr(self.config, "config") else self.config
        data_dir = cfg.get("data_dir") if hasattr(cfg, "get") else None
        return Path(data_dir) / "rpc.port" if data_dir else None

    def _write_port_file(self):
        """Tell tencoin-cli which port we really bound to (we may have fallen back)."""
        try:
            pf = self._port_file()
            if pf:
                pf.write_text(str(self.actual_port), encoding="utf-8")
        except OSError:
            pass

    def stop(self):
        self.running = False
        try:
            pf = self._port_file()
            if pf and pf.exists():
                pf.unlink()
        except OSError:
            pass
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            print("RPC server stopped")

    def get_auth_info(self) -> Dict[str, Any]:
        if self.httpd and getattr(self.httpd, "authenticator", None):
            return self.httpd.authenticator.get_auth_info()
        return {"type": self.config.get("rpc_auth_type", "token")}