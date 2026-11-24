#!/usr/bin/env python3
"""
tencoin-cli - JSON-RPC client for Tencoin Core, modelled on bitcoin-cli.

    tencoin-cli [options] <command> [params]

Design rules (same as bitcoin-cli):
  * stdout carries ONLY the result; everything else goes to stderr
  * string results are printed raw, objects/arrays as indented JSON,
    null prints nothing
  * errors:  "error code: N" / "error message:" / text  on stderr, exit status 1
  * options come BEFORE the command; everything after the command is a parameter
  * never creates or modifies any file (it only reads auth.json / tencoin.conf)

Standard library only - importing this module must not load the node.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import rpc_spec

from .release import VERSION as CLI_VERSION
DEFAULT_RPC_PORT = 10111
DEFAULT_HOST = "127.0.0.1"
DEFAULT_TIMEOUT = 900          # seconds, like bitcoin-cli (verifychain can take long)
EXIT_OK, EXIT_FAIL = 0, 1


class CLIError(Exception):
    """Fatal client-side error (printed as 'error: ...')."""


class RPCFailure(Exception):
    """The node answered with a JSON-RPC error."""

    def __init__(self, code: Any, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class ConnectFailure(Exception):
    pass


# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------

VALUE_OPTIONS = {"datadir", "conf", "rpcport", "rpcconnect", "rpcuser", "rpcpassword",
                 "rpctoken", "rpcclienttimeout"}
FLAG_OPTIONS = {"named", "stdin", "rpcwait", "version", "help", "h", "?"}
ALIASES = {"h": "help", "?": "help", "V": "version", "D": "datadir", "datadir": "datadir"}


def parse_args(argv: List[str]) -> Tuple[Dict[str, Any], str, List[str]]:
    """Return (options, command, params). Options end at the first non-option word."""
    opts: Dict[str, Any] = {}
    i = 0
    while i < len(argv):
        word = argv[i]
        if not word.startswith("-") or word == "-":
            break
        if word == "--":                  # explicit end of options
            i += 1
            break
        body = word.lstrip("-")
        name, eq, value = body.partition("=")
        name = ALIASES.get(name, name)
        if name in FLAG_OPTIONS:
            if eq:
                opts[name] = value.lower() not in ("0", "false", "no", "")
            else:
                opts[name] = True
        elif name in VALUE_OPTIONS:
            if not eq:                    # allow "--datadir DIR" (the old tencoin style)
                i += 1
                if i >= len(argv):
                    raise CLIError(f"option -{name} requires a value")
                value = argv[i]
            opts[name] = value
        else:
            raise CLIError(f"unknown option: {word}\nTry 'tencoin-cli -help'.")
        i += 1
    rest = argv[i:]
    command = rest[0] if rest else ""
    return opts, command, rest[1:]


USAGE = """\
Tencoin RPC client version {version}

Usage:
  tencoin-cli [options] <command> [params]   Send a command to the node
  tencoin-cli [options] -named <command> [name=value]...
  tencoin-cli [options] help                 List commands
  tencoin-cli [options] help <command>       Help for one command

Options:
  -datadir=<dir>        Data directory (default: as tencoind)
  -rpcconnect=<ip>      Node address (default: tencoin.conf rpc_bind, else 127.0.0.1)
  -rpcport=<port>       RPC port (default: tencoin.conf rpc_port, else {port})
  -rpcuser=<user>       Username (auth type "userpass")
  -rpcpassword=<pw>     Password (auth type "userpass")
  -rpctoken=<token>     Token (auth type "token")
  -rpcwait              Wait for the node to come up (retry until reachable)
  -rpcclienttimeout=<n> Timeout in seconds (default {timeout}, 0 = no limit)
  -named                Pass parameters as name=value pairs
  -stdin                Read extra parameters from standard input (one per line)
  -version              Print the version
  -help                 Print this message

Examples:
  tencoin-cli getblockcount
  tencoin-cli getblock 100 2
  tencoin-cli -named getblock height=100 verbosity=2
  tencoin-cli getrawmempool true
  tencoin-cli help getblock
"""


# ---------------------------------------------------------------------------
# Data directory / credentials / endpoint (read-only)
# ---------------------------------------------------------------------------

def default_datadir() -> Path:
    override = os.environ.get("TENCOIN_DATADIR")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = os.environ.get("APPDATA")
        return (Path(base) if base else Path.home()) / "Tencoin"
    return Path.home() / ".tencoin"


def resolve_datadir(explicit: Optional[str]) -> Path:
    """-datadir wins; else the pointer file written by the node; else the OS default."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    default = default_datadir()
    pointer = default / "datadir"
    try:
        text = pointer.read_text(encoding="utf-8").strip()
        if text:
            return Path(text).expanduser()
    except OSError:
        pass
    return default


def read_conf(datadir: Path) -> Dict[str, str]:
    """Minimal key=value reader for tencoin.conf (never writes)."""
    conf: Dict[str, str] = {}
    try:
        with open(datadir / "tencoin.conf", "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line[0] in "#;" or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                conf[key.strip().lower()] = value.strip()
    except OSError:
        pass
    return conf


def read_auth(datadir: Path) -> Dict[str, str]:
    try:
        with open(datadir / "auth.json", "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def read_port_file(datadir: Path) -> Optional[int]:
    """Actual port the daemon bound to (it may fall back to rpc_port+1..+10)."""
    try:
        return int((datadir / "rpc.port").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def build_endpoint(opts: Dict[str, Any]) -> Tuple[str, List[int], Dict[str, Any]]:
    """Return (host, candidate ports, credentials)."""
    datadir = resolve_datadir(opts.get("datadir"))
    conf = read_conf(datadir)

    host = opts.get("rpcconnect") or conf.get("rpc_bind") or DEFAULT_HOST
    if host in ("0.0.0.0", "::", "*", ""):
        host = DEFAULT_HOST

    if "rpcport" in opts:
        try:
            ports = [int(opts["rpcport"])]
        except ValueError:
            raise CLIError(f"invalid -rpcport: {opts['rpcport']}")
    else:
        ports = []
        for candidate in (read_port_file(datadir), _int_or_none(conf.get("rpc_port")), DEFAULT_RPC_PORT):
            if candidate and candidate not in ports:
                ports.append(candidate)

    creds: Dict[str, Any] = {}
    if opts.get("rpcuser") is not None or opts.get("rpcpassword") is not None:
        creds = {"type": "userpass", "user": opts.get("rpcuser", ""), "password": opts.get("rpcpassword", "")}
    elif opts.get("rpctoken"):
        creds = {"type": "token", "token": opts["rpctoken"]}
    else:
        auth = read_auth(datadir)
        if auth.get("rpc_auth_type") == "userpass":
            creds = {"type": "userpass", "user": auth.get("rpc_user", ""), "password": auth.get("rpc_password", "")}
        elif auth.get("rpc_token"):
            creds = {"type": "token", "token": auth["rpc_token"]}
        else:
            raise CLIError(
                "Could not locate RPC credentials.\n"
                f"No auth.json found in {datadir}\n"
                "Start the node first, or pass -datadir / -rpcuser / -rpcpassword / -rpctoken."
            )
    return host, ports, creds


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------

def rpc_request(host: str, port: int, creds: Dict[str, Any], method: str,
                params: Any, timeout: Optional[float]) -> Any:
    payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
    headers = {"Content-Type": "application/json", "Connection": "close"}
    if creds.get("type") == "userpass":
        raw = f"{creds.get('user', '')}:{creds.get('password', '')}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    else:
        payload["token"] = creds.get("token", "")

    body = json.dumps(payload).encode("utf-8")
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        try:
            conn.request("POST", "/", body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except (ConnectionError, socket.gaierror, socket.timeout, TimeoutError, OSError,
                http.client.HTTPException) as exc:
            raise ConnectFailure(str(exc) or exc.__class__.__name__)
    finally:
        conn.close()

    try:
        reply = json.loads(data.decode("utf-8"))
    except ValueError:
        raise CLIError(f"server returned HTTP {resp.status} with a non-JSON body")

    if isinstance(reply, dict) and reply.get("error"):
        err = reply["error"]
        if isinstance(err, dict):
            raise RPCFailure(err.get("code", -1), str(err.get("message", "")))
        raise RPCFailure(-1, str(err))
    if resp.status >= 400:
        raise CLIError(f"server returned HTTP {resp.status}")
    if not isinstance(reply, dict) or "result" not in reply:
        raise CLIError("malformed response from server")
    return reply["result"]


def call_with_retry(host: str, ports: List[int], creds: Dict[str, Any], method: str,
                    params: Any, timeout: Optional[float], wait: bool) -> Any:
    last: Optional[ConnectFailure] = None
    while True:
        for port in ports:
            try:
                return rpc_request(host, port, creds, method, params, timeout)
            except ConnectFailure as exc:
                last = exc
        if not wait:
            break
        time.sleep(1)
    shown = ports[0] if len(ports) == 1 else "/".join(str(p) for p in ports)
    raise CLIError(
        f"Could not connect to the server {host}:{shown}"
        + (f" ({last})" if last else "")
        + "\n\nMake sure tencoind (or tencoin-qt) is running and that you are connecting "
          "to the correct RPC port and data directory."
    )


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def format_result(result: Any) -> str:
    """Same rules as bitcoin-cli: raw strings, indented JSON, nothing for null."""
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    if isinstance(result, bool):
        return "true" if result else "false"
    return json.dumps(result, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def run(argv: List[str]) -> int:
    opts, command, words = parse_args(argv)

    if opts.get("version"):
        print(f"Tencoin RPC client version {CLI_VERSION}")
        return EXIT_OK
    if opts.get("help") or not command:
        print(USAGE.format(version=CLI_VERSION, port=DEFAULT_RPC_PORT, timeout=DEFAULT_TIMEOUT),
              file=sys.stdout if opts.get("help") else sys.stderr)
        return EXIT_OK if opts.get("help") else EXIT_FAIL

    if opts.get("stdin"):
        words = words + [ln.rstrip("\r\n") for ln in sys.stdin.read().splitlines() if ln.strip() != ""]

    method = command.lower()
    try:
        if opts.get("named"):
            pairs: Dict[str, str] = {}
            for w in words:
                if "=" not in w:
                    raise ValueError(f"-named expects name=value, got '{w}'")
                k, v = w.split("=", 1)
                pairs[k] = v
            params: Any = rpc_spec.convert_named(method, pairs)
        else:
            params = rpc_spec.convert_positional(method, words)
    except ValueError as exc:
        raise CLIError(f"{exc}\n\n" + (rpc_spec.usage_line(rpc_spec.get_spec(method))
                                        if rpc_spec.get_spec(method) else ""))

    timeout_opt = opts.get("rpcclienttimeout", DEFAULT_TIMEOUT)
    try:
        timeout = float(timeout_opt) or None
    except ValueError:
        raise CLIError(f"invalid -rpcclienttimeout: {timeout_opt}")

    host, ports, creds = build_endpoint(opts)
    result = call_with_retry(host, ports, creds, method, params, timeout, bool(opts.get("rpcwait")))

    out = format_result(result)
    if out != "":
        sys.stdout.write(out + "\n")
        sys.stdout.flush()
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        code = run(argv)
    except RPCFailure as exc:
        print(f"error code: {exc.code}\nerror message:\n{exc.message}", file=sys.stderr)
        code = EXIT_FAIL
    except CLIError as exc:
        print(f"error: {exc}", file=sys.stderr)
        code = EXIT_FAIL
    except KeyboardInterrupt:
        code = 130
    except BrokenPipeError:
        # e.g. `tencoin-cli getrawmempool | head`: close quietly like any unix tool
        try:
            sys.stdout.close()
        except Exception:
            pass
        code = EXIT_OK
    sys.exit(code)


if __name__ == "__main__":
    main()
