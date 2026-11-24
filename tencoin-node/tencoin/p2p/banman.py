"""
Ban manager (banman): who this node refuses to talk to, and for how long.

  * ban()/unban()/clear()/list() are what the `setban` / `listbanned` / `clearbanned` RPCs and the
    Peers tab (right-click > Ban ... / Unban) call;
  * misbehaving() adds to a peer's ban score; at BAN_THRESHOLD the peer is banned for the default
    time (24 h) -- this is how the protocol code punishes garbage, floods and rule violations;
  * the list is saved to banlist.json (written atomically: temp file + rename) and survives a
    restart; expired bans are dropped when loaded and while running.

A ban covers an IP address or a subnet (CIDR, e.g. 203.0.113.0/24).
"""

import ipaddress
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("Tencoin.ban")

BAN_THRESHOLD = 100
DEFAULT_BAN_SECONDS = 24 * 3600
MAX_BAN_SECONDS = 10 * 365 * 24 * 3600     # "forever" is stored as ten years


def parse_subnet(text: str):
    """'1.2.3.4' or '1.2.3.0/24' -> ip_network. Raises ValueError for anything else."""
    text = str(text).strip()
    if not text:
        raise ValueError("empty address")
    return ipaddress.ip_network(text, strict=False)


class BanMan:
    def __init__(self, path: Optional[str] = None):
        self.path = Path(path) if path else None
        self.lock = threading.RLock()
        # str(network) -> {"until": ts, "created": ts, "reason": str}
        self._bans: Dict[str, Dict[str, Any]] = {}
        self._scores: Dict[str, int] = {}          # per connection key (ip:port), memory only
        self._load()

    # ------------------------------------------------------------------ persistence
    def _load(self):
        if not self.path or not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            now = time.time()
            for net, v in (data.get("bans") or {}).items():
                try:
                    parse_subnet(net)
                    if float(v["until"]) > now:
                        self._bans[net] = {"until": float(v["until"]), "created": float(v.get("created", now)),
                                           "reason": str(v.get("reason", ""))}
                except (ValueError, KeyError, TypeError):
                    continue
        except Exception as e:
            log.warning(f"Could not read the ban list {self.path}: {e!r} (starting with an empty one)")

    def _save(self):
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps({"version": 1, "bans": self._bans}, indent=1), encoding="utf-8")
            with open(tmp, "rb") as f:
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except Exception as e:
            log.warning(f"Could not save the ban list: {e!r}")

    # ------------------------------------------------------------------ queries
    def _sweep(self, now: float):
        gone = [n for n, v in self._bans.items() if v["until"] <= now]
        for n in gone:
            del self._bans[n]
        if gone:
            self._save()

    def is_banned(self, ip: str) -> bool:
        with self.lock:
            if not self._bans:
                return False
            now = time.time()
            self._sweep(now)
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return False
            for net in self._bans:
                n = ipaddress.ip_network(net)
                if addr.version == n.version and addr in n:
                    return True
            return False

    def list(self) -> List[Dict[str, Any]]:
        with self.lock:
            now = time.time()
            self._sweep(now)
            return [{"address": net, "ban_created": int(v["created"]), "banned_until": int(v["until"]),
                     "time_remaining": max(0, int(v["until"] - now)), "ban_reason": v.get("reason", "")}
                    for net, v in sorted(self._bans.items(), key=lambda kv: kv[1]["until"])]

    # ------------------------------------------------------------------ changes
    def ban(self, address: str, seconds: Optional[float] = None, reason: str = "manually added",
            absolute: bool = False) -> str:
        """
        Ban an address or subnet. `seconds` is the duration (None = 24 h); with absolute=True it is
        instead the unix time at which the ban ends. Returns the canonical subnet string.
        """
        net = str(parse_subnet(address))
        if "/" not in str(address) and "/" in net:       # keep a single IP as a single IP
            net = net.split("/")[0]
        now = time.time()
        if absolute and seconds is not None:
            until = float(seconds)
        else:
            until = now + (DEFAULT_BAN_SECONDS if not seconds else float(seconds))
        until = min(until, now + MAX_BAN_SECONDS)
        if until <= now:
            raise ValueError("the ban would already be over")
        with self.lock:
            self._bans[net] = {"until": until, "created": now, "reason": reason}
            self._save()
        log.info(f"[BAN] {net} banned for {int(until - now)}s ({reason})")
        return net

    def unban(self, address: str) -> bool:
        net = str(parse_subnet(address))
        if "/" not in str(address) and "/" in net:
            net = net.split("/")[0]
        with self.lock:
            if net not in self._bans:
                return False
            del self._bans[net]
            self._save()
        log.info(f"[BAN] {net} unbanned")
        return True

    def clear(self) -> int:
        with self.lock:
            n = len(self._bans)
            self._bans.clear()
            self._save()
        return n

    # ------------------------------------------------------------------ misbehaviour
    def misbehaving(self, conn_key: str, score: int, reason: str) -> bool:
        """
        Add `score` to a connection's ban score. Returns True when the threshold was reached: the
        peer's IP is then banned (24 h) and the caller must disconnect it.
        """
        with self.lock:
            total = self._scores.get(conn_key, 0) + int(score)
            self._scores[conn_key] = total
        log.warning(f"[BAN] {conn_key} misbehaving: {reason} (+{score}, score {total}/{BAN_THRESHOLD})")
        if total >= BAN_THRESHOLD:
            ip = conn_key.rsplit(":", 1)[0]
            try:
                self.ban(ip, DEFAULT_BAN_SECONDS, f"ban score {total}: {reason}")
            except ValueError:
                pass
            return True
        return False

    def set_score(self, conn_key: str, score: int):
        """Start a connection with a ban score it already earned (same node id, new address)."""
        with self.lock:
            if score > 0:
                self._scores[conn_key] = max(self._scores.get(conn_key, 0), int(score))

    def score(self, conn_key: str) -> int:
        with self.lock:
            return self._scores.get(conn_key, 0)

    def forget(self, conn_key: str):
        with self.lock:
            self._scores.pop(conn_key, None)
