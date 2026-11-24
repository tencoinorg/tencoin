"""
Network address helpers shared by addrman, connman and banman.

Only IPv4 is dialed today (the wire formats already carry 16-byte addresses, so IPv6 can be
added later without a protocol change). Pure standard library.
"""

import ipaddress
import socket
from typing import Optional


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_valid_port(port) -> bool:
    try:
        return 0 < int(port) < 65536
    except (TypeError, ValueError):
        return False


def is_routable(ip: str) -> bool:
    """
    True for an address that a stranger on the internet can reach. Addresses learned from other
    peers (ADDR / ADDR2) are only accepted when routable, so nobody can fill the address book with
    192.168.x.x or 127.0.0.1 junk. Addresses typed by the user or returned by the DNS seed are
    NOT filtered with this (a private-network or test setup must keep working).
    """
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 4:
        return a.is_global and not a.is_multicast
    return a.is_global and not a.is_multicast


def netgroup(ip: str) -> str:
    """
    The "group" an address belongs to for diversity decisions: IPv4 /16, IPv6 /32.
    Two addresses of one group are probably run by the same party, so the node avoids filling
    all its outbound slots with one group (an eclipse-attack defence, as in Bitcoin Core).
    """
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if a.version == 4:
        o = a.packed
        return f"v4:{o[0]}.{o[1]}"
    p = a.packed
    return f"v6:{p[0]:02x}{p[1]:02x}:{p[2]:02x}{p[3]:02x}"


def split_key(peer_key: str):
    """'1.2.3.4:10110' -> ('1.2.3.4', 10110)."""
    ip, port = peer_key.rsplit(":", 1)
    return ip, int(port)


def ip_to_16(ip: str) -> bytes:
    """16-byte (IPv4-mapped) form used on the wire."""
    try:
        return b"\x00" * 10 + b"\xff\xff" + socket.inet_aton(ip)
    except OSError:
        try:
            return socket.inet_pton(socket.AF_INET6, ip)
        except OSError:
            return b"\x00" * 16


def ip_from_16(raw: bytes) -> Optional[str]:
    if len(raw) != 16:
        return None
    if raw[:12] == b"\x00" * 10 + b"\xff\xff":
        return socket.inet_ntoa(raw[12:16])
    try:
        return socket.inet_ntop(socket.AF_INET6, raw)
    except OSError:
        return None
