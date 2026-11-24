"""
P2P message serialization and parsing
"""

import logging
import os
import socket
import struct
import time
from typing import Tuple, List, Optional, Dict, Any
from ..utils.crypto import sha256d
from .protocol import (TENCOIN_MAGIC, MSG_NAMES, MSG_INV, MSG_GETDATA, MSG_NOTFOUND, MSG_MEMPOOL,
                       MSG_ADDR2, MSG_IDENTITY, MAX_INV_ITEMS, MAX_ADDR2_ITEMS, MAX_PAYLOAD, MAX_PAYLOAD_DEFAULT)
from .netaddress import ip_to_16, ip_from_16
from ..utils.constants import USER_AGENT


# ========================
# Bitcoin-standard primitive encoders/decoders
# (varint, var_str, net_addr) -- used by the VERSION message below.
# See: https://en.bitcoin.it/wiki/Protocol_documentation#Common_structures
# ========================

def _encode_varint(n: int) -> bytes:
    if n < 0xfd:
        return struct.pack("<B", n)
    elif n <= 0xffff:
        return b'\xfd' + struct.pack("<H", n)
    elif n <= 0xffffffff:
        return b'\xfe' + struct.pack("<I", n)
    else:
        return b'\xff' + struct.pack("<Q", n)


def _decode_varint(data: bytes, offset: int) -> Tuple[int, int]:
    prefix = data[offset]
    if prefix < 0xfd:
        return prefix, offset + 1
    elif prefix == 0xfd:
        return struct.unpack_from("<H", data, offset + 1)[0], offset + 3
    elif prefix == 0xfe:
        return struct.unpack_from("<I", data, offset + 1)[0], offset + 5
    else:
        return struct.unpack_from("<Q", data, offset + 1)[0], offset + 9


def _encode_varstr(data: bytes) -> bytes:
    return _encode_varint(len(data)) + data


def _decode_varstr(data: bytes, offset: int) -> Tuple[bytes, int]:
    length, offset = _decode_varint(data, offset)
    value = data[offset:offset + length]
    if len(value) < length:
        raise struct.error("varstr length exceeds remaining payload")
    return value, offset + length


def _encode_net_addr(ip: str, port: int, services: int = 0) -> bytes:
    """
    26-byte net_addr exactly as embedded in VERSION (no leading 4-byte
    time field -- that only exists in the per-entry net_addr used inside
    an ADDR message): services(8, LE) + ip(16, IPv4-mapped IPv6) +
    port(2, big-endian -- the one field in the whole protocol that isn't
    little-endian).
    """
    out = struct.pack("<Q", services & 0xFFFFFFFFFFFFFFFF)
    try:
        out += b'\x00' * 10 + b'\xff\xff' + socket.inet_aton(ip)
    except OSError:
        try:
            out += socket.inet_pton(socket.AF_INET6, ip)
        except OSError:
            out += b'\x00' * 16
    out += struct.pack(">H", port & 0xFFFF)
    return out


def _decode_net_addr(data: bytes, offset: int) -> Tuple[Dict[str, Any], int]:
    services = struct.unpack_from("<Q", data, offset)[0]
    ip_bytes = data[offset + 8:offset + 24]
    port = struct.unpack_from(">H", data, offset + 24)[0]
    if ip_bytes[:12] == b'\x00' * 10 + b'\xff\xff':
        ip = socket.inet_ntoa(ip_bytes[12:16])
    else:
        try:
            ip = socket.inet_ntop(socket.AF_INET6, ip_bytes)
        except OSError:
            ip = "0.0.0.0"
    return {'services': services, 'ip': ip, 'port': port}, offset + 26


class OversizedMessage(Exception):
    """A message header announced a payload larger than the protocol allows for its type."""

    def __init__(self, msg_type: int, size: int):
        super().__init__(f"{MSG_NAMES.get(msg_type, msg_type)} payload of {size} bytes exceeds the limit")
        self.msg_type = msg_type
        self.size = size


class P2PMessage:
    """
    P2P message framing with magic bytes, type, length, checksum, and payload
    Format: [magic:4][type:1][length:4][checksum:4][payload:length]
    """
    
    HEADER_SIZE = 13  # 4 + 1 + 4 + 4
    
    @staticmethod
    def pack(msg_type: int, payload: bytes) -> bytes:
        """
        Pack a message for sending
        
        Args:
            msg_type: Message type constant (e.g., MSG_VERSION)
            payload: Message payload bytes
        
        Returns:
            Packed message ready for network transmission
        """
        checksum = sha256d(payload)[:4]
        return struct.pack("<I", TENCOIN_MAGIC) + \
               struct.pack("<B", msg_type) + \
               struct.pack("<I", len(payload)) + \
               checksum + \
               payload
    
    @staticmethod
    def unpack(data: bytes, offset: int = 0) -> Tuple[Optional[int], Optional[bytes], int]:
        """
        Unpack a single message from buffer
        
        Args:
            data: Buffer containing message(s)
            offset: Starting offset
        
        Returns:
            (msg_type, payload, new_offset) or (None, None, offset) if incomplete
        """
        if offset + P2PMessage.HEADER_SIZE > len(data):
            return None, None, offset
        
        magic = struct.unpack_from("<I", data, offset)[0]
        if magic != TENCOIN_MAGIC:
            # Skip invalid byte and try again
            return None, None, offset + 1
        
        msg_type = struct.unpack_from("<B", data, offset + 4)[0]
        payload_len = struct.unpack_from("<I", data, offset + 5)[0]
        checksum = data[offset + 9:offset + 13]
        if payload_len > MAX_PAYLOAD.get(msg_type, MAX_PAYLOAD_DEFAULT):
            raise OversizedMessage(msg_type, payload_len)
        
        total_len = P2PMessage.HEADER_SIZE + payload_len
        if offset + total_len > len(data):
            return None, None, offset  # Incomplete message
        
        payload = data[offset + 13:offset + 13 + payload_len]
        
        # Verify checksum
        if sha256d(payload)[:4] != checksum:
            # Invalid checksum, skip header
            return None, None, offset + P2PMessage.HEADER_SIZE
        
        return msg_type, payload, offset + total_len
    
    @staticmethod
    def unpack_all(data: bytes) -> Tuple[List[Tuple[int, bytes]], bytes]:
        """
        Unpack all complete messages from buffer
        
        Args:
            data: Buffer containing messages
        
        Returns:
            (list of (msg_type, payload), remaining_data)
        """
        messages = []
        offset = 0
        
        while offset < len(data):
            msg_type, payload, new_offset = P2PMessage.unpack(data, offset)
            if msg_type is None:
                break
            messages.append((msg_type, payload))
            offset = new_offset
        
        return messages, data[offset:]


class MessageHandler:
    """
    Handles incoming P2P messages and routes them to appropriate callbacks
    """
    
    def __init__(self):
        self.handlers: Dict[int, List[callable]] = {}
    
    def register_handler(self, msg_type: int, callback: callable):
        """Register a callback for a specific message type"""
        if msg_type not in self.handlers:
            self.handlers[msg_type] = []
        self.handlers[msg_type].append(callback)
    
    def unregister_handler(self, msg_type: int, callback: callable):
        """Unregister a callback"""
        if msg_type in self.handlers:
            self.handlers[msg_type].remove(callback)
    
    def handle_message(self, msg_type: int, payload: bytes, peer_addr: str) -> bool:
        """
        Handle an incoming message
        
        Returns:
            True if message was handled, False otherwise
        """
        if msg_type not in self.handlers:
            return False
        
        for callback in self.handlers[msg_type]:
            try:
                callback(msg_type, payload, peer_addr)
            except Exception as e:
                logging.getLogger("Tencoin.p2p").exception(
                    f"Error in message handler for {MSG_NAMES.get(msg_type, msg_type)} from {peer_addr}: {e}")
        
        return True


class MessageFactory:
    """
    Factory for creating P2P messages with structured payloads
    """
    
    @staticmethod
    def version_message(version: int, height: int, user_agent: str = USER_AGENT,
                        services: int = 0, nonce: Optional[int] = None,
                        addr_recv: Tuple[str, int] = ("0.0.0.0", 0),
                        addr_from: Tuple[str, int] = ("0.0.0.0", 0),
                        relay: bool = True) -> bytes:
        """
        Bitcoin Core VERSION payload, byte-for-byte
        (https://en.bitcoin.it/wiki/Protocol_documentation#version):

            version(4, int32 LE) + services(8, uint64 LE) + timestamp(8, int64 LE)
            + addr_recv(26, net_addr) + addr_from(26, net_addr)
            + nonce(8, uint64 LE) + user_agent(var_str)
            + start_height(4, int32 LE) + relay(1, bool)

        `nonce`: random per-session value used to detect self-connections
        (a node that sees its own nonce come back knows it dialed itself).
        Pass the same nonce on every VERSION this session sends so the
        receiving side's self-connection check is meaningful.
        `addr_recv`/`addr_from`: best-effort, exactly as real Bitcoin
        nodes send them -- not authenticated or relied upon for security.
        """
        if nonce is None:
            nonce = struct.unpack("<Q", os.urandom(8))[0]

        payload = struct.pack("<i", version)
        payload += struct.pack("<Q", services & 0xFFFFFFFFFFFFFFFF)
        payload += struct.pack("<q", int(time.time()))
        payload += _encode_net_addr(addr_recv[0], addr_recv[1])
        payload += _encode_net_addr(addr_from[0], addr_from[1], services=services)
        payload += struct.pack("<Q", nonce & 0xFFFFFFFFFFFFFFFF)
        payload += _encode_varstr(user_agent.encode('utf-8'))
        payload += struct.pack("<i", height)
        payload += struct.pack("<?", relay)

        return P2PMessage.pack(MSG_VERSION, payload)

    @staticmethod
    def verack_message() -> bytes:
        """Create a VERACK message"""
        return P2PMessage.pack(MSG_VERACK, b"")
    
    @staticmethod
    def identity_message(node_id: bytes) -> bytes:
        """IDENTITY: the sender's persistent node id (NODE_ID_LEN bytes)."""
        return P2PMessage.pack(MSG_IDENTITY, bytes(node_id))

    @staticmethod
    def getblocks_message(start_height: int) -> bytes:
        """Create a GETBLOCKS message"""
        payload = struct.pack("<I", start_height)
        return P2PMessage.pack(MSG_GETBLOCKS, payload)
    
    @staticmethod
    def block_message(block_data: bytes) -> bytes:
        """Create a BLOCK message"""
        return P2PMessage.pack(MSG_BLOCK, block_data)
    
    @staticmethod
    def tx_message(tx_data: bytes) -> bytes:
        """Create a TX message"""
        return P2PMessage.pack(MSG_TX, tx_data)
    
    @staticmethod
    def ping_message(height: Optional[int] = None) -> bytes:
        """
        PING: timestamp (8, double) [+ sender's block height (4, int32)]. An older node reads only
        the first 8 bytes and echoes the whole payload, so the optional tail is harmless to it.
        """
        payload = struct.pack("<d", time.time())
        if height is not None:
            payload += struct.pack("<i", int(height))
        return P2PMessage.pack(MSG_PING, payload)
    
    @staticmethod
    def pong_message(sent_timestamp: float, height: Optional[int] = None) -> bytes:
        """PONG: the timestamp of the PING [+ the answering node's own block height]."""
        payload = struct.pack("<d", sent_timestamp)
        if height is not None:
            payload += struct.pack("<i", int(height))
        return P2PMessage.pack(MSG_PONG, payload)

    @staticmethod
    def parse_ping_height(payload: bytes) -> Optional[int]:
        """The height carried after the timestamp, if any. (Only trust it from a P2P v2 peer: an
        older node echoes OUR ping, so the height in its pong is ours.)"""
        if len(payload) >= 12:
            return struct.unpack_from("<i", payload, 8)[0]
        return None

    # ------------------------------------------------------------------ INV / GETDATA / NOTFOUND
    @staticmethod
    def _inv_payload(items: List[Tuple[int, str]]) -> bytes:
        """varint count + (type(1) + hash(32)) per item; the hash is the 64-digit hex txid / block hash."""
        out = _encode_varint(len(items))
        for kind, h in items:
            out += struct.pack("<B", kind) + bytes.fromhex(h)
        return out

    @staticmethod
    def inv_message(items: List[Tuple[int, str]]) -> bytes:
        return P2PMessage.pack(MSG_INV, MessageFactory._inv_payload(items))

    @staticmethod
    def getdata_message(items: List[Tuple[int, str]]) -> bytes:
        return P2PMessage.pack(MSG_GETDATA, MessageFactory._inv_payload(items))

    @staticmethod
    def notfound_message(items: List[Tuple[int, str]]) -> bytes:
        return P2PMessage.pack(MSG_NOTFOUND, MessageFactory._inv_payload(items))

    @staticmethod
    def mempool_message() -> bytes:
        """Ask the peer for the txids in its mempool (it answers with INV messages)."""
        return P2PMessage.pack(MSG_MEMPOOL, b"")

    @staticmethod
    def parse_inv(payload: bytes) -> List[Tuple[int, str]]:
        """
        Strict decoder shared by INV, GETDATA and NOTFOUND. Raises ValueError for anything
        malformed (too many items, truncated, trailing bytes) -- the caller punishes the peer.
        """
        try:
            count, off = _decode_varint(payload, 0)
        except (IndexError, struct.error):
            raise ValueError("bad item count")
        if count > MAX_INV_ITEMS:
            raise ValueError(f"too many items ({count})")
        if len(payload) != off + count * 33:
            raise ValueError("payload length does not match the item count")
        items = []
        for _ in range(count):
            kind = payload[off]
            items.append((kind, payload[off + 1:off + 33].hex()))
            off += 33
        return items

    # ------------------------------------------------------------------ ADDR2
    @staticmethod
    def addr2_message(entries: List[Dict[str, Any]]) -> bytes:
        """
        ADDR with timestamps: varint count + per entry time(4, uint32 LE) + services(8, uint64 LE)
        + ip(16, IPv4-mapped) + port(2, big-endian). Entries: {'ip','port','time','services'}.
        """
        entries = entries[:MAX_ADDR2_ITEMS]
        out = _encode_varint(len(entries))
        for e in entries:
            out += struct.pack("<I", int(e.get("time", 0)) & 0xFFFFFFFF)
            out += struct.pack("<Q", int(e.get("services", 0)) & 0xFFFFFFFFFFFFFFFF)
            out += ip_to_16(e["ip"]) + struct.pack(">H", int(e["port"]) & 0xFFFF)
        return P2PMessage.pack(MSG_ADDR2, out)

    @staticmethod
    def parse_addr2(payload: bytes) -> List[Dict[str, Any]]:
        try:
            count, off = _decode_varint(payload, 0)
        except (IndexError, struct.error):
            raise ValueError("bad item count")
        if count > MAX_ADDR2_ITEMS:
            raise ValueError(f"too many addresses ({count})")
        if len(payload) != off + count * 30:
            raise ValueError("payload length does not match the address count")
        out = []
        for _ in range(count):
            t, = struct.unpack_from("<I", payload, off)
            svc, = struct.unpack_from("<Q", payload, off + 4)
            ip = ip_from_16(payload[off + 12:off + 28])
            port, = struct.unpack_from(">H", payload, off + 28)
            off += 30
            if ip and port:
                out.append({"ip": ip, "port": port, "time": t, "services": svc})
        return out
    
    @staticmethod
    def getaddr_message() -> bytes:
        """Create a GETADDR message"""
        return P2PMessage.pack(MSG_GETADDR, b"")
    
    @staticmethod
    def addr_message(peers: List[Tuple[str, int]]) -> bytes:
        """
        Create an ADDR message with peer addresses
        
        Args:
            peers: List of (ip, port) tuples
        """
        payload = struct.pack("<H", len(peers))
        
        for ip, port in peers[:250]:  # Limit to 250 peers per message
            try:
                ip_bytes = socket.inet_aton(ip)
                payload += ip_bytes
                payload += struct.pack("<H", port)
            except:
                continue
        
        return P2PMessage.pack(MSG_ADDR, payload)
    
    @staticmethod
    def parse_version(payload: bytes) -> Dict[str, Any]:
        """
        Parse a Bitcoin-Core-format VERSION payload (see version_message
        above for the exact layout). Each field is only added to the
        result once enough bytes remain, so a truncated/legacy payload
        still yields whatever prefix could be read instead of raising.
        """
        result: Dict[str, Any] = {}
        if len(payload) < 20:
            return result

        offset = 0
        result['version'] = struct.unpack_from("<i", payload, offset)[0]; offset += 4
        result['services'] = struct.unpack_from("<Q", payload, offset)[0]; offset += 8
        result['timestamp'] = struct.unpack_from("<q", payload, offset)[0]; offset += 8

        if len(payload) < offset + 26:
            return result
        result['addr_recv'], offset = _decode_net_addr(payload, offset)

        if len(payload) < offset + 26:
            return result
        result['addr_from'], offset = _decode_net_addr(payload, offset)

        if len(payload) < offset + 8:
            return result
        result['nonce'] = struct.unpack_from("<Q", payload, offset)[0]; offset += 8

        try:
            agent_bytes, offset = _decode_varstr(payload, offset)
        except (IndexError, struct.error):
            return result
        result['user_agent'] = agent_bytes.decode('utf-8', errors='replace')

        if len(payload) < offset + 4:
            return result
        result['height'] = struct.unpack_from("<i", payload, offset)[0]; offset += 4

        # relay flag was only added in BIP37 (protocol >= 70001); absence
        # means "yes, relay" by the older, implicit convention.
        result['relay'] = bool(payload[offset]) if len(payload) >= offset + 1 else True

        return result
    
    @staticmethod
    def parse_ping(payload: bytes) -> Optional[float]:
        """Parse PING message payload"""
        if len(payload) >= 8:
            return struct.unpack_from("<d", payload, 0)[0]
        return None
    
    @staticmethod
    def parse_addr(payload: bytes) -> List[Tuple[str, int]]:
        """Parse ADDR message payload"""
        if len(payload) < 2:
            return []
        
        count = struct.unpack_from("<H", payload, 0)[0]
        offset = 2
        peers = []
        
        for _ in range(count):
            if offset + 6 > len(payload):
                break
            
            ip_bytes = payload[offset:offset+4]
            port = struct.unpack_from("<H", payload, offset+4)[0]
            offset += 6
            
            try:
                import socket
                ip = socket.inet_ntoa(ip_bytes)
                peers.append((ip, port))
            except:
                continue
        
        return peers

# Import socket for addr_message
import socket
from .protocol import MSG_VERSION, MSG_VERACK, MSG_GETBLOCKS, MSG_BLOCK, MSG_TX
from .protocol import MSG_PING, MSG_PONG, MSG_GETADDR, MSG_ADDR