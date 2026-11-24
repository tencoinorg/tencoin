"""
P2P protocol constants and message types
"""

from ..utils.constants import DEFAULT_DNS_SEED, DEFAULT_P2P_PORT, PROTOCOL_VERSION  # noqa: F401 (re-exported)

# Message types
MSG_VERSION = 1      # Version handshake
MSG_VERACK = 2       # Version acknowledgement
MSG_GETBLOCKS = 3    # Request blocks from a height
MSG_INV = 4          # Inventory (list of hashes)
MSG_GETDATA = 5      # Request data for inventory items
MSG_BLOCK = 6        # Block data
MSG_TX = 7           # Transaction data
MSG_PING = 8         # Ping message (keep-alive, RTT measurement)
MSG_PONG = 9         # Pong response
MSG_GETADDR = 10     # Request peer addresses
MSG_ADDR = 11        # Peer addresses
MSG_GETHEADERS = 12  # Request block headers
MSG_HEADERS = 13     # Block headers response
# Added in 1.5.9 (older nodes ignore message types they do not know)
MSG_NOTFOUND = 14    # "I do not have what you asked for" (answer to GETDATA)
MSG_MEMPOOL = 15     # Ask a peer for the list of transactions in its mempool (answered with INV)
MSG_ADDR2 = 16       # Peer addresses with timestamp and services
# Persistent node id (32 random bytes), sent right after VERSION. A node that does not know this type
# ignores it, so older nodes keep working; they just have no identity.
MSG_IDENTITY = 17
NODE_ID_LEN = 32

# Message type names (for debugging)
MSG_NAMES = {
    MSG_VERSION: "VERSION",
    MSG_VERACK: "VERACK",
    MSG_GETBLOCKS: "GETBLOCKS",
    MSG_INV: "INV",
    MSG_GETDATA: "GETDATA",
    MSG_BLOCK: "BLOCK",
    MSG_TX: "TX",
    MSG_PING: "PING",
    MSG_PONG: "PONG",
    MSG_GETADDR: "GETADDR",
    MSG_ADDR: "ADDR",
    MSG_GETHEADERS: "GETHEADERS",
    MSG_HEADERS: "HEADERS",
    MSG_NOTFOUND: "NOTFOUND",
    MSG_MEMPOOL: "MEMPOOL",
    MSG_ADDR2: "ADDR2",
    MSG_IDENTITY: "IDENTITY",
}

# Inventory types (INV / GETDATA / NOTFOUND items)
INV_TX = 1
INV_BLOCK = 2

# Largest payload accepted for each message type (bytes). Anything bigger is a protocol violation.
MAX_PAYLOAD_DEFAULT = 4 * 1000 * 1000
MAX_PAYLOAD = {
    MSG_VERSION: 2 * 1000,
    MSG_VERACK: 0,
    MSG_GETBLOCKS: 64,
    MSG_PING: 64,
    MSG_PONG: 64,
    MSG_GETADDR: 0,
    MSG_MEMPOOL: 0,
    MSG_ADDR: 4 * 1000,
    MSG_ADDR2: 40 * 1000,
    MSG_IDENTITY: 64,
    MSG_INV: 5 + 50000 * 33,
    MSG_GETDATA: 5 + 50000 * 33,
    MSG_NOTFOUND: 5 + 50000 * 33,
    MSG_TX: 4 * 1000 * 1000,
    MSG_BLOCK: 32 * 1000 * 1000,
}
MAX_INV_ITEMS = 50000        # items in one INV / GETDATA / NOTFOUND
INV_BATCH = 5000             # items per INV message this node sends
GETDATA_BATCH = 1000         # items per GETDATA message this node sends
MAX_ADDR2_ITEMS = 1000

# Network magic (Tencoin specific)
TENCOIN_MAGIC = 0x100e0d0a

# Connection management
MIN_PEER_CONNECTIONS = 1
TARGET_PEER_CONNECTIONS = 8      # outbound connections the node tries to keep
MAX_PEER_CONNECTIONS = 40        # default for `max_connections`: outbound + inbound
MAX_INBOUND_PER_IP = 6           # simultaneous inbound connections from one address
PEER_DISCOVERY_INTERVAL = 600    # 10 minutes: GETADDR round
PEER_CONNECTION_TIMEOUT = 5      # seconds
PEER_MAINTENANCE_INTERVAL = 120  # 2 minutes
PEER_RECONNECT_INTERVAL = 15     # seconds between reconnect rounds while NO peer is connected
DIAL_PARALLELISM = 8             # outgoing connection attempts made at the same time
MAX_DIAL_ATTEMPTS_PER_ROUND = 40 # attempts in one reconnect round (the rest follow in the next round)
DNS_RETRY_INTERVAL = 600         # DNS seed is asked again at most this often while NO peer is connected
PING_INTERVAL = 120              # seconds between keep-alive pings to every peer
HANDSHAKE_TIMEOUT = 30           # a peer that has not sent VERSION this long after connecting is dropped
TX_REQUEST_TIMEOUT = 60          # a GETDATA for a transaction is forgotten (and may go to another peer) after this
MEMPOOL_SYNC_PEERS = 3           # peers asked for their mempool once, at start-up
MEMPOOL_REQUEST_MIN_INTERVAL = 60  # a peer may ask for our mempool at most once per this many seconds

# Adaptive sync chunk sizes (number of blocks)
ADAPTIVE_CHUNKS = [2000, 5000]

# RTT thresholds for adaptive chunk selection (milliseconds)
CHUNK_RTT_THRESHOLDS = [
    (100, ADAPTIVE_CHUNKS[1]),   # Very fast connection -> big chunk
    (200, ADAPTIVE_CHUNKS[1]),
    (400, ADAPTIVE_CHUNKS[0]),
    (800, ADAPTIVE_CHUNKS[0]),
    (1500, ADAPTIVE_CHUNKS[0]),
    (999999, ADAPTIVE_CHUNKS[0]),  # Slow connection -> small chunk
]

# Rate limits for requests that make the node work: kind -> (burst, refill per second).
# GETBLOCKS is keyed by IP (every sync chunk of an older node arrives on a new connection).
RATE_LIMITS = {
    "getblocks": (20, 2.0),
    "getaddr": (1, 1.0 / 600),
    "mempool": (1, 1.0 / MEMPOOL_REQUEST_MIN_INTERVAL),
    "getdata": (20000, 2000.0),     # cost = number of items asked for
    "inv": (50000, 5000.0),         # cost = number of items announced
    "msg": (3000, 600.0),           # every message of a connection
}
