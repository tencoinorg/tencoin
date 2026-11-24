"""
Tencoin Network Constants
"""

# Node version / user agent: NEVER edit here. The version lives only in
# tencoin/release.py and everything below follows it automatically.
from ..release import VERSION as NODE_VERSION, version_int as _version_int, user_agent as _user_agent

USER_AGENT = _user_agent(NODE_VERSION)          # "/Tencoin:<version>/" announced in the P2P handshake
NODE_VERSION_INT = _version_int(NODE_VERSION)   # 1.5.6 -> 10506
PROTOCOL_VERSION = 2   # 2 = P2P v2 (INV/GETDATA relay, mempool message, ADDR2); version 1 peers still work

# Network Magic
TENCOIN_MAGIC = 0x100e0d0a

# Ports
DEFAULT_P2P_PORT = 10110
DEFAULT_RPC_PORT = 10111
WEB_DASHBOARD_PORT = 8080

# Blockchain Constants
DEFAULT_BLK = "blk00000.dat"
UTXO_DB_FILE = "utxo.db"          # legacy (SQLite) UTXO set; since 1.6 the UTXO set lives in <datadir>/chainstate

# ---- Block storage layout (<datadir>/blocks and <datadir>/chainstate), modelled on Bitcoin Core ----------
# Block files are cut into numbered pieces of at most MAX_BLOCKFILE_SIZE bytes. The node computes every
# size from MiB so there is nothing to mistype: 128 MiB = 128 * 1024 * 1024 = 134,217,728 bytes.
# (Bitcoin Core: PR #1677, Pieter Wuille, 2012 -- files of at most 128 MiB, allocated in 16 MiB chunks
# so the disk is not fragmented into thousands of tiny extents.)
_MIB = 1024 * 1024
MAX_BLOCKFILE_SIZE = 128 * _MIB          # blkNNNNN.dat never grows past this (0x8000000)
BLOCKFILE_CHUNK_SIZE = 16 * _MIB         # a blk file is preallocated in steps of this size
UNDOFILE_CHUNK_SIZE = 1 * _MIB           # revNNNNN.dat (undo data) is preallocated in 1 MiB steps
BLOCK_FILE_PREFIX = "blk"                # blk00000.dat, blk00001.dat, ...
UNDO_FILE_PREFIX = "rev"                 # rev00000.dat, rev00001.dat, ...
BLOCK_FILE_SUFFIX = ".dat"
BLOCK_INDEX_DIR = "index"                # <datadir>/blocks/index   (LevelDB: where every block is)
CHAINSTATE_DIR = "chainstate"            # <datadir>/chainstate     (LevelDB: every unspent output)
assert MAX_BLOCKFILE_SIZE == 134_217_728 and BLOCKFILE_CHUNK_SIZE == 16_777_216
assert MAX_BLOCKFILE_SIZE % BLOCKFILE_CHUNK_SIZE == 0
PEER_DB_FILE = "peers.db"
BANLIST_FILE = "banlist.json"      # banman: banned addresses (setban / Peers tab), survives a restart
MEMPOOL_DB_FILE = "mempool.db"

DUST_LIMIT = 546
# TMSG (on-chain message) transactions: an OP_RETURN output whose payload starts
# with b"TMSG". In such a transaction the dust limit is 1 Teno instead of 546.
TMSG_MAGIC = b"TMSG"
TMSG_DUST_LIMIT = 1
# The dust limit is only enforced for blocks at this height or higher; earlier
# blocks (e.g. height 14199 has a 2-Teno normal output) have no dust minimum.
DUST_LIMIT_HEIGHT = 20000
OP_RETURN = 0x6a
OP_RETURN_MAX_SIZE = 1024  # Tencoin: 1024 bytes (Bitcoin is 80)

# TMSG v1 payload (see wallet/tmsg_crypto.py):
#   "TMSG"(4) + version(1) + ephemeral pubkey(33) + nonce(12) + AES-GCM ciphertext + tag(16)
# so every encrypted message costs 66 bytes on top of its UTF-8 text.
TMSG_VERSION = 0x01
TMSG_PAYLOAD_OVERHEAD = 66
# The node measures an OP_RETURN as len(script) - 1, i.e. INCLUDING the push opcode and its
# length bytes (OP_PUSHDATA2 + 2 length bytes = 3) -- not just the data. So of the 1024 bytes,
# 3 go to the push header, 66 to the encryption envelope, and the rest is the message.
TMSG_PUSH_HEADER_MAX = 3
TMSG_MAX_MESSAGE_BYTES = OP_RETURN_MAX_SIZE - TMSG_PUSH_HEADER_MAX - TMSG_PAYLOAD_OVERHEAD  # 955
# A TMSG send always pays this fixed fee rate (Teno per byte of transaction size).
TMSG_FEE_RATE = 655
# Where the leftover of a TMSG send goes. True: back to the address the message was sent from, so that
# address keeps its funds and the chat can go on (a message must always be paid from its own address, and
# that address would otherwise be empty after the first message). False: to a fresh BIP-84 change address.
TMSG_CHANGE_TO_SENDER = True
TMSG_MIN_AMOUNT = 1  # Teno; the recipient output of a TMSG transaction may be as small as the TMSG dust limit

# Native Conditional Outputs (0xC1..0xC5 in use, 0xC6..0xCF reserved)
COND_FLAG_TIMELOCK = 0xC1
COND_FLAG_HASHLOCK = 0xC2
COND_FLAG_TIMELOCK_HASHLOCK = 0xC3
COND_FLAG_HASHLOCK_EXPIRY = 0xC4
COND_FLAG_FULL = 0xC5
TIMELOCK_MODE_RESERVED = 0x00
TIMELOCK_MODE_HEIGHT = 0x01
TIMELOCK_MODE_TIMESTAMP = 0x02
HASHLOCK_MAX_PREIMAGE_SIZE = 64
HASHLOCK_MIN_PREIMAGE_SIZE = 1

# lock_time / expiry_time is a uint64 on the wire, but the UTXO database stores it as a signed SQLite
# INTEGER (max 2**63-1). A larger value used to raise OverflowError while the output was added to the
# UTXO set, so it is a consensus rule: TxOut refuses to be built or parsed with a lock_time above this.
MAX_LOCK_TIME = 2 ** 63 - 1
# Policy only (mempool): lock values below this are heights, values at or above it are timestamps
# (the same convention as Bitcoin's nLockTime) -- catches height / timestamp mix-ups.
LOCKTIME_THRESHOLD = 500_000_000

# The byte after an output's value is read as a conditional flag when it is 0xC1..0xCF, otherwise as the
# first byte of the script length. A STANDARD output whose script is 193..207 bytes long would therefore
# be mis-read, so it is always written with the 0xFD (2-byte) length form (serialize_output_script).
STD_SCRIPT_AMBIGUOUS_MIN = 0xC1
STD_SCRIPT_AMBIGUOUS_MAX = 0xCF

TENOS_PER_TEC = 10**8
INITIAL_BLOCK_REWARD = 50 * TENOS_PER_TEC
MAX_SUPPLY = 10_000_000 * TENOS_PER_TEC
HALVING_INTERVAL = 100_000
COINBASE_MATURITY = 100

# Block Time Targets (Tencoin ~5 minutes after difficulty start)
BLOCK_TIME_TARGET_OLD = 120
BLOCK_TIME_TARGET_NEW = 300
DIFFICULTY_ADJUSTMENT_INTERVAL = 2016
DIFFICULTY_START_BLOCK = 12096
# Periods 0-8 (heights below this) keep the existing retarget behaviour untouched.
# Period 9 is blocks 18144-20159 (9 * 2016 to 10 * 2016 - 1); its timestamps are
# used to compute the difficulty that block 20160 (10 * 2016, start of period 10)
# must be mined at, using the exact Bitcoin retarget formula, and it is enforced
# (block.bits must equal the computed value exactly) from this height on.
BITCOIN_RETARGET_HEIGHT = 20160
BITCOIN_RETARGET_FACTOR = 4  # Bitcoin's actual 4x clamp (the legacy path above uses 2x)
# bits 0x1c7fff80 == difficulty 2 relative to DIFFICULTY_1_BITS
POW_BITS_INITIAL = 0x1c7fff80
DIFFICULTY_1_BITS = 0x1cffff00
# Minimum difficulty is enforced only for blocks at this height or higher.
# (Early network blocks, e.g. height 11121, were mined at difficulty 1 and must stay valid.)
MIN_DIFFICULTY_HEIGHT = 14000
MIN_DIFFICULTY = 2.0
MAX_DIFFICULTY_ADJUSTMENT_FACTOR = 2
MIN_DIFFICULTY_ADJUSTMENT_FACTOR = 2
MEDIAN_TIME_SPAN = 11  # Bitcoin-style median of last 11 blocks

# Peer Management
MIN_PEER_CONNECTIONS = 1
TARGET_PEER_CONNECTIONS = 8   # outbound connections the node tries to keep
MAX_PEER_CONNECTIONS = 40     # default max_connections: outbound + inbound
PEER_DISCOVERY_INTERVAL = 600
PEER_CONNECTION_TIMEOUT = 5
PEER_MAINTENANCE_INTERVAL = 120
ADDNODE_CONNECT_TIMEOUT = 8

# Mempool Limits
MAX_MEMPOOL_SIZE_MB = 300
MAX_MEMPOOL_TX_COUNT = 50000
MIN_RELAY_FEE = 0
MEMPOOL_EXPIRY_SECONDS = 72 * 3600

# Chained (parent -> child) unconfirmed transactions. MEMPOOL POLICY ONLY, never a consensus rule: a block may
# hold chains of any length. A transaction is refused when, counting itself, it would have more than
# MAX_MEMPOOL_ANCESTORS unconfirmed ancestors, or when it would give one of its ancestors more than
# MAX_MEMPOOL_DESCENDANTS unconfirmed descendants (the same defaults Bitcoin Core uses).
MAX_MEMPOOL_ANCESTORS = 25
MAX_MEMPOOL_DESCENDANTS = 25

# PROTOCOL (CONSENSUS) RULE -- "parent before child". A transaction may spend an output of another transaction of
# the SAME block only if that transaction comes EARLIER in the block. From this block height on a block that has a
# child in front of its parent (or a transaction spending its own output) is INVALID. Below it the old, looser lookup
# is kept exactly as it was, so blocks that were valid before stay valid.
#   * 0 = the rule holds from the genesis block. That is only safe if no block of the real chain breaks it: run
#     `python scripts/audit_block_order.py <datadir>` first; if it reports a block, set this constant ABOVE the
#     highest reported height (and tell the miners / the network: it is a protocol change, see CHAIN_SPENDING.md).
#   * a node running software without this rule accepts blocks that this rule refuses (a mining node of this
#     version never builds such a block: get_block_candidates() lists parents first).
PARENT_BEFORE_CHILD_ACTIVATION_HEIGHT = 0

# Orphan transactions (a child that arrived before its parent): a small, bounded holding pool in the P2P layer.
MAX_ORPHAN_TXS = 100
MAX_ORPHAN_TX_BYTES = 100_000          # an orphan bigger than this is not kept
ORPHAN_TX_EXPIRY_SECONDS = 20 * 60

# Address formats
HRP = "tc"
P2PKH_VERSION = b'\x41'
P2SH_VERSION = b'\x32'

# WIF (Wallet Import Format) version byte: the first byte of a Base58Check-encoded PRIVATE key
# (File > Wallet > Restore Wallet > Restore from private key, and the importprivkey console command).
#
# !! CHECK THIS AGAINST tencoinlib / your reference wallet !!  This node has no earlier WIF code,
# so the value below is the Bitcoin-standard one (0x80), matching the Bitcoin-standard xprv/xpub
# version bytes used further down. If Tencoin's own wallets export WIF with another prefix (for
# example 0xC1 = P2PKH_VERSION + 0x80), change ONLY this line: a WIF whose version byte differs is
# refused with "this key belongs to another network".
WIF_VERSION = 0x80
# WIF prefixes of other well-known networks, used only to give a clearer error message when
# somebody pastes a key of another coin (the key is still refused). The active WIF_VERSION is
# never reported as foreign.
FOREIGN_WIF_VERSIONS = {
    0x80: "Bitcoin mainnet",
    0xEF: "Bitcoin testnet / regtest",
    0xB0: "Litecoin",
    0x9E: "Dogecoin",
    0xCC: "Dash",
}

# ========================
# scanhdaccount / BIP-32 watch-only derivation constants
# ========================
# SLIP-44 coin type used throughout the project for derivation paths
# (matches tencoinlib's DERIVATION_PATH = "m/84'/5353'/0'/0/0").
COIN_TYPE = 5353
BIP44_PURPOSE = 44   # p2pkh, p2sh
BIP49_PURPOSE = 49   # p2sh-wrapped p2wpkh
BIP84_PURPOSE = 84   # p2wpkh (native SegWit), p2wsh

# xpub Base58Check version bytes this node will accept for scanhdaccount.
# NOTE: these are the standard Bitcoin-mainnet BIP-32 version bytes
# (xpub=0x0488B21E / xprv=0x0488ADE4). tencoinlib was not available in this
# environment to confirm it serializes account-level extended keys with the
# same version bytes rather than Tencoin-specific ones -- if tencoinlib uses
# different version bytes, update XPUB_VERSION_BYTES (and XPRV_VERSION_BYTES,
# used only to detect and reject a private key) to match before relying on
# this in production. Getting this wrong doesn't silently produce wrong
# addresses; ExtendedPublicKey.from_xpub() rejects any version byte that
# doesn't match, so a mismatch fails loudly with a clear error rather than
# deriving garbage.
XPUB_VERSION_BYTES = bytes.fromhex("0488b21e")
XPRV_VERSION_BYTES = bytes.fromhex("0488ade4")

MAX_GAP_LIMIT = 1000       # hard server-side ceiling regardless of caller's request
DEFAULT_GAP_LIMIT = 20     # BIP-44 standard default

# Canonical genesis (MUST NEVER change; never replace with a network tip)
GENESIS_VERSION = 1
GENESIS_PREV_HASH = "0" * 64
GENESIS_MERKLE = "97ac878f8d024fd6c361a4cb8f40006708500dcc2859fd7eaf827f4f0ef06290"
GENESIS_TIMESTAMP = 1767245028
GENESIS_BITS = 0x1c0fffff
GENESIS_NONCE = 882666256
GENESIS_HASH = "00000000076ee8d3147b9dda517f16d616ec44961f0c814460dcbfa47b3cc1cf"
GENESIS_COINBASE_TX_HEX = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff5b005468652054696d65732030312f4a616e2f323032362057686572652062616e6b732063686172676520746f20636865636b2062616c616e6365732c2054656e436f696e207072657365727665732076616c756520667265656c79ffffffff0100f2052a01000000160014318c6365a4e97b685f9750836cee4f2969c5be9000000000"
GENESIS_COINBASE_TX_HASH_INTERNAL = "9062f00e4f7f82af7efd5928cc0d50086700408fcba461c3d64f028d8f87ac97"
GENESIS_COINBASE_TX_HASH_REVERSED = "97ac878f8d024fd6c361a4cb8f40006708500dcc2859fd7eaf827f4f0ef06290"
GENESIS_TXID = GENESIS_COINBASE_TX_HASH_REVERSED

# Script Opcodes
OP_0 = 0x00
OP_PUSHDATA1 = 0x4c
OP_PUSHDATA2 = 0x4d
OP_PUSHDATA4 = 0x4e
OP_1 = 0x51
OP_16 = 0x60
OP_DUP = 0x76
OP_HASH160 = 0xa9
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_CHECKSIG = 0xac
OP_CHECKMULTISIG = 0xae

# Message types
MSG_VERSION = 1
MSG_VERACK = 2
MSG_GETBLOCKS = 3
MSG_INV = 4
MSG_GETDATA = 5
MSG_BLOCK = 6
MSG_TX = 7
MSG_PING = 8
MSG_PONG = 9
MSG_GETADDR = 10
MSG_ADDR = 11
MSG_GETHEADERS = 12
MSG_HEADERS = 13
MSG_NOTFOUND = 14
MSG_MEMPOOL = 15
MSG_ADDR2 = 16

# DNS Seed. The ONLY place the seed host name is written (the explorer, tenoscan.io, is a
# different thing and does not run the seed).
DEFAULT_DNS_SEED = "seed.tencoin.org"
# Seed names an earlier release saved into config.json / tencoin.conf by mistake: replaced on load.
OBSOLETE_DNS_SEEDS = ("seed.tenoscan.io",)

# Adaptive sync
ADAPTIVE_CHUNKS = [2000, 5000]

# RPC and Config
CONFIG_FILE = "config.json"
AUTH_FILE = "auth.json"
DATADIR_POINTER_FILE = "datadir"

# createtransaction (wallet/txfile.py, wallet/createtx.py): limits of a transaction description file
MAX_DESCRIPTION_BYTES = 256      # one output's `description`, UTF-8 bytes (never truncated, an error instead)
MAX_TX_FILE_BYTES = 1 << 20      # the file itself, 1 MiB
MAX_FILE_OUTPUTS = 500           # payment outputs in one file
