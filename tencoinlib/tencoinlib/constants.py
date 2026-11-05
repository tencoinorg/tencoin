# tencoinlib/constants.py


MAINNET_HRP = "tc"


COIN_TYPE = 5353


# BIP purposes
BIP44_PURPOSE = 44  # Legacy P2PKH
BIP49_PURPOSE = 49  # Nested SegWit (P2SH-P2WPKH)
BIP84_PURPOSE = 84  # Native SegWit (P2WPKH)


# Default BIP44 derivation path for the primary P2PKH address
DERIVATION_PATH = f"m/{BIP44_PURPOSE}'/{COIN_TYPE}'/0'/0/0"


BIP39_ENTROPY_BITS = 128  
BIP39_CHECKSUM_BITS = 4   


P2PKH_VERSION = 0x41      
P2SH_VERSION = 0x32       
P2WPKH_VERSION = 0        


TENOS_PER_TEC = 100_000_000
DUST_LIMIT = 546


DEFAULT_RPC_PORT = 10111
DEFAULT_P2P_PORT = 10110


DEFAULT_RPC_TOKEN = ""


DEFAULT_SEED_NODES = [
    "seed.tencoin.org",
]


DEFAULT_FEE_RATE = 10  
PRIORITY_FEE_RATE = 20
ECONOMY_FEE_RATE = 5
MIN_RELAY_FEE = 1000  


MAINNET_MAGIC = b'\x0a\x0d\x0e\x10'
TESTNET_MAGIC = b'\x0b\x11\x09\x07'


OP_DUP = 0x76
OP_HASH160 = 0xa9
OP_EQUALVERIFY = 0x88
OP_CHECKSIG = 0xac
OP_EQUAL = 0x87
OP_RETURN = 0x6a
OP_PUSHDATA1 = 0x4c
OP_PUSHDATA2 = 0x4d


DEVELOPER_ADDRESS = "TASH999uKBUFN1AqAkDjJ8dQqWbXw6G5bh"

# ── Native Conditional Outputs (flag bytes 0xC1 .. 0xC5) ────────────────
# The byte that follows the 8-byte value of an output is either one of these
# flags or the first byte of a standard script-length varint. 0xC6..0xCF are
# reserved: the node rejects any transaction that uses them.
COND_FLAG_TIMELOCK = 0xC1             # C1: TIMELOCK
COND_FLAG_HASHLOCK = 0xC2             # C2: HASHLOCK
COND_FLAG_TIMELOCK_HASHLOCK = 0xC3    # C3: TIMELOCK + HASHLOCK
COND_FLAG_HASHLOCK_EXPIRY = 0xC4      # C4: HASHLOCK + EXPIRY + REFUND
COND_FLAG_FULL = 0xC5                 # C5: TIMELOCK + HASHLOCK + EXPIRY + REFUND

# All flags the library can create, parse and spend.
COND_FLAGS = (
    COND_FLAG_TIMELOCK,
    COND_FLAG_HASHLOCK,
    COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL,
)

# Flags 0xC6..0xCF are reserved for future conditional types (invalid today).
COND_FLAG_RESERVED_RANGE = range(0xC6, 0xD0)

# Human-readable names, exactly as the node reports them in `lock_type`.
COND_TYPE_NAMES = {
    COND_FLAG_TIMELOCK: "timelock",
    COND_FLAG_HASHLOCK: "hashlock",
    COND_FLAG_TIMELOCK_HASHLOCK: "timelock_hashlock",
    COND_FLAG_HASHLOCK_EXPIRY: "hashlock_expiry_refund",
    COND_FLAG_FULL: "timelock_hashlock_expiry_refund",
}

TIMELOCK_MODE_RESERVED = 0x00
TIMELOCK_MODE_HEIGHT = 0x01
TIMELOCK_MODE_TIMESTAMP = 0x02

# lock_time / expiry_time travel as a uint64 but the node stores them in a signed
# 64-bit column: anything above 2**63 - 1 is refused by the node.
MAX_LOCK_TIME = 2 ** 63 - 1

# Values below this are block heights, values at or above it are Unix timestamps
# (the same threshold Bitcoin uses for nLockTime). The node's mempool policy for
# C4/C5 refuses a timestamp typed into a height field and vice versa.
LOCKTIME_THRESHOLD = 500_000_000

# Spend zones reported by the node (`active_path`) and by this library.
PATH_LOCKED = "locked"      # C1/C3/C5: current < lock_time, nothing can be spent
PATH_REDEEM = "redeem"      # C4/C5: redeem owner + preimage
PATH_REFUND = "refund"      # C4/C5: refund owner, no preimage
PATH_OPEN = "open"          # C1/C2/C3: the single spend path is open

# C2 HASHLOCK preimage size limits — consensus rules, not just convention.
# Preimage must be raw bytes (text → UTF-8 → bytes before passing here).
HASHLOCK_MIN_PREIMAGE = 1   # bytes
HASHLOCK_MAX_PREIMAGE = 64  # bytes
HASHLOCK_HASH_SIZE = 32     # bytes — SHA256(preimage), single round

# ── TCS secret generator ────────────────────────────────────────────────
# Must stay identical to the node (tencoin/wallet/secret_engine.py):
#   TCS- + 55 random characters (A-Z, 0-9) + 5 checksum characters = 64 characters,
#   checksum = SHA-256("TCS-" + random part) as upper-case hex, first 5 characters.
SECRET_PREFIX = "TCS-"
SECRET_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
SECRET_TOTAL_LENGTH = 64                  # the prefix IS counted
SECRET_CHECKSUM_LENGTH = 5
SECRET_BODY_LENGTH = SECRET_TOTAL_LENGTH - len(SECRET_PREFIX) - SECRET_CHECKSUM_LENGTH   # 55 random characters


# ── OP_RETURN / TMSG (Tencoin Message) ──────────────────────────────────
# The node accepts up to 1024 data bytes in an OP_RETURN output.
OP_RETURN_MAX_DATA = 1024

# A script whose length is a single-byte varint in 0xC1..0xCF is indistinguishable
# from a conditional-output flag byte when the output is parsed (see core.py), so
# OP_RETURN scripts of 193..207 bytes must never be produced.
OUTPUT_FLAG_RANGE = range(0xC1, 0xD0)

TMSG_MAGIC = b"TMSG"
TMSG_VERSION_1 = 0x01                   # exactly one recipient public key
TMSG_VERSION_2 = 0x02                   # 2..255 recipient public keys, 1-of-N decryption
TMSG_MAX_RECIPIENTS = 255               # N is a single byte
TMSG_RECOMMENDED_MAX_RECIPIENTS = 20
TMSG_GCM_TAG_SIZE = 16
TMSG_NONCE_SIZE = 12
TMSG_RECIPIENT_BLOCK_SIZE = 33 + 12 + 48   # ephemeral pub + wrap nonce + wrapped key (32 + 16 tag)

# Minimum payment (Tenos) of the first output of an on-chain TMSG transaction.
# The dust limit does NOT apply to transactions that carry a TMSG.
TMSG_MIN_PAYMENT = 1

# secp256k1 field prime (used for public-key validation)
SECP256K1_FIELD_PRIME = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


# ── WIF (Wallet Import Format) ──────────────────────────────────────────
# ASSUMED, not read from the node: P2PKH_VERSION + 0x80, the convention of the
# Bitcoin family (Bitcoin 0x00 -> 0x80, Litecoin 0x30 -> 0xB0, Dogecoin 0x1E -> 0x9E).
# Confirm it against a WIF exported by the node / wallet. Every WIF function takes
# version= to override it, and version=None accepts any version when decoding.
WIF_VERSION = 0xC1
