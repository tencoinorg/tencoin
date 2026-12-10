"""
PSTT constants.

PSTT (Partially Signed Tencoin Transaction) is the Tencoin counterpart of BIP-174 / BIP-370
PSBT. The wire format is identical, field for field; only the magic bytes differ so a PSTT
can never be mistaken for a Bitcoin PSBT (a Tencoin transaction can carry conditional
outputs C1..C5 that a Bitcoin parser would reject).
"""

# --- container ---------------------------------------------------------------
PSTT_MAGIC = b"pstt\xff"            # BIP-174 uses b"psbt\xff"
PSBT_COMPAT_MAGIC = b"psbt\xff"     # accepted on import only when explicitly allowed
PSTT_BASE64_PREFIX = "cHN0dP8"      # base64 of b"pstt\xff" (first 7 chars)
PSTT_FILE_EXTENSION = ".pstt"
PSTT_MIME_TYPE = "application/x-tencoin-pstt"
PSTT_HIGHEST_VERSION = 2

# --- global types ------------------------------------------------------------
GLOBAL_UNSIGNED_TX = 0x00
GLOBAL_XPUB = 0x01
GLOBAL_TX_VERSION = 0x02            # BIP-370
GLOBAL_FALLBACK_LOCKTIME = 0x03     # BIP-370
GLOBAL_INPUT_COUNT = 0x04           # BIP-370
GLOBAL_OUTPUT_COUNT = 0x05          # BIP-370
GLOBAL_TX_MODIFIABLE = 0x06         # BIP-370
GLOBAL_VERSION = 0xFB
GLOBAL_PROPRIETARY = 0xFC

# --- input types -------------------------------------------------------------
IN_NON_WITNESS_UTXO = 0x00
IN_WITNESS_UTXO = 0x01
IN_PARTIAL_SIG = 0x02
IN_SIGHASH_TYPE = 0x03
IN_REDEEM_SCRIPT = 0x04
IN_WITNESS_SCRIPT = 0x05
IN_BIP32_DERIVATION = 0x06
IN_FINAL_SCRIPTSIG = 0x07
IN_FINAL_SCRIPTWITNESS = 0x08
IN_POR_COMMITMENT = 0x09            # BIP-127
IN_RIPEMD160 = 0x0A
IN_SHA256 = 0x0B                    # also carries the C2..C5 HASHLOCK preimage
IN_HASH160 = 0x0C
IN_HASH256 = 0x0D
IN_PREVIOUS_TXID = 0x0E             # BIP-370
IN_OUTPUT_INDEX = 0x0F              # BIP-370
IN_SEQUENCE = 0x10                  # BIP-370
IN_REQUIRED_TIME_LOCKTIME = 0x11    # BIP-370
IN_REQUIRED_HEIGHT_LOCKTIME = 0x12  # BIP-370
IN_PROPRIETARY = 0xFC

# --- output types ------------------------------------------------------------
OUT_REDEEM_SCRIPT = 0x00
OUT_WITNESS_SCRIPT = 0x01
OUT_BIP32_DERIVATION = 0x02
OUT_AMOUNT = 0x03                   # BIP-370
OUT_SCRIPT = 0x04                   # BIP-370
OUT_PROPRIETARY = 0xFC

# --- Tencoin proprietary fields (identifier "tencoin", BIP-174 proprietary type 0xFC) ----
TENCOIN_PROPRIETARY_PREFIX = b"tencoin"
PROP_IN_SPEND_PATH = 0x01           # value: 1 byte, see SPEND_PATH_*
PROP_OUT_CONDITIONAL_TXOUT = 0x01   # value: the full serialized conditional output (flag 0xC1..0xC5)

SPEND_PATH_CODES = {"open": 0x01, "redeem": 0x02, "refund": 0x03}
SPEND_PATH_NAMES = {v: k for k, v in SPEND_PATH_CODES.items()}

# --- BIP-370 modifiable flags ------------------------------------------------
MODIFIABLE_INPUTS = 0x01
MODIFIABLE_OUTPUTS = 0x02
MODIFIABLE_HAS_SIGHASH_SINGLE = 0x04

# --- sighash -----------------------------------------------------------------
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80
VALID_SIGHASH_TYPES = frozenset({0x01, 0x02, 0x03, 0x81, 0x82, 0x83})

LOCKTIME_THRESHOLD = 500_000_000
