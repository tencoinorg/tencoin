import struct
from typing import List, Optional
from ..utils import encode_varint, decode_varint, sha256d
from ..constants import (
    COND_FLAG_TIMELOCK,
    COND_FLAG_HASHLOCK,
    COND_FLAG_TIMELOCK_HASHLOCK,
    COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL,
    COND_FLAG_RESERVED_RANGE,
    TIMELOCK_MODE_HEIGHT,
    TIMELOCK_MODE_TIMESTAMP,
    HASHLOCK_HASH_SIZE,
    MAX_LOCK_TIME,
    OUTPUT_FLAG_RANGE,
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def serialize_output_script(script: bytes) -> bytes:
    """
    Length-prefixed script of a STANDARD (non-conditional) output.

    The byte that follows ``value`` in an output is either a conditional flag
    (0xC1..0xC5 in use, 0xC6..0xCF reserved) or the first byte of the script-length
    varint of a standard output. A standard script that is 193..207 bytes long
    would therefore be indistinguishable from a flag, so such lengths are always
    written in the 3-byte ``0xFD`` form. Every other length keeps its usual encoding,
    exactly like the node (``serialize_output_script`` in node.py).
    """
    n = len(script)
    if n in OUTPUT_FLAG_RANGE:
        return b"\xfd" + struct.pack("<H", n) + script
    return encode_varint(n) + script


def _check_time_mode(time_mode: int, what: str = "time_mode") -> None:
    if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        raise ValueError(
            f"{what} must be TIMELOCK_MODE_HEIGHT (0x01) or "
            f"TIMELOCK_MODE_TIMESTAMP (0x02), got 0x{time_mode:02x}"
        )


def _check_time_value(value: int, what: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{what} must be an integer, got {type(value).__name__}")
    if not (0 <= value <= MAX_LOCK_TIME):
        raise ValueError(
            f"{what} must be between 0 and {MAX_LOCK_TIME} (2**63-1, the node's "
            f"consensus range), got {value}"
        )


def _check_secret_hash(secret_hash) -> bytes:
    if not isinstance(secret_hash, (bytes, bytearray)) or len(secret_hash) != HASHLOCK_HASH_SIZE:
        raise ValueError(
            f"secret_hash must be exactly {HASHLOCK_HASH_SIZE} bytes, "
            f"got {len(secret_hash) if isinstance(secret_hash, (bytes, bytearray)) else type(secret_hash)}"
        )
    return bytes(secret_hash)


def _check_refund_script(refund_script) -> bytes:
    if not isinstance(refund_script, (bytes, bytearray)) or len(refund_script) == 0:
        raise ValueError("refund_script must be a non-empty script (bytes)")
    return bytes(refund_script)


def _mode_name(time_mode: int) -> str:
    return "block_height" if time_mode == TIMELOCK_MODE_HEIGHT else "unix_timestamp"


def _human_time(time_mode: int, value: int) -> str:
    """Plain integer for heights, ISO-8601 UTC for timestamps."""
    if time_mode == TIMELOCK_MODE_TIMESTAMP:
        from datetime import datetime, timezone
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            return str(value)
    return str(value)


# ---------------------------------------------------------------------------
# TxIn
# ---------------------------------------------------------------------------

class TxIn:
    """Transaction input."""

    def __init__(
        self,
        prev_txid: str,
        vout: int,
        script_sig: bytes = b"",
        sequence: int = 0xffffffff,
        witness: Optional[List[bytes]] = None,
    ):
        """
        Args:
            prev_txid: Previous transaction ID (hex, big-endian).
            vout:      Output index in the previous transaction.
            script_sig: Unlocking script (empty for SegWit inputs before signing).
            sequence:  Sequence number.
            witness:   Witness stack items for SegWit inputs.
        """
        self.prev_txid  = prev_txid
        self.vout       = vout
        self.script_sig = script_sig
        self.sequence   = sequence
        self.witness    = witness or []

    def serialize(self) -> bytes:
        """Serialize the input (witness data is NOT included here)."""
        prev_txid_bytes = bytes.fromhex(self.prev_txid)[::-1]  # little-endian

        data  = prev_txid_bytes
        data += struct.pack("<I", self.vout)
        data += encode_varint(len(self.script_sig))
        data += self.script_sig
        data += struct.pack("<I", self.sequence)
        return data

    def __repr__(self) -> str:
        return f"TxIn({self.prev_txid[:16]}..., vout={self.vout})"


# ---------------------------------------------------------------------------
# TxOut  — standard (unmodified)
# ---------------------------------------------------------------------------

class TxOut:
    """
    Standard transaction output.

    On-chain layout:
        [value : 8 B little-endian]
        [script_len : varint]
        [script_pubkey : script_len B]

    Conditional outputs are represented by subclasses:
        TimelockTxOut                (0xC1)  C1  TIMELOCK
        HashlockTxOut                (0xC2)  C2  HASHLOCK
        TimelockHashlockTxOut        (0xC3)  C3  TIMELOCK + HASHLOCK
        HashlockExpiryTxOut          (0xC4)  C4  HASHLOCK + EXPIRY + REFUND
        TimelockHashlockExpiryTxOut  (0xC5)  C5  TIMELOCK + HASHLOCK + EXPIRY + REFUND
    """

    # Conditional-output attributes. A standard output has none of them; every
    # conditional subclass sets the ones it carries (so callers can read them
    # uniformly with plain attribute access).
    condition_flag = 0x00
    time_mode     = None
    lock_time     = None
    secret_hash   = None
    refund_script = None
    expiry_time   = None

    def __init__(self, value: int, script_pubkey: bytes):
        """
        Args:
            value:        Amount in Tenos (satoshi-equivalent).
            script_pubkey: Locking script bytes.
        """
        if isinstance(value, int) and value < 0:
            raise ValueError(f"TxOut value must be non-negative, got {value}")
        self.value        = value
        self.script_pubkey = script_pubkey

    def serialize(self) -> bytes:
        """Serialize to raw bytes (standard format)."""
        data  = struct.pack("<Q", self.value)
        data += serialize_output_script(self.script_pubkey)
        return data

    def is_conditional(self) -> bool:
        """Return True for any conditional output (flag 0xC1..0xC5)."""
        return self.condition_flag != 0x00

    def is_timelock(self) -> bool:
        """Return True if this output is a TIMELOCK conditional output."""
        return False

    def is_hashlock(self) -> bool:
        """Return True if this output is a HASHLOCK conditional output."""
        return False

    def is_timelock_hashlock(self) -> bool:
        """Return True if this output is a TIMELOCK + HASHLOCK (C3) output."""
        return False

    def is_hashlock_expiry(self) -> bool:
        """Return True if this output is a HASHLOCK + EXPIRY + REFUND (C4) output."""
        return False

    def is_full_conditional(self) -> bool:
        """Return True if this output is a TIMELOCK + HASHLOCK + EXPIRY + REFUND (C5) output."""
        return False

    def __repr__(self) -> str:
        return (
            f"TxOut({self.value} Tenos, "
            f"script={self.script_pubkey[:20].hex()}...)"
        )


# ---------------------------------------------------------------------------
# TimelockTxOut  — conditional TIMELOCK output (0xC1)
# ---------------------------------------------------------------------------

class TimelockTxOut(TxOut):
    """
    Conditional TIMELOCK output (flag byte 0xC1).

    On-chain layout:
        [value     : 8 B little-endian ]   ← same as TxOut
        [0xC1      : 1 B               ]   ← TIMELOCK sentinel
        [time_mode : 1 B               ]   ← 0x01 = height, 0x02 = timestamp
        [lock_time : 8 B little-endian ]   ← block height or Unix timestamp
        [script_len: varint            ]   ← same as TxOut from here on
        [script_pubkey : script_len B  ]

    The node reads the byte that immediately follows `value`:
      • 0xC1      → TIMELOCK conditional output  (this class)
      • 0xC2-0xC5 → the other conditional types
      • 0xC6-0xCF → reserved / future flags      (node rejects tx)
      • anything else → standard varint for script_len (fully backward-compat)

    Attributes:
        time_mode (int): TIMELOCK_MODE_HEIGHT (0x01) or
                         TIMELOCK_MODE_TIMESTAMP (0x02).
        lock_time (int): Lock value (block height or Unix timestamp in
                         seconds), 0 … 2**63-1.
    """

    condition_flag = COND_FLAG_TIMELOCK

    # Extra bytes written between value and script: flag(1) + mode(1) + lock(8)
    OVERHEAD_BYTES = 10

    def __init__(
        self,
        value: int,
        script_pubkey: bytes,
        time_mode: int,
        lock_time: int,
    ):
        """
        Args:
            value:        Amount in Tenos.
            script_pubkey: Recipient locking script.
            time_mode:    TIMELOCK_MODE_HEIGHT or TIMELOCK_MODE_TIMESTAMP.
            lock_time:    Block height or Unix timestamp (0 … 2**63-1, the node's
                          consensus range).

        Raises:
            ValueError: If time_mode or lock_time are out of range.
        """
        _check_time_mode(time_mode)
        _check_time_value(lock_time, "lock_time")

        super().__init__(value, script_pubkey)
        self.time_mode = time_mode
        self.lock_time = lock_time

    def serialize(self) -> bytes:
        """
        Serialize to raw bytes (TIMELOCK format).

        Layout: [value][0xC1][time_mode][lock_time][varint script_len][script]
        """
        data  = struct.pack("<Q", self.value)
        data += struct.pack("<B", COND_FLAG_TIMELOCK)
        data += struct.pack("<B", self.time_mode)
        data += struct.pack("<Q", self.lock_time)
        data += encode_varint(len(self.script_pubkey))
        data += self.script_pubkey
        return data

    def is_timelock(self) -> bool:
        return True

    def lock_mode_name(self) -> str:
        """Human-readable name for time_mode."""
        return (
            "block_height"
            if self.time_mode == TIMELOCK_MODE_HEIGHT
            else "unix_timestamp"
        )

    @property
    def lock_time_human(self) -> str:
        """
        Human-readable representation of lock_time.

        - TIMELOCK_MODE_HEIGHT    → plain integer        e.g. "200000"
        - TIMELOCK_MODE_TIMESTAMP → ISO-8601 UTC string  e.g. "2028-01-01 00:00:00 UTC"
        """
        if self.time_mode == TIMELOCK_MODE_TIMESTAMP:
            from datetime import datetime, timezone
            dt = datetime.fromtimestamp(self.lock_time, tz=timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        return str(self.lock_time)

    def __repr__(self) -> str:
        return (
            f"TimelockTxOut({self.value} Tenos, "
            f"{self.lock_mode_name()}={self.lock_time_human}, "
            f"script={self.script_pubkey[:20].hex()}...)"
        )


# ---------------------------------------------------------------------------
# HashlockTxOut  — conditional HASHLOCK output (0xC2)
# ---------------------------------------------------------------------------

class HashlockTxOut(TxOut):
    """
    Conditional HASHLOCK output (flag byte 0xC2).

    Locks funds behind a secret: the output can only be spent by revealing
    a preimage whose SHA256 hash matches ``secret_hash``. This class only
    builds the LOCKING (creation) side of a HASHLOCK output. To SPEND one
    (preimage in witness/scriptSig) see transaction/hashlock.py
    (build_hashlock_spend, sign_hashlock_input, finalize_hashlock_spend).

    On-chain layout:
        [value       : 8 B little-endian ]   ← same as TxOut
        [0xC2        : 1 B               ]   ← HASHLOCK sentinel
        [secret_hash : 32 B              ]   ← SHA256(preimage), single round
        [script_len  : varint            ]   ← same as TxOut from here on
        [script_pubkey : script_len B    ]

    The node reads the byte that immediately follows `value`:
      • 0xC1      → TIMELOCK conditional output
      • 0xC2      → HASHLOCK conditional output  (this class)
      • 0xC3-0xC5 → the other conditional types
      • 0xC6-0xCF → reserved / future flags      (node rejects tx)
      • anything else → standard varint for script_len (fully backward-compat)

    Attributes:
        secret_hash (bytes): SHA256(preimage), always exactly 32 bytes.
    """

    condition_flag = COND_FLAG_HASHLOCK

    # Extra bytes written between value and script: flag(1) + secret_hash(32)
    OVERHEAD_BYTES = 33

    def __init__(
        self,
        value: int,
        script_pubkey: bytes,
        secret_hash: bytes,
    ):
        """
        Args:
            value:         Amount in Tenos.
            script_pubkey: Recipient locking script.
            secret_hash:   SHA256(preimage), exactly 32 bytes. This class
                           never derives the hash itself — callers compute
                           it (typically via hashlib.sha256(preimage).digest()
                           or TransactionBuilder.add_hashlock_output()).

        Raises:
            ValueError: If secret_hash is not exactly 32 bytes.
        """
        if not isinstance(secret_hash, (bytes, bytearray)) or len(secret_hash) != HASHLOCK_HASH_SIZE:
            raise ValueError(
                f"secret_hash must be exactly {HASHLOCK_HASH_SIZE} bytes, "
                f"got {len(secret_hash) if isinstance(secret_hash, (bytes, bytearray)) else type(secret_hash)}"
            )

        super().__init__(value, script_pubkey)
        self.secret_hash = bytes(secret_hash)

    def serialize(self) -> bytes:
        """
        Serialize to raw bytes (HASHLOCK format).

        Layout: [value][0xC2][secret_hash 32B][varint script_len][script]
        """
        data  = struct.pack("<Q", self.value)
        data += struct.pack("<B", COND_FLAG_HASHLOCK)
        data += self.secret_hash
        data += encode_varint(len(self.script_pubkey))
        data += self.script_pubkey
        return data

    def is_hashlock(self) -> bool:
        return True

    def __repr__(self) -> str:
        return (
            f"HashlockTxOut({self.value} Tenos, "
            f"secret_hash={self.secret_hash.hex()[:16]}..., "
            f"script={self.script_pubkey[:20].hex()}...)"
        )


# ---------------------------------------------------------------------------
# TimelockHashlockTxOut  — conditional TIMELOCK + HASHLOCK output (0xC3)
# ---------------------------------------------------------------------------

class TimelockHashlockTxOut(TxOut):
    """
    Conditional TIMELOCK + HASHLOCK output (flag byte 0xC3, "C3").

    Spendable only when BOTH conditions hold:
      * the block that contains the spend has height / timestamp >= lock_time (as C1)
      * the spend reveals a preimage with SHA256(preimage) == secret_hash   (as C2)

    The owner is ``script_pubkey`` and signs as usual; the preimage is the
    last unlocking item (same placement as C2).

    On-chain layout:
        [value       : 8 B little-endian ]
        [0xC3        : 1 B               ]
        [time_mode   : 1 B               ]   0x01 = height, 0x02 = timestamp
        [lock_time   : 8 B little-endian ]
        [secret_hash : 32 B              ]   SHA256(preimage), single round
        [script_len  : varint            ]
        [script_pubkey : script_len B    ]
    """

    condition_flag = COND_FLAG_TIMELOCK_HASHLOCK

    # flag(1) + time_mode(1) + lock_time(8) + secret_hash(32)
    OVERHEAD_BYTES = 42

    def __init__(
        self,
        value: int,
        script_pubkey: bytes,
        time_mode: int,
        lock_time: int,
        secret_hash: bytes,
    ):
        _check_time_mode(time_mode)
        _check_time_value(lock_time, "lock_time")
        secret_hash = _check_secret_hash(secret_hash)

        super().__init__(value, script_pubkey)
        self.time_mode   = time_mode
        self.lock_time   = lock_time
        self.secret_hash = secret_hash

    def serialize(self) -> bytes:
        """Layout: [value][0xC3][time_mode][lock_time][secret_hash][varint script_len][script]"""
        data  = struct.pack("<Q", self.value)
        data += struct.pack("<B", COND_FLAG_TIMELOCK_HASHLOCK)
        data += struct.pack("<B", self.time_mode)
        data += struct.pack("<Q", self.lock_time)
        data += self.secret_hash
        data += encode_varint(len(self.script_pubkey))
        data += self.script_pubkey
        return data

    def is_timelock_hashlock(self) -> bool:
        return True

    def lock_mode_name(self) -> str:
        """Human-readable name for time_mode."""
        return _mode_name(self.time_mode)

    @property
    def lock_time_human(self) -> str:
        """Plain integer (height mode) or ISO-8601 UTC string (timestamp mode)."""
        return _human_time(self.time_mode, self.lock_time)

    def __repr__(self) -> str:
        return (
            f"TimelockHashlockTxOut({self.value} Tenos, "
            f"{self.lock_mode_name()}={self.lock_time_human}, "
            f"secret_hash={self.secret_hash.hex()[:16]}..., "
            f"script={self.script_pubkey[:20].hex()}...)"
        )


# ---------------------------------------------------------------------------
# HashlockExpiryTxOut  — conditional HASHLOCK + EXPIRY + REFUND output (0xC4)
# ---------------------------------------------------------------------------

class HashlockExpiryTxOut(TxOut):
    """
    Conditional HASHLOCK + EXPIRY + REFUND output (flag byte 0xC4, "C4").

    Two owners, two mutually exclusive spend paths, split at ``expiry_time``:

        REDEEM  current <= expiry_time   owner = script_pubkey, needs the preimage
        REFUND  current >  expiry_time   owner = refund_script, no preimage

    ``expiry_time`` is the LAST block (or timestamp) at which REDEEM is valid; the
    first REFUND block is ``expiry_time + 1``. ``current`` is the height / timestamp
    of the block that CONTAINS the spend. The two conditions are exact complements:
    there is never a moment where both or neither path is valid.

    On-chain layout:
        [value            : 8 B little-endian ]
        [0xC4             : 1 B               ]
        [secret_hash      : 32 B              ]
        [time_mode        : 1 B               ]   0x01 = height, 0x02 = timestamp
        [expiry_time      : 8 B little-endian ]
        [refund_script_len: varint            ]
        [refund_script    : refund_script_len B]
        [script_len       : varint            ]
        [script_pubkey    : script_len B      ]   (the REDEEM owner)
    """

    condition_flag = COND_FLAG_HASHLOCK_EXPIRY

    def __init__(
        self,
        value: int,
        script_pubkey: bytes,
        secret_hash: bytes,
        time_mode: int,
        expiry_time: int,
        refund_script: bytes,
    ):
        secret_hash   = _check_secret_hash(secret_hash)
        _check_time_mode(time_mode)
        _check_time_value(expiry_time, "expiry_time")
        refund_script = _check_refund_script(refund_script)

        super().__init__(value, script_pubkey)
        self.secret_hash   = secret_hash
        self.time_mode     = time_mode
        self.expiry_time   = expiry_time
        self.refund_script = refund_script

    def serialize(self) -> bytes:
        """Layout: [value][0xC4][secret_hash][time_mode][expiry_time][varint+refund_script][varint+script]"""
        data  = struct.pack("<Q", self.value)
        data += struct.pack("<B", COND_FLAG_HASHLOCK_EXPIRY)
        data += self.secret_hash
        data += struct.pack("<B", self.time_mode)
        data += struct.pack("<Q", self.expiry_time)
        data += encode_varint(len(self.refund_script))
        data += self.refund_script
        data += encode_varint(len(self.script_pubkey))
        data += self.script_pubkey
        return data

    def is_hashlock_expiry(self) -> bool:
        return True

    @property
    def redeem_script(self) -> bytes:
        """The REDEEM owner's script (alias of ``script_pubkey``)."""
        return self.script_pubkey

    def expiry_mode_name(self) -> str:
        """Human-readable name for time_mode."""
        return _mode_name(self.time_mode)

    lock_mode_name = expiry_mode_name

    @property
    def expiry_time_human(self) -> str:
        """Plain integer (height mode) or ISO-8601 UTC string (timestamp mode)."""
        return _human_time(self.time_mode, self.expiry_time)

    def __repr__(self) -> str:
        return (
            f"HashlockExpiryTxOut({self.value} Tenos, "
            f"expiry {self.expiry_mode_name()}={self.expiry_time_human}, "
            f"secret_hash={self.secret_hash.hex()[:16]}..., "
            f"redeem={self.script_pubkey[:20].hex()}..., "
            f"refund={self.refund_script[:20].hex()}...)"
        )


# ---------------------------------------------------------------------------
# TimelockHashlockExpiryTxOut  — conditional C5 output (0xC5)
# ---------------------------------------------------------------------------

class TimelockHashlockExpiryTxOut(TxOut):
    """
    Conditional TIMELOCK + HASHLOCK + EXPIRY + REFUND output (flag byte 0xC5, "C5").

    C4 plus a START lock. One shared clock (``time_mode``) gives three consecutive,
    non-overlapping zones:

        LOCKED  current <  lock_time                  nothing is spendable
        REDEEM  lock_time <= current <= expiry_time   owner = script_pubkey, needs the preimage
        REFUND  current >  expiry_time                owner = refund_script, no preimage

    ``expiry_time`` is the LAST block (or timestamp) at which REDEEM is valid (the
    first REFUND block is ``expiry_time + 1``). ONE time_mode governs both times, and
    ``lock_time <= expiry_time`` is a consensus rule (an empty redeem window is invalid).

    On-chain layout:
        [value            : 8 B little-endian ]
        [0xC5             : 1 B               ]
        [time_mode        : 1 B               ]   0x01 = height, 0x02 = timestamp
        [lock_time        : 8 B little-endian ]
        [secret_hash      : 32 B              ]
        [expiry_time      : 8 B little-endian ]
        [refund_script_len: varint            ]
        [refund_script    : refund_script_len B]
        [script_len       : varint            ]
        [script_pubkey    : script_len B      ]   (the REDEEM owner)
    """

    condition_flag = COND_FLAG_FULL

    def __init__(
        self,
        value: int,
        script_pubkey: bytes,
        secret_hash: bytes,
        time_mode: int,
        lock_time: int,
        expiry_time: int,
        refund_script: bytes,
    ):
        secret_hash   = _check_secret_hash(secret_hash)
        _check_time_mode(time_mode)
        _check_time_value(lock_time, "lock_time")
        _check_time_value(expiry_time, "expiry_time")
        if lock_time > expiry_time:
            raise ValueError(
                f"C5 output requires lock_time <= expiry_time "
                f"(got {lock_time} > {expiry_time}): the redeem window would be empty"
            )
        refund_script = _check_refund_script(refund_script)

        super().__init__(value, script_pubkey)
        self.secret_hash   = secret_hash
        self.time_mode     = time_mode
        self.lock_time     = lock_time
        self.expiry_time   = expiry_time
        self.refund_script = refund_script

    def serialize(self) -> bytes:
        """Layout: [value][0xC5][time_mode][lock_time][secret_hash][expiry_time][varint+refund_script][varint+script]"""
        data  = struct.pack("<Q", self.value)
        data += struct.pack("<B", COND_FLAG_FULL)
        data += struct.pack("<B", self.time_mode)
        data += struct.pack("<Q", self.lock_time)
        data += self.secret_hash
        data += struct.pack("<Q", self.expiry_time)
        data += encode_varint(len(self.refund_script))
        data += self.refund_script
        data += encode_varint(len(self.script_pubkey))
        data += self.script_pubkey
        return data

    def is_full_conditional(self) -> bool:
        return True

    @property
    def redeem_script(self) -> bytes:
        """The REDEEM owner's script (alias of ``script_pubkey``)."""
        return self.script_pubkey

    def lock_mode_name(self) -> str:
        """Human-readable name for time_mode (shared by lock_time and expiry_time)."""
        return _mode_name(self.time_mode)

    expiry_mode_name = lock_mode_name

    @property
    def lock_time_human(self) -> str:
        return _human_time(self.time_mode, self.lock_time)

    @property
    def expiry_time_human(self) -> str:
        return _human_time(self.time_mode, self.expiry_time)

    def __repr__(self) -> str:
        return (
            f"TimelockHashlockExpiryTxOut({self.value} Tenos, "
            f"{self.lock_mode_name()} lock={self.lock_time_human} expiry={self.expiry_time_human}, "
            f"secret_hash={self.secret_hash.hex()[:16]}..., "
            f"redeem={self.script_pubkey[:20].hex()}..., "
            f"refund={self.refund_script[:20].hex()}...)"
        )


# ---------------------------------------------------------------------------
# Transaction
# ---------------------------------------------------------------------------

class Transaction:
    """Tencoin transaction (SegWit-aware)."""

    def __init__(
        self,
        version: int = 1,
        vin: Optional[List[TxIn]] = None,
        vout: Optional[List[TxOut]] = None,   # may contain TimelockTxOut instances
        locktime: int = 0,
    ):
        self.version  = version
        self.vin      = vin  or []
        self.vout     = vout or []
        self.locktime = locktime

        self.has_witness = any(len(txin.witness) > 0 for txin in self.vin)

    def serialize(self, include_witness: bool = True) -> bytes:
        """
        Serialize transaction.

        Each output's serialize() method is called polymorphically, so
        TimelockTxOut instances automatically write the extended layout.
        """
        data  = struct.pack("<I", self.version)

        if self.has_witness and include_witness:
            data += b'\x00\x01'  # SegWit marker + flag

        data += encode_varint(len(self.vin))
        for txin in self.vin:
            data += txin.serialize()

        data += encode_varint(len(self.vout))
        for txout in self.vout:
            data += txout.serialize()   # polymorphic: handles both TxOut types

        if self.has_witness and include_witness:
            for txin in self.vin:
                data += encode_varint(len(txin.witness))
                for item in txin.witness:
                    data += encode_varint(len(item))
                    data += item

        data += struct.pack("<I", self.locktime)
        return data

    def txid(self) -> str:
        """Transaction ID (double-SHA256 of non-witness serialization)."""
        serialized  = self.serialize(include_witness=False)
        txid_bytes  = sha256d(serialized)[::-1]
        return txid_bytes.hex()

    def wtxid(self) -> str:
        """Witness transaction ID (includes witness data)."""
        serialized  = self.serialize(include_witness=True)
        wtxid_bytes = sha256d(serialized)[::-1]
        return wtxid_bytes.hex()

    def is_coinbase(self) -> bool:
        return len(self.vin) == 1 and self.vin[0].prev_txid == "0" * 64

    def calculate_size(self) -> int:
        return len(self.serialize(include_witness=True))

    def calculate_vsize(self) -> int:
        """Virtual size = weight / 4 (rounded up)."""
        if not self.has_witness:
            return self.calculate_size()

        base_size  = len(self.serialize(include_witness=False))
        total_size = len(self.serialize(include_witness=True))
        weight     = base_size * 3 + total_size
        return (weight + 3) // 4

    def __repr__(self) -> str:
        return (
            f"Transaction({self.txid()[:16]}..., "
            f"{len(self.vin)} in, {len(self.vout)} out)"
        )


# ---------------------------------------------------------------------------
# parse_transaction  — parses every output type (standard + C1..C5)
# ---------------------------------------------------------------------------

def _need(data: bytes, offset: int, size: int, what: str) -> None:
    if offset + size > len(data):
        raise ValueError(f"vout truncated ({what})")


def _read_script(data: bytes, offset: int, what: str):
    """varint length + that many bytes. Returns (script, new_offset)."""
    if offset >= len(data):
        raise ValueError(f"vout truncated ({what} length)")
    script_len, offset = decode_varint(data, offset)
    _need(data, offset, script_len, what)
    return data[offset:offset + script_len], offset + script_len


def _read_time_mode(data: bytes, offset: int, label: str):
    _need(data, offset, 1, "time_mode")
    time_mode = data[offset]
    if time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        raise ValueError(
            f"invalid time_mode 0x{time_mode:02x} in {label} output (0x00 is reserved/invalid)"
        )
    return time_mode, offset + 1


def _read_u64(data: bytes, offset: int, what: str):
    _need(data, offset, 8, what)
    return struct.unpack_from("<Q", data, offset)[0], offset + 8


def _read_hash32(data: bytes, offset: int):
    _need(data, offset, HASHLOCK_HASH_SIZE, "secret_hash")
    return data[offset:offset + HASHLOCK_HASH_SIZE], offset + HASHLOCK_HASH_SIZE


def _parse_output(data: bytes, offset: int):
    """Parse one output starting at its 8-byte value. Returns (TxOut, new_offset)."""
    _need(data, offset, 8, "value")
    value = struct.unpack_from("<Q", data, offset)[0]
    offset += 8
    if offset >= len(data):
        raise ValueError("vout truncated (after value)")

    flag = data[offset]

    if flag == COND_FLAG_TIMELOCK:                                     # C1
        offset += 1
        time_mode, offset = _read_time_mode(data, offset, "TIMELOCK")
        lock_time, offset = _read_u64(data, offset, "lock_time")
        script, offset    = _read_script(data, offset, "script_pubkey")
        return TimelockTxOut(value, script, time_mode, lock_time), offset

    if flag == COND_FLAG_HASHLOCK:                                     # C2
        offset += 1
        secret_hash, offset = _read_hash32(data, offset)
        script, offset      = _read_script(data, offset, "script_pubkey")
        return HashlockTxOut(value, script, secret_hash), offset

    if flag == COND_FLAG_TIMELOCK_HASHLOCK:                            # C3
        offset += 1
        time_mode, offset   = _read_time_mode(data, offset, "C3")
        lock_time, offset   = _read_u64(data, offset, "lock_time")
        secret_hash, offset = _read_hash32(data, offset)
        script, offset      = _read_script(data, offset, "script_pubkey")
        return TimelockHashlockTxOut(value, script, time_mode, lock_time, secret_hash), offset

    if flag == COND_FLAG_HASHLOCK_EXPIRY:                              # C4
        offset += 1
        secret_hash, offset = _read_hash32(data, offset)
        time_mode, offset   = _read_time_mode(data, offset, "C4")
        expiry_time, offset = _read_u64(data, offset, "expiry_time")
        refund, offset      = _read_script(data, offset, "refund_script")
        if len(refund) == 0:
            raise ValueError("C4 output has empty refund_script")
        script, offset      = _read_script(data, offset, "script_pubkey")
        return HashlockExpiryTxOut(value, script, secret_hash, time_mode, expiry_time, refund), offset

    if flag == COND_FLAG_FULL:                                         # C5
        offset += 1
        time_mode, offset   = _read_time_mode(data, offset, "C5")
        lock_time, offset   = _read_u64(data, offset, "lock_time")
        secret_hash, offset = _read_hash32(data, offset)
        expiry_time, offset = _read_u64(data, offset, "expiry_time")
        if lock_time > expiry_time:
            raise ValueError(
                f"C5 output has lock_time {lock_time} > expiry_time {expiry_time} "
                f"(empty redeem window)"
            )
        refund, offset      = _read_script(data, offset, "refund_script")
        if len(refund) == 0:
            raise ValueError("C5 output has empty refund_script")
        script, offset      = _read_script(data, offset, "script_pubkey")
        return (
            TimelockHashlockExpiryTxOut(
                value, script, secret_hash, time_mode, lock_time, expiry_time, refund
            ),
            offset,
        )

    if flag in COND_FLAG_RESERVED_RANGE:
        # 0xC6..0xCF: reserved for future conditional types, rejected by the node.
        # (0xFD/0xFE/0xFF are NOT flags: they are ordinary varint prefixes of large scripts.)
        raise ValueError(f"unknown conditional output flag 0x{flag:02x}")

    # --- standard output: `flag` is the first byte of the script-length varint ---
    script_len, new_offset = decode_varint(data, offset)
    if flag >= 0xFD and script_len < 0xFD and script_len not in OUTPUT_FLAG_RANGE:
        # a non-canonical length encoding would give one output two byte forms
        raise ValueError("non-canonical script length encoding in standard output")
    _need(data, new_offset, script_len, "script_pubkey")
    script = data[new_offset:new_offset + script_len]
    return TxOut(value, script), new_offset + script_len


def parse_transaction(raw_hex: str) -> Transaction:
    """
    Parse a raw transaction hex string.

    Standard outputs and every conditional output type are handled. The byte
    immediately following the 8-byte value field selects the layout:

        0xC1  → C1 TIMELOCK                    → TimelockTxOut
        0xC2  → C2 HASHLOCK                    → HashlockTxOut
        0xC3  → C3 TIMELOCK + HASHLOCK         → TimelockHashlockTxOut
        0xC4  → C4 HASHLOCK + EXPIRY + REFUND  → HashlockExpiryTxOut
        0xC5  → C5 full conditional            → TimelockHashlockExpiryTxOut
        0xC6..0xCF → reserved, ValueError (the node rejects them too)
        else  → first byte of a varint script_len (standard output)

    The rules match the node's parser: ``time_mode`` must be 1 or 2, a C5
    output needs ``lock_time <= expiry_time``, C4/C5 need a non-empty
    ``refund_script``, and a truncated output raises ``ValueError``.

    Returns:
        A Transaction whose vout list may contain TxOut or any conditional
        subclass.
    """
    data   = bytes.fromhex(raw_hex)
    offset = 0

    # -- version --
    version = struct.unpack_from("<I", data, offset)[0]
    offset += 4

    # -- SegWit marker --
    has_witness = False
    if offset + 2 <= len(data) and data[offset:offset + 2] == b'\x00\x01':
        has_witness = True
        offset += 2

    # -- inputs --
    vin_count, offset = decode_varint(data, offset)
    vin = []
    for _ in range(vin_count):
        if offset + 36 > len(data):
            raise ValueError("vin truncated (prev+vout)")
        prev_txid = data[offset:offset + 32][::-1].hex()
        offset   += 32

        vout_idx = struct.unpack_from("<I", data, offset)[0]
        offset  += 4

        script_len, offset = decode_varint(data, offset)
        if offset + script_len > len(data):
            raise ValueError("vin truncated (script_sig)")
        script_sig = data[offset:offset + script_len]
        offset    += script_len

        if offset + 4 > len(data):
            raise ValueError("vin truncated (sequence)")
        sequence = struct.unpack_from("<I", data, offset)[0]
        offset  += 4

        vin.append(TxIn(prev_txid, vout_idx, script_sig, sequence))

    # -- outputs --
    vout_count, offset = decode_varint(data, offset)
    vout = []
    for _ in range(vout_count):
        txout, offset = _parse_output(data, offset)
        vout.append(txout)

    # -- witness --
    if has_witness:
        for txin in vin:
            witness_count, offset = decode_varint(data, offset)
            witness = []
            for _ in range(witness_count):
                item_len, offset = decode_varint(data, offset)
                if offset + item_len > len(data):
                    raise ValueError("witness item truncated")
                item    = data[offset:offset + item_len]
                offset += item_len
                witness.append(item)
            txin.witness = witness

    # -- locktime --
    if offset + 4 > len(data):
        raise ValueError("tx truncated (locktime)")
    locktime = struct.unpack_from("<I", data, offset)[0]

    return Transaction(version, vin, vout, locktime)
