"""
Hash lock (C2) helpers shared by the Send tab, coin selection, balances and File > UTXOs.

Pure Python (no Qt, no database) so every rule here can be unit-tested.

A C2 output is  [value][0xC2][secret_hash 32 bytes][script_pubkey]  with
secret_hash = SHA256(preimage), a single round. A C3 ("dual lock") output is
[value][0xC3][time_mode][lock_time 8B][secret_hash 32B][script_pubkey]: a time lock (as C1)
AND a hash lock (as C2) on the same coins. The coins can only be spent by an
input that carries the preimage as the LAST element of its unlocking data, besides the
normal signature (for C3 only once the time lock has also been reached):

    P2WPKH (bech32)        witness   = [sig, pubkey, preimage]
    P2SH nested SegWit     scriptSig = push(0014<pkh>)   (unchanged)
                           witness   = [sig, pubkey, preimage]
    P2PKH  (legacy)        scriptSig = [sig][pubkey][preimage]

The preimage is 1..64 raw bytes. This wallet takes it as text: strip the ends, encode as
UTF-8 -- exactly what w.py does, so the same secret gives the same hash in both wallets.

A C4 ("refund lock") output is
[value][0xC4][secret_hash 32B][time_mode][expiry_time 8B][refund_script][script_pubkey]: a hash lock
with an expiry and a SECOND owner. Two mutually exclusive spend paths:

    REDEEM  owner = script_pubkey,  while  next block <= expiry_time (the expiry is the LAST redeem
            block), preimage needed;
            the unlocking data is exactly that of a C2 coin (witness [sig, pubkey, preimage] ...)
    REFUND  owner = refund_script,  once   next block >  expiry_time, NO preimage;
            the unlocking data is that of a plain coin of the refund address' type

"next block" is the height of the tip + 1 (or the tip block's timestamp): what the node's mempool
judges a transaction against, and the block that will hold it. Which of the two a wallet plays for a
coin is therefore decided by the chain, not by the user: up to and including the expiry block only the
redeem owner can spend it, after it only the refund owner can.

A C5 ("full lock") output is
[value][0xC5][time_mode][lock_time 8B][secret_hash 32B][expiry_time 8B][refund_script][script_pubkey]:
a C4 with a START lock. ONE time_mode governs both instants, giving three consecutive zones:

    LOCKED  next block <  lock_time                    nobody can spend (not even the owners)
    REDEEM  lock_time <= next block <= expiry_time     owner = script_pubkey, signature + preimage
    REFUND  next block >  expiry_time                  owner = refund_script, signature, NO preimage

Its two spend paths are exactly C4's (same owners, same unlocking data, same path detection), so the
wallet treats the two as one family (REFUND_FLAGS): the role a wallet plays for such a coin is stored
under the same key, u["c4_role"], whether the coin is a C4 or a C5.
"""

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional

from ..utils.constants import (
    COND_FLAG_TIMELOCK, COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK, COND_FLAG_HASHLOCK_EXPIRY,
    COND_FLAG_FULL, HASHLOCK_MIN_PREIMAGE_SIZE, HASHLOCK_MAX_PREIMAGE_SIZE,
    TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
)
from .timelock import TimeLock, TimestampSelection, is_timelocked, has_valid_time_part
from . import timelock as _tl
from ..utils.expiry import redeem_open, refund_open

# Outputs that carry a hash lock: C2 (hash lock) and C3 (time lock + hash lock)
HASH_PART_FLAGS = (COND_FLAG_HASHLOCK, COND_FLAG_TIMELOCK_HASHLOCK)
# Outputs with TWO owners and two spend paths (redeem with the preimage / refund without it): C4 and C5
REFUND_FLAGS = (COND_FLAG_HASHLOCK_EXPIRY, COND_FLAG_FULL)
# Outputs whose redeem needs a preimage the wallet may have saved: the above, and C4 / C5 (redeem path)
SECRET_FLAGS = HASH_PART_FLAGS + REFUND_FLAGS

KIND_NORMAL = "normal"
KIND_TIMELOCK = "timelock"
KIND_HASHLOCK = "hashlock"
KIND_TIMELOCK_HASHLOCK = "timelock_hashlock"
KIND_HASHLOCK_EXPIRY = "hashlock_expiry_refund"
KIND_FULL = "timelock_hashlock_expiry_refund"
KIND_UNKNOWN = "unknown"

PATH_REDEEM = "redeem"
PATH_REFUND = "refund"

MSG_SECRET_EMPTY = "Enter the secret."
MSG_SECRETS_DIFFER = "The two secrets are not identical."
MSG_SECRET_MISMATCH = "This secret does not match the hash locked in this UTXO (SHA-256 of the secret is different)."


class HashlockError(ValueError):
    """A secret the user entered (or passed in) is not acceptable."""


def secret_to_preimage(text: str) -> bytes:
    """Text typed by the user -> preimage bytes (strip, UTF-8, 1..64 bytes)."""
    raw = (text or "").strip()
    if not raw:
        raise HashlockError(MSG_SECRET_EMPTY)
    encoded = raw.encode("utf-8")
    if len(encoded) < HASHLOCK_MIN_PREIMAGE_SIZE:
        raise HashlockError(f"The secret is too short: minimum {HASHLOCK_MIN_PREIMAGE_SIZE} byte.")
    if len(encoded) > HASHLOCK_MAX_PREIMAGE_SIZE:
        raise HashlockError(
            f"The secret is too long: {len(encoded)} bytes after UTF-8 encoding, "
            f"maximum is {HASHLOCK_MAX_PREIMAGE_SIZE}."
        )
    return encoded


def secret_hash_of(preimage: bytes) -> bytes:
    """SHA-256 of the preimage, one round (what the C2 output stores)."""
    return hashlib.sha256(preimage).digest()


def utxo_secret_hash(utxo: dict) -> Optional[bytes]:
    """The 32-byte secret_hash stored in a C2/C3 UTXO (bytes or hex), or None if missing/invalid."""
    sh = utxo.get("secret_hash")
    if isinstance(sh, str):
        try:
            sh = bytes.fromhex(sh)
        except ValueError:
            return None
    if sh is None:
        return None
    sh = bytes(sh)
    return sh if len(sh) == 32 else None


def preimage_matches(preimage: bytes, secret_hash: Optional[bytes]) -> bool:
    if secret_hash is None or not isinstance(preimage, (bytes, bytearray)):
        return False
    if not (HASHLOCK_MIN_PREIMAGE_SIZE <= len(preimage) <= HASHLOCK_MAX_PREIMAGE_SIZE):
        return False
    return hmac.compare_digest(secret_hash_of(bytes(preimage)), bytes(secret_hash))


def check_secret_for_utxo(text: str, utxo: dict) -> bytes:
    """
    The secret the user typed for a hash-locked UTXO (C2, or the hash part of a C3): returns the
    preimage bytes if SHA-256 of it equals the secret_hash stored in the UTXO, otherwise raises
    HashlockError.
    """
    if int(utxo.get("condition_flag") or 0) not in SECRET_FLAGS:
        raise HashlockError("This UTXO is not hash-locked (C2, C3, C4 or C5).")
    stored = utxo_secret_hash(utxo)
    if stored is None:
        raise HashlockError("This UTXO has no valid secret hash.")
    preimage = secret_to_preimage(text)
    if not preimage_matches(preimage, stored):
        raise HashlockError(MSG_SECRET_MISMATCH)
    return preimage


@dataclass(frozen=True)
class HashLock:
    """The hash lock to put on the payment output: the secret whose SHA-256 gets locked on-chain."""
    preimage: bytes

    def __post_init__(self):
        if not isinstance(self.preimage, (bytes, bytearray)):
            raise HashlockError("The secret must be bytes.")
        if not (HASHLOCK_MIN_PREIMAGE_SIZE <= len(self.preimage) <= HASHLOCK_MAX_PREIMAGE_SIZE):
            raise HashlockError(
                f"The secret must be {HASHLOCK_MIN_PREIMAGE_SIZE}-{HASHLOCK_MAX_PREIMAGE_SIZE} bytes, "
                f"got {len(self.preimage)}."
            )

    @classmethod
    def from_text(cls, text: str) -> "HashLock":
        return cls(secret_to_preimage(text))

    @property
    def secret_hash(self) -> bytes:
        return secret_hash_of(bytes(self.preimage))

    @property
    def secret_text(self) -> str:
        return bytes(self.preimage).decode("utf-8", errors="replace")


# --------------------------------------------------------------------------
# What kind of UTXO is it, and can this wallet spend it now?
# --------------------------------------------------------------------------

def utxo_kind(utxo: dict) -> str:
    flag = int(utxo.get("condition_flag") or 0)
    if flag == 0:
        return KIND_NORMAL
    if flag == COND_FLAG_TIMELOCK:
        return KIND_TIMELOCK
    if flag == COND_FLAG_HASHLOCK:
        return KIND_HASHLOCK
    if flag == COND_FLAG_TIMELOCK_HASHLOCK:
        return KIND_TIMELOCK_HASHLOCK
    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        return KIND_HASHLOCK_EXPIRY
    if flag == COND_FLAG_FULL:
        return KIND_FULL
    return KIND_UNKNOWN


def has_usable_preimage(utxo: dict) -> bool:
    """True when the UTXO carries a saved preimage (key "preimage") whose SHA-256 is its secret_hash."""
    return preimage_matches(utxo.get("preimage"), utxo_secret_hash(utxo))


# --------------------------------------------------------------------------
# C4: which path is open, and which one this wallet can play
# --------------------------------------------------------------------------

def has_valid_expiry_part(utxo: dict) -> bool:
    """A C4 UTXO with a usable expiry (time_mode 0x01 / 0x02 and an expiry_time), a 32-byte secret_hash
    and a refund script. Anything else is malformed: the node would reject every spend of it."""
    if utxo.get("lock_time") is None or utxo.get("time_mode") not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        return False
    rs = utxo.get("refund_script")
    return utxo_secret_hash(utxo) is not None and bool(rs)


def c4_open_path(utxo: dict, current_height: int, current_block_time: int) -> str:
    """
    The path a C4 spend takes if it is mined in the NEXT block: REDEEM while the next block is at or before
    the expiry (the expiry is the last redeem block), REFUND after it. `current_height` / `current_block_time` are the tip's
    height and timestamp, like everywhere else in the wallet. Same comparison the node makes
    (validate_c4_spend with height + 1), so the two can never disagree.
    """
    expiry = utxo.get("lock_time")
    if expiry is None:
        return PATH_REFUND
    current = current_height + 1 if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT else current_block_time
    return PATH_REDEEM if redeem_open(current, expiry) else PATH_REFUND


def c4_wallet_path(utxo: dict, current_height: int, current_block_time: int) -> Optional[str]:
    """
    The path this wallet can spend a C4 coin on right now: PATH_REDEEM when the redeem path is open
    and the wallet owns the redeem address, PATH_REFUND when the refund path is open and it owns the
    refund address, otherwise None (the open path belongs to somebody else). Needs the UTXO rows
    annotated by hd_wallet.wallet_utxos ("redeem_wallet_address" / "refund_wallet_address").
    """
    if not has_valid_expiry_part(utxo):
        return None
    open_path = c4_open_path(utxo, current_height, current_block_time)
    if open_path == PATH_REDEEM and utxo.get("redeem_wallet_address"):
        return PATH_REDEEM
    if open_path == PATH_REFUND and utxo.get("refund_wallet_address"):
        return PATH_REFUND
    return None


# --------------------------------------------------------------------------
# C5: three zones (locked / redeem / refund) on one clock
# --------------------------------------------------------------------------

ZONE_LOCKED = "locked"


def has_valid_full_part(utxo: dict) -> bool:
    """A C5 UTXO with a usable shared clock (time_mode 0x01 / 0x02), lock_time <= expiry_time, a 32-byte
    secret_hash and a refund script. Anything else is malformed: the node would reject every spend."""
    lock_time, expiry_time = utxo.get("lock_time"), utxo.get("expiry_time")
    if lock_time is None or expiry_time is None or not lock_time <= expiry_time:
        return False
    if utxo.get("time_mode") not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        return False
    return utxo_secret_hash(utxo) is not None and bool(utxo.get("refund_script"))


def c5_open_zone(utxo: dict, current_height: int, current_block_time: int) -> str:
    """
    The zone a C5 spend falls in if it is mined in the NEXT block: ZONE_LOCKED before lock_time,
    PATH_REDEEM from lock_time up to and including expiry_time, PATH_REFUND after the expiry.
    `current_height` / `current_block_time` are the tip's, like everywhere in the wallet. Same
    comparisons as the node's validate_c5_spend (height + 1), so the two can never disagree.
    """
    lock_time, expiry_time = utxo.get("lock_time"), utxo.get("expiry_time")
    if lock_time is None or expiry_time is None:
        return ZONE_LOCKED
    current = current_height + 1 if utxo.get("time_mode") == TIMELOCK_MODE_HEIGHT else current_block_time
    if current < lock_time:
        return ZONE_LOCKED
    return PATH_REDEEM if redeem_open(current, expiry_time) else PATH_REFUND


def c5_wallet_path(utxo: dict, current_height: int, current_block_time: int) -> Optional[str]:
    """
    The path this wallet can spend a C5 coin on right now: PATH_REDEEM in the redeem zone when it owns
    the redeem address, PATH_REFUND in the refund zone when it owns the refund address, otherwise None
    (the coin is still LOCKED -- nobody can spend it -- or the open path belongs to somebody else).
    """
    if not has_valid_full_part(utxo):
        return None
    zone = c5_open_zone(utxo, current_height, current_block_time)
    if zone == PATH_REDEEM and utxo.get("redeem_wallet_address"):
        return PATH_REDEEM
    if zone == PATH_REFUND and utxo.get("refund_wallet_address"):
        return PATH_REFUND
    return None


def refund_wallet_path(utxo: dict, current_height: int, current_block_time: int) -> Optional[str]:
    """The path this wallet can play for a two-owner coin (C4 or C5) right now, else None."""
    flag = int(utxo.get("condition_flag") or 0)
    if flag == COND_FLAG_FULL:
        return c5_wallet_path(utxo, current_height, current_block_time)
    if flag == COND_FLAG_HASHLOCK_EXPIRY:
        return c4_wallet_path(utxo, current_height, current_block_time)
    return None


def is_locked_utxo(utxo: dict, current_height: int, current_block_time: int) -> bool:
    """
    True for coins that are in the wallet but cannot be spent right now -- what the Overview
    shows as "Locked":

      * C1 time lock whose lock has not been reached yet;
      * C2 hash lock for which the wallet has no (valid) saved secret;
      * C3 (time + hash lock): locked until BOTH hold -- the time lock has been reached AND the
        wallet has the secret. Entering the right secret alone does not unlock it: it stays
        locked until the time arrives, exactly like a C1 coin;
      * C4 (refund lock): locked unless the path that is open now is one this wallet owns: the redeem
        path (up to the expiry) also needs the saved secret, the refund path (after the expiry) needs
        none. A redeem-only coin past its expiry is locked: only the refund owner can spend it now;
      * C5 (full lock): locked while its zone is LOCKED (before lock_time: nobody can spend it, whoever
        owns it), and from then on exactly like C4: the redeem zone also needs the saved secret, the
        refund zone needs none, and a zone that belongs to somebody else is locked for this wallet;
      * any unknown conditional output: this wallet cannot spend those.

    A C2 coin moves out of "locked" the moment its secret is saved with the UTXO; a C3 coin when
    the secret is saved and its time lock has been reached (whichever comes last).
    """
    kind = utxo_kind(utxo)
    if kind == KIND_NORMAL:
        return False
    if kind == KIND_TIMELOCK:
        return is_timelocked(utxo, current_height, current_block_time)
    if kind == KIND_HASHLOCK:
        return not has_usable_preimage(utxo)
    if kind == KIND_TIMELOCK_HASHLOCK:
        if not has_valid_time_part(utxo):
            return True  # malformed: the node would reject any spend
        return is_timelocked(utxo, current_height, current_block_time) or not has_usable_preimage(utxo)
    if kind in (KIND_HASHLOCK_EXPIRY, KIND_FULL):
        path = refund_wallet_path(utxo, current_height, current_block_time)
        if path == PATH_REFUND:
            return False
        if path == PATH_REDEEM:
            return not has_usable_preimage(utxo)
        return True
    return True


# --------------------------------------------------------------------------
# The text of the "Confirm Send" dialog
# --------------------------------------------------------------------------

def dual_confirmation_text(time_lock: TimeLock, lock: HashLock, current_height: int,
                           current_block_time: int, selection: Optional[TimestampSelection] = None) -> str:
    """
    The paragraph of the confirmation dialog for a dual lock (C3): both conditions spelled out
    (the time part exactly as for a time lock, including the date and time zone check, and the
    secret in full with the serious warning).
    """
    return (
        "DUAL LOCK (time lock + hash lock)\n"
        "The coins can be spent only when BOTH conditions below are met: the time lock has been "
        "reached AND the secret is revealed by the spender. Losing either one - the secret, or the "
        "receiving key - means the coins can never be spent.\n"
        "\n"
        + _tl.confirmation_text(time_lock, current_height, current_block_time, selection)
        + "\n\n"
        + confirmation_text(lock)
    )


@dataclass(frozen=True)
class RefundLock:
    """
    The refund lock (C4) to put on the payment output: the secret whose SHA-256 gets locked, the
    expiry, and the address that gets the coins back after the expiry. The destination address of the
    payment is the REDEEM owner.
    """
    hash_lock: HashLock
    expiry: TimeLock
    refund_address: str

    def __post_init__(self):
        if not isinstance(self.refund_address, str) or not self.refund_address.strip():
            raise HashlockError("Enter the refund address.")

    def check_expiry_ahead(self, current_height: int, current_block_time: int) -> None:
        """
        Raise HashlockError unless the expiry is far enough ahead for a redeem to be possible at all:
        the coins would otherwise be created already refundable and the redeem owner could never
        spend them. The payment is mined at the NEXT block at the earliest, so a height expiry must
        be at least tip + 1 (the expiry is the last redeem block; the node's output policy says the
        same), a timestamp expiry later than the tip block's time.
        """
        if self.expiry.is_height:
            if self.expiry.lock_time < current_height + 1:
                raise HashlockError(
                    f"The expiry height must be the next block ({current_height + 1}) or later; "
                    f"otherwise the receiver could never redeem the coins."
                )
        elif self.expiry.lock_time <= current_block_time:
            raise HashlockError("The expiry time must be later than the current time (the latest block's time).")


def refund_confirmation_text(lock: RefundLock, redeem_address: str, current_height: int,
                             current_block_time: int, selection: Optional[TimestampSelection] = None) -> str:
    """
    The paragraph of the confirmation dialog for a refund lock (C4): both owners and both paths
    spelled out, the expiry (a timestamp with the date / time zone check, like a time lock), and the
    secret in full with the serious warning.
    """
    if lock.expiry.is_height:
        n = lock.expiry.lock_time - current_height
        when = (f"block height {lock.expiry.lock_time} ({n} block{'' if n == 1 else 's'} from now; "
                f"current block height: {current_height})")
    else:
        when = (f"{_tl.format_utc(lock.expiry.lock_time)} (unix timestamp {lock.expiry.lock_time}; "
                f"remaining: {_tl.format_remaining(current_block_time, lock.expiry.lock_time)})")
        if selection is not None:
            if selection.is_utc:
                when += f"\nSelected date and time: {selection.entered} - entered as UTC, used as is."
            else:
                when += (f"\nSelected date and time: {selection.entered} in YOUR LOCAL TIME ZONE "
                         f"({selection.zone_description}) - converted to UTC: "
                         f"{_tl.format_utc(lock.expiry.lock_time)}.")
    return (
        "REFUND LOCK (hash lock + expiry + refund)\n"
        "These coins have TWO possible owners and TWO mutually exclusive ways to spend them:\n"
        "\n"
        f"1. REDEEM - {redeem_address}\n"
        "   Up to and INCLUDING the expiry block, and only with the secret below.\n"
        f"2. REFUND - {lock.refund_address}\n"
        "   Only AFTER the expiry block, and WITHOUT any secret.\n"
        "\n"
        f"Expiry: {when}\n"
        "The expiry is the LAST point at which the receiver can redeem. After it the redeem path is closed "
        "for good and the refund owner can take the coins back at any time - the receiver cannot stop "
        "that, and nobody can redeem after it. If the secret is never used up to the expiry, the coins "
        "return to the refund address.\n"
        "\n"
        + confirmation_text(lock.hash_lock)
    )


@dataclass(frozen=True)
class FullLock:
    """
    The full lock (C5) to put on the payment output: the secret whose SHA-256 gets locked, the START of
    the redeem window (`lock`), its END (`expiry`, where the refund path opens) and the address that
    gets the coins back after the expiry. The destination address of the payment is the REDEEM owner.
    Both instants live on ONE clock: they must use the same time_mode, and lock <= expiry.
    """
    hash_lock: HashLock
    lock: TimeLock
    expiry: TimeLock
    refund_address: str

    def __post_init__(self):
        if not isinstance(self.refund_address, str) or not self.refund_address.strip():
            raise HashlockError("Enter the refund address.")
        if self.lock.time_mode != self.expiry.time_mode:
            raise HashlockError(
                "The lock and the expiry must use the same unit: both block heights or both dates/times "
                "(they are two points on ONE clock).")
        if not self.lock.lock_time <= self.expiry.lock_time:
            raise HashlockError(
                "The lock must not be after the expiry; otherwise there would be no time at all "
                "in which the receiver could redeem the coins.")

    @property
    def time_mode(self) -> int:
        return self.expiry.time_mode

    def check_expiry_ahead(self, current_height: int, current_block_time: int) -> None:
        """Same name as RefundLock's, so the send code treats the two alike: see check_window_ahead."""
        self.check_window_ahead(current_height, current_block_time)

    def check_window_ahead(self, current_height: int, current_block_time: int) -> None:
        """
        Raise HashlockError unless the expiry is far enough ahead for a redeem to be possible at all (the
        same rule as RefundLock.check_expiry_ahead, and the node's output policy: a height expiry must be
        the next block or later, a timestamp expiry later than the tip block's time). A lock that is
        already in the past is accepted on purpose -- the redeem window is then simply already open.
        """
        RefundLock(self.hash_lock, self.expiry, self.refund_address).check_expiry_ahead(
            current_height, current_block_time)


# --------------------------------------------------------------------------
# The EXPIRY of a full lock as the Send tab reads it (pure rules; the Qt side only draws them)
# --------------------------------------------------------------------------

MSG_EXPIRY_HEIGHT_FORMAT = "Expiry height must be a positive whole number."
MSG_EXPIRY_HEIGHT_TOO_LARGE = "Expiry height is too large."
MSG_EXPIRY_TIME_TOO_LARGE = "Expiry time is too large."


def parse_expiry_height(text: str, current_height: int, lock_height: Optional[int] = None) -> int:
    """
    The text of the Expiry height box of a full lock. A positive whole number, at least the NEXT block (the
    payment is mined there at the earliest; the expiry is the LAST block where the receiver can redeem)
    and, when the lock is known, not before the lock. HashlockError otherwise (message ready to show).
    """
    t = _tl.normalize_digits(text or "")
    if not t or not t.isascii() or not t.isdigit() or int(t) <= 0:
        raise HashlockError(MSG_EXPIRY_HEIGHT_FORMAT)
    value = int(t)
    if value > _tl.MAX_LOCK_VALUE:
        raise HashlockError(MSG_EXPIRY_HEIGHT_TOO_LARGE)
    if lock_height is not None and value < lock_height:
        raise HashlockError(f"The expiry must not be before the lock (block {lock_height}); otherwise there would be no "
                            f"time at all in which the receiver could redeem the coins.")
    if value < current_height + 1:
        raise HashlockError(f"The expiry height must be the next block ({current_height + 1}) or later; "
                            f"otherwise the receiver could never redeem the coins.")
    return value


def validate_expiry_timestamp(unix: int, current_block_time: int, lock_unix: Optional[int] = None) -> int:
    """A picked expiry moment: later than the latest block's time and, when the lock is known, later than the lock."""
    if unix > _tl.MAX_LOCK_VALUE:
        raise HashlockError(MSG_EXPIRY_TIME_TOO_LARGE)
    if lock_unix is not None and unix < lock_unix:
        raise HashlockError(f"The expiry must not be earlier than the lock ({_tl.format_utc(lock_unix)}); otherwise there "
                            f"would be no time at all in which the receiver could redeem the coins.")
    if unix <= current_block_time:
        raise HashlockError("The expiry time must be later than the current time (the latest block's time).")
    return unix


def expiry_height_summary(current_height: int, lock_height: Optional[int], expiry: Optional[int]) -> str:
    """'Now: 12000' or 'Now: 12000 · Expires at 500 blocks later · redeem window: 400 blocks'."""
    text = f"Now: {current_height}"
    if expiry is not None:
        n = expiry - current_height
        text += f" · Expires at {n} block{'' if n == 1 else 's'} later"
        if lock_height is not None and expiry >= lock_height:
            w = expiry - lock_height + 1               # both ends are redeemable blocks
            text += f" · redeem window: {w} block{'' if w == 1 else 's'}"
    return text


def expiry_time_summary(current_block_time: int, lock_unix: Optional[int], expiry_unix: Optional[int]) -> str:
    """'Now: <date> UTC · Expires at: <date> UTC · redeem window: 3 days'."""
    text = f"Now: {_tl.format_utc(current_block_time)}"
    if expiry_unix is not None:
        text += f" · Expires at: {_tl.format_utc(expiry_unix)}"
        if lock_unix is not None and expiry_unix > lock_unix:
            text += f" · redeem window: {_tl.format_remaining(lock_unix, expiry_unix)}"
    return text


def build_full_lock(hash_lock: HashLock, lock: TimeLock, expiry: TimeLock, refund_address: str,
                    current_height: int, current_block_time: int) -> FullLock:
    """
    Assemble the full lock a Send tab entry describes and check everything the node would: both points on one
    clock, lock <= expiry, expiry ahead of the chain, refund address present. HashlockError otherwise.
    """
    full = FullLock(hash_lock, lock, expiry, refund_address)
    full.check_window_ahead(current_height, current_block_time)
    return full


def _when(tl: TimeLock, current_height: int, current_block_time: int,
          selection: Optional[TimestampSelection]) -> str:
    """One instant of a full lock, spelled out (a height with its distance, a timestamp with its date)."""
    if tl.is_height:
        n = tl.lock_time - current_height
        return (f"block height {tl.lock_time} ({n} block{'' if n == 1 else 's'} from now; "
                f"current block height: {current_height})")
    when = (f"{_tl.format_utc(tl.lock_time)} (unix timestamp {tl.lock_time}; "
            f"remaining: {_tl.format_remaining(current_block_time, tl.lock_time)})")
    if selection is not None:
        if selection.is_utc:
            when += f"\nSelected date and time: {selection.entered} - entered as UTC, used as is."
        else:
            when += (f"\nSelected date and time: {selection.entered} in YOUR LOCAL TIME ZONE "
                     f"({selection.zone_description}) - converted to UTC: {_tl.format_utc(tl.lock_time)}.")
    return when


def full_confirmation_text(lock: FullLock, redeem_address: str, current_height: int, current_block_time: int,
                           lock_selection: Optional[TimestampSelection] = None,
                           expiry_selection: Optional[TimestampSelection] = None) -> str:
    """
    The paragraph of the confirmation dialog for a full lock (C5): the three zones spelled out, both
    owners, both instants (a timestamp with the date / time zone check, like a time lock), and the secret
    in full with the serious warning.
    """
    return (
        "FULL LOCK (time lock + hash lock + expiry + refund)\n"
        "These coins have TWO possible owners and THREE consecutive periods:\n"
        "\n"
        f"1. LOCKED - until {_when(lock.lock, current_height, current_block_time, lock_selection)}\n"
        "   Nobody can spend the coins, not even you.\n"
        f"2. REDEEM - {redeem_address}\n"
        "   From the lock up to and INCLUDING the expiry, and only with the secret below.\n"
        f"3. REFUND - {lock.refund_address}\n"
        f"   Only AFTER the expiry ({_when(lock.expiry, current_height, current_block_time, expiry_selection)}), "
        "and WITHOUT any secret.\n"
        "\n"
        "The expiry is the LAST point at which the receiver can redeem. After it the redeem path is closed "
        "for good and the refund owner can take the coins back at any time - the receiver cannot stop that, "
        "and nobody can redeem after it. If the secret is never used between the lock and the expiry, the "
        "coins return to the refund address.\n"
        "\n"
        + confirmation_text(lock.hash_lock)
    )


def confirmation_text(lock: HashLock) -> str:
    """The hash lock paragraph of the confirmation dialog: the secret in full, and a serious warning."""
    return (
        "HASH LOCK\n"
        f"Secret (shown in full): {lock.secret_text}\n"
        f"Secret length: {len(lock.preimage)} bytes (UTF-8)\n"
        f"SHA-256 locked on-chain: {lock.secret_hash.hex()}\n"
        "\n"
        "WARNING - READ CAREFULLY:\n"
        "These coins can ONLY be spent by someone who knows this exact secret AND controls the "
        "receiving address. If the secret is lost or written even slightly differently (upper/lower "
        "case, spaces, punctuation), there is NO way to spend these coins - not for you, not for the "
        "receiver, not for anybody. They will be lost forever.\n"
        "Write the secret down and keep it safe BEFORE you confirm, and give it to the receiver over a "
        "secure channel: the receiver needs it to spend. The secret becomes public once the coins are spent."
    )
