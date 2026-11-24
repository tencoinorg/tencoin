"""
Time lock (C1) helpers shared by the Send tab, coin selection and the balances.

Pure Python (no Qt, no database) so every rule here can be unit-tested.

How the node treats a C1 output (blockchain/validation.py ->
validate_conditional_spend, identical to the reference node):

  * time_mode 0x01 (block height) : spendable once  chain height              >= lock_time
  * time_mode 0x02 (timestamp)    : spendable once  latest block's timestamp  >= lock_time

The timestamp is compared with the *block* timestamp, never with the clock of
the computer running the wallet. So everything in the wallet that decides
"locked or not", and every "Now" shown to the user, uses the latest block's
time as well. That is why a time lock needs a fully synchronized node: on a
node that is still catching up, "now" is whatever the last downloaded block says.
"""

import calendar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

from ..utils.constants import (
    COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK, TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP,
)

# Outputs that carry a time lock: C1 (time lock) and C3 (time lock + hash lock). The time part
# works identically in both, and so does everything in this module that judges it.
TIME_PART_FLAGS = (COND_FLAG_TIMELOCK, COND_FLAG_TIMELOCK_HASHLOCK)

# lock_time is a uint64 on the wire, but the UTXO database keeps it in a signed
# 64-bit SQLite INTEGER, so anything above this could not be stored.
MAX_LOCK_VALUE = 2 ** 63 - 1

# Local-time conversion goes through the C library (time.localtime), which on
# Windows only handles years up to 2999. A time lock further out than that is
# not useful anyway, so the date picker is limited to this range.
MIN_PICKER_YEAR = 1970
MAX_PICKER_YEAR = 2999

MSG_HEIGHT_FORMAT = "Lock height must be a positive whole number."
MSG_HEIGHT_TOO_LARGE = "Lock height is too large."
MSG_HEIGHT_NOT_FUTURE = "Lock height must be greater than the current block height."
MSG_TIME_NOT_FUTURE = "Lock time must be later than the current time (the latest block's time)."


class TimelockError(ValueError):
    """A time lock value the user entered (or passed in) is not acceptable."""


@dataclass(frozen=True)
class TimeLock:
    """The lock to put on the payment output: how to read `lock_time`, and its value."""
    time_mode: int   # TIMELOCK_MODE_HEIGHT or TIMELOCK_MODE_TIMESTAMP
    lock_time: int

    def __post_init__(self):
        if self.time_mode not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
            raise TimelockError(f"time_mode must be 0x01 (height) or 0x02 (timestamp), got {self.time_mode!r}")
        if not isinstance(self.lock_time, int) or isinstance(self.lock_time, bool) or self.lock_time <= 0:
            raise TimelockError("lock_time must be a positive integer")
        if self.lock_time > MAX_LOCK_VALUE:
            raise TimelockError("Lock time is too large.")

    @property
    def is_height(self) -> bool:
        return self.time_mode == TIMELOCK_MODE_HEIGHT

    def check_in_future(self, current_height: int, current_block_time: int) -> None:
        """Raise TimelockError unless this lock is still ahead of the chain (the
        coins would otherwise be created already unlocked)."""
        if self.is_height:
            if self.lock_time <= current_height:
                raise TimelockError(MSG_HEIGHT_NOT_FUTURE)
        elif self.lock_time <= current_block_time:
            raise TimelockError(MSG_TIME_NOT_FUTURE)


# --------------------------------------------------------------------------
# What the chain says "now" is
# --------------------------------------------------------------------------

def chain_reference(blockchain) -> Tuple[int, int]:
    """(tip height, timestamp of the tip block) -- the same two numbers the node's
    own mempool check compares a C1 output's lock against."""
    height = blockchain.get_height()
    latest = blockchain.get_latest_block()
    block_time = int(latest.header.timestamp) if latest else 0
    return height, block_time


def is_timelocked(utxo: dict, current_height: int, current_block_time: int) -> bool:
    """
    True for a C1 output -- or the time part of a C3 output -- whose lock has NOT been reached
    yet (the coins exist but cannot be spent). Same comparison as validate_conditional_spend.
    Plain outputs, matured ones, and malformed ones (which cannot exist on-chain) are not
    reported as locked.
    """
    if int(utxo.get("condition_flag") or 0) not in TIME_PART_FLAGS:
        return False
    lock_time = utxo.get("lock_time")
    if lock_time is None:
        return False
    mode = utxo.get("time_mode")
    if mode == TIMELOCK_MODE_HEIGHT:
        return current_height < lock_time
    if mode == TIMELOCK_MODE_TIMESTAMP:
        return current_block_time < lock_time
    return False


def has_valid_time_part(utxo: dict) -> bool:
    """True when a C1/C3 output has the time_mode and lock_time the node requires."""
    return (int(utxo.get("condition_flag") or 0) in TIME_PART_FLAGS
            and utxo.get("lock_time") is not None
            and utxo.get("time_mode") in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP))


def is_matured_timelock(utxo: dict, current_height: int, current_block_time: int) -> bool:
    """True for a well-formed C1 (or C3) output whose lock HAS been reached."""
    if int(utxo.get("condition_flag") or 0) not in TIME_PART_FLAGS:
        return False
    if utxo.get("lock_time") is None or utxo.get("time_mode") not in (TIMELOCK_MODE_HEIGHT, TIMELOCK_MODE_TIMESTAMP):
        return False
    return not is_timelocked(utxo, current_height, current_block_time)


# --------------------------------------------------------------------------
# Block height lock
# --------------------------------------------------------------------------

_ARABIC_INDIC = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")
_EXT_ARABIC_INDIC = str.maketrans("۰۱۲۳۴۵۶۷۸۹", "0123456789")


def normalize_digits(text: str) -> str:
    """Accept Persian/Arabic-Indic digits as well as ASCII ones."""
    return text.strip().translate(_ARABIC_INDIC).translate(_EXT_ARABIC_INDIC)


def parse_lock_height(text: str, current_height: int) -> int:
    """
    Validate the text typed into the "lock height" box. Only a positive whole
    number is accepted (no sign, no decimal point, no separators), and it must
    be greater than the current block height.
    """
    t = normalize_digits(text)
    if not t or not t.isascii() or not t.isdigit():
        raise TimelockError(MSG_HEIGHT_FORMAT)
    value = int(t)
    if value <= 0:
        raise TimelockError(MSG_HEIGHT_FORMAT)
    if value > MAX_LOCK_VALUE:
        raise TimelockError(MSG_HEIGHT_TOO_LARGE)
    if value <= current_height:
        raise TimelockError(MSG_HEIGHT_NOT_FUTURE)
    return value


def height_summary(current_height: int, target: Optional[int] = None) -> str:
    """'Now: 12000'  or  'Now: 12000 · Unlock at 1000 blocks later'."""
    text = f"Now: {current_height}"
    if target is not None:
        n = target - current_height
        text += f" \u00b7 Unlock at {n} block{'' if n == 1 else 's'} later"
    return text


# --------------------------------------------------------------------------
# Timestamp lock
# --------------------------------------------------------------------------

def _format_offset(delta: timedelta) -> str:
    total = int(delta.total_seconds())
    sign = "+" if total >= 0 else "-"
    hours, rem = divmod(abs(total), 3600)
    return f"UTC{sign}{hours:02d}:{rem // 60:02d}"


@dataclass(frozen=True)
class TimestampSelection:
    """A date/time the user picked, resolved to a Unix timestamp."""
    unix: int
    is_utc: bool          # True: the user entered it as UTC (no conversion happened)
    offset_label: str     # 'UTC' or e.g. 'UTC+04:00' (the offset in force at that date)
    tz_name: str          # the system's name for its zone at that date ('' for UTC input)
    entered: str          # the date/time exactly as the user picked it, 'YYYY-MM-DD HH:MM:SS'

    @property
    def zone_description(self) -> str:
        if self.is_utc:
            return "UTC"
        if self.tz_name and self.tz_name != self.offset_label and not self.tz_name.startswith(("+", "-")):
            return f"{self.offset_label}, {self.tz_name}"
        return self.offset_label


_LOCAL_CONVERSION_FAILED = (
    "This date and time could not be converted from your computer's time zone. "
    "Switch the UTC button on and enter the time in UTC instead."
)


def selection_to_unix(naive: datetime, is_utc: bool) -> TimestampSelection:
    """
    Turn the date/time the user picked into a Unix timestamp.

    is_utc=True  -> the fields are already UTC; nothing is converted.
    is_utc=False -> the fields are in this computer's local time zone, and the
                    UTC offset in force on THAT date (DST included) is applied.

    A local time that does not exist (clocks jump forward) or occurs twice
    (clocks fall back) is refused instead of being guessed.
    """
    if naive.tzinfo is not None:
        raise ValueError("selection_to_unix expects a naive datetime")

    entered = naive.strftime("%Y-%m-%d %H:%M:%S")

    if is_utc:
        return TimestampSelection(calendar.timegm(naive.timetuple()), True, "UTC", "", entered)

    try:
        first = naive.astimezone()                         # fold=0
        if first.replace(tzinfo=None) != naive:
            raise TimelockError(
                "This local time does not exist in your time zone (the clocks skip it when "
                "daylight saving time starts). Pick another time, or switch the UTC button on."
            )
        second = naive.replace(fold=1).astimezone()
        if second.utcoffset() != first.utcoffset():
            raise TimelockError(
                "This local time happens twice in your time zone (the clocks go back when "
                "daylight saving time ends), so it is ambiguous. Pick another time, or switch "
                "the UTC button on."
            )
        unix = calendar.timegm(first.astimezone(timezone.utc).timetuple())
        return TimestampSelection(unix, False, _format_offset(first.utcoffset()), first.tzname() or "", entered)
    except TimelockError:
        raise
    except (OverflowError, OSError, ValueError):
        raise TimelockError(_LOCAL_CONVERSION_FAILED)


def validate_lock_timestamp(unix: int, current_block_time: int) -> int:
    if unix <= current_block_time:
        raise TimelockError(MSG_TIME_NOT_FUTURE)
    if unix > MAX_LOCK_VALUE:
        raise TimelockError("Lock time is too large.")
    return unix


def format_utc(ts: int) -> str:
    """2026-11-11 13:22:11 UTC"""
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return f"timestamp {ts}"


def timestamp_summary(now_ts: int, target_ts: Optional[int] = None) -> str:
    """'Now: <date> UTC'  or  'Now: <date> UTC · Unlock at: <date> UTC'."""
    text = f"Now: {format_utc(now_ts)}"
    if target_ts is not None:
        text += f" \u00b7 Unlock at: {format_utc(target_ts)}"
    return text


def _add_months(dt: datetime, months: int) -> datetime:
    total = dt.year * 12 + (dt.month - 1) + months
    year, month0 = divmod(total, 12)
    month = month0 + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def calendar_diff(start: datetime, end: datetime) -> Tuple[int, int, int, int, int]:
    """(years, months, days, hours, minutes) from start to end (end > start, both naive UTC)."""
    total_months = (end.year - start.year) * 12 + end.month - start.month
    if _add_months(start, total_months) > end:
        total_months -= 1
    rest = end - _add_months(start, total_months)
    years, months = divmod(total_months, 12)
    hours, secs = divmod(rest.seconds, 3600)
    return years, months, rest.days, hours, secs // 60


def format_remaining(now_ts: int, target_ts: int) -> str:
    """'2 years 3 months 1 day 7 hours 12 minutes' (zero parts left out; seconds dropped)."""
    if target_ts <= now_ts:
        return "none (already unlocked)"
    try:
        start = datetime.fromtimestamp(now_ts, timezone.utc).replace(tzinfo=None)
        end = datetime.fromtimestamp(target_ts, timezone.utc).replace(tzinfo=None)
        parts = calendar_diff(start, end)
    except (OverflowError, OSError, ValueError):
        return "a very long time"
    names = ("year", "month", "day", "hour", "minute")
    text = " ".join(f"{n} {name}{'' if n == 1 else 's'}" for n, name in zip(parts, names) if n)
    return text or "less than a minute"


# --------------------------------------------------------------------------
# The text of the "Confirm Send" dialog
# --------------------------------------------------------------------------

def confirmation_text(lock: TimeLock, current_height: int, current_block_time: int,
                      selection: Optional[TimestampSelection] = None) -> str:
    """
    The time lock paragraph of the confirmation dialog. For a timestamp lock it
    spells out the date that was picked, which time zone it was read in, and the
    resulting UTC moment, so a wrong zone or date is easy to spot before sending.
    """
    if lock.is_height:
        n = lock.lock_time - current_height
        return (
            f"TIME LOCK - Block Height {lock.lock_time}\n"
            f"The coins you send cannot be spent by anyone until the chain reaches block {lock.lock_time}.\n"
            f"Current block height: {current_height} ({n} block{'' if n == 1 else 's'} from now)."
        )

    lines = [
        f"TIME LOCK - Unlock at {format_utc(lock.lock_time)}",
        f"Unix timestamp: {lock.lock_time}",
    ]
    if selection is not None:
        if selection.is_utc:
            lines.append(
                f"Selected date and time: {selection.entered} - entered as UTC, used as is (no time zone conversion)."
            )
        else:
            lines.append(
                f"Selected date and time: {selection.entered} in YOUR LOCAL TIME ZONE "
                f"({selection.zone_description}) - converted to UTC: {format_utc(lock.lock_time)}."
            )
    lines.append("The coins cannot be spent by anyone until the latest block's time reaches that moment.")
    lines.append(
        f"Now: {format_utc(current_block_time)} - remaining: {format_remaining(current_block_time, lock.lock_time)}."
    )
    lines.append("Pay close attention to the selected date and the time zone: a wrong date cannot be undone.")
    return "\n".join(lines)
