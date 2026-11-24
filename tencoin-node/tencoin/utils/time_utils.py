"""
Time utilities for Tencoin node
"""

from datetime import datetime, timezone
from typing import Optional


def utc_now_ts() -> int:
    """Get current UTC timestamp as integer"""
    return int(datetime.now(tz=timezone.utc).timestamp())


def timestamp_to_datetime(timestamp: int) -> datetime:
    """Convert timestamp to datetime object"""
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def format_timestamp(timestamp: int, fmt: str = "%Y-%m-%d %H:%M:%S UTC") -> str:
    """Format timestamp for display"""
    return timestamp_to_datetime(timestamp).strftime(fmt)


def get_time_ago(timestamp: int) -> str:
    """Get human-readable time ago string"""
    now = utc_now_ts()
    diff = now - timestamp
    
    if diff < 60:
        return f"{diff} seconds ago"
    elif diff < 3600:
        return f"{diff // 60} minutes ago"
    elif diff < 86400:
        return f"{diff // 3600} hours ago"
    else:
        return f"{diff // 86400} days ago"


def is_timestamp_expired(timestamp: int, expiry_seconds: int) -> bool:
    """Check if a timestamp has expired"""
    return utc_now_ts() - timestamp > expiry_seconds