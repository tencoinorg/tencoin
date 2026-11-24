"""
Token-bucket rate limiting for incoming requests that make the node do work or send data
(GETBLOCKS, GETADDR, MEMPOOL, GETDATA ...), so one peer cannot wear the node out by asking again
and again. A bucket holds `capacity` tokens and gains `rate` tokens per second; a request costs
tokens, and is refused when the bucket cannot pay.
"""

import threading
import time
from typing import Dict, Tuple


class TokenBucket:
    __slots__ = ("capacity", "rate", "tokens", "stamp")

    def __init__(self, capacity: float, rate: float):
        self.capacity = float(capacity)
        self.rate = float(rate)
        self.tokens = float(capacity)
        self.stamp = time.monotonic()

    def take(self, cost: float = 1.0) -> bool:
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (now - self.stamp) * self.rate)
        self.stamp = now
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False


class RateLimiter:
    """One bucket per (key, kind). `limits` maps kind -> (capacity, rate per second)."""

    def __init__(self, limits: Dict[str, Tuple[float, float]]):
        self.limits = dict(limits)
        self._buckets: Dict[Tuple[str, str], TokenBucket] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, kind: str, cost: float = 1.0) -> bool:
        spec = self.limits.get(kind)
        if spec is None:
            return True
        with self._lock:
            if len(self._buckets) > 20000:          # never grow without bound
                self._buckets.clear()
            b = self._buckets.get((key, kind))
            if b is None:
                b = self._buckets[(key, kind)] = TokenBucket(*spec)
            return b.take(cost)

    def forget(self, key: str):
        with self._lock:
            for k in [k for k in self._buckets if k[0] == key]:
                del self._buckets[k]
