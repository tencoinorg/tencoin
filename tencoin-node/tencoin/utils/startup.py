"""
Start-up progress reporting.

While the node starts it tells whoever started it (the GUI start-up window) WHAT it is doing right now:
"Loading block index...", "Loading blocks... 42%". A progress callback is any callable

    progress(message: str, percent: Optional[int] = None) -> None

and None means "nobody is listening". Components only ever call it through notify() / Stage, so the node
runs exactly the same with or without a listener.

The callback may raise StartupAborted (the user closed the start-up window); it is deliberately not
caught here, so that start-up unwinds at once. Pure standard library.
"""

import time
from typing import Callable, Optional

ProgressCallback = Callable[[str, Optional[int]], None]


class StartupAborted(Exception):
    """The user closed the start-up window: the node stops starting."""


def notify(progress: Optional[ProgressCallback], message: str, percent: Optional[int] = None) -> None:
    """Report one start-up step (no-op without a listener)."""
    if progress is not None:
        progress(message, percent)


class Stage:
    """
    A long loop with a known size ("Loading blocks...", 0..total). update(done) reports the percentage, but at most
    every `min_interval` seconds, so a loop over a million blocks costs next to nothing; done() reports 100%.
    """

    def __init__(self, progress: Optional[ProgressCallback], message: str, total: int,
                 min_interval: float = 0.1):
        self._progress = progress
        self._message = message
        self._total = max(int(total), 1)
        self._min_interval = min_interval
        self._last_time = 0.0
        self._last_percent = -1
        notify(progress, message, 0)

    def update(self, done: int) -> None:
        if self._progress is None:
            return
        percent = min(99, int(done * 100 / self._total))
        now = time.monotonic()
        if percent != self._last_percent and now - self._last_time >= self._min_interval:
            self._last_percent = percent
            self._last_time = now
            self._progress(self._message, percent)

    def done(self) -> None:
        notify(self._progress, self._message, 100)
