"""
Console output policy: daemon/CLI may print to terminal; GUI mode logs to file only.
"""

from __future__ import annotations

import io
import logging
import os
import sys
import threading
from contextlib import contextmanager
from io import StringIO
from typing import List, Optional, TextIO

_MODE = "daemon"  # daemon | gui | cli
_ORIGINAL_STDOUT: Optional[TextIO] = None
_ORIGINAL_STDERR: Optional[TextIO] = None
_STDIO_SAVED = False
_DEVNULL: Optional[TextIO] = None  # kept for backwards compatibility (unused)

LOGGER_NAME = "Tencoin"
_EARLY_LIMIT = 5000


class _EarlyLogBuffer(logging.Handler):
    """
    Holds log records emitted before the file logger exists (config loading,
    early prints in GUI mode...). setup_logger() replays them into the log file
    so nothing that happens during start-up is lost.
    """

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records: List[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        if len(self.records) < _EARLY_LIMIT:
            self.records.append(record)


_early_buffer = _EarlyLogBuffer()


def install_early_log_buffer() -> None:
    lg = logging.getLogger(LOGGER_NAME)
    lg.setLevel(logging.DEBUG)
    if not lg.handlers:
        lg.addHandler(_early_buffer)


def drain_early_log_records() -> List[logging.LogRecord]:
    records = list(_early_buffer.records)
    _early_buffer.records.clear()
    return records


class _LogStream:
    """
    File-like object that forwards everything written to it to the logger,
    one line at a time. Used in GUI mode so that every print() / traceback that
    used to disappear into os.devnull ends up in tencoin.log instead.
    """

    encoding = "utf-8"
    errors = "replace"

    def __init__(self, logger_name: str, level: int):
        self._logger = logging.getLogger(logger_name)
        self._level = level
        self._local = threading.local()  # per-thread line buffer + re-entrancy guard

    def _emit(self, line: str) -> None:
        line = line.rstrip("\r")
        if line.strip():
            self._logger.log(self._level, line)

    def write(self, text) -> int:
        if not text:
            return 0
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        local = self._local
        if getattr(local, "active", False):
            return len(text)  # logging itself tried to write here - drop, avoid recursion
        local.active = True
        try:
            buf = getattr(local, "buf", "") + text
            lines = buf.split("\n")
            local.buf = lines.pop()
            for line in lines:
                self._emit(line)
        finally:
            local.active = False
        return len(text)

    def flush(self) -> None:
        local = self._local
        if getattr(local, "active", False):
            return
        rest = getattr(local, "buf", "")
        local.buf = ""
        if rest.strip():
            local.active = True
            try:
                self._emit(rest)
            finally:
                local.active = False

    def isatty(self) -> bool:
        return False

    def writable(self) -> bool:
        return True

    def fileno(self) -> int:
        raise io.UnsupportedOperation("fileno")


def get_mode() -> str:
    return _MODE


def is_gui_mode() -> bool:
    return _MODE == "gui"


def set_mode(mode: str) -> None:
    """Set runtime mode: daemon, gui, or cli."""
    global _MODE
    _MODE = mode
    os.environ["TENCOIN_MODE"] = mode
    if mode == "gui":
        os.environ["TENCOIN_GUI"] = "1"
    else:
        os.environ.pop("TENCOIN_GUI", None)


def configure_stdio_for_mode(mode: str) -> None:
    """Redirect stdout/stderr away from terminal in GUI mode."""
    global _ORIGINAL_STDOUT, _ORIGINAL_STDERR, _STDIO_SAVED
    set_mode(mode)

    if mode == "gui":
        # GUI mode has no terminal: instead of throwing stdout/stderr away, send
        # them to the log file (stdout -> INFO, stderr -> ERROR).
        if not _STDIO_SAVED:
            _ORIGINAL_STDOUT = sys.stdout
            _ORIGINAL_STDERR = sys.stderr
            _STDIO_SAVED = True
        install_early_log_buffer()
        if not isinstance(sys.stdout, _LogStream):
            sys.stdout = _LogStream(LOGGER_NAME + ".stdout", logging.INFO)
        if not isinstance(sys.stderr, _LogStream):
            sys.stderr = _LogStream(LOGGER_NAME + ".stderr", logging.ERROR)
    else:
        if _STDIO_SAVED:
            _flush_log_streams()
            sys.stdout = _ORIGINAL_STDOUT
            sys.stderr = _ORIGINAL_STDERR


def _flush_log_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, _LogStream):
            try:
                stream.flush()
            except Exception:
                pass


def restore_stdio() -> None:
    """Restore original stdout/stderr (e.g. before exit)."""
    global _DEVNULL
    _flush_log_streams()
    if _STDIO_SAVED:
        sys.stdout = _ORIGINAL_STDOUT
        sys.stderr = _ORIGINAL_STDERR
    if _DEVNULL is not None:
        try:
            _DEVNULL.close()
        except Exception:
            pass
        _DEVNULL = None


@contextmanager
def capture_stdio():
    """Capture stdout/stderr into strings (for tests)."""
    out, err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    try:
        yield out, err
    finally:
        sys.stdout, sys.stderr = old_out, old_err


def node_print(*args, level: str = "info", **kwargs) -> None:
    """
    Print only when not in GUI mode; in GUI mode write to logger.
    Use instead of bare print() in node internals.
    """
    message = " ".join(str(a) for a in args)
    if is_gui_mode():
        logging.getLogger(LOGGER_NAME).log(
            getattr(logging, level.upper(), logging.INFO), message
        )
    else:
        print(message, **kwargs)
