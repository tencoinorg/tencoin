"""
Logging setup and management for Tencoin node
"""

import faulthandler
import logging
import logging.handlers
import os
import platform
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Optional
from datetime import datetime

from ..utils.console import drain_early_log_records


# Global logger instance
_logger = None

_LEVELS = {
    'DEBUG': logging.DEBUG,
    'INFO': logging.INFO,
    'WARNING': logging.WARNING,
    'ERROR': logging.ERROR,
    'CRITICAL': logging.CRITICAL,
}

LOG_FORMAT = '%(asctime)s.%(msecs)03d [%(levelname)-7s] [%(threadName)s] %(name)s: %(message)s'
LOG_DATE_FORMAT = '%Y-%m-%d %H:%M:%S'

_crash_file = None  # keeps the faulthandler file object alive


class SafeRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """
    Size-based rotating file handler that never breaks the node: if the file
    cannot be renamed (Windows file lock, antivirus...) it keeps appending to
    the current file and retries the rotation a minute later.
    """

    _retry_after = 0.0

    def shouldRollover(self, record):
        if time.time() < self._retry_after:
            return 0
        return super().shouldRollover(record)

    def doRollover(self):
        try:
            super().doRollover()
        except OSError:
            self._retry_after = time.time() + 60
            if self.stream is None:
                try:
                    self.stream = self._open()
                except OSError:
                    pass


def setup_logger(
    name: str = "Tencoin",
    level: str = "INFO",
    log_file: Optional[Path] = None,
    console_output: Optional[bool] = None,
    file_level: str = "DEBUG",
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
) -> logging.Logger:
    """
    Setup and configure logger
    
    Args:
        name: Logger name
        level: Console log level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: Path to log file (optional)
        console_output: Enable console output
        file_level: Level written to the log file (default DEBUG = everything)
        max_bytes: Rotate the log file when it grows beyond this size
        backup_count: Number of rotated files to keep (tencoin.log.1 ... .N)
    
    Returns:
        Configured logger instance
    """
    global _logger, _crash_file
    
    # Create logger. The logger itself lets everything through; each handler
    # decides what it wants, so the file can be detailed while the console is calm.
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    
    # Records emitted before the file existed (start-up, early prints)
    early_records = drain_early_log_records()
    
    # Clear existing handlers (close them so file handles are released)
    for old in list(logger.handlers):
        logger.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass
    
    # Create formatter
    formatter = logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT)
    
    if console_output is None:
        from ..utils.console import is_gui_mode
        console_output = not is_gui_mode()

    new_handlers = []

    # Console handler (disabled in GUI mode — logs go to file only)
    if console_output:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(_LEVELS.get(str(level).upper(), logging.INFO))
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        new_handlers.append(console_handler)
    
    # File handler (rotating, detailed)
    if log_file:
        log_file = Path(log_file)
        log_file.parent.mkdir(parents=True, exist_ok=True)
        
        file_handler = SafeRotatingFileHandler(
            log_file, maxBytes=max(1024 * 1024, int(max_bytes)),
            backupCount=max(1, int(backup_count)), encoding='utf-8',
        )
        file_handler.setLevel(_LEVELS.get(str(file_level).upper(), logging.DEBUG))
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        new_handlers.append(file_handler)

        # Hard crashes (segfault in a native lib, fatal Python error) go here
        try:
            if _crash_file is not None:
                try:
                    faulthandler.disable()
                    _crash_file.close()
                except Exception:
                    pass
            _crash_file = open(log_file.parent / "tencoin-crash.log", "a", buffering=1, encoding="utf-8")
            _crash_file.write(f"\n=== session start {datetime.now():%Y-%m-%d %H:%M:%S} pid={os.getpid()} ===\n")
            faulthandler.enable(file=_crash_file, all_threads=True)
        except Exception:
            pass
    
    # Replay what happened before the logger was ready
    for record in early_records:
        for handler in new_handlers:
            if record.levelno >= handler.level:
                handler.handle(record)
    
    install_exception_hooks(logger)
    _logger = logger
    return logger


def install_exception_hooks(logger: logging.Logger) -> None:
    """Make sure uncaught exceptions (main thread, worker threads) end up in the log."""

    def _excepthook(exc_type, exc, tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc, tb)
            return
        logger.critical("Uncaught exception", exc_info=(exc_type, exc, tb))

    def _thread_hook(args):
        if args.exc_type is SystemExit:
            return
        name = args.thread.name if args.thread else "?"
        logger.critical(
            "Uncaught exception in thread %s", name,
            exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
        )

    def _unraisable_hook(unraisable):
        logger.error(
            "Unraisable exception: %s (%r)", unraisable.err_msg or "", unraisable.object,
            exc_info=(unraisable.exc_type, unraisable.exc_value, unraisable.exc_traceback),
        )

    sys.excepthook = _excepthook
    threading.excepthook = _thread_hook
    sys.unraisablehook = _unraisable_hook


def dump_all_threads(logger: logging.Logger, reason: str = "") -> None:
    """Write the current stack of every thread to the log (finds deadlocks / hangs)."""
    frames = sys._current_frames()
    names = {t.ident: t.name for t in threading.enumerate()}
    lines = [f"THREAD DUMP ({reason}) - {len(frames)} threads"]
    for ident, frame in frames.items():
        lines.append(f"--- Thread {names.get(ident, '?')} (id={ident}) ---")
        lines.extend(l.rstrip() for l in traceback.format_stack(frame))
    logger.error("\n".join(lines))


def log_startup_banner(logger: logging.Logger, data_dir: Path, config: Optional[dict] = None,
                       log_file: Optional[Path] = None) -> None:
    """One block at the top of every session: what is running, where, with which settings."""
    from ..utils.constants import NODE_VERSION, DEFAULT_BLK
    hidden = ("rpc_token", "rpc_password")
    logger.info("=" * 78)
    logger.info("Tencoin Core %s starting - session %s", NODE_VERSION, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    logger.info("Python %s | %s | frozen=%s | pid=%d", sys.version.split()[0], platform.platform(),
                bool(getattr(sys, "frozen", False)), os.getpid())
    logger.info("argv=%s cwd=%s", sys.argv, os.getcwd())
    logger.info("data_dir=%s", data_dir)
    if log_file:
        logger.info("log_file=%s (crash log: %s)", log_file, Path(log_file).parent / "tencoin-crash.log")
    if config:
        shown = {k: ("<hidden>" if k in hidden else v) for k, v in sorted(config.items())}
        logger.info("config: %s", shown)
    for fname in ("blocks/" + DEFAULT_BLK, DEFAULT_BLK, "utxo.db", "utxo.db-wal", "peers.db", "mempool.db"):
        f = Path(data_dir) / fname
        if f.exists():
            logger.info("file %-22s %12d bytes", fname, f.stat().st_size)
    for dname in ("blocks/index", "chainstate"):
        d = Path(data_dir) / dname
        if d.is_dir():
            total = sum(p.stat().st_size for p in d.iterdir() if p.is_file())
            logger.info("dir  %-22s %12d bytes (%d files)", dname + "/", total, sum(1 for p in d.iterdir() if p.is_file()))
    logger.info("=" * 78)


def get_logger() -> logging.Logger:
    """Get the global logger instance"""
    global _logger
    if _logger is None:
        _logger = setup_logger()
    return _logger


class LoggerMixin:
    """Mixin class to add logging capability to any class"""
    
    @property
    def logger(self) -> logging.Logger:
        """Get logger for this class"""
        if not hasattr(self, '_logger'):
            self._logger = get_logger()
        return self._logger
    
    def log_debug(self, msg: str, *args, **kwargs):
        """Log debug message"""
        self.logger.debug(msg, *args, **kwargs)
    
    def log_info(self, msg: str, *args, **kwargs):
        """Log info message"""
        self.logger.info(msg, *args, **kwargs)
    
    def log_warning(self, msg: str, *args, **kwargs):
        """Log warning message"""
        self.logger.warning(msg, *args, **kwargs)
    
    def log_error(self, msg: str, *args, **kwargs):
        """Log error message"""
        self.logger.error(msg, *args, **kwargs)
    
    def log_critical(self, msg: str, *args, **kwargs):
        """Log critical message"""
        self.logger.critical(msg, *args, **kwargs)


class RotatingLogHandler:
    """Simple rotating log handler (file size based)"""
    
    def __init__(self, log_dir: Path, max_bytes: int = 10 * 1024 * 1024, backup_count: int = 5):
        self.log_dir = Path(log_dir)
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.log_dir.mkdir(parents=True, exist_ok=True)
    
    def rotate_if_needed(self, log_file: Path):
        """Rotate log file if it exceeds max size"""
        if not log_file.exists():
            return
        
        if log_file.stat().st_size > self.max_bytes:
            # Rotate existing backups
            for i in range(self.backup_count - 1, 0, -1):
                old = log_file.with_suffix(f'.{i}.log')
                new = log_file.with_suffix(f'.{i + 1}.log')
                if old.exists():
                    old.rename(new)
            
            # Rename current to .1
            backup = log_file.with_suffix('.1.log')
            log_file.rename(backup)
    
    def get_current_log_path(self, base_name: str = "tencoin") -> Path:
        """Get current log file path"""
        return self.log_dir / f"{base_name}.log"