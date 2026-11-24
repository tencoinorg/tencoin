"""
The .tcs file: the secrets of the hash-locked payments a wallet has sent. Pure Python (no Qt).

One .tcs per wallet, next to its .tcw and .tcb (<data_dir>/wallets/<n>.tcs). It is plain, readable
UTF-8 JSON -- NOT encrypted, on purpose -- so the user can look at it, edit it or delete it by hand:

    {
      "format": "TCS",
      "version": 1,
      "entries": [
        {
          "txid": "9f2c...64 hex...",
          "created_at": 1760000000,
          "secrets": {
            "0": "TCS-7KQ2M8X4P9AD6VZ3N5R8C1W7F2J9L4Q6B3H8M5X1P7D2K9A4F7C92",
            "5": "any-manual-secret-text"
          }
        }
      ]
    }

    created_at  Unix time (UTC, seconds) when the node accepted the transaction
    secrets     keyed by the output number (vout, as a string -- JSON keys are strings); the value is
                the exact text whose UTF-8 bytes (ends stripped) are the preimage of that output's lock
    one entry per txid; saving the same txid again merges into its `secrets`

Everything an older / newer version, or the user, put into the file that this code does not know
(extra top-level fields, extra entry fields, rows it considers invalid) is left exactly as it is
when the file is rewritten.

Safety rules of this module:
  * writes are atomic: <n>.tcs.tmp is written, flushed and fsync'ed in the same folder and then
    os.replace()d over the file (a few retries on Windows, where an antivirus / indexer can hold it)
  * the GUI thread and the node's block-processing thread both use the file: every read-modify-write
    happens under one process-wide lock per path (see _state_for), so TcsStore objects made for the
    same path in different places still exclude each other
  * a file that cannot be parsed is never silently overwritten: it is copied to
    <n>.tcs.corrupt-<unix time>, a notice is queued for the GUI (take_notices) and only then an empty
    store takes its place
  * nothing here ever logs a whole secret (txid:vout and the first 8 characters at most)
"""

import json
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger("Tencoin.tcs")

TCS_FORMAT = "TCS"
TCS_VERSION = 1

_TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VOUT_RE = re.compile(r"^[0-9]+$")

_REPLACE_ATTEMPTS = 8          # os.replace() retries (Windows: antivirus / indexer locks)
_REPLACE_DELAY = 0.05


class TcsError(Exception):
    """The .tcs file could not be read or written (the message is meant for the user)."""


# ---------------------------------------------------------------------------
# one lock (and one notice queue) per file path, shared by every TcsStore of that path
# ---------------------------------------------------------------------------

class _PathState:
    def __init__(self):
        self.lock = threading.RLock()
        self.notices: List[str] = []
        self.warned_signature = None        # file signature for which invalid rows were last reported


_STATES: Dict[str, _PathState] = {}
_STATES_LOCK = threading.Lock()


def _state_for(path) -> _PathState:
    key = os.path.normcase(os.path.abspath(str(path)))
    with _STATES_LOCK:
        state = _STATES.get(key)
        if state is None:
            state = _STATES[key] = _PathState()
        return state


def _valid_txid(txid) -> bool:
    return isinstance(txid, str) and bool(_TXID_RE.match(txid))


def _valid_secret_text(text) -> bool:
    return isinstance(text, str) and bool(text.strip())


def _empty_doc() -> dict:
    return {"format": TCS_FORMAT, "version": TCS_VERSION, "entries": []}


# ---------------------------------------------------------------------------
# the store
# ---------------------------------------------------------------------------

class TcsStore:
    """Reads and writes one .tcs file. Cheap to create; every call reads the file afresh."""

    def __init__(self, path):
        self.path = Path(path)
        self._state = _state_for(self.path)
        self._lock = self._state.lock

    # ------------------------------------------------------------------ file access
    def _read_doc_locked(self) -> dict:
        """The document on disk, or an empty one. The caller holds the lock."""
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return _empty_doc()
        except OSError as e:
            raise TcsError(f"Could not read {self.path.name}: {e}") from e
        if not raw.strip():
            return _empty_doc()                      # a zero-length file holds nothing to lose
        try:
            doc = json.loads(raw.decode("utf-8-sig"))
            if not isinstance(doc, dict):
                raise ValueError("the top level is not an object")
            if doc.get("entries") is None:
                doc["entries"] = []
            elif not isinstance(doc["entries"], list):
                raise ValueError("\"entries\" is not a list")
        except (ValueError, UnicodeDecodeError) as e:
            return self._quarantine_locked(raw, e)
        return doc

    def _quarantine_locked(self, raw: bytes, reason) -> dict:
        """Keep the unreadable file as <n>.tcs.corrupt-<time> and start from an empty store."""
        stamp = int(time.time())
        backup = self.path.with_name(f"{self.path.name}.corrupt-{stamp}")
        counter = 1
        while backup.exists():
            backup = self.path.with_name(f"{self.path.name}.corrupt-{stamp}-{counter}")
            counter += 1
        try:
            backup.write_bytes(raw)
        except OSError as e:
            # never replace what could not be saved elsewhere
            raise TcsError(f"{self.path.name} is damaged ({reason}) and a copy of it could not be made: {e}") from e
        log.warning("%s could not be read (%s); a copy was kept as %s and an empty file was started",
                    self.path.name, reason, backup.name)
        self._state.notices.append(
            f"The secrets file {self.path.name} could not be read ({reason}).\n"
            f"A copy of it was kept as {backup.name} in the same folder, and a new empty file was started.")
        doc = _empty_doc()
        self._write_doc_locked(doc)
        return doc

    def _write_doc_locked(self, doc: dict) -> None:
        """Atomic write: <n>.tcs.tmp (flush + fsync) then os.replace over the file. The caller holds the lock."""
        doc.setdefault("format", TCS_FORMAT)
        doc.setdefault("version", TCS_VERSION)
        try:
            payload = json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError:
            payload = json.dumps(doc, indent=2, ensure_ascii=True).encode("utf-8")
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)     # 0600 where it matters
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            last_error = None
            for attempt in range(_REPLACE_ATTEMPTS):
                try:
                    os.replace(str(tmp), str(self.path))
                    last_error = None
                    break
                except OSError as e:                  # Windows: PermissionError while something holds the file
                    last_error = e
                    time.sleep(_REPLACE_DELAY * (attempt + 1))
            if last_error is not None:
                raise last_error
        except OSError as e:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise TcsError(f"Could not write {self.path.name}: {e}") from e

    # ------------------------------------------------------------------ interpretation of a document
    def _entries_locked(self, doc: dict):
        """(entry, txid) of every entry that is usable: an object with a valid txid and a `secrets` object."""
        for entry in doc["entries"]:
            if isinstance(entry, dict) and _valid_txid(entry.get("txid")) and isinstance(entry.get("secrets"), dict):
                yield entry, entry["txid"].lower()

    def _report_invalid_locked(self, doc: dict) -> None:
        """Log (once per version of the file) the rows that are skipped because they are invalid."""
        signature = self.signature()
        if self._state.warned_signature == signature:
            return
        self._state.warned_signature = signature
        for entry in doc["entries"]:
            if not (isinstance(entry, dict) and _valid_txid(entry.get("txid")) and isinstance(entry.get("secrets"), dict)):
                log.warning("%s: skipped an entry that is not valid (it is left in the file untouched)", self.path.name)
                continue
            for key, text in entry["secrets"].items():
                if not (isinstance(key, str) and _VOUT_RE.match(key) and _valid_secret_text(text)):
                    log.warning("%s: skipped an invalid secret of %s (key %r)", self.path.name, entry["txid"], key)

    # ------------------------------------------------------------------ public API
    def load(self) -> dict:
        """The whole document (an empty one if the file does not exist)."""
        with self._lock:
            return self._read_doc_locked()

    def add_entry(self, txid: str, secrets_by_vout: Dict[int, str], created_at: Optional[int] = None) -> None:
        """
        Save the secret(s) of a transaction: {vout: secret text}. Merges into the entry of this txid
        if there is one (keeping its creation time). Raises TcsError on bad input or a write failure.
        """
        if not _valid_txid(txid):
            raise TcsError("The transaction ID must be 64 hexadecimal characters.")
        clean: Dict[str, str] = {}
        for vout, text in (secrets_by_vout or {}).items():
            if isinstance(vout, bool) or not isinstance(vout, int) or vout < 0:
                raise TcsError(f"Invalid output number: {vout!r}")
            if not _valid_secret_text(text):
                raise TcsError("A secret cannot be empty.")
            clean[str(vout)] = text
        if not clean:
            raise TcsError("There is no secret to save.")
        txid = txid.lower()
        with self._lock:
            doc = self._read_doc_locked()
            for entry, entry_txid in self._entries_locked(doc):
                if entry_txid == txid:
                    entry["secrets"].update(clean)
                    break
            else:
                doc["entries"].append({
                    "txid": txid,
                    "created_at": int(created_at if created_at is not None else time.time()),
                    "secrets": clean,
                })
            self._write_doc_locked(doc)

    def list_entries(self) -> List[dict]:
        """
        One row per secret, newest first: {"txid", "vout", "secret", "created_at"}. Invalid rows are
        skipped (and logged once), never fatal.
        """
        with self._lock:
            doc = self._read_doc_locked()
            self._report_invalid_locked(doc)
            rows = []
            for entry, txid in self._entries_locked(doc):
                created = entry.get("created_at")
                created = int(created) if isinstance(created, (int, float)) and not isinstance(created, bool) else 0
                for key, text in entry["secrets"].items():
                    if isinstance(key, str) and _VOUT_RE.match(key) and _valid_secret_text(text):
                        rows.append({"txid": txid, "vout": int(key), "secret": text, "created_at": created})
        rows.sort(key=lambda r: (-r["created_at"], r["txid"], r["vout"]))
        return rows

    def secret_of(self, txid: str, vout: int) -> Optional[str]:
        """The saved secret text of one output, or None."""
        txid = (txid or "").lower()
        with self._lock:
            doc = self._read_doc_locked()
            for entry, entry_txid in self._entries_locked(doc):
                if entry_txid == txid:
                    text = entry["secrets"].get(str(int(vout)))
                    return text if _valid_secret_text(text) else None
        return None

    def remove_secret(self, txid: str, vout: int) -> bool:
        """Delete the secret of one output; the entry goes with its last secret. False if there was none."""
        txid = (txid or "").lower()
        key = str(int(vout))
        with self._lock:
            doc = self._read_doc_locked()
            for entry, entry_txid in self._entries_locked(doc):
                if entry_txid == txid and key in entry["secrets"]:
                    del entry["secrets"][key]
                    if not entry["secrets"]:
                        doc["entries"] = [e for e in doc["entries"] if e is not entry]
                    self._write_doc_locked(doc)
                    return True
        return False

    def remove_if_spent(self, txid: str, vout: int, preimage: bytes) -> bool:
        """
        The output (txid, vout) was spent with `preimage`: remove its saved secret, but ONLY if the
        saved text is exactly that preimage (ends stripped, UTF-8). A different text (a hand-edited
        file) is kept and a warning is logged. True if a secret was removed.
        """
        saved = self.secret_of(txid, vout)
        if saved is None:
            return False
        if saved.strip().encode("utf-8") != bytes(preimage):
            log.warning("%s: output %s:%d was spent with a secret that differs from the saved one; "
                        "the saved secret is kept", self.path.name, txid, int(vout))
            return False
        return self.remove_secret(txid, vout)

    def txids(self) -> Set[str]:
        """Lower-case txids that have at least one usable secret (the node-side watcher's index)."""
        found: Set[str] = set()
        for row in self.list_entries():
            found.add(row["txid"])
        return found

    def mtime(self) -> float:
        try:
            return self.path.stat().st_mtime
        except OSError:
            return 0.0

    def signature(self) -> Tuple[int, int]:
        """(mtime in ns, size) -- changes whenever the file is rewritten; (0, 0) when it does not exist."""
        try:
            st = self.path.stat()
            return st.st_mtime_ns, st.st_size
        except OSError:
            return 0, 0

    def take_notices(self) -> List[str]:
        """Messages for the user (e.g. a damaged file was set aside); each is returned once."""
        with self._lock:
            notices, self._state.notices = self._state.notices, []
            return notices


# ---------------------------------------------------------------------------
# creating the file
# ---------------------------------------------------------------------------

def ensure_tcs(path) -> TcsStore:
    """Create an empty .tcs at `path` if there is no file there yet (an existing file is never touched)."""
    store = TcsStore(path)
    with store._lock:
        if not store.path.exists():
            store._write_doc_locked(_empty_doc())
    return store


def tcs_path_of(wallet: Optional[dict]) -> Optional[Path]:
    """The .tcs path of an open wallet (the payload dict the GUI keeps), or None when no wallet is open."""
    if not wallet:
        return None
    if wallet.get("_tcs_path"):
        return Path(wallet["_tcs_path"])
    if wallet.get("_tcb_path"):                      # same name, same folder as its .tcb
        return Path(wallet["_tcb_path"]).with_suffix(".tcs")
    return None
