"""
.tcb -- wallet metadata file (Tencoin Wallet Bookkeeping).

Unlike the .tcw file (encrypted seed, needs a password), a .tcb file holds
ONLY public data: each account type's xpub, every derived address and its
script_pubkey/label, payment requests, the secrets the user entered for
hash-locked (C2) coins, and the last block height this wallet has scanned. It is deliberately NOT encrypted (plain SQLite, WAL
mode) so the node can keep syncing and generating new receiving addresses
for a wallet that is currently locked -- the password is only ever needed
at the moment a transaction must be signed.

File lives at  <data_dir>/wallets/<name>.tcb  (named after the wallet,
never a fixed "wallet.tcb", so multiple wallets don't collide).

chain: 0 = external (receiving), 1 = internal (change) -- standard BIP-44.
addr_type: 'p2pkh' | 'p2sh' | 'p2wpkh' (matches utils/hd.py's convention).
"""

import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional, Set

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS account_xpubs (
    addr_type TEXT PRIMARY KEY,
    xpub      TEXT NOT NULL,
    account   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS addresses (
    addr_type     TEXT NOT NULL,
    chain         INTEGER NOT NULL,
    idx           INTEGER NOT NULL,
    address       TEXT NOT NULL,
    script_pubkey TEXT NOT NULL,
    label         TEXT NOT NULL DEFAULT '',
    used          INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    PRIMARY KEY (addr_type, chain, idx)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_addresses_address ON addresses(address);

-- Secrets (preimages) of hash-locked (C2) UTXOs this wallet received, saved once the user has
-- entered them (File > UTXOs > Spend). With the secret on file the wallet spends the coin like
-- any other: it puts the preimage into the transaction by itself. A secret alone cannot move
-- coins (the spend still needs the key's signature), so it is fine to keep in this unencrypted file.
CREATE TABLE IF NOT EXISTS utxo_secrets (
    txid        TEXT NOT NULL,
    vout        INTEGER NOT NULL,
    secret_hash TEXT NOT NULL,
    preimage    BLOB NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (txid, vout)
);

CREATE TABLE IF NOT EXISTS requests (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    address    TEXT NOT NULL,
    label      TEXT NOT NULL DEFAULT '',
    amount     INTEGER,
    message    TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
"""


def create_tcb(path) -> sqlite3.Connection:
    """Create a brand-new .tcb file (fails if one already exists at path)."""
    path = Path(path)
    if path.exists():
        raise FileExistsError(f".tcb file already exists: {path}")
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def open_tcb(path) -> sqlite3.Connection:
    """Open an existing .tcb file."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f".tcb file not found: {path}")
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)  # no-op if already present; heals a missing table
    return conn


# ---------------------------------------------------------------------------
# Account xpubs
# ---------------------------------------------------------------------------

def store_account_xpub(conn: sqlite3.Connection, addr_type: str, xpub: str, account: int = 0) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO account_xpubs (addr_type, xpub, account) VALUES (?, ?, ?)",
        (addr_type, xpub, account),
    )
    conn.commit()


def get_account_xpub(conn: sqlite3.Connection, addr_type: str) -> Optional[str]:
    row = conn.execute("SELECT xpub FROM account_xpubs WHERE addr_type = ?", (addr_type,)).fetchone()
    return row[0] if row else None


def get_all_account_xpubs(conn: sqlite3.Connection) -> Dict[str, str]:
    return dict(conn.execute("SELECT addr_type, xpub FROM account_xpubs").fetchall())


def get_account_xpub_rows(conn: sqlite3.Connection) -> Dict[str, dict]:
    """{addr_type: {"xpub": ..., "account": n}} -- the stored account xpubs with their account number."""
    return {t: {"xpub": x, "account": int(a)} for t, x, a in
            conn.execute("SELECT addr_type, xpub, account FROM account_xpubs").fetchall()}


# ---------------------------------------------------------------------------
# Secrets of hash-locked UTXOs
# ---------------------------------------------------------------------------

def save_utxo_secret(conn: sqlite3.Connection, txid: str, vout: int, secret_hash_hex: str, preimage: bytes) -> None:
    """Remember the preimage of the hash-locked UTXO txid:vout (replaces an earlier one)."""
    conn.execute(
        "INSERT OR REPLACE INTO utxo_secrets (txid, vout, secret_hash, preimage, created_at) VALUES (?, ?, ?, ?, ?)",
        (txid, vout, secret_hash_hex, sqlite3.Binary(bytes(preimage)), int(time.time())),
    )
    conn.commit()


def get_utxo_secret(conn: sqlite3.Connection, txid: str, vout: int) -> Optional[bytes]:
    row = conn.execute("SELECT preimage FROM utxo_secrets WHERE txid = ? AND vout = ?", (txid, vout)).fetchone()
    return bytes(row[0]) if row else None


def get_utxo_secrets(conn: sqlite3.Connection) -> Dict[tuple, bytes]:
    """{(txid, vout): preimage} for every saved secret."""
    return {(t, v): bytes(p) for t, v, p in conn.execute("SELECT txid, vout, preimage FROM utxo_secrets")}


def delete_utxo_secret(conn: sqlite3.Connection, txid: str, vout: int) -> None:
    conn.execute("DELETE FROM utxo_secrets WHERE txid = ? AND vout = ?", (txid, vout))
    conn.commit()


# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------

def next_index(conn: sqlite3.Connection, addr_type: str, chain: int) -> int:
    """
    Next unused index for (addr_type, chain), starting at 0.

    Deliberately MAX(idx)+1 (or 0 if none exist yet) rather than incrementing
    a separate counter first -- a counter-then-derive approach is exactly
    the off-by-one bug that skips index 0 (flagged in the reference library).
    """
    row = conn.execute(
        "SELECT MAX(idx) FROM addresses WHERE addr_type = ? AND chain = ?",
        (addr_type, chain),
    ).fetchone()
    return 0 if row[0] is None else row[0] + 1


def add_address(conn: sqlite3.Connection, addr_type: str, chain: int, idx: int,
                 address: str, script_pubkey: str, label: str = "",
                 used: bool = False, commit: bool = True) -> None:
    """
    Store one derived address. `used=True` is for addresses found on-chain while restoring a
    wallet; `commit=False` lets a caller insert many rows and commit once.
    """
    conn.execute(
        "INSERT INTO addresses (addr_type, chain, idx, address, script_pubkey, label, used, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (addr_type, chain, idx, address, script_pubkey, label, 1 if used else 0, int(time.time())),
    )
    if commit:
        conn.commit()


def set_address_label(conn: sqlite3.Connection, address: str, label: str) -> bool:
    """
    Rename the label of one of this wallet's addresses (an empty label clears it).

    The label is also updated on every payment request made for that address, because the
    Receive tab's "Recent requests" list shows the request's own copy of the label.
    Returns False (and changes nothing) if the address does not belong to this wallet.
    """
    label = (label or "").strip()
    cur = conn.execute("UPDATE addresses SET label = ? WHERE address = ?", (label, address))
    if cur.rowcount == 0:
        conn.rollback()
        return False
    conn.execute("UPDATE requests SET label = ? WHERE address = ?", (label, address))
    conn.commit()
    return True


def mark_address_used(conn: sqlite3.Connection, address: str, commit: bool = True) -> None:
    conn.execute("UPDATE addresses SET used = 1 WHERE address = ?", (address,))
    if commit:
        conn.commit()


def remove_address(conn: sqlite3.Connection, address: str) -> None:
    """
    Delete a derived-but-never-used address row (e.g. a reserved change
    address whose send failed before broadcast), so its index becomes
    available again next time and no gap is created.
    """
    conn.execute("DELETE FROM addresses WHERE address = ? AND used = 0", (address,))
    conn.commit()


def get_address_row(conn: sqlite3.Connection, address: str) -> Optional[dict]:
    row = conn.execute(
        "SELECT addr_type, chain, idx, address, script_pubkey, label, used, created_at "
        "FROM addresses WHERE address = ?",
        (address,),
    ).fetchone()
    if not row:
        return None
    keys = ("addr_type", "chain", "idx", "address", "script_pubkey", "label", "used", "created_at")
    return dict(zip(keys, row))


def get_address_row_by_script(conn: sqlite3.Connection, script_pubkey_hex: str) -> Optional[dict]:
    """The address row whose scriptPubKey (hex) this is, or None."""
    row = conn.execute(
        "SELECT addr_type, chain, idx, address, script_pubkey, label, used, created_at "
        "FROM addresses WHERE script_pubkey = ?",
        (script_pubkey_hex,),
    ).fetchone()
    if not row:
        return None
    keys = ("addr_type", "chain", "idx", "address", "script_pubkey", "label", "used", "created_at")
    return dict(zip(keys, row))


def list_addresses(conn: sqlite3.Connection, addr_type: Optional[str] = None,
                    chain: Optional[int] = None) -> List[dict]:
    query = "SELECT addr_type, chain, idx, address, script_pubkey, label, used, created_at FROM addresses"
    conditions, params = [], []
    if addr_type is not None:
        conditions.append("addr_type = ?"); params.append(addr_type)
    if chain is not None:
        conditions.append("chain = ?"); params.append(chain)
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY addr_type, chain, idx"
    keys = ("addr_type", "chain", "idx", "address", "script_pubkey", "label", "used", "created_at")
    return [dict(zip(keys, row)) for row in conn.execute(query, params).fetchall()]


def get_all_script_pubkeys(conn: sqlite3.Connection) -> Set[str]:
    """Every script_pubkey (hex) this wallet has ever derived, for sync matching."""
    return {row[0] for row in conn.execute("SELECT script_pubkey FROM addresses").fetchall()}


# ---------------------------------------------------------------------------
# Payment requests (Receive tab history)
# ---------------------------------------------------------------------------

def add_request(conn: sqlite3.Connection, address: str, label: str = "",
                 amount: Optional[int] = None, message: str = "", commit: bool = True) -> int:
    cur = conn.execute(
        "INSERT INTO requests (address, label, amount, message, created_at) VALUES (?, ?, ?, ?, ?)",
        (address, label, amount, message, int(time.time())),
    )
    if commit:
        conn.commit()
    return cur.lastrowid


def list_requests(conn: sqlite3.Connection, limit: int = 100) -> List[dict]:
    rows = conn.execute(
        "SELECT id, address, label, amount, message, created_at FROM requests "
        "ORDER BY created_at DESC, id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    keys = ("id", "address", "label", "amount", "message", "created_at")
    return [dict(zip(keys, row)) for row in rows]


def _same_label(a: Optional[str], b: Optional[str]) -> bool:
    return (a or "").strip().casefold() == (b or "").strip().casefold()


def find_duplicate_request(conn: sqlite3.Connection, label: str, amount: Optional[int]) -> Optional[dict]:
    """
    Is there already a receiving address / payment request with this label AND this amount?

    Labels are compared ignoring case and surrounding spaces; no amount (None) and 0 mean the
    same thing ("any amount"). A payment request counts, and so does a labelled address that has
    no request yet (it stands for "no amount"). Returns {"address", "label", "amount"} of the
    existing one, or None. Used by the Receive tab so a second click on "Create new receiving
    address" with the same label and amount does not create a second identical entry.
    """
    wanted_amount = int(amount or 0)
    for row in conn.execute(
            "SELECT address, label, amount FROM requests ORDER BY id DESC").fetchall():
        if _same_label(row[1], label) and int(row[2] or 0) == wanted_amount:
            return {"address": row[0], "label": row[1], "amount": row[2]}
    if wanted_amount == 0:
        for row in conn.execute(
                "SELECT address, label FROM addresses WHERE label != '' ORDER BY idx DESC").fetchall():
            if _same_label(row[1], label):
                return {"address": row[0], "label": row[1], "amount": None}
    return None


def has_identical_request(conn: sqlite3.Connection, address: str, label: str,
                          amount: Optional[int], message: str) -> bool:
    """True if the very same payment request (address, label, amount, message) is already stored."""
    for row in conn.execute(
            "SELECT label, amount, message FROM requests WHERE address = ?", (address,)).fetchall():
        if (_same_label(row[0], label) and int(row[1] or 0) == int(amount or 0)
                and (row[2] or "").strip() == (message or "").strip()):
            return True
    return False


# ---------------------------------------------------------------------------
# Misc metadata (last scanned height, etc.)
# ---------------------------------------------------------------------------

def get_meta(conn: sqlite3.Connection, key: str, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value) -> None:
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, str(value)))
    conn.commit()
