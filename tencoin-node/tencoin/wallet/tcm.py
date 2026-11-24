"""
.tcm -- wallet message file (Tencoin Wallet Messages), the third file of a wallet:

    MyWallet.tcw   encrypted seed (needs the password)
    MyWallet.tcb   public bookkeeping: xpubs, addresses, labels, requests
    MyWallet.tcm   every TMSG message this wallet sent or received (this module)

Like the .tcb it is plain SQLite (WAL) and holds no key material: received messages are kept
exactly as they are on the chain (the encrypted TMSG payload) and only once the user chose to
decrypt one is its text stored next to it. Messages the wallet sent keep their text (a sender
cannot decrypt its own message later -- it was encrypted for the recipient's key).

Everything is organised per wallet address, like separate accounts in a chat app:

    chats      one conversation = (account_address, peer_address); chats of different
               addresses of the wallet never mix
    messages   every message of a chat: direction (sent / received), the txid, sender and
               recipient address, the transaction's time, when this wallet first saw / sent it,
               block height (NULL while unconfirmed), status, the payload, the decrypted text,
               amount and fee
    seen_txids every transaction the inbox scanner already looked at, so a deleted chat or
               message is never brought back by the next scan (deleting only ever removes it
               from this file -- never from the blockchain)
"""

import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS chats (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    account_address  TEXT    NOT NULL,
    peer_address     TEXT    NOT NULL,
    peer_type        TEXT    NOT NULL DEFAULT '',
    peer_pubkey      TEXT    NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL,
    last_activity    INTEGER NOT NULL,
    unread           INTEGER NOT NULL DEFAULT 0,
    UNIQUE (account_address, peer_address)
);

CREATE TABLE IF NOT EXISTS messages (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id           INTEGER NOT NULL,
    direction         TEXT    NOT NULL CHECK (direction IN ('sent', 'received')),
    txid              TEXT    NOT NULL,
    sender_address    TEXT    NOT NULL DEFAULT '',
    recipient_address TEXT    NOT NULL DEFAULT '',
    timestamp         INTEGER NOT NULL,
    received_at       INTEGER NOT NULL DEFAULT 0,
    height            INTEGER,
    status            TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'failed')),
    payload_hex       TEXT    NOT NULL,
    plaintext         TEXT,
    decrypted         INTEGER NOT NULL DEFAULT 0,
    amount            INTEGER,
    fee               INTEGER,
    UNIQUE (chat_id, txid, direction)
);
CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_messages_txid ON messages(txid);

CREATE TABLE IF NOT EXISTS seen_txids (
    txid    TEXT PRIMARY KEY,
    seen_at INTEGER NOT NULL
);
"""

# A sent message whose transaction is neither in a block nor in the mempool any more after
# this long is shown as failed.
PENDING_TIMEOUT_SECONDS = 30 * 60


def _connect(path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)       # no-op when present; heals a missing table
    _migrate(conn)
    conn.commit()
    return conn


def _migrate(conn) -> None:
    """Bring a .tcm made by an older version up to date (columns are only ever added)."""
    columns = {r[1] for r in conn.execute("PRAGMA table_info(messages)")}
    if "received_at" not in columns:
        conn.execute("ALTER TABLE messages ADD COLUMN received_at INTEGER NOT NULL DEFAULT 0")
        conn.execute("UPDATE messages SET received_at = timestamp WHERE received_at = 0")


def create_tcm(path) -> sqlite3.Connection:
    """Create a brand-new .tcm file (fails if one already exists at path)."""
    path = Path(path)
    if path.exists():
        raise FileExistsError(f".tcm file already exists: {path}")
    return _connect(path)


def open_tcm(path) -> sqlite3.Connection:
    """Open a .tcm file, creating it first if the wallet does not have one yet (older wallets)."""
    return _connect(Path(path))


def _d(row) -> Optional[Dict]:
    return dict(row) if row is not None else None


# ---------------------------------------------------------------------------
# chats
# ---------------------------------------------------------------------------

def get_chat(conn, chat_id: int) -> Optional[Dict]:
    return _d(conn.execute("SELECT * FROM chats WHERE id = ?", (chat_id,)).fetchone())


def find_chat(conn, account_address: str, peer_address: str) -> Optional[Dict]:
    return _d(conn.execute(
        "SELECT * FROM chats WHERE account_address = ? AND peer_address = ?",
        (account_address, peer_address)).fetchone())


def get_or_create_chat(conn, account_address: str, peer_address: str,
                       peer_type: str = "", peer_pubkey: str = "", commit: bool = True) -> tuple:
    """(chat, created). The contact's name is its address. A known public key / type is kept."""
    chat = find_chat(conn, account_address, peer_address)
    now = int(time.time())
    if chat is None:
        cur = conn.execute(
            "INSERT INTO chats (account_address, peer_address, peer_type, peer_pubkey, created_at, last_activity) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (account_address, peer_address, peer_type, peer_pubkey, now, now))
        if commit:
            conn.commit()
        return get_chat(conn, cur.lastrowid), True
    updates, params = [], []
    if peer_type and not chat["peer_type"]:
        updates.append("peer_type = ?"); params.append(peer_type)
    if peer_pubkey and not chat["peer_pubkey"]:
        updates.append("peer_pubkey = ?"); params.append(peer_pubkey)
    if updates:
        conn.execute(f"UPDATE chats SET {', '.join(updates)} WHERE id = ?", params + [chat["id"]])
        if commit:
            conn.commit()
        chat = get_chat(conn, chat["id"])
    return chat, False


def set_peer_pubkey(conn, chat_id: int, pubkey_hex: str) -> None:
    conn.execute("UPDATE chats SET peer_pubkey = ? WHERE id = ?", (pubkey_hex, chat_id))
    conn.commit()


def list_chats(conn, account_address: str) -> List[Dict]:
    """
    The chats of one wallet address, most recent first, each with a preview of its last message:
    last_text (the text if known, else None), last_direction, last_timestamp, last_encrypted.
    """
    out = []
    rows = conn.execute(
        "SELECT * FROM chats WHERE account_address = ? ORDER BY last_activity DESC, id DESC",
        (account_address,)).fetchall()
    for row in rows:
        chat = dict(row)
        last = conn.execute(
            "SELECT direction, timestamp, plaintext, decrypted FROM messages WHERE chat_id = ? "
            "ORDER BY timestamp DESC, id DESC LIMIT 1", (chat["id"],)).fetchone()
        chat["last_direction"] = last["direction"] if last else None
        chat["last_timestamp"] = last["timestamp"] if last else chat["last_activity"]
        chat["last_text"] = last["plaintext"] if last and last["decrypted"] else None
        chat["last_encrypted"] = bool(last) and not last["decrypted"]
        out.append(chat)
    return out


def mark_chat_read(conn, chat_id: int) -> None:
    conn.execute("UPDATE chats SET unread = 0 WHERE id = ? AND unread != 0", (chat_id,))
    conn.commit()


def unread_by_account(conn) -> Dict[str, int]:
    return {r[0]: r[1] for r in conn.execute(
        "SELECT account_address, SUM(unread) FROM chats GROUP BY account_address").fetchall() if r[1]}


def unread_total(conn) -> int:
    return sum(unread_by_account(conn).values())


def delete_chat(conn, chat_id: int) -> None:
    """Remove a chat and all its messages from this file (the blockchain is untouched)."""
    conn.execute("DELETE FROM messages WHERE chat_id = ?", (chat_id,))
    conn.execute("DELETE FROM chats WHERE id = ?", (chat_id,))
    conn.commit()


# ---------------------------------------------------------------------------
# messages
# ---------------------------------------------------------------------------

def add_message(conn, chat_id: int, direction: str, txid: str, sender_address: str,
                recipient_address: str, timestamp: int, height: Optional[int], payload_hex: str,
                plaintext: Optional[str] = None, amount: Optional[int] = None,
                fee: Optional[int] = None, commit: bool = True,
                received_at: Optional[int] = None) -> Optional[int]:
    """
    Store one message; returns its id, or None if this (chat, txid, direction) is already stored.
    A received message arrives encrypted and unread; a sent one carries its plaintext.
    """
    status = "confirmed" if height is not None else "pending"
    decrypted = 1 if plaintext is not None else 0
    cur = conn.execute(
        "INSERT OR IGNORE INTO messages (chat_id, direction, txid, sender_address, recipient_address, "
        "timestamp, received_at, height, status, payload_hex, plaintext, decrypted, amount, fee) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (chat_id, direction, txid, sender_address, recipient_address, int(timestamp),
         int(received_at if received_at is not None else time.time()), height, status,
         payload_hex, plaintext, decrypted, amount, fee))
    if cur.rowcount == 0:
        return None
    conn.execute(
        "UPDATE chats SET last_activity = MAX(last_activity, ?), unread = unread + ? WHERE id = ?",
        (int(timestamp), 1 if direction == "received" else 0, chat_id))
    if commit:
        conn.commit()
    return cur.lastrowid


def get_message(conn, message_id: int) -> Optional[Dict]:
    return _d(conn.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone())


def list_messages(conn, chat_id: int) -> List[Dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM messages WHERE chat_id = ? ORDER BY timestamp ASC, id ASC", (chat_id,)).fetchall()]


def set_decrypted(conn, message_id: int, plaintext: str) -> None:
    """Remember a decrypted text for good, so the message is shown decrypted from now on."""
    conn.execute("UPDATE messages SET plaintext = ?, decrypted = 1 WHERE id = ?", (plaintext, message_id))
    conn.commit()


def delete_message(conn, message_id: int) -> None:
    conn.execute("DELETE FROM messages WHERE id = ?", (message_id,))
    conn.commit()


def pending_messages(conn) -> List[Dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM messages WHERE status = 'pending' ORDER BY id").fetchall()]


def set_confirmed(conn, message_id: int, height: int, timestamp: Optional[int] = None) -> None:
    if timestamp:
        conn.execute("UPDATE messages SET status = 'confirmed', height = ?, timestamp = ? WHERE id = ?",
                     (height, int(timestamp), message_id))
        conn.execute("UPDATE chats SET last_activity = MAX(last_activity, ?) "
                     "WHERE id = (SELECT chat_id FROM messages WHERE id = ?)", (int(timestamp), message_id))
    else:
        conn.execute("UPDATE messages SET status = 'confirmed', height = ? WHERE id = ?", (height, message_id))
    conn.commit()


def set_failed(conn, message_id: int) -> None:
    conn.execute("UPDATE messages SET status = 'failed' WHERE id = ?", (message_id,))
    conn.commit()


# ---------------------------------------------------------------------------
# transactions the inbox scanner has already looked at
# ---------------------------------------------------------------------------

def is_seen(conn, txid: str) -> bool:
    return conn.execute("SELECT 1 FROM seen_txids WHERE txid = ?", (txid,)).fetchone() is not None


def mark_seen(conn, txid: str, commit: bool = True) -> None:
    conn.execute("INSERT OR IGNORE INTO seen_txids (txid, seen_at) VALUES (?, ?)", (txid, int(time.time())))
    if commit:
        conn.commit()


def seen_txids(conn) -> set:
    return {r[0] for r in conn.execute("SELECT txid FROM seen_txids").fetchall()}
