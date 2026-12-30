// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

/// `tcm.SCHEMA`.
pub const TCM_SCHEMA: &str = r#"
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
"#;

/// `history.SCHEMA`.
pub const TCH_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS transactions (
    txid         TEXT PRIMARY KEY,
    kind         TEXT    NOT NULL,
    net          INTEGER NOT NULL,
    fee          INTEGER,
    height       INTEGER,
    block_hash   TEXT,
    block_time   INTEGER NOT NULL DEFAULT 0,
    first_seen   INTEGER NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'pending',
    from_addrs   TEXT    NOT NULL DEFAULT '[]',
    to_addrs     TEXT    NOT NULL DEFAULT '[]',
    wallet_addrs TEXT    NOT NULL DEFAULT '[]',
    is_tmsg      INTEGER NOT NULL DEFAULT 0,
    is_coinbase  INTEGER NOT NULL DEFAULT 0,
    comment      TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_transactions_height ON transactions(height);
CREATE INDEX IF NOT EXISTS idx_transactions_status ON transactions(status);

CREATE TABLE IF NOT EXISTS wallet_outputs (
    txid     TEXT    NOT NULL,
    n        INTEGER NOT NULL,
    script   TEXT    NOT NULL,
    value    INTEGER NOT NULL,
    address  TEXT    NOT NULL DEFAULT '',
    spent_by TEXT,
    PRIMARY KEY (txid, n)
);
CREATE INDEX IF NOT EXISTS idx_wallet_outputs_spent ON wallet_outputs(spent_by);

CREATE TABLE IF NOT EXISTS scan_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- scriptPubKeys (hex) the history already covers
CREATE TABLE IF NOT EXISTS scanned_scripts (
    script TEXT PRIMARY KEY
);

-- where a spend came from: 'local' = made by this program, 'other' = found on the chain and already handled
CREATE TABLE IF NOT EXISTS device_txids (
    txid   TEXT PRIMARY KEY,
    origin TEXT NOT NULL
);
"#;
