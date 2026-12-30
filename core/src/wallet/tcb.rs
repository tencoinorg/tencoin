// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};

pub use rusqlite::Error as TcbError;
pub use super::db::{Db, DbError};

const SCHEMA: &str = "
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
";

/// One row of `addresses`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRow {
    /// `p2pkh`, `p2sh` or `p2wpkh`.
    pub addr_type: String,
    /// 0 external, 1 internal (change), 2 imported.
    pub chain: i64,
    /// Index under the chain.
    pub idx: i64,
    /// The address text.
    pub address: String,
    /// The scriptPubKey in hex.
    pub script_pubkey: String,
    /// The label.
    pub label: String,
    /// Has appeared on-chain.
    pub used: bool,
    /// Creation time (Unix seconds).
    pub created_at: i64,
}

/// One row of `requests`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRow {
    /// Row id.
    pub id: i64,
    /// Address.
    pub address: String,
    /// Label.
    pub label: String,
    /// Requested amount in Teno, if any.
    pub amount: Option<i64>,
    /// Message.
    pub message: String,
    /// Creation time.
    pub created_at: i64,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn same_label(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

const ADDRESS_COLUMNS: &str = "addr_type, chain, idx, address, script_pubkey, label, used, created_at";

fn address_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AddressRow> {
    Ok(AddressRow {
        addr_type: r.get(0)?,
        chain: r.get(1)?,
        idx: r.get(2)?,
        address: r.get(3)?,
        script_pubkey: r.get(4)?,
        label: r.get(5)?,
        used: r.get::<_, i64>(6)? != 0,
        created_at: r.get(7)?,
    })
}

/// An open `.tcb` file.
#[derive(Debug)]
pub struct Tcb {
    conn: Connection,
}

impl Tcb {
    fn init(conn: Connection) -> Result<Self, TcbError> {
        let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    /// `create_tcb`: a brand-new file; fails if one exists.
    ///
    /// # Errors
    /// An existing file or a SQLite error.
    pub fn create(path: &Path) -> Result<Self, TcbError> {
        if path.exists() {
            return Err(TcbError::InvalidParameterName(format!(".tcb file already exists: {}", path.display())));
        }
        Self::init(Connection::open(path)?)
    }

    /// `open_tcb`: an existing file (a missing table is created again).
    ///
    /// # Errors
    /// A missing file or a SQLite error.
    pub fn open(path: &Path) -> Result<Self, TcbError> {
        if !path.exists() {
            return Err(TcbError::InvalidParameterName(format!(".tcb file not found: {}", path.display())));
        }
        Self::init(Connection::open(path)?)
    }

    /// `store_account_xpub`.
    ///
    /// # Errors
    /// SQLite.
    pub fn store_account_xpub(&self, addr_type: &str, xpub: &str, account: i64) -> Result<(), TcbError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO account_xpubs (addr_type, xpub, account) VALUES (?1, ?2, ?3)",
            params![addr_type, xpub, account],
        )?;
        Ok(())
    }

    /// `get_account_xpub`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_account_xpub(&self, addr_type: &str) -> Result<Option<String>, TcbError> {
        self.conn.query_row("SELECT xpub FROM account_xpubs WHERE addr_type = ?1", [addr_type], |r| r.get(0)).optional()
    }

    /// `get_all_account_xpubs`: `(addr_type, xpub)` pairs.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_all_account_xpubs(&self) -> Result<Vec<(String, String)>, TcbError> {
        let mut st = self.conn.prepare("SELECT addr_type, xpub FROM account_xpubs")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    /// `get_account_xpub_rows`: `(addr_type, xpub, account)`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_account_xpub_rows(&self) -> Result<Vec<(String, String, i64)>, TcbError> {
        let mut st = self.conn.prepare("SELECT addr_type, xpub, account FROM account_xpubs")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect()
    }

    /// `save_utxo_secret`.
    ///
    /// # Errors
    /// SQLite.
    pub fn save_utxo_secret(&self, txid: &str, vout: i64, secret_hash_hex: &str, preimage: &[u8]) -> Result<(), TcbError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO utxo_secrets (txid, vout, secret_hash, preimage, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![txid, vout, secret_hash_hex, preimage, now()],
        )?;
        Ok(())
    }

    /// `get_utxo_secret`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_utxo_secret(&self, txid: &str, vout: i64) -> Result<Option<Vec<u8>>, TcbError> {
        self.conn
            .query_row("SELECT preimage FROM utxo_secrets WHERE txid = ?1 AND vout = ?2", params![txid, vout], |r| r.get(0))
            .optional()
    }

    /// `get_utxo_secrets`: `((txid, vout), preimage)`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_utxo_secrets(&self) -> Result<Vec<((String, i64), Vec<u8>)>, TcbError> {
        let mut st = self.conn.prepare("SELECT txid, vout, preimage FROM utxo_secrets")?;
        let rows = st.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?;
        rows.collect()
    }

    /// `delete_utxo_secret`.
    ///
    /// # Errors
    /// SQLite.
    pub fn delete_utxo_secret(&self, txid: &str, vout: i64) -> Result<(), TcbError> {
        self.conn.execute("DELETE FROM utxo_secrets WHERE txid = ?1 AND vout = ?2", params![txid, vout])?;
        Ok(())
    }

    /// `next_index`: `MAX(idx) + 1`, or 0.
    ///
    /// # Errors
    /// SQLite.
    pub fn next_index(&self, addr_type: &str, chain: i64) -> Result<i64, TcbError> {
        let max: Option<i64> =
            self.conn.query_row("SELECT MAX(idx) FROM addresses WHERE addr_type = ?1 AND chain = ?2", params![addr_type, chain], |r| r.get(0))?;
        Ok(max.map_or(0, |m| m + 1))
    }

    /// `add_address`.
    ///
    /// # Errors
    /// SQLite (a duplicate address or index).
    pub fn add_address(&self, addr_type: &str, chain: i64, idx: i64, address: &str, script_pubkey: &str, label: &str, used: bool) -> Result<(), TcbError> {
        self.conn.execute(
            "INSERT INTO addresses (addr_type, chain, idx, address, script_pubkey, label, used, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![addr_type, chain, idx, address, script_pubkey, label, i64::from(used), now()],
        )?;
        Ok(())
    }

    /// `set_address_label`: false when the address is not the wallet's.
    ///
    /// # Errors
    /// SQLite.
    pub fn set_address_label(&mut self, address: &str, label: &str) -> Result<bool, TcbError> {
        let label = label.trim();
        let tx = self.conn.transaction()?;
        let changed = tx.execute("UPDATE addresses SET label = ?1 WHERE address = ?2", params![label, address])?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute("UPDATE requests SET label = ?1 WHERE address = ?2", params![label, address])?;
        tx.commit()?;
        Ok(true)
    }

    /// `mark_address_used`.
    ///
    /// # Errors
    /// SQLite.
    pub fn mark_address_used(&self, address: &str) -> Result<(), TcbError> {
        self.conn.execute("UPDATE addresses SET used = 1 WHERE address = ?1", [address])?;
        Ok(())
    }

    /// `remove_address`: only an address never used.
    ///
    /// # Errors
    /// SQLite.
    pub fn remove_address(&self, address: &str) -> Result<(), TcbError> {
        self.conn.execute("DELETE FROM addresses WHERE address = ?1 AND used = 0", [address])?;
        Ok(())
    }

    /// `get_address_row`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_address_row(&self, address: &str) -> Result<Option<AddressRow>, TcbError> {
        self.conn.query_row(&format!("SELECT {ADDRESS_COLUMNS} FROM addresses WHERE address = ?1"), [address], address_row).optional()
    }

    /// `get_address_row_by_script`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_address_row_by_script(&self, script_pubkey_hex: &str) -> Result<Option<AddressRow>, TcbError> {
        self.conn
            .query_row(&format!("SELECT {ADDRESS_COLUMNS} FROM addresses WHERE script_pubkey = ?1"), [script_pubkey_hex], address_row)
            .optional()
    }

    /// `list_addresses`, ordered by type, chain, index.
    ///
    /// # Errors
    /// SQLite.
    pub fn list_addresses(&self, addr_type: Option<&str>, chain: Option<i64>) -> Result<Vec<AddressRow>, TcbError> {
        let mut q = format!("SELECT {ADDRESS_COLUMNS} FROM addresses WHERE (?1 IS NULL OR addr_type = ?1) AND (?2 IS NULL OR chain = ?2)");
        q.push_str(" ORDER BY addr_type, chain, idx");
        let mut st = self.conn.prepare(&q)?;
        let rows = st.query_map(params![addr_type, chain], address_row)?;
        rows.collect()
    }

    /// `get_all_script_pubkeys`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_all_script_pubkeys(&self) -> Result<Vec<String>, TcbError> {
        let mut st = self.conn.prepare("SELECT DISTINCT script_pubkey FROM addresses")?;
        let rows = st.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    /// `add_request`: the new row id.
    ///
    /// # Errors
    /// SQLite.
    pub fn add_request(&self, address: &str, label: &str, amount: Option<i64>, message: &str) -> Result<i64, TcbError> {
        self.conn.execute(
            "INSERT INTO requests (address, label, amount, message, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![address, label, amount, message, now()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// `list_requests`: newest first.
    ///
    /// # Errors
    /// SQLite.
    pub fn list_requests(&self, limit: i64) -> Result<Vec<RequestRow>, TcbError> {
        let mut st = self
            .conn
            .prepare("SELECT id, address, label, amount, message, created_at FROM requests ORDER BY created_at DESC, id DESC LIMIT ?1")?;
        let rows = st.query_map([limit], |r| {
            Ok(RequestRow { id: r.get(0)?, address: r.get(1)?, label: r.get(2)?, amount: r.get(3)?, message: r.get(4)?, created_at: r.get(5)? })
        })?;
        rows.collect()
    }

    /// `find_duplicate_request`: `(address, label, amount)` of an existing request or labelled address.
    ///
    /// # Errors
    /// SQLite.
    pub fn find_duplicate_request(&self, label: &str, amount: Option<i64>) -> Result<Option<(String, String, Option<i64>)>, TcbError> {
        let wanted = amount.unwrap_or(0);
        let mut st = self.conn.prepare("SELECT address, label, amount FROM requests ORDER BY id DESC")?;
        let rows: Vec<(String, String, Option<i64>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
        for (a, l, m) in rows {
            if same_label(&l, label) && m.unwrap_or(0) == wanted {
                return Ok(Some((a, l, m)));
            }
        }
        if wanted == 0 {
            let mut st = self.conn.prepare("SELECT address, label FROM addresses WHERE label != '' ORDER BY idx DESC")?;
            let rows: Vec<(String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
            for (a, l) in rows {
                if same_label(&l, label) {
                    return Ok(Some((a, l, None)));
                }
            }
        }
        Ok(None)
    }

    /// `has_identical_request`.
    ///
    /// # Errors
    /// SQLite.
    pub fn has_identical_request(&self, address: &str, label: &str, amount: Option<i64>, message: &str) -> Result<bool, TcbError> {
        let mut st = self.conn.prepare("SELECT label, amount, message FROM requests WHERE address = ?1")?;
        let rows: Vec<(String, Option<i64>, String)> = st.query_map([address], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
        Ok(rows.iter().any(|(l, a, m)| same_label(l, label) && a.unwrap_or(0) == amount.unwrap_or(0) && m.trim() == message.trim()))
    }

    /// `get_meta`.
    ///
    /// # Errors
    /// SQLite.
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, TcbError> {
        self.conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()
    }

    /// `set_meta`.
    ///
    /// # Errors
    /// SQLite.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), TcbError> {
        self.conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", params![key, value])?;
        Ok(())
    }
}

impl Tcb {
    /// `DELETE FROM requests WHERE address = ?` (used to undo an import).
    ///
    /// # Errors
    /// A database error.
    pub fn delete_requests_for_address(&self, address: &str) -> Result<(), TcbError> {
        self.conn.execute("DELETE FROM requests WHERE address = ?", [address])?;
        Ok(())
    }
}

/// `open_tcb(path)`.
///
/// # Errors
/// A missing file or a SQLite error, as a [`DbError`].
pub fn open_tcb(path: &Path) -> Result<Tcb, DbError> {
    Ok(Tcb::open(path)?)
}

impl AddressRow {
    /// The row as the signer wants it (script as bytes); `None` when the stored script is not hexadecimal.
    #[must_use]
    pub fn to_addr_row(&self) -> Option<super::hd_wallet::AddrRow> {
        Some(super::hd_wallet::AddrRow {
            addr_type: self.addr_type.clone(),
            chain: self.chain,
            idx: self.idx,
            address: self.address.clone(),
            script_pubkey: super::payload::from_hex(&self.script_pubkey).ok()?,
            label: self.label.clone(),
            used: self.used,
        })
    }
}

impl Tcb {
    pub fn close(self) {
        let _ = self.conn.close();
    }

    /// `BEGIN`: the statements that follow are one transaction until [`Tcb::commit`] or [`Tcb::rollback`].
    ///
    /// # Errors
    /// SQLite.
    pub fn begin(&self) -> Result<(), TcbError> {
        self.conn.execute_batch("BEGIN")
    }

    /// `COMMIT`.
    ///
    /// # Errors
    /// SQLite.
    pub fn commit(&self) -> Result<(), TcbError> {
        self.conn.execute_batch("COMMIT")
    }

    /// `ROLLBACK` (an error when no transaction is open is ignored by the callers).
    ///
    /// # Errors
    /// SQLite.
    pub fn rollback(&self) -> Result<(), TcbError> {
        self.conn.execute_batch("ROLLBACK")
    }

    /// The underlying connection (read-only helpers of the restore code).
    #[must_use]
    pub fn connection(&self) -> &rusqlite::Connection {
        &self.conn
    }
}
