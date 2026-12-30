// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::types::Value;
use rusqlite::{params_from_iter, Connection};

use super::schemas::TCM_SCHEMA;

pub use super::db::DbError;

/// A sent message whose transaction is neither in a block nor in the mempool any more after this long is shown as failed.
pub const PENDING_TIMEOUT_SECONDS: i64 = 30 * 60;

pub type Row = BTreeMap<String, Value>;

static NULL: Value = Value::Null;

/// `row[key]`, `Null` when the column is not there.
#[must_use]
pub fn field<'a>(row: &'a Row, key: &str) -> &'a Value {
    row.get(key).unwrap_or(&NULL)
}

/// Runs a query and returns every row as a [`Row`].
///
/// # Errors
/// An SQLite error.
pub fn rows_of(conn: &Connection, sql: &str, params: &[Value]) -> Result<Vec<Row>, DbError> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| (*s).to_owned()).collect();
    let mut rows = stmt.query(params_from_iter(params.iter()))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let mut m = Row::new();
        for (i, n) in names.iter().enumerate() {
            m.insert(n.clone(), r.get::<_, Value>(i)?);
        }
        out.push(m);
    }
    Ok(out)
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

fn int_of(v: &Value) -> i64 {
    match v {
        Value::Integer(i) => *i,
        _ => 0,
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn opt_int(v: Option<i64>) -> Value {
    v.map_or(Value::Null, Value::Integer)
}

/// An open `.tcm`. SQLite runs in autocommit unless [`Tcm::begin`] was called; the `commit` flags become a transaction opened
/// lazily by the first uncommitted write and closed by [`Tcm::commit`].
pub struct Tcm {
    conn: Connection,
    in_tx: std::cell::Cell<bool>,
}

impl Tcm {
    fn connect(path: &Path) -> Result<Self, DbError> {
        let conn = Connection::open(path)?;
        let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.execute_batch(TCM_SCHEMA)?;
        let t = Self { conn, in_tx: std::cell::Cell::new(false) };
        t.migrate()?;
        Ok(t)
    }

    /// Brings a `.tcm` made by an older version up to date (columns are only ever added).
    fn migrate(&self) -> Result<(), DbError> {
        let cols = rows_of(&self.conn, "PRAGMA table_info(messages)", &[])?;
        if !cols.iter().any(|c| matches!(field(c, "name"), Value::Text(t) if t == "received_at")) {
            self.conn.execute_batch(
                "ALTER TABLE messages ADD COLUMN received_at INTEGER NOT NULL DEFAULT 0;\nUPDATE messages SET received_at = timestamp WHERE received_at = 0;",
            )?;
        }
        Ok(())
    }

    /// `create_tcm`: a brand-new file (fails if one already exists).
    ///
    /// # Errors
    /// `FileAlreadyExists` as an SQLite error, or an SQLite error.
    pub fn create(path: &Path) -> Result<Self, DbError> {
        if path.exists() {
            return Err(DbError::new("OperationalError", format!(".tcm file already exists: {}", path.display())));
        }
        Self::connect(path)
    }

    /// `open_tcm`: opens the file, creating it first if the wallet does not have one yet.
    ///
    /// # Errors
    /// An SQLite error.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        Self::connect(path)
    }

    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    fn write(&self, sql: &str, params: &[Value], commit: bool) -> Result<usize, DbError> {
        if !commit && !self.in_tx.get() {
            self.conn.execute_batch("BEGIN")?;
            self.in_tx.set(true);
        }
        let n = self.conn.execute(sql, params_from_iter(params.iter()))?;
        if commit {
            self.commit()?;
        }
        Ok(n)
    }

    /// # Errors
    /// An SQLite error.
    pub fn commit(&self) -> Result<(), DbError> {
        if self.in_tx.get() {
            self.conn.execute_batch("COMMIT")?;
            self.in_tx.set(false);
        }
        Ok(())
    }

    fn one(&self, sql: &str, params: &[Value]) -> Result<Option<Row>, DbError> {
        Ok(rows_of(&self.conn, sql, params)?.into_iter().next())
    }

    // ---- chats -----------------------------------------------------------------------------------------------------------

    /// # Errors
    /// An SQLite error.
    pub fn get_chat(&self, chat_id: i64) -> Result<Option<Row>, DbError> {
        self.one("SELECT * FROM chats WHERE id = ?", &[Value::Integer(chat_id)])
    }

    /// # Errors
    /// An SQLite error.
    pub fn find_chat(&self, account_address: &str, peer_address: &str) -> Result<Option<Row>, DbError> {
        self.one("SELECT * FROM chats WHERE account_address = ? AND peer_address = ?", &[text(account_address), text(peer_address)])
    }

    /// `(chat, created)`. The contact's name is its address. A known public key / type is kept.
    ///
    /// # Errors
    /// An SQLite error.
    pub fn get_or_create_chat(&self, account_address: &str, peer_address: &str, peer_type: &str, peer_pubkey: &str, commit: bool) -> Result<(Row, bool), DbError> {
        let t = Value::Integer(now());
        let Some(chat) = self.find_chat(account_address, peer_address)? else {
            self.write(
                "INSERT INTO chats (account_address, peer_address, peer_type, peer_pubkey, created_at, last_activity) VALUES (?, ?, ?, ?, ?, ?)",
                &[text(account_address), text(peer_address), text(peer_type), text(peer_pubkey), t.clone(), t],
                commit,
            )?;
            let id = self.conn.last_insert_rowid();
            return Ok((self.get_chat(id)?.ok_or_else(|| DbError::new("DatabaseError", "chat not found"))?, true));
        };
        let mut updates: Vec<&str> = Vec::new();
        let mut params: Vec<Value> = Vec::new();
        if !peer_type.is_empty() && matches!(field(&chat, "peer_type"), Value::Text(s) if s.is_empty()) {
            updates.push("peer_type = ?");
            params.push(text(peer_type));
        }
        if !peer_pubkey.is_empty() && matches!(field(&chat, "peer_pubkey"), Value::Text(s) if s.is_empty()) {
            updates.push("peer_pubkey = ?");
            params.push(text(peer_pubkey));
        }
        if updates.is_empty() {
            return Ok((chat, false));
        }
        let id = int_of(field(&chat, "id"));
        params.push(Value::Integer(id));
        self.write(&format!("UPDATE chats SET {} WHERE id = ?", updates.join(", ")), &params, commit)?;
        Ok((self.get_chat(id)?.ok_or_else(|| DbError::new("DatabaseError", "chat not found"))?, false))
    }

    /// # Errors
    /// An SQLite error.
    pub fn set_peer_pubkey(&self, chat_id: i64, pubkey_hex: &str) -> Result<(), DbError> {
        self.write("UPDATE chats SET peer_pubkey = ? WHERE id = ?", &[text(pubkey_hex), Value::Integer(chat_id)], true)?;
        Ok(())
    }

    /// The chats of one wallet address, most recent first, each with `last_direction`, `last_timestamp`, `last_text`, `last_encrypted`.
    ///
    /// # Errors
    /// An SQLite error.
    pub fn list_chats(&self, account_address: &str) -> Result<Vec<Row>, DbError> {
        let mut out = Vec::new();
        for mut chat in rows_of(&self.conn, "SELECT * FROM chats WHERE account_address = ? ORDER BY last_activity DESC, id DESC", &[text(account_address)])? {
            let id = int_of(field(&chat, "id"));
            let last = self.one("SELECT direction, timestamp, plaintext, decrypted FROM messages WHERE chat_id = ? ORDER BY timestamp DESC, id DESC LIMIT 1", &[Value::Integer(id)])?;
            let (dir, ts, txt, enc) = match &last {
                Some(l) => {
                    let decrypted = int_of(field(l, "decrypted")) != 0;
                    (
                        field(l, "direction").clone(),
                        field(l, "timestamp").clone(),
                        if decrypted { field(l, "plaintext").clone() } else { Value::Null },
                        Value::Integer(i64::from(!decrypted)),
                    )
                }
                None => (Value::Null, field(&chat, "last_activity").clone(), Value::Null, Value::Integer(0)),
            };
            chat.insert("last_direction".into(), dir);
            chat.insert("last_timestamp".into(), ts);
            chat.insert("last_text".into(), txt);
            chat.insert("last_encrypted".into(), enc);
            out.push(chat);
        }
        Ok(out)
    }

    /// # Errors
    /// An SQLite error.
    pub fn mark_chat_read(&self, chat_id: i64) -> Result<(), DbError> {
        self.write("UPDATE chats SET unread = 0 WHERE id = ? AND unread != 0", &[Value::Integer(chat_id)], true)?;
        Ok(())
    }

    /// `{account_address: unread}` for the accounts with something unread.
    ///
    /// # Errors
    /// An SQLite error.
    pub fn unread_by_account(&self) -> Result<BTreeMap<String, i64>, DbError> {
        let mut m = BTreeMap::new();
        for r in rows_of(&self.conn, "SELECT account_address AS a, SUM(unread) AS n FROM chats GROUP BY account_address", &[])? {
            let n = int_of(field(&r, "n"));
            if n != 0 {
                if let Value::Text(a) = field(&r, "a") {
                    m.insert(a.clone(), n);
                }
            }
        }
        Ok(m)
    }

    /// # Errors
    /// An SQLite error.
    pub fn unread_total(&self) -> Result<i64, DbError> {
        Ok(self.unread_by_account()?.values().sum())
    }

    /// Removes a chat and all its messages from this file (the blockchain is untouched).
    ///
    /// # Errors
    /// An SQLite error.
    pub fn delete_chat(&self, chat_id: i64) -> Result<(), DbError> {
        self.write("DELETE FROM messages WHERE chat_id = ?", &[Value::Integer(chat_id)], false)?;
        self.write("DELETE FROM chats WHERE id = ?", &[Value::Integer(chat_id)], true)?;
        Ok(())
    }

    // ---- messages --------------------------------------------------------------------------------------------------------

    /// Stores one message; returns its id, or `None` if this `(chat, txid, direction)` is already stored.
    ///
    /// # Errors
    /// An SQLite error.
    #[allow(clippy::too_many_arguments)]
    pub fn add_message(
        &self,
        chat_id: i64,
        direction: &str,
        txid: &str,
        sender_address: &str,
        recipient_address: &str,
        timestamp: i64,
        height: Option<i64>,
        payload_hex: &str,
        plaintext: Option<&str>,
        amount: Option<i64>,
        fee: Option<i64>,
        commit: bool,
        received_at: Option<i64>,
    ) -> Result<Option<i64>, DbError> {
        let status = if height.is_some() { "confirmed" } else { "pending" };
        let decrypted = i64::from(plaintext.is_some());
        let n = self.write(
            "INSERT OR IGNORE INTO messages (chat_id, direction, txid, sender_address, recipient_address, timestamp, received_at, height, status, payload_hex, plaintext, decrypted, amount, fee) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Value::Integer(chat_id),
                text(direction),
                text(txid),
                text(sender_address),
                text(recipient_address),
                Value::Integer(timestamp),
                Value::Integer(received_at.unwrap_or_else(now)),
                opt_int(height),
                text(status),
                text(payload_hex),
                plaintext.map_or(Value::Null, text),
                Value::Integer(decrypted),
                opt_int(amount),
                opt_int(fee),
            ],
            false,
        )?;
        if n == 0 {
            if commit {
                self.commit()?;
            }
            return Ok(None);
        }
        let id = self.conn.last_insert_rowid();
        self.write(
            "UPDATE chats SET last_activity = MAX(last_activity, ?), unread = unread + ? WHERE id = ?",
            &[Value::Integer(timestamp), Value::Integer(i64::from(direction == "received")), Value::Integer(chat_id)],
            false,
        )?;
        if commit {
            self.commit()?;
        }
        Ok(Some(id))
    }

    /// # Errors
    /// An SQLite error.
    pub fn get_message(&self, message_id: i64) -> Result<Option<Row>, DbError> {
        self.one("SELECT * FROM messages WHERE id = ?", &[Value::Integer(message_id)])
    }

    /// # Errors
    /// An SQLite error.
    pub fn list_messages(&self, chat_id: i64) -> Result<Vec<Row>, DbError> {
        rows_of(&self.conn, "SELECT * FROM messages WHERE chat_id = ? ORDER BY timestamp ASC, id ASC", &[Value::Integer(chat_id)])
    }

    /// Remembers a decrypted text for good.
    ///
    /// # Errors
    /// An SQLite error.
    pub fn set_decrypted(&self, message_id: i64, plaintext: &str) -> Result<(), DbError> {
        self.write("UPDATE messages SET plaintext = ?, decrypted = 1 WHERE id = ?", &[text(plaintext), Value::Integer(message_id)], true)?;
        Ok(())
    }

    /// # Errors
    /// An SQLite error.
    pub fn delete_message(&self, message_id: i64) -> Result<(), DbError> {
        self.write("DELETE FROM messages WHERE id = ?", &[Value::Integer(message_id)], true)?;
        Ok(())
    }

    /// # Errors
    /// An SQLite error.
    pub fn pending_messages(&self) -> Result<Vec<Row>, DbError> {
        rows_of(&self.conn, "SELECT * FROM messages WHERE status = 'pending' ORDER BY id", &[])
    }

    /// # Errors
    /// An SQLite error.
    pub fn set_confirmed(&self, message_id: i64, height: i64, timestamp: Option<i64>) -> Result<(), DbError> {
        match timestamp.filter(|t| *t != 0) {
            Some(ts) => {
                self.write("UPDATE messages SET status = 'confirmed', height = ?, timestamp = ? WHERE id = ?", &[Value::Integer(height), Value::Integer(ts), Value::Integer(message_id)], false)?;
                self.write(
                    "UPDATE chats SET last_activity = MAX(last_activity, ?) WHERE id = (SELECT chat_id FROM messages WHERE id = ?)",
                    &[Value::Integer(ts), Value::Integer(message_id)],
                    false,
                )?;
            }
            None => {
                self.write("UPDATE messages SET status = 'confirmed', height = ? WHERE id = ?", &[Value::Integer(height), Value::Integer(message_id)], false)?;
            }
        }
        self.commit()
    }

    /// # Errors
    /// An SQLite error.
    pub fn set_failed(&self, message_id: i64) -> Result<(), DbError> {
        self.write("UPDATE messages SET status = 'failed' WHERE id = ?", &[Value::Integer(message_id)], true)?;
        Ok(())
    }

    // ---- transactions the inbox scanner has already looked at ----------------------------------------------------------

    /// # Errors
    /// An SQLite error.
    pub fn is_seen(&self, txid: &str) -> Result<bool, DbError> {
        Ok(self.one("SELECT 1 AS x FROM seen_txids WHERE txid = ?", &[text(txid)])?.is_some())
    }

    /// # Errors
    /// An SQLite error.
    pub fn mark_seen(&self, txid: &str, commit: bool) -> Result<(), DbError> {
        self.write("INSERT OR IGNORE INTO seen_txids (txid, seen_at) VALUES (?, ?)", &[text(txid), Value::Integer(now())], commit)?;
        Ok(())
    }

    /// # Errors
    /// An SQLite error.
    pub fn seen_txids(&self) -> Result<std::collections::BTreeSet<String>, DbError> {
        Ok(rows_of(&self.conn, "SELECT txid FROM seen_txids", &[])?
            .iter()
            .filter_map(|r| match field(r, "txid") {
                Value::Text(t) => Some(t.clone()),
                _ => None,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(name: &str) -> Tcm {
        let d = std::env::temp_dir().join(format!("tencoin-tcm-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tcm::create(&d.join("w.tcm")).unwrap()
    }

    #[test]
    fn chat_and_messages() {
        let t = db("a");
        let (chat, created) = t.get_or_create_chat("A", "B", "", "", true).unwrap();
        assert!(created);
        let id = int_of(field(&chat, "id"));
        let (chat2, created2) = t.get_or_create_chat("A", "B", "p2wpkh", "02aa", true).unwrap();
        assert!(!created2);
        assert_eq!(field(&chat2, "peer_type"), &Value::Text("p2wpkh".into()));
        let m = t.add_message(id, "received", "tx1", "B", "A", 100, None, "54", None, Some(1), None, true, None).unwrap();
        assert!(m.is_some());
        assert!(t.add_message(id, "received", "tx1", "B", "A", 100, None, "54", None, Some(1), None, true, None).unwrap().is_none());
        assert_eq!(t.unread_total().unwrap(), 1);
        let l = t.list_chats("A").unwrap();
        assert_eq!(field(&l[0], "last_encrypted"), &Value::Integer(1));
        t.set_decrypted(m.unwrap(), "hi").unwrap();
        assert_eq!(field(&t.list_chats("A").unwrap()[0], "last_text"), &Value::Text("hi".into()));
        assert_eq!(t.pending_messages().unwrap().len(), 1);
        t.set_confirmed(m.unwrap(), 5, Some(200)).unwrap();
        assert!(t.pending_messages().unwrap().is_empty());
        t.mark_seen("tx1", true).unwrap();
        assert!(t.is_seen("tx1").unwrap() && !t.is_seen("tx2").unwrap());
        t.mark_chat_read(id).unwrap();
        assert_eq!(t.unread_total().unwrap(), 0);
        t.delete_chat(id).unwrap();
        assert!(t.get_chat(id).unwrap().is_none());
    }
}
