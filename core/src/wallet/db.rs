// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026-2027 A.Sh

use std::cell::Cell;
use std::path::Path;

use rusqlite::Connection;

/// A database failure: the class of the `sqlite3` exception and its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbError {
    pub class: String,
    pub message: String,
}

impl DbError {
    #[must_use]
    pub fn new(class: &str, message: impl Into<String>) -> Self {
        Self { class: class.to_owned(), message: message.into() }
    }
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        let class = match &e {
            rusqlite::Error::SqliteFailure(f, _) => match f.code {
                rusqlite::ErrorCode::ConstraintViolation => "IntegrityError",
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked | rusqlite::ErrorCode::CannotOpen => "OperationalError",
                rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt => "DatabaseError",
                _ => "OperationalError",
            },
            rusqlite::Error::InvalidParameterName(_) | rusqlite::Error::InvalidColumnName(_) | rusqlite::Error::InvalidColumnIndex(_) => "ProgrammingError",
            _ => "DatabaseError",
        };
        Self { class: class.to_owned(), message: e.to_string() }
    }
}

pub struct Db {
    pub conn: Connection,
    in_tx: Cell<bool>,
}

impl Db {
    /// Opens (creating if needed) a database file in WAL mode.
    ///
    /// # Errors
    /// [`DbError`].
    pub fn connect_wal(path: &Path) -> Result<Self, DbError> {
        let conn = Connection::open(path)?;
        let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        Ok(Self { conn, in_tx: Cell::new(false) })
    }

    /// # Errors
    /// [`DbError`].
    pub fn executescript(&self, sql: &str) -> Result<(), DbError> {
        self.commit()?;
        self.conn.execute_batch(sql)?;
        Ok(())
    }

    /// Opens the implicit transaction of the next write when none is open.
    ///
    /// # Errors
    /// [`DbError`].
    pub fn begin_if_needed(&self) -> Result<(), DbError> {
        if !self.in_tx.get() {
            self.conn.execute_batch("BEGIN")?;
            self.in_tx.set(true);
        }
        Ok(())
    }

    /// # Errors
    /// [`DbError`].
    pub fn commit(&self) -> Result<(), DbError> {
        if self.in_tx.get() {
            self.conn.execute_batch("COMMIT")?;
            self.in_tx.set(false);
        }
        Ok(())
    }

    /// # Errors
    /// [`DbError`].
    pub fn rollback(&self) -> Result<(), DbError> {
        if self.in_tx.get() {
            self.conn.execute_batch("ROLLBACK")?;
            self.in_tx.set(false);
        }
        Ok(())
    }

    pub fn close(self) {
        let _ = self.rollback();
        let _ = self.conn.close();
    }
}
