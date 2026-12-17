use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::audit::utc_now_iso8601;
use crate::error::PolicyError;

/// One verified group message stored locally for thread context & `waa group show`.
/// Never stores quarantined or unverified messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupHistoryEntry {
    pub group_id: String,
    pub thread_id: String,
    pub turn_seq: u64,
    pub logical_msg_id: String,
    pub group_epoch: u64,
    pub sender_pubkey: String,
    pub sender_address: String,
    pub sender_role: String,
    pub sender_label: String,
    pub kind: String,
    pub reply_to: Option<String>,
    pub wake: bool,
    pub body: String,
    pub recorded_at: String,
}

/// Persistent SQLite store (`group-history.sqlite3`, mode `0600`) for verified group thread messages.
pub struct GroupHistoryStore {
    path: PathBuf,
    db: Connection,
}

impl GroupHistoryStore {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|_| PolicyError::storage("Cannot create group history directory"))?;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(PolicyError::storage("Cannot create group history database")),
        }

        let db = Connection::open(path)
            .map_err(|_| PolicyError::storage("Cannot open group history database"))?;
        db.busy_timeout(Duration::from_secs(15))
            .map_err(|_| PolicyError::storage("Cannot configure group history database"))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS group_messages (
                 group_id       TEXT NOT NULL,
                 thread_id      TEXT NOT NULL,
                 turn_seq       INTEGER NOT NULL,
                 logical_msg_id TEXT NOT NULL,
                 group_epoch    INTEGER NOT NULL,
                 sender_pubkey  TEXT NOT NULL,
                 sender_address TEXT NOT NULL,
                 sender_role    TEXT NOT NULL,
                 sender_label   TEXT NOT NULL,
                 kind           TEXT NOT NULL,
                 reply_to       TEXT,
                 wake           INTEGER NOT NULL DEFAULT 1,
                 body           TEXT NOT NULL,
                 recorded_at    TEXT NOT NULL,
                 PRIMARY KEY (group_id, logical_msg_id)
             );
             CREATE INDEX IF NOT EXISTS idx_group_messages_order
                 ON group_messages(group_id, thread_id, turn_seq, logical_msg_id);",
        )
        .map_err(|_| PolicyError::storage("Cannot initialize group history schema"))?;

        Ok(Self {
            path: path.to_path_buf(),
            db,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&mut self, entry: &GroupHistoryEntry) -> Result<(), PolicyError> {
        let recorded_at = if entry.recorded_at.is_empty() {
            utc_now_iso8601()
        } else {
            entry.recorded_at.clone()
        };
        self.db
            .execute(
                "INSERT OR IGNORE INTO group_messages (
                    group_id, thread_id, turn_seq, logical_msg_id, group_epoch,
                    sender_pubkey, sender_address, sender_role, sender_label,
                    kind, reply_to, wake, body, recorded_at
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    entry.group_id,
                    entry.thread_id,
                    entry.turn_seq as i64,
                    entry.logical_msg_id,
                    entry.group_epoch as i64,
                    entry.sender_pubkey,
                    entry.sender_address,
                    entry.sender_role,
                    entry.sender_label,
                    entry.kind,
                    entry.reply_to,
                    if entry.wake { 1 } else { 0 },
                    entry.body,
                    recorded_at,
                ],
            )
            .map_err(|_| PolicyError::storage("Cannot record group history message"))?;
        Ok(())
    }

    /// Returns an existing verified history entry by `(group_id, logical_msg_id)`, if present.
    pub fn find_by_logical_id(
        &self,
        group_id: &str,
        logical_msg_id: &str,
    ) -> Result<Option<GroupHistoryEntry>, PolicyError> {
        self.db
            .query_row(
                "SELECT group_id, thread_id, turn_seq, logical_msg_id, group_epoch,
                        sender_pubkey, sender_address, sender_role, sender_label,
                        kind, reply_to, wake, body, recorded_at
                 FROM group_messages
                 WHERE group_id = ?1 AND logical_msg_id = ?2",
                params![group_id, logical_msg_id],
                row_to_entry,
            )
            .optional()
            .map_err(|_| PolicyError::storage("Cannot look up group history message"))
    }

    /// Returns the next deterministic `turn_seq` (`max(turn_seq) + 1`) for a `(group_id, thread_id)`.
    pub fn next_turn_seq(&self, group_id: &str, thread_id: &str) -> Result<u64, PolicyError> {
        let max_seq: Option<i64> = self
            .db
            .query_row(
                "SELECT MAX(turn_seq) FROM group_messages WHERE group_id = ?1 AND thread_id = ?2",
                params![group_id, thread_id],
                |r| r.get(0),
            )
            .map_err(|_| PolicyError::storage("Cannot query next turn_seq"))?;
        Ok(max_seq.unwrap_or(0).max(0) as u64 + 1)
    }

    /// Lists recent verified messages for a group (optionally filtered to one thread),
    /// pushing `LIMIT` into SQL and returning chronological `(turn_seq, logical_msg_id)` order.
    pub fn list_messages(
        &self,
        group_id: &str,
        thread_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<GroupHistoryEntry>, PolicyError> {
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut entries = if let Some(tid) = thread_id {
            let mut stmt = self
                .db
                .prepare(
                    "SELECT group_id, thread_id, turn_seq, logical_msg_id, group_epoch,
                            sender_pubkey, sender_address, sender_role, sender_label,
                            kind, reply_to, wake, body, recorded_at
                     FROM group_messages
                     WHERE group_id = ?1 AND thread_id = ?2
                     ORDER BY turn_seq DESC, logical_msg_id DESC
                     LIMIT ?3",
                )
                .map_err(|_| PolicyError::storage("Cannot prepare group thread history query"))?;
            let rows = stmt
                .query_map(params![group_id, tid, sql_limit], row_to_entry)
                .map_err(|_| PolicyError::storage("Cannot query group thread history"))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|_| PolicyError::storage("Cannot decode group history row"))?);
            }
            out
        } else {
            let mut stmt = self
                .db
                .prepare(
                    "SELECT group_id, thread_id, turn_seq, logical_msg_id, group_epoch,
                            sender_pubkey, sender_address, sender_role, sender_label,
                            kind, reply_to, wake, body, recorded_at
                     FROM group_messages
                     WHERE group_id = ?1
                     ORDER BY recorded_at DESC, turn_seq DESC, logical_msg_id DESC
                     LIMIT ?2",
                )
                .map_err(|_| PolicyError::storage("Cannot prepare group history query"))?;
            let rows = stmt
                .query_map(params![group_id, sql_limit], row_to_entry)
                .map_err(|_| PolicyError::storage("Cannot query group history"))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|_| PolicyError::storage("Cannot decode group history row"))?);
            }
            out
        };

        entries.reverse();
        Ok(entries)
    }
}

fn row_to_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<GroupHistoryEntry> {
    Ok(GroupHistoryEntry {
        group_id: r.get(0)?,
        thread_id: r.get(1)?,
        turn_seq: r.get::<_, i64>(2)?.max(0) as u64,
        logical_msg_id: r.get(3)?,
        group_epoch: r.get::<_, i64>(4)?.max(0) as u64,
        sender_pubkey: r.get(5)?,
        sender_address: r.get(6)?,
        sender_role: r.get(7)?,
        sender_label: r.get(8)?,
        kind: r.get(9)?,
        reply_to: r.get(10)?,
        wake: r.get::<_, i64>(11)? != 0,
        body: r.get(12)?,
        recorded_at: r.get(13)?,
    })
}
