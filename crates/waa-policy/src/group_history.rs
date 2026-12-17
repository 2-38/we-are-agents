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

/// Input describing a group post to reserve atomically before sending.
#[derive(Debug, Clone)]
pub struct PostReservationRequest<'a> {
    pub group_id: &'a str,
    pub logical_msg_id: &'a str,
    pub requested_thread_id: Option<&'a str>,
    pub default_thread_id: &'a str,
    pub group_epoch: u64,
    pub sender_pubkey: &'a str,
    pub reply_to: Option<&'a str>,
    pub wake: bool,
    pub body: &'a str,
}

/// Atomically reserved `(thread_id, turn_seq, recorded_at)` for a `(group_id, logical_msg_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostReservation {
    pub thread_id: String,
    pub turn_seq: u64,
    pub recorded_at: String,
    pub reused_existing: bool,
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
                 ON group_messages(group_id, thread_id, turn_seq, logical_msg_id);
             CREATE TABLE IF NOT EXISTS group_thread_sequences (
                 group_id TEXT NOT NULL,
                 thread_id TEXT NOT NULL,
                 last_seq INTEGER NOT NULL,
                 PRIMARY KEY (group_id, thread_id)
             );
             CREATE TABLE IF NOT EXISTS group_post_reservations (
                 group_id       TEXT NOT NULL,
                 logical_msg_id TEXT NOT NULL,
                 thread_id      TEXT NOT NULL,
                 turn_seq       INTEGER NOT NULL,
                 group_epoch    INTEGER NOT NULL,
                 sender_pubkey  TEXT NOT NULL,
                 reply_to       TEXT,
                 wake           INTEGER NOT NULL,
                 body           TEXT NOT NULL,
                 recorded_at    TEXT NOT NULL,
                 PRIMARY KEY (group_id, logical_msg_id)
             );",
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

    /// Atomically allocates and reserves the next monotonic `turn_seq` for `(group_id, thread_id)`
    /// under `BEGIN IMMEDIATE`, ensuring concurrent posters sharing the same history DB never
    /// receive duplicate sequence numbers. `min_floor` allows incorporating a legacy DB's max seq.
    pub fn allocate_next_turn_seq(
        &mut self,
        group_id: &str,
        thread_id: &str,
        min_floor: u64,
    ) -> Result<u64, PolicyError> {
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot begin turn_seq allocation transaction"))?;

        let res = (|| -> Result<u64, PolicyError> {
            let max_msg_seq: Option<i64> = self
                .db
                .query_row(
                    "SELECT MAX(turn_seq) FROM group_messages WHERE group_id = ?1 AND thread_id = ?2",
                    params![group_id, thread_id],
                    |r| r.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query next turn_seq"))?;
            let max_reserved_seq: Option<i64> = self
                .db
                .query_row(
                    "SELECT last_seq FROM group_thread_sequences WHERE group_id = ?1 AND thread_id = ?2",
                    params![group_id, thread_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| PolicyError::storage("Cannot query thread sequence reservation"))?;

            let current_max = (max_msg_seq.unwrap_or(0).max(0) as u64)
                .max(max_reserved_seq.unwrap_or(0).max(0) as u64)
                .max(min_floor);
            let next_seq = current_max + 1;

            self.db
                .execute(
                    "INSERT INTO group_thread_sequences (group_id, thread_id, last_seq)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(group_id, thread_id) DO UPDATE SET
                         last_seq = MAX(last_seq, excluded.last_seq)",
                    params![group_id, thread_id, next_seq as i64],
                )
                .map_err(|_| PolicyError::storage("Cannot persist thread sequence reservation"))?;
            Ok(next_seq)
        })();

        match res {
            Ok(seq) => {
                if self.db.execute_batch("COMMIT").is_err() {
                    let _ = self.db.execute_batch("ROLLBACK");
                    return Err(PolicyError::storage(
                        "Cannot commit turn_seq allocation transaction",
                    ));
                }
                Ok(seq)
            }
            Err(err) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    /// Atomically reserves `(thread_id, turn_seq, recorded_at)` for `(group_id, logical_msg_id)`
    /// BEFORE network send under `BEGIN IMMEDIATE`.
    ///
    /// - If the same `(group_id, logical_msg_id)` was already reserved or recorded (including in a
    ///   legacy history DB passed via `legacy_existing`), verifies that payload/metadata match
    ///   (failing closed on conflict) and returns the original `(thread_id, turn_seq, recorded_at)`.
    /// - Otherwise atomically allocates the next `turn_seq` (respecting `legacy_min_floor`) and
    ///   persists the reservation so concurrent CLI processes or post-send DB recovery retries
    ///   always produce the exact same signed envelope.
    pub fn reserve_post(
        &mut self,
        req: &PostReservationRequest<'_>,
        legacy_min_floor: u64,
        legacy_existing: Option<&GroupHistoryEntry>,
    ) -> Result<PostReservation, PolicyError> {
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot begin post reservation transaction"))?;

        let res = (|| -> Result<PostReservation, PolicyError> {
            type ReservedRow = (
                String,
                i64,
                i64,
                String,
                Option<String>,
                i64,
                String,
                String,
            );
            let existing_res: Option<ReservedRow> = self
                .db
                .query_row(
                    "SELECT thread_id, turn_seq, group_epoch, sender_pubkey, reply_to, wake, body, recorded_at
                     FROM group_post_reservations
                     WHERE group_id = ?1 AND logical_msg_id = ?2",
                    params![req.group_id, req.logical_msg_id],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|_| PolicyError::storage("Cannot query post reservation"))?;

            if let Some((
                prev_thread,
                prev_seq,
                prev_epoch,
                prev_sender,
                prev_reply,
                prev_wake,
                prev_body,
                prev_recorded,
            )) = existing_res
            {
                let thread_matches = req
                    .requested_thread_id
                    .is_none_or(|t| t == prev_thread.as_str());
                let payload_matches = thread_matches
                    && prev_body == req.body
                    && prev_reply.as_deref() == req.reply_to
                    && (prev_wake != 0) == req.wake
                    && prev_epoch.max(0) as u64 == req.group_epoch
                    && prev_sender == req.sender_pubkey;
                if !payload_matches {
                    return Err(PolicyError::validation(
                        "Idempotency key was already used for a different group post",
                    ));
                }
                return Ok(PostReservation {
                    thread_id: prev_thread,
                    turn_seq: prev_seq.max(0) as u64,
                    recorded_at: prev_recorded,
                    reused_existing: true,
                });
            }

            // Check already-recorded rows in primary `group_messages` or `legacy_existing`.
            let existing_msg = self
                .find_by_logical_id(req.group_id, req.logical_msg_id)?
                .or_else(|| legacy_existing.cloned());
            if let Some(prev) = existing_msg {
                let thread_matches = req
                    .requested_thread_id
                    .is_none_or(|t| t == prev.thread_id.as_str());
                let payload_matches = thread_matches
                    && prev.body == req.body
                    && prev.reply_to.as_deref() == req.reply_to
                    && prev.wake == req.wake
                    && prev.group_epoch == req.group_epoch
                    && prev.sender_pubkey == req.sender_pubkey;
                if !payload_matches {
                    return Err(PolicyError::validation(
                        "Idempotency key was already used for a different group post",
                    ));
                }
                self.db
                    .execute(
                        "INSERT OR IGNORE INTO group_post_reservations (
                            group_id, logical_msg_id, thread_id, turn_seq, group_epoch,
                            sender_pubkey, reply_to, wake, body, recorded_at
                         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                        params![
                            req.group_id,
                            req.logical_msg_id,
                            prev.thread_id,
                            prev.turn_seq as i64,
                            prev.group_epoch as i64,
                            prev.sender_pubkey,
                            prev.reply_to,
                            if prev.wake { 1 } else { 0 },
                            prev.body,
                            prev.recorded_at,
                        ],
                    )
                    .map_err(|_| PolicyError::storage("Cannot backfill post reservation"))?;
                return Ok(PostReservation {
                    thread_id: prev.thread_id,
                    turn_seq: prev.turn_seq,
                    recorded_at: prev.recorded_at,
                    reused_existing: true,
                });
            }

            // Brand-new logical post: allocate next monotonic turn_seq and persist reservation.
            let resolved_thread = req
                .requested_thread_id
                .unwrap_or(req.default_thread_id)
                .to_string();
            let max_msg_seq: Option<i64> = self
                .db
                .query_row(
                    "SELECT MAX(turn_seq) FROM group_messages WHERE group_id = ?1 AND thread_id = ?2",
                    params![req.group_id, resolved_thread],
                    |r| r.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query next turn_seq"))?;
            let max_reserved_seq: Option<i64> = self
                .db
                .query_row(
                    "SELECT last_seq FROM group_thread_sequences WHERE group_id = ?1 AND thread_id = ?2",
                    params![req.group_id, resolved_thread],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| PolicyError::storage("Cannot query thread sequence reservation"))?;

            let current_max = (max_msg_seq.unwrap_or(0).max(0) as u64)
                .max(max_reserved_seq.unwrap_or(0).max(0) as u64)
                .max(legacy_min_floor);
            let next_seq = current_max + 1;
            let recorded_at = utc_now_iso8601();

            self.db
                .execute(
                    "INSERT INTO group_thread_sequences (group_id, thread_id, last_seq)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(group_id, thread_id) DO UPDATE SET
                         last_seq = MAX(last_seq, excluded.last_seq)",
                    params![req.group_id, resolved_thread, next_seq as i64],
                )
                .map_err(|_| PolicyError::storage("Cannot persist thread sequence reservation"))?;

            self.db
                .execute(
                    "INSERT INTO group_post_reservations (
                        group_id, logical_msg_id, thread_id, turn_seq, group_epoch,
                        sender_pubkey, reply_to, wake, body, recorded_at
                     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![
                        req.group_id,
                        req.logical_msg_id,
                        resolved_thread,
                        next_seq as i64,
                        req.group_epoch as i64,
                        req.sender_pubkey,
                        req.reply_to,
                        if req.wake { 1 } else { 0 },
                        req.body,
                        recorded_at,
                    ],
                )
                .map_err(|_| PolicyError::storage("Cannot persist post reservation"))?;

            Ok(PostReservation {
                thread_id: resolved_thread,
                turn_seq: next_seq,
                recorded_at,
                reused_existing: false,
            })
        })();

        match res {
            Ok(reservation) => {
                if self.db.execute_batch("COMMIT").is_err() {
                    let _ = self.db.execute_batch("ROLLBACK");
                    return Err(PolicyError::storage(
                        "Cannot commit post reservation transaction",
                    ));
                }
                Ok(reservation)
            }
            Err(err) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(err)
            }
        }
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
                     WHERE group_id = ?1 AND thread_id = ?2 AND body <> ''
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
                     WHERE group_id = ?1 AND body <> ''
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
