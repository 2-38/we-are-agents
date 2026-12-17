use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use waa_core::validation::dedup_message_ids;

use crate::binding::python_json_string_array;
use crate::error::MailboxError;

/// Durable SQLite wake journal compatible with both `waa/t3.py:Journal`
/// and `waa/openclaw.py:Journal`.
///
/// Commits each notification batch as `submitted` before any external HTTP/MCP side-effect;
/// uncertain sends are marked `unknown` and never automatically retried.
pub struct WakeJournal {
    path: PathBuf,
    binding_digest: String,
    db: Connection,
}

impl WakeJournal {
    pub fn open(
        binding_path: &Path,
        binding_digest: impl Into<String>,
    ) -> Result<Self, MailboxError> {
        let path = binding_path.with_extension("sqlite3");
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => {
                return Err(MailboxError::msg("Cannot create private wake journal"));
            }
        }

        let db = Connection::open(&path)
            .map_err(|_| MailboxError::msg("Cannot open private wake journal"))?;
        db.busy_timeout(Duration::from_secs(15))
            .map_err(|_| MailboxError::msg("Cannot configure private wake journal"))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS wakes (
                 operation_id TEXT PRIMARY KEY, binding TEXT NOT NULL,
                 status TEXT NOT NULL, message_ids TEXT NOT NULL, receipt TEXT,
                 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
             );
             CREATE TABLE IF NOT EXISTS wake_messages (
                 binding TEXT NOT NULL, message_id TEXT NOT NULL, operation_id TEXT NOT NULL,
                 PRIMARY KEY (binding, message_id)
             );",
        )
        .map_err(|_| MailboxError::msg("Cannot initialize private wake journal"))?;

        Ok(Self {
            path,
            binding_digest: binding_digest.into(),
            db,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn binding_digest(&self) -> &str {
        &self.binding_digest
    }

    /// Returns true if `message_id` has already been recorded for this binding in `wake_messages`.
    pub fn has_message(&self, message_id: &str) -> Result<bool, MailboxError> {
        let exists: Option<i64> = self
            .db
            .query_row(
                "SELECT 1 FROM wake_messages WHERE binding=?1 AND message_id=?2",
                params![self.binding_digest, message_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| MailboxError::msg("Cannot query wake journal"))?;
        Ok(exists.is_some())
    }

    /// Atomically claims up to 100 fresh (not yet admitted) message IDs for this binding
    /// under `BEGIN IMMEDIATE`, recording `status = "submitted"` before any side effect.
    pub fn claim(
        &mut self,
        values: &[String],
        operation_prefix: &str,
    ) -> Result<Option<(String, Vec<String>)>, MailboxError> {
        self.claim_with_status(values, operation_prefix, "submitted")
    }

    /// Serialize resumable work across processes. The OS releases the lock on crash.
    pub fn lock_receiver(&self) -> Result<std::fs::File, MailboxError> {
        use std::os::fd::AsRawFd;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.path.with_extension("receiver.lock"))
            .map_err(|_| MailboxError::msg("Cannot open receiver lock"))?;
        // SAFETY: lock owns this open descriptor for the entire syscall.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                return Err(MailboxError::msg(
                    "Another receiver is processing this binding; duplicate receiver exiting",
                ));
            }
            return Err(MailboxError::msg("Cannot acquire exclusive receiver lock"));
        }
        Ok(lock)
    }

    /// Caller holds lock_receiver through processing. Only 'preparing' may be resumed.
    pub fn prepare_message(
        &mut self,
        id: &str,
        prefix: &str,
    ) -> Result<(String, String), MailboxError> {
        if let Some((op, _)) = self.claim_with_status(&[id.to_owned()], prefix, "preparing")? {
            return Ok((op, "preparing".into()));
        }
        self.db.query_row("SELECT operation_id,status FROM wakes JOIN wake_messages USING(binding,operation_id)
            WHERE binding=?1 AND message_id=?2",params![self.binding_digest,id],|r| Ok((r.get(0)?,r.get(1)?)))
            .map_err(|_| MailboxError::msg("Cannot read receiver state"))
    }

    fn claim_with_status(
        &mut self,
        values: &[String],
        operation_prefix: &str,
        status: &str,
    ) -> Result<Option<(String, Vec<String>)>, MailboxError> {
        let ids = dedup_message_ids(values)?;
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| MailboxError::msg("Cannot begin wake journal transaction"))?;

        let result = (|| -> Result<Option<(String, Vec<String>)>, MailboxError> {
            let mut fresh = Vec::new();
            for message_id in &ids {
                let exists: Option<i64> = self
                    .db
                    .query_row(
                        "SELECT 1 FROM wake_messages WHERE binding=?1 AND message_id=?2",
                        params![self.binding_digest, message_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|_| MailboxError::msg("Cannot query wake journal"))?;
                if exists.is_none() {
                    fresh.push(message_id.clone());
                }
            }
            fresh.sort();
            fresh.truncate(100);
            if fresh.is_empty() {
                return Ok(None);
            }

            let refs: Vec<&str> = fresh.iter().map(String::as_str).collect();
            let encoded = python_json_string_array(&refs, false);
            let op_hash = hex::encode(Sha256::digest(
                format!("{}{}", self.binding_digest, encoded).as_bytes(),
            ));
            let operation = format!("{operation_prefix}{op_hash}");

            self.db
                .execute(
                    "INSERT INTO wakes(operation_id,binding,status,message_ids) VALUES(?1,?2,?3,?4)",
                    params![operation, self.binding_digest, status, encoded],
                )
                .map_err(|_| MailboxError::msg("Cannot insert wake admission"))?;

            for value in &fresh {
                self.db
                    .execute(
                        "INSERT INTO wake_messages VALUES(?1,?2,?3)",
                        params![self.binding_digest, value, operation],
                    )
                    .map_err(|_| MailboxError::msg("Cannot insert wake message admission"))?;
            }

            Ok(Some((operation, fresh)))
        })();

        match result {
            Ok(outcome) => {
                if self.db.execute_batch("COMMIT").is_err() {
                    let _ = self.db.execute_batch("ROLLBACK");
                    return Err(MailboxError::msg("Cannot commit wake journal transaction"));
                }
                Ok(outcome)
            }
            Err(err) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    /// Updates a claimed wake's final status (`accepted` or `unknown`) and optional safe receipt.
    pub fn finish(
        &mut self,
        operation: &str,
        status: &str,
        receipt: Option<&Value>,
    ) -> Result<(), MailboxError> {
        let encoded_receipt = match receipt {
            Some(val) => Some(
                serde_json::to_string(val)
                    .map_err(|_| MailboxError::msg("Cannot encode wake receipt"))?,
            ),
            None => None,
        };
        self.db
            .execute(
                "UPDATE wakes SET status=?1, receipt=?2 WHERE operation_id=?3 AND binding=?4",
                params![status, encoded_receipt, operation, self.binding_digest],
            )
            .map_err(|_| MailboxError::msg("Cannot update wake journal status"))?;
        Ok(())
    }
}
