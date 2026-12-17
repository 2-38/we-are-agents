use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit::utc_now_iso8601;
use crate::error::PolicyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    PendingApproval,
    Sending,
    ApprovedSent,
    Rejected,
    Expired,
    Superseded,
}

impl OutboxStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Sending => "sending",
            Self::ApprovedSent => "approved_sent",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Superseded => "superseded",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw {
            "pending_approval" => Self::PendingApproval,
            "sending" => Self::Sending,
            "approved_sent" => Self::ApprovedSent,
            "rejected" => Self::Rejected,
            "superseded" => Self::Superseded,
            _ => Self::Expired,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub approval_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub status: OutboxStatus,
    pub peer_pubkey: String,
    pub peer_label: String,
    pub tier: String,
    pub recipient: String,
    pub reply_to: Option<String>,
    pub wake: bool,
    pub idempotency_key: String,
    pub safe_summary: String,
    pub draft_body: Option<String>,
    pub judge_verdict: String,
    pub judge_confidence: String,
    pub judge_reason_ja: String,
    pub violated_rules: Vec<String>,
    pub rejection_reason: Option<String>,
    pub sent_message_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
}

pub struct NewOutboxDraft {
    pub peer_pubkey: String,
    pub peer_label: String,
    pub tier: String,
    pub recipient: String,
    pub reply_to: Option<String>,
    pub wake: bool,
    pub idempotency_key: String,
    pub safe_summary: String,
    pub draft_body: Option<String>,
    pub judge_verdict: String,
    pub judge_confidence: String,
    pub judge_reason_ja: String,
    pub violated_rules: Vec<String>,
}

/// Two-Stage Outbox SQLite store (`outbox.sqlite3`, mode `0600`).
///
/// Prevents bot self-approval: MCP/daemon can create `pending_approval` drafts,
/// while only explicit owner TTY approval transitions `pending_approval` -> `approved_sent`.
pub struct OutboxStore {
    path: PathBuf,
    db: Connection,
}

impl OutboxStore {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|_| PolicyError::storage("Cannot create outbox directory"))?;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(PolicyError::storage("Cannot create outbox database")),
        }

        let db = Connection::open(path)
            .map_err(|_| PolicyError::storage("Cannot open outbox database"))?;
        db.busy_timeout(Duration::from_secs(15))
            .map_err(|_| PolicyError::storage("Cannot configure outbox database"))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS outbox (
                 approval_id TEXT PRIMARY KEY,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 status TEXT NOT NULL,
                 peer_pubkey TEXT NOT NULL,
                 peer_label TEXT NOT NULL,
                 tier TEXT NOT NULL,
                 recipient TEXT NOT NULL,
                 reply_to TEXT,
                 wake INTEGER NOT NULL DEFAULT 1,
                 idempotency_key TEXT NOT NULL,
                 safe_summary TEXT NOT NULL,
                 draft_body TEXT,
                 judge_verdict TEXT NOT NULL,
                 judge_confidence TEXT NOT NULL,
                 judge_reason_ja TEXT NOT NULL,
                 violated_rules TEXT NOT NULL,
                 rejection_reason TEXT,
                 sent_message_ids TEXT,
                 group_id TEXT,
                 thread_id TEXT
             );",
        )
        .map_err(|_| PolicyError::storage("Cannot initialize outbox schema"))?;

        // Non-destructive v0.3.0 -> v0.4.0 migration serialized inside BEGIN IMMEDIATE so
        // concurrent daemon/CLI opens never race with `duplicate column name`.
        db.execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot start outbox schema migration"))?;
        let mig_res = (|| -> Result<(), PolicyError> {
            ensure_column(&db, "outbox", "group_id", "TEXT")?;
            ensure_column(&db, "outbox", "thread_id", "TEXT")?;
            Ok(())
        })();
        match mig_res {
            Ok(()) => {
                if db.execute_batch("COMMIT").is_err() {
                    let _ = db.execute_batch("ROLLBACK");
                    return Err(PolicyError::storage(
                        "Cannot commit outbox schema migration",
                    ));
                }
            }
            Err(err) => {
                let _ = db.execute_batch("ROLLBACK");
                return Err(err);
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            db,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn create_pending(&mut self, draft: NewOutboxDraft) -> Result<OutboxRecord, PolicyError> {
        self.create_pending_scoped(draft, None, None)
    }

    pub fn create_pending_scoped(
        &mut self,
        draft: NewOutboxDraft,
        group_id: Option<&str>,
        thread_id: Option<&str>,
    ) -> Result<OutboxRecord, PolicyError> {
        let raw_uuid = Uuid::new_v4().simple().to_string();
        let approval_id = format!("apr_{}", &raw_uuid[..16]);
        let now = utc_now_iso8601();
        let rules_json = serde_json::to_string(&draft.violated_rules)
            .map_err(|_| PolicyError::storage("Cannot serialize violated rules"))?;

        self.db
            .execute(
                "INSERT INTO outbox (
                    approval_id, created_at, updated_at, status, peer_pubkey, peer_label, tier,
                    recipient, reply_to, wake, idempotency_key, safe_summary, draft_body,
                    judge_verdict, judge_confidence, judge_reason_ja, violated_rules,
                    rejection_reason, sent_message_ids, group_id, thread_id
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,NULL,NULL,?18,?19)",
                params![
                    approval_id,
                    now,
                    now,
                    OutboxStatus::PendingApproval.as_str(),
                    draft.peer_pubkey,
                    draft.peer_label,
                    draft.tier,
                    draft.recipient,
                    draft.reply_to,
                    if draft.wake { 1 } else { 0 },
                    draft.idempotency_key,
                    draft.safe_summary,
                    draft.draft_body,
                    draft.judge_verdict,
                    draft.judge_confidence,
                    draft.judge_reason_ja,
                    rules_json,
                    group_id,
                    thread_id,
                ],
            )
            .map_err(|_| PolicyError::storage("Cannot insert outbox draft"))?;

        self.get(&approval_id)?
            .ok_or_else(|| PolicyError::storage("Inserted outbox record missing"))
    }

    /// Supersedes all `pending_approval` drafts for a `(group_id, thread_id)` when an owner
    /// posts a preempting message in that thread. Returns count of superseded drafts.
    pub fn supersede_group_thread(
        &mut self,
        group_id: &str,
        thread_id: &str,
    ) -> Result<usize, PolicyError> {
        let now = utc_now_iso8601();
        let count = self
            .db
            .execute(
                "UPDATE outbox SET status = 'superseded', updated_at = ?1
                 WHERE group_id = ?2 AND thread_id = ?3 AND status = 'pending_approval'",
                params![now, group_id, thread_id],
            )
            .map_err(|_| PolicyError::storage("Cannot supersede group thread outbox drafts"))?;
        Ok(count)
    }

    pub fn get(&self, approval_id: &str) -> Result<Option<OutboxRecord>, PolicyError> {
        self.db
            .query_row(
                "SELECT approval_id, created_at, updated_at, status, peer_pubkey, peer_label, tier,
                        recipient, reply_to, wake, idempotency_key, safe_summary, draft_body,
                        judge_verdict, judge_confidence, judge_reason_ja, violated_rules,
                        rejection_reason, sent_message_ids, group_id, thread_id
                 FROM outbox WHERE approval_id = ?1",
                params![approval_id],
                row_to_record,
            )
            .optional()
            .map_err(|_| PolicyError::storage("Cannot query outbox record"))
    }

    pub fn list_pending(&self) -> Result<Vec<OutboxRecord>, PolicyError> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT approval_id, created_at, updated_at, status, peer_pubkey, peer_label, tier,
                        recipient, reply_to, wake, idempotency_key, safe_summary, draft_body,
                        judge_verdict, judge_confidence, judge_reason_ja, violated_rules,
                        rejection_reason, sent_message_ids, group_id, thread_id
                 FROM outbox WHERE status = 'pending_approval' ORDER BY created_at ASC",
            )
            .map_err(|_| PolicyError::storage("Cannot prepare pending outbox query"))?;
        let rows = stmt
            .query_map([], row_to_record)
            .map_err(|_| PolicyError::storage("Cannot read pending outbox records"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|_| PolicyError::storage("Cannot decode outbox record"))?);
        }
        Ok(out)
    }

    /// Atomically claims a `pending_approval` item (`pending_approval -> sending`) right
    /// before network dispatch so an item superseded while the TTY prompt was open is never sent.
    pub fn claim_for_sending(&mut self, approval_id: &str) -> Result<(), PolicyError> {
        let now = utc_now_iso8601();
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot start outbox claim transaction"))?;
        let changed = self.db.execute(
            "UPDATE outbox SET status = 'sending', updated_at = ?1
             WHERE approval_id = ?2 AND status = 'pending_approval'",
            params![now, approval_id],
        );
        match changed {
            Ok(1) => {
                self.db
                    .execute_batch("COMMIT")
                    .map_err(|_| PolicyError::storage("Cannot commit outbox claim"))?;
                Ok(())
            }
            Ok(_) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(PolicyError::validation(
                    "Approval ID is no longer pending (already handled, superseded, or not found)",
                ))
            }
            Err(_) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(PolicyError::storage("Cannot claim outbox item for sending"))
            }
        }
    }

    /// Reverts a `sending` item back to `pending_approval` when transport fails before delivery.
    pub fn revert_sending_to_pending(&mut self, approval_id: &str) -> Result<(), PolicyError> {
        let now = utc_now_iso8601();
        self.db
            .execute(
                "UPDATE outbox SET status = 'pending_approval', updated_at = ?1
                 WHERE approval_id = ?2 AND status = 'sending'",
                params![now, approval_id],
            )
            .map_err(|_| PolicyError::storage("Cannot revert outbox sending state"))?;
        Ok(())
    }

    pub fn mark_approved_sent(
        &mut self,
        approval_id: &str,
        sent_ids: &[String],
    ) -> Result<(), PolicyError> {
        let now = utc_now_iso8601();
        let ids_json = serde_json::to_string(sent_ids)
            .map_err(|_| PolicyError::storage("Cannot encode sent message IDs"))?;
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot start outbox approval transaction"))?;
        let changed = self.db.execute(
            "UPDATE outbox SET status = 'approved_sent', updated_at = ?1, sent_message_ids = ?2
             WHERE approval_id = ?3 AND status IN ('pending_approval', 'sending')",
            params![now, ids_json, approval_id],
        );
        match changed {
            Ok(1) => {
                self.db
                    .execute_batch("COMMIT")
                    .map_err(|_| PolicyError::storage("Cannot commit outbox approval"))?;
                Ok(())
            }
            Ok(_) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(PolicyError::validation(
                    "Approval ID is not pending (already handled or not found)",
                ))
            }
            Err(_) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(PolicyError::storage("Cannot update outbox approval status"))
            }
        }
    }

    pub fn mark_rejected(
        &mut self,
        approval_id: &str,
        reason: Option<&str>,
    ) -> Result<(), PolicyError> {
        let now = utc_now_iso8601();
        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot start outbox reject transaction"))?;
        let changed = self.db.execute(
            "UPDATE outbox SET status = 'rejected', updated_at = ?1, rejection_reason = ?2
             WHERE approval_id = ?3 AND status = 'pending_approval'",
            params![now, reason, approval_id],
        );
        match changed {
            Ok(1) => {
                self.db
                    .execute_batch("COMMIT")
                    .map_err(|_| PolicyError::storage("Cannot commit outbox rejection"))?;
                Ok(())
            }
            Ok(_) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(PolicyError::validation(
                    "Approval ID is not pending (already handled or not found)",
                ))
            }
            Err(_) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(PolicyError::storage(
                    "Cannot update outbox rejection status",
                ))
            }
        }
    }

    pub fn mark_expired(&mut self, approval_id: &str) -> Result<(), PolicyError> {
        let now = utc_now_iso8601();
        self.db
            .execute(
                "UPDATE outbox SET status = 'expired', updated_at = ?1
                 WHERE approval_id = ?2 AND status = 'pending_approval'",
                params![now, approval_id],
            )
            .map_err(|_| PolicyError::storage("Cannot mark outbox draft expired"))?;
        Ok(())
    }
}

fn ensure_column(
    db: &Connection,
    table: &str,
    col: &str,
    col_type: &str,
) -> Result<(), PolicyError> {
    let mut stmt = db
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|_| PolicyError::storage("Cannot inspect outbox schema"))?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|_| PolicyError::storage("Cannot read outbox schema"))?
        .filter_map(Result::ok)
        .collect();
    if !cols.iter().any(|c| c == col) {
        db.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {col} {col_type}"),
            [],
        )
        .map_err(|_| PolicyError::storage("Cannot migrate outbox schema"))?;
    }
    Ok(())
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxRecord> {
    let status_raw: String = row.get(3)?;
    let wake_int: i64 = row.get(9)?;
    let rules_raw: String = row.get(16)?;
    let sent_raw: Option<String> = row.get(18)?;

    let violated_rules = serde_json::from_str(&rules_raw).unwrap_or_default();
    let sent_message_ids = sent_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    Ok(OutboxRecord {
        approval_id: row.get(0)?,
        created_at: row.get(1)?,
        updated_at: row.get(2)?,
        status: OutboxStatus::parse(&status_raw),
        peer_pubkey: row.get(4)?,
        peer_label: row.get(5)?,
        tier: row.get(6)?,
        recipient: row.get(7)?,
        reply_to: row.get(8)?,
        wake: wake_int != 0,
        idempotency_key: row.get(10)?,
        safe_summary: row.get(11)?,
        draft_body: row.get(12)?,
        judge_verdict: row.get(13)?,
        judge_confidence: row.get(14)?,
        judge_reason_ja: row.get(15)?,
        violated_rules,
        rejection_reason: row.get(17)?,
        sent_message_ids,
        group_id: row.get(19)?,
        thread_id: row.get(20)?,
    })
}
