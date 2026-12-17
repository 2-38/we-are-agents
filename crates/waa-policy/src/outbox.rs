pub mod review;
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
             );
             CREATE TABLE IF NOT EXISTS chat_notices (
                 approval_id TEXT PRIMARY KEY REFERENCES outbox(approval_id),
                 operation_id TEXT UNIQUE NOT NULL,
                 target_hash TEXT,
                 request_id TEXT,
                 status TEXT NOT NULL DEFAULT 'ready'
             );
             CREATE TABLE IF NOT EXISTS dm_reviews (
                 approval_id TEXT NOT NULL REFERENCES outbox(approval_id),
                 kind TEXT NOT NULL CHECK(kind IN ('notice','send')),
                 target_hash TEXT NOT NULL,
                 finished_at TEXT NOT NULL,
                 reviewed_at TEXT,
                 PRIMARY KEY (approval_id,kind)
             );
             CREATE INDEX IF NOT EXISTS chat_ready ON chat_notices(target_hash, status);",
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
        self.insert_pending(draft, group_id, thread_id, None)
    }

    /// Only the signed direct-message handler may opt a new approval into chat delivery.
    pub fn create_inbound_pending(
        &mut self,
        draft: NewOutboxDraft,
        operation: &str,
        target_hash: Option<&str>,
    ) -> Result<OutboxRecord, PolicyError> {
        self.insert_pending(draft, None, None, Some((operation, target_hash)))
    }

    fn insert_pending(
        &mut self,
        draft: NewOutboxDraft,
        group_id: Option<&str>,
        thread_id: Option<&str>,
        inbound: Option<(&str, Option<&str>)>,
    ) -> Result<OutboxRecord, PolicyError> {
        let raw_uuid = Uuid::new_v4().simple().to_string();
        let approval_id = format!("apr_{}", &raw_uuid[..16]);
        let now = utc_now_iso8601();
        let rules_json = serde_json::to_string(&draft.violated_rules)
            .map_err(|_| PolicyError::storage("Cannot serialize violated rules"))?;

        let tx = self
            .db
            .transaction()
            .map_err(|_| PolicyError::storage("Cannot begin draft"))?;
        tx.execute(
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

        if let Some((operation, hash)) = inbound {
            tx.execute(
                "INSERT INTO chat_notices(approval_id,operation_id,target_hash) VALUES(?1,?2,?3)",
                params![approval_id, operation, hash],
            )
            .map_err(|_| PolicyError::storage("Cannot enqueue chat notice"))?;
        }
        tx.commit()
            .map_err(|_| PolicyError::storage("Cannot commit draft"))?;

        self.get(&approval_id)?
            .ok_or_else(|| PolicyError::storage("Inserted outbox record missing"))
    }

    pub fn inbound_draft(&self, operation: &str) -> Result<Option<OutboxRecord>, PolicyError> {
        let saved: Option<String> = self
            .db
            .query_row(
                "SELECT approval_id FROM chat_notices WHERE operation_id=?1",
                [operation],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| PolicyError::storage("Cannot check inbound draft"))?;
        match saved {
            Some(id) => self
                .get(&id)?
                .ok_or_else(|| PolicyError::storage("Missing inbound draft"))
                .map(Some),
            None => Ok(None),
        }
    }

    /// Owner console only. Scope replies to the original notice and new sends
    /// to owner-created drafts in the same dedicated outbox.
    pub fn unconfirmed_dm_times(
        &self,
        target: &str,
        peer: &str,
        recipient: &str,
    ) -> Result<Vec<(String, bool)>, PolicyError> {
        let mut stmt=self.db.prepare("SELECT o.updated_at,o.reply_to IS NOT NULL
            FROM outbox o LEFT JOIN chat_notices n USING(approval_id)
            WHERE o.group_id IS NULL AND o.status='sending' AND o.peer_pubkey=?2 AND o.recipient=?3
            AND (n.target_hash=?1 OR (n.approval_id IS NULL AND o.reply_to IS NULL AND o.idempotency_key GLOB 'owner-*'))
            ORDER BY o.updated_at").map_err(|_| PolicyError::storage("Cannot prepare submission status"))?;
        stmt.query_map(params![target, peer, recipient], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .and_then(|rows| rows.collect())
        .map_err(|_| PolicyError::storage("Cannot read submission status"))
    }

    pub fn notice_matches(&self, id: &str, target: Option<&str>) -> Result<bool, PolicyError> {
        self.db.query_row("SELECT EXISTS(SELECT 1 FROM chat_notices WHERE approval_id=?1 AND target_hash IS ?2)",params![id,target],|r|r.get(0))
            .map_err(|_|PolicyError::storage("Cannot check notice destination"))
    }

    pub fn pending_notice_states(
        &self,
    ) -> Result<std::collections::BTreeMap<String, String>, PolicyError> {
        let mut stmt = self.db.prepare(
            "SELECT approval_id, chat_notices.status FROM chat_notices JOIN outbox USING(approval_id)
             WHERE target_hash IS NOT NULL AND outbox.status='pending_approval'"
        ).map_err(|_| PolicyError::storage("Cannot prepare pending notices"))?;
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .and_then(|rows| rows.collect())
            .map_err(|_| PolicyError::storage("Cannot read pending notices"))
    }

    /// Read only local identifiers and creation times. Keep scoped rows private when
    /// the chat configuration is absent or the owner switches to another Bot.
    pub fn pending_metadata(
        &self,
        target: Option<&str>,
        allowed: impl Fn(&str) -> bool,
    ) -> Result<Vec<(String, String)>, PolicyError> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT approval_id,created_at,peer_pubkey FROM outbox
             LEFT JOIN chat_notices USING(approval_id)
             WHERE outbox.status='pending_approval' AND target_hash IS ?1 ORDER BY created_at",
            )
            .map_err(|_| PolicyError::storage("Cannot prepare pending metadata"))?;
        let rows = stmt
            .query_map([target], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|_| PolicyError::storage("Cannot read pending metadata"))?;
        let mut items = Vec::new();
        for row in rows {
            let (id, time, key) =
                row.map_err(|_| PolicyError::storage("Cannot decode pending metadata"))?;
            if allowed(&key) {
                items.push((id, time));
            }
        }
        Ok(items)
    }

    pub fn ready_notices(&self, hash: &str) -> Result<Vec<(String, String)>, PolicyError> {
        let mut stmt = self.db.prepare(
            "SELECT approval_id, peer_pubkey FROM chat_notices JOIN outbox USING(approval_id)
             WHERE target_hash=?1 AND chat_notices.status='ready' AND outbox.status='pending_approval'"
        ).map_err(|_| PolicyError::storage("Cannot prepare chat query"))?;
        stmt.query_map([hash], |row| Ok((row.get(0)?, row.get(1)?)))
            .and_then(|rows| rows.collect())
            .map_err(|_| PolicyError::storage("Cannot query chat notices"))
    }

    /// Persist uncertainty BEFORE invoking Orca. A crash cannot cause another fresh send.
    pub fn claim_notices(
        &mut self,
        hash: &str,
        ids: &[String],
    ) -> Result<Vec<String>, PolicyError> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| PolicyError::storage("Cannot begin chat claim"))?;
        // A busy chat gets at most one active turn. New arrivals stay independently reviewable.
        let active = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM chat_notices n JOIN outbox o USING(approval_id)
             WHERE n.target_hash=?1 AND (n.status='accepted' OR (n.status='uncertain'
                AND NOT EXISTS (SELECT 1 FROM dm_reviews r WHERE r.approval_id=n.approval_id
                    AND r.kind='notice' AND r.target_hash=n.target_hash AND r.reviewed_at IS NOT NULL)))
             AND o.status IN ('pending_approval','sending'))",
                [hash],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| PolicyError::storage("Cannot check active chat delivery"))?;
        if active {
            return Ok(Vec::new());
        }
        let mut claimed = Vec::new();
        for id in ids {
            if tx.execute("UPDATE chat_notices SET status='uncertain'
                WHERE approval_id=?1 AND target_hash=?2 AND status='ready'
                AND EXISTS (SELECT 1 FROM outbox WHERE approval_id=?1 AND status='pending_approval')",
                params![id,hash]).map_err(|_| PolicyError::storage("Cannot claim chat notice"))? == 1 {
                claimed.push(id.clone());
            }
        }
        tx.commit()
            .map_err(|_| PolicyError::storage("Cannot commit chat claim"))?;
        Ok(claimed)
    }

    pub fn record_chat_acceptance(
        &mut self,
        ids: &[String],
        request: &str,
    ) -> Result<(), PolicyError> {
        let tx = self
            .db
            .transaction()
            .map_err(|_| PolicyError::storage("Cannot begin chat receipt"))?;
        for id in ids {
            tx.execute("UPDATE chat_notices SET status='accepted',request_id=?2 WHERE approval_id=?1 AND status='uncertain'", params![id,request])
                .map_err(|_| PolicyError::storage("Cannot record chat receipt"))?;
        }
        tx.commit()
            .map_err(|_| PolicyError::storage("Cannot commit chat receipt"))
    }

    pub fn accepted_requests(&self, hash: &str) -> Result<Vec<String>, PolicyError> {
        let mut stmt = self.db.prepare(
            "SELECT DISTINCT request_id FROM chat_notices n JOIN outbox o USING(approval_id)
             WHERE n.target_hash=?1 AND n.status='accepted' AND o.status IN ('pending_approval','sending')"
        )
            .map_err(|_| PolicyError::storage("Cannot prepare chat receipts"))?;
        stmt.query_map([hash], |r| r.get(0))
            .and_then(|rows| rows.collect())
            .map_err(|_| PolicyError::storage("Cannot query chat receipts"))
    }

    pub fn record_chat_unstarted(&mut self, ids: &[String]) -> Result<(), PolicyError> {
        let tx = self
            .db
            .transaction()
            .map_err(|_| PolicyError::storage("Cannot begin chat update"))?;
        for id in ids {
            tx.execute("UPDATE chat_notices SET status='unstarted' WHERE approval_id=?1 AND status='uncertain'",[id])
              .map_err(|_|PolicyError::storage("Cannot record chat launch failure"))?;
        }
        tx.commit()
            .map_err(|_| PolicyError::storage("Cannot commit chat update"))
    }

    pub fn record_turn(&self, hash: &str, request: &str, status: &str) -> Result<(), PolicyError> {
        self.db
            .execute(
                "UPDATE chat_notices SET status=?2 WHERE request_id=?1 AND target_hash=?3 AND status='accepted'",
                params![request, status, hash],
            )
            .map_err(|_| PolicyError::storage("Cannot record chat outcome"))?;
        Ok(())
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
