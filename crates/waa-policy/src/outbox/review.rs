//! A completed local call can still have an unknown remote outcome.
//! Keep both original state machines intact, including their replay fences.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewKind {
    Notice,
    Send,
}

impl ReviewKind {
    fn key(self) -> &'static str {
        match self {
            Self::Notice => "notice",
            Self::Send => "send",
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct ReviewItem {
    pub id: String,
    pub kind: ReviewKind,
    pub finished: String,
    pub reply: bool,
    pub reviewed: bool,
    pub created: String,
    updated: String,
    status: String,
    notice: Option<String>,
    operation: Option<String>,
    correlation: Option<String>,
}

#[derive(PartialEq, Eq)]
pub struct ReviewQueue {
    target: String,
    peer: String,
    address: String,
    tier: String,
    waiting: Vec<(String, String)>,
    pub items: Vec<ReviewItem>,
}

impl ReviewQueue {
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }
}

fn storage(_: rusqlite::Error) -> PolicyError {
    PolicyError::storage("Cannot access unresolved DM calls")
}

impl OutboxStore {
    /// Only after observing the child exit or return from the single owner IPC call.
    /// A crash before this commit leaves the original claim permanently protected.
    pub fn finish_unknown_calls(
        &mut self,
        target: &str,
        ids: &[String],
        kind: ReviewKind,
    ) -> Result<(), PolicyError> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let now = utc_now_iso8601();
        for id in ids {
            tx.execute("INSERT INTO dm_reviews(approval_id, kind, target_hash, finished_at)
                SELECT o.approval_id, ?2, ?3, ?4 FROM outbox o
                LEFT JOIN chat_notices n USING(approval_id)
                WHERE o.approval_id=?1 AND o.group_id IS NULL AND o.thread_id IS NULL
                AND ((?2='notice' AND n.target_hash=?3 AND n.status='uncertain' AND n.request_id IS NULL)
                    OR (?2='send' AND o.status='sending' AND o.sent_message_ids IS NULL
                    AND (n.target_hash=?3 OR (n.approval_id IS NULL AND o.reply_to IS NULL AND o.idempotency_key GLOB 'owner-*'))))",
                params![id,kind.key(),target,now]).map_err(storage)?;
        }
        tx.commit().map_err(storage)
    }

    pub fn review_queue(
        &self,
        target: &str,
        peer: &str,
        address: &str,
        tier: &str,
    ) -> Result<ReviewQueue, PolicyError> {
        snapshot(&self.db, target, peer, address, tier)
    }

    /// Recompute the exact queue inside the write transaction. In particular, a
    /// different set of waiting arrivals with the same count needs fresh consent.
    pub fn record_review(
        &mut self,
        shown: &ReviewQueue,
        index: usize,
        authorized: impl FnOnce() -> bool,
    ) -> Result<(), PolicyError> {
        let stale =
            || PolicyError::validation("Review changed or expired. Inspect current status again.");
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(storage)?;
        let current = snapshot(&tx, &shown.target, &shown.peer, &shown.address, &shown.tier)?;
        let item = current.items.get(index).ok_or_else(stale)?;
        if &current != shown || item.reviewed || !authorized() {
            return Err(stale());
        }
        let now = utc_now_iso8601();
        if now < item.finished
            || now < item.updated
            || now < item.created
            || tx
                .execute(
                    "UPDATE dm_reviews SET reviewed_at=?1 WHERE approval_id=?2 AND kind=?3
             AND target_hash=?4 AND reviewed_at IS NULL",
                    params![now, item.id, item.kind.key(), current.target],
                )
                .map_err(storage)?
                != 1
        {
            return Err(stale());
        }
        tx.commit().map_err(storage)
    }
}

fn snapshot(
    db: &Connection,
    target: &str,
    peer: &str,
    address: &str,
    tier: &str,
) -> Result<ReviewQueue, PolicyError> {
    let mut queue = ReviewQueue {
        target: target.into(),
        peer: peer.into(),
        address: address.into(),
        tier: tier.into(),
        waiting: vec![],
        items: vec![],
    };
    // A reply and a notification can be in flight for the same approval.
    // When both claims exist, require evidence that both local calls ended.
    let mut stmt = db.prepare(
        "SELECT o.approval_id,o.created_at,o.updated_at,o.status,o.reply_to,n.status,n.operation_id,
        r.kind,r.finished_at,r.reviewed_at IS NOT NULL,o.peer_pubkey,o.recipient,o.tier
        FROM outbox o LEFT JOIN chat_notices n USING(approval_id)
        LEFT JOIN dm_reviews r ON r.approval_id=o.approval_id AND r.target_hash=?1
        WHERE o.group_id IS NULL AND o.thread_id IS NULL
        AND o.status IN ('pending_approval','sending')
        AND (n.target_hash=?1 OR (n.approval_id IS NULL AND r.kind='send' AND o.reply_to IS NULL AND o.idempotency_key GLOB 'owner-*'))
        AND ((n.status='ready' AND o.status='pending_approval')
          OR (r.kind='notice' AND n.status='uncertain' AND n.request_id IS NULL
              AND (o.status='pending_approval' OR EXISTS(SELECT 1 FROM dm_reviews s
                   WHERE s.approval_id=o.approval_id AND s.kind='send' AND s.target_hash=?1)))
          OR (r.kind='send' AND o.status='sending' AND o.sent_message_ids IS NULL
              AND (n.status IS NOT 'uncertain' OR EXISTS(SELECT 1 FROM dm_reviews a
                   WHERE a.approval_id=o.approval_id AND a.kind='notice' AND a.target_hash=?1))))
        ORDER BY o.created_at,o.approval_id,r.kind",
    ).map_err(storage)?;
    let mut rows = stmt.query([target]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let id: String = row.get(0).map_err(storage)?;
        let status: String = row.get(3).map_err(storage)?;
        let notice: Option<String> = row.get(5).map_err(storage)?;
        if status == "pending_approval" && notice.as_deref() == Some("ready") {
            queue.waiting.push((id, row.get(6).map_err(storage)?));
            continue;
        }
        if row.get::<_, String>(10).map_err(storage)? != peer
            || row.get::<_, String>(11).map_err(storage)? != address
            || row.get::<_, String>(12).map_err(storage)? != tier
        {
            continue;
        }
        let correlation: Option<String> = row.get(4).map_err(storage)?;
        let kind = match row.get::<_, String>(7).map_err(storage)?.as_str() {
            "notice" => ReviewKind::Notice,
            "send" => ReviewKind::Send,
            _ => continue,
        };
        queue.items.push(ReviewItem {
            id,
            kind,
            finished: row.get(8).map_err(storage)?,
            reviewed: row.get(9).map_err(storage)?,
            reply: correlation.is_some(),
            created: row.get(1).map_err(storage)?,
            updated: row.get(2).map_err(storage)?,
            status,
            notice,
            operation: row.get(6).map_err(storage)?,
            correlation,
        });
    }
    Ok(queue)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_send_remains_claimed_after_review_and_clock_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outbox.sqlite3");
        let mut db = OutboxStore::open(&path).unwrap();
        db.db.execute_batch("INSERT INTO outbox(approval_id,created_at,updated_at,status,peer_pubkey,peer_label,tier,recipient,idempotency_key,safe_summary,judge_verdict,judge_confidence,judge_reason_ja,violated_rules)
            VALUES('one','2025-01-01','2025-01-01','sending','key','test','colleague','peer','owner-test','','ask_owner','none','','[]')").unwrap();
        let queue = |db: &OutboxStore| {
            db.review_queue("target", "key", "peer", "colleague")
                .unwrap()
        };
        assert!(queue(&db).items.is_empty());
        db.finish_unknown_calls("target", &["one".into()], ReviewKind::Send)
            .unwrap();
        let shown = queue(&db);
        assert!(!shown.items[0].reply);
        assert!(
            db.review_queue("changed", "key", "peer", "colleague")
                .unwrap()
                .items
                .is_empty()
        );
        db.db
            .execute_batch("UPDATE dm_reviews SET finished_at='9999-01-01T00:00:00Z'")
            .unwrap();
        let future = queue(&db);
        assert!(db.record_review(&future, 0, || true).is_err());
        db.db
            .execute(
                "UPDATE dm_reviews SET finished_at=?1",
                [&shown.items[0].finished],
            )
            .unwrap();
        db.record_review(&shown, 0, || true).unwrap();
        drop(db);
        let mut reopened = OutboxStore::open(&path).unwrap();
        assert!(queue(&reopened).items[0].reviewed);
        assert!(reopened.claim_for_sending("one").is_err());
        assert!(reopened.mark_rejected("one", None).is_err());
        assert_eq!(
            reopened.get("one").unwrap().unwrap().status,
            OutboxStatus::Sending
        );
    }
}
