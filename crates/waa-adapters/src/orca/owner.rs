//! Owner-only approval and review. Keep confirmation before the atomic claim.
use super::post::GroupPost;
use super::{OrcaError, direct_notice_scope};
use serde_json::{Map, Value, json};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use uuid::Uuid;
use waa_core::{NetworkClient, NetworkTransport};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding};
use waa_policy::{
    AuditEntry, AuditLog, DlpScanner, GroupHistoryStore, JudgeVerdict, OutboxRecord, OutboxStore,
    PolicyConfig,
};

/// Lists pending Outbox approval records (`waa orca pending`).
pub fn run_pending(policy_path: &Path) -> Result<Value, OrcaError> {
    let policy = PolicyConfig::load(policy_path)?;
    let outbox = OutboxStore::open(&policy.outbox_db_path())?;
    let pending = outbox.list_pending()?;
    Ok(json!({ "pending": pending, "chat_notices": outbox.pending_notice_states()? }))
}

/// Core testable approval logic with explicit TTY check and confirmation callback.
#[allow(clippy::too_many_arguments)]
pub fn approve_outbox_item<R, F>(
    approval_id: &str,
    override_body: Option<&str>,
    mailbox: &AgentMailbox<R>,
    policy: &PolicyConfig,
    outbox: &mut OutboxStore,
    audit: &AuditLog,
    is_tty: bool,
    confirm: F,
) -> Result<Value, OrcaError>
where
    R: NetworkTransport,
    F: FnOnce(&OutboxRecord, &str) -> bool,
{
    if !is_tty {
        return Err(OrcaError::fatal(
            "waa orca approve requires an interactive terminal (TTY); automated or bot self-approval is forbidden",
        ));
    }

    let record = outbox
        .get(approval_id)?
        .ok_or_else(|| OrcaError::fatal("Approval ID not found"))?;
    if record.status != waa_policy::OutboxStatus::PendingApproval {
        return Err(OrcaError::fatal(format!(
            "Approval {} is not pending (status: {})",
            approval_id,
            record.status.as_str()
        )));
    }

    if policy.escalation.chat_only && record.group_id.is_none() {
        // Old direct clients restored ambiguous sends to pending. Also guard
        // the general TTY approval route against replay of those rows.
        let parent = policy
            .path
            .parent()
            .ok_or_else(|| OrcaError::fatal("Missing policy directory"))?;
        let marker = parent.join(format!(
            "sent-{}",
            waa_policy::sha256_hex(approval_id.as_bytes())
        ));
        if marker.try_exists().unwrap_or(true) {
            return Err(OrcaError::fatal(
                "Previous submission unconfirmed. Do not retry.",
            ));
        }
    }

    let final_body = checked_body(&record, override_body, policy)?;
    if !confirm(&record, final_body) {
        return Ok(json!({
            "approved": false,
            "approval_id": approval_id,
            "status": "pending_approval",
        }));
    }

    // Atomically claim `pending_approval -> sending` AFTER confirmation and BEFORE dispatch
    // so an item superseded by an owner post while the prompt was open is NEVER sent!
    outbox.claim_for_sending(approval_id)?;

    let idem_key = if record.idempotency_key.is_empty() {
        format!("waa-orca-apr-{}", Uuid::new_v4().simple())
    } else {
        record.idempotency_key.clone()
    };

    let mut attempted = false;
    let send_res = match &record.group_id {
        Some(gid) => send_group(mailbox, policy, gid, &record, final_body, &idem_key),
        None => send_direct(mailbox, &record, final_body, idem_key, &mut attempted),
    };

    let sent_ids = match send_res {
        Ok(ids) => ids,
        Err(err) => {
            // The transport may have committed a DM before losing its response.
            // Preserve the durable claim across restarts and other approval clients.
            if record.group_id.is_some() || !attempted {
                outbox.revert_sending_to_pending(approval_id)?;
            } else {
                if policy.escalation.chat_only
                    && let Some(hash) = direct_notice_scope(
                        mailbox.binding(),
                        mailbox.session(),
                        policy,
                        &record.peer_pubkey,
                    )
                {
                    outbox.finish_unknown_calls(
                        &hash,
                        std::slice::from_ref(&record.approval_id),
                        waa_policy::outbox::review::ReviewKind::Send,
                    )?;
                }
                return Err(OrcaError::recoverable(
                    "DM submission unconfirmed. Check with the recipient before any new send.",
                ));
            }
            return Err(err);
        }
    };

    outbox.mark_approved_sent(approval_id, &sent_ids)?;

    let mut entry =
        AuditEntry::new("owner_approved_sent", "approved_sent").with_body_hash(final_body);
    entry.group_id = record.group_id;
    entry.thread_id = record.thread_id;
    entry.peer_pubkey = Some(record.peer_pubkey);
    entry.peer_label = Some(record.peer_label);
    entry.tier = Some(record.tier);
    entry.approval_id = Some(approval_id.to_string());
    entry.verdict = Some(JudgeVerdict::Allow.as_str().to_string());
    let _ = audit.record(&entry);

    Ok(json!({
        "approved": true,
        "approval_id": approval_id,
        "status": "approved_sent",
        "message_ids": sent_ids,
    }))
}

fn checked_body<'a>(
    record: &'a OutboxRecord,
    override_body: Option<&'a str>,
    policy: &PolicyConfig,
) -> Result<&'a str, OrcaError> {
    let final_body = override_body
        .or(record.draft_body.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            OrcaError::fatal(
                "This pending item has no draft body (NEEDS_OWNER); pass --body <text> to send a reply",
            )
        })?;

    if final_body.len() > policy.max_outbound_bytes {
        return Err(OrcaError::fatal(format!(
            "Reply body exceeds max_outbound_bytes ({})",
            policy.max_outbound_bytes
        )));
    }

    // Re-run deterministic Static DLP even on human-supplied --body.
    let dlp = DlpScanner::from_policy(policy)?;
    if let Err(violation) = dlp.scan(final_body) {
        return Err(OrcaError::fatal(format!(
            "Blocked by static DLP ({}) before signing; nothing was sent",
            violation.rule_id
        )));
    }

    Ok(final_body)
}

fn send_group<R: NetworkTransport>(
    mailbox: &AgentMailbox<R>,
    policy: &PolicyConfig,
    gid: &str,
    record: &OutboxRecord,
    final_body: &str,
    idem_key: &str,
) -> Result<Vec<String>, OrcaError> {
    let gate = mailbox
        .identity_gate()
        .ok_or_else(|| OrcaError::fatal("Signed identity required to approve group post"))?;
    let manifest = gate
        .group_store()
        .load(gid)
        .map_err(|e| OrcaError::fatal(e.to_string()))?;
    let tid = record
        .thread_id
        .clone()
        .unwrap_or_else(|| format!("thr_{}", &Uuid::new_v4().simple().to_string()[..12]));
    let mut history = GroupHistoryStore::open(&policy.group_history_db_path())?;
    let next_seq = history.allocate_next_turn_seq(gid, &tid, 0)?;
    let post = GroupPost {
        group_id: gid,
        thread_id: &tid,
        turn_seq: next_seq,
        body: final_body,
        reply_to: record.reply_to.as_deref(),
        wake: record.wake,
    };
    let fanout = post.send(mailbox, &manifest, idem_key)?;
    if fanout.delivered.is_empty() && !fanout.failed.is_empty() {
        return Err(OrcaError::recoverable(
            "Failed delivering approved group message to all recipients",
        ));
    }
    let _ = history.record(
        &post.history(
            &manifest,
            &fanout,
            gate.public_key(),
            mailbox.address_snapshot().unwrap_or_default(),
            policy
                .project_collab
                .as_ref()
                .map_or("approved", |p| &p.bot_name),
        ),
    );
    Ok(fanout
        .delivered
        .into_iter()
        .flat_map(|d| d.message_ids)
        .collect())
}

fn send_direct<R: NetworkTransport>(
    mailbox: &AgentMailbox<R>,
    record: &OutboxRecord,
    final_body: &str,
    idem_key: String,
    attempted: &mut bool,
) -> Result<Vec<String>, OrcaError> {
    let mut send_args = Map::new();
    send_args.insert("to".into(), Value::from(record.recipient.as_str()));
    send_args.insert("message".into(), Value::from(final_body));
    send_args.insert("idempotency_key".into(), Value::from(idem_key));
    if let Some(ref rt_id) = record.reply_to {
        send_args.insert("reply_to".into(), Value::from(rt_id.as_str()));
    }
    send_args.insert("wake".into(), Value::Bool(record.wake));

    let sent = mailbox.owner_send_once(&send_args, attempted)?;

    receipt_ids(&sent)
}

fn receipt_ids(sent: &Value) -> Result<Vec<String>, OrcaError> {
    let ids = sent["ids"]
        .as_array()
        .filter(|ids| !ids.is_empty())
        .ok_or_else(|| OrcaError::recoverable("Missing send receipt. Do not retry."))?;
    ids.iter()
        .map(|v| {
            v.as_str()
                .filter(|id| waa_core::validation::is_valid_message_id(id))
                .map(str::to_owned)
                .ok_or_else(|| OrcaError::recoverable("Invalid send receipt. Do not retry."))
        })
        .collect()
}

/// Interactive owner CLI command `waa orca approve <approval_id>`.
pub fn run_approve(
    approval_id: &str,
    binding_path: &Path,
    policy_path: &Path,
    session: &str,
    override_body: Option<&str>,
) -> Result<Value, OrcaError> {
    let is_tty = io::stdin().is_terminal();
    if !is_tty {
        return Err(OrcaError::fatal(
            "waa orca approve requires an interactive terminal (TTY); automated or bot self-approval is forbidden",
        ));
    }

    let binding = MailboxBinding::load(binding_path, "Orca")?;
    let policy = PolicyConfig::load(policy_path)?;
    let mut outbox = OutboxStore::open(&policy.outbox_db_path())?;
    let audit = AuditLog::open(&policy.audit_log_path())?;
    let reason = NetworkClient::connect(&binding.network_state)?;
    let mut mailbox = AgentMailbox::new(binding, session, reason, AdapterKind::Orca)?;
    if policy.groups_dir().exists() || !policy.groups.is_empty() {
        mailbox = mailbox.with_groups_dir(policy.groups_dir());
    }
    mailbox.register()?;

    approve_outbox_item(
        approval_id,
        override_body,
        &mailbox,
        &policy,
        &mut outbox,
        &audit,
        is_tty,
        |rec, body| {
            eprintln!("Approval ID : {}", rec.approval_id);
            eprintln!("Recipient   : {} ({})", rec.recipient, rec.peer_label);
            eprintln!("Tier        : {}", rec.tier);
            if let Some(ref rt) = rec.reply_to {
                eprintln!("Reply-To    : {rt}");
            }
            eprintln!(
                "Judge       : {} ({})",
                rec.judge_verdict, rec.judge_reason_ja
            );
            eprintln!("Summary     : {}", rec.safe_summary);
            eprintln!("--- Outbound Signed Body ---\n{body}\n----------------------------");
            eprint!("Approve and send signed message? [y/N]: ");
            let _ = io::stderr().flush();
            let mut answer = String::new();
            if io::stdin().read_line(&mut answer).is_err() {
                return false;
            }
            matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        },
    )
}

/// Marks a pending Outbox item rejected (`waa orca reject <approval_id>`).
pub fn run_reject(
    approval_id: &str,
    policy_path: &Path,
    reason: Option<&str>,
) -> Result<Value, OrcaError> {
    let policy = PolicyConfig::load(policy_path)?;
    let mut outbox = OutboxStore::open(&policy.outbox_db_path())?;
    let audit = AuditLog::open(&policy.audit_log_path())?;
    let rec = outbox
        .get(approval_id)?
        .ok_or_else(|| OrcaError::fatal("Approval ID not found"))?;
    outbox.mark_rejected(approval_id, reason)?;

    let mut entry = AuditEntry::new("owner_rejected", "rejected");
    entry.group_id = rec.group_id;
    entry.thread_id = rec.thread_id;
    entry.peer_pubkey = Some(rec.peer_pubkey);
    entry.peer_label = Some(rec.peer_label);
    entry.tier = Some(rec.tier);
    entry.approval_id = Some(approval_id.to_string());
    let _ = audit.record(&entry);

    Ok(json!({
        "rejected": true,
        "approval_id": approval_id,
        "status": "rejected",
    }))
}

/// Displays recent sanitized audit log entries (`waa orca audit`).
pub fn run_audit(policy_path: &Path, limit: usize) -> Result<Value, OrcaError> {
    run_audit_filtered(policy_path, limit, None, None)
}

/// Displays recent sanitized audit log entries filtered by optional group and thread IDs.
pub fn run_audit_filtered(
    policy_path: &Path,
    limit: usize,
    group_id: Option<&str>,
    thread_id: Option<&str>,
) -> Result<Value, OrcaError> {
    let policy = PolicyConfig::load(policy_path)?;
    let audit = AuditLog::open(&policy.audit_log_path())?;
    let entries = audit.read_filtered(limit, group_id, thread_id)?;
    Ok(json!({
        "audit_file": audit.path().to_string_lossy(),
        "group_id": group_id,
        "thread_id": thread_id,
        "entries": entries,
    }))
}
