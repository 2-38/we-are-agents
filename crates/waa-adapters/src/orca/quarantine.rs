//! Quarantined messages remain unread even after auditing or requesting a manifest.
use super::{
    DaemonTickReport, ESCALATION_SCHEMA, EscalationPayload, EscalationTransport, OrcaError,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Instant;
use uuid::Uuid;
use waa_core::NetworkTransport;
use waa_mailbox::{AgentMailbox, WakeJournal};
use waa_policy::{
    AuditEntry, AuditLog, GroupGuardStore, PolicyConfig, QuarantineReasonCode, TelemetryComponent,
    TelemetryEvent, TelemetryEventKind, TelemetryOutcome,
};

/// Records a sanitized quarantine audit entry at most once per `(reason, msg_id)` in `WakeJournal`.
///
/// Only persists the deduplication marker AFTER `audit.record(entry)` succeeds so transient
/// audit-file write failures are automatically retried on subsequent poll ticks.
fn record_quarantine_audit_once(
    journal: &mut WakeJournal,
    audit: &AuditLog,
    reason: &str,
    msg_id: Option<&str>,
    entry: &AuditEntry,
) -> bool {
    let Some(mid) = msg_id else {
        return audit.record(entry).is_ok();
    };
    let dedup_key = format!("q:{reason}:{}", hex::encode(Sha256::digest(mid.as_bytes())));
    if journal.has_message(&dedup_key).unwrap_or(false) {
        return false;
    }
    if audit.record(entry).is_err() {
        return false;
    }
    if let Ok(Some((op_id, _))) = journal.claim(&[dedup_key], "orca-quarantine:") {
        let _ = journal.finish(&op_id, "accepted", None);
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn inspect<R: NetworkTransport>(
    quarantined: &[Value],
    mailbox: &AgentMailbox<R>,
    policy: &PolicyConfig,
    group_guard: &mut GroupGuardStore,
    journal: &mut WakeJournal,
    audit: &AuditLog,
    escalator: &dyn EscalationTransport,
    telemetry: Option<&waa_policy::ResolvedTelemetryClient>,
    report: &mut DaemonTickReport,
) -> Result<(), OrcaError> {
    report.quarantined_unread = quarantined.len();
    for q in quarantined {
        let reason = q.get("reason").and_then(Value::as_str).unwrap_or("");
        let gid = q.get("group_id").and_then(Value::as_str);
        let q_id = q.get("id").and_then(Value::as_str);
        match (reason, gid) {
            ("manifest_equivocation", Some(group_id)) => {
                let epoch = q.get("group_epoch").and_then(Value::as_u64);
                let prev_state = group_guard.get_group_state(group_id)?;
                if !prev_state.equivocation {
                    group_guard.set_group_paused(
                        group_id,
                        true,
                        true,
                        Some("manifest_equivocation_detected"),
                    )?;

                    let esc = EscalationPayload {
                            schema: ESCALATION_SCHEMA.to_string(),
                            approval_id: format!("eqv_{}", &Uuid::new_v4().simple().to_string()[..12]),
                            sender_owner_id: "group-security".to_string(),
                            sender_label: format!("group:{group_id}"),
                            tier: "group_security".to_string(),
                            action: "MANIFEST_EQUIVOCATION".to_string(),
                            safe_summary: format!(
                                "Manifest equivocation detected for group {group_id} (epoch {:?}). Group auto-actions paused pending owner inspection.",
                                epoch
                            ),
                            draft_preview: None,
                            judge_verdict: "BLOCK".to_string(),
                            judge_reason_ja:
                                "グループマニフェストの同一エポック衝突（equivocation）を検知したため自動動作を停止しました。"
                                    .to_string(),
                        };
                    if escalator.escalate(&esc).await.is_ok() {
                        report.escalated += 1;
                    }
                }
                let mut entry =
                    AuditEntry::new("manifest_equivocation_quarantined", "group_paused");
                entry.group_id = Some(group_id.to_string());
                entry.group_epoch = epoch;
                entry.guard_event = Some("manifest_equivocation".to_string());
                if record_quarantine_audit_once(
                    journal,
                    audit,
                    "manifest_equivocation",
                    q_id,
                    &entry,
                ) {
                    report.blocked_or_denied += 1;
                    if let Some(tc) = telemetry {
                        let mut ev = TelemetryEvent::new(
                            TelemetryComponent::OrcaDaemon,
                            TelemetryEventKind::Quarantine,
                            TelemetryOutcome::Blocked,
                        );
                        ev.quarantine_reason = QuarantineReasonCode::ManifestEquivocation;
                        tc.record_event_nonblocking(ev);
                    }
                }
            }
            ("manifest_epoch_rollback", Some(group_id)) => {
                // Quarantined messages remain un-ACKed in the inbox by design; deduplicate
                // audit entries by message ID in WakeJournal (persisted only after audit write
                // succeeds) so a stale out-of-order `manifest_sync` never spams `audit.jsonl`.
                let mut entry = AuditEntry::new("manifest_epoch_rollback", "quarantined");
                entry.group_id = Some(group_id.to_string());
                entry.group_epoch = q.get("incoming_epoch").and_then(Value::as_u64);
                entry.guard_event = Some("manifest_epoch_rollback".to_string());
                if record_quarantine_audit_once(
                    journal,
                    audit,
                    "manifest_epoch_rollback",
                    q_id,
                    &entry,
                ) {
                    report.blocked_or_denied += 1;
                    if let Some(tc) = telemetry {
                        let mut ev = TelemetryEvent::new(
                            TelemetryComponent::OrcaDaemon,
                            TelemetryEventKind::Quarantine,
                            TelemetryOutcome::Blocked,
                        );
                        ev.quarantine_reason = QuarantineReasonCode::ManifestEpochRollback;
                        tc.record_event_nonblocking(ev);
                    }
                }
            }
            ("group_epoch_mismatch", Some(group_id)) => {
                let obs_ep = q.get("observed_epoch").and_then(Value::as_u64).unwrap_or(0);
                if let Some(gate) = mailbox.identity_gate()
                    && let Ok(local_manifest) = gate.group_store().load(group_id)
                    && obs_ep > local_manifest.group_epoch
                {
                    let local_ep = local_manifest.group_epoch;
                    let cooldown = policy
                        .groups
                        .get(group_id)
                        .map(|g| g.manifest_request_cooldown_secs)
                        .unwrap_or(30);
                    if group_guard.allow_and_record_manifest_request(group_id, cooldown)? {
                        let idem = format!(
                            "waa-mreq-{group_id}-e{local_ep}-to-{obs_ep}-{}",
                            &Uuid::new_v4().simple().to_string()[..8]
                        );
                        let req_started = Instant::now();
                        let req_outcome = match mailbox.send_manifest_request(
                            &local_manifest,
                            obs_ep,
                            None,
                            &idem,
                        ) {
                            Ok(res) if !res.delivered.is_empty() => "requested",
                            _ => "send_failed",
                        };
                        let mut entry = AuditEntry::new("group_manifest_request_sent", req_outcome);
                        entry.group_id = Some(group_id.to_string());
                        entry.group_epoch = Some(obs_ep);
                        let _ = audit.record(&entry);
                        if let Some(tc) = telemetry {
                            let mut ev = TelemetryEvent::new(
                                TelemetryComponent::OrcaDaemon,
                                TelemetryEventKind::ManifestCatchup,
                                if req_outcome == "requested" {
                                    TelemetryOutcome::Ok
                                } else {
                                    TelemetryOutcome::Error
                                },
                            );
                            ev.duration_ms =
                                req_started.elapsed().as_millis().min(3_600_000) as u64;
                            tc.record_event_nonblocking(ev);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
