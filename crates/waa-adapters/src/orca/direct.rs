//! Direct messages require a durable accepted receipt before ACK.
use super::*;
use waa_policy::{ResolvedPeer, ResolvedTelemetryClient, TierConfig};

fn admit(
    policy: &PolicyConfig,
    peer: &ResolvedPeer,
    body: &str,
    operation_id: &str,
    rate_limiter: &mut RateLimiter,
    audit: &AuditLog,
) -> Result<Admission, OrcaError> {
    let reject = |event: &str, detail: String, outcome: &'static str| {
        let mut entry = AuditEntry::new(event, detail).with_body_hash(body);
        entry.peer_pubkey = Some(peer.pubkey.clone());
        entry.peer_label = Some(peer.label.clone());
        entry.tier = Some(peer.tier.as_str().into());
        let _ = audit.record(&entry);
        Ok(Admission::Rejected(outcome))
    };
    if peer.tier.is_deny() {
        return reject("inbound_denied", "dropped_deny_tier".into(), "deny");
    }
    if body.len() > policy.max_inbound_bytes {
        return reject("inbound_rejected", "size_limit_exceeded".into(), "oversize");
    }
    let tier_cfg = peer.tier_config.clone().ok_or_else(|| {
        OrcaError::fatal(format!(
            "Tier '{}' missing in policy.toml",
            peer.tier.as_str()
        ))
    })?;
    if let Err(rate_err) = rate_limiter.check_inbound(
        &peer.pubkey,
        tier_cfg.rate_limit_per_hour,
        tier_cfg.effective_burst(),
        policy.global_wake_limit_per_hour,
        operation_id,
    ) {
        if !matches!(rate_err, PolicyError::RateLimited(_)) {
            return Err(rate_err.into());
        }

        return reject("inbound_rate_limited", rate_err.to_string(), "rate_limited");
    }
    Ok(Admission::Allowed(tier_cfg))
}

enum Admission {
    Allowed(TierConfig),
    Rejected(&'static str),
}

fn no_wake_entry(inbound: &VerifiedInbound<'_>, policy: &PolicyConfig) -> AuditEntry {
    let VerifiedInbound {
        msg,
        peer_pubkey,
        body,
        ..
    } = *inbound;
    let mut entry = AuditEntry::new("inbound_no_wake", "recorded_only").with_body_hash(body);
    // Only canonical, non-secret v4 IDs from an explicitly enrolled media peer.
    // A notice never creates a transfer, a pending approval, or a model turn.
    if msg.get("wake").and_then(Value::as_bool) == Some(false)
        && let Some(peer) = policy.peers.get(peer_pubkey)
        && peer.media_ipv4.is_some()
        && !matches!(peer.tier, TierName::Deny | TierName::Stranger)
        && let Some(raw) = body.strip_prefix("waa-media-v1 ")
        && let Ok(id) = Uuid::parse_str(raw)
        && id.get_version_num() == 4
        && id.to_string() == raw
    {
        entry.event = "inbound_media_offer".into();
        entry.attachment_id = Some(id.to_string());
        entry.peer_pubkey = Some(peer_pubkey.to_string());
        entry.peer_label = Some(peer.label.clone());
    }
    entry
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn receive<R: ReasonTransport>(
    mailbox: &AgentMailbox<R>,
    policy: &PolicyConfig,
    responder_driver: &dyn LlmDriver,
    judge_driver: &dyn LlmDriver,
    journal: &mut WakeJournal,
    rate_limiter: &mut RateLimiter,
    outbox: &mut OutboxStore,
    audit: &AuditLog,
    escalator: &dyn EscalationTransport,

    dlp: &DlpScanner,
    telemetry: Option<&ResolvedTelemetryClient>,
    inbound: &VerifiedInbound<'_>,
    operation_id: &str,
    report: &mut DaemonTickReport,
) -> Result<(), OrcaError> {
    let VerifiedInbound {
        msg,
        msg_id,
        sender_addr,
        peer_pubkey,
        sender_owner_id,
        body,
    } = *inbound;
    let accept = |journal: &mut WakeJournal, receipt: Value| -> Result<(), OrcaError> {
        journal.finish(operation_id, "accepted", Some(&receipt))?;
        ack_single(mailbox, msg_id);
        Ok(())
    };
    if msg.get("wake").and_then(Value::as_bool) != Some(true) {
        audit.record(&no_wake_entry(inbound, policy))?;
        accept(journal, json!({"outcome":"no_wake"}))?;
        return Ok(());
    }
    // A local status replacement may have been interrupted. A change of
    // destination must never forward a saved card to another escalation channel.
    let notice_target = notice::target_hash(policy, journal.binding_digest(), peer_pubkey);
    let resume_local = notice_target.is_some() && escalator.replaces_local_status();
    if let Some(saved) = outbox.inbound_draft(operation_id)? {
        if saved.status == waa_policy::OutboxStatus::PendingApproval
            && saved.peer_pubkey == peer_pubkey
            && outbox.notice_matches(&saved.approval_id, notice_target.as_deref())?
            && (notice_target.is_none() || escalator.replaces_local_status())
            && !policy.resolve_peer(peer_pubkey).tier.is_deny()
        {
            let card = EscalationPayload {
                schema: ESCALATION_SCHEMA.to_string(),
                approval_id: saved.approval_id,
                sender_owner_id: sender_owner_id.to_string(),
                sender_label: saved.peer_label,
                tier: saved.tier,
                action: if saved.draft_body.is_some() {
                    "REPLY"
                } else {
                    "NEEDS_OWNER"
                }
                .to_string(),
                safe_summary: sanitize_summary(&saved.safe_summary, "peer", dlp),
                draft_preview: None,
                judge_verdict: saved.judge_verdict,
                judge_reason_ja: "確認待ちです。".to_string(),
            };
            if !resume_local {
                journal.finish(operation_id, "submitted", None)?;
            }
            escalator.escalate(&card).await?;
            report.escalated += 1;
        }
        audit.record(&AuditEntry::new("inbound_recovered", "saved"))?;
        accept(journal, json!({"outcome":"saved"}))?;
        return Ok(());
    }
    let dm_started = Instant::now();
    let dm_link = if telemetry.is_some() {
        detect_transport_link(mailbox, sender_addr)
    } else {
        TelemetryLink::Unknown
    };

    let resolved_peer = policy.resolve_peer(peer_pubkey);

    let tier_cfg = match admit(
        policy,
        &resolved_peer,
        body,
        operation_id,
        rate_limiter,
        audit,
    )? {
        Admission::Allowed(tier) => tier,
        Admission::Rejected(outcome) => {
            accept(journal, json!({"outcome":outcome}))?;
            report.blocked_or_denied += 1;
            return Ok(());
        }
    };
    let resp_out = if policy.escalation.chat_only
        || !responder_driver.verified(policy)
        || !judge_driver.verified(policy)
    {
        waa_policy::ResponderOutput {
            action: ResponderAction::NeedsOwner,
            draft_reply: None,
            safe_summary: "署名確認済みの新着通知です。".to_string(),
        }
    } else {
        // Load ONLY this peer's tier projection (other tiers are physically excluded).
        let projection_json = ProjectionStore::load_tier(policy, resolved_peer.tier)?;

        // Layer 2a: Tool-Zero Responder / Triage LLM.
        let responder_input = ResponderInput {
            peer_label: resolved_peer.label.clone(),
            peer_owner_id: sender_owner_id.to_string(),
            tier_name: resolved_peer.tier,
            tier_description: tier_cfg.description.clone(),
            projection_json,
            allowed_topics: resolved_peer.allowed_topics.clone(),
            peer_rules: resolved_peer.rules.clone(),
            peer_message: body.to_string(),
        };
        let timeout = Duration::from_secs(policy.llm.timeout_secs);
        run_responder(responder_driver, &responder_input, dlp, timeout).await
    };
    let idempotency_key = format!("waa-orca-reply-{msg_id}");

    // A local status can be replaced after interruption. An external submission
    // must remain unknown on failure, preventing automatic replay.
    let finish_escalation = |journal: &mut WakeJournal,
                             approval_id: &str,
                             outcome: &str,
                             success: bool|
     -> Result<(), OrcaError> {
        if success {
            accept(
                journal,
                json!({"outcome":outcome,"approval_id":approval_id}),
            )?;
        } else if !resume_local {
            journal.finish(operation_id, "unknown", None)?;
        }
        Ok(())
    };
    match resp_out.action {
        ResponderAction::Reply => {
            let draft_text = resp_out.draft_reply.unwrap_or_default();
            let judge_input = JudgeInput {
                candidate_text: draft_text.clone(),
                recipient_label: resolved_peer.label.clone(),
                tier_name: resolved_peer.tier,
                tier_description: tier_cfg.description.clone(),
                peer_rules: resolved_peer.rules.clone(),
                never_share: policy.never_share.clone(),
                autonomy: resolved_peer.autonomy,
                kind: EvaluationKind::OutboundReply,
            };

            // Layer 1 DLP + Layer 2 Independent Fail-closed Judge (ZERO peer_message!).
            let decision = evaluate_outbound(
                judge_driver,
                policy,
                Some(&resolved_peer),
                &judge_input,
                dlp,
            )
            .await;

            match decision {
                OutboundDecision::Block {
                    violated_rules,
                    reason_ja: _,
                    latency_ms,
                } => {
                    let mut entry =
                        AuditEntry::new("outbound_blocked", "blocked").with_body_hash(&draft_text);
                    entry.peer_pubkey = Some(peer_pubkey.to_string());
                    entry.peer_label = Some(resolved_peer.label.clone());
                    entry.tier = Some(resolved_peer.tier.as_str().to_string());
                    entry.verdict = Some("BLOCK".to_string());
                    entry.rule_refs = violated_rules;
                    entry.latency_ms = Some(latency_ms);
                    let _ = audit.record(&entry);
                    accept(journal, json!({"outcome": "blocked"}))?;
                    report.blocked_or_denied += 1;
                }
                OutboundDecision::AutoSend {
                    verdict,
                    confidence,
                    latency_ms,
                    ..
                } => {
                    let mut send_args = Map::new();
                    send_args.insert("to".into(), Value::from(sender_addr));
                    send_args.insert("message".into(), Value::from(draft_text.as_str()));
                    send_args.insert("reply_to".into(), Value::from(msg_id));
                    send_args.insert("wake".into(), Value::Bool(true));
                    send_args.insert("idempotency_key".into(), Value::from(idempotency_key));

                    journal.finish(operation_id, "submitted", None)?;
                    match mailbox.call("send_message", &send_args) {
                        Ok(_) => {
                            let mut entry = AuditEntry::new("outbound_auto_sent", "sent")
                                .with_body_hash(&draft_text);
                            entry.peer_pubkey = Some(peer_pubkey.to_string());
                            entry.peer_label = Some(resolved_peer.label.clone());
                            entry.tier = Some(resolved_peer.tier.as_str().to_string());
                            entry.verdict = Some(verdict.as_str().to_string());
                            entry.confidence = Some(confidence.as_str().to_string());
                            entry.latency_ms = Some(latency_ms);
                            let _ = audit.record(&entry);
                            accept(journal, json!({"outcome": "auto_sent"}))?;
                            report.auto_replied += 1;
                        }
                        Err(err) => {
                            journal.finish(operation_id, "unknown", None)?;
                            return Err(OrcaError::from(err));
                        }
                    }
                }
                OutboundDecision::AskOwner {
                    verdict,
                    confidence,
                    violated_rules,
                    reason_ja,
                    latency_ms,
                } => {
                    let record = outbox.create_inbound_pending(
                        NewOutboxDraft {
                            peer_pubkey: peer_pubkey.to_string(),
                            peer_label: resolved_peer.label.clone(),
                            tier: resolved_peer.tier.as_str().to_string(),
                            recipient: sender_addr.to_string(),
                            reply_to: Some(msg_id.to_string()),
                            wake: true,
                            idempotency_key,
                            safe_summary: resp_out.safe_summary.clone(),
                            draft_body: Some(draft_text.clone()),
                            judge_verdict: verdict.as_str().to_string(),
                            judge_confidence: confidence.as_str().to_string(),
                            judge_reason_ja: reason_ja.clone(),
                            violated_rules: violated_rules.clone(),
                        },
                        operation_id,
                        notice_target.as_deref(),
                    )?;

                    let preview: String = sanitize_summary(&draft_text, &resolved_peer.label, dlp)
                        .chars()
                        .take(240)
                        .collect();
                    let escalation = EscalationPayload {
                        schema: ESCALATION_SCHEMA.to_string(),
                        approval_id: record.approval_id.clone(),
                        sender_owner_id: sender_owner_id.to_string(),
                        sender_label: resolved_peer.label.clone(),
                        tier: resolved_peer.tier.as_str().to_string(),
                        action: "REPLY".to_string(),
                        safe_summary: record.safe_summary.clone(),
                        draft_preview: Some(preview),
                        judge_verdict: verdict.as_str().to_string(),
                        judge_reason_ja: reason_ja,
                    };

                    if !resume_local {
                        journal.finish(operation_id, "submitted", None)?;
                    }
                    let esc_res = escalator.escalate(&escalation).await;
                    let mut entry = AuditEntry::new(
                        "outbound_pending_approval",
                        if esc_res.is_ok() {
                            "escalated"
                        } else {
                            "error"
                        },
                    )
                    .with_body_hash(&draft_text);
                    entry.peer_pubkey = Some(peer_pubkey.to_string());
                    entry.peer_label = Some(resolved_peer.label.clone());
                    entry.tier = Some(resolved_peer.tier.as_str().to_string());
                    entry.approval_id = Some(record.approval_id.clone());
                    entry.verdict = Some(verdict.as_str().to_string());
                    entry.confidence = Some(confidence.as_str().to_string());
                    entry.rule_refs = violated_rules;
                    entry.latency_ms = Some(latency_ms);
                    let _ = audit.record(&entry);

                    finish_escalation(journal, &record.approval_id, "escalated", esc_res.is_ok())?;
                    esc_res?;
                    report.escalated += 1;
                }
            }
        }
        ResponderAction::NeedsOwner => {
            let record = outbox.create_inbound_pending(
                NewOutboxDraft {
                    peer_pubkey: peer_pubkey.to_string(),
                    peer_label: resolved_peer.label.clone(),
                    tier: resolved_peer.tier.as_str().to_string(),
                    recipient: sender_addr.to_string(),
                    reply_to: Some(msg_id.to_string()),
                    wake: true,
                    idempotency_key,
                    safe_summary: resp_out.safe_summary.clone(),
                    draft_body: None,
                    judge_verdict: "NEEDS_OWNER".to_string(),
                    judge_confidence: JudgeConfidence::High.as_str().to_string(),
                    judge_reason_ja: "公開スナップショット範囲外のためオーナー確認が必要です。"
                        .to_string(),
                    violated_rules: Vec::new(),
                },
                operation_id,
                notice_target.as_deref(),
            )?;

            let escalation = EscalationPayload {
                schema: ESCALATION_SCHEMA.to_string(),
                approval_id: record.approval_id.clone(),
                sender_owner_id: sender_owner_id.to_string(),
                sender_label: resolved_peer.label.clone(),
                tier: resolved_peer.tier.as_str().to_string(),
                action: "NEEDS_OWNER".to_string(),
                safe_summary: record.safe_summary.clone(),
                draft_preview: None,
                judge_verdict: "NEEDS_OWNER".to_string(),
                judge_reason_ja: record.judge_reason_ja.clone(),
            };

            if !resume_local {
                journal.finish(operation_id, "submitted", None)?;
            }
            let esc_res = escalator.escalate(&escalation).await;
            let mut entry = AuditEntry::new(
                "inbound_needs_owner",
                if esc_res.is_ok() {
                    "escalated"
                } else {
                    "error"
                },
            )
            .with_body_hash(body);
            entry.peer_pubkey = Some(peer_pubkey.to_string());
            entry.peer_label = Some(resolved_peer.label.clone());
            entry.tier = Some(resolved_peer.tier.as_str().to_string());
            entry.approval_id = Some(record.approval_id.clone());
            entry.verdict = Some("NEEDS_OWNER".to_string());
            let _ = audit.record(&entry);

            finish_escalation(journal, &record.approval_id, "needs_owner", esc_res.is_ok())?;
            match esc_res {
                Ok(()) => report.escalated += 1,
                Err(err) => {
                    if let Some(tc) = telemetry {
                        let mut ev = TelemetryEvent::new(
                            TelemetryComponent::OrcaDaemon,
                            TelemetryEventKind::DmReceive,
                            TelemetryOutcome::Error,
                        );
                        ev.duration_ms = dm_started.elapsed().as_millis().min(3_600_000) as u64;
                        ev.transport_link = dm_link;
                        tc.record_event_nonblocking(ev);
                        let _ = tc.flush_events_best_effort().await;
                    }
                    return Err(err);
                }
            }
        }
    }
    if let Some(tc) = telemetry {
        let mut ev = TelemetryEvent::new(
            TelemetryComponent::OrcaDaemon,
            TelemetryEventKind::DmReceive,
            TelemetryOutcome::Ok,
        );
        ev.duration_ms = dm_started.elapsed().as_millis().min(3_600_000) as u64;
        ev.transport_link = dm_link;
        tc.record_event_nonblocking(ev);
    }

    Ok(())
}
