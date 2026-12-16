use std::fs::{self, DirBuilder, OpenOptions};
use std::future::Future;
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use waa_core::bootstrap::atomic_write;
use waa_core::validation::{expand_tilde, resolve_path};
use waa_core::{ReasonClient, ReasonError, ReasonTransport};
use waa_mailbox::{
    AdapterKind, AgentMailbox, MailboxBinding, MailboxError, McpServer, McpToolDef, WakeJournal,
    python_json_string_array,
};
use waa_policy::{
    AuditEntry, AuditLog, DlpScanner, EscalationMode, EvaluationKind, JudgeConfidence, JudgeInput,
    JudgeVerdict, LlmDriver, NewOutboxDraft, OutboundDecision, OutboxRecord, OutboxStore,
    PolicyConfig, PolicyError, ProjectionStore, RateLimiter, ResponderAction, ResponderInput,
    TierName, build_driver_from_policy, default_policy_toml, detect_installed_drivers,
    evaluate_outbound, run_responder, sanitize_summary,
};

pub const DEFAULT_ORCA_SESSION: &str = "orca-main";
pub const ESCALATION_SCHEMA: &str = "waa-orca-escalate-v1";
pub const ORCA_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const ORCA_RETRY_INITIAL: Duration = Duration::from_secs(1);
pub const ORCA_RETRY_MAX: Duration = Duration::from_secs(30);

const ORCA_MCP_INSTRUCTIONS: &str = "Scoped owner-bot tools for We Are Agents (Plan 1: Knowledge Projection + Two-Stage Outbox). \
     Use projection_write to publish tier-scoped public summaries and coarse availability only (gated by DLP and independent Judge). \
     Use pending_list to inspect owner-approval items with sanitized summaries. \
     Use propose_reply to submit a reply draft through static DLP and the independent Judge. \
     Approval of pending outbox drafts and editing policy.toml are intentionally unavailable from MCP; only the owner can approve in an interactive terminal.";

#[derive(Debug, Error)]
pub enum OrcaError {
    #[error("{0}")]
    Fatal(String),

    #[error("{0}")]
    Recoverable(String),
}

impl OrcaError {
    pub fn fatal(msg: impl Into<String>) -> Self {
        Self::Fatal(msg.into())
    }

    pub fn recoverable(msg: impl Into<String>) -> Self {
        Self::Recoverable(msg.into())
    }

    pub fn is_recoverable(&self) -> bool {
        matches!(self, Self::Recoverable(_))
    }
}

impl From<PolicyError> for OrcaError {
    fn from(err: PolicyError) -> Self {
        Self::Fatal(err.to_string())
    }
}

impl From<MailboxError> for OrcaError {
    fn from(err: MailboxError) -> Self {
        match err {
            MailboxError::Reason(re) => Self::from(re),
            other => Self::Fatal(other.to_string()),
        }
    }
}

impl From<ReasonError> for OrcaError {
    fn from(err: ReasonError) -> Self {
        if err.is_recoverable_transport() {
            Self::Recoverable("Orca mailbox transport interrupted".to_string())
        } else {
            Self::Fatal(err.to_string())
        }
    }
}

/// Sanitized escalation payload sent to Mode E2 (`orca_needs_you`) webhook or Mode E1 local status.
///
/// SECURITY INVARIANT: Contains ZERO raw peer message body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscalationPayload {
    pub schema: String,
    pub approval_id: String,
    pub sender_owner_id: String,
    pub sender_label: String,
    pub tier: String,
    pub action: String,
    pub safe_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_preview: Option<String>,
    pub judge_verdict: String,
    pub judge_reason_ja: String,
}

/// Transport trait for Mode E2 webhook / Mode E1 local-pull escalation (injectable in tests).
pub trait EscalationTransport: Send + Sync {
    fn escalate<'a>(
        &'a self,
        payload: &'a EscalationPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), OrcaError>> + Send + 'a>>;
}

/// Mode E2 (`orca_needs_you`) Webhook escalator: POSTs sanitized JSON (`waa-orca-escalate-v1`)
/// to the owner's configured Orca Automation webhook URL (`redirect::Policy::none()`).
pub struct WebhookEscalator {
    webhook_url: waa_policy::config::SecretString,
    http: reqwest::Client,
}

impl WebhookEscalator {
    pub fn new(webhook_url: waa_policy::config::SecretString) -> Result<Self, OrcaError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| OrcaError::fatal("Cannot initialize escalation webhook client"))?;
        Ok(Self { webhook_url, http })
    }
}

impl EscalationTransport for WebhookEscalator {
    fn escalate<'a>(
        &'a self,
        payload: &'a EscalationPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), OrcaError>> + Send + 'a>> {
        Box::pin(async move {
            let resp = self
                .http
                .post(self.webhook_url.expose())
                .json(payload)
                .send()
                .await
                .map_err(|_| {
                    OrcaError::recoverable(
                        "Escalation webhook transport interrupted; URL and response omitted",
                    )
                })?;
            let status = resp.status().as_u16();
            if status == 408 || status == 429 || (500..600).contains(&status) {
                return Err(OrcaError::recoverable(
                    "Escalation webhook temporarily unavailable; response omitted",
                ));
            }
            if !(200..300).contains(&status) {
                return Err(OrcaError::fatal(
                    "Escalation webhook rejected the notification; URL and response omitted",
                ));
            }
            Ok(())
        })
    }
}

/// Mode E1 (`local_pull_only`) escalator: writes sanitized status locally (`0600`) and prints
/// a sanitized notice to `stderr`, without touching any remote webhook or bot turn.
pub struct LocalPullEscalator {
    status_file: std::path::PathBuf,
}

impl LocalPullEscalator {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            status_file: state_dir.join("pending-status.json"),
        }
    }
}

impl EscalationTransport for LocalPullEscalator {
    fn escalate<'a>(
        &'a self,
        payload: &'a EscalationPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), OrcaError>> + Send + 'a>> {
        Box::pin(async move {
            let mut bytes = serde_json::to_vec_pretty(payload)
                .map_err(|_| OrcaError::fatal("Cannot serialize local escalation status"))?;
            bytes.push(b'\n');
            atomic_write(&self.status_file, &bytes, 0o600)
                .map_err(|_| OrcaError::fatal("Cannot write local escalation status file"))?;
            eprintln!(
                "waa orca [local_pull_only]: pending approval {} from {} (tier={}); run `waa orca pending` / `waa orca approve {}`.",
                payload.approval_id, payload.sender_label, payload.tier, payload.approval_id
            );
            Ok(())
        })
    }
}

pub fn build_escalator(policy: &PolicyConfig) -> Result<Box<dyn EscalationTransport>, OrcaError> {
    match policy.escalation.mode {
        EscalationMode::LocalPullOnly => Ok(Box::new(LocalPullEscalator::new(&policy.state_dir))),
        EscalationMode::OrcaNeedsYou => match policy.load_escalation_webhook_url()? {
            Some(url) => Ok(Box::new(WebhookEscalator::new(url)?)),
            None => {
                // Gracefully degrade to local pull status if webhook_url_file is not configured yet.
                Ok(Box::new(LocalPullEscalator::new(&policy.state_dir)))
            }
        },
    }
}

fn write_exclusive_0600(path: &Path, content: &[u8]) -> Result<(), OrcaError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| {
            OrcaError::fatal(
                "waa orca init never overwrites existing files; choose a fresh directory",
            )
        })?;
    file.write_all(content)
        .and_then(|_| file.flush())
        .and_then(|_| file.sync_all())
        .map_err(|_| OrcaError::fatal("Failed writing starter Orca configuration file"))
}

/// Initializes an owner-only Orca policy directory with `policy.toml` (`0600`),
/// starter `orca-binding.json`, and copy-paste setup commands for the user's existing bot.
pub fn run_init(directory: &Path, bot_name: Option<&str>) -> Result<Value, OrcaError> {
    let resolved = resolve_path(&expand_tilde(&directory.to_string_lossy()))
        .map_err(|_| OrcaError::fatal("Invalid initialization directory"))?;

    let policy_path = resolved.join("policy.toml");
    let binding_path = resolved.join("orca-binding.json");
    let dlp_path = resolved.join("dlp-deny.txt");
    if policy_path.exists() || binding_path.exists() {
        return Err(OrcaError::fatal(
            "waa orca init never overwrites existing files; choose a fresh directory",
        ));
    }

    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&resolved)
        .map_err(|_| OrcaError::fatal("Cannot create Orca configuration directory"))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(resolved.join("projections"))
        .map_err(|_| OrcaError::fatal("Cannot create projections directory"))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(resolved.join("state"))
        .map_err(|_| OrcaError::fatal("Cannot create state directory"))?;

    let detected = detect_installed_drivers();
    let policy_text = default_policy_toml(&detected, bot_name);
    write_exclusive_0600(&policy_path, policy_text.as_bytes())?;

    let starter_dlp = "# One literal secret/forbidden substring per line (case-insensitive).\n\
                       # Keep this file mode 0600.\n";
    if !dlp_path.exists() {
        write_exclusive_0600(&dlp_path, starter_dlp.as_bytes())?;
    }

    let starter_binding = serde_json::to_string_pretty(&json!({
        "reason_state": "/absolute/path/to/.local/network",
        "workspace": resolved.to_string_lossy(),
        "identity": "/absolute/path/to/identity/profile.json",
    }))
    .unwrap_or_default()
        + "\n";
    write_exclusive_0600(&binding_path, starter_binding.as_bytes())?;

    let bot_display = bot_name.unwrap_or("<YOUR_EXISTING_BOT_NAME>");
    let waa_bin = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "waa".to_string());

    let mcp_cmd = format!(
        "orca bot tools add --bot \"{bot_display}\" --name waa-orca -- \"{waa_bin}\" orca mcp --binding \"{}\" --policy \"{}\"",
        binding_path.display(),
        policy_path.display()
    );
    let webhook_cmd = format!(
        "orca automations create --bot \"{bot_display}\" --name \"waa-needs-you\" \
         --on 'webhook.call where=\"body.schema = {ESCALATION_SCHEMA}\"' \
         --prompt 'Create ONLY a Needs you item with approval_id, sender_label, tier, and safe_summary from the webhook payload using orca bot item add + orca bot item set --status needs-you. Do NOT investigate, execute commands, or send replies automatically.'"
    );
    let daemon_cmd = format!(
        "{waa_bin} orca daemon --binding \"{}\" --policy \"{}\"",
        binding_path.display(),
        policy_path.display()
    );

    Ok(json!({
        "directory": resolved.to_string_lossy(),
        "policy_file": policy_path.to_string_lossy(),
        "binding_file": binding_path.to_string_lossy(),
        "dlp_file": dlp_path.to_string_lossy(),
        "detected_drivers": detected,
        "default_tier": "deny",
        "default_autonomy": "always_ask",
        "next_steps": {
            "1_edit_binding_and_peers": "Set reason_state & identity in orca-binding.json and add trusted peer pubkeys under [peers.<pubkey>] in policy.toml.",
            "2_attach_scoped_mcp_to_existing_bot": mcp_cmd,
            "3_optional_mode_e2_needs_you_webhook": webhook_cmd,
            "4_save_webhook_url_mode_0600": format!("Save the copied webhook URL into {}/escalate-webhook-url (chmod 600) and uncomment webhook_url_file in policy.toml.", resolved.display()),
            "5_run_daemon": daemon_cmd,
        }
    }))
}

/// Validates `policy.toml` and returns a structured diagnostic summary (`waa orca policy check`).
pub fn run_policy_check(policy_path: &Path) -> Result<Value, OrcaError> {
    let policy = PolicyConfig::load(policy_path)?;
    let _dlp = DlpScanner::from_policy(&policy)?;
    let detected = detect_installed_drivers();
    let driver = build_driver_from_policy(&policy)?;
    let webhook_configured = policy.load_escalation_webhook_url()?.is_some();

    let tiers: Vec<&str> = policy.tiers.keys().map(TierName::as_str).collect();
    let peer_count = policy.peers.len();

    Ok(json!({
        "ok": true,
        "policy_file": policy.path.to_string_lossy(),
        "schema": policy.schema,
        "default_tier": policy.default_tier.as_str(),
        "default_autonomy": policy.default_autonomy.as_str(),
        "escalation_mode": policy.escalation.mode.as_str(),
        "escalation_webhook_configured": webhook_configured,
        "detected_cli_drivers": detected,
        "active_llm_drivers": driver.driver_names(),
        "tiers": tiers,
        "peer_count": peer_count,
        "never_share_rules": policy.never_share.len(),
        "max_inbound_bytes": policy.max_inbound_bytes,
        "max_outbound_bytes": policy.max_outbound_bytes,
        "global_wake_limit_per_hour": policy.global_wake_limit_per_hour,
    }))
}

/// Reads projection JSON from a file path or `-` (stdin), gates via Static DLP + Independent Judge,
/// and atomically publishes `projections/<tier>.json`.
pub async fn run_projection_write(
    policy_path: &Path,
    tier_raw: &str,
    input_arg: &str,
) -> Result<Value, OrcaError> {
    let policy = PolicyConfig::load(policy_path)?;
    let tier = TierName::parse_assignable(tier_raw)?;
    let raw_text = if input_arg == "-" {
        let mut buf = String::new();
        io::stdin()
            .take(65536 + 1)
            .read_to_string(&mut buf)
            .map_err(|_| OrcaError::fatal("Failed reading projection JSON from stdin"))?;
        buf
    } else {
        fs::read_to_string(input_arg)
            .map_err(|_| OrcaError::fatal("Cannot read projection input JSON file"))?
    };
    let content: Value = serde_json::from_str(&raw_text)
        .map_err(|_| OrcaError::fatal("Projection input must be valid JSON"))?;

    let driver = build_driver_from_policy(&policy)?;
    let audit = AuditLog::open(&policy.audit_log_path())?;
    let written = ProjectionStore::write_tier(&policy, tier, &content, &driver, &audit).await?;

    Ok(json!({
        "ok": true,
        "tier": tier.as_str(),
        "projection_file": written.to_string_lossy(),
    }))
}

pub fn run_projection_show(policy_path: &Path, tier_raw: &str) -> Result<Value, OrcaError> {
    let policy = PolicyConfig::load(policy_path)?;
    let tier = TierName::parse_assignable(tier_raw)?;
    let loaded = ProjectionStore::load_tier(&policy, tier)?;
    Ok(json!({
        "tier": tier.as_str(),
        "exists": loaded.is_some(),
        "projection": loaded,
    }))
}

fn orca_journal_digest(binding: &MailboxBinding, session: &str, policy: &PolicyConfig) -> String {
    let state = binding.reason_state.to_string_lossy();
    let ws = binding.workspace.to_string_lossy();
    let id = binding
        .identity
        .as_ref()
        .map(|p| p.to_string_lossy())
        .unwrap_or_default();
    let pol = policy.path.to_string_lossy();
    let encoded = python_json_string_array(&[&state, &ws, &id, session, &pol], false);
    hex::encode(Sha256::digest(encoded.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonTickReport {
    pub processed: usize,
    pub auto_replied: usize,
    pub escalated: usize,
    pub blocked_or_denied: usize,
}

/// Processes all newly arriving verified signed messages in one poll cycle:
/// Layer 1 (Ed25519 + replay + WakeJournal + tier ACL + size + rate limit)
/// -> Tool-Zero Responder (ONLY peer's tier projection)
/// -> Layer 1 Static DLP + Layer 2 Independent Fail-closed Judge (ZERO raw peer body!)
/// -> Auto-send OR Two-Stage Outbox + Mode E2/E1 escalation.
#[allow(clippy::too_many_arguments)]
pub async fn daemon_poll_once<R: ReasonTransport>(
    mailbox: &AgentMailbox<R>,
    policy: &PolicyConfig,
    responder_driver: &dyn LlmDriver,
    judge_driver: &dyn LlmDriver,
    journal: &mut WakeJournal,
    rate_limiter: &mut RateLimiter,
    outbox: &mut OutboxStore,
    audit: &AuditLog,
    escalator: &dyn EscalationTransport,
) -> Result<DaemonTickReport, OrcaError> {
    let dlp = DlpScanner::from_policy(policy)?;
    let inbox = mailbox.call("check_inbox", &Map::new())?;
    let messages = inbox
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| OrcaError::fatal("Invalid Orca mailbox inbox response"))?;

    let mut report = DaemonTickReport {
        processed: 0,
        auto_replied: 0,
        escalated: 0,
        blocked_or_denied: 0,
    };

    if messages.is_empty() {
        return Ok(report);
    }

    for msg in messages {
        let Some(msg_id) = msg.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(body) = msg.get("body").and_then(Value::as_str) else {
            continue;
        };
        let Some(sender_addr) = msg.get("from").and_then(Value::as_str) else {
            continue;
        };
        let Some(verified) = msg.get("verified_identity").and_then(Value::as_object) else {
            continue;
        };
        let Some(peer_pubkey) = verified.get("public_key").and_then(Value::as_str) else {
            continue;
        };
        let sender_owner_id = verified
            .get("owner_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");

        // Durable claim BEFORE any LLM call or external side effect.
        let claimed = journal
            .claim(&[msg_id.to_string()], "waa-orca-")
            .map_err(|e| OrcaError::fatal(e.to_string()))?;
        let Some((operation_id, _)) = claimed else {
            // Already handled in an earlier run; ensure it is ACKed if still sitting in inbox.
            ack_single(mailbox, msg_id);
            continue;
        };

        report.processed += 1;
        let resolved_peer = policy.resolve_peer(peer_pubkey);

        // Layer 1a: default_tier / explicit deny -> drop immediately without calling any LLM.
        if resolved_peer.tier.is_deny() {
            let mut entry =
                AuditEntry::new("inbound_denied", "dropped_deny_tier").with_body_hash(body);
            entry.peer_pubkey = Some(peer_pubkey.to_string());
            entry.peer_label = Some(resolved_peer.label.clone());
            entry.tier = Some("deny".to_string());
            let _ = audit.record(&entry);
            let _ = journal.finish(&operation_id, "accepted", Some(&json!({"outcome": "deny"})));
            ack_single(mailbox, msg_id);
            report.blocked_or_denied += 1;
            continue;
        }

        // Layer 1b: inbound size cap.
        if body.len() > policy.max_inbound_bytes {
            let mut entry =
                AuditEntry::new("inbound_rejected", "size_limit_exceeded").with_body_hash(body);
            entry.peer_pubkey = Some(peer_pubkey.to_string());
            entry.peer_label = Some(resolved_peer.label.clone());
            entry.tier = Some(resolved_peer.tier.as_str().to_string());
            let _ = audit.record(&entry);
            let _ = journal.finish(
                &operation_id,
                "accepted",
                Some(&json!({"outcome": "oversize"})),
            );
            ack_single(mailbox, msg_id);
            report.blocked_or_denied += 1;
            continue;
        }

        // Layer 1c: persistent SQLite rate limiter (global + per-peer hourly & burst).
        let tier_cfg = resolved_peer.tier_config.clone().ok_or_else(|| {
            OrcaError::fatal(format!(
                "Tier '{}' missing in policy.toml",
                resolved_peer.tier.as_str()
            ))
        })?;
        if let Err(rate_err) = rate_limiter.check_and_record(
            peer_pubkey,
            tier_cfg.rate_limit_per_hour,
            tier_cfg.effective_burst(),
            policy.global_wake_limit_per_hour,
        ) {
            let mut entry =
                AuditEntry::new("inbound_rate_limited", rate_err.to_string()).with_body_hash(body);
            entry.peer_pubkey = Some(peer_pubkey.to_string());
            entry.peer_label = Some(resolved_peer.label.clone());
            entry.tier = Some(resolved_peer.tier.as_str().to_string());
            let _ = audit.record(&entry);
            let _ = journal.finish(
                &operation_id,
                "accepted",
                Some(&json!({"outcome": "rate_limited"})),
            );
            ack_single(mailbox, msg_id);
            report.blocked_or_denied += 1;
            continue;
        }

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
        let resp_out = run_responder(responder_driver, &responder_input, &dlp, timeout).await;

        let idempotency_key = format!("waa-orca-reply-{msg_id}");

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
                    &dlp,
                )
                .await;

                match decision {
                    OutboundDecision::Block {
                        violated_rules,
                        reason_ja: _,
                        latency_ms,
                    } => {
                        let mut entry = AuditEntry::new("outbound_blocked", "blocked")
                            .with_body_hash(&draft_text);
                        entry.peer_pubkey = Some(peer_pubkey.to_string());
                        entry.peer_label = Some(resolved_peer.label.clone());
                        entry.tier = Some(resolved_peer.tier.as_str().to_string());
                        entry.verdict = Some("BLOCK".to_string());
                        entry.rule_refs = violated_rules;
                        entry.latency_ms = Some(latency_ms);
                        let _ = audit.record(&entry);
                        let _ = journal.finish(
                            &operation_id,
                            "accepted",
                            Some(&json!({"outcome": "blocked"})),
                        );
                        ack_single(mailbox, msg_id);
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
                                let _ = journal.finish(
                                    &operation_id,
                                    "accepted",
                                    Some(&json!({"outcome": "auto_sent"})),
                                );
                                ack_single(mailbox, msg_id);
                                report.auto_replied += 1;
                            }
                            Err(err) => {
                                let _ = journal.finish(&operation_id, "unknown", None);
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
                        let record = outbox.create_pending(NewOutboxDraft {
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
                        })?;

                        let preview: String =
                            sanitize_summary(&draft_text, &resolved_peer.label, &dlp)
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

                        let esc_res = escalator.escalate(&escalation).await;
                        let mut entry = AuditEntry::new("outbound_pending_approval", "escalated")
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

                        match esc_res {
                            Ok(()) => {
                                let _ = journal.finish(
                                    &operation_id,
                                    "accepted",
                                    Some(&json!({
                                        "outcome": "escalated",
                                        "approval_id": record.approval_id,
                                    })),
                                );
                                ack_single(mailbox, msg_id);
                                report.escalated += 1;
                            }
                            Err(err) => {
                                let _ = journal.finish(&operation_id, "unknown", None);
                                return Err(err);
                            }
                        }
                    }
                }
            }
            ResponderAction::NeedsOwner => {
                let record = outbox.create_pending(NewOutboxDraft {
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
                })?;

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

                let esc_res = escalator.escalate(&escalation).await;
                let mut entry =
                    AuditEntry::new("inbound_needs_owner", "escalated").with_body_hash(body);
                entry.peer_pubkey = Some(peer_pubkey.to_string());
                entry.peer_label = Some(resolved_peer.label.clone());
                entry.tier = Some(resolved_peer.tier.as_str().to_string());
                entry.approval_id = Some(record.approval_id.clone());
                entry.verdict = Some("NEEDS_OWNER".to_string());
                let _ = audit.record(&entry);

                match esc_res {
                    Ok(()) => {
                        let _ = journal.finish(
                            &operation_id,
                            "accepted",
                            Some(&json!({
                                "outcome": "needs_owner",
                                "approval_id": record.approval_id,
                            })),
                        );
                        ack_single(mailbox, msg_id);
                        report.escalated += 1;
                    }
                    Err(err) => {
                        let _ = journal.finish(&operation_id, "unknown", None);
                        return Err(err);
                    }
                }
            }
        }
    }

    Ok(report)
}

fn ack_single<R: ReasonTransport>(mailbox: &AgentMailbox<R>, msg_id: &str) {
    let mut args = Map::new();
    args.insert("ids".into(), json!([msg_id]));
    let _ = mailbox.call("ack_messages", &args);
}

/// Runs the persistent `waa orca daemon` (aliases `run`, `wake`) loop with bounded backoff.
pub async fn run_daemon(
    binding_path: &Path,
    policy_path: &Path,
    session: &str,
    once: bool,
) -> Result<(), OrcaError> {
    let binding = MailboxBinding::load(binding_path, "Orca")?;
    if binding.identity.is_none() {
        return Err(OrcaError::fatal(
            "Orca requires a local signed identity profile",
        ));
    }
    let policy = PolicyConfig::load(policy_path)?;
    let driver = build_driver_from_policy(&policy)?;
    let escalator = build_escalator(&policy)?;
    let audit = AuditLog::open(&policy.audit_log_path())?;
    let mut outbox = OutboxStore::open(&policy.outbox_db_path())?;
    let mut rate_limiter = RateLimiter::open(&policy.rate_limit_db_path())?;
    let mut journal = WakeJournal::open(
        &binding.path,
        orca_journal_digest(&binding, session, &policy),
    )
    .map_err(|e| OrcaError::fatal(e.to_string()))?;

    let mut delay = ORCA_RETRY_INITIAL;
    loop {
        let cycle: Result<bool, OrcaError> = async {
            let reason = ReasonClient::connect(&binding.reason_state)?;
            let mailbox = AgentMailbox::new(binding.clone(), session, reason, AdapterKind::Orca)?;
            mailbox.register()?;

            loop {
                // Reload policy.toml on each poll cycle so owner revocations/edits take effect immediately.
                let fresh_policy = PolicyConfig::load(policy_path)?;
                daemon_poll_once(
                    &mailbox,
                    &fresh_policy,
                    &driver,
                    &driver,
                    &mut journal,
                    &mut rate_limiter,
                    &mut outbox,
                    &audit,
                    escalator.as_ref(),
                )
                .await?;
                delay = ORCA_RETRY_INITIAL;
                if once {
                    return Ok(true);
                }
                tokio::select! {
                    _ = tokio::time::sleep(ORCA_POLL_INTERVAL) => {}
                    _ = tokio::signal::ctrl_c() => {
                        return Ok(true);
                    }
                }
            }
        }
        .await;

        match cycle {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(err) if err.is_recoverable() => {
                if once {
                    return Err(err);
                }
                eprintln!(
                    "waa orca daemon transport interrupted; reconnecting after backoff. \
                     Previously admitted notifications remain held."
                );
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = tokio::signal::ctrl_c() => {
                        return Ok(());
                    }
                }
                delay = (delay * 2).min(ORCA_RETRY_MAX);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Builds the scoped stdio MCP server for the user's existing Orca Bot (`waa orca mcp`).
///
/// SECURITY INVARIANT: Exposes ONLY `identity`, `list_team`, `pending_list`, `projection_write`,
/// and `propose_reply`. Physically omits `approve`, `reject`, and any `policy_edit` tool so a
/// compromised bot turn can NEVER self-approve outbox items or modify `policy.toml`.
pub fn create_orca_mcp_server<R: ReasonTransport + 'static>(
    mailbox: Arc<AgentMailbox<R>>,
    policy_path: std::path::PathBuf,
    driver: Arc<dyn LlmDriver>,
    runtime_handle: tokio::runtime::Handle,
) -> Result<McpServer, OrcaError> {
    if !mailbox.has_signed_identity() {
        return Err(OrcaError::fatal(
            "Signed identity is required for waa orca mcp",
        ));
    }
    let initial_policy = PolicyConfig::load(&policy_path)?;
    let outbox = Arc::new(Mutex::new(OutboxStore::open(
        &initial_policy.outbox_db_path(),
    )?));
    let audit = Arc::new(AuditLog::open(&initial_policy.audit_log_path())?);

    let mut server = McpServer::new(
        "we-are-agents-orca",
        env!("CARGO_PKG_VERSION"),
        ORCA_MCP_INSTRUCTIONS,
    );

    // 1. identity
    {
        let mb = Arc::clone(&mailbox);
        server.add_tool(McpToolDef {
            name: "identity".to_string(),
            description: "Read the trusted local owner, agent identity, and local policy."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            handler: Box::new(move |args| mb.call("identity", args).map_err(|e| e.to_string())),
        });
    }

    // 2. list_team
    {
        let mb = Arc::clone(&mailbox);
        server.add_tool(McpToolDef {
            name: "list_team".to_string(),
            description: "Discover team agent addresses (labels are claims until signed)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            handler: Box::new(move |args| mb.call("list_team", args).map_err(|e| e.to_string())),
        });
    }

    // 3. pending_list (read-only sanitized list; NO approval tool exists!)
    {
        let ob = Arc::clone(&outbox);
        server.add_tool(McpToolDef {
            name: "pending_list".to_string(),
            description: "List pending Outbox approvals with sanitized summaries (read-only; approval requires interactive owner CLI)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            handler: Box::new(move |args| {
                if !args.is_empty() {
                    return Err("Unexpected arguments for pending_list".to_string());
                }
                let guard = ob.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
                let items = guard.list_pending().map_err(|e| e.to_string())?;
                Ok(json!({
                    "pending": items,
                    "notice": "Owner must run `waa orca approve <approval_id>` in an interactive terminal to send.",
                }))
            }),
        });
    }

    // 4. projection_write (gated by Static DLP + Independent Judge!)
    {
        let pol_path = policy_path.clone();
        let drv = Arc::clone(&driver);
        let aud = Arc::clone(&audit);
        let rt = runtime_handle.clone();
        server.add_tool(McpToolDef {
            name: "projection_write".to_string(),
            description: "Publish a tier-scoped public knowledge projection JSON after passing static DLP and independent never_share Judge."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tier": {
                        "type": "string",
                        "enum": ["stranger", "colleague", "close_colleague", "full_share"]
                    },
                    "content": { "type": "object" }
                },
                "required": ["tier", "content"],
                "additionalProperties": false
            }),
            handler: Box::new(move |args| {
                let tier_raw = args
                    .get("tier")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing tier".to_string())?;
                let content = args
                    .get("content")
                    .ok_or_else(|| "Missing content".to_string())?;
                let tier = TierName::parse_assignable(tier_raw).map_err(|e| e.to_string())?;
                let policy = PolicyConfig::load(&pol_path).map_err(|e| e.to_string())?;
                let written = rt
                    .block_on(ProjectionStore::write_tier(
                        &policy,
                        tier,
                        content,
                        drv.as_ref(),
                        aud.as_ref(),
                    ))
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "published": true,
                    "tier": tier.as_str(),
                    "projection_file": written.to_string_lossy(),
                }))
            }),
        });
    }

    // 5. propose_reply (routed through Layer 1 DLP + Layer 2 Independent Judge -> Outbox or allowed send)
    {
        let mb = Arc::clone(&mailbox);
        let pol_path = policy_path;
        let drv = driver;
        let ob = outbox;
        let aud = audit;
        let rt = runtime_handle;
        server.add_tool(McpToolDef {
            name: "propose_reply".to_string(),
            description: "Propose a peer message routed through static DLP and the independent Judge into the Two-Stage Outbox (or auto-send only if tier & autonomy allow)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "peer_pubkey": { "type": "string" },
                    "to": { "type": "string" },
                    "message": { "type": "string" },
                    "idempotency_key": { "type": "string" },
                    "reply_to": { "type": ["string", "null"] },
                    "wake": { "type": "boolean", "default": true }
                },
                "required": ["peer_pubkey", "to", "message", "idempotency_key"],
                "additionalProperties": false
            }),
            handler: Box::new(move |args| {
                let peer_pubkey = args
                    .get("peer_pubkey")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing peer_pubkey".to_string())?;
                let to = args
                    .get("to")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing to".to_string())?;
                let message = args
                    .get("message")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing message".to_string())?;
                let idempotency_key = args
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing idempotency_key".to_string())?;
                let reply_to = match args.get("reply_to") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) => Some(s.as_str()),
                    Some(_) => return Err("Invalid reply_to".to_string()),
                };
                let wake = match args.get("wake") {
                    None => true,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => return Err("wake must be a boolean".to_string()),
                };

                let policy = PolicyConfig::load(&pol_path).map_err(|e| e.to_string())?;
                let resolved_peer = policy.resolve_peer(peer_pubkey);
                if resolved_peer.tier.is_deny() {
                    return Err("Peer is denied by policy.toml".to_string());
                }
                let tier_cfg = resolved_peer
                    .tier_config
                    .as_ref()
                    .ok_or_else(|| "Peer tier is undefined in policy.toml".to_string())?;
                if tier_cfg.allowed_reply_only && reply_to.is_none() {
                    return Err(
                        "This peer's tier permits replies only (reply_to is required)".to_string(),
                    );
                }

                let dlp = DlpScanner::from_policy(&policy).map_err(|e| e.to_string())?;
                let judge_input = JudgeInput {
                    candidate_text: message.to_string(),
                    recipient_label: resolved_peer.label.clone(),
                    tier_name: resolved_peer.tier,
                    tier_description: tier_cfg.description.clone(),
                    peer_rules: resolved_peer.rules.clone(),
                    never_share: policy.never_share.clone(),
                    autonomy: resolved_peer.autonomy,
                    kind: EvaluationKind::OutboundReply,
                };

                let decision = rt.block_on(evaluate_outbound(
                    drv.as_ref(),
                    &policy,
                    Some(&resolved_peer),
                    &judge_input,
                    &dlp,
                ));

                match decision {
                    OutboundDecision::Block {
                        violated_rules,
                        reason_ja,
                        latency_ms,
                    } => {
                        let mut entry = AuditEntry::new("mcp_propose_blocked", "blocked")
                            .with_body_hash(message);
                        entry.peer_pubkey = Some(peer_pubkey.to_string());
                        entry.peer_label = Some(resolved_peer.label.clone());
                        entry.tier = Some(resolved_peer.tier.as_str().to_string());
                        entry.verdict = Some("BLOCK".to_string());
                        entry.rule_refs = violated_rules.clone();
                        entry.latency_ms = Some(latency_ms);
                        let _ = aud.record(&entry);
                        Err(format!("Blocked by policy ({reason_ja})"))
                    }
                    OutboundDecision::AutoSend {
                        verdict,
                        confidence,
                        latency_ms,
                        ..
                    } => {
                        let mut send_args = Map::new();
                        send_args.insert("to".into(), Value::from(to));
                        send_args.insert("message".into(), Value::from(message));
                        send_args.insert("idempotency_key".into(), Value::from(idempotency_key));
                        if let Some(rt_id) = reply_to {
                            send_args.insert("reply_to".into(), Value::from(rt_id));
                        }
                        send_args.insert("wake".into(), Value::Bool(wake));
                        let sent = mb.call("send_message", &send_args).map_err(|e| e.to_string())?;

                        let mut entry = AuditEntry::new("mcp_propose_sent", "sent")
                            .with_body_hash(message);
                        entry.peer_pubkey = Some(peer_pubkey.to_string());
                        entry.peer_label = Some(resolved_peer.label.clone());
                        entry.tier = Some(resolved_peer.tier.as_str().to_string());
                        entry.verdict = Some(verdict.as_str().to_string());
                        entry.confidence = Some(confidence.as_str().to_string());
                        entry.latency_ms = Some(latency_ms);
                        let _ = aud.record(&entry);

                        Ok(json!({
                            "status": "sent",
                            "result": sent,
                        }))
                    }
                    OutboundDecision::AskOwner {
                        verdict,
                        confidence,
                        violated_rules,
                        reason_ja,
                        latency_ms,
                    } => {
                        let mut guard = ob.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
                        let safe_summary =
                            sanitize_summary(message, &resolved_peer.label, &dlp);
                        let record = guard
                            .create_pending(NewOutboxDraft {
                                peer_pubkey: peer_pubkey.to_string(),
                                peer_label: resolved_peer.label.clone(),
                                tier: resolved_peer.tier.as_str().to_string(),
                                recipient: to.to_string(),
                                reply_to: reply_to.map(ToString::to_string),
                                wake,
                                idempotency_key: idempotency_key.to_string(),
                                safe_summary,
                                draft_body: Some(message.to_string()),
                                judge_verdict: verdict.as_str().to_string(),
                                judge_confidence: confidence.as_str().to_string(),
                                judge_reason_ja: reason_ja.clone(),
                                violated_rules: violated_rules.clone(),
                            })
                            .map_err(|e| e.to_string())?;

                        let mut entry = AuditEntry::new("mcp_propose_pending", "pending_approval")
                            .with_body_hash(message);
                        entry.peer_pubkey = Some(peer_pubkey.to_string());
                        entry.peer_label = Some(resolved_peer.label.clone());
                        entry.tier = Some(resolved_peer.tier.as_str().to_string());
                        entry.approval_id = Some(record.approval_id.clone());
                        entry.verdict = Some(verdict.as_str().to_string());
                        entry.confidence = Some(confidence.as_str().to_string());
                        entry.rule_refs = violated_rules;
                        entry.latency_ms = Some(latency_ms);
                        let _ = aud.record(&entry);

                        Ok(json!({
                            "status": "pending_approval",
                            "approval_id": record.approval_id,
                            "judge_verdict": verdict.as_str(),
                            "judge_reason_ja": reason_ja,
                            "notice": "Owner must run `waa orca approve <approval_id>` in an interactive terminal.",
                        }))
                    }
                }
            }),
        });
    }

    Ok(server)
}

/// Runs `waa orca mcp --binding <path> --policy <path> [--session <id>]`.
pub fn run_mcp(binding_path: &Path, policy_path: &Path, session: &str) -> Result<(), OrcaError> {
    let binding = MailboxBinding::load(binding_path, "Orca")?;
    let policy = PolicyConfig::load(policy_path)?;
    let driver: Arc<dyn LlmDriver> = Arc::new(build_driver_from_policy(&policy)?);
    let reason = ReasonClient::connect(&binding.reason_state)?;
    let mailbox = Arc::new(AgentMailbox::new(
        binding,
        session,
        reason,
        AdapterKind::Orca,
    )?);
    mailbox.register()?;

    let rt = tokio::runtime::Runtime::new()
        .map_err(|_| OrcaError::fatal("Failed starting async runtime for waa orca mcp"))?;
    let server = create_orca_mcp_server(mailbox, policy.path, driver, rt.handle().clone())?;
    server.run_stdio().map_err(OrcaError::from)
}

/// Lists pending Outbox approval records (`waa orca pending`).
pub fn run_pending(policy_path: &Path) -> Result<Value, OrcaError> {
    let policy = PolicyConfig::load(policy_path)?;
    let outbox = OutboxStore::open(&policy.outbox_db_path())?;
    let pending = outbox.list_pending()?;
    Ok(json!({ "pending": pending }))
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
    R: ReasonTransport,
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

    if !confirm(&record, final_body) {
        return Ok(json!({
            "approved": false,
            "approval_id": approval_id,
            "status": "pending_approval",
        }));
    }

    let idem_key = if record.idempotency_key.is_empty() {
        format!("waa-orca-apr-{}", Uuid::new_v4().simple())
    } else {
        record.idempotency_key.clone()
    };

    let mut send_args = Map::new();
    send_args.insert("to".into(), Value::from(record.recipient.as_str()));
    send_args.insert("message".into(), Value::from(final_body));
    send_args.insert("idempotency_key".into(), Value::from(idem_key));
    if let Some(ref rt_id) = record.reply_to {
        send_args.insert("reply_to".into(), Value::from(rt_id.as_str()));
    }
    send_args.insert("wake".into(), Value::Bool(record.wake));

    let sent = mailbox.call("send_message", &send_args)?;
    let sent_ids: Vec<String> = sent
        .get("ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    outbox.mark_approved_sent(approval_id, &sent_ids)?;

    let mut entry =
        AuditEntry::new("owner_approved_sent", "approved_sent").with_body_hash(final_body);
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
    let reason = ReasonClient::connect(&binding.reason_state)?;
    let mailbox = AgentMailbox::new(binding, session, reason, AdapterKind::Orca)?;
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
    let policy = PolicyConfig::load(policy_path)?;
    let audit = AuditLog::open(&policy.audit_log_path())?;
    let entries = audit.read_recent(limit)?;
    Ok(json!({
        "audit_file": audit.path().to_string_lossy(),
        "entries": entries,
    }))
}
