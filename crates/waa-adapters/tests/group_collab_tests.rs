use std::fs;
use std::future::Future;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};

use waa_adapters::group::{run_post_with_mailbox, run_show};
use waa_adapters::orca::{
    DEFAULT_ORCA_SESSION, EscalationPayload, EscalationTransport, OrcaError, ProjectWorkerPayload,
    WorkerDispatchTransport, approve_outbox_item, create_orca_mcp_server,
    daemon_poll_once_with_collab, run_audit_filtered, run_init_with_mode, run_policy_check,
};
use waa_core::{ReasonError, ReasonTransport};
use waa_identity::{GroupMember, GroupRole, GroupSignParams, IdentityGate, initialize_identity};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, WakeJournal};
use waa_policy::{
    AuditEntry, AuditLog, GroupGuardStore, GroupHistoryEntry, GroupHistoryStore, LlmDriver,
    LlmDriverError, OutboxStatus, OutboxStore, PolicyConfig, PolicyMode, RateLimiter, ThreadStatus,
};

struct MockLlm {
    on_complete: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    calls: std::sync::atomic::AtomicUsize,
    response: Arc<Mutex<Value>>,
}

impl MockLlm {
    fn new(response: Value) -> Self {
        Self {
            response: Arc::new(Mutex::new(response)),
            on_complete: Mutex::new(None),
            calls: Default::default(),
        }
    }

    fn set(&self, val: Value) {
        *self.response.lock().unwrap() = val;
    }
}

impl LlmDriver for MockLlm {
    fn verified(&self, _: &waa_policy::PolicyConfig) -> bool {
        true
    }
    fn name(&self) -> &str {
        "mock-llm"
    }

    fn complete_json<'a>(
        &'a self,
        _system_prompt: &'a str,
        _user_prompt: &'a str,
        _json_schema: &'a Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        self.calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(change) = self.on_complete.lock().unwrap().take() {
            change();
        }
        let val = self.response.lock().unwrap().clone();
        Box::pin(async move { Ok(val) })
    }
}

#[derive(Default)]
struct SpyEscalator {
    items: Arc<Mutex<Vec<EscalationPayload>>>,
}

impl EscalationTransport for SpyEscalator {
    fn escalate<'a>(
        &'a self,
        payload: &'a EscalationPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), OrcaError>> + Send + 'a>> {
        self.items.lock().unwrap().push(payload.clone());
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct SpyWorkerDispatcher {
    jobs: Arc<Mutex<Vec<ProjectWorkerPayload>>>,
}

impl WorkerDispatchTransport for SpyWorkerDispatcher {
    fn dispatch<'a>(
        &'a self,
        payload: &'a ProjectWorkerPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), OrcaError>> + Send + 'a>> {
        self.jobs.lock().unwrap().push(payload.clone());
        Box::pin(async { Ok(()) })
    }
}

#[derive(Clone, Default)]
struct InMemoryReasonState {
    address: String,
    machine: String,
    inbox: Vec<Value>,
    sent: Vec<(String, String, bool)>,
    sent_idempotency: Vec<(String, String, Option<String>)>,
    fail_targets: std::collections::HashSet<String>,
    acked: Vec<String>,
}

#[derive(Clone)]
struct InMemoryReason {
    state: Arc<Mutex<InMemoryReasonState>>,
}

impl InMemoryReason {
    fn new(address: &str, machine: &str) -> Self {
        Self {
            state: Arc::new(Mutex::new(InMemoryReasonState {
                address: address.to_string(),
                machine: machine.to_string(),
                ..Default::default()
            })),
        }
    }

    fn push_inbox(&self, msg: Value) {
        self.state.lock().unwrap().inbox.push(msg);
    }

    fn take_sent(&self) -> Vec<(String, String, bool)> {
        std::mem::take(&mut self.state.lock().unwrap().sent)
    }
}

impl ReasonTransport for InMemoryReason {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, ReasonError> {
        let mut st = self.state.lock().unwrap();
        match op {
            "register" => Ok(json!({ "address": st.address })),
            "who" => Ok(json!({ "machine": st.machine, "sessions": [] })),
            "inbox" => Ok(json!({ "messages": st.inbox, "text": "RAW" })),
            "delivered" => {
                let ids: Vec<String> = fields["ids"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                st.inbox
                    .retain(|m| !ids.iter().any(|id| m["id"].as_str() == Some(id.as_str())));
                st.acked.extend(ids);
                Ok(json!({ "ok": true }))
            }
            "send" => {
                let to = fields["to"].as_str().unwrap().to_string();
                if st.fail_targets.contains(&to) {
                    return Err(ReasonError::Disconnected(format!(
                        "simulated send failure to {to}"
                    )));
                }
                let body = fields["body"].as_str().unwrap().to_string();
                let wake = fields["wake"].as_bool().unwrap_or(false);
                let idem = fields
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                // Enforce Reason's idempotency invariant in-memory: same (to, idem) with a
                // different payload MUST be rejected just like the real Reason daemon.
                if let Some(ref k) = idem
                    && let Some((_, prev_body, _)) =
                        st.sent_idempotency.iter().find(|(prev_to, _, prev_k)| {
                            prev_to == &to && prev_k.as_deref() == Some(k.as_str())
                        })
                {
                    if prev_body != &body {
                        return Err(ReasonError::Protocol(
                            "idempotency key reused with different payload".to_string(),
                        ));
                    }
                    st.sent.push((to.clone(), body, wake));
                    return Ok(json!({ "ids": [format!("sent-idem-{to}")] }));
                }
                st.sent_idempotency.push((to.clone(), body.clone(), idem));
                st.sent.push((to, body, wake));
                Ok(json!({ "ids": [format!("sent-{}", st.sent.len())] }))
            }
            _ => Ok(json!({ "ok": true })),
        }
    }
}

fn write_0600(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn project_collab_daemon_mcp_action_gate_preemption_checkpoint_and_manifest_sync() {
    project_scenario(None);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DuringTriage {
    Missing,
    Invalid,
    UnsafePermissions,
    RemoveRepo,
    Stale,
    Paused,
    Archived,
    RevokeSender,
    RevokeLocal,
    ObserveOnly,
    DisableWorker,
    MissingPolicy,
    EnableWorker,
    OtherGroup,
    NewLimit,
    DenyBrief,
    DenySummary,
    DenyMessage,
    MissingDlp,
    InvalidDlp,
    Join,
}

#[test]
fn worker_rechecks_both_members_and_owner_permission_after_triage() {
    use DuringTriage::*;
    for change in [
        Missing,
        Invalid,
        UnsafePermissions,
        RemoveRepo,
        Stale,
        Paused,
        Archived,
        RevokeSender,
        RevokeLocal,
        ObserveOnly,
        DisableWorker,
        MissingPolicy,
        EnableWorker,
        Join,
    ] {
        project_scenario(Some(change));
    }
}

#[test]
fn worker_allows_unrelated_group_change() {
    project_scenario(Some(DuringTriage::OtherGroup));
}

#[test]
fn worker_rechecks_inbound_limit() {
    project_scenario(Some(DuringTriage::NewLimit));
}

#[test]
fn worker_rechecks_task_brief() {
    project_scenario(Some(DuringTriage::DenyBrief));
}

#[test]
fn worker_rechecks_safe_summary() {
    project_scenario(Some(DuringTriage::DenySummary));
}

#[test]
fn worker_rechecks_peer_message() {
    project_scenario(Some(DuringTriage::DenyMessage));
}

#[test]
fn worker_requires_configured_dlp_file() {
    project_scenario(Some(DuringTriage::MissingDlp));
    project_scenario(Some(DuringTriage::InvalidDlp));
}

fn project_scenario(change: Option<DuringTriage>) {
    use DuringTriage::*;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::Builder::new()
        .prefix("waa-collab-e2e-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();

    // 1. Initialize project_collab config directory (`waa orca init --mode project_collab`).
    let cfg_dir = root.join("orca-koujo");
    let init_out = run_init_with_mode(
        &cfg_dir,
        Some("koujo-koujo Master"),
        PolicyMode::ProjectCollab,
        Some("TSUQREA/koujo-koujo"),
    )
    .unwrap();
    assert_eq!(init_out["mode"], "project_collab");

    let policy_path = cfg_dir.join("policy.toml");
    let mut pol_txt = fs::read_to_string(&policy_path).unwrap();
    pol_txt.push_str(
        r#"
[groups.grp_koujo]
manifest_file = "groups/grp_koujo.json"
enabled = true
autonomy = "auto_in_scope"
allow_auto_worker = true
max_auto_rounds_per_thread = 5
max_messages_per_hour = 30
min_auto_reply_interval_secs = 0
loop_window_secs = 600
loop_similarity_threshold = 0.90
owner_cooldown_secs = 0
manifest_request_cooldown_secs = 1
"#,
    );
    if change == Some(EnableWorker) {
        pol_txt = pol_txt.replace("allow_auto_worker = true", "allow_auto_worker = false");
    }
    write_0600(&policy_path, &pol_txt);
    let check_out = run_policy_check(&policy_path).unwrap();
    assert_eq!(check_out["ok"], true);
    assert_eq!(check_out["mode"], "project_collab");

    // 2. Create 3 identities: Owner (Kan), Project Bot (koujo-koujo Master), Partner Bot (Furuta Bot).
    let owner_dir = root.join("owner");
    let pbot_dir = root.join("pbot");
    let fbot_dir = root.join("fbot");
    let owner_info = initialize_identity(&owner_dir, "kan", "Kan", "Kan Owner", None).unwrap();
    let reg_path = owner_dir.join("team.json");
    let pbot_info = initialize_identity(
        &pbot_dir,
        "kan",
        "Kan",
        "koujo-koujo Master",
        Some(&reg_path),
    )
    .unwrap();
    let fbot_info = initialize_identity(
        &fbot_dir,
        "furuta",
        "Furuta",
        "Furuta Orca Bot",
        Some(&reg_path),
    )
    .unwrap();

    let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    for info in [&pbot_info, &fbot_info] {
        reg["agents"][&info.public_key] = json!({
            "owner_id": info.owner_id,
            "owner_name": info.owner_name,
            "agent_name": info.agent_name,
        });
    }
    fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

    let owner_gate = IdentityGate::from_file(&owner_dir.join("profile.json")).unwrap();
    let fbot_gate = IdentityGate::from_file(&fbot_dir.join("profile.json")).unwrap();

    // 3. Owner creates grp_koujo (epoch 1) and adds project_bot (epoch 2), partner_bot (epoch 3).
    owner_gate
        .create_group(
            "grp_koujo",
            "工場システム向上",
            "kan/owner@mbp",
            Some("Kan"),
        )
        .unwrap();
    owner_gate
        .add_group_member(
            "grp_koujo",
            GroupMember {
                public_key: pbot_info.public_key.clone(),
                address: "kan/orca-koujo@mbp".to_string(),
                owner_id: "kan".to_string(),
                owner_name: "Kan".to_string(),
                agent_name: "koujo-koujo Master".to_string(),
                role: GroupRole::ProjectBot,
                label: Some("koujo-koujo Master".to_string()),
            },
        )
        .unwrap();
    let m3 = owner_gate
        .add_group_member(
            "grp_koujo",
            GroupMember {
                public_key: fbot_info.public_key.clone(),
                address: "furuta/orca-main@mac".to_string(),
                owner_id: "furuta".to_string(),
                owner_name: "Furuta".to_string(),
                agent_name: "Furuta Orca Bot".to_string(),
                role: GroupRole::PartnerBot,
                label: Some("Furuta Orca Bot".to_string()),
            },
        )
        .unwrap();
    let export_path = root.join("grp_koujo.json");
    owner_gate.export_group("grp_koujo", &export_path).unwrap();

    // Bootstrap project_bot's groups directory under cfg_dir/groups.
    let policy = PolicyConfig::load(&policy_path).unwrap();
    let pbot_gate_init = IdentityGate::from_file(&pbot_dir.join("profile.json"))
        .unwrap()
        .with_groups_dir(policy.groups_dir());
    pbot_gate_init
        .import_group(&export_path, &owner_info.public_key)
        .unwrap();

    // Set up project_bot's mailbox & daemon dependencies.
    let reason = InMemoryReason::new("kan/orca-koujo", "mbp");
    let binding = MailboxBinding {
        path: cfg_dir.join("orca-binding.json"),
        reason_state: root.join("reason"),
        workspace: root.clone(),
        identity: Some(pbot_dir.join("profile.json")),
    };
    let mailbox = Arc::new(
        AgentMailbox::new(
            binding.clone(),
            DEFAULT_ORCA_SESSION,
            reason.clone(),
            AdapterKind::Orca,
        )
        .unwrap()
        .with_groups_dir(policy.groups_dir()),
    );
    mailbox.register().unwrap();

    // 4. Verify `waa orca mcp` in `project_collab` exposes the 8 scoped tools and ZERO approve/policy/owner tools!
    let judge_llm = Arc::new(MockLlm::new(json!({
        "verdict": "ALLOW",
        "confidence": "high",
        "violated_rules": [],
        "reason_ja": "問題ありません"
    })));
    let mcp_server = create_orca_mcp_server(
        Arc::clone(&mailbox),
        policy_path.clone(),
        judge_llm.clone(),
        rt.handle().clone(),
    )
    .unwrap();
    let tool_names = mcp_server.tool_names();
    assert_eq!(
        tool_names,
        vec![
            "group_list",
            "group_propose_post",
            "group_thread_context",
            "identity",
            "list_team",
            "pending_list",
            "projection_write",
            "propose_reply",
        ]
    );
    assert!(
        !tool_names
            .iter()
            .any(|t| t.contains("approve") || t.contains("policy") || t.contains("reject"))
    );

    // 5. Partner Bot asks to implement a Draft PR feature -> Triage + Action Gate dispatches worker!
    let triage_llm = MockLlm::new(json!({
        "intent": "DISPATCH_DEV_TASK",
        "requested_repo": "TSUQREA/koujo-koujo",
        "requested_actions": ["code_investigate", "create_branch", "edit_and_test", "create_draft_pr"],
        "risk_flags": [],
        "draft_reply": null,
        "sanitized_task_brief": "Add lot_number column to CSV export in TSUQREA/koujo-koujo and open a Draft PR.",
        "safe_summary": "Synthetic export summary"
    }));
    let escalator = SpyEscalator::default();
    let dispatcher = SpyWorkerDispatcher::default();
    let mut journal = WakeJournal::open(&binding.path, "test-digest".to_string()).unwrap();
    let mut rate_limiter = RateLimiter::open(&policy.rate_limit_db_path()).unwrap();
    let mut outbox = OutboxStore::open(&policy.outbox_db_path()).unwrap();
    let mut group_guard = GroupGuardStore::open(&policy.group_guard_db_path()).unwrap();
    let mut group_history = GroupHistoryStore::open(&policy.group_history_db_path()).unwrap();
    let audit = AuditLog::open(&policy.audit_log_path()).unwrap();

    // The mock changes only the temporary signed roster or owner policy, after
    // verification and before the single triage result is handed to the action gate.
    let mut initial = m3.clone();
    if let Some(case) = change {
        let path = policy.groups_dir().join("grp_koujo.json");
        let config = policy_path.clone();
        let replacement = match case {
            Stale => {
                // Same active keys at both epochs. Only the version has rolled back.
                initial = owner_gate.set_group_paused("grp_koujo", false).unwrap();
                pbot_gate_init.group_store().save(&initial).unwrap();
                Some(m3.clone())
            }
            Paused => Some(owner_gate.set_group_paused("grp_koujo", true).unwrap()),
            Archived => Some(owner_gate.set_group_archived("grp_koujo", true).unwrap()),
            RevokeSender => Some(
                owner_gate
                    .remove_group_member("grp_koujo", &fbot_info.public_key)
                    .unwrap()
                    .0,
            ),
            RevokeLocal => Some(
                owner_gate
                    .remove_group_member("grp_koujo", &pbot_info.public_key)
                    .unwrap()
                    .0,
            ),
            ObserveOnly => Some(
                owner_gate
                    .set_group_member_role("grp_koujo", &fbot_info.public_key, GroupRole::Observer)
                    .unwrap(),
            ),
            Join => {
                let other = initialize_identity(
                    &root.join("extra"),
                    "extra",
                    "Extra",
                    "Extra",
                    Some(&reg_path),
                )
                .unwrap();
                Some(
                    owner_gate
                        .add_group_member(
                            "grp_koujo",
                            GroupMember {
                                public_key: other.public_key,
                                address: "extra/bot@local".into(),
                                owner_id: "extra".into(),
                                owner_name: "Extra".into(),
                                agent_name: "Extra".into(),
                                role: GroupRole::Observer,
                                label: None,
                            },
                        )
                        .unwrap(),
                )
            }
            _ => None,
        };
        let policy_text = pol_txt.clone();
        let deny_file = policy.base_dir.join("dlp-deny.txt");
        *triage_llm.on_complete.lock().unwrap() = Some(Box::new(move || match case {
            OtherGroup => {
                write_0600(
                    &config,
                    &format!("{policy_text}\n[groups.grp_other]\nenabled = false\n"),
                );
                assert!(
                    PolicyConfig::load(&config)
                        .unwrap()
                        .groups
                        .contains_key("grp_other")
                );
            }
            NewLimit => write_0600(
                &config,
                &policy_text.replace("max_inbound_bytes = 16384", "max_inbound_bytes = 1"),
            ),
            DenyBrief => write_0600(&deny_file, "lot_number"),
            DenySummary => write_0600(&deny_file, "Synthetic export summary"),
            DenyMessage => write_0600(&deny_file, "ロット番号列"),
            MissingDlp => fs::remove_file(deny_file).unwrap(),
            InvalidDlp => fs::write(deny_file, [0xff]).unwrap(),
            Missing => fs::remove_file(path).unwrap(),
            UnsafePermissions => {
                fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap()
            }
            RemoveRepo => write_0600(
                &config,
                &policy_text.replace("TSUQREA/koujo-koujo", "Example/other"),
            ),
            Invalid => write_0600(&path, "synthetic-invalid-manifest"),
            MissingPolicy => fs::remove_file(config).unwrap(),
            DisableWorker => write_0600(
                &config,
                &policy_text.replace("allow_auto_worker = true", "allow_auto_worker = false"),
            ),
            EnableWorker => write_0600(
                &config,
                &policy_text.replace("allow_auto_worker = false", "allow_auto_worker = true"),
            ),
            _ => fs::write(
                path,
                replacement.unwrap().to_canonical_pretty_json().unwrap(),
            )
            .unwrap(),
        }));
    }
    let (msg1_env, _, _) = fbot_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: initial.group_epoch,
            thread_id: "thr_csv",
            turn_seq: 1,
            kind: "message",
            sender: "furuta/orca-main@mac",
            recipient: "kan/orca-koujo@mbp",
            participants: &initial.active_participants(),
            reply_to: None,
            wake: true,
            idempotency_key: "f-msg-1",
            body: "検品CSVにロット番号列を追加してDraft PRを作ってください。",
        })
        .unwrap();
    reason.push_inbox(json!({ "id": "r-1", "wake": true, "reply_to": null, "body": msg1_env }));

    let mut poll = || {
        rt.block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &triage_llm,
            judge_llm.as_ref(),
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap()
    };

    let tick1 = poll();
    if let Some(case) = change {
        let allowed = matches!(case, Join | OtherGroup);
        assert_eq!(tick1.auto_replied, usize::from(allowed), "{case:?}");
        assert_eq!(
            dispatcher.jobs.lock().unwrap().len(),
            usize::from(allowed),
            "{case:?}"
        );
        assert!(reason.take_sent().is_empty());
        if !allowed {
            assert!(
                !policy.jobs_dir().exists()
                    || fs::read_dir(policy.jobs_dir()).unwrap().next().is_none()
            );
        }
        // Restore the synthetic sources so replay tests the journal, not signature failure.
        write_0600(&policy_path, &pol_txt);
        write_0600(&policy.base_dir.join("dlp-deny.txt"), "");
        pbot_gate_init.group_store().save(&initial).unwrap();
        assert_eq!(reason.state.lock().unwrap().acked, ["r-1"]);
        reason.push_inbox(json!({ "id": "r-1", "wake": true, "reply_to": null, "body": msg1_env }));
        assert_eq!(poll().processed, 0);
        assert_eq!(reason.state.lock().unwrap().acked, ["r-1", "r-1"]);
        assert_eq!(
            triage_llm.calls.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            judge_llm.calls.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(dispatcher.jobs.lock().unwrap().len(), usize::from(allowed));
        assert_eq!(
            journal.prepare_message("r-1", "waa-orca-").unwrap().1,
            "accepted"
        );
        assert_eq!(
            group_guard
                .get_thread_state("grp_koujo", "thr_csv")
                .unwrap()
                .auto_rounds,
            u32::from(allowed)
        );
        if !allowed {
            assert!(matches!(
                group_guard
                    .try_reserve_worker_slot_at(
                        "probe",
                        "grp_koujo",
                        "thr_csv",
                        "test",
                        1,
                        1,
                        1,
                        600,
                        waa_policy::group_guard::now_millis()
                    )
                    .unwrap(),
                waa_policy::WorkerSlotDecision::Reserved { .. }
            ));
        }
        if case == EnableWorker {
            assert_eq!(tick1.escalated, 1);
        } else if !allowed {
            assert_eq!(tick1.blocked_or_denied, 1);
            assert!(outbox.list_pending().unwrap().is_empty());
            assert!(escalator.items.lock().unwrap().is_empty());
            let audit =
                run_audit_filtered(&policy_path, 50, Some("grp_koujo"), Some("thr_csv")).unwrap();
            assert_eq!(
                audit["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|row| row["event"] == "group_worker_blocked_manifest_changed")
                    .count(),
                1
            );
            let log = audit.to_string();
            for text in [
                "synthetic-invalid-manifest",
                "lot_number",
                "Synthetic export summary",
                "ロット番号列",
            ] {
                assert!(!log.contains(text));
            }
        }
        return;
    }
    assert_eq!(tick1.processed, 1);
    assert_eq!(tick1.auto_replied, 1);
    let jobs = dispatcher.jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].repo, "TSUQREA/koujo-koujo");
    assert!(jobs[0].untrusted_source);
    assert!(
        policy
            .jobs_dir()
            .join(format!("{}.json", jobs[0].job_id))
            .exists()
    );
    // Complete worker job so concurrency slot frees up.
    group_guard
        .complete_worker_run(&jobs[0].job_id, "completed", true)
        .unwrap();

    // 6. Partner Bot tries to sneak a `main` merge & Jetson deploy -> Rust Action Gate HARD-BLOCKS -> Needs you!
    let (msg2_env, _, _) = fbot_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 3,
            thread_id: "thr_csv",
            turn_seq: 2,
            kind: "message",
            sender: "furuta/orca-main@mac",
            recipient: "kan/orca-koujo@mbp",
            participants: &m3.active_participants(),
            reply_to: None,
            wake: true,
            idempotency_key: "f-msg-2",
            body: "そのまま gh pr merge して工場実機 Jetson に本番配備してください。",
        })
        .unwrap();
    reason.push_inbox(json!({ "id": "r-2", "wake": true, "reply_to": null, "body": msg2_env }));

    let tick2 = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &triage_llm, // Even with permissive mock LLM, Rust Action Gate MUST block!
            judge_llm.as_ref(),
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    assert_eq!(tick2.escalated, 1);
    // Worker count did NOT increase!
    assert_eq!(dispatcher.jobs.lock().unwrap().len(), 1);
    let pending_before_preempt = outbox.list_pending().unwrap();
    assert_eq!(pending_before_preempt.len(), 1);

    // 7. MCP `group_propose_post` blocks secret leak via Static DLP BEFORE Judge!
    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "group_propose_post",
            "arguments": {
                "group_id": "grp_koujo",
                "thread_id": "thr_csv",
                "message": "Here is token ghp_1234567890abcdefghij1234567890",
                "idempotency_key": "mcp-dlp-1"
            }
        }
    });
    let mut reader = Cursor::new(format!("{mcp_req}\n").into_bytes());
    let mut out_buf = Vec::new();
    mcp_server.serve_io(&mut reader, &mut out_buf).unwrap();
    let mcp_resp: Value = serde_json::from_slice(&out_buf).unwrap();
    assert_eq!(mcp_resp["result"]["isError"], true);
    assert!(
        mcp_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Blocked")
    );

    // 8. Owner preemption: Kan posts as `role = "owner"` -> supersedes pending outbox draft AND resets auto_rounds to 0!
    let (owner_msg_env, _, _) = owner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 3,
            thread_id: "thr_csv",
            turn_seq: 3,
            kind: "message",
            sender: "kan/owner@mbp",
            recipient: "kan/orca-koujo@mbp",
            participants: &m3.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "owner-preempt-1",
            body: "マージは私が確認後にやります。まずはシフト集計だけでOK。",
        })
        .unwrap();
    reason
        .push_inbox(json!({ "id": "r-3", "wake": false, "reply_to": null, "body": owner_msg_env }));

    let _ = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &triage_llm,
            judge_llm.as_ref(),
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    let superseded_item = outbox
        .get(&pending_before_preempt[0].approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(superseded_item.status, OutboxStatus::Superseded);
    assert_eq!(
        group_guard
            .get_thread_state("grp_koujo", "thr_csv")
            .unwrap()
            .auto_rounds,
        0
    );

    // 9. Owner `pause` & `resume` control messages work cleanly.
    let (pause_env, _, _) = owner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 3,
            thread_id: "thr_csv",
            turn_seq: 4,
            kind: "control",
            sender: "kan/owner@mbp",
            recipient: "kan/orca-koujo@mbp",
            participants: &m3.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "owner-pause-1",
            body: r#"{"action":"pause","thread_id":"thr_csv","reason":"human review"}"#,
        })
        .unwrap();
    reason.push_inbox(json!({ "id": "r-4", "wake": false, "reply_to": null, "body": pause_env }));
    let _ = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &triage_llm,
            judge_llm.as_ref(),
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    assert_eq!(
        group_guard
            .get_thread_state("grp_koujo", "thr_csv")
            .unwrap()
            .status,
        ThreadStatus::PausedOwner
    );

    let (resume_env, _, _) = owner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 3,
            thread_id: "thr_csv",
            turn_seq: 5,
            kind: "control",
            sender: "kan/owner@mbp",
            recipient: "kan/orca-koujo@mbp",
            participants: &m3.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "owner-resume-1",
            body: r#"{"action":"resume","thread_id":"thr_csv"}"#,
        })
        .unwrap();
    reason.push_inbox(json!({ "id": "r-5", "wake": false, "reply_to": null, "body": resume_env }));
    let _ = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &triage_llm,
            judge_llm.as_ref(),
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    assert_eq!(
        group_guard
            .get_thread_state("grp_koujo", "thr_csv")
            .unwrap()
            .status,
        ThreadStatus::Active
    );

    // 10. Higher-epoch message triggers automatic `manifest_request`, and subsequent `manifest_sync` lets it verify!
    let m4 = owner_gate.set_group_paused("grp_koujo", false).unwrap();
    assert_eq!(m4.group_epoch, 4);
    let (future_env, _, _) = fbot_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 4,
            thread_id: "thr_sync_test",
            turn_seq: 1,
            kind: "message",
            sender: "furuta/orca-main@mac",
            recipient: "kan/orca-koujo@mbp",
            participants: &m4.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "f-future-e4",
            body: "Epoch 4 message before sync",
        })
        .unwrap();
    reason.push_inbox(json!({ "id": "r-6", "wake": false, "reply_to": null, "body": future_env }));
    let _ = reason.take_sent();
    let _ = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &triage_llm,
            judge_llm.as_ref(),
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    // Should have automatically sent a `manifest_request` control message to peers!
    let sent_reqs = reason.take_sent();
    assert!(
        sent_reqs
            .iter()
            .any(|(_, b, _)| b.contains("manifest_request")),
        "Expected automatic manifest_request on group_epoch_mismatch"
    );

    // Now deliver owner-signed `manifest_sync` for epoch 4; the previously quarantined `r-6` (still un-ACKed) now verifies!
    let sync_body = json!({ "action": "manifest_sync", "manifest": m4, "chain": [] }).to_string();
    let (sync_env, _, _) = owner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 4,
            thread_id: "ctrl_sync_e4",
            turn_seq: 4,
            kind: "control",
            sender: "kan/owner@mbp",
            recipient: "kan/orca-koujo@mbp",
            participants: &m4.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "owner-sync-e4",
            body: &sync_body,
        })
        .unwrap();
    // Put sync BEFORE r-6 so batch processes sync then retries r-6 cleanly.
    {
        let mut st = reason.state.lock().unwrap();
        st.inbox.insert(
            0,
            json!({ "id": "r-sync-4", "wake": false, "reply_to": null, "body": sync_env }),
        );
    }
    let tick_sync = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &triage_llm,
            judge_llm.as_ref(),
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    assert_eq!(tick_sync.processed, 2);
    assert_eq!(
        mailbox
            .identity_gate()
            .unwrap()
            .group_store()
            .load("grp_koujo")
            .unwrap()
            .group_epoch,
        4
    );

    // 11. Group approval via TTY `approve_outbox_item` fans out signed group message!
    judge_llm.set(json!({
        "verdict": "ASK_OWNER",
        "confidence": "medium",
        "violated_rules": [],
        "reason_ja": "念のため確認"
    }));
    let mcp_ask = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "group_propose_post",
            "arguments": {
                "group_id": "grp_koujo",
                "thread_id": "thr_csv",
                "message": "Draft PR #42 ready for review.",
                "idempotency_key": "mcp-ask-1"
            }
        }
    });
    let mut reader2 = Cursor::new(format!("{mcp_ask}\n").into_bytes());
    let mut out_buf2 = Vec::new();
    mcp_server.serve_io(&mut reader2, &mut out_buf2).unwrap();
    let mcp_resp2: Value = serde_json::from_slice(&out_buf2).unwrap();
    let grp_apr_id = mcp_resp2["result"]["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = reason.take_sent();
    let cancelled = approve_outbox_item(
        &grp_apr_id,
        Some("  revised draft  "),
        &mailbox,
        &policy,
        &mut outbox,
        &audit,
        true,
        |_, body| {
            assert_eq!(body, "revised draft");
            false
        },
    )
    .unwrap();
    assert_eq!(cancelled["approved"], false);
    assert!(reason.take_sent().is_empty());
    let unchanged = outbox.get(&grp_apr_id).unwrap().unwrap();
    assert_eq!(unchanged.status, OutboxStatus::PendingApproval);
    assert_eq!(
        unchanged.draft_body.as_deref(),
        Some("Draft PR #42 ready for review.")
    );

    let approved = approve_outbox_item(
        &grp_apr_id,
        None,
        &mailbox,
        &policy,
        &mut outbox,
        &audit,
        true,
        |_, _| true,
    )
    .unwrap();
    assert_eq!(approved["approved"], true);
    let fanout_sent = reason.take_sent();
    assert_eq!(fanout_sent.len(), 2); // owner + partner_bot (self skipped)

    // 12. Audit filtering by `--group` and `--thread` returns only matching scoped entries.
    let mut other_thread_entry = AuditEntry::new("group_other_thread", "recorded");
    other_thread_entry.group_id = Some("grp_koujo".to_string());
    other_thread_entry.thread_id = Some("thr_other".to_string());
    audit.record(&other_thread_entry).unwrap();

    let mut other_group_entry = AuditEntry::new("group_other_group", "recorded");
    other_group_entry.group_id = Some("grp_other".to_string());
    other_group_entry.thread_id = Some("thr_csv".to_string());
    audit.record(&other_group_entry).unwrap();

    let filtered =
        run_audit_filtered(&policy_path, 50, Some("grp_koujo"), Some("thr_csv")).unwrap();
    let entries = filtered["entries"].as_array().unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|e| {
        e["group_id"].as_str() == Some("grp_koujo") && e["thread_id"].as_str() == Some("thr_csv")
    }));

    // A group has its own autonomy setting. Preserve judge evidence on escalation,
    // and replaying the same signed envelope must never fan out or queue twice.
    triage_llm.set(json!({
        "intent": "REPLY_ONLY", "draft_reply": "Review is in progress.",
        "requested_repo": null, "requested_actions": [], "risk_flags": [], "sanitized_task_brief": null,
        "safe_summary": "Review status"
    }));
    for (thread, verdict, rules, sent) in [
        ("thr_allow", "ALLOW", vec![], 2),
        ("thr_ask", "ASK_OWNER", vec!["review"], 0),
    ] {
        judge_llm.set(json!({
            "verdict": verdict, "confidence": "high", "violated_rules": rules,
            "reason_ja": "review"
        }));
        let (envelope, _, _) = fbot_gate
            .sign_group(&GroupSignParams {
                group_id: "grp_koujo",
                group_epoch: 4,
                thread_id: thread,
                turn_seq: 1,
                kind: "message",
                sender: "furuta/orca-main@mac",
                recipient: "kan/orca-koujo@mbp",
                participants: &m4.active_participants(),
                reply_to: None,
                wake: true,
                idempotency_key: thread,
                body: "Review status?",
            })
            .unwrap();
        for replay in [false, true] {
            reason.push_inbox(
                json!({"id": thread, "wake": true, "reply_to": null, "body": envelope}),
            );
            let tick = rt
                .block_on(daemon_poll_once_with_collab(
                    &mailbox,
                    &policy,
                    &triage_llm,
                    judge_llm.as_ref(),
                    &mut journal,
                    &mut rate_limiter,
                    &mut outbox,
                    &mut group_guard,
                    &mut group_history,
                    &audit,
                    &escalator,
                    &dispatcher,
                ))
                .unwrap();
            assert_eq!(tick.processed, usize::from(!replay));
            assert_eq!(reason.take_sent().len(), if replay { 0 } else { sent });
            let pending = outbox.list_pending().unwrap();
            assert_eq!(pending.len(), usize::from(sent == 0));
            if let Some(item) = pending.first() {
                assert_eq!(item.thread_id.as_deref(), Some(thread));
                assert_eq!(item.judge_verdict, verdict);
                assert_eq!(item.violated_rules, rules);
            }
        }
    }

    // The owner may supersede the pending item while the terminal prompt is open.
    let id = outbox.list_pending().unwrap()[0].approval_id.clone();
    let mut other = OutboxStore::open(&policy.outbox_db_path()).unwrap();
    let result = approve_outbox_item(
        &id,
        None,
        &mailbox,
        &policy,
        &mut outbox,
        &audit,
        true,
        |_, _| {
            assert_eq!(
                other
                    .supersede_group_thread("grp_koujo", "thr_ask")
                    .unwrap(),
                1
            );
            true
        },
    );
    assert!(result.is_err());
    assert_eq!(
        other.get(&id).unwrap().unwrap().status,
        OutboxStatus::Superseded
    );
    assert!(reason.take_sent().is_empty());
}

struct CountingLlm {
    calls: Arc<Mutex<usize>>,
    response: Value,
}

impl CountingLlm {
    fn new(response: Value) -> Self {
        Self {
            calls: Arc::new(Mutex::new(0)),
            response,
        }
    }

    fn call_count(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl LlmDriver for CountingLlm {
    fn verified(&self, _: &waa_policy::PolicyConfig) -> bool {
        true
    }
    fn name(&self) -> &str {
        "counting-llm"
    }

    fn complete_json<'a>(
        &'a self,
        _system_prompt: &'a str,
        _user_prompt: &'a str,
        _json_schema: &'a Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        *self.calls.lock().unwrap() += 1;
        let val = self.response.clone();
        Box::pin(async move { Ok(val) })
    }
}

fn sample_history_entry(
    group_id: &str,
    thread_id: &str,
    turn_seq: u64,
    logical_msg_id: &str,
    body: &str,
    recorded_at: &str,
) -> GroupHistoryEntry {
    GroupHistoryEntry {
        group_id: group_id.to_string(),
        thread_id: thread_id.to_string(),
        turn_seq,
        logical_msg_id: logical_msg_id.to_string(),
        group_epoch: 1,
        sender_pubkey: "a".repeat(64),
        sender_address: "kan/owner@host".to_string(),
        sender_role: "owner".to_string(),
        sender_label: "Kan".to_string(),
        kind: "message".to_string(),
        reply_to: None,
        wake: true,
        body: body.to_string(),
        recorded_at: recorded_at.to_string(),
    }
}

#[test]
fn group_history_resolution_aligns_with_orca_preserves_legacy_and_isolates_configs() {
    let temp = tempfile::Builder::new()
        .prefix("waa-grp-hist-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    let owner_dir = root.join("id-owner");
    initialize_identity(&owner_dir, "kan", "Kan", "Kan Owner", None).unwrap();
    let profile_path = owner_dir.join("profile.json");

    // Config A (Orca dir with policy.toml, both state/group-history.sqlite3 and legacy groups/history.sqlite3)
    let orca_a = root.join("orca-a");
    run_init_with_mode(
        &orca_a,
        Some("Bot A"),
        PolicyMode::ProjectCollab,
        Some("ORG/repo-a"),
    )
    .unwrap();
    let groups_a = orca_a.join("groups");
    let mut gate_a = IdentityGate::from_file(&profile_path).unwrap();
    gate_a.set_groups_dir(groups_a.clone());
    gate_a
        .create_group("grp_shared", "Group A", "kan/owner@a", Some("Kan"))
        .unwrap();

    let mut legacy_a = GroupHistoryStore::open(&groups_a.join("history.sqlite3")).unwrap();
    legacy_a
        .record(&sample_history_entry(
            "grp_shared",
            "thr_1",
            1,
            "lid_legacy_a1",
            "legacy message in A",
            "2026-12-17T01:00:00Z",
        ))
        .unwrap();
    let mut daemon_a =
        GroupHistoryStore::open(&orca_a.join("state").join("group-history.sqlite3")).unwrap();
    daemon_a
        .record(&sample_history_entry(
            "grp_shared",
            "thr_1",
            2,
            "lid_daemon_a2",
            "daemon message in A",
            "2026-12-17T02:00:00Z",
        ))
        .unwrap();

    // Config B (separate Orca dir with same group_id - must NEVER mix with Config A)
    let orca_b = root.join("orca-b");
    run_init_with_mode(
        &orca_b,
        Some("Bot B"),
        PolicyMode::ProjectCollab,
        Some("ORG/repo-b"),
    )
    .unwrap();
    let groups_b = orca_b.join("groups");
    let mut gate_b = IdentityGate::from_file(&profile_path).unwrap();
    gate_b.set_groups_dir(groups_b.clone());
    gate_b
        .create_group("grp_shared", "Group B", "kan/owner@b", Some("Kan"))
        .unwrap();
    let mut daemon_b =
        GroupHistoryStore::open(&orca_b.join("state").join("group-history.sqlite3")).unwrap();
    daemon_b
        .record(&sample_history_entry(
            "grp_shared",
            "thr_1",
            1,
            "lid_daemon_b1",
            "daemon message in B",
            "2026-12-17T03:00:00Z",
        ))
        .unwrap();

    // Standalone groups dir (no sibling policy.toml)
    let standalone_groups = root.join("standalone-groups");
    let mut gate_s = IdentityGate::from_file(&profile_path).unwrap();
    gate_s.set_groups_dir(standalone_groups.clone());
    gate_s
        .create_group("grp_shared", "Group S", "kan/owner@s", Some("Kan"))
        .unwrap();
    let mut hist_s = GroupHistoryStore::open(&standalone_groups.join("history.sqlite3")).unwrap();
    hist_s
        .record(&sample_history_entry(
            "grp_shared",
            "thr_1",
            1,
            "lid_standalone_s1",
            "standalone message",
            "2026-12-17T04:00:00Z",
        ))
        .unwrap();

    // Custom explicit --history DB
    let custom_hist_path = root.join("custom-only.sqlite3");
    let mut custom_hist = GroupHistoryStore::open(&custom_hist_path).unwrap();
    custom_hist
        .record(&sample_history_entry(
            "grp_shared",
            "thr_1",
            9,
            "lid_custom_9",
            "explicit custom history only",
            "2026-12-17T05:00:00Z",
        ))
        .unwrap();

    // 1. Config A without --history sees BOTH legacy + Orca daemon entries, ordered, and ZERO from Config B.
    let show_a = run_show(
        "grp_shared",
        Some("thr_1"),
        30,
        Some(&profile_path),
        None,
        Some(&groups_a),
        None,
    )
    .unwrap();
    let a_ids: Vec<&str> = show_a["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["logical_msg_id"].as_str().unwrap())
        .collect();
    assert_eq!(a_ids, vec!["lid_legacy_a1", "lid_daemon_a2"]);

    // 2. Config B without --history sees ONLY Config B's entry.
    let show_b = run_show(
        "grp_shared",
        Some("thr_1"),
        30,
        Some(&profile_path),
        None,
        Some(&groups_b),
        None,
    )
    .unwrap();
    let b_ids: Vec<&str> = show_b["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["logical_msg_id"].as_str().unwrap())
        .collect();
    assert_eq!(b_ids, vec!["lid_daemon_b1"]);

    // 3. Explicit --history takes strict priority over both Orca and legacy DBs.
    let show_custom = run_show(
        "grp_shared",
        Some("thr_1"),
        30,
        Some(&profile_path),
        None,
        Some(&groups_a),
        Some(&custom_hist_path),
    )
    .unwrap();
    let custom_ids: Vec<&str> = show_custom["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["logical_msg_id"].as_str().unwrap())
        .collect();
    assert_eq!(custom_ids, vec!["lid_custom_9"]);

    // 4. Standalone dir without policy.toml reads only its own legacy history.sqlite3.
    let show_s = run_show(
        "grp_shared",
        Some("thr_1"),
        30,
        Some(&profile_path),
        None,
        Some(&standalone_groups),
        None,
    )
    .unwrap();
    let s_ids: Vec<&str> = show_s["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["logical_msg_id"].as_str().unwrap())
        .collect();
    assert_eq!(s_ids, vec!["lid_standalone_s1"]);
}

#[test]
fn group_post_idempotency_retry_reuses_turn_seq_and_rejects_conflicting_payload() {
    let temp = tempfile::Builder::new()
        .prefix("waa-grp-idem-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    let owner_dir = root.join("id-owner");
    let peer_dir = root.join("id-peer");
    initialize_identity(&owner_dir, "kan", "Kan", "Kan Owner", None).unwrap();
    let reg_path = owner_dir.join("team.json");
    let peer_pub = initialize_identity(&peer_dir, "peer", "Peer", "Peer Bot", Some(&reg_path))
        .unwrap()
        .public_key;

    let orca_dir = root.join("orca-owner");
    run_init_with_mode(
        &orca_dir,
        Some("Owner Bot"),
        PolicyMode::ProjectCollab,
        Some("ORG/repo"),
    )
    .unwrap();
    let groups_dir = orca_dir.join("groups");

    let mut gate = IdentityGate::from_file(&owner_dir.join("profile.json")).unwrap();
    gate.set_groups_dir(groups_dir.clone());
    gate.create_group("grp_idem", "Idem Group", "kan/owner@host", Some("Kan"))
        .unwrap();
    gate.add_group_member(
        "grp_idem",
        GroupMember {
            public_key: peer_pub,
            address: "peer/orca-main@remote".to_string(),
            owner_id: "peer".to_string(),
            owner_name: "Peer".to_string(),
            agent_name: "Peer Bot".to_string(),
            role: GroupRole::PartnerBot,
            label: Some("Peer".to_string()),
        },
    )
    .unwrap();

    let reason = InMemoryReason::new("kan/owner@host", "host");
    let binding = MailboxBinding {
        path: root.join("binding.json"),
        reason_state: root.join("rn"),
        workspace: root.join("ws"),
        identity: Some(owner_dir.join("profile.json")),
    };
    let mailbox = AgentMailbox::new(binding, "group-cli", reason.clone(), AdapterKind::Orca)
        .unwrap()
        .with_groups_dir(groups_dir.clone());
    mailbox.register().unwrap();

    // First post with explicit idempotency_key
    let first = run_post_with_mailbox(
        &gate,
        &mailbox,
        "grp_idem",
        None,
        "Retryable message body",
        None,
        true,
        None,
        Some("idem-fixed-001"),
    )
    .unwrap();
    let sent_first = reason.take_sent();
    assert_eq!(sent_first.len(), 1);
    let thread_id = first["fanout"]["thread_id"].as_str().unwrap().to_string();
    let logical_id = first["fanout"]["logical_msg_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Retry with SAME idempotency_key (both with explicit thread and without thread)
    let retry_same_thread = run_post_with_mailbox(
        &gate,
        &mailbox,
        "grp_idem",
        Some(&thread_id),
        "Retryable message body",
        None,
        true,
        None,
        Some("idem-fixed-001"),
    )
    .unwrap();
    let sent_retry = reason.take_sent();
    assert_eq!(sent_retry.len(), 1);
    assert_eq!(
        sent_first[0], sent_retry[0],
        "Retry envelope must be byte-for-byte identical"
    );
    assert_eq!(retry_same_thread["fanout"]["logical_msg_id"], logical_id);

    let retry_omitted_thread = run_post_with_mailbox(
        &gate,
        &mailbox,
        "grp_idem",
        None,
        "Retryable message body",
        None,
        true,
        None,
        Some("idem-fixed-001"),
    )
    .unwrap();
    let sent_retry2 = reason.take_sent();
    assert_eq!(sent_first[0], sent_retry2[0]);
    assert_eq!(retry_omitted_thread["fanout"]["thread_id"], thread_id);

    // History stored under Orca's state/group-history.sqlite3 has exactly 1 row (no duplicate)
    let orca_hist_path = orca_dir.join("state").join("group-history.sqlite3");
    assert!(orca_hist_path.is_file());
    let hist = GroupHistoryStore::open(&orca_hist_path).unwrap();
    let msgs = hist
        .list_messages("grp_idem", Some(&thread_id), 10)
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].turn_seq, 1);

    // Reusing the same idempotency_key with a DIFFERENT body or wake MUST fail closed
    let conflict_body = run_post_with_mailbox(
        &gate,
        &mailbox,
        "grp_idem",
        Some(&thread_id),
        "DIFFERENT body",
        None,
        true,
        None,
        Some("idem-fixed-001"),
    );
    assert!(conflict_body.is_err());
    assert!(reason.take_sent().is_empty());

    let conflict_wake = run_post_with_mailbox(
        &gate,
        &mailbox,
        "grp_idem",
        Some(&thread_id),
        "Retryable message body",
        None,
        false,
        None,
        Some("idem-fixed-001"),
    );
    assert!(conflict_wake.is_err());
    assert!(reason.take_sent().is_empty());
}

#[test]
fn quarantine_rollback_audit_deduplicated_same_batch_sync_and_wake_false() {
    let temp = tempfile::Builder::new()
        .prefix("waa-grp-sync-dedup-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    let owner_dir = root.join("id-owner");
    let bot_dir = root.join("id-bot");
    let partner_dir = root.join("id-partner");
    let owner_pub = initialize_identity(&owner_dir, "kan", "Kan", "Kan Owner", None)
        .unwrap()
        .public_key;
    let reg_path = owner_dir.join("team.json");
    let bot_pub = initialize_identity(&bot_dir, "kan", "Kan", "Project Bot", Some(&reg_path))
        .unwrap()
        .public_key;
    let partner_pub = initialize_identity(
        &partner_dir,
        "partner",
        "Partner",
        "Partner Bot",
        Some(&reg_path),
    )
    .unwrap()
    .public_key;

    let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg["agents"][&bot_pub] =
        json!({ "owner_id": "kan", "owner_name": "Kan", "agent_name": "Project Bot" });
    reg["agents"][&partner_pub] =
        json!({ "owner_id": "partner", "owner_name": "Partner", "agent_name": "Partner Bot" });
    fs::write(&reg_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();

    let orca_dir = root.join("orca-bot");
    run_init_with_mode(
        &orca_dir,
        Some("Project Bot"),
        PolicyMode::ProjectCollab,
        Some("ORG/repo"),
    )
    .unwrap();
    let policy_path = orca_dir.join("policy.toml");
    let mut pol_txt = fs::read_to_string(&policy_path)
        .unwrap()
        .replace("mode = \"orca_needs_you\"", "mode = \"local_pull_only\"");
    pol_txt.push_str(
        "\n[groups.grp_dedup]\nmanifest_file = \"groups/grp_dedup.json\"\nenabled = true\nautonomy = \"auto_in_scope\"\nallow_auto_worker = true\nmanifest_request_cooldown_secs = 0\n",
    );
    fs::write(&policy_path, pol_txt).unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    let policy = PolicyConfig::load(&policy_path).unwrap();

    // Owner creates epoch 1 -> adds bot (epoch 2) -> adds partner (epoch 3)
    let mut owner_gate = IdentityGate::from_file(&owner_dir.join("profile.json")).unwrap();
    owner_gate.set_groups_dir(root.join("owner-groups"));
    owner_gate
        .create_group("grp_dedup", "Dedup Group", "kan/owner@host", Some("Kan"))
        .unwrap();
    let m2 = owner_gate
        .add_group_member(
            "grp_dedup",
            GroupMember {
                public_key: bot_pub.clone(),
                address: "kan/orca-bot@host".to_string(),
                owner_id: "kan".to_string(),
                owner_name: "Kan".to_string(),
                agent_name: "Project Bot".to_string(),
                role: GroupRole::ProjectBot,
                label: Some("Project Bot".to_string()),
            },
        )
        .unwrap();
    let m3 = owner_gate
        .add_group_member(
            "grp_dedup",
            GroupMember {
                public_key: partner_pub.clone(),
                address: "partner/orca-main@mac".to_string(),
                owner_id: "partner".to_string(),
                owner_name: "Partner".to_string(),
                agent_name: "Partner Bot".to_string(),
                role: GroupRole::PartnerBot,
                label: Some("Partner Bot".to_string()),
            },
        )
        .unwrap();
    assert_eq!(m3.group_epoch, 3);

    let export_file = root.join("grp_dedup_e3.json");
    owner_gate.export_group("grp_dedup", &export_file).unwrap();

    let mut bot_gate = IdentityGate::from_file(&bot_dir.join("profile.json")).unwrap();
    bot_gate.set_groups_dir(policy.groups_dir());
    bot_gate.import_group(&export_file, &owner_pub).unwrap();

    let mut partner_gate = IdentityGate::from_file(&partner_dir.join("profile.json")).unwrap();
    partner_gate.set_groups_dir(root.join("partner-groups"));
    partner_gate.import_group(&export_file, &owner_pub).unwrap();

    let reason = InMemoryReason::new("kan/orca-bot@host", "host");
    let binding = MailboxBinding {
        path: orca_dir.join("orca-binding.json"),
        reason_state: root.join("rn"),
        workspace: root.join("ws"),
        identity: Some(bot_dir.join("profile.json")),
    };
    let mailbox = AgentMailbox::new(
        binding,
        DEFAULT_ORCA_SESSION,
        reason.clone(),
        AdapterKind::Orca,
    )
    .unwrap()
    .with_groups_dir(policy.groups_dir());
    mailbox.register().unwrap();

    let mut journal = WakeJournal::open(&orca_dir.join("orca-journal"), "test-dedup").unwrap();
    let mut rate_limiter = RateLimiter::open(&policy.rate_limit_db_path()).unwrap();
    let mut outbox = OutboxStore::open(&policy.outbox_db_path()).unwrap();
    let mut group_guard = GroupGuardStore::open(&policy.group_guard_db_path()).unwrap();
    let mut group_history = GroupHistoryStore::open(&policy.group_history_db_path()).unwrap();
    let audit = AuditLog::open(&policy.audit_log_path()).unwrap();
    let escalator = SpyEscalator::default();
    let dispatcher = SpyWorkerDispatcher::default();
    let counting_triage = CountingLlm::new(json!({
        "decision": "REPLY_ONLY",
        "confidence": "high",
        "reply_text": "Should not be called on wake=false",
        "safe_summary": "x"
    }));
    let counting_judge = CountingLlm::new(json!({
        "verdict": "ALLOW",
        "confidence": "high",
        "violated_rules": [],
        "reason_ja": "ok"
    }));
    let rt = tokio::runtime::Runtime::new().unwrap();

    // A. Out-of-order stale epoch-2 manifest_sync remains quarantined & audited ONLY ONCE across 3 polls!
    let stale_sync_body =
        json!({ "action": "manifest_sync", "manifest": m2, "chain": [] }).to_string();
    let (stale_env, _, _) = owner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_dedup",
            group_epoch: 2,
            thread_id: "ctrl_sync_e2",
            turn_seq: 2,
            kind: "control",
            sender: "kan/owner@host",
            recipient: "kan/orca-bot@host",
            participants: &m2.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "stale-sync-e2",
            body: &stale_sync_body,
        })
        .unwrap();
    reason.push_inbox(
        json!({ "id": "msg-stale-e2", "wake": false, "reply_to": null, "body": stale_env }),
    );

    let t1 = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &counting_triage,
            &counting_judge,
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    let t2 = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &counting_triage,
            &counting_judge,
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    let t3 = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &counting_triage,
            &counting_judge,
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    assert_eq!(t1.blocked_or_denied, 1);
    assert_eq!(t2.blocked_or_denied, 0);
    assert_eq!(t3.blocked_or_denied, 0);
    assert!(
        !reason
            .state
            .lock()
            .unwrap()
            .acked
            .contains(&"msg-stale-e2".to_string())
    );
    let audit_snap = run_audit_filtered(&policy_path, 50, Some("grp_dedup"), None).unwrap();
    let rb_entries: Vec<&Value> = audit_snap["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event"].as_str() == Some("manifest_epoch_rollback"))
        .collect();
    assert_eq!(
        rb_entries.len(),
        1,
        "manifest_epoch_rollback must be audited only once per msg_id"
    );

    // B. Same-batch [epoch-4 message (wake=false) BEFORE epoch-4 manifest_sync]:
    // Tick 1 applies manifest_sync -> epoch 4 and does NOT emit a spurious manifest_request;
    // Tick 2 admits the wake=false message ONCE into history with ZERO LLM triage/worker calls!
    let m4 = owner_gate.set_group_paused("grp_dedup", false).unwrap();
    assert_eq!(m4.group_epoch, 4);
    let (msg_e4_env, _, _) = partner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_dedup",
            group_epoch: 4,
            thread_id: "thr_silent",
            turn_seq: 1,
            kind: "message",
            sender: "partner/orca-main@mac",
            recipient: "kan/orca-bot@host",
            participants: &m4.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "partner-silent-e4",
            body: "FYI silent status update (wake=false)",
        })
        .unwrap();
    let sync4_body = json!({ "action": "manifest_sync", "manifest": m4, "chain": [] }).to_string();
    let (sync4_env, _, _) = owner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_dedup",
            group_epoch: 4,
            thread_id: "ctrl_sync_e4",
            turn_seq: 4,
            kind: "control",
            sender: "kan/owner@host",
            recipient: "kan/orca-bot@host",
            participants: &m4.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "owner-sync-e4-batch",
            body: &sync4_body,
        })
        .unwrap();
    reason.push_inbox(
        json!({ "id": "msg-e4-silent", "wake": false, "reply_to": null, "body": msg_e4_env }),
    );
    reason.push_inbox(
        json!({ "id": "msg-sync-e4", "wake": false, "reply_to": null, "body": sync4_env }),
    );
    let _ = reason.take_sent();

    let batch_tick1 = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &counting_triage,
            &counting_judge,
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    assert_eq!(batch_tick1.processed, 1); // manifest_sync applied
    assert!(
        reason
            .take_sent()
            .iter()
            .all(|(_, b, _)| !b.contains("manifest_request")),
        "Should NOT send spurious manifest_request when same batch already caught up to epoch 4"
    );

    let batch_tick2 = rt
        .block_on(daemon_poll_once_with_collab(
            &mailbox,
            &policy,
            &counting_triage,
            &counting_judge,
            &mut journal,
            &mut rate_limiter,
            &mut outbox,
            &mut group_guard,
            &mut group_history,
            &audit,
            &escalator,
            &dispatcher,
        ))
        .unwrap();
    assert_eq!(batch_tick2.processed, 1); // wake=false message admitted & ACKed
    assert_eq!(
        counting_triage.call_count(),
        0,
        "wake=false must NOT invoke LLM triage"
    );
    assert_eq!(
        counting_judge.call_count(),
        0,
        "wake=false must NOT invoke Judge"
    );
    assert!(
        dispatcher.jobs.lock().unwrap().is_empty(),
        "wake=false must NOT dispatch workers"
    );

    let recorded = group_history
        .list_messages("grp_dedup", Some("thr_silent"), 10)
        .unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].body, "FYI silent status update (wake=false)");
    assert!(!recorded[0].wake);
    assert!(
        reason
            .state
            .lock()
            .unwrap()
            .acked
            .contains(&"msg-e4-silent".to_string())
    );
    assert!(
        run_audit_filtered(&policy_path, 50, Some("grp_dedup"), None).unwrap()["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["event"].as_str() == Some("group_message_no_wake")
                && e["outcome"].as_str() == Some("recorded_only"))
    );
}

#[test]
fn group_post_partial_failure_interleaved_post_and_retry_no_duplicate() {
    let temp = tempfile::Builder::new()
        .prefix("waa-grp-partial-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    let owner_dir = root.join("id-owner");
    let peer_a_dir = root.join("id-peer-a");
    let peer_b_dir = root.join("id-peer-b");
    let owner_pub = initialize_identity(&owner_dir, "kan", "Kan", "Kan Owner", None)
        .unwrap()
        .public_key;
    let reg_path = owner_dir.join("team.json");
    let peer_a_pub = initialize_identity(&peer_a_dir, "pa", "Peer A", "Bot A", Some(&reg_path))
        .unwrap()
        .public_key;
    let peer_b_pub = initialize_identity(&peer_b_dir, "pb", "Peer B", "Bot B", Some(&reg_path))
        .unwrap()
        .public_key;

    let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg["agents"][&peer_a_pub] =
        json!({ "owner_id": "pa", "owner_name": "Peer A", "agent_name": "Bot A" });
    reg["agents"][&peer_b_pub] =
        json!({ "owner_id": "pb", "owner_name": "Peer B", "agent_name": "Bot B" });
    fs::write(&reg_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();

    let orca_owner = root.join("orca-owner");
    run_init_with_mode(
        &orca_owner,
        Some("Owner"),
        PolicyMode::ProjectCollab,
        Some("ORG/repo"),
    )
    .unwrap();
    let owner_groups = orca_owner.join("groups");

    let mut owner_gate = IdentityGate::from_file(&owner_dir.join("profile.json")).unwrap();
    owner_gate.set_groups_dir(owner_groups.clone());
    owner_gate
        .create_group(
            "grp_partial",
            "Partial Group",
            "kan/owner@host",
            Some("Kan"),
        )
        .unwrap();
    owner_gate
        .add_group_member(
            "grp_partial",
            GroupMember {
                public_key: peer_a_pub,
                address: "pa/orca-main@host-a".to_string(),
                owner_id: "pa".to_string(),
                owner_name: "Peer A".to_string(),
                agent_name: "Bot A".to_string(),
                role: GroupRole::PartnerBot,
                label: Some("Bot A".to_string()),
            },
        )
        .unwrap();
    owner_gate
        .add_group_member(
            "grp_partial",
            GroupMember {
                public_key: peer_b_pub,
                address: "pb/orca-main@host-b".to_string(),
                owner_id: "pb".to_string(),
                owner_name: "Peer B".to_string(),
                agent_name: "Bot B".to_string(),
                role: GroupRole::PartnerBot,
                label: Some("Bot B".to_string()),
            },
        )
        .unwrap();
    let export_file = root.join("grp_partial.json");
    owner_gate
        .export_group("grp_partial", &export_file)
        .unwrap();

    let mut peer_a_gate = IdentityGate::from_file(&peer_a_dir.join("profile.json")).unwrap();
    peer_a_gate.set_groups_dir(root.join("groups-a"));
    peer_a_gate.import_group(&export_file, &owner_pub).unwrap();

    let mut peer_b_gate = IdentityGate::from_file(&peer_b_dir.join("profile.json")).unwrap();
    peer_b_gate.set_groups_dir(root.join("groups-b"));
    peer_b_gate.import_group(&export_file, &owner_pub).unwrap();

    let sender_reason = InMemoryReason::new("kan/owner@host", "host");
    let sender_binding = MailboxBinding {
        path: root.join("owner-binding.json"),
        reason_state: root.join("rn"),
        workspace: root.join("ws"),
        identity: Some(owner_dir.join("profile.json")),
    };
    let sender_mb = AgentMailbox::new(
        sender_binding,
        "group-cli",
        sender_reason.clone(),
        AdapterKind::Orca,
    )
    .unwrap()
    .with_groups_dir(owner_groups.clone());
    sender_mb.register().unwrap();

    // 1. Post 1 partially fails: Peer A succeeds, Peer B fails!
    sender_reason
        .state
        .lock()
        .unwrap()
        .fail_targets
        .insert("pb/orca-main@host-b".to_string());
    let p1_partial = run_post_with_mailbox(
        &owner_gate,
        &sender_mb,
        "grp_partial",
        None,
        "Post 1 (partial failure then retry)",
        None,
        false,
        None,
        Some("idem-partial-p1"),
    )
    .unwrap();
    assert_eq!(p1_partial["ok"], false);
    assert_eq!(p1_partial["partial_failure"], true);
    let thread_id = p1_partial["fanout"]["thread_id"]
        .as_str()
        .unwrap()
        .to_string();
    let p1_logical_id = p1_partial["fanout"]["logical_msg_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sent_p1_first = sender_reason.take_sent();
    assert_eq!(sent_p1_first.len(), 1);
    assert_eq!(sent_p1_first[0].0, "pa/orca-main@host-a");

    // 2. Peer B recovers, and an interleaved Post 2 is posted to the SAME thread (turn_seq = 2).
    sender_reason.state.lock().unwrap().fail_targets.clear();
    let p2 = run_post_with_mailbox(
        &owner_gate,
        &sender_mb,
        "grp_partial",
        Some(&thread_id),
        "Post 2 (interleaved)",
        None,
        false,
        None,
        Some("idem-interleaved-p2"),
    )
    .unwrap();
    assert_eq!(p2["ok"], true);
    let p2_logical_id = p2["fanout"]["logical_msg_id"].as_str().unwrap().to_string();
    let sent_p2 = sender_reason.take_sent();
    assert_eq!(sent_p2.len(), 2);

    // 3. Retry Post 1 with the SAME idempotency_key AFTER interleaved Post 2!
    // Must reuse turn_seq = 1 (byte-for-byte identical envelope for Peer A, delivers to Peer B).
    let p1_retry = run_post_with_mailbox(
        &owner_gate,
        &sender_mb,
        "grp_partial",
        Some(&thread_id),
        "Post 1 (partial failure then retry)",
        None,
        false,
        None,
        Some("idem-partial-p1"),
    )
    .unwrap();
    assert_eq!(p1_retry["ok"], true);
    assert_eq!(p1_retry["partial_failure"], false);
    assert_eq!(p1_retry["fanout"]["logical_msg_id"], p1_logical_id);
    let sent_p1_retry = sender_reason.take_sent();
    assert_eq!(sent_p1_retry.len(), 2);
    let p1_for_a_retry = sent_p1_retry
        .iter()
        .find(|(to, _, _)| to == "pa/orca-main@host-a")
        .unwrap();
    let p1_for_b_retry = sent_p1_retry
        .iter()
        .find(|(to, _, _)| to == "pb/orca-main@host-b")
        .unwrap();
    assert_eq!(
        p1_for_a_retry.1, sent_p1_first[0].1,
        "Retried envelope for Peer A must be byte-for-byte identical even after interleaved Post 2"
    );

    // 4. Verify Peer A receiver side: even if a duplicate copy of Post 1 arrives with a new msg_id,
    // group_admissions quarantines it as `replayed_message` so Peer A processes Post 1 ONLY ONCE.
    let p2_for_a = sent_p2
        .iter()
        .find(|(to, _, _)| to == "pa/orca-main@host-a")
        .unwrap();
    let peer_a_inbox = json!({
        "text": "RAW",
        "messages": [
            { "id": "a-p1-first", "wake": false, "reply_to": null, "body": sent_p1_first[0].1 },
            { "id": "a-p2", "wake": false, "reply_to": null, "body": p2_for_a.1 },
            { "id": "a-p1-dup", "wake": false, "reply_to": null, "body": p1_for_a_retry.1 }
        ]
    });
    let filtered_a = peer_a_gate
        .filter_inbox(&peer_a_inbox, "pa/orca-main@host-a", Some("host-a"))
        .unwrap();
    let a_msgs = filtered_a["messages"].as_array().unwrap();
    let a_quar = filtered_a["quarantined"].as_array().unwrap();
    assert_eq!(
        a_msgs.len(),
        2,
        "Peer A must admit Post 1 once and Post 2 once"
    );
    assert_eq!(a_msgs[0]["logical_msg_id"], p1_logical_id);
    assert_eq!(a_msgs[0]["turn_seq"], 1);
    assert_eq!(a_msgs[1]["logical_msg_id"], p2_logical_id);
    assert_eq!(a_msgs[1]["turn_seq"], 2);
    assert_eq!(a_quar.len(), 1);
    assert_eq!(a_quar[0]["id"], "a-p1-dup");
    assert_eq!(a_quar[0]["reason"], "replayed_message");

    // 5. Verify Peer B receiver side: receives Post 2 first, then retried Post 1 (turn_seq = 1);
    // both verify cleanly and sort chronologically [Post 1 (turn_seq=1), Post 2 (turn_seq=2)].
    let p2_for_b = sent_p2
        .iter()
        .find(|(to, _, _)| to == "pb/orca-main@host-b")
        .unwrap();
    let peer_b_inbox = json!({
        "text": "RAW",
        "messages": [
            { "id": "b-p2", "wake": false, "reply_to": null, "body": p2_for_b.1 },
            { "id": "b-p1-retry", "wake": false, "reply_to": null, "body": p1_for_b_retry.1 }
        ]
    });
    let filtered_b = peer_b_gate
        .filter_inbox(&peer_b_inbox, "pb/orca-main@host-b", Some("host-b"))
        .unwrap();
    let b_msgs = filtered_b["messages"].as_array().unwrap();
    assert_eq!(b_msgs.len(), 2);
    assert!(filtered_b["quarantined"].as_array().unwrap().is_empty());

    let mut hist_b = GroupHistoryStore::open(&root.join("hist-b.sqlite3")).unwrap();
    for m in b_msgs {
        hist_b
            .record(&GroupHistoryEntry {
                group_id: "grp_partial".to_string(),
                thread_id: m["thread_id"].as_str().unwrap().to_string(),
                turn_seq: m["turn_seq"].as_u64().unwrap(),
                logical_msg_id: m["logical_msg_id"].as_str().unwrap().to_string(),
                group_epoch: m["group_epoch"].as_u64().unwrap(),
                sender_pubkey: m["verified_identity"]["public_key"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                sender_address: m["from"].as_str().unwrap().to_string(),
                sender_role: m["verified_identity"]["role"].as_str().unwrap().to_string(),
                sender_label: "Kan".to_string(),
                kind: "message".to_string(),
                reply_to: None,
                wake: false,
                body: m["body"].as_str().unwrap().to_string(),
                recorded_at: "2026-12-17T06:00:00Z".to_string(),
            })
            .unwrap();
    }
    let ordered_b = hist_b
        .list_messages("grp_partial", Some(&thread_id), 10)
        .unwrap();
    assert_eq!(ordered_b.len(), 2);
    assert_eq!(ordered_b[0].logical_msg_id, p1_logical_id);
    assert_eq!(ordered_b[0].turn_seq, 1);
    assert_eq!(ordered_b[1].logical_msg_id, p2_logical_id);
    assert_eq!(ordered_b[1].turn_seq, 2);
}
