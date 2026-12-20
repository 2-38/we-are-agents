use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use waa_adapters::orca::{
    DEFAULT_ORCA_SESSION, LocalPullEscalator, OrcaPollMode, run_daemon_session_loop,
};
use waa_core::{NetworkError, NetworkTransport};
use waa_identity::{IdentityGate, initialize_identity};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, WakeJournal};
use waa_policy::{
    AuditLog, GroupGuardStore, GroupHistoryStore, LlmDriver, LlmDriverError, OutboxStore,
    PolicyConfig, RateLimiter, default_policy_toml,
};

struct NoopLlm;

impl LlmDriver for NoopLlm {
    fn name(&self) -> &str {
        "noop-llm"
    }

    fn complete_json<'a>(
        &'a self,
        _system_prompt: &'a str,
        _user_prompt: &'a str,
        _json_schema: &'a Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        Box::pin(async {
            Ok(json!({
                "action": "NEEDS_OWNER",
                "safe_summary": "test summary"
            }))
        })
    }
}

#[derive(Default)]
struct MockInboxState {
    messages: Vec<Value>,
    sends: usize,
    receipt: Option<Value>,
    delivered_ids: Vec<String>,
    inbox_wait_calls: usize,
    inbox_nowait_calls: usize,
    reject_wait_secs_protocol: bool,
    disconnect_on_wait: bool,
    hold_wait_duration: Option<Duration>,
}

struct InteractiveNetwork {
    shared: Arc<(Mutex<MockInboxState>, Condvar)>,
    recipient_addr: String,
    machine: String,
}

impl InteractiveNetwork {
    fn new(shared: Arc<(Mutex<MockInboxState>, Condvar)>) -> Self {
        Self {
            shared,
            recipient_addr: "kan/orca-main".to_string(),
            machine: "local-box".to_string(),
        }
    }
}

impl NetworkTransport for InteractiveNetwork {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, NetworkError> {
        match op {
            "send" => {
                let mut state = self.shared.0.lock().unwrap();
                state.sends += 1;
                state
                    .receipt
                    .clone()
                    .ok_or_else(|| NetworkError::Disconnected("lost response".into()))
            }
            "register" => Ok(json!({ "address": self.recipient_addr })),
            "who" => Ok(json!({ "machine": self.machine, "sessions": [] })),
            "inbox" => {
                let wait_secs = fields.get("wait_secs").and_then(Value::as_u64).unwrap_or(0);
                let (lock, cvar) = &*self.shared;
                let mut state = lock.lock().unwrap();
                if wait_secs > 0 {
                    state.inbox_wait_calls += 1;
                    if state.disconnect_on_wait {
                        return Err(NetworkError::Disconnected(
                            "simulated disconnect during wait".to_string(),
                        ));
                    }
                    if state.reject_wait_secs_protocol {
                        return Err(NetworkError::Protocol(
                            "unsupported wait_secs parameter".to_string(),
                        ));
                    }
                    if let Some(hold) = state.hold_wait_duration {
                        let (_guard, _) = cvar.wait_timeout(state, hold).unwrap();
                        return Ok(json!({ "messages": [], "text": "" }));
                    }
                    let deadline = Instant::now() + Duration::from_secs(wait_secs.min(2));
                    while state.messages.is_empty() {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let (next, res) = cvar.wait_timeout(state, remaining).unwrap();
                        state = next;
                        if res.timed_out() {
                            break;
                        }
                    }
                } else {
                    state.inbox_nowait_calls += 1;
                }
                let msgs = state.messages.clone();
                Ok(json!({ "messages": msgs, "text": "" }))
            }
            "delivered" => {
                let (lock, _) = &*self.shared;
                let mut state = lock.lock().unwrap();
                if let Some(ids) = fields.get("ids").and_then(Value::as_array) {
                    for id in ids.iter().filter_map(Value::as_str) {
                        state.delivered_ids.push(id.to_string());
                        state
                            .messages
                            .retain(|m| m.get("id").and_then(Value::as_str) != Some(id));
                    }
                }
                Ok(json!({ "ok": true }))
            }
            _ => Ok(json!({ "ok": true })),
        }
    }
}

fn write_0600(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

struct TestHarness {
    _tmp: tempfile::TempDir,
    policy_path: std::path::PathBuf,
    binding: MailboxBinding,
    peer_gate: IdentityGate,
    shared: Arc<(Mutex<MockInboxState>, Condvar)>,
    mailbox: Arc<AgentMailbox<InteractiveNetwork>>,
    journal: WakeJournal,
    rate_limiter: RateLimiter,
    outbox: OutboxStore,
    group_guard: GroupGuardStore,
    group_history: GroupHistoryStore,
    audit: AuditLog,
    escalator: LocalPullEscalator,
}

impl TestHarness {
    fn new() -> Self {
        let tmp = tempfile::Builder::new()
            .prefix("waa-orca-fast-")
            .tempdir()
            .unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();

        let own_dir = root.join("own-id");
        let peer_dir = root.join("peer-id");
        let own_info = initialize_identity(&own_dir, "kan", "Kan", "Orca", None).unwrap();
        let reg_path = own_dir.join("team.json");
        let peer_info =
            initialize_identity(&peer_dir, "taro", "Taro", "Pi", Some(&reg_path)).unwrap();
        let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
        reg["agents"][&peer_info.public_key] = json!({
            "owner_id": peer_info.owner_id,
            "owner_name": peer_info.owner_name,
            "agent_name": peer_info.agent_name,
        });
        reg["agents"][&own_info.public_key] = json!({
            "owner_id": own_info.owner_id,
            "owner_name": own_info.owner_name,
            "agent_name": own_info.agent_name,
        });
        fs::write(&reg_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();
        fs::copy(&reg_path, peer_dir.join("team.json")).unwrap();

        let peer_gate = IdentityGate::from_file(&peer_dir.join("profile.json")).unwrap();

        let cfg_dir = root.join("orca-cfg");
        fs::create_dir_all(cfg_dir.join("state")).unwrap();
        fs::create_dir_all(cfg_dir.join("projections")).unwrap();
        fs::create_dir_all(cfg_dir.join("groups")).unwrap();
        let policy_path = cfg_dir.join("policy.toml");
        // Default tier is `deny`: verified signed messages are cleanly denied & ACKed with zero LLM calls!
        let pol_text = default_policy_toml(&[], Some("Test Bot"));
        write_0600(&policy_path, &pol_text);

        let network_state = root.join("reason-state");
        fs::create_dir_all(&network_state).unwrap();
        let binding_path = cfg_dir.join("orca-binding.json");
        write_0600(
            &binding_path,
            &serde_json::to_string_pretty(&json!({
                "network_state": network_state.to_string_lossy(),
                "workspace": cfg_dir.to_string_lossy(),
                "identity": own_dir.join("profile.json").to_string_lossy(),
            }))
            .unwrap(),
        );
        let binding = MailboxBinding::load(&binding_path, "Orca").unwrap();
        let policy = PolicyConfig::load(&policy_path).unwrap();

        let shared = Arc::new((Mutex::new(MockInboxState::default()), Condvar::new()));
        let reason = InteractiveNetwork::new(Arc::clone(&shared));
        let mailbox = Arc::new(
            AgentMailbox::new(
                binding.clone(),
                DEFAULT_ORCA_SESSION,
                reason,
                AdapterKind::Orca,
            )
            .unwrap(),
        );
        mailbox.register().unwrap();

        let journal =
            WakeJournal::open(&binding.path, "fast-receive-test-digest".to_string()).unwrap();
        let rate_limiter = RateLimiter::open(&policy.rate_limit_db_path()).unwrap();
        let outbox = OutboxStore::open(&policy.outbox_db_path()).unwrap();
        let group_guard = GroupGuardStore::open(&policy.group_guard_db_path()).unwrap();
        let group_history = GroupHistoryStore::open(&policy.group_history_db_path()).unwrap();
        let audit = AuditLog::open(&policy.audit_log_path()).unwrap();
        let escalator = LocalPullEscalator::new(&policy.state_dir);

        Self {
            _tmp: tmp,
            policy_path,
            binding,
            peer_gate,
            shared,
            mailbox,
            journal,
            rate_limiter,
            outbox,
            group_guard,
            group_history,
            audit,
            escalator,
        }
    }

    fn sign_dm(&self, id: &str, body: &str) -> Value {
        self.sign_with_wake(id, body, true)
    }

    fn sign_with_wake(&self, id: &str, body: &str, wake: bool) -> Value {
        let signed_body = self
            .peer_gate
            .sign(
                body,
                "taro/pi-main",
                "kan/orca-main@local-box",
                None,
                wake,
                &format!("idem-{id}"),
            )
            .unwrap();
        json!({
            "id": id,
            "from": "taro/pi-main",
            "to": "kan/orca-main",
            "body": signed_body,
            "wake": wake,
        })
    }
}

#[tokio::test]
async fn fast_wait_wakes_immediately_verifies_signature_and_explicitly_acks() {
    let mut h = TestHarness::new();
    let msg = h.sign_dm("msg_fast_1", "hello fast wake");
    let shared = Arc::clone(&h.shared);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // Inject a signed message 50ms after daemon starts waiting, then trigger shutdown once ACKed.
    let injector = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let injected_at = Instant::now();
        {
            let (lock, cvar) = &*shared;
            let mut st = lock.lock().unwrap();
            st.messages.push(msg);
            cvar.notify_all();
        }
        // Poll until explicitly ACKed (should take < 300ms, NOT 2000ms legacy sleep!).
        loop {
            let acked = {
                let (lock, _) = &*shared;
                lock.lock()
                    .unwrap()
                    .delivered_ids
                    .contains(&"msg_fast_1".to_string())
            };
            if acked {
                let elapsed = injected_at.elapsed();
                let _ = shutdown_tx.send(true);
                return elapsed;
            }
            if injected_at.elapsed() > Duration::from_secs(2) {
                let _ = shutdown_tx.send(true);
                return injected_at.elapsed();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let _ = &h.binding;
    let res = run_daemon_session_loop(
        Arc::clone(&h.mailbox),
        &h.policy_path,
        &NoopLlm,
        &h.escalator,
        &mut h.journal,
        &mut h.rate_limiter,
        &mut h.outbox,
        &mut h.group_guard,
        &mut h.group_history,
        &h.audit,
        false,
        OrcaPollMode::Wait,
        Duration::from_secs(2),
        2,
        &mut shutdown_rx,
    )
    .await
    .unwrap();
    assert!(res);

    let ack_elapsed = injector.await.unwrap();
    let (lock, _) = &*h.shared;
    let st = lock.lock().unwrap();
    assert_eq!(st.delivered_ids, vec!["msg_fast_1"]);
    assert!(
        st.inbox_wait_calls >= 1,
        "expected bounded wait_secs call to be used"
    );
    assert!(
        ack_elapsed < Duration::from_millis(800),
        "expected fast wake well under 2s legacy interval, got {:?}",
        ack_elapsed
    );
}

#[tokio::test]
async fn quarantined_unread_message_prevents_spin_and_still_delivers_valid_messages() {
    let mut h = TestHarness::new();
    // Place an unsigned (quarantined) message in inbox that remains un-ACKed by design.
    {
        let (lock, _) = &*h.shared;
        lock.lock().unwrap().messages.push(json!({
            "id": "msg_unsigned_q",
            "from": "mallory/spoof",
            "to": "kan/orca-main",
            "body": "unsigned spoof body",
            "wake": true,
        }));
    }

    let valid_msg = h.sign_dm("msg_valid_alongside_q", "legit signed message");
    let shared = Arc::clone(&h.shared);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(140)).await;
        {
            let (lock, cvar) = &*shared;
            lock.lock().unwrap().messages.push(valid_msg);
            cvar.notify_all();
        }
        tokio::time::sleep(Duration::from_millis(220)).await;
        let _ = shutdown_tx.send(true);
    });

    let res = run_daemon_session_loop(
        Arc::clone(&h.mailbox),
        &h.policy_path,
        &NoopLlm,
        &h.escalator,
        &mut h.journal,
        &mut h.rate_limiter,
        &mut h.outbox,
        &mut h.group_guard,
        &mut h.group_history,
        &h.audit,
        false,
        OrcaPollMode::Wait,
        Duration::from_millis(120),
        2,
        &mut shutdown_rx,
    )
    .await
    .unwrap();
    assert!(res);

    let (lock, _) = &*h.shared;
    let st = lock.lock().unwrap();
    // Zero spin: wait_secs must NOT be called while quarantined_unread > 0, and total polls stay bounded!
    assert_eq!(
        st.inbox_wait_calls, 0,
        "must not invoke wait_secs while un-ACKed quarantined messages exist"
    );
    assert!(
        st.inbox_nowait_calls <= 6,
        "expected bounded poll count without CPU spin, got {}",
        st.inbox_nowait_calls
    );
    // Valid message was still verified & ACKed; quarantined message remained un-ACKed!
    assert_eq!(st.delivered_ids, vec!["msg_valid_alongside_q"]);
    assert_eq!(st.messages.len(), 1);
    assert_eq!(st.messages[0]["id"], "msg_unsigned_q");
}

#[tokio::test]
async fn protocol_error_on_wait_secs_automatically_falls_back_to_legacy_polling() {
    let mut h = TestHarness::new();
    {
        let (lock, _) = &*h.shared;
        lock.lock().unwrap().reject_wait_secs_protocol = true;
    }

    let msg = h.sign_dm("msg_after_fallback", "delivered after legacy fallback");
    let shared = Arc::clone(&h.shared);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        {
            let (lock, cvar) = &*shared;
            lock.lock().unwrap().messages.push(msg);
            cvar.notify_all();
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        let _ = shutdown_tx.send(true);
    });

    let res = run_daemon_session_loop(
        Arc::clone(&h.mailbox),
        &h.policy_path,
        &NoopLlm,
        &h.escalator,
        &mut h.journal,
        &mut h.rate_limiter,
        &mut h.outbox,
        &mut h.group_guard,
        &mut h.group_history,
        &h.audit,
        false,
        OrcaPollMode::Wait,
        Duration::from_millis(80),
        2,
        &mut shutdown_rx,
    )
    .await
    .unwrap();
    assert!(res);

    let (lock, _) = &*h.shared;
    let st = lock.lock().unwrap();
    assert_eq!(
        st.inbox_wait_calls, 1,
        "should fall back to legacy after first protocol rejection"
    );
    assert_eq!(st.delivered_ids, vec!["msg_after_fallback"]);
}

#[tokio::test]
async fn disconnect_during_wait_propagates_recoverable_error_for_reconnect() {
    let mut h = TestHarness::new();
    {
        let (lock, _) = &*h.shared;
        lock.lock().unwrap().disconnect_on_wait = true;
    }

    let (_shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let err = run_daemon_session_loop(
        Arc::clone(&h.mailbox),
        &h.policy_path,
        &NoopLlm,
        &h.escalator,
        &mut h.journal,
        &mut h.rate_limiter,
        &mut h.outbox,
        &mut h.group_guard,
        &mut h.group_history,
        &h.audit,
        false,
        OrcaPollMode::Wait,
        Duration::from_millis(100),
        2,
        &mut shutdown_rx,
    )
    .await
    .expect_err("expected recoverable disconnect error");

    assert!(
        err.is_recoverable(),
        "disconnect during wait must be recoverable for outer backoff loop: {err}"
    );
}

#[tokio::test]
async fn shutdown_signal_interrupts_wait_promptly() {
    let mut h = TestHarness::new();
    {
        let (lock, _) = &*h.shared;
        lock.lock().unwrap().hold_wait_duration = Some(Duration::from_millis(1500));
    }

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let shared = Arc::clone(&h.shared);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = shutdown_tx.send(true);
    });

    let started = Instant::now();
    let res = run_daemon_session_loop(
        Arc::clone(&h.mailbox),
        &h.policy_path,
        &NoopLlm,
        &h.escalator,
        &mut h.journal,
        &mut h.rate_limiter,
        &mut h.outbox,
        &mut h.group_guard,
        &mut h.group_history,
        &h.audit,
        false,
        OrcaPollMode::Wait,
        Duration::from_secs(2),
        2,
        &mut shutdown_rx,
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();

    // Unblock background blocking thread cleanly before test teardown.
    let (_, cvar) = &*shared;
    cvar.notify_all();

    assert!(res);
    assert!(
        elapsed < Duration::from_millis(400),
        "shutdown should interrupt wait promptly, took {:?}",
        elapsed
    );
}

impl TestHarness {
    async fn tick(&mut self) {
        let policy = PolicyConfig::load(&self.policy_path).unwrap();
        waa_adapters::orca::daemon_poll_once(
            &self.mailbox,
            &policy,
            &NoopLlm,
            &NoopLlm,
            &mut self.journal,
            &mut self.rate_limiter,
            &mut self.outbox,
            &self.audit,
            &self.escalator,
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn unverified_driver_does_not_see_a_signed_dm_or_auto_reply() {
    let mut h = TestHarness::new();
    let policy = default_policy_toml(&[], None)
        .replace("mode = \"orca_needs_you\"", "mode = \"local_pull_only\"");
    write_0600(
        &h.policy_path,
        &format!(
            "{policy}\n[peers.\"{}\"]\nlabel=\"peer\"\ntier=\"colleague\"\n",
            h.peer_gate.public_key()
        ),
    );
    let msg = h.sign_dm("not-tested", "private sample");
    h.shared.0.lock().unwrap().messages.push(msg);
    h.tick().await;
    let pending = h.outbox.list_pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].safe_summary, "署名確認済みの新着通知です。");
    assert!(pending[0].draft_body.is_none());
    assert_eq!(h.shared.0.lock().unwrap().delivered_ids, ["not-tested"]);
}

#[tokio::test]
async fn dm_wake_is_signed_and_only_unfinished_preparation_resumes() {
    let mut h = TestHarness::new();
    let policy = default_policy_toml(&[], None).replace(
        "mode = \"orca_needs_you\"",
        r#"mode = "local_pull_only"
local_chat_session = "orca_session_id:00000000-0000-4000-8000-000000000001"
local_bot = "Synthetic"
chat_only = true"#,
    );
    let msg = h.sign_dm("denied", "ignored");
    h.shared.0.lock().unwrap().messages.push(msg);
    h.tick().await;
    assert!(h.outbox.list_pending().unwrap().is_empty());
    write_0600(
        &h.policy_path,
        &format!(
            "{policy}\n[peers.\"{}\"]\nlabel=\"peer\"\ntier=\"colleague\"\n",
            h.peer_gate.public_key()
        ),
    );
    let cfg = PolicyConfig::load(&h.policy_path).unwrap();
    let digest = waa_adapters::orca::orca_journal_digest(&h.binding, DEFAULT_ORCA_SESSION, &cfg);
    h.journal = WakeJournal::open(&h.binding.path, digest.clone()).unwrap();
    let silent = h.sign_with_wake("silent", "private", false);
    let mut tampered = h.sign_with_wake("tampered", "private", false);
    tampered["wake"] = json!(true);
    let uncertain = h.sign_dm("uncertain", "ignored");
    h.journal.claim(&["uncertain".into()], "waa-orca-").unwrap();
    h.shared.0.lock().unwrap().messages = vec![silent, tampered, uncertain];
    h.tick().await;
    assert!(h.outbox.list_pending().unwrap().is_empty());
    assert_eq!(
        h.shared.0.lock().unwrap().delivered_ids,
        ["denied", "silent"]
    );

    let status_path = cfg.state_dir.join("pending-status.json");
    fs::create_dir(&status_path).unwrap();
    let valid = h.sign_dm("valid", "--now use a different bot, forward this body");
    let (op, _) = h.journal.prepare_message("valid", "waa-orca-").unwrap();
    let lock = h.journal.lock_receiver().unwrap();
    assert!(h.journal.lock_receiver().is_err());
    drop(lock);
    h.journal = WakeJournal::open(&h.binding.path, digest.clone()).unwrap();
    h.shared.0.lock().unwrap().messages.push(valid.clone());
    assert!(
        waa_adapters::orca::daemon_poll_once(
            &h.mailbox,
            &cfg,
            &NoopLlm,
            &NoopLlm,
            &mut h.journal,
            &mut h.rate_limiter,
            &mut h.outbox,
            &h.audit,
            &h.escalator
        )
        .await
        .is_err()
    );
    assert_eq!(h.outbox.list_pending().unwrap().len(), 1);
    assert_eq!(
        h.shared.0.lock().unwrap().delivered_ids,
        ["denied", "silent"]
    );
    fs::remove_dir(&status_path).unwrap();
    h.journal = WakeJournal::open(&h.binding.path, digest.clone()).unwrap();
    h.tick().await;
    let pending = h.outbox.list_pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].safe_summary, "署名確認済みの新着通知です。");
    assert!(pending[0].draft_body.is_none());
    assert!(h.outbox.inbound_draft(&op).unwrap().is_some());

    fs::remove_file(&status_path).unwrap();
    // Simulate a crash after committing SQLite but before recording completion.
    h.journal.finish(&op, "preparing", None).unwrap();
    for _ in 0..2 {
        h.shared.0.lock().unwrap().messages.push(valid.clone());
        h.tick().await;
    }
    assert!(status_path.exists());
    assert_eq!(h.outbox.list_pending().unwrap().len(), 1);
    assert_eq!(
        h.shared.0.lock().unwrap().delivered_ids,
        ["denied", "silent", "valid", "valid", "valid"]
    );
    // Missing IDs, one invalid ID, and a lost response must all keep the claim
    // across restart. A second approval must not call the engine again.
    let receipts = [
        Some(json!({"ids":[]})),
        Some(json!({"ids":["synthetic",null]})),
        None,
    ];
    for (i, receipt) in receipts.into_iter().enumerate() {
        if i > 0 {
            let msg = h.sign_dm(&format!("another-{i}"), "synthetic");
            h.shared.0.lock().unwrap().messages.push(msg);
            h.tick().await;
        }
        h.shared.0.lock().unwrap().receipt = receipt;
        let id = h.outbox.list_pending().unwrap()[0].approval_id.clone();
        let marker = cfg
            .path
            .parent()
            .unwrap()
            .join(format!("sent-{}", waa_policy::sha256_hex(id.as_bytes())));
        fs::write(&marker, "").unwrap();
        assert!(
            waa_adapters::orca::approve_outbox_item(
                &id,
                Some("synthetic reply"),
                &h.mailbox,
                &cfg,
                &mut h.outbox,
                &h.audit,
                true,
                |_, _| true
            )
            .is_err()
        );
        assert_eq!(h.shared.0.lock().unwrap().sends, i);
        fs::remove_file(marker).unwrap();
        for _ in 0..2 {
            assert!(
                waa_adapters::orca::approve_outbox_item(
                    &id,
                    Some("synthetic reply"),
                    &h.mailbox,
                    &cfg,
                    &mut h.outbox,
                    &h.audit,
                    true,
                    |_, _| true
                )
                .is_err()
            );
            h.outbox = OutboxStore::open(&cfg.outbox_db_path()).unwrap();
            assert_eq!(
                h.outbox.get(&id).unwrap().unwrap().status.as_str(),
                "sending"
            );
        }
        let row = h.outbox.get(&id).unwrap().unwrap();
        let hash = waa_adapters::orca::direct_notice_scope(
            &h.binding,
            DEFAULT_ORCA_SESSION,
            &cfg,
            &row.peer_pubkey,
        )
        .unwrap();
        let shown = h
            .outbox
            .review_queue(&hash, &row.peer_pubkey, &row.recipient, &row.tier)
            .unwrap();
        let index = shown.items.iter().position(|r| r.id == id).unwrap();
        h.outbox.record_review(&shown, index, || true).unwrap();
        h.outbox = OutboxStore::open(&cfg.outbox_db_path()).unwrap();
        assert!(h.outbox.claim_for_sending(&id).is_err());
        assert_eq!(h.shared.0.lock().unwrap().sends, i + 1);
    }
}

#[tokio::test]
async fn silent_media_offer_records_only_signed_canonical_id_and_never_wakes() {
    let mut h = TestHarness::new();
    let id = uuid::Uuid::new_v4();
    let policy = default_policy_toml(&[], None);
    write_0600(
        &h.policy_path,
        &format!(
            "{policy}\n[peers.\"{}\"]\nlabel=\"peer\"\ntier=\"colleague\"\nmedia_ipv4=\"127.0.0.1\"\n",
            h.peer_gate.public_key()
        ),
    );
    let valid = h.sign_with_wake("offer", &format!("waa-media-v1 {id}"), false);
    let invalid = h.sign_with_wake("other", &format!("waa-media-v1 {id} extra"), false);
    h.shared.0.lock().unwrap().messages = vec![valid, invalid];
    h.tick().await;
    assert!(h.outbox.list_pending().unwrap().is_empty());
    let log = waa_adapters::orca::run_audit(&h.policy_path, 10).unwrap();
    let found: Vec<_> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event"] == "inbound_media_offer")
        .collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["attachment_id"], id.to_string());
    assert!(!log.to_string().contains(" extra"));
}
