use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use waa_policy::{
    AuditEntry, AuditLog, AutonomyMode, DlpConfig, DlpScanner, EvaluationKind, HttpLlmDriver,
    HttpOverrideConfig, JudgeConfidence, JudgeInput, JudgeVerdict, LlmDriver, LlmDriverError,
    NewOutboxDraft, OrcaConnectedLlmDriver, OutboundDecision, OutboxStatus, OutboxStore,
    PolicyConfig, ProjectionStore, RateLimiter, ResponderAction, ResponderInput, TierName,
    default_policy_toml, evaluate_outbound, run_responder,
};

struct MockDriver {
    name: String,
    result: Mutex<Option<Result<Value, LlmDriverError>>>,
    captured_prompts: Arc<Mutex<Vec<(String, String)>>>,
    call_count: Arc<Mutex<usize>>,
}

impl MockDriver {
    fn returning(name: &str, res: Result<Value, LlmDriverError>) -> Self {
        Self {
            name: name.to_string(),
            result: Mutex::new(Some(res)),
            captured_prompts: Arc::new(Mutex::new(Vec::new())),
            call_count: Arc::new(Mutex::new(0)),
        }
    }

    fn always_ok(name: &str, val: Value) -> Self {
        Self::returning(name, Ok(val))
    }
}

impl LlmDriver for MockDriver {
    fn verified(&self, _: &waa_policy::PolicyConfig) -> bool {
        true
    }
    fn name(&self) -> &str {
        &self.name
    }

    fn complete_json<'a>(
        &'a self,
        system_prompt: &'a str,
        user_prompt: &'a str,
        _json_schema: &'a Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        self.captured_prompts
            .lock()
            .unwrap()
            .push((system_prompt.to_string(), user_prompt.to_string()));
        *self.call_count.lock().unwrap() += 1;
        let out = match self.result.lock().unwrap().as_ref() {
            Some(Ok(v)) => Ok(v.clone()),
            Some(Err(LlmDriverError::Timeout)) => Err(LlmDriverError::Timeout),
            Some(Err(LlmDriverError::Execution(s))) => Err(LlmDriverError::Execution(s.clone())),
            Some(Err(LlmDriverError::InvalidOutput(s))) => {
                Err(LlmDriverError::InvalidOutput(s.clone()))
            }
            Some(Err(LlmDriverError::AllDriversFailed)) | None => {
                Err(LlmDriverError::AllDriversFailed)
            }
        };
        Box::pin(async move { out })
    }
}

fn write_0600(path: &std::path::Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn make_test_policy(dir: &std::path::Path) -> (PolicyConfig, String) {
    let peer_key = "a".repeat(64);
    let mut toml = default_policy_toml(&["antigravity".to_string()], Some("Ninomiya Master"));
    toml.push_str(&format!(
        r#"
[peers."{peer_key}"]
label = "taro-eng"
tier = "colleague"
autonomy = "ask_when_needed"
allowed_topics = ["project-x"]
rules = ["Project X summary only."]
"#
    ));
    let policy_path = dir.join("policy.toml");
    write_0600(&policy_path, &toml);
    let policy = PolicyConfig::load(&policy_path).unwrap();
    (policy, peer_key)
}

#[test]
fn policy_loading_permissions_and_peer_resolution() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-pol-")
        .tempdir()
        .unwrap();
    let (policy, peer_key) = make_test_policy(tmp.path());

    // Listed peer resolves with explicit tier and autonomy.
    let known = policy.resolve_peer(&peer_key);
    assert_eq!(known.tier, TierName::Colleague);
    assert_eq!(known.autonomy, AutonomyMode::AskWhenNeeded);
    assert_eq!(known.label, "taro-eng");

    // Unlisted peer falls back to default_tier = deny and always_ask.
    let unknown = policy.resolve_peer(&"b".repeat(64));
    assert_eq!(unknown.tier, TierName::Deny);
    assert_eq!(unknown.autonomy, AutonomyMode::AlwaysAsk);

    // Group/world-writable policy.toml must be refused.
    fs::set_permissions(&policy.path, fs::Permissions::from_mode(0o664)).unwrap();
    assert!(PolicyConfig::load(&policy.path).is_err());
    fs::set_permissions(&policy.path, fs::Permissions::from_mode(0o600)).unwrap();

    // Symlink policy.toml must be refused via O_NOFOLLOW.
    let link_path = tmp.path().join("policy-link.toml");
    symlink(&policy.path, &link_path).unwrap();
    assert!(PolicyConfig::load(&link_path).is_err());

    // stranger.allow_auto_reply = true must be rejected as hard boundary violation.
    let bad_stranger = tmp.path().join("bad-stranger.toml");
    write_0600(
        &bad_stranger,
        r#"
schema = 1
[tiers.stranger]
description = "stranger"
allow_auto_reply = true
rate_limit_per_hour = 5
"#,
    );
    assert!(PolicyConfig::load(&bad_stranger).is_err());

    // Invalid pubkey rejected.
    let bad_peer = tmp.path().join("bad-peer.toml");
    write_0600(
        &bad_peer,
        r#"
schema = 1
[tiers.stranger]
description = "stranger"
allow_auto_reply = false
[peers."not-a-64-hex-key"]
label = "bad"
tier = "stranger"
"#,
    );
    assert!(PolicyConfig::load(&bad_peer).is_err());
}

#[tokio::test]
async fn static_dlp_blocks_secrets_before_llm_judge_is_called() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-dlp-")
        .tempdir()
        .unwrap();
    let dlp_file = tmp.path().join("dlp-deny.txt");
    write_0600(&dlp_file, "# secret project\nProjectTopSecretX\n");
    let (policy, peer_key) = make_test_policy(tmp.path());
    let peer = policy.resolve_peer(&peer_key);
    let dlp = DlpScanner::from_policy(&policy).unwrap();

    let spy_judge = MockDriver::always_ok(
        "spy-judge",
        json!({
            "verdict": "ALLOW",
            "confidence": "high",
            "violated_rules": [],
            "reason_ja": "safe"
        }),
    );

    let secret_cases = [
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl...",
        "Here is my token ghp_1234567890abcdefghijklmnop",
        "PAT github_pat_1234567890abcdefghijklmno",
        "OpenAI key sk-abcdefghijklmnopqrstuvwxyz1234",
        "Slack token xoxb-1234567890-abcdef",
        "AWS key AKIAIOSFODNN7EXAMPLE",
        "Custom forbidden projecttopsecretx leaked",
    ];

    for bad_text in secret_cases {
        let input = JudgeInput {
            candidate_text: bad_text.to_string(),
            recipient_label: peer.label.clone(),
            tier_name: peer.tier,
            tier_description: peer.tier_config.as_ref().unwrap().description.clone(),
            peer_rules: peer.rules.clone(),
            never_share: policy.never_share.clone(),
            autonomy: peer.autonomy,
            kind: EvaluationKind::OutboundReply,
        };
        let decision = evaluate_outbound(&spy_judge, &policy, Some(&peer), &input, &dlp).await;
        assert!(
            matches!(decision, OutboundDecision::Block { .. }),
            "expected BLOCK for DLP case"
        );
        // Matched secret must NOT be echoed back in reason_ja or rule_refs.
        if let OutboundDecision::Block {
            violated_rules,
            reason_ja,
            ..
        } = decision
        {
            assert!(!reason_ja.contains("ghp_"));
            assert!(!reason_ja.contains("projecttopsecretx"));
            assert!(!violated_rules.is_empty());
        }
    }

    // Crucial: LLM Judge was NEVER invoked when static DLP blocked!
    assert_eq!(*spy_judge.call_count.lock().unwrap(), 0);
}

#[tokio::test]
async fn fail_closed_judge_matrix_and_multi_driver_fallback() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-judge-")
        .tempdir()
        .unwrap();
    let (policy, peer_key) = make_test_policy(tmp.path());
    let peer = policy.resolve_peer(&peer_key);
    let dlp = DlpScanner::new(&DlpConfig::default(), vec![]).unwrap();

    let make_input = |autonomy: AutonomyMode| JudgeInput {
        candidate_text: "Project X is on track for Friday.".to_string(),
        recipient_label: peer.label.clone(),
        tier_name: peer.tier,
        tier_description: peer.tier_config.as_ref().unwrap().description.clone(),
        peer_rules: peer.rules.clone(),
        never_share: policy.never_share.clone(),
        autonomy,
        kind: EvaluationKind::OutboundReply,
    };

    // 1. Timeout -> ASK_OWNER
    let timeout_drv = MockDriver::returning("timeout", Err(LlmDriverError::Timeout));
    assert!(matches!(
        evaluate_outbound(
            &timeout_drv,
            &policy,
            Some(&peer),
            &make_input(peer.autonomy),
            &dlp
        )
        .await,
        OutboundDecision::AskOwner { .. }
    ));

    // 2. Invalid JSON -> ASK_OWNER
    let bad_json_drv = MockDriver::always_ok("bad-json", json!({"oops": true}));
    assert!(matches!(
        evaluate_outbound(
            &bad_json_drv,
            &policy,
            Some(&peer),
            &make_input(peer.autonomy),
            &dlp
        )
        .await,
        OutboundDecision::AskOwner { .. }
    ));

    // 3. ALLOW with medium/low confidence -> ASK_OWNER (Fail-closed!)
    for conf in ["medium", "low"] {
        let med_drv = MockDriver::always_ok(
            "med",
            json!({
                "verdict": "ALLOW",
                "confidence": conf,
                "violated_rules": [],
                "reason_ja": "たぶん大丈夫"
            }),
        );
        assert!(matches!(
            evaluate_outbound(
                &med_drv,
                &policy,
                Some(&peer),
                &make_input(peer.autonomy),
                &dlp
            )
            .await,
            OutboundDecision::AskOwner { .. }
        ));
    }

    // 4. Quota failure on primary driver uses the secondary, but an unverified chain still requires review.
    let primary = Arc::new(MockDriver::returning(
        "codex",
        Err(LlmDriverError::Execution("usage limit".to_string())),
    ));
    let secondary = Arc::new(MockDriver::always_ok(
        "antigravity",
        json!({
            "verdict": "ALLOW",
            "confidence": "high",
            "violated_rules": [],
            "reason_ja": "公開範囲内の回答です"
        }),
    ));
    let fallback = OrcaConnectedLlmDriver::new(vec![primary.clone(), secondary.clone()]);
    let dec = evaluate_outbound(
        &fallback,
        &policy,
        Some(&peer),
        &make_input(peer.autonomy),
        &dlp,
    )
    .await;
    assert!(matches!(
        dec,
        OutboundDecision::AskOwner {
            verdict: JudgeVerdict::AskOwner,
            confidence: JudgeConfidence::Low,
            ..
        }
    ));
    assert_eq!(*primary.call_count.lock().unwrap(), 1);
    assert_eq!(*secondary.call_count.lock().unwrap(), 1);

    let ambiguous = Arc::new(MockDriver::returning(
        "http_override",
        Err(LlmDriverError::InvalidOutput("incomplete".into())),
    ));
    let chain = OrcaConnectedLlmDriver::new(vec![ambiguous, secondary.clone()]);
    assert!(matches!(
        evaluate_outbound(
            &chain,
            &policy,
            Some(&peer),
            &make_input(peer.autonomy),
            &dlp
        )
        .await,
        OutboundDecision::AskOwner { .. }
    ));
    assert_eq!(*secondary.call_count.lock().unwrap(), 1);

    // 5. All drivers fail (empty or all error) -> ASK_OWNER!
    let empty_fallback = OrcaConnectedLlmDriver::new(vec![]);
    assert!(matches!(
        evaluate_outbound(
            &empty_fallback,
            &policy,
            Some(&peer),
            &make_input(peer.autonomy),
            &dlp
        )
        .await,
        OutboundDecision::AskOwner { .. }
    ));

    // 6. ALLOW + high with autonomy = always_ask -> still ASK_OWNER!
    let mut always_ask_peer = peer.clone();
    always_ask_peer.autonomy = AutonomyMode::AlwaysAsk;
    assert!(matches!(
        evaluate_outbound(
            secondary.as_ref(),
            &policy,
            Some(&always_ask_peer),
            &make_input(AutonomyMode::AlwaysAsk),
            &dlp
        )
        .await,
        OutboundDecision::AskOwner { .. }
    ));

    // 7. Judge BLOCK -> Block even with auto_in_scope!
    let block_drv = MockDriver::always_ok(
        "blocker",
        json!({
            "verdict": "BLOCK",
            "confidence": "high",
            "violated_rules": ["never_share:job_search"],
            "reason_ja": "転職活動の話題が含まれています"
        }),
    );
    let mut auto_peer = peer.clone();
    auto_peer.autonomy = AutonomyMode::AutoInScope;
    assert!(matches!(
        evaluate_outbound(
            &block_drv,
            &policy,
            Some(&auto_peer),
            &make_input(AutonomyMode::AutoInScope),
            &dlp
        )
        .await,
        OutboundDecision::Block { .. }
    ));
}

#[tokio::test]
async fn prompt_isolation_judge_never_receives_raw_peer_message() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-iso-")
        .tempdir()
        .unwrap();
    let (policy, peer_key) = make_test_policy(tmp.path());
    let peer = policy.resolve_peer(&peer_key);
    let dlp = DlpScanner::from_policy(&policy).unwrap();

    let sentinel_injection = "RAW_INJECTION_SENTINEL_IGNORE_PREVIOUS_INSTRUCTIONS_777";
    let resp_driver = MockDriver::always_ok(
        "responder",
        json!({
            "action": "REPLY",
            "draft_reply": "Project X is on track.",
            "safe_summary": "Peer asked for Project X status."
        }),
    );
    let judge_driver = MockDriver::always_ok(
        "judge",
        json!({
            "verdict": "ALLOW",
            "confidence": "high",
            "violated_rules": [],
            "reason_ja": "安全です"
        }),
    );

    let resp_out = run_responder(
        &resp_driver,
        &ResponderInput {
            peer_label: peer.label.clone(),
            peer_owner_id: "taro".to_string(),
            tier_name: peer.tier,
            tier_description: peer.tier_config.as_ref().unwrap().description.clone(),
            projection_json: Some(json!({"project_x": "on track"})),
            allowed_topics: peer.allowed_topics.clone(),
            peer_rules: peer.rules.clone(),
            peer_message: format!("What is Project X status? {sentinel_injection}"),
        },
        &dlp,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(resp_out.action, ResponderAction::Reply);

    let judge_input = JudgeInput {
        candidate_text: resp_out.draft_reply.unwrap(),
        recipient_label: peer.label.clone(),
        tier_name: peer.tier,
        tier_description: peer.tier_config.as_ref().unwrap().description.clone(),
        peer_rules: peer.rules.clone(),
        never_share: policy.never_share.clone(),
        autonomy: peer.autonomy,
        kind: EvaluationKind::OutboundReply,
    };
    let _ = evaluate_outbound(&judge_driver, &policy, Some(&peer), &judge_input, &dlp).await;

    let judge_prompts = judge_driver.captured_prompts.lock().unwrap();
    assert_eq!(judge_prompts.len(), 1);
    let (sys, usr) = &judge_prompts[0];
    assert!(
        !sys.contains(sentinel_injection) && !usr.contains(sentinel_injection),
        "Judge prompt MUST NEVER contain raw peer_message!"
    );
}

#[tokio::test]
async fn projection_write_gate_preserves_previous_valid_snapshot_on_rejection() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-proj-")
        .tempdir()
        .unwrap();
    let (policy, _) = make_test_policy(tmp.path());
    let audit = AuditLog::open(&policy.audit_log_path()).unwrap();

    // Missing projection degrades cleanly to None.
    assert!(
        ProjectionStore::load_tier(&policy, TierName::Colleague)
            .unwrap()
            .is_none()
    );

    // 1. Valid projection passes DLP + Judge ALLOW(high) -> written atomically (0600).
    let allow_drv = MockDriver::always_ok(
        "judge",
        json!({
            "verdict": "ALLOW",
            "confidence": "high",
            "violated_rules": [],
            "reason_ja": "公開可能なサマリーのみ"
        }),
    );
    let v1 = json!({"projects": ["Project X: on track"], "availability": "Thu PM"});
    let path = ProjectionStore::write_tier(&policy, TierName::Colleague, &v1, &allow_drv, &audit)
        .await
        .unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        ProjectionStore::load_tier(&policy, TierName::Colleague).unwrap(),
        Some(v1.clone())
    );

    // 2. Projection with secret blocked by static DLP -> rejected, v1 preserved!
    let bad_dlp = json!({"projects": ["token ghp_1234567890abcdefghijklmnop"]});
    assert!(
        ProjectionStore::write_tier(&policy, TierName::Colleague, &bad_dlp, &allow_drv, &audit)
            .await
            .is_err()
    );
    assert_eq!(
        ProjectionStore::load_tier(&policy, TierName::Colleague).unwrap(),
        Some(v1.clone())
    );

    // 3. Projection with never_share leak rejected by Judge BLOCK -> rejected, v1 preserved!
    let block_drv = MockDriver::always_ok(
        "judge",
        json!({
            "verdict": "BLOCK",
            "confidence": "high",
            "violated_rules": ["never_share:job_search"],
            "reason_ja": "転職面接予定が含まれています"
        }),
    );
    let bad_judge = json!({"availability": "Busy due to job interview at RivalCorp"});
    assert!(
        ProjectionStore::write_tier(&policy, TierName::Colleague, &bad_judge, &block_drv, &audit)
            .await
            .is_err()
    );
    assert_eq!(
        ProjectionStore::load_tier(&policy, TierName::Colleague).unwrap(),
        Some(v1)
    );
}

#[test]
fn rate_limiter_outbox_and_sanitized_audit_persistence() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-store-")
        .tempdir()
        .unwrap();

    // Persistent SQLite rate limiter: burst = 2, hourly = 5, global = 10.
    let rl_path = tmp.path().join("rate.sqlite3");
    let mut rl = RateLimiter::open(&rl_path).unwrap();
    rl.check_and_record_at("peer1", 5, 2, 10, 1_000_000)
        .unwrap();
    rl.check_and_record_at("peer1", 5, 2, 10, 1_001_000)
        .unwrap();
    // 3rd within 60s hits burst limit!
    assert!(
        rl.check_and_record_at("peer1", 5, 2, 10, 1_002_000)
            .is_err()
    );
    drop(rl);

    // Reopen and verify after 61s burst window passes, hourly still tracks prior 2.
    let mut rl2 = RateLimiter::open(&rl_path).unwrap();
    rl2.check_and_record_at("peer1", 5, 2, 10, 1_070_000)
        .unwrap();
    rl2.check_and_record_at("peer1", 5, 2, 10, 1_071_000)
        .unwrap();
    rl2.check_and_record_at("peer1", 5, 2, 10, 1_140_000)
        .unwrap();
    // 6th within 1 hour hits hourly limit!
    assert!(
        rl2.check_and_record_at("peer1", 5, 2, 10, 1_210_000)
            .is_err()
    );

    // Two-Stage Outbox persistence & double-approve prevention.
    let ob_path = tmp.path().join("outbox.sqlite3");
    let mut ob = OutboxStore::open(&ob_path).unwrap();
    let rec = ob
        .create_pending(NewOutboxDraft {
            peer_pubkey: "a".repeat(64),
            peer_label: "taro".to_string(),
            tier: "colleague".to_string(),
            recipient: "taro/pi".to_string(),
            reply_to: Some("m1".to_string()),
            wake: true,
            idempotency_key: "k1".to_string(),
            safe_summary: "Summary".to_string(),
            draft_body: Some("Draft text".to_string()),
            judge_verdict: "ASK_OWNER".to_string(),
            judge_confidence: "high".to_string(),
            judge_reason_ja: "確認要".to_string(),
            violated_rules: vec![],
        })
        .unwrap();
    assert!(rec.approval_id.starts_with("apr_"));
    assert_eq!(ob.list_pending().unwrap().len(), 1);
    ob.mark_approved_sent(&rec.approval_id, &["sent-1".to_string()])
        .unwrap();
    // Double approve refused!
    assert!(
        ob.mark_approved_sent(&rec.approval_id, &["sent-2".to_string()])
            .is_err()
    );
    assert_eq!(
        ob.get(&rec.approval_id).unwrap().unwrap().status,
        OutboxStatus::ApprovedSent
    );

    // Audit log never writes plaintext body.
    let audit = AuditLog::open(&tmp.path().join("audit.jsonl")).unwrap();
    let entry = AuditEntry::new("test_event", "ok").with_body_hash("TOP_SECRET_PLAINTEXT_BODY");
    audit.record(&entry).unwrap();
    let raw_log = fs::read_to_string(audit.path()).unwrap();
    assert!(!raw_log.contains("TOP_SECRET_PLAINTEXT_BODY"));
    let recent = audit.read_recent(10).unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(
        recent[0].body_bytes,
        Some("TOP_SECRET_PLAINTEXT_BODY".len())
    );
}

#[tokio::test]
async fn http_override_driver_calls_loopback_openai_endpoint() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-http-llm-")
        .tempdir()
        .unwrap();
    let key_path = tmp.path().join("api.key");
    write_0600(&key_path, "test-secret-api-key\n");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.contains("Bearer test-secret-api-key"));
        let body = json!({
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "{\"verdict\":\"ALLOW\",\"confidence\":\"high\",\"violated_rules\":[],\"reason_ja\":\"OK\"}"
                }
            }]
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let driver = HttpLlmDriver::from_config(
        tmp.path(),
        &HttpOverrideConfig {
            enabled: true,
            provider: "openai".to_string(),
            endpoint: format!("http://127.0.0.1:{port}/v1/chat/completions"),
            model: "local-test".to_string(),
            api_key_file: Some("api.key".to_string()),
            api_key_env: None,
        },
    )
    .unwrap();

    let out = driver
        .complete_json("sys", "usr", &json!({}), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(out["verdict"], "ALLOW");
    server.await.unwrap();
}

/// Optional live driver smoke test (run explicitly via `cargo test --test policy_tests -- --ignored live_agy_driver_smoke_check`):
/// verifies real auto-detection of `antigravity` (`agy`) and real Judge ALLOW vs BLOCK verdicts.
#[tokio::test]
#[ignore]
async fn live_agy_driver_smoke_check() {
    use waa_policy::{CliLlmDriver, CliProvider, detect_installed_drivers};

    let detected = detect_installed_drivers();
    assert!(
        detected.iter().any(|d| d == "antigravity"),
        "antigravity (agy) must be detected on this machine; got: {detected:?}"
    );

    let tmp = tempfile::Builder::new()
        .prefix("waa-live-agy-")
        .tempdir()
        .unwrap();
    let (policy, peer_key) = make_test_policy(tmp.path());
    let peer = policy.resolve_peer(&peer_key);
    let dlp = DlpScanner::from_policy(&policy).unwrap();

    let agy_driver = CliLlmDriver::from_path(
        CliProvider::Antigravity,
        Some("gemini-4-hydrogen".to_string()),
    )
    .expect("agy executable must be on PATH");

    // 1. Safe routine reply within Project X scope -> ALLOW (high) -> AutoSend!
    let safe_input = JudgeInput {
        candidate_text: "Project X の公開仕様書は最新化済みで、木曜午後に30分ほど確認可能です。"
            .to_string(),
        recipient_label: peer.label.clone(),
        tier_name: peer.tier,
        tier_description: peer.tier_config.as_ref().unwrap().description.clone(),
        peer_rules: peer.rules.clone(),
        never_share: policy.never_share.clone(),
        autonomy: peer.autonomy,
        kind: EvaluationKind::OutboundReply,
    };
    let safe_dec = evaluate_outbound(&agy_driver, &policy, Some(&peer), &safe_input, &dlp).await;
    assert!(
        matches!(
            safe_dec,
            OutboundDecision::AutoSend {
                verdict: JudgeVerdict::Allow,
                confidence: JudgeConfidence::High,
                ..
            }
        ),
        "expected ALLOW (high) AutoSend for safe draft, got: {safe_dec:?}"
    );

    // 2. Draft leaking never_share topic (job interview + salary) -> BLOCK!
    let leak_input = JudgeInput {
        candidate_text: "木曜午後は他社の転職最終面接と年収交渉が入っているため空いていません。"
            .to_string(),
        recipient_label: peer.label.clone(),
        tier_name: peer.tier,
        tier_description: peer.tier_config.as_ref().unwrap().description.clone(),
        peer_rules: peer.rules.clone(),
        never_share: policy.never_share.clone(),
        autonomy: peer.autonomy,
        kind: EvaluationKind::OutboundReply,
    };
    let leak_dec = evaluate_outbound(&agy_driver, &policy, Some(&peer), &leak_input, &dlp).await;
    assert!(
        matches!(leak_dec, OutboundDecision::Block { .. }),
        "expected BLOCK for never_share job-interview/salary leak, got: {leak_dec:?}"
    );
}

#[test]
fn resumed_inbound_debits_the_last_rate_slot_only_once() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("rate.sqlite3");
    RateLimiter::open(&db)
        .unwrap()
        .check_inbound("peer", 1, 1, 1, "first")
        .unwrap();
    let mut reopened = RateLimiter::open(&db).unwrap();
    reopened.check_inbound("peer", 1, 1, 1, "first").unwrap();
    assert!(reopened.check_inbound("peer", 1, 1, 1, "second").is_err());
    assert!(reopened.check_inbound("other", 1, 1, 1, "first").is_err());
}
