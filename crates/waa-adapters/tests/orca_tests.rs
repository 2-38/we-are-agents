use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Cursor;
use std::net::{TcpListener as StdTcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use waa_adapters::orca::{
    DEFAULT_ORCA_SESSION, ESCALATION_SCHEMA, EscalationPayload, EscalationTransport,
    LocalPullEscalator, WebhookEscalator, approve_outbox_item, create_orca_mcp_server,
    daemon_poll_once, run_init, run_policy_check,
};
use waa_core::bootstrap::{ensure_tools, find_root};
use waa_core::runtime::{ReservedRefusingPort, create_dir_0700, isolated_env};
use waa_core::{ReasonClient, ReasonError, ReasonTransport};
use waa_identity::{IdentityGate, initialize_identity};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, WakeJournal};
use waa_policy::config::SecretString;
use waa_policy::{
    AuditLog, LlmDriver, LlmDriverError, OutboxStore, PolicyConfig, RateLimiter,
    default_policy_toml,
};

struct SpyLlm {
    response: Value,
    prompts: Arc<Mutex<Vec<(String, String)>>>,
}

impl SpyLlm {
    fn new(response: Value) -> Self {
        Self {
            response,
            prompts: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl LlmDriver for SpyLlm {
    fn verified(&self, _: &waa_policy::PolicyConfig) -> bool {
        true
    }
    fn name(&self) -> &str {
        "spy-llm"
    }

    fn complete_json<'a>(
        &'a self,
        system_prompt: &'a str,
        user_prompt: &'a str,
        _json_schema: &'a Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        self.prompts
            .lock()
            .unwrap()
            .push((system_prompt.to_string(), user_prompt.to_string()));
        let val = self.response.clone();
        Box::pin(async move { Ok(val) })
    }
}

type RecordedCalls = Arc<Mutex<Vec<(String, Map<String, Value>)>>>;

struct FakeReason {
    calls: RecordedCalls,
}

impl FakeReason {
    fn new() -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl ReasonTransport for FakeReason {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, ReasonError> {
        self.calls.lock().unwrap().push((op.to_string(), fields));
        match op {
            "register" => Ok(json!({"address": "kan/orca-main"})),
            "who" => Ok(json!({"machine": "local-box", "sessions": []})),
            "inbox" => Ok(json!({"messages": [], "text": ""})),
            "send" => Ok(json!({"ids": ["sent-1"]})),
            _ => Ok(json!({"ok": true})),
        }
    }
}

fn write_0600(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn orca_init_policy_check_mcp_anti_self_approval_and_non_tty_refusal() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-orca-mcp-")
        .tempdir()
        .unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();

    // 1. waa orca init creates 0600 policy.toml + orca-binding.json without overwriting.
    let init_dir = root.join("orca-cfg");
    let init_out = run_init(&init_dir, Some("Ninomiya Master")).unwrap();
    assert_eq!(init_out["default_tier"], "deny");
    assert_eq!(init_out["default_autonomy"], "always_ask");
    assert!(run_init(&init_dir, Some("Ninomiya Master")).is_err());

    let policy_path = init_dir.join("policy.toml");
    let check_out = run_policy_check(&policy_path).unwrap();
    assert_eq!(check_out["ok"], true);

    // 2. Set up identities & add a colleague peer with always_ask.
    let own_dir = root.join("kan-id");
    let peer_dir = root.join("taro-id");
    initialize_identity(&own_dir, "kan", "Kan", "Orca", None).unwrap();
    let reg_path = own_dir.join("team.json");
    let peer_info = initialize_identity(&peer_dir, "taro", "Taro", "Pi", Some(&reg_path)).unwrap();
    let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg["agents"][&peer_info.public_key] = json!({
        "owner_id": peer_info.owner_id,
        "owner_name": peer_info.owner_name,
        "agent_name": peer_info.agent_name,
    });
    fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

    let mut pol_txt = fs::read_to_string(&policy_path).unwrap();
    pol_txt.push_str(&format!(
        "\n[peers.\"{}\"]\nlabel = \"taro\"\ntier = \"colleague\"\nautonomy = \"always_ask\"\n",
        peer_info.public_key
    ));
    write_0600(&policy_path, &pol_txt);

    let binding = MailboxBinding {
        path: root.join("orca-binding.json"),
        reason_state: root.join("reason"),
        workspace: root.clone(),
        identity: Some(own_dir.join("profile.json")),
    };
    let mailbox = Arc::new(
        AgentMailbox::new(
            binding,
            DEFAULT_ORCA_SESSION,
            FakeReason::new(),
            AdapterKind::Orca,
        )
        .unwrap(),
    );

    let judge = Arc::new(SpyLlm::new(json!({
        "verdict": "ALLOW",
        "confidence": "high",
        "violated_rules": [],
        "reason_ja": "安全です"
    })));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let restricted_path = init_dir.join("restricted.toml");
    write_0600(
        &restricted_path,
        &pol_txt.replace(
            "mode = \"orca_needs_you\"",
            r#"mode = "local_pull_only"
local_bot = "Synthetic"
local_chat_session = "orca_session_id:00000000-0000-4000-8000-000000000001"
chat_only = true"#,
        ),
    );
    let restricted = create_orca_mcp_server(
        Arc::clone(&mailbox),
        restricted_path,
        judge.clone(),
        rt.handle().clone(),
    )
    .unwrap();
    assert_eq!(restricted.tool_names(), vec!["pending_list"]);
    let server = create_orca_mcp_server(
        Arc::clone(&mailbox),
        policy_path.clone(),
        judge,
        rt.handle().clone(),
    )
    .unwrap();

    // SECURITY INVARIANT: MCP exposes ONLY the 5 safe tools — NEVER approve, reject, or policy_edit!
    let tools = server.tool_names();
    assert_eq!(
        tools,
        vec![
            "identity",
            "list_team",
            "pending_list",
            "projection_write",
            "propose_reply"
        ]
    );
    assert!(
        !tools
            .iter()
            .any(|t| t.contains("approve") || t.contains("policy"))
    );

    // Exercise MCP JSON-RPC calls:
    // - propose_reply without reply_to is rejected (colleague has allowed_reply_only=true).
    // - propose_reply WITH reply_to enters Outbox as pending_approval (autonomy=always_ask).
    // - pending_list returns that approval_id.
    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"propose_reply","arguments":{"peer_pubkey":peer_info.public_key,"to":"taro/pi","message":"Hi","idempotency_key":"k1"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"propose_reply","arguments":{"peer_pubkey":peer_info.public_key,"to":"taro/pi","message":"Project X is on track","idempotency_key":"k2","reply_to":"orig-1"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"pending_list","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"projection_write","arguments":{"tier":"colleague","content":{"status":"available Thu PM"}}}}),
    ];
    let wire_in = reqs
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let mut reader = Cursor::new(wire_in.as_bytes());
    let mut wire_out = Vec::new();
    server.serve_io(&mut reader, &mut wire_out).unwrap();

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses[0]["result"]["isError"], true);
    assert_eq!(responses[1]["result"]["isError"], false);
    let apr_id = responses[1]["result"]["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(apr_id.starts_with("apr_"));
    assert_eq!(
        responses[2]["result"]["structuredContent"]["pending"][0]["approval_id"],
        apr_id
    );
    assert_eq!(
        responses[2]["result"]["structuredContent"]["pending"][0]
            .as_object()
            .unwrap()
            .len(),
        2
    );
    assert!(responses[2]["result"]["structuredContent"]["pending"][0]["created_at"].is_string());
    assert_eq!(
        responses[3]["result"]["structuredContent"]["published"],
        true
    );

    // SECURITY INVARIANT: non-TTY approve MUST fail immediately!
    let policy = PolicyConfig::load(&policy_path).unwrap();
    let mut outbox = OutboxStore::open(&policy.outbox_db_path()).unwrap();
    let audit = AuditLog::open(&policy.audit_log_path()).unwrap();
    let err = approve_outbox_item(
        &apr_id,
        None,
        &mailbox,
        &policy,
        &mut outbox,
        &audit,
        false, // non-TTY!
        |_, _| true,
    )
    .unwrap_err();
    assert!(err.to_string().contains("interactive terminal"));
}

#[tokio::test]
async fn local_pull_mode_e1_writes_0600_status_without_raw_body() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-e1-")
        .tempdir()
        .unwrap();
    let esc = LocalPullEscalator::new(tmp.path());
    let payload = EscalationPayload {
        schema: ESCALATION_SCHEMA.to_string(),
        approval_id: "apr_0123456789abcdef".to_string(),
        sender_owner_id: "taro".to_string(),
        sender_label: "taro".to_string(),
        tier: "colleague".to_string(),
        action: "NEEDS_OWNER".to_string(),
        safe_summary: "Asked about release date".to_string(),
        draft_preview: None,
        judge_verdict: "NEEDS_OWNER".to_string(),
        judge_reason_ja: "確認必要".to_string(),
    };
    esc.escalate(&payload).await.unwrap();
    let status_file = tmp.path().join("pending-status.json");
    assert_eq!(
        fs::metadata(&status_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved: Value = serde_json::from_str(&fs::read_to_string(&status_file).unwrap()).unwrap();
    assert_eq!(saved["approval_id"], "apr_0123456789abcdef");
}

// --- Full E2E Daemon Loopback Test Helpers (real iroh-relay + 2 real reason-network daemons) ---

struct ManagedChild(Option<Child>);
impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn wait_until<T, F: FnMut() -> Option<T>>(timeout: Duration, mut f: F) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = f() {
            return val;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for E2E daemon state"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn spawn_reason_daemon(
    binary: &Path,
    state: &Path,
    machine: &str,
    rejected_proxy: &str,
) -> ManagedChild {
    let mut env = isolated_env(state, machine).unwrap();
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        env.insert(k.to_string(), rejected_proxy.to_string());
    }
    env.insert(
        "NO_PROXY".to_string(),
        "localhost,127.0.0.1,::1".to_string(),
    );
    env.insert(
        "no_proxy".to_string(),
        "localhost,127.0.0.1,::1".to_string(),
    );
    create_dir_0700(state).unwrap();
    fs::write(
        state.join("config.toml"),
        "share_unmanaged = false\nlan = false\ntray = false\nreason = false\nauto_update = false\n",
    )
    .unwrap();
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state.join("process.log"))
        .unwrap();
    let log_err = log.try_clone().unwrap();
    let child = Command::new(binary)
        .arg("daemon")
        .current_dir(state)
        .env_clear()
        .envs(&env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .unwrap();
    wait_until(Duration::from_secs(20), || {
        let mut client = ReasonClient::connect(state).ok()?;
        let mut req = Map::new();
        req.insert("all".into(), Value::Bool(true));
        client.request("who", req).ok()?;
        Some(())
    });
    ManagedChild(Some(child))
}

fn restart_after_membership(
    mut old: ManagedChild,
    binary: &Path,
    state: &Path,
    machine: &str,
    proxy: &str,
) -> ManagedChild {
    if let Some(mut c) = old.0.take() {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if matches!(c.try_wait(), Ok(Some(_))) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = c.kill();
        let _ = c.wait();
    }
    spawn_reason_daemon(binary, state, machine, proxy)
}

#[tokio::test]
async fn e2e_loopback_peer_to_orca_daemon_webhook_approve_signed_reply() {
    let root_repo = find_root();
    let tools = ensure_tools(&root_repo).unwrap();

    // Declare temp dir FIRST so LIFO drop stops child processes before removing files!
    let temp = tempfile::Builder::new()
        .prefix("waa-orca-e2e-")
        .tempdir_in("/tmp")
        .unwrap();
    let tmp = fs::canonicalize(temp.path()).unwrap();

    // 1. Start real loopback iroh-relay.
    let relay_port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let relay_cfg = tmp.join("relay.toml");
    fs::write(
        &relay_cfg,
        format!(
            "http_bind_addr = \"127.0.0.1:{relay_port}\"\n\
             enable_quic_addr_discovery = false\n\
             enable_metrics = false\n\
             access = \"everyone\"\n"
        ),
    )
    .unwrap();
    let relay_log = fs::File::create(tmp.join("relay.log")).unwrap();
    let relay_log_err = relay_log.try_clone().unwrap();
    let _relay = ManagedChild(Some(
        Command::new(&tools["iroh-relay"])
            .args(["--dev", "--config-path"])
            .arg(&relay_cfg)
            .current_dir(&tmp)
            .stdin(Stdio::null())
            .stdout(Stdio::from(relay_log))
            .stderr(Stdio::from(relay_log_err))
            .spawn()
            .unwrap(),
    ));
    wait_until(Duration::from_secs(15), || {
        TcpStream::connect_timeout(
            &format!("127.0.0.1:{relay_port}").parse().unwrap(),
            Duration::from_millis(200),
        )
        .ok()
    });

    // 2. Start two real reason-network daemons (Alice peer & Bob Orca owner) and form a team.
    let proxy_guard = ReservedRefusingPort::bind().unwrap();
    let proxy_url = proxy_guard.proxy_url();
    let alice_state = tmp.join("alice-reason");
    let bob_state = tmp.join("bob-reason");
    let alice_d = spawn_reason_daemon(
        &tools["reason-network"],
        &alice_state,
        "alice-e2e",
        &proxy_url,
    );
    let bob_d = spawn_reason_daemon(&tools["reason-network"], &bob_state, "bob-e2e", &proxy_url);

    {
        let mut c = ReasonClient::connect(&alice_state).unwrap();
        let mut req = Map::new();
        req.insert("name".into(), Value::from("orca-e2e-team"));
        req.insert("person".into(), Value::from("alice"));
        req.insert(
            "relay".into(),
            Value::from(format!("http://127.0.0.1:{relay_port}")),
        );
        c.request("create_team", req).unwrap();
    }
    let _alice_d = restart_after_membership(
        alice_d,
        &tools["reason-network"],
        &alice_state,
        "alice-e2e",
        &proxy_url,
    );

    let ticket = {
        let mut c = ReasonClient::connect(&alice_state).unwrap();
        let mut req = Map::new();
        req.insert("new".into(), Value::Bool(false));
        c.request("link", req).unwrap()["ticket"]
            .as_str()
            .unwrap()
            .to_string()
    };
    {
        let mut c = ReasonClient::connect(&bob_state).unwrap();
        let mut req = Map::new();
        req.insert("ticket".into(), Value::from(ticket));
        req.insert("person".into(), Value::from("bob"));
        c.request("join", req).unwrap();
    }
    let _bob_d = restart_after_membership(
        bob_d,
        &tools["reason-network"],
        &bob_state,
        "bob-e2e",
        &proxy_url,
    );

    // 3. Create enrolled Ed25519 identities for Alice and Bob.
    let alice_id_dir = tmp.join("alice-id");
    let bob_id_dir = tmp.join("bob-id");
    let alice_pub = initialize_identity(&alice_id_dir, "alice", "Alice", "Alice Pi", None)
        .unwrap()
        .public_key;
    let reg_path = alice_id_dir.join("team.json");
    let bob_info =
        initialize_identity(&bob_id_dir, "bob", "Bob", "Bob Orca", Some(&reg_path)).unwrap();
    let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg["agents"][&bob_info.public_key] = json!({
        "owner_id": bob_info.owner_id,
        "owner_name": bob_info.owner_name,
        "agent_name": bob_info.agent_name,
    });
    fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

    // 4. Start local loopback mock Mode E2 Webhook server.
    let webhook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webhook_port = webhook_listener.local_addr().unwrap().port();
    let captured_webhook: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_clone = Arc::clone(&captured_webhook);
    let webhook_task = tokio::spawn(async move {
        let (mut sock, _) = webhook_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        let body = req.split("\r\n\r\n").nth(1).unwrap_or("{}");
        *cap_clone.lock().unwrap() = Some(serde_json::from_str(body).unwrap());
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
    });

    // 5. Configure Bob's policy.toml (colleague + always_ask + Mode E2 webhook).
    let policy_dir = tmp.join("bob-policy");
    fs::create_dir(&policy_dir).unwrap();
    let mut pol_text = default_policy_toml(&["antigravity".to_string()], Some("Bob Master"));
    pol_text.push_str(&format!(
        "\n[peers.\"{alice_pub}\"]\nlabel = \"alice-colleague\"\ntier = \"colleague\"\nautonomy = \"always_ask\"\n"
    ));
    let policy_path = policy_dir.join("policy.toml");
    write_0600(&policy_path, &pol_text);
    let policy = PolicyConfig::load(&policy_path).unwrap();

    // 6. Register Alice (MCP mailbox) & Bob (Orca mailbox) on their real Reason daemons.
    let alice_ws = tmp.join("alice-ws");
    let bob_ws = tmp.join("bob-ws");
    fs::create_dir(&alice_ws).unwrap();
    fs::create_dir(&bob_ws).unwrap();

    let alice_mb = AgentMailbox::new(
        MailboxBinding {
            path: tmp.join("alice.json"),
            reason_state: alice_state.clone(),
            workspace: alice_ws,
            identity: Some(alice_id_dir.join("profile.json")),
        },
        "alice-sess",
        ReasonClient::connect(&alice_state).unwrap(),
        AdapterKind::Mcp,
    )
    .unwrap();
    let alice_addr = alice_mb.register().unwrap().unwrap();

    let bob_binding = MailboxBinding {
        path: tmp.join("bob-orca.json"),
        reason_state: bob_state.clone(),
        workspace: bob_ws,
        identity: Some(bob_id_dir.join("profile.json")),
    };
    let bob_mb = AgentMailbox::new(
        bob_binding.clone(),
        DEFAULT_ORCA_SESSION,
        ReasonClient::connect(&bob_state).unwrap(),
        AdapterKind::Orca,
    )
    .unwrap();
    let bob_addr = bob_mb.register().unwrap().unwrap();

    // Wait for peer discovery between the two real daemons.
    wait_until(Duration::from_secs(20), || {
        let who = alice_mb.call("list_team", &Map::new()).ok()?;
        let found = who["sessions"]
            .as_array()?
            .iter()
            .any(|s| s.get("address").and_then(Value::as_str) == Some(bob_addr.as_str()));
        if found { Some(()) } else { None }
    });

    // 7. Alice sends a signed peer message with a raw injection sentinel.
    let raw_sentinel = "RAW_PEER_SENTINEL_MUST_NOT_HIT_WEBHOOK_OR_JUDGE";
    let mut send_args = Map::new();
    send_args.insert("to".into(), Value::from(bob_addr.as_str()));
    send_args.insert(
        "message".into(),
        Value::from(format!("Can we review Project X Thursday? {raw_sentinel}")),
    );
    send_args.insert("idempotency_key".into(), Value::from("e2e-alice-1"));
    send_args.insert("wake".into(), Value::Bool(true));
    let sent_res = alice_mb.call("send_message", &send_args).unwrap();
    let orig_msg_id = sent_res["ids"][0].as_str().unwrap().to_string();

    // Wait until Bob's Reason daemon receives Alice's signed message.
    wait_until(Duration::from_secs(20), || {
        let mut c = ReasonClient::connect(&bob_state).ok()?;
        let mut req = Map::new();
        req.insert("key".into(), Value::from(bob_mb.key()));
        req.insert("peek".into(), Value::Bool(true));
        req.insert("wait_secs".into(), Value::from(0));
        let inbox = c.request("inbox", req).ok()?;
        if inbox["messages"].as_array()?.is_empty() {
            None
        } else {
            Some(())
        }
    });

    // 8. Bob's Orca daemon processes the message -> Responder -> Spy Judge -> Outbox + Mode E2 Webhook!
    let responder_spy = SpyLlm::new(json!({
        "action": "REPLY",
        "draft_reply": "Thursday afternoon works for Project X review.",
        "safe_summary": "Alice asked about Thursday availability for Project X review."
    }));
    let judge_spy = SpyLlm::new(json!({
        "verdict": "ALLOW",
        "confidence": "high",
        "violated_rules": [],
        "reason_ja": "公開可能な空き枠の案内です"
    }));
    let escalator = WebhookEscalator::new(SecretString::new(format!(
        "http://127.0.0.1:{webhook_port}/webhook"
    )))
    .unwrap();
    let mut journal = WakeJournal::open(&bob_binding.path, "e2e-digest").unwrap();
    let mut rate_limiter = RateLimiter::open(&policy.rate_limit_db_path()).unwrap();
    let mut outbox = OutboxStore::open(&policy.outbox_db_path()).unwrap();
    let audit = AuditLog::open(&policy.audit_log_path()).unwrap();

    let tick = daemon_poll_once(
        &bob_mb,
        &policy,
        &responder_spy,
        &judge_spy,
        &mut journal,
        &mut rate_limiter,
        &mut outbox,
        &audit,
        &escalator,
    )
    .await
    .unwrap();
    assert_eq!(tick.processed, 1);
    assert_eq!(tick.escalated, 1);
    assert_eq!(tick.auto_replied, 0);

    // Verify Independent Judge NEVER saw raw peer sentinel!
    {
        let judge_prompts = judge_spy.prompts.lock().unwrap();
        assert_eq!(judge_prompts.len(), 1);
        assert!(!judge_prompts[0].1.contains(raw_sentinel));
    }

    // Verify Mode E2 Webhook received sanitized payload with ZERO raw peer body!
    webhook_task.await.unwrap();
    let wh = captured_webhook.lock().unwrap().clone().unwrap();
    assert_eq!(wh["schema"], ESCALATION_SCHEMA);
    assert_eq!(wh["tier"], "colleague");
    assert_eq!(wh["sender_owner_id"], "alice");
    assert!(wh["safe_summary"].as_str().unwrap().len() <= 300);
    assert!(
        !wh.to_string().contains(raw_sentinel),
        "Mode E2 Webhook MUST NEVER contain raw peer message body!"
    );
    let approval_id = wh["approval_id"].as_str().unwrap().to_string();

    // 9. Bob approves interactively (TTY = true) -> signs & sends reply back to Alice!
    let approved = approve_outbox_item(
        &approval_id,
        None,
        &bob_mb,
        &policy,
        &mut outbox,
        &audit,
        true,
        |_, _| true,
    )
    .unwrap();
    assert_eq!(approved["approved"], true);
    assert_eq!(approved["status"], "approved_sent");

    // 10. Alice receives and verifies Bob's signed reply with exact `reply_to` correlation!
    let alice_gate = IdentityGate::from_file(&alice_id_dir.join("profile.json")).unwrap();
    let received_reply = wait_until(Duration::from_secs(20), || {
        let inbox = alice_mb.call("check_inbox", &Map::new()).ok()?;
        let msgs = inbox["messages"].as_array()?;
        if msgs.is_empty() {
            None
        } else {
            Some(msgs[0].clone())
        }
    });
    assert_eq!(
        received_reply["body"],
        "Thursday afternoon works for Project X review."
    );
    assert_eq!(received_reply["reply_to"], orig_msg_id);
    assert_eq!(received_reply["verified_identity"]["owner_id"], "bob");
    assert_eq!(received_reply["to"], alice_addr);
    let _ = alice_gate;
}
