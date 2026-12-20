use std::fs;
use std::future::Future;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use waa_adapters::mcp::{DEFAULT_MCP_SESSION, create_signed_mcp_server};
use waa_adapters::openclaw::{
    HookClient, HookTransport, OpenClawBinding, OpenClawError, wake_once as openclaw_wake_once,
};
use waa_adapters::pi::{EMBEDDED_PI_ADAPTER_MJS, EMBEDDED_PI_EXTENSION_MJS};
use waa_adapters::t3::{
    T3Binding, T3Bridge, T3Error, T3Inbox, T3McpClient, T3Transport, create_inbox_server,
    serve_t3_bridge_io, wake_once as t3_wake_once,
};
use waa_core::{NetworkError, NetworkTransport};
use waa_identity::{IdentityGate, initialize_identity};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, WakeJournal};

type RecordedCalls = Arc<Mutex<Vec<(String, Map<String, Value>)>>>;

#[derive(Clone)]
struct FakeNetwork {
    calls: RecordedCalls,
    messages: Arc<Mutex<Vec<Value>>>,
    address: String,
}

impl FakeNetwork {
    fn new(address: &str) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            messages: Arc::new(Mutex::new(Vec::new())),
            address: address.to_string(),
        }
    }
}

impl NetworkTransport for FakeNetwork {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, NetworkError> {
        self.calls.lock().unwrap().push((op.to_string(), fields));
        match op {
            "register" => Ok(json!({ "address": self.address })),
            "inbox" => Ok(json!({
                "messages": self.messages.lock().unwrap().clone(),
                "text": "UNFILTERED RAW UPSTREAM TEXT",
            })),
            "who" => {
                Ok(json!({ "machine": "workstation", "sessions": [{"address": "peer/agent"}] }))
            }
            "send" => Ok(json!({ "ids": ["sent-1"] })),
            _ => Ok(json!({ "ok": true })),
        }
    }
}

fn setup_identities(root: &std::path::Path) -> (PathBuf, IdentityGate, IdentityGate) {
    let own_dir = root.join("own");
    let peer_dir = root.join("peer");
    initialize_identity(&own_dir, "alice", "Alice", "Claude MCP", None).unwrap();
    let reg_path = own_dir.join("team.json");
    let peer_info = initialize_identity(&peer_dir, "bob", "Bob", "Codex", Some(&reg_path)).unwrap();
    let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg["agents"][&peer_info.public_key] = json!({
        "owner_id": peer_info.owner_id,
        "owner_name": peer_info.owner_name,
        "agent_name": peer_info.agent_name,
    });
    fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();
    let own_profile = own_dir.join("profile.json");
    let own_gate = IdentityGate::from_file(&own_profile).unwrap();
    let peer_gate = IdentityGate::from_file(&peer_dir.join("profile.json")).unwrap();
    (own_profile, own_gate, peer_gate)
}

#[test]
fn signed_waa_mcp_full_stdio_round_trip() {
    let temp = tempfile::Builder::new()
        .prefix("waa-mcp-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let (own_profile, _own_gate, peer_gate) = setup_identities(&root);

    // Unsigned binding is strictly rejected by `waa mcp`.
    let unsigned_binding = MailboxBinding {
        path: root.join("unsigned.json"),
        network_state: root.join("reason"),
        workspace: root.clone(),
        identity: None,
    };
    assert!(
        create_signed_mcp_server(
            unsigned_binding,
            DEFAULT_MCP_SESSION,
            FakeNetwork::new("alice/mcp")
        )
        .is_err()
    );

    let signed_binding = MailboxBinding {
        path: root.join("mcp.json"),
        network_state: root.join("reason"),
        workspace: root.clone(),
        identity: Some(own_profile),
    };
    let reason = FakeNetwork::new("alice/mcp-default");
    let calls = Arc::clone(&reason.calls);

    let signed_msg = peer_gate
        .sign(
            "Hello from Bob's Codex over signed MCP!",
            "bob/codex",
            "alice/mcp-default@workstation",
            None,
            true,
            "bob-send-1",
        )
        .unwrap();
    reason.messages.lock().unwrap().extend([
        json!({ "id": "unsigned-bad", "wake": true, "body": "UNSIGNED SECRET BODY" }),
        json!({ "id": "signed-ok", "wake": true, "body": signed_msg }),
    ]);

    let (_mb, server) =
        create_signed_mcp_server(signed_binding, DEFAULT_MCP_SESSION, reason).unwrap();

    // Drive the stdio MCP server over JSON-RPC 2.0 lines.
    let rpc_requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"claude-code","version":"1.0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"identity","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_team","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"check_inbox","arguments":{}}}),
        // Try to ack quarantined ID -> must fail (isError = true).
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ack_messages","arguments":{"ids":["unsigned-bad"]}}}),
        // Ack offered verified ID -> must succeed.
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ack_messages","arguments":{"ids":["signed-ok"]}}}),
        // Send signed reply -> peer must be able to verify it.
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"send_message","arguments":{"to":"bob/codex","message":"Signed reply from Claude MCP","idempotency_key":"reply-1","reply_to":"signed-ok","wake":true}}}),
    ];

    let mut wire_in = String::new();
    for req in &rpc_requests {
        wire_in.push_str(&req.to_string());
        wire_in.push('\n');
    }
    let mut reader = Cursor::new(wire_in.as_bytes());
    let mut wire_out = Vec::new();
    server.serve_io(&mut reader, &mut wire_out).unwrap();

    let out_str = String::from_utf8(wire_out).unwrap();
    // Notification receives no response -> 8 responses total.
    let responses: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), 8);

    // 1. initialize
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        "we-are-agents-mcp"
    );

    // 2. tools/list
    let tool_names: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "ack_messages",
            "check_inbox",
            "identity",
            "list_team",
            "send_message"
        ]
    );

    // 3. identity
    assert_eq!(
        responses[2]["result"]["structuredContent"]["owner_id"],
        "alice"
    );
    assert_eq!(responses[2]["result"]["isError"], false);

    // 4. list_team
    assert!(
        responses[3]["result"]["structuredContent"]["notice"]
            .as_str()
            .unwrap()
            .contains("Discovery names are claims")
    );

    // 5. check_inbox quarantines unsigned without leaking body
    let inbox_sc = &responses[4]["result"]["structuredContent"];
    assert_eq!(inbox_sc["message_ids"], json!(["signed-ok"]));
    assert_eq!(
        inbox_sc["quarantined"],
        json!([{"id": "unsigned-bad", "reason": "unsigned_message"}])
    );
    assert!(!out_str.contains("UNSIGNED SECRET BODY"));
    assert!(!out_str.contains("UNFILTERED RAW UPSTREAM TEXT"));

    // 6. ack quarantined fails
    assert_eq!(responses[5]["result"]["isError"], true);

    // 7. ack offered succeeds
    assert_eq!(responses[6]["result"]["isError"], false);
    assert_eq!(
        responses[6]["result"]["structuredContent"]["acknowledged_ids"],
        json!(["signed-ok"])
    );

    // 8. send_message produced a valid Ed25519 envelope verifiable by peer
    assert_eq!(responses[7]["result"]["isError"], false);
    let sent_fields = calls
        .lock()
        .unwrap()
        .iter()
        .find(|(op, _)| op == "send")
        .unwrap()
        .1
        .clone();
    let verified = peer_gate
        .filter_inbox(
            &json!({
                "messages": [{
                    "id": "sent-1",
                    "body": sent_fields["body"],
                    "wake": sent_fields["wake"],
                    "reply_to": sent_fields["reply_to"],
                }],
                "text": "raw",
            }),
            "bob/codex",
            None,
        )
        .unwrap();
    assert_eq!(
        verified["messages"][0]["body"],
        "Signed reply from Claude MCP"
    );
    assert_eq!(verified["messages"][0]["reply_to"], "signed-ok");
    assert_eq!(
        verified["messages"][0]["verified_identity"]["owner_id"],
        "alice"
    );
}

struct FakeT3 {
    thread: Value,
    receipt: Value,
    sends: Vec<Value>,
    fail_send: bool,
}

impl T3Transport for FakeT3 {
    fn call<'a>(
        &'a mut self,
        name: &'a str,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, T3Error>> + Send + 'a>> {
        Box::pin(async move {
            if name == "t3_thread_read" {
                return Ok(json!({ "thread": self.thread }));
            }
            self.sends.push(arguments);
            if self.fail_send {
                return Err(T3Error::new("simulated network failure"));
            }
            Ok(self.receipt.clone())
        })
    }
}

#[tokio::test]
async fn t3_wake_and_streamable_http_sse_client() {
    let temp = tempfile::Builder::new()
        .prefix("waa-t3-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let (own_profile, own_gate, peer_gate) = setup_identities(&root);

    let binding_path = root.join("t3.json");
    let token_path = root.join("t3.token");
    fs::write(&token_path, "synthetic-t3-bearer\n").unwrap();

    // Start a real loopback HTTP Streamable HTTP MCP stub returning SSE for tools/call.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ws_str = root.to_string_lossy().into_owned();
    let captured_sends: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_sends);

    let server_task = tokio::spawn(async move {
        for _ in 0..5 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                continue;
            }
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req_text.contains("authorization: Bearer synthetic-t3-bearer")
                    || req_text.contains("Authorization: Bearer synthetic-t3-bearer")
            );

            if req_text.starts_with("DELETE ") {
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                break;
            }
            let body_part = req_text.split("\r\n\r\n").nth(1).unwrap_or("");
            let rpc: Value = serde_json::from_str(body_part).unwrap();
            let method = rpc["method"].as_str().unwrap_or("");

            if method == "initialize" {
                let resp_body = json!({
                    "jsonrpc": "2.0",
                    "id": rpc["id"],
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "t3-stub", "version": "1.0"}
                    }
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMCP-Session-Id: sid-42\r\nContent-Length: {}\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                sock.write_all(http.as_bytes()).await.unwrap();
            } else if method == "notifications/initialized" {
                sock.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            } else if method == "tools/call" {
                let tool = rpc["params"]["name"].as_str().unwrap();
                let payload = if tool == "t3_thread_read" {
                    json!({
                        "thread": {
                            "threadId": "thread-1",
                            "projectId": "project-1",
                            "archived": false,
                            "worktreePath": ws_str,
                        }
                    })
                } else {
                    captured_clone
                        .lock()
                        .unwrap()
                        .push(rpc["params"]["arguments"].clone());
                    json!({
                        "threadId": "thread-1",
                        "messageId": "t3-msg-1",
                        "runId": "t3-run-1",
                        "delivery": "queued",
                    })
                };
                // Return as SSE `text/event-stream` to verify SSE parsing!
                let rpc_resp = json!({
                    "jsonrpc": "2.0",
                    "id": rpc["id"],
                    "result": {
                        "content": [],
                        "structuredContent": payload,
                        "isError": false
                    }
                })
                .to_string();
                let sse = format!("event: message\ndata: {rpc_resp}\n\n");
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                    sse.len(),
                    sse
                );
                sock.write_all(http.as_bytes()).await.unwrap();
            }
        }
    });

    fs::write(
        &binding_path,
        json!({
            "network_state": "reason",
            "environment_id": "env-1",
            "project_id": "project-1",
            "thread_id": "thread-1",
            "workspace": ".",
            "mcp_url": format!("http://127.0.0.1:{port}/mcp"),
            "token_file": "t3.token",
            "identity": own_profile.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();
    let binding = T3Binding::load(&binding_path).unwrap();
    let mut journal = WakeJournal::open(&binding.path, binding.digest()).unwrap();
    let mut reason = FakeNetwork::new("alice/t3");
    let signed_body = peer_gate
        .sign(
            "PRIVATE PEER TEXT",
            "bob/pi",
            "alice/t3",
            None,
            true,
            "t3-wake-1",
        )
        .unwrap();
    reason.messages.lock().unwrap().push(json!({
        "id": "mail-1",
        "wake": true,
        "reply_to": null,
        "body": signed_body,
    }));

    let mut client = T3McpClient::connect(binding.clone()).await.unwrap();
    let outcome = t3_wake_once(
        &binding,
        &mut reason,
        &mut client,
        &mut journal,
        Some(&own_gate),
    )
    .await
    .unwrap();
    assert_eq!(outcome, "accepted");
    client.close().await;
    server_task.await.unwrap();

    {
        let sends = captured_sends.lock().unwrap();
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0]["mode"], "queue");
        let msg_text = sends[0]["message"].as_str().unwrap();
        assert!(msg_text.contains("\"mail-1\""));
        assert!(!msg_text.contains("PRIVATE PEER TEXT"));
    }

    // Verify unknown status suppresses duplicate wake on FakeT3.
    reason.messages.lock().unwrap().push(json!({
        "id": "mail-2",
        "wake": true,
        "reply_to": null,
        "body": peer_gate.sign("SECOND", "bob/pi", "alice/t3", None, true, "t3-wake-2").unwrap(),
    }));
    let mut failing_t3 = FakeT3 {
        thread: json!({"threadId": "thread-1", "projectId": "project-1", "archived": false, "worktreePath": root.to_string_lossy()}),
        receipt: json!({}),
        sends: Vec::new(),
        fail_send: true,
    };
    assert!(
        t3_wake_once(
            &binding,
            &mut reason,
            &mut failing_t3,
            &mut journal,
            Some(&own_gate)
        )
        .await
        .is_err()
    );
    failing_t3.fail_send = false;
    assert_eq!(
        t3_wake_once(
            &binding,
            &mut reason,
            &mut failing_t3,
            &mut journal,
            Some(&own_gate)
        )
        .await
        .unwrap(),
        "already_notified"
    );
    assert_eq!(failing_t3.sends.len(), 1);

    // T3 inbox MCP & JSONL bridge check.
    let inbox = Arc::new(T3Inbox::new(binding.clone(), FakeNetwork::new("alice/t3")).unwrap());
    let mcp_srv = create_inbox_server(Arc::clone(&inbox));
    assert_eq!(
        mcp_srv.tool_names(),
        vec!["ack_messages", "check_inbox", "identity", "send_message"]
    );
    let bridge = T3Bridge::new(T3Inbox::new(binding, FakeNetwork::new("alice/t3")).unwrap());
    let mut b_in = Cursor::new(b"{\"id\":1,\"op\":\"identity\"}\n{\"id\":2,\"op\":\"bad\"}\n");
    let mut b_out = Vec::new();
    serve_t3_bridge_io(&bridge, &mut b_in, &mut b_out).unwrap();
    let lines: Vec<Value> = String::from_utf8(b_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["ok"], true);
    assert_eq!(lines[1]["ok"], false);
}

#[tokio::test]
async fn openclaw_wake_and_hook_http_classification() {
    let temp = tempfile::Builder::new()
        .prefix("waa-oc-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let (own_profile, _own_gate, peer_gate) = setup_identities(&root);

    let mailbox_path = root.join("mailbox.json");
    fs::write(
        &mailbox_path,
        json!({
            "network_state": "reason",
            "workspace": ".",
            "identity": own_profile.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();
    let token_path = root.join("hook.token");
    fs::write(&token_path, "synthetic-openclaw-token\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Start a loopback HTTP server handling 200, 503 (recoverable), and 401 (fatal).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        let statuses = [
            (
                200,
                r#"{"ok":true,"mode":"now","eventOutcome":"queued","debug":"PRIVATE"}"#,
            ),
            (503, r#"{"error":"PRIVATE 503"}"#),
            (401, r#"{"error":"PRIVATE 401"}"#),
        ];
        for (code, body) in statuses {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("POST /hooks/wake "));
            assert!(req.contains("Bearer synthetic-openclaw-token"));
            let resp = format!(
                "HTTP/1.1 {code} TEST\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let wake_path = root.join("wake.json");
    fs::write(
        &wake_path,
        json!({
            "mailbox_binding": "mailbox.json",
            "session": "agent:waa-test:main",
            "gateway_url": format!("http://127.0.0.1:{port}/hooks/wake"),
            "token_file": "hook.token",
            "agent_id": "waa-test",
        })
        .to_string(),
    )
    .unwrap();
    let binding = OpenClawBinding::load(&wake_path).unwrap();
    let mut journal = WakeJournal::open(&binding.path, binding.digest()).unwrap();
    let reason = FakeNetwork::new("alice/openclaw-main");
    let signed = peer_gate
        .sign(
            "PRIVATE OC BODY",
            "bob/pi",
            "alice/openclaw-main",
            None,
            true,
            "oc-1",
        )
        .unwrap();
    reason.messages.lock().unwrap().push(json!({
        "id": "oc-mail-1",
        "wake": true,
        "reply_to": null,
        "body": signed,
    }));

    let mailbox = AgentMailbox::new(
        binding.mailbox.clone(),
        binding.session.clone(),
        reason,
        AdapterKind::OpenClaw,
    )
    .unwrap();
    let mut hook = HookClient::connect(&binding).unwrap();

    // 1. 200 -> accepted, no peer body leaked, offered remains empty.
    assert_eq!(
        openclaw_wake_once(&binding, &mailbox, &mut hook, &mut journal)
            .await
            .unwrap(),
        "accepted"
    );
    assert!(mailbox.offered_snapshot().is_empty());

    // 2. 503 -> Recoverable without leaking response.
    let err_503 = hook
        .post(json!({"text": "x", "mode": "now", "agentId": "waa-test"}))
        .await
        .unwrap_err();
    assert!(matches!(err_503, OpenClawError::Recoverable(_)));
    assert!(!err_503.to_string().contains("PRIVATE"));

    // 3. 401 -> Fatal without leaking response.
    let err_401 = hook
        .post(json!({"text": "x", "mode": "now", "agentId": "waa-test"}))
        .await
        .unwrap_err();
    assert!(matches!(err_401, OpenClawError::Fatal(_)));
    assert!(!err_401.to_string().contains("PRIVATE"));

    server_task.await.unwrap();
}

#[test]
fn binding_validation_rejects_unsafe_urls_and_mismatched_sessions() {
    let temp = tempfile::Builder::new()
        .prefix("waa-bind-val-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let (own_profile, _, _) = setup_identities(&root);

    // T3 binding rejections.
    let t3_path = root.join("t3.json");
    for bad_url in [
        "http://100.80.0.1/mcp",
        "https://user:secret@example.test/mcp",
        "https://example.test/mcp?token=secret",
        "https://example.test/mcp#secret",
        "http://127.0.0.1:0/mcp",
    ] {
        fs::write(
            &t3_path,
            json!({
                "network_state": "reason",
                "environment_id": "env-1",
                "project_id": "proj-1",
                "thread_id": "thread-1",
                "workspace": ".",
                "mcp_url": bad_url,
                "token_file": "tok",
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            T3Binding::load(&t3_path).is_err(),
            "expected T3 error for {bad_url}"
        );
    }

    // OpenClaw binding rejections.
    let mb_path = root.join("mb.json");
    fs::write(
        &mb_path,
        json!({
            "network_state": "reason",
            "workspace": ".",
            "identity": own_profile.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();
    let oc_path = root.join("oc.json");
    let base = json!({
        "mailbox_binding": "mb.json",
        "session": "agent:waa-test:main",
        "gateway_url": "http://127.0.0.1:19789/hooks/wake",
        "token_file": "tok",
        "agent_id": "waa-test",
    });
    for (k, v) in [
        ("session", json!("agent:other:main")),
        ("session", json!("agent:waa-test:other")),
        ("agent_id", json!("WAA TEST")),
        ("gateway_url", json!("https://example.test/hooks/wake")),
        ("gateway_url", json!("http://127.0.0.1/hooks/agent")),
        (
            "gateway_url",
            json!("http://user:secret@localhost/hooks/wake"),
        ),
        (
            "gateway_url",
            json!("http://localhost/hooks/wake?token=secret"),
        ),
        ("gateway_url", json!("http://localhost/hooks/wake#secret")),
        ("gateway_url", json!("http://localhost:0/hooks/wake")),
    ] {
        let mut cfg = base.clone();
        cfg[k] = v;
        fs::write(&oc_path, cfg.to_string()).unwrap();
        assert!(
            OpenClawBinding::load(&oc_path).is_err(),
            "expected OpenClaw error for {k}={}",
            cfg[k]
        );
    }

    // Unsigned mailbox rejected by OpenClaw.
    fs::write(
        &mb_path,
        json!({"network_state": "reason", "workspace": "."}).to_string(),
    )
    .unwrap();
    fs::write(&oc_path, base.to_string()).unwrap();
    assert!(OpenClawBinding::load(&oc_path).is_err());
}

#[test]
fn embedded_pi_assets_match_repository_files() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    assert_eq!(
        EMBEDDED_PI_EXTENSION_MJS,
        fs::read_to_string(repo_root.join("integrations/pi/extension.mjs")).unwrap()
    );
    assert_eq!(
        EMBEDDED_PI_ADAPTER_MJS,
        fs::read_to_string(repo_root.join("integrations/pi/adapter.mjs")).unwrap()
    );
}
