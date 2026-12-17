use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{Map, Value, json};

use waa_core::{ReasonError, ReasonTransport};
use waa_identity::{IdentityGate, PREFIX, initialize_identity};
use waa_mailbox::{
    AdapterKind, AgentMailbox, MailboxBinding, SIGNED_MAILBOX_INSTRUCTIONS, WakeJournal,
    build_signed_mailbox_server, serve_bridge_io, session_key_for,
};

#[derive(Clone, Default)]
struct FakeReasonState {
    calls: Vec<(String, Map<String, Value>)>,
    messages: Vec<Value>,
    text: String,
    fail_delivery: bool,
    active: usize,
    peak: usize,
}

#[derive(Clone)]
struct FakeReason {
    state: Arc<Mutex<FakeReasonState>>,
    delay: Duration,
}

impl FakeReason {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeReasonState {
                text: "REJECTED ENGINE AGGREGATE".to_string(),
                ..Default::default()
            })),
            delay: Duration::ZERO,
        }
    }
}

impl ReasonTransport for FakeReason {
    fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, ReasonError> {
        {
            let mut st = self.state.lock().unwrap();
            st.active += 1;
            if st.active > st.peak {
                st.peak = st.active;
            }
            st.calls.push((op.to_string(), fields.clone()));
        }
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        let mut st = self.state.lock().unwrap();
        st.active -= 1;
        match op {
            "register" => {
                let s = fields["session"].as_object().unwrap();
                Ok(json!({
                    "address": format!(
                        "fukumoto/{}-{}",
                        s["agent"].as_str().unwrap(),
                        s["agent_session_id"].as_str().unwrap()
                    )
                }))
            }
            "inbox" => Ok(json!({
                "messages": st.messages,
                "text": st.text,
            })),
            "who" => Ok(json!({ "machine": "workstation", "sessions": [] })),
            "delivered" if st.fail_delivery => {
                Err(ReasonError::Protocol("PRIVATE TRANSPORT ERROR".to_string()))
            }
            _ => Ok(json!({ "ok": true })),
        }
    }
}

fn setup_signed_env() -> (tempfile::TempDir, MailboxBinding, IdentityGate) {
    let dir = tempfile::Builder::new()
        .prefix("waa-mailbox-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let own_dir = root.join("own");
    let peer_dir = root.join("peer");
    initialize_identity(&own_dir, "fukumoto", "Fukumoto", "OpenClaw", None).unwrap();
    let reg_path = own_dir.join("team.json");
    let peer_info =
        initialize_identity(&peer_dir, "kan", "Kan", "T3 Code", Some(&reg_path)).unwrap();
    let mut reg: Value =
        serde_json::from_str(&std::fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg["agents"][&peer_info.public_key] = json!({
        "owner_id": peer_info.owner_id,
        "owner_name": peer_info.owner_name,
        "agent_name": peer_info.agent_name,
    });
    std::fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

    let binding_path = root.join("mailbox.json");
    std::fs::write(
        &binding_path,
        json!({
            "reason_state": "reason",
            "workspace": ".",
            "identity": "own/profile.json",
        })
        .to_string(),
    )
    .unwrap();
    let binding = MailboxBinding::load(&binding_path, "Agent").unwrap();
    let peer = IdentityGate::from_file(&peer_dir.join("profile.json")).unwrap();
    (dir, binding, peer)
}

#[test]
fn pi_and_openclaw_golden_session_key_and_idempotency_bytes() {
    let (_dir, binding, _peer) = setup_signed_env();
    let compat_binding = MailboxBinding {
        path: binding.path.clone(),
        reason_state: PathBuf::from("/tmp/waa-compat-state"),
        workspace: PathBuf::from("/tmp/waa-compat-workspace"),
        identity: binding.identity.clone(),
    };
    let reason = FakeReason::new();
    let state = Arc::clone(&reason.state);
    let pi = AgentMailbox::new(
        compat_binding.clone(),
        "conversation-1",
        reason,
        AdapterKind::Pi,
    )
    .unwrap();
    assert_eq!(
        pi.key(),
        "pi:d257912fed81296ee8a79018e04f2d25b6a5ab6580dbbfd1d0a24900f2dce10a"
    );

    let mut args = Map::new();
    args.insert("to".into(), Value::from("kan/t3-thread"));
    args.insert("message".into(), Value::from("Exact original Pi send"));
    args.insert("idempotency_key".into(), Value::from("call_1"));
    pi.call("send_message", &args).unwrap();

    let calls = &state.lock().unwrap().calls;
    let sent = &calls.last().unwrap().1;
    let expected_logical =
        "waa-pi-4cf6ff08a7c79aea52d2d208335bb33a6a2e6f52b58ad5908efab083f290981b";
    assert_eq!(sent["idempotency_key"], expected_logical);
    assert_eq!(sent["from"], pi.key());

    // OpenClaw shares Python default comma-space hash; MCP uses compact no-space hash.
    let oc_key = session_key_for(
        AdapterKind::OpenClaw,
        "/tmp/waa-compat-state",
        "/tmp/waa-compat-workspace",
        "conversation-1",
    );
    assert_eq!(
        oc_key,
        "openclaw:d257912fed81296ee8a79018e04f2d25b6a5ab6580dbbfd1d0a24900f2dce10a"
    );
    let mcp_key = session_key_for(
        AdapterKind::Mcp,
        "/tmp/waa-compat-state",
        "/tmp/waa-compat-workspace",
        "conversation-1",
    );
    assert!(mcp_key.starts_with("mcp:"));
    assert_ne!(
        mcp_key.split_once(':').unwrap().1,
        oc_key.split_once(':').unwrap().1
    );
}

#[test]
fn offered_id_enforcement_mixed_ack_retry_and_quarantine() {
    let (_dir, binding, peer) = setup_signed_env();
    let reason = FakeReason::new();
    let st = Arc::clone(&reason.state);

    let good_env = peer
        .sign(
            "原文\nVerified qualified question",
            "kan/t3-thread",
            "fukumoto/openclaw-main@workstation",
            None,
            true,
            "good",
        )
        .unwrap();
    let fyi_env = peer
        .sign(
            "Verified FYI",
            "kan/t3-thread",
            "fukumoto/openclaw-main",
            None,
            false,
            "fyi",
        )
        .unwrap();
    let mut tampered = good_env.clone();
    let mut dec: Value = serde_json::from_str(tampered.strip_prefix(PREFIX).unwrap()).unwrap();
    dec["payload"]["body"] = Value::from("CHANGED PRIVATE BODY");
    tampered = format!("{PREFIX}{dec}");

    st.lock().unwrap().messages = vec![
        json!({ "id": "unsigned", "wake": true, "body": "UNSIGNED PRIVATE BODY" }),
        json!({ "id": "tampered", "wake": true, "body": tampered }),
        json!({ "id": "fyi", "wake": false, "body": fyi_env }),
        json!({ "id": "good", "wake": true, "body": good_env }),
    ];

    let mailbox = AgentMailbox::new(binding, "main", reason, AdapterKind::OpenClaw).unwrap();

    // poll returns wake_ids only and does NOT populate offered set.
    let polled = mailbox.call("poll", &Map::new()).unwrap();
    assert_eq!(polled["wake_ids"], json!(["good"]));
    assert!(mailbox.offered_snapshot().is_empty());
    assert!(!polled.to_string().contains("PRIVATE BODY"));
    assert!(!polled.to_string().contains("Verified qualified question"));

    // ACK before check_inbox fails.
    let mut ack_good = Map::new();
    ack_good.insert("ids".into(), json!(["good"]));
    assert!(mailbox.call("ack_messages", &ack_good).is_err());

    // check_inbox offers verified IDs only.
    let read = mailbox.call("check_inbox", &Map::new()).unwrap();
    assert_eq!(read["message_ids"], json!(["fyi", "good"]));
    assert!(!read.to_string().contains("PRIVATE BODY"));
    assert!(!read.to_string().contains("REJECTED ENGINE AGGREGATE"));

    // Mixed batch [good, unread] fails without calling delivered, preserving offered for retry.
    let mut mixed = Map::new();
    mixed.insert("ids".into(), json!(["good", "unread"]));
    assert!(mailbox.call("ack_messages", &mixed).is_err());
    assert!(
        !st.lock()
            .unwrap()
            .calls
            .iter()
            .any(|(op, _)| op == "delivered")
    );

    // Transport failure on delivered retains offered for retry.
    st.lock().unwrap().fail_delivery = true;
    assert!(mailbox.call("ack_messages", &ack_good).is_err());
    assert!(mailbox.offered_snapshot().contains("good"));

    // Retry succeeds and removes from offered; second ACK fails.
    st.lock().unwrap().fail_delivery = false;
    let acked = mailbox.call("ack_messages", &ack_good).unwrap();
    assert_eq!(acked["acknowledged_ids"], json!(["good"]));
    assert!(!mailbox.offered_snapshot().contains("good"));
    assert!(mailbox.call("ack_messages", &ack_good).is_err());
}

#[test]
fn parallel_calls_serialize_transport_and_ack_admission() {
    let (_dir, binding, peer) = setup_signed_env();
    let mut reason = FakeReason::new();
    reason.delay = Duration::from_millis(5);
    let st = Arc::clone(&reason.state);
    st.lock().unwrap().messages = (0..2)
        .map(|n| {
            let id = format!("mail-{n}");
            let body = peer
                .sign(
                    "Verified",
                    "kan/t3-thread",
                    "fukumoto/openclaw-main",
                    None,
                    true,
                    &id,
                )
                .unwrap();
            json!({ "id": id, "wake": true, "body": body })
        })
        .collect();

    let mailbox =
        Arc::new(AgentMailbox::new(binding, "main", reason, AdapterKind::OpenClaw).unwrap());
    mailbox.call("check_inbox", &Map::new()).unwrap();

    let barrier = Arc::new(Barrier::new(4));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let mb = Arc::clone(&mailbox);
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                b.wait();
                let mut args = Map::new();
                args.insert("ids".into(), json!(["mail-0"]));
                mb.call("ack_messages", &args).is_ok()
            })
        })
        .collect();
    let ok_count = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    assert_eq!(ok_count, 1);
    assert_eq!(st.lock().unwrap().peak, 1);
}

#[test]
fn jsonl_bridge_sanitizes_errors_and_mcp_server_exposes_signed_tools() {
    let (_dir, binding, _peer) = setup_signed_env();
    let mailbox = Arc::new(
        AgentMailbox::new(binding, "main", FakeReason::new(), AdapterKind::OpenClaw).unwrap(),
    );

    let input = concat!(
        "null\n",
        "{\"id\":0,\"op\":\"identity\"}\n",
        "{\"id\":true,\"op\":\"identity\"}\n",
        "{\"id\":2,\"op\":\"send_message\",\"args\":{\"from\":\"PRIVATE FORGED\"}}\n",
        "{\"id\":3,\"op\":\"check_inbox\",\"args\":[]}\n",
        "{\"id\":4,\"op\":\"list_team\"}\n"
    );
    let mut reader = Cursor::new(input.as_bytes());
    let mut output = Vec::new();
    serve_bridge_io(&mailbox, &mut reader, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(!text.contains("PRIVATE"));
    let frames: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let oks: Vec<bool> = frames.iter().map(|f| f["ok"].as_bool().unwrap()).collect();
    assert_eq!(oks, vec![false, true, false, false, false, true]);

    // Unterminated frame fails.
    let mut bad_reader = Cursor::new(b"{\"id\":1}" as &[u8]);
    let mut bad_out = Vec::new();
    assert!(serve_bridge_io(&mailbox, &mut bad_reader, &mut bad_out).is_err());

    // Signed MCP server exposes exact 5 tools and requires idempotency_key.
    let server =
        build_signed_mailbox_server(mailbox, "we-are-agents-inbox", SIGNED_MAILBOX_INSTRUCTIONS)
            .unwrap();
    assert_eq!(
        server.tool_names(),
        vec![
            "ack_messages",
            "check_inbox",
            "identity",
            "list_team",
            "send_message"
        ]
    );
}

#[test]
fn wake_journal_deduplicates_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let binding_path = dir.path().join("wake.json");
    let digest = "a".repeat(64);

    let mut journal = WakeJournal::open(&binding_path, &digest).unwrap();
    let (op1, ids1) = journal
        .claim(&["m2".into(), "m1".into(), "m2".into()], "waa-openclaw-")
        .unwrap()
        .unwrap();
    assert!(op1.starts_with("waa-openclaw-"));
    assert_eq!(ids1, vec!["m1", "m2"]);
    journal.finish(&op1, "unknown", None).unwrap();
    drop(journal);

    let mut reopened = WakeJournal::open(&binding_path, &digest).unwrap();
    assert!(
        reopened
            .claim(&["m1".into(), "m2".into()], "waa-openclaw-")
            .unwrap()
            .is_none()
    );
    let (op2, ids2) = reopened
        .claim(&["m2".into(), "m3".into()], "waa-openclaw-")
        .unwrap()
        .unwrap();
    assert_eq!(ids2, vec!["m3"]);
    reopened
        .finish(
            &op2,
            "accepted",
            Some(&json!({"mode": "now", "eventOutcome": "queued"})),
        )
        .unwrap();
}

#[test]
fn caches_registration_and_machine_across_steady_state_calls_and_supports_check_inbox_wait_secs() {
    let (_dir, binding, peer) = setup_signed_env();
    let reason = FakeReason::new();
    let st = Arc::clone(&reason.state);
    let body = peer
        .sign(
            "Fast verified message",
            "kan/t3-thread",
            "fukumoto/mcp-main@workstation",
            None,
            true,
            "fast-idem-1",
        )
        .unwrap();
    st.lock().unwrap().messages = vec![json!({
        "id": "fast-1",
        "from": "kan/t3-thread",
        "wake": true,
        "body": body,
    })];

    let mailbox = AgentMailbox::new(binding, "main", reason, AdapterKind::Mcp).unwrap();

    // First check_inbox with wait_secs=5 registers once, fetches machine once, and forwards wait_secs.
    let mut wait_args = Map::new();
    wait_args.insert("wait_secs".into(), json!(5));
    let read1 = mailbox.call("check_inbox", &wait_args).unwrap();
    assert_eq!(read1["message_ids"], json!(["fast-1"]));

    // Subsequent ack_messages, send_message, and check_inbox reuse cached registration & machine.
    let mut ack_args = Map::new();
    ack_args.insert("ids".into(), json!(["fast-1"]));
    mailbox.call("ack_messages", &ack_args).unwrap();

    let mut send_args = Map::new();
    send_args.insert("to".into(), json!("kan/t3-thread"));
    send_args.insert("message".into(), json!("pong"));
    send_args.insert("idempotency_key".into(), json!("pong-1"));
    mailbox.call("send_message", &send_args).unwrap();

    st.lock().unwrap().messages.clear();
    let read2 = mailbox.call("check_inbox", &Map::new()).unwrap();
    assert_eq!(read2["message_ids"], json!([]));

    let calls = st.lock().unwrap().calls.clone();
    let register_count = calls.iter().filter(|(op, _)| op == "register").count();
    let who_count = calls.iter().filter(|(op, _)| op == "who").count();
    let inbox_waits: Vec<u64> = calls
        .iter()
        .filter(|(op, _)| op == "inbox")
        .map(|(_, f)| f["wait_secs"].as_u64().unwrap())
        .collect();
    assert_eq!(register_count, 1, "steady-state calls should register once");
    assert_eq!(who_count, 1, "steady-state calls should cache machine once");
    assert_eq!(inbox_waits, vec![5, 0]);

    // Invalid wait_secs values are rejected without touching Reason transport.
    for bad in [json!(11), json!(-1), json!("5"), json!(1.5)] {
        let mut bad_args = Map::new();
        bad_args.insert("wait_secs".into(), bad);
        assert!(mailbox.call("check_inbox", &bad_args).is_err());
    }
}

#[test]
fn reregisters_automatically_when_engine_reports_unregistered_session() {
    struct ExpiringReason {
        calls: Arc<Mutex<Vec<String>>>,
        expired_once: bool,
    }
    impl ReasonTransport for ExpiringReason {
        fn request(&mut self, op: &str, _fields: Map<String, Value>) -> Result<Value, ReasonError> {
            self.calls.lock().unwrap().push(op.to_string());
            match op {
                "register" => Ok(json!({ "address": "fukumoto/openclaw-main" })),
                "who" => Ok(json!({ "machine": "workstation", "sessions": [] })),
                "inbox" => {
                    if !self.expired_once {
                        self.expired_once = true;
                        return Err(ReasonError::Protocol("unknown session".to_string()));
                    }
                    Ok(json!({ "text": "", "messages": [] }))
                }
                _ => Ok(json!({ "ok": true })),
            }
        }
    }

    let (_dir, binding, _peer) = setup_signed_env();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let reason = ExpiringReason {
        calls: Arc::clone(&calls),
        expired_once: false,
    };
    let mailbox = AgentMailbox::new(binding, "main", reason, AdapterKind::Mcp).unwrap();
    let res = mailbox.call("check_inbox", &Map::new()).unwrap();
    assert_eq!(res["message_ids"], json!([]));

    let recorded = calls.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec!["register", "inbox", "register", "inbox", "who"]
    );
}

#[test]
fn receiver_recovers_after_same_address_owner_console_exits() {
    struct Handoff(Arc<Mutex<Vec<String>>>);
    impl ReasonTransport for Handoff {
        fn request(&mut self, op: &str, fields: Map<String, Value>) -> Result<Value, ReasonError> {
            let mut calls = self.0.lock().unwrap();
            calls.push(op.into());
            match op {
                "register"=>Ok(json!({"address":"owner/one"})),
                "inbox" if calls.len()>2=>{
                    assert_eq!(fields["peek"],true);
                    Ok(json!({"messages":[],"text":""}))
                },
                _=>Err(ReasonError::Protocol("this session isn't registered with Reason Network; restart the agent session, or use the reason-network tools".into()))
            }
        }
    }
    for wait in [true, false] {
        let (_dir, binding, _peer) = setup_signed_env();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mb = AgentMailbox::new(binding, "direct", Handoff(calls.clone()), AdapterKind::Orca)
            .unwrap();
        mb.register().unwrap();
        if wait {
            mb.wait_for_inbox_activity(2).unwrap();
            assert_eq!(
                *calls.lock().unwrap(),
                ["register", "inbox", "register", "inbox"]
            );
        } else {
            assert!(mb.call("list_team", &Map::new()).is_err());
            assert_eq!(*calls.lock().unwrap(), ["register", "who"]);
        }
    }
}
