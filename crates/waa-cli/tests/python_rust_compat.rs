use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use waa_adapters::openclaw::OpenClawBinding;
use waa_adapters::t3::T3Binding;
use waa_identity::{IdentityGate, initialize_identity};
use waa_mailbox::{AdapterKind, WakeJournal, session_key_for};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn run_python(script: &str, args: &[&str]) -> Value {
    let root = repo_root();
    let output = Command::new("uv")
        .arg("run")
        .arg("python")
        .arg("-c")
        .arg(script)
        .args(args)
        .current_dir(&root)
        .output()
        .expect("uv must be installed to run Python <-> Rust golden compatibility tests");
    assert!(
        output.status.success(),
        "python helper failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("python helper must output valid JSON")
}

/// Verifies byte-for-byte wire envelope compatibility in BOTH directions:
/// - Python signs (Japanese, emoji, control chars, reply_to, wake=true/false) -> Rust verifies & matches exact bytes.
/// - Rust signs -> Python verifies & matches exact bytes.
/// - SQLite `admissions-*.sqlite3` replay ledger created by Python is read/enforced by Rust and vice versa.
#[test]
fn golden_python_rust_envelope_and_admissions_ledger_compat() {
    let temp = tempfile::Builder::new()
        .prefix("waa-golden-id-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let alice_dir = root.join("alice-py");
    let bob_dir = root.join("bob-rs");

    // 1. Initialize Alice in Python; initialize Bob in Rust against Python's team.json!
    let py_init = run_python(
        r#"
import json, sys
from pathlib import Path
from waa.identity import initialize_identity
info = initialize_identity(Path(sys.argv[1]), owner_id="alice", owner_name="Alice 太郎", agent_name="Alice / Pi")
print(json.dumps(info, ensure_ascii=False))
"#,
        &[alice_dir.to_str().unwrap()],
    );
    let registry_path = alice_dir.join("team.json");

    let bob_info = initialize_identity(
        &bob_dir,
        "bob",
        "Bob 花子",
        "Bob / Rust MCP",
        Some(&registry_path),
    )
    .unwrap();
    assert!(!bob_info.registered);
    assert_eq!(bob_info.network_id, py_init["network_id"].as_str().unwrap());

    // Enroll Bob into Python-created team.json.
    let mut reg: Value =
        serde_json::from_str(&fs::read_to_string(&registry_path).unwrap()).unwrap();
    reg["agents"][&bob_info.public_key] = json!({
        "owner_id": bob_info.owner_id,
        "owner_name": bob_info.owner_name,
        "agent_name": bob_info.agent_name,
    });
    fs::write(&registry_path, serde_json::to_string(&reg).unwrap()).unwrap();

    let alice_profile = alice_dir.join("profile.json");
    let bob_profile = bob_dir.join("profile.json");

    // 2. Test payloads: Japanese, emoji, control chars (\x00..\x1f, \x7f), quotes, backslashes, reply_to, wake.
    let cases = [
        (
            "日本語テスト 🚀🔐✨\nLine 2\t\"quoted\"\\slash",
            "msg-1",
            "key-1",
            true,
            None,
        ),
        (
            "ctrl:\x00\x01\x07\x08\x0c\r\n\x1f\x7f end",
            "msg-2",
            "key-2",
            false,
            Some("msg-1"),
        ),
    ];

    let rust_alice = IdentityGate::from_file(&alice_profile).unwrap();
    let rust_bob = IdentityGate::from_file(&bob_profile).unwrap();

    // Check Python and Rust compute the EXACT same ledger filename!
    let py_ledger = run_python(
        r#"
import json, sys
from pathlib import Path
from waa.identity import IdentityGate
gate = IdentityGate.from_file(Path(sys.argv[1]))
print(json.dumps({"ledger": str(gate.ledger_path)}))
"#,
        &[bob_profile.to_str().unwrap()],
    );
    assert_eq!(
        py_ledger["ledger"].as_str().unwrap(),
        rust_bob.ledger_path().to_str().unwrap()
    );

    for (body, msg_id, idem_key, wake, reply_to) in cases {
        let py_signed = run_python(
            r#"
import json, sys
from pathlib import Path
from waa.identity import IdentityGate
gate = IdentityGate.from_file(Path(sys.argv[1]))
spec = json.loads(sys.argv[2])
env = gate.sign(
    spec["body"],
    sender="alice/pi",
    recipient="bob/mcp",
    reply_to=spec["reply_to"],
    wake=spec["wake"],
    idempotency_key=spec["key"],
)
print(json.dumps({"envelope": env}, ensure_ascii=False))
"#,
            &[
                alice_profile.to_str().unwrap(),
                &json!({
                    "body": body,
                    "reply_to": reply_to,
                    "wake": wake,
                    "key": idem_key,
                })
                .to_string(),
            ],
        );
        let py_env = py_signed["envelope"].as_str().unwrap();

        // Rust signing with the SAME key must produce BYTE-FOR-BYTE IDENTICAL wire envelope!
        let rust_env = rust_alice
            .sign(body, "alice/pi", "bob/mcp", reply_to, wake, idem_key)
            .unwrap();
        assert_eq!(
            rust_env, py_env,
            "Rust and Python signed wire envelopes must be byte-for-byte identical"
        );

        // Rust verifies Python's envelope and writes to Bob's SQLite admissions ledger.
        let rust_verified = rust_bob
            .filter_inbox(
                &json!({
                    "messages": [{
                        "id": msg_id,
                        "body": py_env,
                        "wake": wake,
                        "reply_to": reply_to,
                    }],
                    "text": "raw",
                }),
                "bob/mcp",
                None,
            )
            .unwrap();
        assert_eq!(rust_verified["messages"][0]["body"], body);
        assert_eq!(
            rust_verified["messages"][0]["verified_identity"]["owner_id"],
            "alice"
        );
        assert_eq!(rust_verified["quarantined"], json!([]));

        // Python opens the SAME SQLite admissions ledger written by Rust:
        // - re-reading the same msg_id succeeds
        // - replaying under a different msg_id is quarantined as `replayed_message`!
        let py_check = run_python(
            r#"
import json, sys
from pathlib import Path
from waa.identity import IdentityGate
gate = IdentityGate.from_file(Path(sys.argv[1]))
spec = json.loads(sys.argv[2])
same = gate.filter_inbox(
    {"messages": [{"id": spec["id"], "body": spec["env"], "wake": spec["wake"], "reply_to": spec["reply_to"]}], "text": "raw"},
    recipient="bob/mcp",
)
replay = gate.filter_inbox(
    {"messages": [{"id": spec["id"] + "-copy", "body": spec["env"], "wake": spec["wake"], "reply_to": spec["reply_to"]}], "text": "raw"},
    recipient="bob/mcp",
)
print(json.dumps({"same": same, "replay": replay}, ensure_ascii=False))
"#,
            &[
                bob_profile.to_str().unwrap(),
                &json!({
                    "id": msg_id,
                    "env": rust_env,
                    "wake": wake,
                    "reply_to": reply_to,
                })
                .to_string(),
            ],
        );
        assert_eq!(py_check["same"]["messages"][0]["body"], body);
        assert_eq!(
            py_check["replay"]["quarantined"],
            json!([{"id": format!("{msg_id}-copy"), "reason": "replayed_message"}])
        );
    }

    // Also test reverse SQLite direction: Python creates Alice's ledger, Rust verifies & blocks replay.
    let bob_reply_env = rust_bob
        .sign(
            "Rust reply back to Python 🇯🇵",
            "bob/mcp",
            "alice/pi",
            Some("msg-1"),
            true,
            "bob-reply-1",
        )
        .unwrap();
    let py_admit = run_python(
        r#"
import json, sys
from pathlib import Path
from waa.identity import IdentityGate
gate = IdentityGate.from_file(Path(sys.argv[1]))
res = gate.filter_inbox(
    {"messages": [{"id": "reply-1", "body": sys.argv[2], "wake": True, "reply_to": "msg-1"}], "text": "raw"},
    recipient="alice/pi",
)
print(json.dumps(res, ensure_ascii=False))
"#,
        &[alice_profile.to_str().unwrap(), &bob_reply_env],
    );
    assert_eq!(
        py_admit["messages"][0]["body"],
        "Rust reply back to Python 🇯🇵"
    );
    assert_eq!(
        py_admit["messages"][0]["verified_identity"]["owner_id"],
        "bob"
    );

    let rust_replay = rust_alice
        .filter_inbox(
            &json!({
                "messages": [{"id": "reply-1-replayed", "body": bob_reply_env, "wake": true, "reply_to": "msg-1"}],
                "text": "raw",
            }),
            "alice/pi",
            None,
        )
        .unwrap();
    assert_eq!(
        rust_replay["quarantined"],
        json!([{"id": "reply-1-replayed", "reason": "replayed_message"}])
    );
}

/// Verifies byte-for-byte session key & binding digest parity between Python and Rust
/// for Pi, OpenClaw, and T3 (including non-ASCII workspace paths), plus shared SQLite Wake Journal!
#[test]
fn golden_python_rust_session_keys_and_wake_journal_compat() {
    let temp = tempfile::Builder::new()
        .prefix("waa-golden-keys-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let ws = root.join("作業ディレクトリ");
    fs::create_dir(&ws).unwrap();
    let state = root.join("state");

    initialize_identity(&root.join("id"), "alice", "Alice", "Agent", None).unwrap();
    let profile = root.join("id/profile.json");

    let mb_path = root.join("mailbox.json");
    fs::write(
        &mb_path,
        json!({
            "reason_state": state.to_string_lossy(),
            "workspace": ws.to_string_lossy(),
            "identity": profile.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();

    let oc_path = root.join("openclaw-wake.json");
    fs::write(
        &oc_path,
        json!({
            "mailbox_binding": mb_path.to_string_lossy(),
            "session": "agent:waa-compat:main",
            "gateway_url": "http://127.0.0.1:19789/hooks/wake",
            "token_file": root.join("oc.token").to_string_lossy(),
            "agent_id": "waa-compat",
        })
        .to_string(),
    )
    .unwrap();

    let t3_path = root.join("t3.json");
    fs::write(
        &t3_path,
        json!({
            "reason_state": state.to_string_lossy(),
            "environment_id": "env-compat",
            "project_id": "proj-compat",
            "thread_id": "thread-compat",
            "workspace": ws.to_string_lossy(),
            "mcp_url": "http://127.0.0.1:3773/mcp",
            "token_file": root.join("t3.token").to_string_lossy(),
            "identity": profile.to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();

    let py_values = run_python(
        r#"
import json, sys
from pathlib import Path
from waa.mailbox import AgentMailbox, MailboxBinding
from waa.openclaw import Binding as OcBinding, Journal as OcJournal
from waa.t3 import Binding as T3Binding, Journal as T3Journal

class DummyReason:
    pass

mb = MailboxBinding.load(Path(sys.argv[1]))
pi = AgentMailbox(mb, "sess-1", DummyReason(), adapter="pi")
oc_mb = AgentMailbox(mb, "agent:waa-compat:main", DummyReason(), adapter="openclaw")
oc_b = OcBinding.load(Path(sys.argv[2]))
t3_b = T3Binding.load(Path(sys.argv[3]))

# Populate both SQLite journals from Python!
oc_j = OcJournal(oc_b)
oc_op, _ = oc_j.claim(["py-oc-1"])
oc_j.finish(oc_op, "accepted", {"mode": "now", "eventOutcome": "queued"})
oc_j.close()

t3_j = T3Journal(t3_b)
t3_op, _ = t3_j.claim(["py-t3-1"])
t3_j.finish(t3_op, "unknown")
t3_j.close()

print(json.dumps({
    "pi_key": pi.key,
    "oc_key": oc_mb.key,
    "oc_digest": oc_b.digest,
    "t3_key": t3_b.session_key,
    "t3_digest": t3_b.digest,
    "oc_op": oc_op,
    "t3_op": t3_op,
}))
"#,
        &[
            mb_path.to_str().unwrap(),
            oc_path.to_str().unwrap(),
            t3_path.to_str().unwrap(),
        ],
    );

    let rust_pi_key = session_key_for(
        AdapterKind::Pi,
        &state.to_string_lossy(),
        &ws.to_string_lossy(),
        "sess-1",
    );
    let rust_oc_key = session_key_for(
        AdapterKind::OpenClaw,
        &state.to_string_lossy(),
        &ws.to_string_lossy(),
        "agent:waa-compat:main",
    );
    let rust_oc = OpenClawBinding::load(&oc_path).unwrap();
    let rust_t3 = T3Binding::load(&t3_path).unwrap();

    assert_eq!(rust_pi_key, py_values["pi_key"].as_str().unwrap());
    assert_eq!(rust_oc_key, py_values["oc_key"].as_str().unwrap());
    assert_eq!(rust_oc.digest(), py_values["oc_digest"].as_str().unwrap());
    assert_eq!(rust_t3.session_key(), py_values["t3_key"].as_str().unwrap());
    assert_eq!(rust_t3.digest(), py_values["t3_digest"].as_str().unwrap());

    // Rust opens Python-created OpenClaw & T3 SQLite journals:
    // Python's claimed IDs are deduplicated, and Rust's new claims are readable by Python!
    let mut rust_oc_journal = WakeJournal::open(&rust_oc.path, rust_oc.digest()).unwrap();
    assert!(
        rust_oc_journal
            .claim(&["py-oc-1".into()], "waa-openclaw-")
            .unwrap()
            .is_none()
    );
    let (rust_oc_op, _) = rust_oc_journal
        .claim(&["rs-oc-2".into()], "waa-openclaw-")
        .unwrap()
        .unwrap();
    rust_oc_journal
        .finish(
            &rust_oc_op,
            "accepted",
            Some(&json!({"mode": "now", "eventOutcome": "coalesced"})),
        )
        .unwrap();
    drop(rust_oc_journal);

    let mut rust_t3_journal = WakeJournal::open(&rust_t3.path, rust_t3.digest()).unwrap();
    assert!(
        rust_t3_journal
            .claim(&["py-t3-1".into()], "waa-t3-")
            .unwrap()
            .is_none()
    );
    let (rust_t3_op, _) = rust_t3_journal
        .claim(&["rs-t3-2".into()], "waa-t3-")
        .unwrap()
        .unwrap();
    rust_t3_journal
        .finish(&rust_t3_op, "unknown", None)
        .unwrap();
    drop(rust_t3_journal);

    // Python reopens journals and confirms Rust's claims are suppressed.
    let py_recheck = run_python(
        r#"
import json, sys
from pathlib import Path
from waa.openclaw import Binding as OcBinding, Journal as OcJournal
from waa.t3 import Binding as T3Binding, Journal as T3Journal

oc_j = OcJournal(OcBinding.load(Path(sys.argv[1])))
oc_dup = oc_j.claim(["rs-oc-2"])
oc_j.close()

t3_j = T3Journal(T3Binding.load(Path(sys.argv[2])))
t3_dup = t3_j.claim(["rs-t3-2"])
t3_j.close()

print(json.dumps({"oc_dup": oc_dup, "t3_dup": t3_dup}))
"#,
        &[oc_path.to_str().unwrap(), t3_path.to_str().unwrap()],
    );
    assert!(py_recheck["oc_dup"].is_null());
    assert!(py_recheck["t3_dup"].is_null());
}

#[test]
fn cli_binary_version_and_identity_commands() {
    let bin = Path::new(env!("CARGO_BIN_EXE_waa"));
    let out = Command::new(bin).arg("--version").output().unwrap();
    assert!(out.status.success());
    let ver = String::from_utf8_lossy(&out.stdout);
    assert!(ver.contains("0.2.0"), "unexpected --version output: {ver}");

    let temp = tempfile::Builder::new()
        .prefix("waa-cli-")
        .tempdir_in("/tmp")
        .unwrap();
    let id_dir = temp.path().join("alice");
    let init = Command::new(bin)
        .args([
            "identity",
            "init",
            "--directory",
            id_dir.to_str().unwrap(),
            "--owner-id",
            "alice",
            "--owner-name",
            "Alice",
            "--agent-name",
            "Rust CLI",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_json["registered"], true);

    let show = Command::new(bin)
        .args([
            "identity",
            "show",
            "--profile",
            id_dir.join("profile.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(show.status.success());
    let show_json: Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(show_json, init_json);

    // Bad invite file is rejected without printing secret contents.
    let bad_invite = temp.path().join("bad-invite.txt");
    fs::write(&bad_invite, "SECRET-ONE\nSECRET-TWO").unwrap();
    let net_err = Command::new(bin)
        .args([
            "network",
            "--relay",
            "https://relay.example",
            "--invite-file",
            bad_invite.to_str().unwrap(),
            "--",
            "join",
        ])
        .output()
        .unwrap();
    assert!(!net_err.status.success());
    let stderr = String::from_utf8_lossy(&net_err.stderr);
    assert!(stderr.contains("single line"), "stderr: {stderr}");
    assert!(!stderr.contains("SECRET"));
}

#[test]
fn cli_waa_mcp_subprocess_stdio_round_trip() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    use std::thread;

    let bin = Path::new(env!("CARGO_BIN_EXE_waa"));
    let temp = tempfile::Builder::new()
        .prefix("waa-mcp-bin-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let state = root.join("reason");
    fs::create_dir(&state).unwrap();
    initialize_identity(&root.join("id"), "alice", "Alice", "Claude", None).unwrap();

    let binding_path = root.join("mcp.json");
    fs::write(
        &binding_path,
        json!({
            "reason_state": state.to_string_lossy(),
            "workspace": root.to_string_lossy(),
            "identity": root.join("id/profile.json").to_string_lossy(),
        })
        .to_string(),
    )
    .unwrap();

    let listener = UnixListener::bind(state.join("network.sock")).unwrap();
    let mock_daemon = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let req: Value = serde_json::from_str(&line).unwrap();
            let id = req["id"].as_u64().unwrap();
            let op = req["op"].as_str().unwrap();
            let result = match op {
                "register" => json!({"address": "alice/mcp-default"}),
                "who" => json!({"machine": "local-box", "sessions": []}),
                "inbox" => json!({"messages": [], "text": ""}),
                _ => json!({"ok": true}),
            };
            let reply = format!("{}\n", json!({"id": id, "ok": true, "result": result}));
            stream.write_all(reply.as_bytes()).unwrap();
            line.clear();
        }
    });

    let mut child = Command::new(bin)
        .args(["mcp", "--binding", binding_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"identity","arguments":{}}})
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "waa mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("stdout must contain only valid JSON-RPC frames"))
        .collect();
    assert_eq!(frames.len(), 2);
    assert_eq!(
        frames[0]["result"]["serverInfo"]["name"],
        "we-are-agents-mcp"
    );
    assert_eq!(
        frames[1]["result"]["structuredContent"]["owner_id"],
        "alice"
    );
    assert_eq!(frames[1]["result"]["isError"], false);

    mock_daemon.join().unwrap();
}

#[test]
fn cli_waa_orca_init_check_pending_audit_and_non_tty_approve_refusal() {
    use std::process::Stdio;

    let bin = Path::new(env!("CARGO_BIN_EXE_waa"));
    let temp = tempfile::Builder::new()
        .prefix("waa-orca-cli-")
        .tempdir_in("/tmp")
        .unwrap();
    let cfg_dir = temp.path().join("orca");

    let init = Command::new(bin)
        .args([
            "orca",
            "init",
            "--directory",
            cfg_dir.to_str().unwrap(),
            "--bot",
            "Ninomiya Master",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_json["default_tier"], "deny");
    assert_eq!(init_json["default_autonomy"], "always_ask");

    let policy_path = cfg_dir.join("policy.toml");
    let binding_path = cfg_dir.join("orca-binding.json");

    let check = Command::new(bin)
        .args([
            "orca",
            "policy",
            "check",
            "--policy",
            policy_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["ok"], true);

    let pending = Command::new(bin)
        .args(["orca", "pending", "--policy", policy_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(pending.status.success());
    let pending_json: Value = serde_json::from_slice(&pending.stdout).unwrap();
    assert_eq!(pending_json["pending"], json!([]));

    let audit = Command::new(bin)
        .args(["orca", "audit", "--policy", policy_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(audit.status.success());

    // Non-TTY stdin to `waa orca approve` MUST be refused immediately!
    let approve = Command::new(bin)
        .args([
            "orca",
            "approve",
            "apr_0123456789abcdef",
            "--binding",
            binding_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .output()
        .unwrap();
    assert!(!approve.status.success());
    let stderr = String::from_utf8_lossy(&approve.stderr);
    assert!(
        stderr.contains("interactive terminal"),
        "expected TTY refusal in stderr, got: {stderr}"
    );
}
