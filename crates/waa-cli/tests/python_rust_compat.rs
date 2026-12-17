use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use waa_adapters::openclaw::OpenClawBinding;
use waa_adapters::t3::T3Binding;
use waa_identity::{DEFAULT_POLICY, IdentityGate, initialize_identity};
use waa_mailbox::{AdapterKind, MailboxBinding, WakeJournal, session_key_for};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn fixtures_dir() -> PathBuf {
    repo_root().join("tests/fixtures/python_v0_2_compat")
}

fn write_0600(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Verifies permanent backward compatibility with frozen Python v0.2.0 wire envelopes
/// (ASCII, Japanese, emoji, control chars, reply_to, wake, machine-qualified recipient)
/// AND the frozen Python v0.2.0 `admissions_v0_2.sqlite3` replay ledger — with ZERO Python dependency.
#[test]
fn golden_v0_2_envelope_and_admissions_ledger_compat() {
    let fixtures = fixtures_dir();
    let vectors: Value =
        serde_json::from_str(&fs::read_to_string(fixtures.join("golden_vectors.json")).unwrap())
            .unwrap();

    let temp = tempfile::Builder::new()
        .prefix("waa-v02-compat-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    let network_id = vectors["network_id"].as_str().unwrap();
    let registry_path = root.join("team.json");
    let mut agents = serde_json::Map::new();
    for name in ["alice", "bob"] {
        let info = &vectors[name];
        agents.insert(
            info["public_key"].as_str().unwrap().to_string(),
            json!({
                "owner_id": info["owner_id"],
                "owner_name": info["owner_name"],
                "agent_name": info["agent_name"],
            }),
        );
    }
    write_0600(
        &registry_path,
        &serde_json::to_vec(&json!({
            "version": 1,
            "network_id": network_id,
            "agents": agents,
        }))
        .unwrap(),
    );

    let setup_identity = |name: &str| -> PathBuf {
        let dir = root.join(name);
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let seed = hex::decode(vectors[name]["synthetic_test_seed_hex"].as_str().unwrap()).unwrap();
        assert_eq!(seed.len(), 32);
        write_0600(&dir.join("agent.key"), &seed);
        write_0600(&dir.join("policy.md"), DEFAULT_POLICY.as_bytes());
        let profile = dir.join("profile.json");
        write_0600(
            &profile,
            &serde_json::to_vec(&json!({
                "version": 1,
                "key_file": "agent.key",
                "policy_file": "policy.md",
                "registry_file": "../team.json",
            }))
            .unwrap(),
        );
        profile
    };

    let alice_profile = setup_identity("alice");
    let bob_profile = setup_identity("bob");

    let rust_alice = IdentityGate::from_file(&alice_profile).unwrap();
    let rust_bob = IdentityGate::from_file(&bob_profile).unwrap();

    // Seed Bob's ledger path with the exact SQLite database created by Python v0.2.0!
    fs::copy(
        fixtures.join("admissions_v0_2.sqlite3"),
        rust_bob.ledger_path(),
    )
    .unwrap();
    fs::set_permissions(rust_bob.ledger_path(), fs::Permissions::from_mode(0o600)).unwrap();

    let envelopes = vectors["envelopes"].as_array().unwrap();
    assert_eq!(envelopes.len(), 4);

    for (idx, item) in envelopes.iter().enumerate() {
        let msg_id = item["id"].as_str().unwrap();
        let sender = item["sender"].as_str().unwrap();
        let recipient = item["recipient"].as_str().unwrap();
        let reply_to = item["reply_to"].as_str();
        let wake = item["wake"].as_bool().unwrap();
        let idem_key = item["idempotency_key"].as_str().unwrap();
        let body = item["body"].as_str().unwrap();
        let py_env = item["envelope"].as_str().unwrap();

        // 1. Rust signing with the same seed MUST produce BYTE-FOR-BYTE identical wire envelope!
        let rust_env = rust_alice
            .sign(body, sender, recipient, reply_to, wake, idem_key)
            .unwrap();
        assert_eq!(
            rust_env, py_env,
            "byte-for-byte mismatch vs frozen Python v0.2.0 envelope for case {}",
            item["name"]
        );

        // 2. Rust verifies Python v0.2.0's envelope cleanly (including against pre-populated v0.2.0 SQLite DB!).
        let machine = if recipient.contains("@workstation") {
            Some("workstation")
        } else {
            None
        };
        let verified = rust_bob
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
                machine,
            )
            .unwrap();
        assert_eq!(verified["messages"][0]["body"], body);
        assert_eq!(
            verified["messages"][0]["verified_identity"]["owner_id"],
            "alice"
        );
        assert_eq!(verified["quarantined"], json!([]));

        // 3. Replaying Python v0.2.0's envelope under a different ID is quarantined as replayed_message!
        //    For idx == 0 (`v02-msg-1`), the original admission came directly from `admissions_v0_2.sqlite3`!
        let replay = rust_bob
            .filter_inbox(
                &json!({
                    "messages": [{
                        "id": format!("{msg_id}-replay-{idx}"),
                        "body": py_env,
                        "wake": wake,
                        "reply_to": reply_to,
                    }],
                    "text": "raw",
                }),
                "bob/mcp",
                machine,
            )
            .unwrap();
        assert_eq!(
            replay["quarantined"],
            json!([{"id": format!("{msg_id}-replay-{idx}"), "reason": "replayed_message"}])
        );
    }
}

/// Verifies permanent byte-for-byte session key, binding digest, and SQLite Wake Journal
/// compatibility with frozen Python v0.2.0 fixtures — with ZERO Python dependency.
#[test]
fn golden_v0_2_session_keys_and_wake_journal_compat() {
    let fixtures = fixtures_dir();
    let vectors: Value =
        serde_json::from_str(&fs::read_to_string(fixtures.join("golden_vectors.json")).unwrap())
            .unwrap();
    let sk = &vectors["session_keys"];

    // 1. Pi & OpenClaw session keys (preserving Python's `", "` default whitespace for ASCII & Japanese paths).
    for (entry_key, adapter) in [
        ("pi_ascii", AdapterKind::Pi),
        ("openclaw_ascii", AdapterKind::OpenClaw),
        ("pi_ja", AdapterKind::Pi),
        ("openclaw_ja", AdapterKind::OpenClaw),
    ] {
        let row = &sk[entry_key];
        let actual = session_key_for(
            adapter,
            row["state"].as_str().unwrap(),
            row["workspace"].as_str().unwrap(),
            row["session"].as_str().unwrap(),
        );
        assert_eq!(
            actual,
            row["key"].as_str().unwrap(),
            "mismatch for {entry_key}"
        );
    }

    // 2. T3 session key, unsigned & signed binding digests, and frozen Python v0.2.0 T3 Wake Journal!
    let temp = tempfile::Builder::new()
        .prefix("waa-v02-journal-")
        .tempdir_in("/tmp")
        .unwrap();
    let t3_row = &sk["t3_ja"];
    let t3_unsigned = T3Binding {
        path: temp.path().join("t3.json"),
        reason_state: PathBuf::from(t3_row["state"].as_str().unwrap()),
        environment_id: t3_row["environment_id"].as_str().unwrap().to_string(),
        project_id: t3_row["project_id"].as_str().unwrap().to_string(),
        thread_id: t3_row["thread_id"].as_str().unwrap().to_string(),
        workspace: PathBuf::from(t3_row["workspace"].as_str().unwrap()),
        mcp_url: t3_row["mcp_url"].as_str().unwrap().to_string(),
        token_file: temp.path().join("t3.token"),
        identity: None,
    };
    let mut t3_signed = t3_unsigned.clone();
    t3_signed.identity = Some(PathBuf::from(t3_row["identity"].as_str().unwrap()));

    assert_eq!(t3_unsigned.session_key(), t3_row["key"].as_str().unwrap());
    assert_eq!(
        t3_unsigned.digest(),
        t3_row["unsigned_digest"].as_str().unwrap()
    );
    assert_eq!(
        t3_signed.digest(),
        t3_row["signed_digest"].as_str().unwrap()
    );

    fs::copy(
        fixtures.join("wake_journal_t3_v0_2.sqlite3"),
        t3_unsigned.path.with_extension("sqlite3"),
    )
    .unwrap();
    let mut t3_journal = WakeJournal::open(&t3_unsigned.path, t3_unsigned.digest()).unwrap();
    assert!(
        t3_journal
            .claim(
                &[t3_row["claimed_id"].as_str().unwrap().to_string()],
                "waa-t3-"
            )
            .unwrap()
            .is_none(),
        "Python v0.2.0 claimed T3 ID must stay deduplicated in Rust"
    );
    let (new_t3_op, new_t3_ids) = t3_journal
        .claim(&["rs-t3-new".to_string()], "waa-t3-")
        .unwrap()
        .unwrap();
    assert_eq!(new_t3_ids, vec!["rs-t3-new"]);
    t3_journal.finish(&new_t3_op, "accepted", None).unwrap();

    // 3. OpenClaw binding digest and frozen Python v0.2.0 OpenClaw Wake Journal!
    let oc_row = &sk["openclaw_journal_ja"];
    let oc_binding = OpenClawBinding {
        path: temp.path().join("oc.json"),
        mailbox: MailboxBinding {
            path: temp.path().join("mb.json"),
            reason_state: PathBuf::from(oc_row["state"].as_str().unwrap()),
            workspace: PathBuf::from(oc_row["workspace"].as_str().unwrap()),
            identity: Some(PathBuf::from(oc_row["identity"].as_str().unwrap())),
        },
        session: oc_row["session"].as_str().unwrap().to_string(),
        gateway_url: oc_row["gateway_url"].as_str().unwrap().to_string(),
        token_file: temp.path().join("oc.token"),
        agent_id: oc_row["agent_id"].as_str().unwrap().to_string(),
    };
    assert_eq!(oc_binding.digest(), oc_row["digest"].as_str().unwrap());

    fs::copy(
        fixtures.join("wake_journal_openclaw_v0_2.sqlite3"),
        oc_binding.path.with_extension("sqlite3"),
    )
    .unwrap();
    let mut oc_journal = WakeJournal::open(&oc_binding.path, oc_binding.digest()).unwrap();
    assert!(
        oc_journal
            .claim(
                &[oc_row["claimed_id"].as_str().unwrap().to_string()],
                "waa-openclaw-"
            )
            .unwrap()
            .is_none(),
        "Python v0.2.0 claimed OpenClaw ID must stay deduplicated in Rust"
    );
    let (new_oc_op, new_oc_ids) = oc_journal
        .claim(&["rs-oc-new".to_string()], "waa-openclaw-")
        .unwrap()
        .unwrap();
    assert_eq!(new_oc_ids, vec!["rs-oc-new"]);
    oc_journal
        .finish(
            &new_oc_op,
            "accepted",
            Some(&json!({"mode": "now", "eventOutcome": "queued"})),
        )
        .unwrap();
}

#[test]
fn cli_binary_version_and_identity_commands() {
    let bin = Path::new(env!("CARGO_BIN_EXE_waa"));
    let out = Command::new(bin).arg("--version").output().unwrap();
    assert!(out.status.success());
    let ver = String::from_utf8_lossy(&out.stdout);
    assert!(
        ver.contains(env!("CARGO_PKG_VERSION")),
        "unexpected --version output: {ver}"
    );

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
    use std::io::{BufRead, BufReader};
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

#[test]
fn cli_waa_group_and_project_collab_commands() {
    let bin = Path::new(env!("CARGO_BIN_EXE_waa"));
    let temp = tempfile::Builder::new()
        .prefix("waa-grp-cli-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    // 1. Initialize project_collab Orca config via CLI.
    let cfg_dir = root.join("orca-project");
    let init = Command::new(bin)
        .args([
            "orca",
            "init",
            "--directory",
            cfg_dir.to_str().unwrap(),
            "--bot",
            "koujo-koujo Master",
            "--mode",
            "project_collab",
            "--repo",
            "TSUQREA/koujo-koujo",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_json["mode"], "project_collab");

    let check = Command::new(bin)
        .args([
            "orca",
            "policy",
            "check",
            "--policy",
            cfg_dir.join("policy.toml").to_str().unwrap(),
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
    assert_eq!(check_json["mode"], "project_collab");

    // 2. Initialize owner & partner identities and run `waa group` lifecycle via CLI.
    let owner_dir = root.join("owner");
    let partner_dir = root.join("partner");
    let owner_info = initialize_identity(&owner_dir, "kan", "Kan", "Owner CLI", None).unwrap();
    let reg_path = owner_dir.join("team.json");
    let partner_info = initialize_identity(
        &partner_dir,
        "furuta",
        "Furuta",
        "Furuta Bot",
        Some(&reg_path),
    )
    .unwrap();
    let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg["agents"][&partner_info.public_key] = json!({
        "owner_id": partner_info.owner_id,
        "owner_name": partner_info.owner_name,
        "agent_name": partner_info.agent_name,
    });
    fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

    let groups_dir = root.join("owner-groups");
    let create = Command::new(bin)
        .args([
            "group",
            "create",
            "--id",
            "grp_koujo",
            "--name",
            "工場向上グループ",
            "--address",
            "kan/owner@mbp",
            "--profile",
            owner_dir.join("profile.json").to_str().unwrap(),
            "--groups-dir",
            groups_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );

    let add = Command::new(bin)
        .args([
            "group",
            "add-member",
            "--group",
            "grp_koujo",
            "--pubkey",
            &partner_info.public_key,
            "--address",
            "furuta/orca@mac",
            "--role",
            "partner_bot",
            "--owner-id",
            "furuta",
            "--owner-name",
            "Furuta",
            "--agent-name",
            "Furuta Bot",
            "--profile",
            owner_dir.join("profile.json").to_str().unwrap(),
            "--groups-dir",
            groups_dir.to_str().unwrap(),
            "--no-sync",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_json: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(add_json["group_epoch"], 2);

    let export_path = root.join("grp_koujo.json");
    let export = Command::new(bin)
        .args([
            "group",
            "export",
            "--group",
            "grp_koujo",
            "--output",
            export_path.to_str().unwrap(),
            "--profile",
            owner_dir.join("profile.json").to_str().unwrap(),
            "--groups-dir",
            groups_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(export.status.success());

    let partner_groups_dir = root.join("partner-groups");
    let import = Command::new(bin)
        .args([
            "group",
            "import",
            "--file",
            export_path.to_str().unwrap(),
            "--expected-owner",
            &owner_info.public_key,
            "--profile",
            partner_dir.join("profile.json").to_str().unwrap(),
            "--groups-dir",
            partner_groups_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );

    let list = Command::new(bin)
        .args([
            "group",
            "list",
            "--profile",
            partner_dir.join("profile.json").to_str().unwrap(),
            "--groups-dir",
            partner_groups_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(list.status.success());
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["groups"][0]["group_id"], "grp_koujo");
    assert_eq!(list_json["groups"][0]["group_epoch"], 2);

    let show = Command::new(bin)
        .args([
            "group",
            "show",
            "--group",
            "grp_koujo",
            "--profile",
            partner_dir.join("profile.json").to_str().unwrap(),
            "--groups-dir",
            partner_groups_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(show.status.success());

    let remove = Command::new(bin)
        .args([
            "group",
            "remove-member",
            "--group",
            "grp_koujo",
            "--pubkey",
            &partner_info.public_key,
            "--profile",
            owner_dir.join("profile.json").to_str().unwrap(),
            "--groups-dir",
            groups_dir.to_str().unwrap(),
            "--no-sync",
        ])
        .output()
        .unwrap();
    assert!(remove.status.success());
    let remove_json: Value = serde_json::from_slice(&remove.stdout).unwrap();
    assert_eq!(remove_json["group_epoch"], 3);

    // 3. `waa orca audit --group` works cleanly.
    let audit = Command::new(bin)
        .args([
            "orca",
            "audit",
            "--policy",
            cfg_dir.join("policy.toml").to_str().unwrap(),
            "--group",
            "grp_koujo",
        ])
        .output()
        .unwrap();
    assert!(audit.status.success());
}
