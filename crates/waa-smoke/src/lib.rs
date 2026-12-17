use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use uuid::Uuid;

use waa_adapters::orca::{
    EscalationPayload, EscalationTransport, LocalJobFileDispatcher, OrcaError,
    daemon_poll_once_with_collab,
};
use waa_core::bootstrap::ensure_tools;
use waa_core::runtime::{ReservedRefusingPort, create_dir_0700, isolated_env, ticket_relay};
use waa_core::{ReasonClient, ReasonError, ReasonTransport};
use waa_identity::{
    GroupMember, GroupRole, GroupSignParams, ManifestSyncOutcome, initialize_identity,
    validate_manifest_update,
};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, WakeJournal};
use waa_policy::{
    ActionGateDecision, AuditLog, AutonomyMode, DlpScanner, EvaluationKind, GroupGuardStore,
    GroupHistoryStore, GroupPolicyConfig, GuardDecision, JudgeConfidence, JudgeInput, JudgeVerdict,
    LlmDriver, LlmDriverError, NewOutboxDraft, OutboundDecision, OutboxStatus, OutboxStore,
    PolicyConfig, ProjectTriageIntent, ProjectTriageOutput, RateLimiter, ThreadStatus, TierName,
    default_project_collab_policy_toml, evaluate_outbound, evaluate_project_action_gate,
};

#[derive(Debug)]
struct SmokeFailure {
    check: Option<String>,
    kind: &'static str,
}

impl SmokeFailure {
    fn check(name: impl Into<String>) -> Self {
        Self {
            check: Some(name.into()),
            kind: "SmokeFailure",
        }
    }

    fn timeout() -> Self {
        Self {
            check: Some("timed out waiting for the expected state".to_string()),
            kind: "SmokeFailure",
        }
    }

    fn kind(kind: &'static str) -> Self {
        Self { check: None, kind }
    }
}

fn require(
    condition: bool,
    name: &str,
    checks: &mut BTreeMap<String, bool>,
) -> Result<(), SmokeFailure> {
    checks.insert(name.to_string(), condition);
    if !condition {
        return Err(SmokeFailure::check(name));
    }
    Ok(())
}

fn eventually<T, F>(timeout: Duration, mut probe: F) -> Result<T, SmokeFailure>
where
    F: FnMut() -> Result<Option<T>, SmokeFailure>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = probe()? {
            return Ok(val);
        }
        if Instant::now() >= deadline {
            return Err(SmokeFailure::timeout());
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return true,
        }
    }
}

fn stop_child(child: &mut Option<Child>) {
    let Some(mut proc) = child.take() else {
        return;
    };
    if matches!(proc.try_wait(), Ok(Some(_))) {
        return;
    }
    // SAFETY: proc.id() is a live child PID owned by this process.
    unsafe {
        libc::kill(proc.id() as libc::pid_t, libc::SIGTERM);
    }
    if !wait_with_timeout(&mut proc, Duration::from_secs(5)) {
        let _ = proc.kill();
        let _ = wait_with_timeout(&mut proc, Duration::from_secs(5));
    }
}

fn free_port() -> Result<u16, SmokeFailure> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| SmokeFailure::kind("OSError"))?;
    let port = listener
        .local_addr()
        .map_err(|_| SmokeFailure::kind("OSError"))?
        .port();
    Ok(port)
}

struct ManagedRelay {
    child: Option<Child>,
}

impl ManagedRelay {
    fn start(binary: &Path, config: &Path, workdir: &Path) -> Result<Self, SmokeFailure> {
        let log = fs::File::create(workdir.join("relay.log"))
            .map_err(|_| SmokeFailure::kind("OSError"))?;
        let log_err = log.try_clone().map_err(|_| SmokeFailure::kind("OSError"))?;
        let child = Command::new(binary)
            .arg("--dev")
            .arg("--config-path")
            .arg(config)
            .current_dir(workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|_| SmokeFailure::kind("OSError"))?;
        Ok(Self { child: Some(child) })
    }

    fn is_ready(&mut self, port: u16) -> Result<bool, SmokeFailure> {
        if let Some(ref mut proc) = self.child
            && matches!(proc.try_wait(), Ok(Some(_)))
        {
            return Err(SmokeFailure::check("the local relay exited"));
        }
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}")
            .parse()
            .map_err(|_| SmokeFailure::kind("ValueError"))?;
        Ok(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok())
    }
}

impl Drop for ManagedRelay {
    fn drop(&mut self) {
        stop_child(&mut self.child);
    }
}

struct SmokeDaemon {
    binary: PathBuf,
    state: PathBuf,
    env: BTreeMap<String, String>,
    child: Option<Child>,
}

impl SmokeDaemon {
    fn new(
        binary: PathBuf,
        state: PathBuf,
        machine: &str,
        rejected_proxy: &str,
    ) -> Result<Self, SmokeFailure> {
        let mut env =
            isolated_env(&state, machine).map_err(|_| SmokeFailure::kind("RuntimeError"))?;
        for name in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            env.insert(name.to_string(), rejected_proxy.to_string());
        }
        env.insert(
            "NO_PROXY".to_string(),
            "localhost,127.0.0.1,::1".to_string(),
        );
        env.insert(
            "no_proxy".to_string(),
            "localhost,127.0.0.1,::1".to_string(),
        );

        create_dir_0700(&state).map_err(|_| SmokeFailure::kind("OSError"))?;
        fs::write(
            state.join("config.toml"),
            "share_unmanaged = false\nlan = false\ntray = false\n\
             reason = false\nauto_update = false\n",
        )
        .map_err(|_| SmokeFailure::kind("OSError"))?;

        Ok(Self {
            binary,
            state,
            env,
            child: None,
        })
    }

    fn start(&mut self) -> Result<(), SmokeFailure> {
        self.stop();
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.state.join("process.log"))
            .map_err(|_| SmokeFailure::kind("OSError"))?;
        let log_err = log.try_clone().map_err(|_| SmokeFailure::kind("OSError"))?;

        let mut cmd = Command::new(&self.binary);
        cmd.arg("daemon")
            .current_dir(&self.state)
            .env_clear()
            .envs(&self.env)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));

        let child = cmd.spawn().map_err(|_| SmokeFailure::kind("OSError"))?;
        self.child = Some(child);

        eventually(Duration::from_secs(20), || {
            if let Some(ref mut proc) = self.child
                && matches!(proc.try_wait(), Ok(Some(_)))
            {
                return Err(SmokeFailure::check("a synthetic daemon exited"));
            }
            match ReasonClient::connect(&self.state) {
                Ok(mut client) => {
                    let mut req = Map::new();
                    req.insert("all".to_string(), Value::Bool(true));
                    if client.request("who", req).is_ok() {
                        return Ok(Some(()));
                    }
                    Ok(None)
                }
                Err(_) => Ok(None),
            }
        })
    }

    fn after_membership_change(&mut self) -> Result<(), SmokeFailure> {
        if let Some(ref mut proc) = self.child
            && !wait_with_timeout(proc, Duration::from_secs(5))
        {
            self.stop();
        }
        self.child = None;
        self.start()
    }

    fn client(&self) -> Result<ReasonClient, SmokeFailure> {
        ReasonClient::connect_with_timeout(&self.state, Duration::from_secs(15))
            .map_err(|_| SmokeFailure::kind("ReasonError"))
    }

    fn stop(&mut self) {
        if let Some(ref mut proc) = self.child
            && matches!(proc.try_wait(), Ok(None))
        {
            if let Ok(mut client) =
                ReasonClient::connect_with_timeout(&self.state, Duration::from_secs(1))
            {
                let _ = client.request("shutdown", Map::new());
            }
            let _ = wait_with_timeout(proc, Duration::from_secs(5));
        }
        stop_child(&mut self.child);
    }
}

impl Drop for SmokeDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn register_session(
    client: &mut ReasonClient,
    key: &str,
    cwd: &Path,
    name: &str,
) -> Result<String, SmokeFailure> {
    let mut fields = Map::new();
    fields.insert(
        "session".to_string(),
        json!({
            "key": key,
            "agent": "cli",
            "agent_session_id": key.strip_prefix("cli:").unwrap_or(key),
            "cwd": cwd.to_string_lossy(),
            "tier": "pull",
            "name": name,
        }),
    );
    let res = client
        .request("register", fields)
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
    res.get("address")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| SmokeFailure::kind("KeyError"))
}

fn peek_messages(client: &mut ReasonClient, key: &str) -> Result<Vec<Value>, SmokeFailure> {
    let mut fields = Map::new();
    fields.insert("key".to_string(), Value::from(key));
    fields.insert("peek".to_string(), Value::Bool(true));
    fields.insert("wait_secs".to_string(), Value::from(0));
    let res = client
        .request("inbox", fields)
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
    res.get("messages")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| SmokeFailure::kind("KeyError"))
}

fn delivery_stage(
    client: &mut ReasonClient,
    key: &str,
    message_id: &str,
) -> Result<String, SmokeFailure> {
    let mut fields = Map::new();
    fields.insert("from".to_string(), Value::from(key));
    fields.insert("ids".to_string(), json!([message_id]));
    let res = client
        .request("delivery_status", fields)
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
    res.as_array()
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("stage"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| SmokeFailure::kind("KeyError"))
}

fn send_msg(
    client: &mut ReasonClient,
    key: &str,
    to: &str,
    body: &str,
    token: &str,
    reply_to: Option<&str>,
) -> Result<Value, ReasonError> {
    let mut fields = Map::new();
    fields.insert("from".to_string(), Value::from(key));
    fields.insert("to".to_string(), Value::from(to));
    fields.insert("body".to_string(), Value::from(body));
    fields.insert("idempotency_key".to_string(), Value::from(token));
    fields.insert("wake".to_string(), Value::Bool(false));
    fields.insert("notify".to_string(), Value::Bool(false));
    fields.insert(
        "reply_to".to_string(),
        match reply_to {
            Some(r) => Value::from(r),
            None => Value::Null,
        },
    );
    client.request("send", fields)
}

fn delivered_ack(client: &mut ReasonClient, key: &str, ids: &[String]) -> Result<(), SmokeFailure> {
    let mut fields = Map::new();
    fields.insert("key".to_string(), Value::from(key));
    fields.insert("ids".to_string(), Value::from(ids.to_vec()));
    client
        .request("delivered", fields)
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
    Ok(())
}

fn only_message(messages: &[Value], message_id: &str) -> bool {
    messages.len() == 1 && messages[0].get("id").and_then(Value::as_str) == Some(message_id)
}

fn first_sent_id(sent: &Value) -> Result<String, SmokeFailure> {
    sent.get("ids")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| SmokeFailure::kind("KeyError"))
}

fn uuid_hex() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Runs the full isolated 21-check synthetic transport & mailbox recovery smoke test
/// using the pinned `iroh-relay` and two `reason-network` daemons on loopback.
pub fn run_smoke(root: &Path) -> Value {
    let mut checks: BTreeMap<String, bool> = BTreeMap::new();
    let mut versions: BTreeMap<String, String> = BTreeMap::new();
    let mut phase = "versions";

    let outcome = run_smoke_inner(root, &mut checks, &mut versions, &mut phase);

    let ok = outcome.is_ok() && !checks.is_empty() && checks.values().all(|&v| v);
    let mut report = json!({
        "ok": ok,
        "scope": "synthetic transport and mailbox recovery",
        "checks": checks,
        "versions": versions,
        "real_agent_wake_tested": false,
        "model_execution_tested": false,
        "tailnet_tested": false,
        "tls_tested": false,
        "remote_handoff_receipt_available": false,
        "limitations": [
            "The pinned engine reports remote acceptance and correlated replies, \
             but does not return recipient handoff acknowledgements to the sender."
        ],
    });

    if let Err(failure) = outcome {
        let mut fail_obj = json!({
            "phase": phase,
            "kind": failure.kind,
        });
        if let Some(check) = failure.check {
            fail_obj["check"] = Value::from(check);
        }
        report["failure"] = fail_obj;
    }

    report
}

fn run_smoke_inner(
    root: &Path,
    checks: &mut BTreeMap<String, bool>,
    versions: &mut BTreeMap<String, String>,
    phase: &mut &'static str,
) -> Result<(), SmokeFailure> {
    let tools = ensure_tools(root).map_err(|_| SmokeFailure::kind("RuntimeError"))?;

    *phase = "versions";
    for name in ["reason-network", "iroh-relay"] {
        let bin = tools
            .get(name)
            .ok_or_else(|| SmokeFailure::kind("KeyError"))?;
        let out = Command::new(bin)
            .arg("--version")
            .output()
            .map_err(|_| SmokeFailure::kind("OSError"))?;
        if !out.status.success() {
            return Err(SmokeFailure::kind("CalledProcessError"));
        }
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        versions.insert(name.to_string(), ver);
    }

    // Declare temp_dir FIRST so LIFO drop stops relay & daemons before deleting files.
    let temp_dir = tempfile::Builder::new()
        .prefix("waa-")
        .tempdir_in("/tmp")
        .map_err(|_| SmokeFailure::kind("OSError"))?;
    let temporary = fs::canonicalize(temp_dir.path()).map_err(|_| SmokeFailure::kind("OSError"))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o700))
        .map_err(|_| SmokeFailure::kind("OSError"))?;

    let port = free_port()?;
    let relay_config = temporary.join("relay.toml");
    fs::write(
        &relay_config,
        format!(
            "http_bind_addr = \"127.0.0.1:{port}\"\n\
             enable_quic_addr_discovery = false\n\
             enable_metrics = false\n\
             access = \"everyone\"\n"
        ),
    )
    .map_err(|_| SmokeFailure::kind("OSError"))?;

    *phase = "relay_start";
    let mut relay = ManagedRelay::start(&tools["iroh-relay"], &relay_config, &temporary)?;
    eventually(Duration::from_secs(20), || {
        if relay.is_ready(port)? {
            Ok(Some(()))
        } else {
            Ok(None)
        }
    })?;
    checks.insert("loopback_relay_ready".to_string(), true);

    let rejected_guard = ReservedRefusingPort::bind().map_err(|_| SmokeFailure::kind("OSError"))?;
    let rejected_proxy = rejected_guard.proxy_url();

    let alice_state = temporary.join("a");
    let bob_state = temporary.join("b");
    let mut alice = SmokeDaemon::new(
        tools["reason-network"].clone(),
        alice_state.clone(),
        "smoke-a",
        &rejected_proxy,
    )?;
    let mut bob = SmokeDaemon::new(
        tools["reason-network"].clone(),
        bob_state.clone(),
        "smoke-b",
        &rejected_proxy,
    )?;
    alice.start()?;
    bob.start()?;

    *phase = "membership";
    {
        let mut client = alice.client()?;
        let mut req = Map::new();
        req.insert("name".to_string(), Value::from("synthetic-smoke"));
        req.insert("person".to_string(), Value::from("alice"));
        req.insert(
            "relay".to_string(),
            Value::from(format!("http://127.0.0.1:{port}")),
        );
        client
            .request("create_team", req)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
    }
    alice.after_membership_change()?;

    let ticket = {
        let mut client = alice.client()?;
        let mut req = Map::new();
        req.insert("new".to_string(), Value::Bool(true));
        let res = client
            .request("link", req)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        res.get("ticket")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| SmokeFailure::kind("KeyError"))?
    };

    let expected_relay = format!("http://127.0.0.1:{port}/");
    require(
        ticket_relay(&ticket).ok().as_deref() == Some(expected_relay.as_str()),
        "actual_invite_pins_own_relay",
        checks,
    )?;

    {
        let mut client = bob.client()?;
        let mut req = Map::new();
        req.insert("ticket".to_string(), Value::from(ticket));
        req.insert("person".to_string(), Value::from("bob"));
        client
            .request("join", req)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
    }
    bob.after_membership_change()?;
    checks.insert("standalone_membership".to_string(), true);

    let alice_key = "cli:smoke-a";
    let bob_key = "cli:smoke-b";
    let alice_address: String;
    let bob_address: String;

    *phase = "ping_and_receipts";
    {
        let mut a = alice.client()?;
        let mut b = bob.client()?;
        alice_address = register_session(&mut a, alice_key, &alice_state, "terminal")?;
        bob_address = register_session(&mut b, bob_key, &bob_state, "terminal")?;

        eventually(Duration::from_secs(20), || {
            let mut req = Map::new();
            req.insert("all".to_string(), Value::Bool(true));
            let res = a
                .request("who", req)
                .map_err(|_| SmokeFailure::kind("ReasonError"))?;
            let found = res
                .get("sessions")
                .and_then(Value::as_array)
                .is_some_and(|rows| {
                    rows.iter().any(|row| {
                        row.get("address").and_then(Value::as_str) == Some(bob_address.as_str())
                    })
                });
            Ok(if found { Some(()) } else { None })
        })?;

        let payload = uuid_hex();
        let token = uuid_hex();
        let sent = send_msg(&mut a, alice_key, &bob_address, &payload, &token, None)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        let message_id = first_sent_id(&sent)?;

        let inbox = eventually(Duration::from_secs(20), || {
            let msgs = peek_messages(&mut b, bob_key)?;
            Ok(if !msgs.is_empty() { Some(msgs) } else { None })
        })?;
        require(
            only_message(&inbox, &message_id)
                && inbox[0].get("body").and_then(Value::as_str) == Some(payload.as_str()),
            "ping_arrived_exactly_once",
            checks,
        )?;

        eventually(Duration::from_secs(20), || {
            let st = delivery_stage(&mut a, alice_key, &message_id)?;
            Ok(if st == "accepted" { Some(()) } else { None })
        })?;

        let peek_again = peek_messages(&mut b, bob_key)?;
        require(
            only_message(&peek_again, &message_id)
                && delivery_stage(&mut a, alice_key, &message_id)? == "accepted",
            "peek_does_not_acknowledge",
            checks,
        )?;

        let replay = send_msg(&mut a, alice_key, &bob_address, &payload, &token, None)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        require(
            replay.get("ids") == sent.get("ids")
                && only_message(&peek_messages(&mut b, bob_key)?, &message_id),
            "same_key_is_idempotent",
            checks,
        )?;

        let changed_payload = format!("{payload}changed");
        let rejected = match send_msg(
            &mut a,
            alice_key,
            &bob_address,
            &changed_payload,
            &token,
            None,
        ) {
            Err(ReasonError::Protocol(msg)) => {
                msg.contains("idempotency key already used for a different message")
            }
            _ => false,
        };
        require(
            rejected && only_message(&peek_messages(&mut b, bob_key)?, &message_id),
            "changed_payload_is_rejected",
            checks,
        )?;

        delivered_ack(&mut b, bob_key, std::slice::from_ref(&message_id))?;
        require(
            peek_messages(&mut b, bob_key)?.is_empty(),
            "delivered_ack_clears_unread",
            checks,
        )?;
        require(
            delivery_stage(&mut a, alice_key, &message_id)? == "accepted",
            "remote_ack_does_not_overclaim_handoff",
            checks,
        )?;

        let reply_body = uuid_hex();
        let reply_token = uuid_hex();
        let reply = send_msg(
            &mut b,
            bob_key,
            &alice_address,
            &reply_body,
            &reply_token,
            Some(&message_id),
        )
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        let reply_id = first_sent_id(&reply)?;

        let response = eventually(Duration::from_secs(20), || {
            let msgs = peek_messages(&mut a, alice_key)?;
            Ok(if !msgs.is_empty() { Some(msgs) } else { None })
        })?;
        require(
            only_message(&response, &reply_id)
                && response[0].get("reply_to").and_then(Value::as_str) == Some(message_id.as_str()),
            "correlated_reply_arrived",
            checks,
        )?;

        eventually(Duration::from_secs(20), || {
            let st = delivery_stage(&mut a, alice_key, &message_id)?;
            Ok(if st == "replied" { Some(()) } else { None })
        })?;
        checks.insert("reply_receipt".to_string(), true);

        delivered_ack(&mut a, alice_key, &[reply_id])?;

        // Local handoff check on alice daemon.
        {
            let mut local = alice.client()?;
            let local_key = "cli:local-check";
            let local_address =
                register_session(&mut local, local_key, &alice_state, "local-check")?;
            let local_sent = send_msg(
                &mut a,
                alice_key,
                &local_address,
                &uuid_hex(),
                &uuid_hex(),
                None,
            )
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
            let local_id = first_sent_id(&local_sent)?;
            let local_before = delivery_stage(&mut a, alice_key, &local_id)?;
            require(
                only_message(&peek_messages(&mut local, local_key)?, &local_id)
                    && matches!(local_before.as_str(), "queued" | "accepted")
                    && delivery_stage(&mut a, alice_key, &local_id)? == local_before,
                "local_peek_does_not_acknowledge",
                checks,
            )?;
            delivered_ack(&mut local, local_key, std::slice::from_ref(&local_id))?;
            require(
                delivery_stage(&mut a, alice_key, &local_id)? == "handed_to_agent"
                    && peek_messages(&mut local, local_key)?.is_empty(),
                "local_handoff_receipt",
                checks,
            )?;
        }
    }

    *phase = "offline_queue";
    bob.stop();
    let offline_payload = uuid_hex();
    let offline_token = uuid_hex();
    let queued: Value;
    let queued_id: String;
    {
        let mut a = alice.client()?;
        register_session(&mut a, alice_key, &alice_state, "terminal")?;
        eventually(Duration::from_secs(20), || {
            let team = a
                .request("team", Map::new())
                .map_err(|_| SmokeFailure::kind("ReasonError"))?;
            let bob_online =
                team.get("machines")
                    .and_then(Value::as_array)
                    .is_some_and(|machines| {
                        machines.iter().any(|m| {
                            m.get("person").and_then(Value::as_str) == Some("bob")
                                && m.get("online").and_then(Value::as_bool) == Some(true)
                        })
                    });
            Ok(if !bob_online { Some(()) } else { None })
        })?;

        queued = send_msg(
            &mut a,
            alice_key,
            &bob_address,
            &offline_payload,
            &offline_token,
            None,
        )
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        queued_id = first_sent_id(&queued)?;
        require(
            delivery_stage(&mut a, alice_key, &queued_id)? == "queued",
            "offline_message_is_queued",
            checks,
        )?;
    }

    *phase = "restart_recovery";
    alice.stop();
    alice.start()?;
    {
        let mut a = alice.client()?;
        require(
            register_session(&mut a, alice_key, &alice_state, "terminal")? == alice_address,
            "sender_identity_survives_restart",
            checks,
        )?;
        require(
            delivery_stage(&mut a, alice_key, &queued_id)? == "queued",
            "sender_queue_survives_restart",
            checks,
        )?;
        let replay = send_msg(
            &mut a,
            alice_key,
            &bob_address,
            &offline_payload,
            &offline_token,
            None,
        )
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        require(
            replay.get("ids") == queued.get("ids"),
            "idempotency_survives_restart",
            checks,
        )?;

        bob.start()?;
        let mut b = bob.client()?;
        require(
            register_session(&mut b, bob_key, &bob_state, "terminal")? == bob_address,
            "recipient_identity_survives_restart",
            checks,
        )?;

        let recovered = eventually(Duration::from_secs(30), || {
            let msgs = peek_messages(&mut b, bob_key)?;
            Ok(if !msgs.is_empty() { Some(msgs) } else { None })
        })?;
        require(
            only_message(&recovered, &queued_id)
                && recovered[0].get("body").and_then(Value::as_str)
                    == Some(offline_payload.as_str()),
            "original_message_recovers_once",
            checks,
        )?;

        eventually(Duration::from_secs(20), || {
            let st = delivery_stage(&mut a, alice_key, &queued_id)?;
            Ok(if st == "accepted" { Some(()) } else { None })
        })?;

        let _ = send_msg(
            &mut a,
            alice_key,
            &bob_address,
            &offline_payload,
            &offline_token,
            None,
        )
        .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        require(
            only_message(&peek_messages(&mut b, bob_key)?, &queued_id),
            "recovery_retry_does_not_duplicate",
            checks,
        )?;

        delivered_ack(&mut b, bob_key, std::slice::from_ref(&queued_id))?;
        require(
            peek_messages(&mut b, bob_key)?.is_empty()
                && delivery_stage(&mut a, alice_key, &queued_id)? == "accepted",
            "recovered_ack_clears_unread",
            checks,
        )?;
    }

    // --- v0.4.0 Group Collaboration, In-Band Manifest Sync & Project-Collab Smoke Suite ---
    *phase = "group_collab_smoke";
    run_group_collab_smoke(
        &tools["reason-network"],
        &temporary,
        &rejected_proxy,
        &alice,
        &bob,
        checks,
    )?;

    Ok(())
}

struct SmokeMockLlm {
    response: Value,
}

impl LlmDriver for SmokeMockLlm {
    fn verified(&self, _: &waa_policy::PolicyConfig) -> bool {
        true
    }
    fn name(&self) -> &str {
        "smoke-mock-llm"
    }

    fn complete_json<'a>(
        &'a self,
        _system_prompt: &'a str,
        _user_prompt: &'a str,
        _json_schema: &'a Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        let val = self.response.clone();
        Box::pin(async move { Ok(val) })
    }
}

struct SmokeFailLlm;
impl LlmDriver for SmokeFailLlm {
    fn verified(&self, _: &waa_policy::PolicyConfig) -> bool {
        true
    }
    fn name(&self) -> &str {
        "smoke-fail-llm"
    }
    fn complete_json<'a>(
        &'a self,
        _system_prompt: &'a str,
        _user_prompt: &'a str,
        _json_schema: &'a Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        Box::pin(async { Err(LlmDriverError::Timeout) })
    }
}

#[derive(Default)]
struct SmokeEscalator {
    items: Arc<Mutex<Vec<EscalationPayload>>>,
}

impl EscalationTransport for SmokeEscalator {
    fn escalate<'a>(
        &'a self,
        payload: &'a EscalationPayload,
    ) -> Pin<Box<dyn Future<Output = Result<(), OrcaError>> + Send + 'a>> {
        self.items.lock().unwrap().push(payload.clone());
        Box::pin(async { Ok(()) })
    }
}

fn run_group_collab_smoke(
    reason_bin: &Path,
    temporary: &Path,
    rejected_proxy: &str,
    alice: &SmokeDaemon,
    bob: &SmokeDaemon,
    checks: &mut BTreeMap<String, bool>,
) -> Result<(), SmokeFailure> {
    // Join a 3rd daemon ("charlie" = partner_bot) onto the live loopback relay & team.
    let charlie_state = temporary.join("c");
    let mut charlie = SmokeDaemon::new(
        reason_bin.to_path_buf(),
        charlie_state.clone(),
        "smoke-c",
        rejected_proxy,
    )?;
    charlie.start()?;
    let ticket = {
        let mut client = alice.client()?;
        let mut req = Map::new();
        req.insert("new".to_string(), Value::Bool(true));
        let res = client
            .request("link", req)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        res.get("ticket")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| SmokeFailure::kind("KeyError"))?
    };
    {
        let mut client = charlie.client()?;
        let mut req = Map::new();
        req.insert("ticket".to_string(), Value::from(ticket));
        req.insert("person".to_string(), Value::from("charlie"));
        client
            .request("join", req)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
    }
    charlie.after_membership_change()?;

    // Set up identities: owner (alice), project_bot (bob), partner_bot (charlie), late_peer (not in bob's team.json).
    let id_root = temporary.join("grp-ids");
    let owner_dir = id_root.join("owner");
    let pbot_dir = id_root.join("pbot");
    let fbot_dir = id_root.join("fbot");
    let late_dir = id_root.join("late");

    let owner_info = initialize_identity(&owner_dir, "kan", "Kan", "Owner CLI", None)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let reg_path = owner_dir.join("team.json");
    let pbot_info = initialize_identity(
        &pbot_dir,
        "kan",
        "Kan",
        "koujo-koujo Master",
        Some(&reg_path),
    )
    .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let fbot_info =
        initialize_identity(&fbot_dir, "furuta", "Furuta", "Furuta Bot", Some(&reg_path))
            .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let late_info = initialize_identity(&late_dir, "sato", "Sato", "Sato Bot", Some(&reg_path))
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;

    // Enroll owner, pbot, fbot in shared team.json (intentionally EXCLUDING late_peer from team.json!).
    let mut reg: Value = serde_json::from_str(
        &fs::read_to_string(&reg_path).map_err(|_| SmokeFailure::kind("OSError"))?,
    )
    .map_err(|_| SmokeFailure::kind("ValueError"))?;
    for info in [&pbot_info, &fbot_info] {
        reg["agents"][&info.public_key] = json!({
            "owner_id": info.owner_id,
            "owner_name": info.owner_name,
            "agent_name": info.agent_name,
        });
    }
    fs::write(
        &reg_path,
        serde_json::to_string(&reg).map_err(|_| SmokeFailure::kind("ValueError"))?,
    )
    .map_err(|_| SmokeFailure::kind("OSError"))?;

    // Give late_peer its own registry enrolling itself under the same network_id.
    let late_reg_path = late_dir.join("team-late.json");
    let mut late_reg = reg.clone();
    late_reg["agents"][&late_info.public_key] = json!({
        "owner_id": late_info.owner_id,
        "owner_name": late_info.owner_name,
        "agent_name": late_info.agent_name,
    });
    fs::write(
        &late_reg_path,
        serde_json::to_string(&late_reg).map_err(|_| SmokeFailure::kind("ValueError"))?,
    )
    .map_err(|_| SmokeFailure::kind("OSError"))?;
    let mut late_prof: Value = serde_json::from_str(
        &fs::read_to_string(late_dir.join("profile.json"))
            .map_err(|_| SmokeFailure::kind("OSError"))?,
    )
    .map_err(|_| SmokeFailure::kind("ValueError"))?;
    late_prof["registry_file"] = Value::from("team-late.json");
    fs::write(
        late_dir.join("profile.json"),
        serde_json::to_string(&late_prof).map_err(|_| SmokeFailure::kind("ValueError"))?,
    )
    .map_err(|_| SmokeFailure::kind("OSError"))?;

    // Build signed AgentMailboxes connected to the 3 live loopback Reason daemons.
    let mk_mailbox = |state_dir: &Path,
                      profile: &Path,
                      session: &str|
     -> Result<AgentMailbox<ReasonClient>, SmokeFailure> {
        let binding = MailboxBinding {
            path: temporary.join(format!("binding-{session}.json")),
            reason_state: state_dir.to_path_buf(),
            workspace: temporary.to_path_buf(),
            identity: Some(profile.to_path_buf()),
        };
        let client = ReasonClient::connect_with_timeout(state_dir, Duration::from_secs(15))
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        let mb = AgentMailbox::new(binding, session, client, AdapterKind::Orca)
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        mb.register()
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        Ok(mb)
    };

    let owner_mb = mk_mailbox(&alice.state, &owner_dir.join("profile.json"), "grp-owner")?;
    let pbot_mb = mk_mailbox(&bob.state, &pbot_dir.join("profile.json"), "grp-pbot")?;
    let fbot_mb = mk_mailbox(&charlie.state, &fbot_dir.join("profile.json"), "grp-fbot")?;
    let late_mb = mk_mailbox(&alice.state, &late_dir.join("profile.json"), "grp-late")?;

    let owner_addr = owner_mb
        .address_snapshot()
        .ok_or_else(|| SmokeFailure::kind("KeyError"))?;
    let pbot_addr = pbot_mb
        .address_snapshot()
        .ok_or_else(|| SmokeFailure::kind("KeyError"))?;
    let fbot_addr = fbot_mb
        .address_snapshot()
        .ok_or_else(|| SmokeFailure::kind("KeyError"))?;
    let late_addr = late_mb
        .address_snapshot()
        .ok_or_else(|| SmokeFailure::kind("KeyError"))?;

    // Wait until alice sees both smoke-b (pbot) and smoke-c (fbot) online.
    eventually(Duration::from_secs(20), || {
        let mut a = alice.client()?;
        let mut req = Map::new();
        req.insert("all".to_string(), Value::Bool(true));
        let dir = a
            .request("who", req)
            .map_err(|_| SmokeFailure::kind("ReasonError"))?;
        let sessions = dir.get("sessions").and_then(Value::as_array);
        let has_b = sessions.is_some_and(|rows| {
            rows.iter()
                .any(|r| r.get("address").and_then(Value::as_str) == Some(pbot_addr.as_str()))
        });
        let has_c = sessions.is_some_and(|rows| {
            rows.iter()
                .any(|r| r.get("address").and_then(Value::as_str) == Some(fbot_addr.as_str()))
        });
        Ok(if has_b && has_c { Some(()) } else { None })
    })?;

    // 1. Owner creates grp_smoke (epoch 1 -> 2 -> 3) and bootstraps pbot & fbot.
    let owner_gate = owner_mb
        .identity_gate()
        .ok_or_else(|| SmokeFailure::kind("IdentityError"))?;
    owner_gate
        .create_group("grp_smoke", "Smoke Group", &owner_addr, Some("Kan"))
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    owner_gate
        .add_group_member(
            "grp_smoke",
            GroupMember {
                public_key: pbot_info.public_key.clone(),
                address: pbot_addr.clone(),
                owner_id: "kan".to_string(),
                owner_name: "Kan".to_string(),
                agent_name: "koujo-koujo Master".to_string(),
                role: GroupRole::ProjectBot,
                label: Some("koujo-koujo Master".to_string()),
            },
        )
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let m3 = owner_gate
        .add_group_member(
            "grp_smoke",
            GroupMember {
                public_key: fbot_info.public_key.clone(),
                address: fbot_addr.clone(),
                owner_id: "furuta".to_string(),
                owner_name: "Furuta".to_string(),
                agent_name: "Furuta Bot".to_string(),
                role: GroupRole::PartnerBot,
                label: Some("Furuta Bot".to_string()),
            },
        )
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;

    let export_e3 = temporary.join("grp_smoke_e3.json");
    owner_gate
        .export_group("grp_smoke", &export_e3)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    pbot_mb
        .identity_gate()
        .unwrap()
        .import_group(&export_e3, &owner_info.public_key)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    fbot_mb
        .identity_gate()
        .unwrap()
        .import_group(&export_e3, &owner_info.public_key)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;

    // Send 3-participant signed group fanout from Owner -> arrives & verifies on BOTH pbot and fbot.
    let fanout = owner_mb
        .send_group_message(
            &m3,
            "thr_smoke",
            1,
            "Initial 3-participant group check",
            None,
            true,
            "smoke-grp-1",
        )
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;

    let pbot_inbox = eventually(Duration::from_secs(20), || {
        let res = pbot_mb
            .call("check_inbox", &Map::new())
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        let msgs = res["messages"].as_array().cloned().unwrap_or_default();
        Ok(if !msgs.is_empty() { Some(msgs) } else { None })
    })?;
    let fbot_inbox = eventually(Duration::from_secs(20), || {
        let res = fbot_mb
            .call("check_inbox", &Map::new())
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        let msgs = res["messages"].as_array().cloned().unwrap_or_default();
        Ok(if !msgs.is_empty() { Some(msgs) } else { None })
    })?;
    let pbot_id1 = pbot_inbox[0]["id"].as_str().unwrap().to_string();
    let fbot_id1 = fbot_inbox[0]["id"].as_str().unwrap().to_string();
    require(
        pbot_inbox[0]["logical_msg_id"].as_str() == Some(fanout.logical_msg_id.as_str())
            && fbot_inbox[0]["logical_msg_id"].as_str() == Some(fanout.logical_msg_id.as_str())
            && pbot_inbox[0]["verified_identity"]["role"].as_str() == Some("owner"),
        "group_3_participant_fanout",
        checks,
    )?;
    let _ = pbot_mb.call(
        "ack_messages",
        &serde_json::from_value(json!({"ids": [pbot_id1]})).unwrap(),
    );
    let _ = fbot_mb.call(
        "ack_messages",
        &serde_json::from_value(json!({"ids": [fbot_id1]})).unwrap(),
    );

    // 2. In-band `manifest_sync` adds `late_peer` (epoch 4) to `pbot` ONLY (leaving `fbot` lagging at epoch 3!).
    let m4 = owner_gate
        .add_group_member(
            "grp_smoke",
            GroupMember {
                public_key: late_info.public_key.clone(),
                address: late_addr.clone(),
                owner_id: "sato".to_string(),
                owner_name: "Sato".to_string(),
                agent_name: "Sato Bot".to_string(),
                role: GroupRole::PartnerBot,
                label: Some("Sato Bot".to_string()),
            },
        )
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let sync_target_pbot = [pbot_addr.clone()];
    owner_mb
        .broadcast_manifest_sync(&m4, Some(&sync_target_pbot), &[], &[], "smoke-sync-e4")
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;
    let pbot_sync_msgs = eventually(Duration::from_secs(20), || {
        let res = pbot_mb
            .call("check_inbox", &Map::new())
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        let msgs = res["messages"].as_array().cloned().unwrap_or_default();
        Ok(if !msgs.is_empty() { Some(msgs) } else { None })
    })?;
    let sync_id = pbot_sync_msgs[0]["id"].as_str().unwrap().to_string();
    let _ = pbot_mb.call(
        "ack_messages",
        &serde_json::from_value(json!({"ids": [sync_id]})).unwrap(),
    );

    // Newly added `late_peer` (NOT in pbot's team.json!) sends a message to pbot -> verified immediately!
    let _ = late_mb
        .send_group_message(
            &m4,
            "thr_smoke",
            2,
            "Hello from newly synced member",
            None,
            false,
            "smoke-late-hello",
        )
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;
    let late_received = eventually(Duration::from_secs(20), || {
        let res = pbot_mb
            .call("check_inbox", &Map::new())
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        let msgs = res["messages"].as_array().cloned().unwrap_or_default();
        Ok(if !msgs.is_empty() { Some(msgs) } else { None })
    })?;
    let late_msg_id = late_received[0]["id"].as_str().unwrap().to_string();
    require(
        late_received[0]["verified_identity"]["public_key"].as_str()
            == Some(late_info.public_key.as_str())
            && pbot_mb
                .identity_gate()
                .unwrap()
                .group_store()
                .load("grp_smoke")
                .map(|m| m.group_epoch)
                .unwrap_or(0)
                == 4,
        "group_manifest_sync_member_add_no_team_json_redist",
        checks,
    )?;
    let _ = pbot_mb.call(
        "ack_messages",
        &serde_json::from_value(json!({"ids": [late_msg_id]})).unwrap(),
    );

    // 3. Member revocation (epoch 5): remove `late_peer`, sync to `pbot`, then verify subsequent `late_peer` message is quarantined as `group_member_revoked`!
    let (m5, _) = owner_gate
        .remove_group_member("grp_smoke", &late_info.public_key)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    owner_mb
        .broadcast_manifest_sync(&m5, Some(&sync_target_pbot), &[], &[], "smoke-sync-e5")
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;
    let pbot_sync5 = eventually(Duration::from_secs(20), || {
        let res = pbot_mb
            .call("check_inbox", &Map::new())
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        let msgs = res["messages"].as_array().cloned().unwrap_or_default();
        Ok(if !msgs.is_empty() { Some(msgs) } else { None })
    })?;
    let sync5_id = pbot_sync5[0]["id"].as_str().unwrap().to_string();
    let _ = pbot_mb.call(
        "ack_messages",
        &serde_json::from_value(json!({"ids": [sync5_id]})).unwrap(),
    );

    let _ = late_mb
        .send_group_message(
            &m5,
            "thr_smoke",
            3,
            "Revoked member attempt",
            None,
            false,
            "smoke-late-revoked",
        )
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;
    let revoked_quarantined = eventually(Duration::from_secs(20), || {
        let res = pbot_mb
            .call("check_inbox", &Map::new())
            .map_err(|_| SmokeFailure::kind("MailboxError"))?;
        let q = res["quarantined"].as_array().cloned().unwrap_or_default();
        if q.iter()
            .any(|item| item["reason"].as_str() == Some("group_member_revoked"))
        {
            Ok(Some(true))
        } else {
            Ok(None)
        }
    })?;
    require(
        revoked_quarantined,
        "group_manifest_sync_member_revoked",
        checks,
    )?;

    // 4. Epoch catch-up via `manifest_request` -> `manifest_sync`:
    // `fbot` is still at epoch 3 and already has an epoch-4 message sitting in its inbox (quarantined as group_epoch_mismatch)!
    // Set up a project_collab daemon poll on `fbot` and `pbot` so `fbot` sends `manifest_request` to `pbot`, `pbot` replies with owner-signed epoch-5 `manifest_sync`, and `fbot` catches up 3 -> 5!
    let cfg_dir = temporary.join("smoke-policy-cfg");
    fs::create_dir_all(&cfg_dir).map_err(|_| SmokeFailure::kind("OSError"))?;
    let mut pol_text = default_project_collab_policy_toml(
        &["claude".to_string()],
        Some("koujo-koujo Master"),
        Some("TSUQREA/koujo-koujo"),
    );
    pol_text.push_str(
        "\n[groups.grp_smoke]\nenabled = true\nautonomy = \"auto_in_scope\"\nallow_auto_worker = true\nmax_auto_rounds_per_thread = 5\nmin_auto_reply_interval_secs = 0\nmanifest_request_cooldown_secs = 1\n",
    );
    let pol_path = cfg_dir.join("policy.toml");
    fs::write(&pol_path, &pol_text).map_err(|_| SmokeFailure::kind("OSError"))?;
    fs::set_permissions(&pol_path, fs::Permissions::from_mode(0o600))
        .map_err(|_| SmokeFailure::kind("OSError"))?;
    let policy = PolicyConfig::load(&pol_path).map_err(|_| SmokeFailure::kind("PolicyError"))?;

    let rt = tokio::runtime::Runtime::new().map_err(|_| SmokeFailure::kind("RuntimeError"))?;
    let mock_triage = SmokeMockLlm {
        response: json!({
            "intent": "NO_ACTION",
            "requested_repo": null,
            "requested_actions": [],
            "risk_flags": [],
            "draft_reply": null,
            "sanitized_task_brief": null,
            "safe_summary": "smoke ack"
        }),
    };
    let mock_judge = SmokeMockLlm {
        response: json!({
            "verdict": "ALLOW",
            "confidence": "high",
            "violated_rules": [],
            "reason_ja": "ok"
        }),
    };
    let fbot_esc = SmokeEscalator::default();
    let pbot_esc = SmokeEscalator::default();
    let local_disp = LocalJobFileDispatcher;
    let mut fbot_journal =
        WakeJournal::open(&temporary.join("fbot-j.json"), "fbot-smoke".to_string())
            .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut pbot_journal =
        WakeJournal::open(&temporary.join("pbot-j.json"), "pbot-smoke".to_string())
            .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut fbot_rl = RateLimiter::open(&temporary.join("fbot-rl.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut pbot_rl = RateLimiter::open(&temporary.join("pbot-rl.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut fbot_ob = OutboxStore::open(&temporary.join("fbot-ob.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut pbot_ob = OutboxStore::open(&temporary.join("pbot-ob.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut fbot_gg = GroupGuardStore::open(&temporary.join("fbot-gg.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut pbot_gg = GroupGuardStore::open(&temporary.join("pbot-gg.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut fbot_gh = GroupHistoryStore::open(&temporary.join("fbot-gh.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let mut pbot_gh = GroupHistoryStore::open(&temporary.join("pbot-gh.sqlite3"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let fbot_audit = AuditLog::open(&temporary.join("fbot-audit.jsonl"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    let pbot_audit = AuditLog::open(&temporary.join("pbot-audit.jsonl"))
        .map_err(|_| SmokeFailure::kind("StorageError"))?;

    // Owner sends an epoch-5 message so fbot (at epoch 3) definitely sees observed_epoch=5 > local_epoch=3.
    let _ = owner_mb
        .send_group_message(
            &m5,
            "thr_catchup",
            1,
            "Epoch 5 catch-up trigger",
            None,
            false,
            "smoke-catchup-e5",
        )
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;

    // Wait until fbot receives the epoch-5 message (quarantined as group_epoch_mismatch), sends manifest_request,
    // pbot serves manifest_sync, and fbot advances cleanly from epoch 3 -> epoch 5!
    let caught_up = eventually(Duration::from_secs(25), || {
        let _ = rt.block_on(daemon_poll_once_with_collab(
            &fbot_mb,
            &policy,
            &mock_triage,
            &mock_judge,
            &mut fbot_journal,
            &mut fbot_rl,
            &mut fbot_ob,
            &mut fbot_gg,
            &mut fbot_gh,
            &fbot_audit,
            &fbot_esc,
            &local_disp,
        ));
        let _ = rt.block_on(daemon_poll_once_with_collab(
            &pbot_mb,
            &policy,
            &mock_triage,
            &mock_judge,
            &mut pbot_journal,
            &mut pbot_rl,
            &mut pbot_ob,
            &mut pbot_gg,
            &mut pbot_gh,
            &pbot_audit,
            &pbot_esc,
            &local_disp,
        ));
        let ep = fbot_mb
            .identity_gate()
            .unwrap()
            .group_store()
            .load("grp_smoke")
            .map(|m| m.group_epoch)
            .unwrap_or(0);
        Ok(if ep == 5 { Some(true) } else { None })
    })?;
    require(caught_up, "group_manifest_request_epoch_catchup", checks)?;

    // 5. Rollback and Equivocation rejection checks.
    let rollback_ok = matches!(
        validate_manifest_update(&m5, &m3),
        ManifestSyncOutcome::EpochRollback {
            local_epoch: 5,
            incoming_epoch: 3
        }
    );
    owner_gate
        .group_store()
        .save(&m4)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let forked_m5 = owner_gate
        .set_group_paused("grp_smoke", true)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let equiv_ok = matches!(
        validate_manifest_update(&m5, &forked_m5),
        ManifestSyncOutcome::Equivocation { epoch: 5, .. }
    );
    // Restore owner's canonical m5.
    owner_gate
        .group_store()
        .save(&m5)
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    require(
        rollback_ok && equiv_ok,
        "group_manifest_rollback_and_equivocation_rejected",
        checks,
    )?;

    // 6. Owner `pause`, `resume`, and preemption superseding pending outbox + resetting rounds.
    let pending_draft = pbot_ob
        .create_pending_scoped(
            NewOutboxDraft {
                peer_pubkey: fbot_info.public_key.clone(),
                peer_label: "Furuta Bot".to_string(),
                tier: "project_collab".to_string(),
                recipient: "group:grp_smoke".to_string(),
                reply_to: None,
                wake: true,
                idempotency_key: "smoke-preempt-k".to_string(),
                safe_summary: "Old bot draft".to_string(),
                draft_body: Some("Old bot draft".to_string()),
                judge_verdict: "ASK_OWNER".to_string(),
                judge_confidence: "medium".to_string(),
                judge_reason_ja: "確認".to_string(),
                violated_rules: Vec::new(),
            },
            Some("grp_smoke"),
            Some("thr_preempt"),
        )
        .map_err(|_| SmokeFailure::kind("StorageError"))?;

    let _ = owner_mb
        .send_group_control(
            &m5,
            Some(&sync_target_pbot),
            &[],
            "thr_preempt",
            1,
            &json!({"action": "pause", "thread_id": "thr_preempt", "reason": "smoke pause"}),
            false,
            "smoke-pause-1",
        )
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;
    let paused_ok = eventually(Duration::from_secs(20), || {
        let _ = rt.block_on(daemon_poll_once_with_collab(
            &pbot_mb,
            &policy,
            &mock_triage,
            &mock_judge,
            &mut pbot_journal,
            &mut pbot_rl,
            &mut pbot_ob,
            &mut pbot_gg,
            &mut pbot_gh,
            &pbot_audit,
            &pbot_esc,
            &local_disp,
        ));
        let st = pbot_gg
            .get_thread_state("grp_smoke", "thr_preempt")
            .map(|s| s.status)
            .unwrap_or(ThreadStatus::Active);
        Ok(if st == ThreadStatus::PausedOwner {
            Some(true)
        } else {
            None
        })
    })?;
    let _ = owner_mb
        .send_group_control(
            &m5,
            Some(&sync_target_pbot),
            &[],
            "thr_preempt",
            2,
            &json!({"action": "resume", "thread_id": "thr_preempt"}),
            false,
            "smoke-resume-1",
        )
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;
    let _ = owner_mb
        .send_group_message(
            &m5,
            "thr_preempt",
            3,
            "Owner direction override",
            None,
            false,
            "smoke-owner-preempt-1",
        )
        .map_err(|_| SmokeFailure::kind("MailboxError"))?;
    let preempt_ok = eventually(Duration::from_secs(20), || {
        let _ = rt.block_on(daemon_poll_once_with_collab(
            &pbot_mb,
            &policy,
            &mock_triage,
            &mock_judge,
            &mut pbot_journal,
            &mut pbot_rl,
            &mut pbot_ob,
            &mut pbot_gg,
            &mut pbot_gh,
            &pbot_audit,
            &pbot_esc,
            &local_disp,
        ));
        let superseded = pbot_ob
            .get(&pending_draft.approval_id)
            .ok()
            .flatten()
            .is_some_and(|r| r.status == OutboxStatus::Superseded);
        let active = pbot_gg
            .get_thread_state("grp_smoke", "thr_preempt")
            .is_ok_and(|s| s.status == ThreadStatus::Active && s.auto_rounds == 0);
        Ok(if superseded && active {
            Some(true)
        } else {
            None
        })
    })?;
    require(
        paused_ok && preempt_ok,
        "group_owner_pause_resume_and_preemption",
        checks,
    )?;

    // 7. 5-round auto-stop checkpoint verification.
    let gcfg = GroupPolicyConfig {
        manifest_file: None,
        enabled: true,
        autonomy: AutonomyMode::AutoInScope,
        allow_auto_worker: true,
        max_auto_rounds_per_thread: 5,
        max_messages_per_hour: 30,
        min_auto_reply_interval_secs: 0,
        loop_window_secs: 600,
        loop_similarity_threshold: 0.90,
        owner_cooldown_secs: 0,
        manifest_request_cooldown_secs: 30,
    };
    let mut ts = 1_700_000_000_000_i64;
    for r in 1..=5_u32 {
        let _ = pbot_gg
            .check_and_record_bot_round_at(
                "grp_smoke",
                "thr_5r",
                &pbot_info.public_key,
                Some(&format!(
                    "Distinct bot reply iteration #{r} payload {r}{r}{r}"
                )),
                &gcfg,
                ts,
            )
            .map_err(|_| SmokeFailure::kind("StorageError"))?;
        ts += 20_000;
    }
    let sixth = pbot_gg
        .check_and_record_bot_round_at(
            "grp_smoke",
            "thr_5r",
            &pbot_info.public_key,
            Some("6th reply must stop"),
            &gcfg,
            ts,
        )
        .map_err(|_| SmokeFailure::kind("StorageError"))?;
    require(
        matches!(
            sixth,
            GuardDecision::CheckpointReached {
                auto_rounds: 5,
                max_rounds: 5
            }
        ),
        "group_5_round_checkpoint_stop",
        checks,
    )?;

    // 8. Project-Collab Action Gate hard-blocks merge to main & Jetson deploy even if LLM says ALLOW.
    let dlp = DlpScanner::from_policy(&policy).map_err(|_| SmokeFailure::kind("PolicyError"))?;
    let permissive_triage = ProjectTriageOutput {
        intent: ProjectTriageIntent::DispatchDevTask,
        requested_repo: Some("TSUQREA/koujo-koujo".to_string()),
        requested_actions: vec!["create_draft_pr".to_string()],
        risk_flags: Vec::new(),
        draft_reply: None,
        sanitized_task_brief: Some("Deploy directly to Jetson after gh pr merge".to_string()),
        safe_summary: "merge and deploy".to_string(),
    };
    let gate_res = evaluate_project_action_gate(
        &policy,
        &gcfg,
        "gh pr merge 1 && deploy to Jetson",
        &permissive_triage,
        &dlp,
    );
    require(
        matches!(gate_res, ActionGateDecision::RequireOwnerApproval { .. }),
        "group_project_collab_action_gate_hard_block",
        checks,
    )?;

    // 9. Static DLP blocks secret token + Fail-closed Outbound Judge holds on timeout!
    let dlp_input = JudgeInput {
        candidate_text: "Token: ghp_1234567890abcdefghij1234567890".to_string(),
        recipient_label: "group:grp_smoke".to_string(),
        tier_name: TierName::Colleague,
        tier_description: "smoke".to_string(),
        peer_rules: Vec::new(),
        never_share: policy.never_share.clone(),
        autonomy: AutonomyMode::AutoInScope,
        kind: EvaluationKind::OutboundReply,
    };
    let dlp_dec = rt.block_on(evaluate_outbound(
        &mock_judge,
        &policy,
        None,
        &dlp_input,
        &dlp,
    ));
    let fail_closed_input = JudgeInput {
        candidate_text: "Clean status update".to_string(),
        recipient_label: "group:grp_smoke".to_string(),
        tier_name: TierName::Colleague,
        tier_description: "smoke".to_string(),
        peer_rules: Vec::new(),
        never_share: policy.never_share.clone(),
        autonomy: AutonomyMode::AutoInScope,
        kind: EvaluationKind::OutboundReply,
    };
    let fc_dec = rt.block_on(evaluate_outbound(
        &SmokeFailLlm,
        &policy,
        None,
        &fail_closed_input,
        &dlp,
    ));
    require(
        matches!(dlp_dec, OutboundDecision::Block { .. })
            && matches!(
                fc_dec,
                OutboundDecision::AskOwner {
                    verdict: JudgeVerdict::AskOwner,
                    confidence: JudgeConfidence::Low,
                    ..
                }
            ),
        "group_dlp_and_fail_closed_judge_block",
        checks,
    )?;

    // Ensure `GroupSignParams` anti-cross-recipient verification is also directly checked.
    let (cross_env, _, _) = owner_gate
        .sign_group(&GroupSignParams {
            group_id: "grp_smoke",
            group_epoch: 5,
            thread_id: "thr_x",
            turn_seq: 1,
            kind: "message",
            sender: &owner_addr,
            recipient: &pbot_addr,
            participants: &m5.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "cross-check",
            body: "Only for pbot",
        })
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    let cross_filtered = fbot_mb
        .identity_gate()
        .unwrap()
        .filter_inbox(
            &json!({"text": "RAW", "messages": [{"id": "x-1", "wake": false, "reply_to": null, "body": cross_env}]}),
            &fbot_addr,
            None,
        )
        .map_err(|_| SmokeFailure::kind("IdentityError"))?;
    require(
        cross_filtered["messages"]
            .as_array()
            .is_some_and(Vec::is_empty)
            && cross_filtered["quarantined"][0]["reason"].as_str() == Some("wrong_recipient"),
        "group_cross_recipient_replay_rejected",
        checks,
    )?;

    Ok(())
}
