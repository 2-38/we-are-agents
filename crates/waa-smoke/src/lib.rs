use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use uuid::Uuid;

use waa_core::bootstrap::ensure_tools;
use waa_core::runtime::{ReservedRefusingPort, create_dir_0700, isolated_env, ticket_relay};
use waa_core::{ReasonClient, ReasonError, ReasonTransport};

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
        req.insert("new".to_string(), Value::Bool(false));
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

    Ok(())
}
