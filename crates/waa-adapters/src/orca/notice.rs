//! Owner-selected local chat only. The adapter never launches a new agent or steers a turn.
use super::*;
use std::process::Stdio;
use tokio::process::Command;

const TEXT: &str = "WAA に本人の確認待ちがあります。";

pub(super) fn destination(binding: &str, bot: &str, target: &str) -> String {
    hex::encode(Sha256::digest(format!("{binding}/{bot}/{target}")))
}

pub(super) fn target_hash(policy: &PolicyConfig, binding: &str, key: &str) -> Option<String> {
    let target = policy.escalation.local_chat_session.as_deref()?;
    if !policy.peers.contains_key(key) || policy.resolve_peer(key).tier.is_deny() {
        return None;
    }
    Some(destination(
        binding,
        policy.escalation.local_bot.as_deref()?,
        target,
    ))
}

// Only spawn failure proves the command never ran. Once spawned, even an
// immediate nonzero exit can follow a committed operation.
enum Invocation {
    NoExit,
    Exited(Option<Value>),
}
async fn cli(executable: &Path, action: &str, target: &str) -> std::io::Result<Invocation> {
    let mut cmd = Command::new(executable);
    match action {
        "chats" => cmd.args(["bot", "chats", "--bot", target]),
        "show" => cmd.args(["agent", "show", target]),
        "send" => cmd.args(["agent", "send", target, TEXT]),
        "wait" => cmd.args(["agent", "wait", target, "--timeout", "1"]),
        _ => return Ok(Invocation::NoExit),
    };
    // Never inherit remote routing, provider secrets or this worker's session.
    cmd.args(["--environment", "local", "--json"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for key in ["HOME", "USER", "XDG_RUNTIME_DIR", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    let child = cmd.stdout(Stdio::piped()).spawn()?;
    let Ok(Ok(output)) =
        tokio::time::timeout(Duration::from_secs(10), child.wait_with_output()).await
    else {
        return Ok(Invocation::NoExit);
    };
    if action != "wait" && !output.status.success() {
        return Ok(Invocation::Exited(None));
    }
    Ok(Invocation::Exited(
        serde_json::from_slice::<Value>(&output.stdout)
            .ok()
            .filter(|value| value["ok"] == true)
            .map(|value| value["result"].clone()),
    ))
}

pub(super) struct Delivery {
    pub binding: String,
    pub identity: std::path::PathBuf,
    pub executable: std::path::PathBuf,
}

impl Delivery {
    pub async fn watch(
        &self,
        policy_path: &Path,
        wake: &tokio::sync::Notify,
    ) -> Result<(), OrcaError> {
        loop {
            let busy = self.drain(policy_path).await.unwrap_or_else(|_| {
                eprintln!(
                    "Local notice delivery unavailable. Retrying independently of mail receipt."
                );
                false
            });
            tokio::select! {
                _ = wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(if busy {3} else {30})) => {}
            }
        }
    }

    pub async fn drain(&self, policy_path: &Path) -> Result<bool, OrcaError> {
        let policy = PolicyConfig::load(policy_path)?;
        let executable = &self.executable;
        let Some(target) = policy.escalation.local_chat_session.as_deref() else {
            return Ok(false);
        };
        let Some(bot) = policy.escalation.local_bot.as_deref() else {
            return Ok(false);
        };
        let hash = destination(&self.binding, bot, target);
        let mut outbox = OutboxStore::open(&policy.outbox_db_path())?;
        let audit = AuditLog::open(&policy.audit_log_path())?;
        let ready = outbox.ready_notices(&hash)?;
        if !executable.is_absolute() {
            return Ok(false);
        }
        let was_busy = !outbox.accepted_requests(&hash)?.is_empty();
        let waiting = !ready.is_empty();
        if waiting && !was_busy {
            self.send_ready(&policy, &mut outbox, &audit, ready, &hash)
                .await?;
        }
        for request in outbox.accepted_requests(&hash)? {
            if uuid::Uuid::parse_str(&request).is_err() {
                continue;
            }
            let Ok(Invocation::Exited(Some(result))) = cli(executable, "wait", &request).await
            else {
                continue;
            };
            let outcome = match result["status"].as_str() {
                Some("done") if result["outcome"] == "success" => "answered",
                Some("done") if result["outcome"].is_null() => "unproven",
                Some("done" | "refused" | "fenced") => "failed",
                Some("unproven") => "unproven",
                _ => continue,
            };
            outbox.record_turn(&hash, &request, outcome)?;
            audit.record(&AuditEntry::new("local_chat_turn", outcome))?;
        }
        // Probe an unavailable Bot slowly. After an active turn, flush its backlog promptly.
        Ok((was_busy && waiting) || !outbox.accepted_requests(&hash)?.is_empty())
    }

    async fn send_ready(
        &self,
        policy: &PolicyConfig,
        outbox: &mut OutboxStore,
        audit: &AuditLog,
        ready: Vec<(String, String)>,
        hash: &str,
    ) -> Result<(), OrcaError> {
        let executable = &self.executable;
        let (Some(target), Some(bot)) = (
            policy.escalation.local_chat_session.as_deref(),
            policy.escalation.local_bot.as_deref(),
        ) else {
            return Ok(());
        };
        let Ok(Invocation::Exited(Some(list))) = cli(executable, "chats", bot).await else {
            return Ok(());
        };
        let Some(chats) = list["chats"].as_array() else {
            return Ok(());
        };
        if list["bot"] != bot
            || !chats.iter().any(|c| {
                c["home"] == false
                    && (c["closed"].is_null() || c["closed"] == false)
                    && c["homeOf"].is_null()
                    && c["id"].as_str() == target.strip_prefix("orca_session_id:")
            })
        {
            return Ok(());
        }

        let Ok(Invocation::Exited(Some(chat))) = cli(executable, "show", target).await else {
            return Ok(());
        };
        let Some(places) = chat["places"].as_array() else {
            return Ok(());
        };
        if chat["kind"] != "chat"
            || chat["orcaSessionId"].as_str() != target.strip_prefix("orca_session_id:")
            || places.len() != 1
            || places[0]["kind"] != "chat"
            || places[0]["orcaSessionId"].as_str() != target.strip_prefix("orca_session_id:")
        {
            return Ok(());
        }

        // Recheck revocations after the potentially slow CLI probe. Never retarget old work.
        let fresh = PolicyConfig::load(&policy.path)?;
        if fresh.outbox_db_path() != outbox.path() {
            return Ok(());
        }
        let registered = waa_identity::IdentityGate::from_file(&self.identity)
            .and_then(|gate| gate.registered_keys())
            .map_err(|_| OrcaError::fatal("Cannot recheck local chat membership"))?;
        let eligible: Vec<_> = ready
            .into_iter()
            .filter(|(_, key)| {
                registered.contains(key)
                    && target_hash(&fresh, &self.binding, key).as_deref() == Some(hash)
            })
            .map(|(id, _)| id)
            .collect();
        if eligible.is_empty() {
            return Ok(());
        }
        // A failed audit must leave all reservations ready. Claim only immediately before send.
        audit.record(&AuditEntry::new("local_chat_notice", "preflight"))?;
        let claimed = outbox.claim_notices(hash, &eligible)?;
        if claimed.is_empty() {
            return Ok(());
        }
        let Ok(response) = cli(executable, "send", target).await else {
            outbox.record_chat_unstarted(&claimed)?;
            audit.record(&AuditEntry::new("local_chat_notice", "unstarted"))?;
            return Ok(());
        };
        let exited = matches!(response, Invocation::Exited(_));
        let result = match response {
            Invocation::Exited(value) => value,
            Invocation::NoExit => None,
        };
        let request = result.and_then(|r| {
            if r["status"] != "accepted"
                || r["receipt"]["orcaSessionId"].as_str() != target.strip_prefix("orca_session_id:")
            {
                return None;
            }
            let id = r["receipt"]["requestId"].as_str()?;
            uuid::Uuid::parse_str(id)
                .ok()
                .filter(|u| !u.is_nil() && u.to_string() == id)
                .map(|_| id.to_owned())
        });
        if let Some(id) = &request {
            outbox.record_chat_acceptance(&claimed, id)?;
        } else if exited && fresh.escalation.chat_only {
            outbox.finish_unknown_calls(
                hash,
                &claimed,
                waa_policy::outbox::review::ReviewKind::Notice,
            )?;
        }
        audit.record(&AuditEntry::new(
            "local_chat_notice",
            if request.is_some() {
                "accepted"
            } else {
                "uncertain"
            },
        ))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use waa_policy::NewOutboxDraft;

    #[tokio::test]
    async fn deferred_chat_delivery_is_scoped_coalesced_and_never_replays_an_unknown_send() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let own =
            waa_identity::initialize_identity(&root.join("owner"), "owner", "Owner", "Bot", None)
                .unwrap();
        let policy_path = root.join("policy.toml");
        let text = default_policy_toml(&[], None).replace(
            "mode = \"orca_needs_you\"",
            r#"mode = "local_pull_only"
local_bot = "Synthetic"
local_chat_session = "orca_session_id:00000000-0000-4000-8000-000000000001"
chat_only = true"#,
        );
        let cfg = format!(
            "{text}\n[peers.\"{}\"]\nlabel=\"peer\"\ntier=\"colleague\"\n",
            own.public_key
        );
        write_exclusive_0600(&policy_path, cfg.as_bytes()).unwrap();
        let policy = PolicyConfig::load(&policy_path).unwrap();
        let mut db = OutboxStore::open(&policy.outbox_db_path()).unwrap();
        let delivery = Delivery {
            executable: root.join("orca"),
            binding: "test".into(),
            identity: root.join("owner/profile.json"),
        };
        let hash = target_hash(&policy, &delivery.binding, &own.public_key).unwrap();
        let enqueue = |db: &mut OutboxStore, id: &str| {
            db.create_inbound_pending(
                NewOutboxDraft {
                    peer_pubkey: own.public_key.clone(),
                    peer_label: "peer".into(),
                    tier: "colleague".into(),
                    recipient: "elsewhere".into(),
                    reply_to: Some(id.into()),
                    wake: true,
                    idempotency_key: id.into(),
                    safe_summary: "--now inject".into(),
                    draft_body: None,
                    judge_verdict: "NEEDS_OWNER".into(),
                    judge_confidence: "high".into(),
                    judge_reason_ja: String::new(),
                    violated_rules: vec![],
                },
                id,
                Some(&hash),
            )
            .unwrap()
            .approval_id
        };
        let first = enqueue(&mut db, "first");
        assert!(db.pending_metadata(None, |_| true).unwrap().is_empty());
        assert!(
            db.pending_metadata(Some(&hash), |_| false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db.pending_metadata(Some(&hash), |_| true).unwrap()[0].0,
            first
        );
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&first], "ready");

        fs::write(&delivery.executable,r#"#!/bin/sh
set -eu
dir=$(dirname "$0")
id=00000000-0000-4000-8000-000000000001
case "$2" in
chats) echo '{"ok":true,"result":{"bot":"Synthetic","chats":[{"id":"00000000-0000-4000-8000-000000000001","home":false}]}}';;
show) if test -e "$dir/unstarted"; then chmod 600 "$0"; fi; echo '{"ok":true,"result":{"orcaSessionId":"00000000-0000-4000-8000-000000000001","kind":"chat","places":[{"kind":"chat","orcaSessionId":"00000000-0000-4000-8000-000000000001","state":"working"}]}}';;
send) test "$*" = "agent send orca_session_id:$id WAA に本人の確認待ちがあります。 --environment local --json"
echo 1 >> "$dir/calls"
test ! -e "$dir/crash"
echo '{"ok":true,"result":{"status":"accepted","receipt":{"delivery":"admitted_queued","orcaSessionId":"00000000-0000-4000-8000-000000000001","requestId":"00000000-0000-4000-8000-000000000002"}}}';;
wait) if test -e "$dir/answered"; then echo '{"ok":true,"result":{"status":"done","outcome":"success"}}'; else echo '{"ok":true,"result":{"status":"timed_out"}}'; exit 2; fi;;
esac
"#).unwrap();
        fs::set_permissions(&delivery.executable, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&policy_path, cfg.replace("Synthetic", "Other")).unwrap();
        delivery.drain(&policy_path).await.unwrap();
        fs::write(&policy_path, &text).unwrap();
        delivery.drain(&policy_path).await.unwrap();
        assert!(!root.join("calls").exists());
        fs::write(&policy_path, &cfg).unwrap();
        fs::create_dir(policy.audit_log_path()).unwrap();
        assert!(delivery.drain(&policy_path).await.is_err());
        assert_eq!(db.pending_notice_states().unwrap()[&first], "ready");
        fs::remove_dir(policy.audit_log_path()).unwrap();
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&first], "accepted");
        let second = enqueue(&mut db, "second");
        let third = enqueue(&mut db, "third");
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&second], "ready");
        assert_eq!(fs::read_to_string(root.join("calls")).unwrap(), "1\n");
        fs::write(root.join("answered"), "").unwrap();
        delivery.drain(&policy_path).await.unwrap();
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&third], "answered");
        db.mark_rejected(&second, None).unwrap();
        assert_eq!(db.list_pending().unwrap().len(), 2);
        let unstarted = enqueue(&mut db, "unstarted");
        fs::write(root.join("unstarted"), "").unwrap();
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&unstarted], "unstarted");
        fs::remove_file(root.join("unstarted")).unwrap();
        fs::set_permissions(&delivery.executable, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("crash"), "").unwrap();
        let fourth = enqueue(&mut db, "fourth");
        delivery.drain(&policy_path).await.unwrap();
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&fourth], "uncertain");
        use waa_policy::outbox::review::ReviewKind;
        let queue = |db: &OutboxStore| {
            db.review_queue(&hash, &own.public_key, "elsewhere", "colleague")
                .unwrap()
        };
        let before_send = queue(&db);
        assert_eq!(before_send.items.len(), 1);
        db.claim_for_sending(&fourth).unwrap();
        assert!(queue(&db).items.is_empty());
        assert!(db.record_review(&before_send, 0, || true).is_err());

        assert_eq!(
            db.unconfirmed_dm_times(&hash, &own.public_key, "elsewhere")
                .unwrap()
                .len(),
            1
        );
        assert!(
            db.unconfirmed_dm_times("different", &own.public_key, "elsewhere")
                .unwrap()
                .is_empty()
        );
        let fifth = enqueue(&mut db, "fifth");
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&fifth], "ready");
        assert_eq!(fs::read_to_string(root.join("calls")).unwrap(), "1\n1\n1\n");
        // A completed but unconfirmed owner send has a distinct review.
        db.finish_unknown_calls(&hash, std::slice::from_ref(&fourth), ReviewKind::Send)
            .unwrap();
        let shown = queue(&db);
        assert_eq!(shown.waiting(), 1);
        assert_eq!(shown.items.len(), 2);
        assert!(
            db.review_queue("other", &own.public_key, "elsewhere", "colleague")
                .unwrap()
                .items
                .is_empty()
        );
        assert!(
            db.review_queue(&hash, "other", "elsewhere", "colleague")
                .unwrap()
                .items
                .is_empty()
        );
        assert!(
            db.review_queue(&hash, &own.public_key, "changed", "colleague")
                .unwrap()
                .items
                .is_empty()
        );
        let send = shown
            .items
            .iter()
            .position(|r| r.kind == ReviewKind::Send)
            .unwrap();
        let notice = 1 - send;
        assert!(db.record_review(&shown, notice, || false).is_err());
        db.record_review(&shown, send, || true).unwrap();
        assert!(db.record_review(&shown, notice, || true).is_err());
        assert!(db.claim_for_sending(&fourth).is_err());
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&fifth], "ready");

        // Concurrent changes, even replacing a waiting item with another one,
        // invalidate consent without changing the original unresolved claim.
        let old = queue(&db);
        let mut other = OutboxStore::open(&policy.outbox_db_path()).unwrap();
        let sixth = enqueue(&mut other, "sixth");
        assert!(db.record_review(&old, notice, || true).is_err());
        other.mark_rejected(&fifth, None).unwrap();
        assert_eq!(queue(&db).waiting(), old.waiting());
        assert!(db.record_review(&old, notice, || true).is_err());
        let seventh = enqueue(&mut other, "seventh");
        let fresh = queue(&db);
        db.record_review(&fresh, notice, || true).unwrap();
        assert!(other.record_review(&fresh, notice, || true).is_err());
        let reviewed = queue(&other);
        assert!(reviewed.items.iter().all(|r| r.reviewed));
        assert!(other.record_review(&reviewed, notice, || true).is_err());
        assert_eq!(fs::read_to_string(root.join("calls")).unwrap(), "1\n1\n1\n");
        // Two newer arrivals share one failed reminder. Both must be
        // individually reviewed before a later reminder becomes eligible.
        delivery.drain(&policy_path).await.unwrap();
        let eighth = enqueue(&mut db, "eighth");
        fs::remove_file(root.join("crash")).unwrap();
        for id in [&sixth, &seventh] {
            let shown = queue(&db);
            let index = shown.items.iter().position(|r| r.id == *id).unwrap();
            assert_eq!(db.pending_notice_states().unwrap()[id], "uncertain");
            db.record_review(&shown, index, || true).unwrap();
            delivery.drain(&policy_path).await.unwrap();
            assert_eq!(db.pending_notice_states().unwrap()[id], "uncertain");
            if id == &sixth {
                assert_eq!(db.pending_notice_states().unwrap()[&eighth], "ready");
            }
        }
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&eighth], "answered");
        assert_eq!(
            fs::read_to_string(root.join("calls")).unwrap(),
            "1\n".repeat(5)
        );
        assert_eq!(db.get(&fourth).unwrap().unwrap().status.as_str(), "sending");
        assert_eq!(
            db.get(&sixth).unwrap().unwrap().status.as_str(),
            "pending_approval"
        );
        // A crash between reserving and observing process exit has no proof.
        let ninth = enqueue(&mut db, "ninth");
        db.claim_notices(&hash, std::slice::from_ref(&ninth))
            .unwrap();
        assert!(!queue(&db).items.iter().any(|r| r.id == ninth));
        let tenth = enqueue(&mut db, "tenth");
        delivery.drain(&policy_path).await.unwrap();
        assert_eq!(db.pending_notice_states().unwrap()[&tenth], "ready");
    }
}
