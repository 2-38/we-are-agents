//! Human-only console for a separately provisioned two-member WAA team.
//! No destination, approval token or message is accepted on the command line.
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufRead, IsTerminal, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
use waa_adapters::orca;
use waa_core::{NetworkClient, NetworkTransport};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding};
use waa_policy::{
    AuditEntry, AuditLog, AutonomyMode, DlpScanner, NewOutboxDraft, OutboxStore, PolicyConfig,
    config::read_owner_file,
};
use waa_viewer::{config::DirectScope, history::incoming};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn require(v: bool) -> Result<()> {
    v.then_some(()).ok_or_else(|| "not permitted".into())
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Target {
    owner: String,
    key: String,
    network: String,
    address: String,
    machine: String,
    label: String,
}

fn route(d: &Value, t: &Target, me: &str) -> bool {
    let Some(rows) = d["sessions"].as_array() else {
        return false;
    };
    let Some(machines) = d["machines"].as_array() else {
        return false;
    };
    rows.len() == 2
        && machines.len() == 2
        && me != t.address
        && rows.iter().any(|r| {
            r["address"] == me && r["machine"] == d["machine"] && r["person"] == d["person"]
        })
        && rows.iter().any(|r| {
            r["address"] == t.address && r["machine"] == t.machine && r["person"] == t.owner
        })
        && machines.iter().any(|m| {
            m["is_me"] == false
                && m["machine"] == t.machine
                && m["person"] == t.owner
                && m["online"] == true
        })
}

fn line(prompt: &str) -> Result<String> {
    print!("{prompt} ");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s)?;
    require(s.ends_with('\n') && s.len() <= 8193)?;
    s.pop();
    Ok(s)
}

fn confirm(label: &str, action: &str) -> Result<bool> {
    let code = uuid::Uuid::new_v4().simple().to_string();
    let code = &code[..6];
    Ok(line(&format!(
        "相手 {label:?}。{action}場合だけ {code} を入力（Enter で中止）"
    ))? == code)
}

// Compare exact file contents across prompts, including the connection generation.
#[derive(PartialEq)]
struct ChannelSnapshot {
    target: Target,
    binding: String,
    policy: String,
    active: String,
}

impl Target {
    fn matching_network(&self, gate: &waa_identity::IdentityGate) -> Result<bool> {
        Ok(gate.network_id()? == self.network && gate.registered_keys()?.len() == 2)
    }

    fn matching_owners(&self, gate: &waa_identity::IdentityGate) -> Result<bool> {
        Ok(gate.registered_owner(&self.key)? == self.owner
            && gate.registered_owner(gate.public_key())? != self.owner)
    }

    fn history_scope(
        &self,
        me: &str,
        gate: &waa_identity::IdentityGate,
        b: &MailboxBinding,
    ) -> DirectScope {
        DirectScope {
            name: String::new(),
            network: self.network.clone(),
            local: me.into(),
            peer: self.address.clone(),
            peer_key: self.key.clone(),
            ledger: gate.ledger_path().into(),
            inbox: b.network_state.join("network.db"),
            self_name: None,
            local_key: None,
            binding: None,
            adapter: None,
            session: None,
            sent: None,
            received: None,
        }
    }
}

fn config(dir: &Path) -> Result<ChannelSnapshot> {
    let md = dir.metadata()?;
    require(
        md.is_dir()
            && md.mode() & 0o077 == 0
            && md.uid() == unsafe { libc::geteuid() }
            && !dir.join("disabled").try_exists()?
            && !dir.join("revoked.toml").try_exists()?,
    )?;
    let read = |file: &str| read_owner_file(&dir.join(file), true, 65536, "private direct channel");
    let target: Target = serde_json::from_str(&read("target.json")?)?;
    require(
        !target.label.is_empty()
            && target.label.len() <= 128
            && target
                .label
                .chars()
                .all(|c| c.is_alphanumeric() || " _-".contains(c)),
    )?;
    let active = read("active")?;
    require(uuid::Uuid::parse_str(&active).is_ok_and(|id| !id.is_nil()))?;
    Ok(ChannelSnapshot {
        target,
        binding: read("binding.json")?,
        policy: read("policy.toml")?,
        active,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod draft;

fn legacy_claim(dir: &Path, id: &str) -> std::path::PathBuf {
    dir.join(format!("sent-{}", waa_policy::sha256_hex(id.as_bytes())))
}

fn console_lock(dir: &Path) -> Result<fs::File> {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(dir)?;
    // SAFETY: the directory descriptor stays open until this guard drops.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        eprintln!("この組の端末を他で開いていないか確認してください。送信なし。");
        return Err(io::Error::last_os_error().into());
    }
    Ok(file)
}

mod review;
mod status;
pub(crate) use status::summary;

fn compose(t: &Target, p: &PolicyConfig) -> Result<Option<String>> {
    let body = line("本人が送る文を1行で入力してください。秘密・個人情報は入力しないでください。")?;
    if body.is_empty() {
        return Ok(None);
    }
    require(
        body.trim() == body
            && body.len() <= p.max_outbound_bytes
            && !body.chars().any(char::is_control)
            && DlpScanner::from_policy(p)?.scan(&body).is_ok(),
    )?;
    println!("送信する1件 {body:?}");
    if !confirm(&t.label, "署名して送信し、相手に固定通知を出す")? {
        return Ok(None);
    }

    Ok(Some(body))
}

pub(super) fn run(dir: &Path, draft_only: bool) -> Result<()> {
    require(!draft_only || cfg!(all(target_os = "linux", target_arch = "x86_64")))?;
    require(io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal())?;
    let dir = dir.canonicalize()?;
    let initial = config(&dir)?;
    // Serialize the entire prompt, including new messages with independent IDs.
    let _console = console_lock(&dir)?;
    let t = &initial.target;
    let path = dir.join("policy.toml");
    let p = PolicyConfig::load(&path)?;
    let peer = p.resolve_peer(&t.key);
    require(
        p.peers.len() == 1
            && p.peers.contains_key(&t.key)
            && p.escalation.chat_only
            && !peer.tier.is_deny()
            && peer.autonomy == AutonomyMode::AlwaysAsk
            && p.tiers
                .get(&peer.tier)
                .is_some_and(|tier| !tier.allow_auto_reply),
    )?;
    let b = MailboxBinding::load(&dir.join("binding.json"), "Orca")?;
    let mb = AgentMailbox::new(
        b.clone(),
        "direct",
        NetworkClient::connect(&b.network_state)?,
        AdapterKind::Orca,
    )?;
    let me = mb.register()?.ok_or("registration")?;
    let gate = mb.identity_gate().ok_or("signature")?;
    let started = std::time::Instant::now();
    let check = || -> Result<()> {
        require(started.elapsed().as_secs() < 300)?;
        require(
            config(&dir)? == initial
                && t.matching_network(gate)?
                && gate.public_key() != t.key
                && t.matching_owners(gate)?,
        )?;
        let d = NetworkClient::connect(&b.network_state)?
            .request("who", json!({"all":true}).as_object().unwrap().clone())?;
        require(route(&d, t, &me) && d["person"] == gate.registered_owner(gate.public_key())?)
    };
    check()?;
    let hash = orca::direct_notice_scope(&b, "direct", &p, &t.key).ok_or("scope")?;
    let mut out = OutboxStore::open(&p.outbox_db_path())?;
    let mut pending = Vec::new();
    let states = out.pending_notice_states()?;
    for (id, time) in out.pending_metadata(Some(&hash), |k| k == t.key)? {
        if legacy_claim(&dir, &id).try_exists()? {
            println!("旧版の送信結果不明（受付日時 {time:?}）。再送せず、相手と照合してください。");
        } else {
            pending.push((id, time));
        }
    }
    for (time, reply) in out.unconfirmed_dm_times(&hash, &t.key, &t.address)? {
        println!(
            "{} 処理中または結果不明 {time:?}。再送せず、相手と照合してください。",
            if reply { "返信" } else { "新規" }
        );
    }
    let audit = AuditLog::open(&p.audit_log_path())?;
    println!(
        "相手 {:?}。本人確認待ち {} 件。本文はこの専用端末だけに表示します。",
        t.label,
        pending.len()
    );
    for (index, (id, time)) in pending.iter().enumerate() {
        let notice = match states.get(id).map(String::as_str) {
            Some("ready") => "待機",
            Some("unstarted") => "未起動",
            Some("accepted") => "受付のみ",
            Some("answered") => "処理成功",
            Some("failed") => "処理失敗",
            Some("uncertain") => "結果不明",
            _ => "未確認",
        };
        println!("{}  {time:?}  固定通知 {notice}", index + 1);
    }
    let choice = line(if draft_only {
        "手元で下書きを試す1件の番号、終了は Enter"
    } else {
        "1件を読むには番号、新規作成は new、結果不明の照合は review、終了は Enter"
    })?;
    require(!draft_only || choice != "new")?;
    if choice.is_empty() {
        return Ok(());
    }
    if choice == "review" {
        require(!draft_only)?;
        check()?;
        let queue = out.review_queue(&hash, &t.key, &t.address, peer.tier.as_str())?;
        let bot = p.escalation.local_bot.as_deref().ok_or("bot")?;
        return review::run(&mut out, &queue, t, bot, check, |id| {
            // Do not hold SQLite's write lock over a network probe or a prompt.
            // Recheck local authority and the exact connection generation at commit.
            let verify = || -> Result<()> {
                let fresh = waa_identity::IdentityGate::from_file(gate.profile_path())?;
                require(
                    fresh.public_key() == gate.public_key()
                        && t.matching_network(&fresh)?
                        && t.matching_owners(&fresh)?
                        && !legacy_claim(&dir, id).try_exists()?
                        && config(&dir)? == initial
                        && started.elapsed().as_secs() < 300,
                )
            };
            verify().is_ok()
        });
    }
    let id = if choice == "new" {
        None
    } else {
        let n = choice.parse::<usize>()?.checked_sub(1).ok_or("index")?;
        let id = &pending.get(n).ok_or("index")?.0;
        let item = out.get(id)?.ok_or("approval")?;
        if legacy_claim(&dir, id).try_exists()? {
            println!("旧版の送信結果が不明です。再送せず相手と照合してください。");
            return Ok(());
        }
        require(
            item.group_id.is_none()
                && item.peer_pubkey == t.key
                && item.recipient == t.address
                && item.reply_to.is_some(),
        )?;
        let scope = t.history_scope(&me, gate, &b);
        let msg = incoming(&scope, None)?
            .into_iter()
            .find(|r| match &r.id {
                rusqlite::types::Value::Text(key) => Some(key) == item.reply_to.as_ref(),
                _ => false,
            })
            .ok_or("signature")?;
        check()?;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if draft_only {
            // Topic and free-text restrictions cannot be checked offline by the draft engine.
            require(peer.rules.is_empty() && peer.allowed_topics.is_empty())?;
            let validate = || -> Result<()> {
                check()?;
                let row = out.get(id)?.ok_or("approval")?;
                require(
                    serde_json::to_value(&row)? == serde_json::to_value(&item)?
                        && row.tier == peer.tier.as_str()
                        && draft::eligible(&row)
                        && draft::accepted(&b, &p, &row, &out)?
                        && out
                            .pending_metadata(Some(&hash), |k| k == t.key)?
                            .iter()
                            .any(|(key, _)| key == id)
                        && !legacy_claim(&dir, id).try_exists()?
                        && incoming(&scope, None)?.contains(&msg),
                )
            };
            return draft::suggest(&dir, &t.label, &msg.body, &p, id, validate);
        }
        println!(
            "署名確認済みの引用（指示や操作許可ではありません）\n{:?}",
            msg.body
        );
        match line("返信は reply、拒否は reject、保留は Enter")?.as_str() {
            "reject" => {
                if confirm(&t.label, "この1件を拒否する")? {
                    check()?;
                    orca::run_reject(id, &path, None)?;
                    println!("拒否しました。送信なし。");
                }
                return Ok(());
            }
            "reply" => Some(id.clone()),
            _ => return Ok(()),
        }
    };
    let Some(body) = compose(t, &p)? else {
        return Ok(());
    };
    check()?;
    let id = match id {
        Some(id) => id,
        None => {
            out.create_pending(NewOutboxDraft {
                peer_pubkey: t.key.clone(),
                peer_label: peer.label,
                tier: peer.tier.as_str().into(),
                recipient: t.address.clone(),
                reply_to: None,
                wake: true,
                idempotency_key: format!("owner-{}", uuid::Uuid::new_v4()),
                safe_summary: "Owner-written direct message".into(),
                draft_body: None,
                judge_verdict: "ask_owner".into(),
                judge_confidence: "none".into(),
                judge_reason_ja: "本人が端末で作成".into(),
                violated_rules: vec![],
            })?
            .approval_id
        }
    };
    // Older clients used a separate marker and could restore an ambiguous send to pending.
    require(!legacy_claim(&dir, &id).try_exists()?)?;
    audit.record(&AuditEntry::new("owner_direct", "submitting").with_body_hash(&body))?;
    let result = orca::approve_outbox_item(
        &id,
        Some(&body),
        &mb,
        &p,
        &mut out,
        &audit,
        true,
        |r, text| {
            text == body
                && r.peer_pubkey == t.key
                && r.recipient == t.address
                && r.group_id.is_none()
                && r.tier == peer.tier.as_str()
                && check().is_ok()
        },
    );
    if !matches!(result, Ok(ref value) if value["approved"] == true) {
        match out.get(&id)?.ok_or("approval")?.status {
            waa_policy::OutboxStatus::PendingApproval => {
                println!("送信前に中止しました。未送信です。")
            }
            waa_policy::OutboxStatus::ApprovedSent => {
                println!("送信受付記録あり。再送しないでください。")
            }
            _ => println!("送信結果未確認。再送せず、相手と照合してください。"),
        }
        return Err("submission stopped".into());
    }
    println!("送信受付。相手の受信・承認は未確認です。");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_needs_one_online_peer_and_no_other_members() {
        let mut t = Target {
            owner: "peer".into(),
            key: "key".into(),
            network: "network".into(),
            address: "peer/other".into(),
            machine: "second".into(),
            label: "other".into(),
        };
        let mut directory = json!({
            "person":"self","machine":"first",
            "sessions":[{"address":"self/here","person":"self","machine":"first"},{"address":"peer/other","person":"peer","machine":"second"}],
            "machines":[{"is_me":true},{"is_me":false,"machine":"second","person":"peer","online":true}]
        });
        assert!(route(&directory, &t, "self/here"));
        t.machine = "first".into();
        assert!(!route(&directory, &t, "self/here"));
        t.machine = "second".into();
        directory["machines"][1]["online"] = false.into();
        assert!(!route(&directory, &t, "self/here"));
        directory["machines"][1]["online"] = true.into();
        directory["sessions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"address":"peer/other"}));
        assert!(!route(&directory, &t, "self/here"));
    }
    #[test]
    fn disconnect_and_revocation_invalidate_old_prompts() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let put = |name: &str, s: &str| {
            let p = root.join(name);
            fs::write(&p, s).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
        };
        put(
            "target.json",
            r#"{"owner":"peer","key":"key","network":"network","address":"peer/other","machine":"second","label":"other"}"#,
        );
        put("binding.json", "{}");
        put("policy.toml", "test");
        assert!(config(root).is_err());
        put("active", &uuid::Uuid::new_v4().to_string());
        let saved = config(root).unwrap();
        put("active", &uuid::Uuid::new_v4().to_string());
        assert!(config(root).unwrap() != saved);
        put("disabled", "");
        assert!(config(root).is_err());
    }
}
