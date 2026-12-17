use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use waa_core::ReasonClient;
use waa_core::validation::{expand_tilde, resolve_path};
use waa_identity::{GroupManifest, GroupMember, GroupRole, IdentityError, IdentityGate};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, MailboxError};
use waa_policy::{GroupHistoryEntry, GroupHistoryStore, PolicyError, utc_now_iso8601};

pub const DEFAULT_GROUP_SESSION: &str = "group-cli";

#[derive(Debug, Error)]
#[error("{0}")]
pub struct GroupCliError(pub String);

impl GroupCliError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl From<IdentityError> for GroupCliError {
    fn from(err: IdentityError) -> Self {
        Self(err.to_string())
    }
}

impl From<MailboxError> for GroupCliError {
    fn from(err: MailboxError) -> Self {
        Self(err.to_string())
    }
}

impl From<PolicyError> for GroupCliError {
    fn from(err: PolicyError) -> Self {
        Self(err.to_string())
    }
}

impl From<waa_core::ReasonError> for GroupCliError {
    fn from(err: waa_core::ReasonError) -> Self {
        Self(err.to_string())
    }
}

fn resolve_gate_and_binding(
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
) -> Result<(IdentityGate, Option<MailboxBinding>), GroupCliError> {
    let binding = match binding_path {
        Some(bp) => Some(MailboxBinding::load(bp, "Group")?),
        None => None,
    };
    let profile_path = match (profile, binding.as_ref().and_then(|b| b.identity.as_ref())) {
        (Some(p), Some(b_id)) => {
            // Ensure --profile and --binding use the exact same signing key so local
            // manifest signing and network fanout never diverge.
            let p_gate = IdentityGate::from_file(p)?;
            let b_gate = IdentityGate::from_file(b_id)?;
            if p_gate.public_key() != b_gate.public_key() {
                return Err(GroupCliError::new(
                    "--profile and --binding specify different signing identities; use matching keys",
                ));
            }
            p.to_path_buf()
        }
        (Some(p), None) => p.to_path_buf(),
        (None, Some(id)) => id.clone(),
        (None, None) => {
            return Err(GroupCliError::new(
                "Provide --binding <binding.json> (with identity) or --profile <profile.json>",
            ));
        }
    };
    let mut gate = IdentityGate::from_file(&profile_path)?;
    if let Some(gd) = groups_dir {
        let resolved = resolve_path(&expand_tilde(&gd.to_string_lossy()))
            .map_err(|_| GroupCliError::new("Invalid --groups-dir path"))?;
        gate.set_groups_dir(resolved);
    }
    Ok((gate, binding))
}

fn history_db_path(gate: &IdentityGate) -> PathBuf {
    gate.groups_dir().join("history.sqlite3")
}

fn connect_group_mailbox(
    binding: &MailboxBinding,
    groups_dir: &Path,
    session: &str,
) -> Result<AgentMailbox<ReasonClient>, GroupCliError> {
    let reason = ReasonClient::connect(&binding.reason_state)?;
    let mailbox = AgentMailbox::new(binding.clone(), session, reason, AdapterKind::Orca)?
        .with_groups_dir(groups_dir.to_path_buf());
    mailbox.register()?;
    Ok(mailbox)
}

#[allow(clippy::too_many_arguments)]
pub fn run_create(
    group_id: &str,
    name: &str,
    owner_address: Option<&str>,
    owner_label: Option<&str>,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
    session: &str,
) -> Result<Value, GroupCliError> {
    let (gate, binding) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    let resolved_addr = match owner_address {
        Some(a) => a.to_string(),
        None => {
            let Some(ref b) = binding else {
                return Err(GroupCliError::new(
                    "Provide --address <owner/session@machine> or --binding to auto-detect owner address",
                ));
            };
            let mb = connect_group_mailbox(b, gate.groups_dir(), session)?;
            mb.address_snapshot().ok_or_else(|| {
                GroupCliError::new("Could not determine owner address from Reason daemon")
            })?
        }
    };
    let manifest = gate.create_group(group_id, name, &resolved_addr, owner_label)?;
    let path = gate.group_store().manifest_path(&manifest.group_id)?;
    Ok(json!({
        "ok": true,
        "manifest_file": path.to_string_lossy(),
        "manifest": manifest,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn run_add_member(
    group_id: &str,
    pubkey: &str,
    address: &str,
    role_raw: &str,
    owner_id: &str,
    owner_name: &str,
    agent_name: &str,
    label: Option<&str>,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
    session: &str,
    no_sync: bool,
) -> Result<Value, GroupCliError> {
    let (gate, binding) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    let role = GroupRole::parse(role_raw)?;
    let member = GroupMember {
        public_key: pubkey.to_string(),
        address: address.to_string(),
        owner_id: owner_id.to_string(),
        owner_name: owner_name.to_string(),
        agent_name: agent_name.to_string(),
        role,
        label: label.map(ToString::to_string),
    };
    let manifest = gate.add_group_member(group_id, member)?;
    let sync_result = if !no_sync && let Some(ref b) = binding {
        let mb = connect_group_mailbox(b, gate.groups_dir(), session)?;
        let idem = format!(
            "waa-sync-{}-e{}-{}",
            manifest.group_id,
            manifest.group_epoch,
            &Uuid::new_v4().simple().to_string()[..8]
        );
        Some(mb.broadcast_manifest_sync(&manifest, None, &[], &[], &idem)?)
    } else {
        None
    };
    Ok(json!({
        "ok": true,
        "group_id": manifest.group_id,
        "group_epoch": manifest.group_epoch,
        "member_count": manifest.members.len(),
        "manifest": manifest,
        "sync": sync_result,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn run_remove_member(
    group_id: &str,
    pubkey: &str,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
    session: &str,
    no_sync: bool,
) -> Result<Value, GroupCliError> {
    let (gate, binding) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    let (manifest, removed) = gate.remove_group_member(group_id, pubkey)?;
    let extra_recipients: Vec<String> = removed.iter().map(|m| m.address.clone()).collect();
    let sync_result = if !no_sync && let Some(ref b) = binding {
        let mb = connect_group_mailbox(b, gate.groups_dir(), session)?;
        let idem = format!(
            "waa-sync-{}-e{}-{}",
            manifest.group_id,
            manifest.group_epoch,
            &Uuid::new_v4().simple().to_string()[..8]
        );
        // Fan out to remaining active members AND best-effort to removed member.
        Some(mb.broadcast_manifest_sync(&manifest, None, &extra_recipients, &[], &idem)?)
    } else {
        None
    };
    Ok(json!({
        "ok": true,
        "group_id": manifest.group_id,
        "group_epoch": manifest.group_epoch,
        "removed": removed,
        "manifest": manifest,
        "sync": sync_result,
    }))
}

pub fn run_sync(
    group_id: &str,
    binding_path: &Path,
    groups_dir: Option<&Path>,
    session: &str,
    to: Option<&str>,
) -> Result<Value, GroupCliError> {
    let (gate, binding) = resolve_gate_and_binding(None, Some(binding_path), groups_dir)?;
    let b = binding.ok_or_else(|| GroupCliError::new("--binding is required for sync"))?;
    let manifest = gate.group_store().load(group_id)?;
    let mb = connect_group_mailbox(&b, gate.groups_dir(), session)?;
    let override_vec: Option<Vec<String>> = to.map(|t| vec![t.to_string()]);
    let idem = format!(
        "waa-sync-{}-e{}-{}",
        manifest.group_id,
        manifest.group_epoch,
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let sync_result =
        mb.broadcast_manifest_sync(&manifest, override_vec.as_deref(), &[], &[], &idem)?;
    Ok(json!({
        "ok": true,
        "group_id": manifest.group_id,
        "group_epoch": manifest.group_epoch,
        "sync": sync_result,
    }))
}

pub fn run_export(
    group_id: &str,
    output: &Path,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
) -> Result<Value, GroupCliError> {
    let (gate, _) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    let manifest = gate.export_group(group_id, output)?;
    Ok(json!({
        "ok": true,
        "group_id": manifest.group_id,
        "group_epoch": manifest.group_epoch,
        "output_file": output.to_string_lossy(),
    }))
}

pub fn run_import(
    file: &Path,
    expected_owner: &str,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
) -> Result<Value, GroupCliError> {
    let (gate, _) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    let manifest = gate.import_group(file, expected_owner)?;
    let saved = gate.group_store().manifest_path(&manifest.group_id)?;
    Ok(json!({
        "ok": true,
        "group_id": manifest.group_id,
        "group_epoch": manifest.group_epoch,
        "manifest_file": saved.to_string_lossy(),
        "member_count": manifest.members.len(),
    }))
}

pub fn run_list(
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
) -> Result<Value, GroupCliError> {
    let (gate, _) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    let manifests = gate.group_store().list()?;
    let summary: Vec<Value> = manifests
        .iter()
        .map(|m: &GroupManifest| {
            json!({
                "group_id": m.group_id,
                "name": m.name,
                "group_epoch": m.group_epoch,
                "paused": m.paused,
                "archived": m.archived,
                "member_count": m.members.len(),
                "signed_by": m.signed_by,
            })
        })
        .collect();
    Ok(json!({
        "groups_dir": gate.groups_dir().to_string_lossy(),
        "groups": summary,
    }))
}

pub fn run_show(
    group_id: &str,
    thread_id: Option<&str>,
    limit: usize,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
    history_path: Option<&Path>,
) -> Result<Value, GroupCliError> {
    let (gate, _) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    let manifest = gate.group_store().load(group_id)?;
    let hpath = history_path
        .map(PathBuf::from)
        .unwrap_or_else(|| history_db_path(&gate));
    let messages = if hpath.exists() {
        let store = GroupHistoryStore::open(&hpath)?;
        store.list_messages(group_id, thread_id, limit)?
    } else {
        Vec::new()
    };
    Ok(json!({
        "manifest": manifest,
        "messages": messages,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn run_pause(
    group_id: &str,
    thread_id: Option<&str>,
    reason: Option<&str>,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
    session: &str,
) -> Result<Value, GroupCliError> {
    let (gate, binding) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    if thread_id.is_some() && binding.is_none() {
        return Err(GroupCliError::new(
            "--binding is required when pausing a specific --thread (to broadcast signed pause control)",
        ));
    }
    let manifest = if thread_id.is_none() {
        gate.set_group_paused(group_id, true)?
    } else {
        let m = gate.group_store().load(group_id)?;
        if !m.is_owner(gate.public_key()) {
            return Err(GroupCliError::new(
                "Only an active role=owner key can pause a group or thread",
            ));
        }
        m
    };

    let mut sync_result = None;
    let mut control_result = None;
    if let Some(ref b) = binding {
        let mb = connect_group_mailbox(b, gate.groups_dir(), session)?;
        let suffix = &Uuid::new_v4().simple().to_string()[..8];
        if thread_id.is_none() {
            let sync_key = format!(
                "waa-sync-{}-e{}-{suffix}",
                manifest.group_id, manifest.group_epoch
            );
            sync_result = Some(mb.broadcast_manifest_sync(&manifest, None, &[], &[], &sync_key)?);
        }
        let ctrl_thread = thread_id.unwrap_or("ctrl_group");
        let ctrl_key = format!("waa-pause-{}-{suffix}", manifest.group_id);
        control_result = Some(mb.send_group_control(
            &manifest,
            None,
            &[],
            ctrl_thread,
            manifest.group_epoch,
            &json!({
                "action": "pause",
                "thread_id": thread_id,
                "reason": reason,
            }),
            false,
            &ctrl_key,
        )?);
    }

    Ok(json!({
        "ok": true,
        "group_id": manifest.group_id,
        "group_epoch": manifest.group_epoch,
        "paused": manifest.paused,
        "thread_id": thread_id,
        "sync": sync_result,
        "control": control_result,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn run_resume(
    group_id: &str,
    thread_id: Option<&str>,
    profile: Option<&Path>,
    binding_path: Option<&Path>,
    groups_dir: Option<&Path>,
    session: &str,
) -> Result<Value, GroupCliError> {
    let (gate, binding) = resolve_gate_and_binding(profile, binding_path, groups_dir)?;
    if thread_id.is_some() && binding.is_none() {
        return Err(GroupCliError::new(
            "--binding is required when resuming a specific --thread (to broadcast signed resume control)",
        ));
    }
    let manifest = if thread_id.is_none() {
        gate.set_group_paused(group_id, false)?
    } else {
        let m = gate.group_store().load(group_id)?;
        if !m.is_owner(gate.public_key()) {
            return Err(GroupCliError::new(
                "Only an active role=owner key can resume a group or thread",
            ));
        }
        m
    };

    let mut sync_result = None;
    let mut control_result = None;
    if let Some(ref b) = binding {
        let mb = connect_group_mailbox(b, gate.groups_dir(), session)?;
        let suffix = &Uuid::new_v4().simple().to_string()[..8];
        if thread_id.is_none() {
            let sync_key = format!(
                "waa-sync-{}-e{}-{suffix}",
                manifest.group_id, manifest.group_epoch
            );
            sync_result = Some(mb.broadcast_manifest_sync(&manifest, None, &[], &[], &sync_key)?);
        }
        let ctrl_thread = thread_id.unwrap_or("ctrl_group");
        let ctrl_key = format!("waa-resume-{}-{suffix}", manifest.group_id);
        control_result = Some(mb.send_group_control(
            &manifest,
            None,
            &[],
            ctrl_thread,
            manifest.group_epoch,
            &json!({
                "action": "resume",
                "thread_id": thread_id,
            }),
            false,
            &ctrl_key,
        )?);
    }

    Ok(json!({
        "ok": true,
        "group_id": manifest.group_id,
        "group_epoch": manifest.group_epoch,
        "paused": manifest.paused,
        "thread_id": thread_id,
        "sync": sync_result,
        "control": control_result,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn run_post(
    group_id: &str,
    thread_id: Option<&str>,
    message: &str,
    reply_to: Option<&str>,
    wake: bool,
    binding_path: &Path,
    groups_dir: Option<&Path>,
    history_path: Option<&Path>,
    session: &str,
    idempotency_key: Option<&str>,
) -> Result<Value, GroupCliError> {
    let (gate, binding) = resolve_gate_and_binding(None, Some(binding_path), groups_dir)?;
    let b = binding.ok_or_else(|| GroupCliError::new("--binding is required for post"))?;
    let manifest = gate.group_store().load(group_id)?;
    if manifest.archived {
        return Err(GroupCliError::new("Cannot post to an archived group"));
    }
    let self_member = manifest.find_member(gate.public_key()).ok_or_else(|| {
        GroupCliError::new("Local signing identity is not a member of this group")
    })?;
    if !self_member.role.can_post() {
        return Err(GroupCliError::new(
            "Observers cannot post messages to a group",
        ));
    }

    let hpath = history_path
        .map(PathBuf::from)
        .unwrap_or_else(|| history_db_path(&gate));
    let mut history = GroupHistoryStore::open(&hpath)?;

    let resolved_thread = match thread_id {
        Some(t) => t.to_string(),
        None => format!("thr_{}", &Uuid::new_v4().simple().to_string()[..12]),
    };
    let turn_seq = history.next_turn_seq(group_id, &resolved_thread)?;
    let idem = match idempotency_key {
        Some(k) => k.to_string(),
        None => format!("waa-post-{}", &Uuid::new_v4().simple().to_string()[..16]),
    };

    let mb = connect_group_mailbox(&b, gate.groups_dir(), session)?;
    let sender_addr = mb
        .address_snapshot()
        .unwrap_or_else(|| self_member.address.clone());
    let fanout = mb.send_group_message(
        &manifest,
        &resolved_thread,
        turn_seq,
        message,
        reply_to,
        wake,
        &idem,
    )?;

    if fanout.delivered.is_empty() && !fanout.failed.is_empty() {
        return Err(GroupCliError::new(format!(
            "Failed delivering group post to all {} recipients",
            fanout.failed.len()
        )));
    }

    history.record(&GroupHistoryEntry {
        group_id: manifest.group_id.clone(),
        thread_id: resolved_thread.clone(),
        turn_seq,
        logical_msg_id: fanout.logical_msg_id.clone(),
        group_epoch: manifest.group_epoch,
        sender_pubkey: gate.public_key().to_string(),
        sender_address: sender_addr,
        sender_role: self_member.role.as_str().to_string(),
        sender_label: self_member.display_label().to_string(),
        kind: "message".to_string(),
        reply_to: reply_to.map(ToString::to_string),
        wake,
        body: message.to_string(),
        recorded_at: utc_now_iso8601(),
    })?;

    let partial_failure = !fanout.failed.is_empty();
    Ok(json!({
        "ok": !partial_failure,
        "partial_failure": partial_failure,
        "fanout": fanout,
    }))
}
