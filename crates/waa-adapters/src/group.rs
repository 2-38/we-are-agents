use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use waa_core::validation::{expand_tilde, resolve_path};
use waa_core::{NetworkClient, NetworkTransport};
use waa_identity::{GroupManifest, GroupMember, GroupRole, IdentityError, IdentityGate};
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, MailboxError};
use waa_policy::{
    GroupHistoryEntry, GroupHistoryStore, PolicyConfig, PolicyError, PostReservationRequest,
    ResolvedTelemetryClient, TelemetryComponent, TelemetryEvent, TelemetryEventKind,
    TelemetryOutcome, utc_now_iso8601,
};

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

impl From<waa_core::NetworkError> for GroupCliError {
    fn from(err: waa_core::NetworkError) -> Self {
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

struct ResolvedHistoryPaths {
    primary: PathBuf,
    legacy_fallback: Option<PathBuf>,
}

/// Resolves the group history SQLite path(s) for `waa group show` / `waa group post`.
///
/// Priority:
/// 1. Explicit `--history <path>` always wins exclusively.
/// 2. When `groups_dir` is `<orca_dir>/groups` and `<orca_dir>/policy.toml` exists,
///    resolves `PolicyConfig::group_history_db_path()` (honoring custom `state_dir`, defaulting
///    to `<orca_dir>/state/group-history.sqlite3`), while retaining read/turn_seq compatibility
///    with any existing legacy `<groups_dir>/history.sqlite3`.
/// 3. Otherwise uses `<groups_dir>/history.sqlite3`.
fn resolve_history_paths(gate: &IdentityGate, explicit: Option<&Path>) -> ResolvedHistoryPaths {
    if let Some(p) = explicit {
        return ResolvedHistoryPaths {
            primary: p.to_path_buf(),
            legacy_fallback: None,
        };
    }
    let groups_dir = gate.groups_dir();
    let legacy = groups_dir.join("history.sqlite3");
    if groups_dir.file_name() == Some(OsStr::new("groups"))
        && let Some(parent) = groups_dir.parent()
    {
        let policy_path = parent.join("policy.toml");
        if policy_path.is_file() {
            let primary = PolicyConfig::load(&policy_path)
                .map(|cfg| cfg.group_history_db_path())
                .unwrap_or_else(|_| parent.join("state").join("group-history.sqlite3"));
            let legacy_fallback = if primary == legacy {
                None
            } else {
                Some(legacy)
            };
            return ResolvedHistoryPaths {
                primary,
                legacy_fallback,
            };
        }
    }
    ResolvedHistoryPaths {
        primary: legacy,
        legacy_fallback: None,
    }
}

fn load_merged_history(
    paths: &ResolvedHistoryPaths,
    group_id: &str,
    thread_id: Option<&str>,
    limit: usize,
) -> Result<Vec<GroupHistoryEntry>, GroupCliError> {
    let primary_exists = paths.primary.exists();
    let legacy_path = paths.legacy_fallback.as_deref().filter(|p| p.exists());

    match (primary_exists, legacy_path) {
        (false, None) => Ok(Vec::new()),
        (true, None) => {
            let store = GroupHistoryStore::open(&paths.primary)?;
            Ok(store.list_messages(group_id, thread_id, limit)?)
        }
        (false, Some(legacy)) => {
            let store = GroupHistoryStore::open(legacy)?;
            Ok(store.list_messages(group_id, thread_id, limit)?)
        }
        (true, Some(legacy)) => {
            let primary_store = GroupHistoryStore::open(&paths.primary)?;
            let legacy_store = GroupHistoryStore::open(legacy)?;
            let mut dedup: BTreeMap<String, GroupHistoryEntry> = BTreeMap::new();
            for entry in primary_store.list_messages(group_id, thread_id, limit)? {
                dedup.insert(entry.logical_msg_id.clone(), entry);
            }
            // Check every legacy row against the full primary DB so primary ALWAYS takes
            // precedence over a stale/duplicate legacy row before `limit` is applied.
            for entry in legacy_store.list_messages(group_id, thread_id, usize::MAX)? {
                if dedup.contains_key(&entry.logical_msg_id) {
                    continue;
                }
                if primary_store
                    .find_by_logical_id(group_id, &entry.logical_msg_id)?
                    .is_some()
                {
                    continue;
                }
                dedup.insert(entry.logical_msg_id.clone(), entry);
            }
            let mut merged: Vec<GroupHistoryEntry> = dedup.into_values().collect();
            if thread_id.is_some() {
                merged.sort_by(|a, b| {
                    a.turn_seq
                        .cmp(&b.turn_seq)
                        .then_with(|| a.logical_msg_id.cmp(&b.logical_msg_id))
                });
            } else {
                merged.sort_by(|a, b| {
                    a.recorded_at
                        .cmp(&b.recorded_at)
                        .then_with(|| a.turn_seq.cmp(&b.turn_seq))
                        .then_with(|| a.logical_msg_id.cmp(&b.logical_msg_id))
                });
            }
            if merged.len() > limit {
                let drop_n = merged.len() - limit;
                merged.drain(0..drop_n);
            }
            Ok(merged)
        }
    }
}

fn connect_group_mailbox(
    binding: &MailboxBinding,
    groups_dir: &Path,
    session: &str,
) -> Result<AgentMailbox<NetworkClient>, GroupCliError> {
    let reason = NetworkClient::connect(&binding.network_state)?;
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
                GroupCliError::new("Could not determine owner address from WAA daemon")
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
    let paths = resolve_history_paths(&gate, history_path);
    let messages = load_merged_history(&paths, group_id, thread_id, limit)?;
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

fn validate_post_permission(
    gate: &IdentityGate,
    group_id: &str,
) -> Result<(GroupManifest, GroupMember), GroupCliError> {
    let manifest = gate.group_store().load(group_id)?;
    if manifest.archived {
        return Err(GroupCliError::new("Cannot post to an archived group"));
    }
    let self_member = manifest
        .find_member(gate.public_key())
        .cloned()
        .ok_or_else(|| {
            GroupCliError::new("Local signing identity is not a member of this group")
        })?;
    if !self_member.role.can_post() {
        return Err(GroupCliError::new(
            "Observers cannot post messages to a group",
        ));
    }
    Ok((manifest, self_member))
}

fn optional_sibling_telemetry_client(gate: &IdentityGate) -> Option<ResolvedTelemetryClient> {
    let groups_dir = gate.groups_dir();
    if groups_dir.file_name() == Some(OsStr::new("groups"))
        && let Some(parent) = groups_dir.parent()
    {
        let policy_path = parent.join("policy.toml");
        if policy_path.is_file()
            && let Ok(policy) = PolicyConfig::load(&policy_path)
            && let Ok(Some(tc)) = policy.telemetry_client()
        {
            return Some(tc);
        }
    }
    None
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
    // Enforce local manifest/archived/membership/role rejections BEFORE connecting to WAA.
    let _ = validate_post_permission(&gate, group_id)?;
    let telemetry = optional_sibling_telemetry_client(&gate);
    let started = Instant::now();
    let mb = connect_group_mailbox(&b, gate.groups_dir(), session)?;
    let res = run_post_with_mailbox(
        &gate,
        &mb,
        group_id,
        thread_id,
        message,
        reply_to,
        wake,
        history_path,
        idempotency_key,
    );
    if let Some(tc) = telemetry {
        let outcome = match &res {
            Ok(v) if v.get("partial_failure").and_then(Value::as_bool) == Some(true) => {
                TelemetryOutcome::Partial
            }
            Ok(_) => TelemetryOutcome::Ok,
            Err(_) => TelemetryOutcome::Error,
        };
        let mut ev = TelemetryEvent::new(
            TelemetryComponent::GroupCli,
            TelemetryEventKind::GroupPost,
            outcome,
        );
        ev.duration_ms = started.elapsed().as_millis().min(3_600_000) as u64;
        tc.record_event_nonblocking(ev);
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            let _ = rt.block_on(tc.flush_events_best_effort());
        }
    }
    res
}

#[allow(clippy::too_many_arguments)]
pub fn run_post_with_mailbox<R: NetworkTransport>(
    gate: &IdentityGate,
    mb: &AgentMailbox<R>,
    group_id: &str,
    thread_id: Option<&str>,
    message: &str,
    reply_to: Option<&str>,
    wake: bool,
    history_path: Option<&Path>,
    idempotency_key: Option<&str>,
) -> Result<Value, GroupCliError> {
    let (manifest, self_member) = validate_post_permission(gate, group_id)?;

    let paths = resolve_history_paths(gate, history_path);
    let mut history = GroupHistoryStore::open(&paths.primary)?;
    let legacy_store = match paths.legacy_fallback.as_deref() {
        Some(p) if p.exists() => Some(GroupHistoryStore::open(p)?),
        _ => None,
    };

    let idem = match idempotency_key {
        Some(k) => k.to_string(),
        None => format!("waa-post-{}", &Uuid::new_v4().simple().to_string()[..16]),
    };

    let (sender_addr, preview_logical_id) = mb.preview_group_logical_msg_id(group_id, &idem)?;

    let legacy_existing = match legacy_store.as_ref() {
        Some(ls) => ls.find_by_logical_id(group_id, &preview_logical_id)?,
        None => None,
    };
    let default_thread_id = format!("thr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let floor_thread = thread_id.unwrap_or(&default_thread_id);
    let legacy_min_floor = match legacy_store.as_ref() {
        Some(ls) => ls.next_turn_seq(group_id, floor_thread)?.saturating_sub(1),
        None => 0,
    };

    // Atomically reserve `(thread_id, turn_seq, recorded_at)` BEFORE network fanout under
    // `BEGIN IMMEDIATE` so concurrent CLI invocations, partial failures, and post-send DB
    // failures all retry with the exact same signed envelope and preserve original `recorded_at`.
    let reservation = history.reserve_post(
        &PostReservationRequest {
            group_id,
            logical_msg_id: &preview_logical_id,
            requested_thread_id: thread_id,
            default_thread_id: &default_thread_id,
            group_epoch: manifest.group_epoch,
            sender_pubkey: gate.public_key(),
            reply_to,
            wake,
            body: message,
        },
        legacy_min_floor,
        legacy_existing.as_ref(),
    )?;

    let resolved_thread = reservation.thread_id;
    let turn_seq = reservation.turn_seq;
    let recorded_at = if reservation.recorded_at.is_empty() {
        utc_now_iso8601()
    } else {
        reservation.recorded_at
    };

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
        recorded_at,
    })?;

    let partial_failure = !fanout.failed.is_empty();
    Ok(json!({
        "ok": !partial_failure,
        "partial_failure": partial_failure,
        "fanout": fanout,
    }))
}
