use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use waa_core::bootstrap::atomic_write;
use waa_core::validation::is_valid_address;

use crate::canonical::{canonical_json_bytes, strict_json_loads};
use crate::error::IdentityError;
use crate::gate::{
    is_base64url_86, is_canonical_uuid, is_lower_hex_64, is_valid_label, is_valid_owner_id,
    mailbox_address,
};

pub const GROUP_PREFIX: &str = "waa-group-v1:";
pub const MAX_GROUP_PARTICIPANTS: usize = 32;
pub const GROUP_MANIFEST_VERSION: u32 = 1;

/// Validates a group ID: `^[a-z0-9][a-z0-9_-]{2,47}$` (3 to 48 characters).
pub fn is_valid_group_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (3..=48).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Validates that a member address is an explicit Reason mailbox address (no wildcards, no empty machine).
pub fn is_explicit_member_address(address: &str) -> bool {
    if !is_valid_address(address) {
        return false;
    }
    let base = address.rsplit_once('@').map(|(b, _)| b).unwrap_or(address);
    if base.is_empty()
        || base == "*"
        || base.starts_with("repo:")
        || base.ends_with("/*")
        || address.contains('*')
    {
        return false;
    }
    mailbox_address(address, None).is_ok()
}

/// Cryptographically bound role of a member inside a `GroupManifest`.
///
/// SECURITY INVARIANT: Role is ALWAYS determined by the receiver's local owner-signed
/// `GroupManifest` keyed by Ed25519 public key, never by sender claims in a message body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupRole {
    Owner,
    ProjectBot,
    PartnerBot,
    PartnerHuman,
    Observer,
}

impl GroupRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::ProjectBot => "project_bot",
            Self::PartnerBot => "partner_bot",
            Self::PartnerHuman => "partner_human",
            Self::Observer => "observer",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        match raw {
            "owner" => Ok(Self::Owner),
            "project_bot" => Ok(Self::ProjectBot),
            "partner_bot" => Ok(Self::PartnerBot),
            "partner_human" => Ok(Self::PartnerHuman),
            "observer" => Ok(Self::Observer),
            _ => Err(IdentityError::new(
                "Group role must be one of: owner, project_bot, partner_bot, partner_human, observer",
            )),
        }
    }

    pub fn is_owner(&self) -> bool {
        matches!(self, Self::Owner)
    }

    pub fn is_bot(&self) -> bool {
        matches!(self, Self::ProjectBot | Self::PartnerBot)
    }

    pub fn can_post(&self) -> bool {
        !matches!(self, Self::Observer)
    }

    pub fn can_control(&self) -> bool {
        matches!(self, Self::Owner)
    }
}

/// One member entry inside an owner-signed `GroupManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMember {
    pub public_key: String,
    pub address: String,
    pub owner_id: String,
    pub owner_name: String,
    pub agent_name: String,
    pub role: GroupRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl GroupMember {
    pub fn validate(&self) -> Result<(), IdentityError> {
        if !is_lower_hex_64(&self.public_key) {
            return Err(IdentityError::new("Invalid group member public_key"));
        }
        if !is_explicit_member_address(&self.address) {
            return Err(IdentityError::new(
                "Invalid group member address (wildcards are forbidden)",
            ));
        }
        if !is_valid_owner_id(&self.owner_id)
            || !is_valid_label(&self.owner_name)
            || !is_valid_label(&self.agent_name)
        {
            return Err(IdentityError::new("Invalid group member identity fields"));
        }
        if let Some(lbl) = &self.label
            && !is_valid_label(lbl)
        {
            return Err(IdentityError::new("Invalid group member label"));
        }
        Ok(())
    }

    pub fn display_label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.agent_name)
    }
}

/// Owner-signed, hash-chained group manifest stored at `groups/<group_id>.json` (mode `0600`)
/// and synchronized in-band via `waa-group-v1:` `kind = "control"` `manifest_sync` messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupManifest {
    pub version: u32,
    pub network_id: String,
    pub group_id: String,
    pub name: String,
    pub group_epoch: u64,
    pub prev_manifest_sha256: Option<String>,
    pub paused: bool,
    pub archived: bool,
    pub created_by: String,
    pub signed_by: String,
    pub members: Vec<GroupMember>,
    #[serde(default)]
    pub revoked_pubkeys: Vec<String>,
    pub manifest_signature: String,
}

impl GroupManifest {
    /// Returns the canonical JSON value of the manifest WITHOUT `manifest_signature`.
    pub fn unsigned_value(&self) -> Result<Value, IdentityError> {
        let mut val = serde_json::to_value(self)
            .map_err(|_| IdentityError::new("Cannot serialize group manifest"))?;
        if let Some(obj) = val.as_object_mut() {
            obj.remove("manifest_signature");
        }
        Ok(val)
    }

    /// Computes SHA-256 hex over the canonical unsigned manifest payload.
    pub fn canonical_sha256(&self) -> Result<String, IdentityError> {
        let unsigned = self.unsigned_value()?;
        let bytes = canonical_json_bytes(&unsigned)?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    /// Normalizes ordering (`members` sorted by `public_key`, `revoked_pubkeys` sorted & deduped).
    pub fn normalize(&mut self) {
        self.members.sort_by(|a, b| a.public_key.cmp(&b.public_key));
        self.revoked_pubkeys.sort();
        self.revoked_pubkeys.dedup();
    }

    /// Signs the manifest with an owner Ed25519 `SigningKey`.
    pub fn sign_with(&mut self, signing_key: &SigningKey) -> Result<(), IdentityError> {
        self.normalize();
        let signer_pub = hex::encode(signing_key.verifying_key().to_bytes());
        self.signed_by = signer_pub;
        let unsigned = self.unsigned_value()?;
        let bytes = canonical_json_bytes(&unsigned)?;
        let sig = signing_key.sign(&bytes);
        self.manifest_signature = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        self.verify_signature()
    }

    /// Validates all structural invariants AND cryptographically verifies `manifest_signature`
    /// using `signed_by`.
    pub fn verify_signature(&self) -> Result<(), IdentityError> {
        if self.version != GROUP_MANIFEST_VERSION {
            return Err(IdentityError::new("Unsupported group manifest version"));
        }
        if !is_canonical_uuid(&self.network_id) {
            return Err(IdentityError::new("Invalid group manifest network_id"));
        }
        if !is_valid_group_id(&self.group_id) {
            return Err(IdentityError::new("Invalid group_id"));
        }
        if !is_valid_label(&self.name) {
            return Err(IdentityError::new("Invalid group name"));
        }
        if self.group_epoch == 0 || self.group_epoch > i64::MAX as u64 {
            return Err(IdentityError::new(
                "group_epoch must be between 1 and i64::MAX",
            ));
        }
        if self.group_epoch == 1 {
            if self.prev_manifest_sha256.is_some() {
                return Err(IdentityError::new(
                    "group_epoch 1 must have prev_manifest_sha256 = null",
                ));
            }
        } else {
            let Some(prev) = self.prev_manifest_sha256.as_deref() else {
                return Err(IdentityError::new(
                    "group_epoch > 1 requires prev_manifest_sha256",
                ));
            };
            if !is_lower_hex_64(prev) {
                return Err(IdentityError::new("Invalid prev_manifest_sha256"));
            }
        }
        if !is_lower_hex_64(&self.created_by) || !is_lower_hex_64(&self.signed_by) {
            return Err(IdentityError::new("Invalid group owner public key"));
        }
        if !is_base64url_86(&self.manifest_signature) {
            return Err(IdentityError::new(
                "Invalid group manifest signature format",
            ));
        }
        if self.members.is_empty() || self.members.len() > MAX_GROUP_PARTICIPANTS {
            return Err(IdentityError::new(
                "Group manifest must have between 1 and 32 members",
            ));
        }

        let mut seen_keys = BTreeSet::new();
        let mut prev_key: Option<&str> = None;
        let mut owner_count = 0usize;
        let mut signer_is_active_owner = false;

        for member in &self.members {
            member.validate()?;
            if let Some(prev) = prev_key
                && prev >= member.public_key.as_str()
            {
                return Err(IdentityError::new(
                    "Group manifest members must be strictly sorted with unique public keys",
                ));
            }
            prev_key = Some(member.public_key.as_str());
            seen_keys.insert(member.public_key.as_str());
            if member.role.is_owner() {
                owner_count += 1;
                if member.public_key == self.signed_by {
                    signer_is_active_owner = true;
                }
            }
        }
        if owner_count == 0 {
            return Err(IdentityError::new(
                "Group manifest must retain at least one owner member",
            ));
        }
        if !signer_is_active_owner {
            return Err(IdentityError::new(
                "Group manifest must be signed by an active owner member",
            ));
        }

        let mut prev_revoked: Option<&str> = None;
        for rev in &self.revoked_pubkeys {
            if !is_lower_hex_64(rev) {
                return Err(IdentityError::new("Invalid revoked public key"));
            }
            if let Some(prev) = prev_revoked
                && prev >= rev.as_str()
            {
                return Err(IdentityError::new(
                    "revoked_pubkeys must be strictly sorted and unique",
                ));
            }
            if seen_keys.contains(rev.as_str()) {
                return Err(IdentityError::new(
                    "A public key cannot be both active and revoked in the same manifest",
                ));
            }
            prev_revoked = Some(rev.as_str());
        }

        // Verify Ed25519 signature over canonical unsigned JSON bytes.
        let unsigned = self.unsigned_value()?;
        let signed_bytes = canonical_json_bytes(&unsigned)?;
        let pub_bytes = hex::decode(&self.signed_by)
            .map_err(|_| IdentityError::new("Invalid group manifest signature"))?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| IdentityError::new("Invalid group manifest signature"))?;
        let verifying_key = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|_| IdentityError::new("Invalid group manifest signature"))?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&self.manifest_signature)
            .map_err(|_| IdentityError::new("Invalid group manifest signature"))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| IdentityError::new("Invalid group manifest signature"))?;
        let signature = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify(&signed_bytes, &signature)
            .map_err(|_| IdentityError::new("Invalid group manifest signature"))?;

        Ok(())
    }

    /// Parses and verifies a `GroupManifest` from strict JSON text (rejecting duplicate keys).
    pub fn from_strict_json(raw: &str) -> Result<Self, IdentityError> {
        let val = strict_json_loads(raw)?;
        Self::from_value(&val)
    }

    /// Parses and verifies a `GroupManifest` from a `serde_json::Value`.
    pub fn from_value(val: &Value) -> Result<Self, IdentityError> {
        let obj = val
            .as_object()
            .ok_or_else(|| IdentityError::new("Invalid group manifest JSON"))?;
        // Allow 12 (without revoked_pubkeys) or 13 keys; reject unknown fields.
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "version"
                    | "network_id"
                    | "group_id"
                    | "name"
                    | "group_epoch"
                    | "prev_manifest_sha256"
                    | "paused"
                    | "archived"
                    | "created_by"
                    | "signed_by"
                    | "members"
                    | "revoked_pubkeys"
                    | "manifest_signature"
            ) {
                return Err(IdentityError::new("Unknown field in group manifest"));
            }
        }
        let manifest: GroupManifest = serde_json::from_value(val.clone())
            .map_err(|_| IdentityError::new("Invalid group manifest JSON"))?;
        manifest.verify_signature()?;
        Ok(manifest)
    }

    pub fn active_participants(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.members.iter().map(|m| m.public_key.clone()).collect();
        keys.sort();
        keys
    }

    pub fn find_member(&self, pubkey: &str) -> Option<&GroupMember> {
        self.members.iter().find(|m| m.public_key == pubkey)
    }

    pub fn is_owner(&self, pubkey: &str) -> bool {
        self.find_member(pubkey).is_some_and(|m| m.role.is_owner())
    }

    pub fn is_revoked(&self, pubkey: &str) -> bool {
        self.revoked_pubkeys.iter().any(|k| k == pubkey)
    }

    pub fn to_canonical_pretty_json(&self) -> Result<Vec<u8>, IdentityError> {
        let val = serde_json::to_value(self)
            .map_err(|_| IdentityError::new("Cannot serialize group manifest"))?;
        let mut bytes = canonical_json_bytes(&val)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// Result of validating an incoming `GroupManifest` against a local trusted `GroupManifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestSyncOutcome {
    /// Accepted and advanced to a strictly newer epoch.
    Applied { old_epoch: u64, new_epoch: u64 },
    /// Identical epoch and canonical SHA-256 (idempotent no-op).
    AlreadyCurrent { epoch: u64 },
    /// Conflicting manifest at the same epoch OR broken hash-chain at immediate successor epoch!
    /// Caller MUST quarantine, pause group auto-actions, emit `Needs you`, and audit.
    Equivocation {
        epoch: u64,
        local_sha256: String,
        incoming_sha256: String,
    },
    /// Strictly older epoch than local manifest.
    EpochRollback {
        local_epoch: u64,
        incoming_epoch: u64,
    },
    /// Rejected due to invalid signature, non-owner signer, or scope mismatch.
    Rejected { reason: &'static str },
}

/// Validates a single manifest transition from `local` to `incoming` (no intermediate chain).
pub fn validate_manifest_update(
    local: &GroupManifest,
    incoming: &GroupManifest,
) -> ManifestSyncOutcome {
    validate_manifest_update_with_chain(local, incoming, &[])
}

/// Validates an incoming `GroupManifest` against `local`, optionally verifying an intermediate
/// signed hash-chain (e.g. across owner-key rotations while offline).
pub fn validate_manifest_update_with_chain(
    local: &GroupManifest,
    incoming: &GroupManifest,
    chain: &[GroupManifest],
) -> ManifestSyncOutcome {
    if incoming.group_id != local.group_id || incoming.network_id != local.network_id {
        return ManifestSyncOutcome::Rejected {
            reason: "manifest_scope_mismatch",
        };
    }

    if incoming.verify_signature().is_err() {
        return ManifestSyncOutcome::Rejected {
            reason: "invalid_manifest_signature",
        };
    }

    let Ok(local_sha) = local.canonical_sha256() else {
        return ManifestSyncOutcome::Rejected {
            reason: "invalid_local_manifest",
        };
    };
    let Ok(incoming_sha) = incoming.canonical_sha256() else {
        return ManifestSyncOutcome::Rejected {
            reason: "invalid_manifest_signature",
        };
    };

    if incoming.group_epoch < local.group_epoch {
        return ManifestSyncOutcome::EpochRollback {
            local_epoch: local.group_epoch,
            incoming_epoch: incoming.group_epoch,
        };
    }

    if incoming.group_epoch == local.group_epoch {
        if local_sha == incoming_sha {
            return ManifestSyncOutcome::AlreadyCurrent {
                epoch: local.group_epoch,
            };
        }
        // Only treat as equivocation if signed by a trusted owner (otherwise reject as non-owner).
        if !local.is_owner(&incoming.signed_by) {
            return ManifestSyncOutcome::Rejected {
                reason: "manifest_signer_not_owner",
            };
        }
        return ManifestSyncOutcome::Equivocation {
            epoch: incoming.group_epoch,
            local_sha256: local_sha,
            incoming_sha256: incoming_sha,
        };
    }

    // incoming.group_epoch > local.group_epoch.
    // Fast path: incoming is signed by a key that is ALREADY a trusted owner in `local`.
    if local.is_owner(&incoming.signed_by) {
        // For immediate successor (epoch + 1), enforce strict hash-chain continuity!
        if incoming.group_epoch == local.group_epoch + 1
            && incoming.prev_manifest_sha256.as_deref() != Some(local_sha.as_str())
        {
            return ManifestSyncOutcome::Equivocation {
                epoch: incoming.group_epoch,
                local_sha256: local_sha,
                incoming_sha256: incoming_sha,
            };
        }
        return ManifestSyncOutcome::Applied {
            old_epoch: local.group_epoch,
            new_epoch: incoming.group_epoch,
        };
    }

    // Slow path: owner key may have rotated across skipped epochs; verify an explicit signed chain.
    if !chain.is_empty() {
        let mut cursor = local.clone();
        for step in chain {
            if step.group_epoch <= cursor.group_epoch {
                continue;
            }
            if step.group_epoch >= incoming.group_epoch {
                break;
            }
            match validate_manifest_update(&cursor, step) {
                ManifestSyncOutcome::Applied { .. } => {
                    cursor = step.clone();
                }
                other => return other,
            }
        }
        if cursor.is_owner(&incoming.signed_by) {
            if let Ok(cursor_sha) = cursor.canonical_sha256()
                && incoming.group_epoch == cursor.group_epoch + 1
                && incoming.prev_manifest_sha256.as_deref() != Some(cursor_sha.as_str())
            {
                return ManifestSyncOutcome::Equivocation {
                    epoch: incoming.group_epoch,
                    local_sha256: cursor_sha,
                    incoming_sha256: incoming_sha,
                };
            }
            return ManifestSyncOutcome::Applied {
                old_epoch: local.group_epoch,
                new_epoch: incoming.group_epoch,
            };
        }
    }

    ManifestSyncOutcome::Rejected {
        reason: "manifest_signer_not_owner",
    }
}

/// Parses and validates a `waa-group-v1:` `kind = "control"` structured body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupControlAction {
    ManifestSync {
        manifest: Box<GroupManifest>,
        chain: Vec<GroupManifest>,
    },
    ManifestRequest {
        group_id: String,
        local_epoch: u64,
        observed_epoch: u64,
    },
    Pause {
        thread_id: Option<String>,
        reason: Option<String>,
    },
    Resume {
        thread_id: Option<String>,
    },
}

impl GroupControlAction {
    pub fn parse(body: &str) -> Result<Self, IdentityError> {
        let val = strict_json_loads(body)?;
        let obj = val
            .as_object()
            .ok_or_else(|| IdentityError::new("Control message body must be a JSON object"))?;
        let action = obj
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| IdentityError::new("Control message missing action"))?;
        match action {
            "manifest_sync" => {
                let manifest_val = obj
                    .get("manifest")
                    .ok_or_else(|| IdentityError::new("manifest_sync missing manifest"))?;
                let manifest = GroupManifest::from_value(manifest_val)?;
                let mut chain = Vec::new();
                if let Some(chain_val) = obj.get("chain") {
                    let arr = chain_val
                        .as_array()
                        .ok_or_else(|| IdentityError::new("manifest_sync chain must be array"))?;
                    if arr.len() > 16 {
                        return Err(IdentityError::new("manifest_sync chain exceeds max length"));
                    }
                    for item in arr {
                        chain.push(GroupManifest::from_value(item)?);
                    }
                }
                Ok(Self::ManifestSync {
                    manifest: Box::new(manifest),
                    chain,
                })
            }
            "manifest_request" => {
                let group_id = obj
                    .get("group_id")
                    .and_then(Value::as_str)
                    .filter(|s| is_valid_group_id(s))
                    .ok_or_else(|| IdentityError::new("manifest_request invalid group_id"))?
                    .to_string();
                let local_epoch = obj
                    .get("local_epoch")
                    .and_then(Value::as_u64)
                    .filter(|&e| e >= 1)
                    .ok_or_else(|| IdentityError::new("manifest_request invalid local_epoch"))?;
                let observed_epoch = obj
                    .get("observed_epoch")
                    .and_then(Value::as_u64)
                    .filter(|&e| e > local_epoch)
                    .ok_or_else(|| IdentityError::new("manifest_request invalid observed_epoch"))?;
                Ok(Self::ManifestRequest {
                    group_id,
                    local_epoch,
                    observed_epoch,
                })
            }
            "pause" => {
                let thread_id = match obj.get("thread_id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if waa_core::validation::is_valid_message_id(s) => {
                        Some(s.clone())
                    }
                    _ => return Err(IdentityError::new("pause invalid thread_id")),
                };
                let reason = match obj.get("reason") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if s.len() <= 512 => Some(s.clone()),
                    _ => return Err(IdentityError::new("pause invalid reason")),
                };
                Ok(Self::Pause { thread_id, reason })
            }
            "resume" => {
                let thread_id = match obj.get("thread_id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if waa_core::validation::is_valid_message_id(s) => {
                        Some(s.clone())
                    }
                    _ => return Err(IdentityError::new("resume invalid thread_id")),
                };
                Ok(Self::Resume { thread_id })
            }
            _ => Err(IdentityError::new("Unsupported group control action")),
        }
    }

    pub fn action_name(&self) -> &'static str {
        match self {
            Self::ManifestSync { .. } => "manifest_sync",
            Self::ManifestRequest { .. } => "manifest_request",
            Self::Pause { .. } => "pause",
            Self::Resume { .. } => "resume",
        }
    }
}

/// Computes the group-wide common `logical_msg_id`:
/// `sha256(canonical({"group_id": ..., "idempotency_key": ..., "sender": ...}))`.
pub fn compute_logical_msg_id(
    sender: &str,
    group_id: &str,
    idempotency_key: &str,
) -> Result<String, IdentityError> {
    let bytes = canonical_json_bytes(&json!({
        "sender": sender,
        "group_id": group_id,
        "idempotency_key": idempotency_key,
    }))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Computes the per-recipient `nonce`:
/// `sha256(canonical({"group_id": ..., "idempotency_key": ..., "recipient": ..., "sender": ...}))`.
pub fn compute_group_nonce(
    sender: &str,
    group_id: &str,
    recipient: &str,
    idempotency_key: &str,
) -> Result<String, IdentityError> {
    let normalized_recipient = mailbox_address(recipient, None)?;
    let bytes = canonical_json_bytes(&json!({
        "sender": sender,
        "group_id": group_id,
        "recipient": normalized_recipient,
        "idempotency_key": idempotency_key,
    }))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Manages local `groups/<group_id>.json` manifests on disk (mode `0600`, dir `0700`).
#[derive(Debug, Clone)]
pub struct GroupStore {
    dir: PathBuf,
}

impl GroupStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn manifest_path(&self, group_id: &str) -> Result<PathBuf, IdentityError> {
        if !is_valid_group_id(group_id) {
            return Err(IdentityError::new("Invalid group_id"));
        }
        Ok(self.dir.join(format!("{group_id}.json")))
    }

    pub fn load(&self, group_id: &str) -> Result<GroupManifest, IdentityError> {
        let path = self.manifest_path(group_id)?;
        load_manifest_file(&path)
    }

    pub fn load_optional(&self, group_id: &str) -> Result<Option<GroupManifest>, IdentityError> {
        let path = self.manifest_path(group_id)?;
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(load_manifest_file(&path)?))
    }

    pub fn save(&self, manifest: &GroupManifest) -> Result<PathBuf, IdentityError> {
        manifest.verify_signature()?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(|_| IdentityError::new("Cannot create groups directory"))?;
        let path = self.manifest_path(&manifest.group_id)?;
        let bytes = manifest.to_canonical_pretty_json()?;
        atomic_write(&path, &bytes, 0o600)
            .map_err(|_| IdentityError::new("Cannot save group manifest"))?;
        Ok(path)
    }

    /// Acquires an exclusive advisory flock (`<groups_dir>/.manifest.lock`) for the duration
    /// of `f`, serializing concurrent manifest read-modify-write operations across processes.
    pub fn with_exclusive_lock<T, F>(&self, f: F) -> Result<T, IdentityError>
    where
        F: FnOnce(&Self) -> Result<T, IdentityError>,
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(|_| IdentityError::new("Cannot create groups directory"))?;
        let lock_path = self.dir.join(".manifest.lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|_| IdentityError::new("Cannot open group manifest lock file"))?;
        // SAFETY: lock_file owns a valid open file descriptor for the duration of this scope.
        loop {
            let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return Err(IdentityError::new("Cannot lock group manifest directory"));
            }
        }
        let result = f(self);
        // SAFETY: lock_file is still open and locked by us.
        unsafe {
            let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
        }
        result
    }

    pub fn list(&self) -> Result<Vec<GroupManifest>, IdentityError> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.dir)
            .map_err(|_| IdentityError::new("Cannot list groups directory"))?;
        let mut manifests = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(manifest) = load_manifest_file(&path) {
                manifests.push(manifest);
            }
        }
        manifests.sort_by(|a, b| a.group_id.cmp(&b.group_id));
        Ok(manifests)
    }
}

/// Loads and verifies a `GroupManifest` file from disk, rejecting symlinks or group/world-writable files.
pub fn load_manifest_file(path: &Path) -> Result<GroupManifest, IdentityError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| IdentityError::new("Cannot read group manifest file"))?;
    if !meta.file_type().is_file() || (meta.mode() & 0o022) != 0 {
        return Err(IdentityError::new(
            "Group manifest must be a regular, non-group/world-writable file",
        ));
    }
    let text = fs::read_to_string(path)
        .map_err(|_| IdentityError::new("Cannot read group manifest file"))?;
    GroupManifest::from_strict_json(&text)
}
