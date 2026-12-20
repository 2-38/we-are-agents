use std::collections::BTreeSet;

use crate::base64url::{base64url_decode, base64url_encode};
use crate::crypto::{
    compute_jwk_thumbprint, compute_mandate_digest, mandate_signing_input, random_id,
    verify_with_public_jwk, AgentKeyPair,
};
use crate::error::{PassgrantError, Result};
use crate::jcs::canonicalize_value;
use crate::store::{CredentialStore, RevocationStore};
use crate::types::{
    MandateChain, MandateConstraints, MandateEnvelope, MandatePayload, PublicJwk,
    RootMandateEnvelope, RootMandatePayload, RootMandateProof, SubMandateEnvelope,
    SubMandatePayload, SubMandateProof, WebAuthnAssertionPayload,
};
use crate::webauthn::{verify_webauthn_assertion, VerifyAssertionParams};

#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedMandateChain {
    pub root: RootMandateEnvelope,
    pub leaf: MandateEnvelope,
    pub depth: u32,
    pub subject: String,
    pub rp_id: String,
    pub root_mandate_id: String,
    pub leaf_mandate_id: String,
    pub leaf_agent_jkt: String,
    pub leaf_agent_public_key: PublicJwk,
    pub scopes: Vec<String>,
    pub step_up_scopes: Vec<String>,
    pub constraints: MandateConstraints,
    pub expires_at: i64,
}

pub struct CreateRootMandateParams {
    pub mandate_id: Option<String>,
    pub subject: String,
    pub rp_id: String,
    pub agent_jkt: String,
    pub scopes: Vec<String>,
    pub step_up_scopes: Vec<String>,
    pub constraints: MandateConstraints,
    pub max_depth: u32,
    pub issued_at: i64,
    pub expires_at: i64,
}

pub fn create_root_mandate_payload(params: CreateRootMandateParams) -> Result<RootMandatePayload> {
    if params.max_depth > 16 {
        return Err(PassgrantError::bad_request(
            "invalid_max_depth",
            "maxDepth must be between 0 and 16",
        ));
    }
    if params.expires_at <= params.issued_at {
        return Err(PassgrantError::bad_request(
            "invalid_expiry",
            "expiresAt must be greater than issuedAt",
        ));
    }
    let mandate_id = params.mandate_id.unwrap_or_else(|| random_id("mnd", 16));
    Ok(RootMandatePayload {
        v: 1,
        root_mandate_id: mandate_id.clone(),
        mandate_id,
        depth: 0,
        subject: params.subject,
        rp_id: params.rp_id,
        agent_jkt: params.agent_jkt,
        scopes: unique_sorted(params.scopes),
        step_up_scopes: unique_sorted(params.step_up_scopes),
        constraints: params.constraints,
        max_depth: params.max_depth,
        issued_at: params.issued_at,
        expires_at: params.expires_at,
    })
}

pub fn build_root_mandate_envelope(
    payload: RootMandatePayload,
    agent_public_key: PublicJwk,
    assertion: WebAuthnAssertionPayload,
) -> RootMandateEnvelope {
    RootMandateEnvelope {
        payload,
        agent_public_key,
        proof: RootMandateProof {
            proof_type: "webauthn".to_string(),
            assertion,
        },
    }
}

pub struct IssueSubMandateParams<'a> {
    pub parent: &'a MandateEnvelope,
    pub parent_key_pair: &'a AgentKeyPair,
    pub child_agent_public_key: PublicJwk,
    pub mandate_id: Option<String>,
    pub scopes: Vec<String>,
    pub step_up_scopes: Vec<String>,
    pub constraints: Option<MandateConstraints>,
    pub max_depth: Option<u32>,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Offline attenuation: signs a strictly narrower Sub-Mandate with the parent agent's key.
pub fn issue_sub_mandate(params: IssueSubMandateParams<'_>) -> Result<SubMandateEnvelope> {
    let parent_payload = params.parent.payload();
    let child_jkt = compute_jwk_thumbprint(&params.child_agent_public_key)?;
    let max_depth = params
        .max_depth
        .unwrap_or_else(|| parent_payload.max_depth());
    let constraints = params
        .constraints
        .unwrap_or_else(|| parent_payload.constraints().clone());

    let payload = SubMandatePayload {
        v: 1,
        mandate_id: params.mandate_id.unwrap_or_else(|| random_id("sub", 16)),
        root_mandate_id: parent_payload.root_mandate_id().to_string(),
        parent_mandate_id: parent_payload.mandate_id().to_string(),
        depth: parent_payload.depth() + 1,
        subject: parent_payload.subject().to_string(),
        rp_id: parent_payload.rp_id().to_string(),
        agent_jkt: child_jkt,
        scopes: unique_sorted(params.scopes),
        step_up_scopes: unique_sorted(params.step_up_scopes),
        constraints,
        max_depth,
        issued_at: params.issued_at,
        expires_at: params.expires_at,
    };

    assert_monotonic_attenuation(&parent_payload, &payload, parent_payload.max_depth())?;

    let signing_bytes = mandate_signing_input(&MandatePayload::Sub(payload.clone()))?;
    let sig = params.parent_key_pair.sign(&signing_bytes)?;

    Ok(SubMandateEnvelope {
        payload,
        agent_public_key: params.child_agent_public_key,
        proof: SubMandateProof {
            proof_type: "agent".to_string(),
            alg: params.parent_key_pair.algorithm(),
            signature: base64url_encode(&sig),
        },
    })
}

/// Strictly enforces Monotonic Attenuation between parent and child mandates (SPEC.md 3.2).
pub fn assert_monotonic_attenuation(
    parent: &MandatePayload,
    child: &SubMandatePayload,
    root_max_depth: u32,
) -> Result<()> {
    if child.v != 1 {
        return Err(PassgrantError::forbidden(
            "invalid_version",
            "Mandate version must be 1",
        ));
    }
    if child.root_mandate_id != parent.root_mandate_id() {
        return Err(PassgrantError::forbidden(
            "root_mandate_mismatch",
            "Sub-Mandate rootMandateId mismatch",
        ));
    }
    if child.parent_mandate_id != parent.mandate_id() {
        return Err(PassgrantError::forbidden(
            "parent_mandate_mismatch",
            "Sub-Mandate parentMandateId mismatch",
        ));
    }
    if child.subject != parent.subject() {
        return Err(PassgrantError::forbidden(
            "subject_mismatch",
            "Sub-Mandate subject mismatch",
        ));
    }
    if child.rp_id != parent.rp_id() {
        return Err(PassgrantError::forbidden(
            "rpid_mismatch",
            "Sub-Mandate rpId mismatch",
        ));
    }
    if child.depth != parent.depth() + 1 {
        return Err(PassgrantError::forbidden(
            "invalid_depth",
            "Sub-Mandate depth must equal parent.depth + 1",
        ));
    }
    if child.depth > root_max_depth || child.depth > parent.max_depth() {
        return Err(PassgrantError::forbidden(
            "max_depth_exceeded",
            "Sub-Mandate exceeds allowed maxDepth",
        ));
    }
    if child.max_depth > parent.max_depth() {
        return Err(PassgrantError::forbidden(
            "max_depth_escalation",
            "Sub-Mandate cannot increase maxDepth",
        ));
    }
    if child.issued_at < parent.issued_at() {
        return Err(PassgrantError::forbidden(
            "issued_at_before_parent",
            "Sub-Mandate issuedAt precedes parent",
        ));
    }
    if child.expires_at <= child.issued_at {
        return Err(PassgrantError::forbidden(
            "invalid_expiry",
            "Sub-Mandate expiresAt must be > issuedAt",
        ));
    }
    if child.expires_at > parent.expires_at() {
        return Err(PassgrantError::forbidden(
            "expiry_escalation",
            "Sub-Mandate cannot extend parent expiresAt",
        ));
    }

    let parent_scopes: BTreeSet<&str> = parent.scopes().iter().map(String::as_str).collect();
    for s in &child.scopes {
        if !parent_scopes.contains(s.as_str()) {
            return Err(PassgrantError::forbidden(
                "scope_escalation",
                format!("Scope '{s}' is not granted by parent mandate"),
            ));
        }
    }

    let parent_step_up: BTreeSet<&str> =
        parent.step_up_scopes().iter().map(String::as_str).collect();
    for s in &child.step_up_scopes {
        if !parent_step_up.contains(s.as_str()) {
            return Err(PassgrantError::forbidden(
                "step_up_scope_escalation",
                format!("Step-up scope '{s}' is not granted by parent mandate"),
            ));
        }
    }

    assert_constraints_attenuated(parent.constraints(), &child.constraints)?;
    Ok(())
}

pub fn assert_constraints_attenuated(
    parent: &MandateConstraints,
    child: &MandateConstraints,
) -> Result<()> {
    if let Some(p_max) = parent.max_amount {
        match child.max_amount {
            Some(c_max) if c_max.is_finite() && c_max >= 0.0 && c_max <= p_max => {}
            _ => {
                return Err(PassgrantError::forbidden(
                    "constraint_escalation",
                    "Sub-Mandate maxAmount exceeds parent limit",
                ));
            }
        }
    }

    if let Some(ref p_cur) = parent.currency {
        if child.currency.as_deref() != Some(p_cur.as_str()) {
            return Err(PassgrantError::forbidden(
                "constraint_escalation",
                "Sub-Mandate currency cannot differ from parent",
            ));
        }
    }

    if let Some(p_req) = parent.max_requests {
        match child.max_requests {
            Some(c_req) if c_req <= p_req => {}
            _ => {
                return Err(PassgrantError::forbidden(
                    "constraint_escalation",
                    "Sub-Mandate maxRequests exceeds parent limit",
                ));
            }
        }
    }

    if let Some(ref p_hosts) = parent.allowed_hosts {
        let c_hosts = child.allowed_hosts.as_ref().ok_or_else(|| {
            PassgrantError::forbidden(
                "constraint_escalation",
                "Sub-Mandate must preserve allowedHosts",
            )
        })?;
        let allowed: BTreeSet<&str> = p_hosts.iter().map(String::as_str).collect();
        for h in c_hosts {
            if !allowed.contains(h.as_str()) {
                return Err(PassgrantError::forbidden(
                    "constraint_escalation",
                    format!("Host '{h}' not in parent allowedHosts"),
                ));
            }
        }
    }

    if let Some(ref p_methods) = parent.allowed_methods {
        let c_methods = child.allowed_methods.as_ref().ok_or_else(|| {
            PassgrantError::forbidden(
                "constraint_escalation",
                "Sub-Mandate must preserve allowedMethods",
            )
        })?;
        let allowed: BTreeSet<String> = p_methods.iter().map(|m| m.to_uppercase()).collect();
        for m in c_methods {
            if !allowed.contains(&m.to_uppercase()) {
                return Err(PassgrantError::forbidden(
                    "constraint_escalation",
                    format!("Method '{m}' not in parent allowedMethods"),
                ));
            }
        }
    }

    if let Some(ref p_paths) = parent.allowed_paths {
        let c_paths = child.allowed_paths.as_ref().ok_or_else(|| {
            PassgrantError::forbidden(
                "constraint_escalation",
                "Sub-Mandate must preserve allowedPaths",
            )
        })?;
        for cp in c_paths {
            let covered = p_paths.iter().any(|p| {
                cp == p
                    || (p.ends_with('/') && cp.starts_with(p))
                    || cp.starts_with(&format!("{p}/"))
            });
            if !covered {
                return Err(PassgrantError::forbidden(
                    "constraint_escalation",
                    format!("Path '{cp}' not covered by parent allowedPaths"),
                ));
            }
        }
    }

    // Fail-closed for any unknown/custom constraint keys defined on parent
    for (key, p_val) in &parent.extra {
        if p_val.is_null() {
            continue;
        }
        let Some(c_val) = child.extra.get(key) else {
            return Err(PassgrantError::forbidden(
                "constraint_escalation",
                format!("Sub-Mandate cannot relax or remove custom constraint '{key}'"),
            ));
        };
        if canonicalize_value(c_val)? != canonicalize_value(p_val)? {
            return Err(PassgrantError::forbidden(
                "constraint_escalation",
                format!("Sub-Mandate cannot relax or remove custom constraint '{key}'"),
            ));
        }
    }

    Ok(())
}

pub struct VerifyMandateChainParams<'a, C: CredentialStore, R: RevocationStore> {
    pub chain: &'a [MandateEnvelope],
    pub expected_rp_id: &'a str,
    pub expected_origins: &'a [String],
    pub credential_store: &'a mut C,
    pub revocation_store: &'a R,
    pub now: i64,
    pub update_sign_count: bool,
}

/// Verifies a full Mandate Chain `[root, sub_1, ..., sub_k]`:
/// - O(1) Root Kill Switch check before heavy crypto
/// - Root Mandate expiry (no auto-renewal) & WebAuthn Passkey cryptographic verification
/// - Strict Monotonic Attenuation & signature verification at every Sub-Mandate hop
pub fn verify_mandate_chain<C: CredentialStore, R: RevocationStore>(
    params: VerifyMandateChainParams<'_, C, R>,
) -> Result<VerifiedMandateChain> {
    if params.chain.is_empty() {
        return Err(PassgrantError::unauthorized(
            "empty_mandate_chain",
            "Mandate chain must contain at least a Root Mandate",
        ));
    }

    let root = match &params.chain[0] {
        MandateEnvelope::Root(r) => r,
        MandateEnvelope::Sub(_) => {
            return Err(PassgrantError::forbidden(
                "invalid_root_mandate",
                "First element must be a v1 Root Mandate (depth=0)",
            ));
        }
    };

    if root.payload.v != 1 || root.payload.depth != 0 {
        return Err(PassgrantError::forbidden(
            "invalid_root_mandate",
            "First element must be a v1 Root Mandate (depth=0)",
        ));
    }
    if root.payload.mandate_id != root.payload.root_mandate_id {
        return Err(PassgrantError::forbidden(
            "invalid_root_mandate",
            "Root Mandate rootMandateId must equal mandateId",
        ));
    }
    if root.payload.rp_id != params.expected_rp_id {
        return Err(PassgrantError::forbidden(
            "rpid_mismatch",
            "Root Mandate rpId mismatch",
        ));
    }
    if root.payload.expires_at <= params.now {
        return Err(PassgrantError::unauthorized(
            "mandate_expired",
            "Root Mandate has expired (no auto-renewal)",
        ));
    }
    if root.payload.issued_at > params.now + 60 {
        return Err(PassgrantError::unauthorized(
            "mandate_not_yet_valid",
            "Root Mandate issuedAt is in the future",
        ));
    }

    // O(1) Root Kill Switch check before heavy crypto or child traversal
    if params
        .revocation_store
        .is_revoked(&root.payload.root_mandate_id)
    {
        return Err(PassgrantError::unauthorized(
            "mandate_revoked",
            "Root Mandate has been revoked",
        ));
    }

    let root_agent_jkt = compute_jwk_thumbprint(&root.agent_public_key)?;
    if root_agent_jkt != root.payload.agent_jkt {
        return Err(PassgrantError::forbidden(
            "agent_jkt_mismatch",
            "Root Mandate agentPublicKey does not match agentJkt",
        ));
    }

    if root.proof.proof_type != "webauthn" {
        return Err(PassgrantError::forbidden(
            "invalid_root_proof",
            "Root Mandate must carry a WebAuthn proof",
        ));
    }

    let credential = params
        .credential_store
        .get_credential(&root.proof.assertion.credential_id)
        .ok_or_else(|| {
            PassgrantError::unauthorized("unknown_credential", "Passkey credential not found")
        })?;
    if credential.subject != root.payload.subject || credential.rp_id != params.expected_rp_id {
        return Err(PassgrantError::forbidden(
            "credential_subject_mismatch",
            "Credential does not belong to mandate subject/rpId",
        ));
    }

    let expected_challenge = compute_mandate_digest(&MandatePayload::Root(root.payload.clone()))?;
    let mut verification_cred = credential.clone();
    if !params.update_sign_count {
        verification_cred.sign_count = 0;
    }

    let verified_assertion = verify_webauthn_assertion(&VerifyAssertionParams {
        assertion: &root.proof.assertion,
        credential: &verification_cred,
        expected_challenge: &expected_challenge,
        expected_rp_id: params.expected_rp_id,
        expected_origins: params.expected_origins,
    })?;

    if params.update_sign_count {
        params.credential_store.update_credential_sign_count(
            &credential.credential_id,
            verified_assertion.sign_count,
            params.now,
        );
    }

    verify_sub_mandate_hops(
        root,
        &params.chain[1..],
        params.revocation_store,
        params.now,
    )
}

/// Verifies Sub-Mandate hops (monotonic attenuation, signatures, expiry, revocations)
/// starting from an already-validated Root Mandate envelope.
pub fn verify_sub_mandate_hops<R: RevocationStore>(
    root: &RootMandateEnvelope,
    subs: &[MandateEnvelope],
    revocation_store: &R,
    now: i64,
) -> Result<VerifiedMandateChain> {
    if revocation_store.is_revoked(&root.payload.root_mandate_id) {
        return Err(PassgrantError::unauthorized(
            "mandate_revoked",
            "Root Mandate has been revoked",
        ));
    }
    if root.payload.expires_at <= now {
        return Err(PassgrantError::unauthorized(
            "mandate_expired",
            "Root Mandate has expired (no auto-renewal)",
        ));
    }

    let mut parent_payload = MandatePayload::Root(root.payload.clone());
    let mut parent_pub = root.agent_public_key.clone();
    let mut leaf = MandateEnvelope::Root(root.clone());

    for (idx, item) in subs.iter().enumerate() {
        let child = match item {
            MandateEnvelope::Sub(s) if s.proof.proof_type == "agent" => s,
            _ => {
                return Err(PassgrantError::forbidden(
                    "invalid_sub_mandate",
                    format!("Invalid Sub-Mandate at index {}", idx + 1),
                ));
            }
        };

        if revocation_store.is_revoked(&child.payload.mandate_id) {
            return Err(PassgrantError::unauthorized(
                "mandate_revoked",
                format!(
                    "Sub-Mandate '{}' has been revoked",
                    child.payload.mandate_id
                ),
            ));
        }
        if child.payload.expires_at <= now {
            return Err(PassgrantError::unauthorized(
                "mandate_expired",
                format!("Sub-Mandate '{}' has expired", child.payload.mandate_id),
            ));
        }
        if child.payload.issued_at > now + 60 {
            return Err(PassgrantError::unauthorized(
                "mandate_not_yet_valid",
                format!("Sub-Mandate '{}' not yet valid", child.payload.mandate_id),
            ));
        }

        assert_monotonic_attenuation(&parent_payload, &child.payload, root.payload.max_depth)?;

        let child_jkt = compute_jwk_thumbprint(&child.agent_public_key)?;
        if child_jkt != child.payload.agent_jkt {
            return Err(PassgrantError::forbidden(
                "agent_jkt_mismatch",
                "Sub-Mandate agentPublicKey does not match agentJkt",
            ));
        }

        let child_payload_enum = MandatePayload::Sub(child.payload.clone());
        let signing_bytes = mandate_signing_input(&child_payload_enum)?;
        let sig_bytes = base64url_decode(&child.proof.signature)?;
        if !verify_with_public_jwk(&parent_pub, &sig_bytes, &signing_bytes)? {
            return Err(PassgrantError::forbidden(
                "invalid_sub_mandate_signature",
                format!("Sub-Mandate signature invalid at depth {}", idx + 1),
            ));
        }

        parent_payload = child_payload_enum;
        parent_pub = child.agent_public_key.clone();
        leaf = MandateEnvelope::Sub(child.clone());
    }

    Ok(VerifiedMandateChain {
        root: root.clone(),
        leaf,
        depth: parent_payload.depth(),
        subject: root.payload.subject.clone(),
        rp_id: root.payload.rp_id.clone(),
        root_mandate_id: root.payload.root_mandate_id.clone(),
        leaf_mandate_id: parent_payload.mandate_id().to_string(),
        leaf_agent_jkt: parent_payload.agent_jkt().to_string(),
        leaf_agent_public_key: parent_pub,
        scopes: parent_payload.scopes().to_vec(),
        step_up_scopes: parent_payload.step_up_scopes().to_vec(),
        constraints: parent_payload.constraints().clone(),
        expires_at: parent_payload.expires_at(),
    })
}

pub fn encode_mandate_chain_header(chain: &[MandateEnvelope]) -> Result<String> {
    let json = serde_json::to_vec(chain).map_err(|e| {
        PassgrantError::bad_request(
            "invalid_mandate_chain",
            format!("Failed to serialize chain: {e}"),
        )
    })?;
    Ok(base64url_encode(&json))
}

pub fn decode_mandate_chain_header(header_value: &str) -> Result<MandateChain> {
    let bytes = base64url_decode(header_value.trim()).map_err(|_| {
        PassgrantError::unauthorized(
            "invalid_mandate_header",
            "Malformed X-Passgrant-Mandate header",
        )
    })?;
    let chain: MandateChain = serde_json::from_slice(&bytes).map_err(|_| {
        PassgrantError::unauthorized(
            "invalid_mandate_header",
            "Malformed X-Passgrant-Mandate header",
        )
    })?;
    if chain.is_empty() {
        return Err(PassgrantError::unauthorized(
            "invalid_mandate_header",
            "Mandate chain must be non-empty",
        ));
    }
    Ok(chain)
}

fn unique_sorted(values: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = values.into_iter().collect();
    set.into_iter().collect()
}
