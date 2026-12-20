use crate::crypto::{compute_action_digest, derive_verification_code, random_id, sha256_base64url};
use crate::error::{PassgrantError, Result};
use crate::store::{ApprovalStore, CredentialStore};
use crate::types::{
    ActionDigestInput, ActionSummary, ApprovalProofRecord, ApprovalRecord, ApprovalRequiredPayload,
    ApprovalStatus, WebAuthnAssertionPayload,
};
use crate::webauthn::{verify_webauthn_assertion, VerifyAssertionParams};

pub const DEFAULT_APPROVAL_TTL_SECONDS: i64 = 300;
pub const DEFAULT_APPROVAL_PROOF_TTL_SECONDS: i64 = 120;
pub const DEFAULT_RETRY_AFTER_MS: u64 = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Approve,
    Reject,
}

pub struct CreateStepUpApprovalParams {
    pub rp_id: String,
    pub base_url: String,
    pub approver_base_url: Option<String>,
    pub root_mandate_id: String,
    pub mandate_id: String,
    pub subject: String,
    pub agent_jkt: String,
    pub agent_name: Option<String>,
    pub idempotency_key: String,
    pub method: String,
    pub path: String,
    pub body_hash: String,
    pub scope: String,
    pub summary: ActionSummary,
    pub ttl_seconds: i64,
    pub retry_after_ms: u64,
    pub now: i64,
}

pub fn create_step_up_approval<A: ApprovalStore>(
    approval_store: &mut A,
    params: CreateStepUpApprovalParams,
) -> Result<(ApprovalRecord, ApprovalRequiredPayload)> {
    let method_upper = params.method.to_uppercase();
    let action_digest = compute_action_digest(&ActionDigestInput {
        rp_id: params.rp_id.clone(),
        method: method_upper.clone(),
        path: params.path.clone(),
        body_hash: params.body_hash.clone(),
        summary: params.summary.clone(),
        agent_jkt: params.agent_jkt.clone(),
        root_mandate_id: params.root_mandate_id.clone(),
        idempotency_key: params.idempotency_key.clone(),
    })?;
    let verification_code = derive_verification_code(&action_digest);
    let approval_id = random_id("apr", 16);
    let expires_at = params.now + params.ttl_seconds;

    let record = ApprovalRecord {
        approval_id: approval_id.clone(),
        root_mandate_id: params.root_mandate_id,
        mandate_id: params.mandate_id,
        subject: params.subject,
        rp_id: params.rp_id,
        agent_jkt: params.agent_jkt,
        agent_name: params
            .agent_name
            .or_else(|| params.summary.agent_name.clone()),
        idempotency_key: params.idempotency_key,
        action_digest: action_digest.clone(),
        verification_code: verification_code.clone(),
        method: method_upper,
        path: params.path,
        body_hash: params.body_hash,
        scope: params.scope,
        summary: params.summary.clone(),
        status: ApprovalStatus::Pending,
        created_at: params.now,
        expires_at,
        decided_at: None,
        decided_credential_id: None,
        approval_proof: None,
    };

    approval_store.create_approval(record.clone());

    let clean_base = params.base_url.trim_end_matches('/');
    let clean_approver = params
        .approver_base_url
        .as_deref()
        .unwrap_or(clean_base)
        .trim_end_matches('/');

    let response = ApprovalRequiredPayload {
        error: "approval_required".to_string(),
        approval_id: approval_id.clone(),
        approval_url: format!("{clean_approver}/approve/{approval_id}"),
        verification_code,
        action_digest,
        summary: params.summary,
        expires_at,
        poll_url: format!("{clean_base}/approvals/{approval_id}/status"),
        events_url: Some(format!("{clean_base}/approvals/{approval_id}/events")),
        retry_after_ms: params.retry_after_ms,
    };

    Ok((record, response))
}

pub struct DecideStepUpParams<'a> {
    pub approval_id: &'a str,
    pub decision: ApprovalDecision,
    pub assertion: &'a WebAuthnAssertionPayload,
    pub expected_rp_id: &'a str,
    pub expected_origins: &'a [String],
    pub proof_ttl_seconds: i64,
    pub now: i64,
}

pub fn decide_step_up_approval<A: ApprovalStore, C: CredentialStore>(
    approval_store: &mut A,
    credential_store: &mut C,
    params: DecideStepUpParams<'_>,
) -> Result<(ApprovalRecord, Option<String>)> {
    let mut record = approval_store
        .get_approval(params.approval_id)
        .ok_or_else(|| {
            PassgrantError::not_found("approval_not_found", "Approval request not found")
        })?;

    if record.rp_id != params.expected_rp_id {
        return Err(PassgrantError::forbidden(
            "rpid_mismatch",
            "Approval rpId mismatch",
        ));
    }
    if record.status != ApprovalStatus::Pending {
        return Err(PassgrantError::conflict(
            "approval_already_decided",
            format!("Approval is already {:?}", record.status),
        ));
    }
    if record.expires_at <= params.now {
        record.status = ApprovalStatus::Expired;
        approval_store.update_approval(record);
        return Err(PassgrantError::gone(
            "approval_expired",
            "Approval request has expired",
        ));
    }

    let credential = credential_store
        .get_credential(&params.assertion.credential_id)
        .ok_or_else(|| {
            PassgrantError::unauthorized("unknown_credential", "Passkey credential not found")
        })?;
    if credential.subject != record.subject || credential.rp_id != params.expected_rp_id {
        return Err(PassgrantError::forbidden(
            "credential_subject_mismatch",
            "Credential does not belong to approval subject",
        ));
    }

    let verified = verify_webauthn_assertion(&VerifyAssertionParams {
        assertion: params.assertion,
        credential: &credential,
        expected_challenge: &record.action_digest,
        expected_rp_id: params.expected_rp_id,
        expected_origins: params.expected_origins,
    })?;

    credential_store.update_credential_sign_count(
        &credential.credential_id,
        verified.sign_count,
        params.now,
    );

    record.decided_at = Some(params.now);
    record.decided_credential_id = Some(credential.credential_id);

    if params.decision == ApprovalDecision::Reject {
        record.status = ApprovalStatus::Rejected;
        record.approval_proof = None;
        approval_store.update_approval(record.clone());
        return Ok((record, None));
    }

    let approval_proof = random_id("apf", 32);
    let proof_hash = sha256_base64url(approval_proof.as_bytes());
    let proof_expires_at = params.now + params.proof_ttl_seconds;

    record.status = ApprovalStatus::Approved;
    record.approval_proof = Some(approval_proof.clone());
    approval_store.update_approval(record.clone());

    approval_store.save_approval_proof(ApprovalProofRecord {
        proof_hash,
        approval_id: record.approval_id.clone(),
        action_digest: record.action_digest.clone(),
        agent_jkt: record.agent_jkt.clone(),
        idempotency_key: record.idempotency_key.clone(),
        expires_at: proof_expires_at,
        consumed_at: None,
    });

    Ok((record, Some(approval_proof)))
}

pub struct VerifyApprovalProofParams<'a> {
    pub approval_proof: &'a str,
    pub rp_id: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub body_hash: &'a str,
    pub summary: ActionSummary,
    pub agent_jkt: &'a str,
    pub root_mandate_id: &'a str,
    pub idempotency_key: &'a str,
    pub now: i64,
}

pub fn verify_and_consume_approval_proof<A: ApprovalStore>(
    approval_store: &mut A,
    params: VerifyApprovalProofParams<'_>,
) -> Result<(String, String)> {
    if params.approval_proof.trim().is_empty() || params.idempotency_key.trim().is_empty() {
        return Err(PassgrantError::forbidden(
            "missing_approval_proof",
            "Both Approval-Proof and Idempotency-Key headers are required",
        ));
    }

    let action_digest = compute_action_digest(&ActionDigestInput {
        rp_id: params.rp_id.to_string(),
        method: params.method.to_uppercase(),
        path: params.path.to_string(),
        body_hash: params.body_hash.to_string(),
        summary: params.summary,
        agent_jkt: params.agent_jkt.to_string(),
        root_mandate_id: params.root_mandate_id.to_string(),
        idempotency_key: params.idempotency_key.to_string(),
    })?;

    let proof_hash = sha256_base64url(params.approval_proof.trim().as_bytes());
    let consumed = approval_store
        .consume_approval_proof(
            &proof_hash,
            &action_digest,
            params.agent_jkt,
            params.idempotency_key,
            params.now,
        )
        .ok_or_else(|| {
            PassgrantError::forbidden(
                "invalid_or_consumed_approval_proof",
                "Approval-Proof is invalid, expired, mismatched, or already consumed",
            )
        })?;

    Ok((consumed.approval_id, action_digest))
}
