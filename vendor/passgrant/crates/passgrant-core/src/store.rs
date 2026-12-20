use std::collections::HashMap;

use crate::types::{ApprovalProofRecord, ApprovalRecord, StoredCredential};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationRecord {
    pub mandate_id: String,
    pub revoked_at: i64,
    pub reason: Option<String>,
}

/// Credential storage trait for WebAuthn verification.
pub trait CredentialStore {
    fn get_credential(&self, credential_id: &str) -> Option<StoredCredential>;
    fn save_credential(&mut self, credential: StoredCredential);
    fn update_credential_sign_count(
        &mut self,
        credential_id: &str,
        sign_count: u32,
        last_used_at: i64,
    );
}

/// O(1) Root Kill Switch & individual mandate revocation storage trait.
pub trait RevocationStore {
    fn revoke(&mut self, mandate_id: &str, revoked_at: i64, reason: Option<String>);
    fn is_revoked(&self, mandate_id: &str) -> bool;
    fn get_revocation(&self, mandate_id: &str) -> Option<RevocationRecord>;
}

/// Atomic DPoP `jti` replay protection storage trait.
pub trait JtiStore {
    /// Atomically records `jti_key` until `expires_at`; returns `false` if already seen and unexpired.
    fn consume_jti(&mut self, jti_key: &str, expires_at: i64, now: i64) -> bool;
}

/// Step-Up approval and single-use `Approval-Proof` storage trait.
pub trait ApprovalStore {
    fn create_approval(&mut self, record: ApprovalRecord);
    fn get_approval(&self, approval_id: &str) -> Option<ApprovalRecord>;
    fn update_approval(&mut self, record: ApprovalRecord);
    fn save_approval_proof(&mut self, record: ApprovalProofRecord);
    fn consume_approval_proof(
        &mut self,
        proof_hash: &str,
        action_digest: &str,
        agent_jkt: &str,
        idempotency_key: &str,
        now: i64,
    ) -> Option<ApprovalProofRecord>;
}

/// Reference in-memory implementation of all Passgrant stores.
#[derive(Debug, Default, Clone)]
pub struct MemoryStore {
    credentials: HashMap<String, StoredCredential>,
    revocations: HashMap<String, RevocationRecord>,
    jtis: HashMap<String, i64>,
    approvals: HashMap<String, ApprovalRecord>,
    proofs: HashMap<String, ApprovalProofRecord>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for MemoryStore {
    fn get_credential(&self, credential_id: &str) -> Option<StoredCredential> {
        self.credentials.get(credential_id).cloned()
    }

    fn save_credential(&mut self, credential: StoredCredential) {
        self.credentials
            .insert(credential.credential_id.clone(), credential);
    }

    fn update_credential_sign_count(
        &mut self,
        credential_id: &str,
        sign_count: u32,
        last_used_at: i64,
    ) {
        if let Some(c) = self.credentials.get_mut(credential_id) {
            c.sign_count = sign_count;
            c.last_used_at = Some(last_used_at);
        }
    }
}

impl RevocationStore for MemoryStore {
    fn revoke(&mut self, mandate_id: &str, revoked_at: i64, reason: Option<String>) {
        self.revocations.insert(
            mandate_id.to_string(),
            RevocationRecord {
                mandate_id: mandate_id.to_string(),
                revoked_at,
                reason,
            },
        );
    }

    fn is_revoked(&self, mandate_id: &str) -> bool {
        self.revocations.contains_key(mandate_id)
    }

    fn get_revocation(&self, mandate_id: &str) -> Option<RevocationRecord> {
        self.revocations.get(mandate_id).cloned()
    }
}

impl JtiStore for MemoryStore {
    fn consume_jti(&mut self, jti_key: &str, expires_at: i64, now: i64) -> bool {
        if self.jtis.len() > 1000 {
            self.jtis.retain(|_, exp| *exp > now);
        }
        if let Some(&existing_exp) = self.jtis.get(jti_key) {
            if existing_exp > now {
                return false;
            }
        }
        self.jtis.insert(jti_key.to_string(), expires_at);
        true
    }
}

impl ApprovalStore for MemoryStore {
    fn create_approval(&mut self, record: ApprovalRecord) {
        self.approvals.insert(record.approval_id.clone(), record);
    }

    fn get_approval(&self, approval_id: &str) -> Option<ApprovalRecord> {
        self.approvals.get(approval_id).cloned()
    }

    fn update_approval(&mut self, record: ApprovalRecord) {
        self.approvals.insert(record.approval_id.clone(), record);
    }

    fn save_approval_proof(&mut self, record: ApprovalProofRecord) {
        self.proofs.insert(record.proof_hash.clone(), record);
    }

    fn consume_approval_proof(
        &mut self,
        proof_hash: &str,
        action_digest: &str,
        agent_jkt: &str,
        idempotency_key: &str,
        now: i64,
    ) -> Option<ApprovalProofRecord> {
        let record = self.proofs.get_mut(proof_hash)?;
        if record.consumed_at.is_some() {
            return None;
        }
        if record.expires_at <= now {
            return None;
        }
        if record.action_digest != action_digest {
            return None;
        }
        if record.agent_jkt != agent_jkt {
            return None;
        }
        if record.idempotency_key != idempotency_key {
            return None;
        }
        record.consumed_at = Some(now);
        Some(record.clone())
    }
}
