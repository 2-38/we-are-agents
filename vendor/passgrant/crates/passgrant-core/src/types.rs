use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentKeyAlgorithm {
    Ed25519,
    ES256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseAlgorithm {
    /// ES256 (ECDSA w/ SHA-256 on P-256), COSE alg = -7
    Es256,
    /// EdDSA (Ed25519), COSE alg = -8
    EdDsa,
}

impl CoseAlgorithm {
    pub fn as_i32(self) -> i32 {
        match self {
            CoseAlgorithm::Es256 => -7,
            CoseAlgorithm::EdDsa => -8,
        }
    }

    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            -7 => Some(CoseAlgorithm::Es256),
            -8 => Some(CoseAlgorithm::EdDsa),
            _ => None,
        }
    }
}

impl Serialize for CoseAlgorithm {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(self.as_i32())
    }
}

impl<'de> Deserialize<'de> for CoseAlgorithm {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = i32::deserialize(deserializer)?;
        CoseAlgorithm::from_i32(v)
            .ok_or_else(|| serde::de::Error::custom(format!("unsupported COSE algorithm: {v}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
}

/// Private JWK representation with guaranteed memory zeroization on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PrivateJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    pub d: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
}

impl std::fmt::Debug for PrivateJwk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateJwk")
            .field("kty", &self.kty)
            .field("crv", &self.crv)
            .field("x", &self.x)
            .field("d", &"[REDACTED]")
            .finish()
    }
}

impl PrivateJwk {
    pub fn to_public_jwk(&self) -> PublicJwk {
        PublicJwk {
            kty: self.kty.clone(),
            crv: self.crv.clone(),
            x: self.x.clone(),
            y: self.y.clone(),
            alg: self.alg.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MandateConstraints {
    #[serde(rename = "maxAmount", skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(rename = "allowedHosts", skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Vec<String>>,
    #[serde(rename = "allowedPaths", skip_serializing_if = "Option::is_none")]
    pub allowed_paths: Option<Vec<String>>,
    #[serde(rename = "allowedMethods", skip_serializing_if = "Option::is_none")]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(rename = "maxRequests", skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RootMandatePayload {
    pub v: u32,
    #[serde(rename = "mandateId")]
    pub mandate_id: String,
    #[serde(rename = "rootMandateId")]
    pub root_mandate_id: String,
    pub depth: u32,
    pub subject: String,
    #[serde(rename = "rpId")]
    pub rp_id: String,
    #[serde(rename = "agentJkt")]
    pub agent_jkt: String,
    pub scopes: Vec<String>,
    #[serde(rename = "stepUpScopes")]
    pub step_up_scopes: Vec<String>,
    pub constraints: MandateConstraints,
    #[serde(rename = "maxDepth")]
    pub max_depth: u32,
    #[serde(rename = "issuedAt")]
    pub issued_at: i64,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubMandatePayload {
    pub v: u32,
    #[serde(rename = "mandateId")]
    pub mandate_id: String,
    #[serde(rename = "rootMandateId")]
    pub root_mandate_id: String,
    #[serde(rename = "parentMandateId")]
    pub parent_mandate_id: String,
    pub depth: u32,
    pub subject: String,
    #[serde(rename = "rpId")]
    pub rp_id: String,
    #[serde(rename = "agentJkt")]
    pub agent_jkt: String,
    pub scopes: Vec<String>,
    #[serde(rename = "stepUpScopes")]
    pub step_up_scopes: Vec<String>,
    pub constraints: MandateConstraints,
    #[serde(rename = "maxDepth")]
    pub max_depth: u32,
    #[serde(rename = "issuedAt")]
    pub issued_at: i64,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
}

/// Unified mandate payload view for attenuation and signing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MandatePayload {
    Sub(SubMandatePayload),
    Root(RootMandatePayload),
}

impl MandatePayload {
    pub fn v(&self) -> u32 {
        match self {
            MandatePayload::Root(p) => p.v,
            MandatePayload::Sub(p) => p.v,
        }
    }
    pub fn mandate_id(&self) -> &str {
        match self {
            MandatePayload::Root(p) => &p.mandate_id,
            MandatePayload::Sub(p) => &p.mandate_id,
        }
    }
    pub fn root_mandate_id(&self) -> &str {
        match self {
            MandatePayload::Root(p) => &p.root_mandate_id,
            MandatePayload::Sub(p) => &p.root_mandate_id,
        }
    }
    pub fn depth(&self) -> u32 {
        match self {
            MandatePayload::Root(p) => p.depth,
            MandatePayload::Sub(p) => p.depth,
        }
    }
    pub fn subject(&self) -> &str {
        match self {
            MandatePayload::Root(p) => &p.subject,
            MandatePayload::Sub(p) => &p.subject,
        }
    }
    pub fn rp_id(&self) -> &str {
        match self {
            MandatePayload::Root(p) => &p.rp_id,
            MandatePayload::Sub(p) => &p.rp_id,
        }
    }
    pub fn agent_jkt(&self) -> &str {
        match self {
            MandatePayload::Root(p) => &p.agent_jkt,
            MandatePayload::Sub(p) => &p.agent_jkt,
        }
    }
    pub fn scopes(&self) -> &[String] {
        match self {
            MandatePayload::Root(p) => &p.scopes,
            MandatePayload::Sub(p) => &p.scopes,
        }
    }
    pub fn step_up_scopes(&self) -> &[String] {
        match self {
            MandatePayload::Root(p) => &p.step_up_scopes,
            MandatePayload::Sub(p) => &p.step_up_scopes,
        }
    }
    pub fn constraints(&self) -> &MandateConstraints {
        match self {
            MandatePayload::Root(p) => &p.constraints,
            MandatePayload::Sub(p) => &p.constraints,
        }
    }
    pub fn max_depth(&self) -> u32 {
        match self {
            MandatePayload::Root(p) => p.max_depth,
            MandatePayload::Sub(p) => p.max_depth,
        }
    }
    pub fn issued_at(&self) -> i64 {
        match self {
            MandatePayload::Root(p) => p.issued_at,
            MandatePayload::Sub(p) => p.issued_at,
        }
    }
    pub fn expires_at(&self) -> i64 {
        match self {
            MandatePayload::Root(p) => p.expires_at,
            MandatePayload::Sub(p) => p.expires_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertionPayload {
    #[serde(rename = "credentialId")]
    pub credential_id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
    pub signature: String,
    #[serde(rename = "userHandle", skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootMandateProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    pub assertion: WebAuthnAssertionPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubMandateProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    pub alg: AgentKeyAlgorithm,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RootMandateEnvelope {
    pub payload: RootMandatePayload,
    #[serde(rename = "agentPublicKey")]
    pub agent_public_key: PublicJwk,
    pub proof: RootMandateProof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubMandateEnvelope {
    pub payload: SubMandatePayload,
    #[serde(rename = "agentPublicKey")]
    pub agent_public_key: PublicJwk,
    pub proof: SubMandateProof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MandateEnvelope {
    Sub(SubMandateEnvelope),
    Root(RootMandateEnvelope),
}

impl MandateEnvelope {
    pub fn payload(&self) -> MandatePayload {
        match self {
            MandateEnvelope::Root(r) => MandatePayload::Root(r.payload.clone()),
            MandateEnvelope::Sub(s) => MandatePayload::Sub(s.payload.clone()),
        }
    }

    pub fn agent_public_key(&self) -> &PublicJwk {
        match self {
            MandateEnvelope::Root(r) => &r.agent_public_key,
            MandateEnvelope::Sub(s) => &s.agent_public_key,
        }
    }
}

pub type MandateChain = Vec<MandateEnvelope>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopPayload {
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub jti: String,
    #[serde(rename = "bodyHash")]
    pub body_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSummaryField {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionSummary {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "agentName", skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<ActionSummaryField>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionDigestInput {
    #[serde(rename = "rpId")]
    pub rp_id: String,
    pub method: String,
    pub path: String,
    #[serde(rename = "bodyHash")]
    pub body_hash: String,
    pub summary: ActionSummary,
    #[serde(rename = "agentJkt")]
    pub agent_jkt: String,
    #[serde(rename = "rootMandateId")]
    pub root_mandate_id: String,
    #[serde(rename = "idempotencyKey")]
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    #[serde(rename = "approvalId")]
    pub approval_id: String,
    #[serde(rename = "rootMandateId")]
    pub root_mandate_id: String,
    #[serde(rename = "mandateId")]
    pub mandate_id: String,
    pub subject: String,
    #[serde(rename = "rpId")]
    pub rp_id: String,
    #[serde(rename = "agentJkt")]
    pub agent_jkt: String,
    #[serde(rename = "agentName", skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    #[serde(rename = "idempotencyKey")]
    pub idempotency_key: String,
    #[serde(rename = "actionDigest")]
    pub action_digest: String,
    #[serde(rename = "verificationCode")]
    pub verification_code: String,
    pub method: String,
    pub path: String,
    #[serde(rename = "bodyHash")]
    pub body_hash: String,
    pub scope: String,
    pub summary: ActionSummary,
    pub status: ApprovalStatus,
    #[serde(rename = "createdAt")]
    pub created_at: i64,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
    #[serde(rename = "decidedAt", skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    #[serde(
        rename = "decidedCredentialId",
        skip_serializing_if = "Option::is_none"
    )]
    pub decided_credential_id: Option<String>,
    #[serde(rename = "approvalProof", skip_serializing_if = "Option::is_none")]
    pub approval_proof: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequiredPayload {
    pub error: String,
    #[serde(rename = "approvalId")]
    pub approval_id: String,
    #[serde(rename = "approvalUrl")]
    pub approval_url: String,
    #[serde(rename = "verificationCode")]
    pub verification_code: String,
    #[serde(rename = "actionDigest")]
    pub action_digest: String,
    pub summary: ActionSummary,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
    #[serde(rename = "pollUrl")]
    pub poll_url: String,
    #[serde(rename = "eventsUrl", skip_serializing_if = "Option::is_none")]
    pub events_url: Option<String>,
    #[serde(rename = "retryAfterMs")]
    pub retry_after_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalProofRecord {
    #[serde(rename = "proofHash")]
    pub proof_hash: String,
    #[serde(rename = "approvalId")]
    pub approval_id: String,
    #[serde(rename = "actionDigest")]
    pub action_digest: String,
    #[serde(rename = "agentJkt")]
    pub agent_jkt: String,
    #[serde(rename = "idempotencyKey")]
    pub idempotency_key: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: i64,
    #[serde(rename = "consumedAt", skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    #[serde(rename = "credentialId")]
    pub credential_id: String,
    pub subject: String,
    #[serde(rename = "rpId")]
    pub rp_id: String,
    pub alg: CoseAlgorithm,
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: PublicJwk,
    #[serde(rename = "signCount")]
    pub sign_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(rename = "createdAt")]
    pub created_at: i64,
    #[serde(rename = "lastUsedAt", skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}
