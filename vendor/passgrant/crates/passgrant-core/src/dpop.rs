use url::Url;

use crate::base64url::{base64url_decode, base64url_encode};
use crate::crypto::{
    random_id, sha256_base64url, verify_with_public_jwk, AgentKeyPair, DOMAIN_DPOP_V1,
};
use crate::error::{PassgrantError, Result};
use crate::jcs::canonicalize_serializable;
use crate::store::JtiStore;
use crate::types::{DpopPayload, PublicJwk};

pub const DEFAULT_DPOP_MAX_AGE_SECONDS: i64 = 60;
pub const DEFAULT_DPOP_CLOCK_SKEW_SECONDS: i64 = 15;

/// Normalizes a URL for DPoP `htu`: strips `#fragment`, preserves origin + path + query.
pub fn normalize_htu(raw_url: &str) -> Result<String> {
    let mut parsed = Url::parse(raw_url).map_err(|e| {
        PassgrantError::bad_request(
            "invalid_url",
            format!("Invalid DPoP htu URL '{raw_url}': {e}"),
        )
    })?;
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

/// Computes unpadded base64url SHA-256 of raw HTTP request body bytes (empty body hashes 0 bytes).
pub fn compute_body_hash(body: Option<&[u8]>) -> String {
    sha256_base64url(body.unwrap_or(&[]))
}

pub fn dpop_signing_input(payload: &DpopPayload) -> Result<Vec<u8>> {
    let canonical = canonicalize_serializable(payload)?;
    Ok(format!("{DOMAIN_DPOP_V1}{canonical}").into_bytes())
}

pub struct CreateDpopParams<'a> {
    pub key_pair: &'a AgentKeyPair,
    pub method: &'a str,
    pub url: &'a str,
    pub body: Option<&'a [u8]>,
    pub iat: i64,
    pub jti: Option<String>,
}

/// Creates a compact sender-constrained DPoP proof: `<base64url(JCS(payload))>.<base64url(sig)>`.
pub fn create_dpop_proof(params: CreateDpopParams<'_>) -> Result<(String, DpopPayload)> {
    let payload = DpopPayload {
        htm: params.method.to_uppercase(),
        htu: normalize_htu(params.url)?,
        iat: params.iat,
        jti: params.jti.unwrap_or_else(|| random_id("jti", 16)),
        body_hash: compute_body_hash(params.body),
    };
    let canonical = canonicalize_serializable(&payload)?;
    let signing_bytes = format!("{DOMAIN_DPOP_V1}{canonical}").into_bytes();
    let signature = params.key_pair.sign(&signing_bytes)?;
    let proof = format!(
        "{}.{}",
        base64url_encode(canonical.as_bytes()),
        base64url_encode(&signature)
    );
    Ok((proof, payload))
}

pub struct VerifyDpopParams<'a, J: JtiStore> {
    pub proof: &'a str,
    pub expected_method: &'a str,
    pub expected_url: &'a str,
    pub expected_body_hash: &'a str,
    pub public_jwk: &'a PublicJwk,
    pub agent_jkt: &'a str,
    pub jti_store: &'a mut J,
    pub now: i64,
    pub max_age_seconds: i64,
    pub clock_skew_seconds: i64,
}

/// Verifies a DPoP proof (`htm`, `htu`, `bodyHash`, freshness, signature, and atomic `jti` replay).
pub fn verify_dpop_proof<J: JtiStore>(params: VerifyDpopParams<'_, J>) -> Result<DpopPayload> {
    let parts: Vec<&str> = params.proof.trim().split('.').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(PassgrantError::unauthorized(
            "invalid_dpop",
            "Malformed DPoP proof format",
        ));
    }

    let payload_bytes = base64url_decode(parts[0])
        .map_err(|_| PassgrantError::unauthorized("invalid_dpop", "Malformed DPoP payload"))?;
    let payload: DpopPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| PassgrantError::unauthorized("invalid_dpop", "Malformed DPoP payload"))?;
    if payload.jti.len() < 8 {
        return Err(PassgrantError::unauthorized(
            "invalid_dpop",
            "DPoP jti must be at least 8 characters",
        ));
    }

    if !payload.htm.eq_ignore_ascii_case(params.expected_method) {
        return Err(PassgrantError::unauthorized(
            "dpop_method_mismatch",
            "DPoP htm does not match HTTP method",
        ));
    }
    let normalized_expected = normalize_htu(params.expected_url)?;
    let normalized_actual = normalize_htu(&payload.htu)
        .map_err(|_| PassgrantError::unauthorized("dpop_htu_mismatch", "Invalid DPoP htu URL"))?;
    if normalized_actual != normalized_expected {
        return Err(PassgrantError::unauthorized(
            "dpop_htu_mismatch",
            "DPoP htu does not match request URL",
        ));
    }
    if payload.body_hash != params.expected_body_hash {
        return Err(PassgrantError::unauthorized(
            "dpop_body_hash_mismatch",
            "DPoP bodyHash does not match request body",
        ));
    }
    if payload.iat > params.now + params.clock_skew_seconds {
        return Err(PassgrantError::unauthorized(
            "dpop_future_iat",
            "DPoP iat is too far in the future",
        ));
    }
    if params.now - payload.iat > params.max_age_seconds {
        return Err(PassgrantError::unauthorized(
            "dpop_expired",
            "DPoP proof has expired",
        ));
    }

    let sig_bytes = base64url_decode(parts[1]).map_err(|_| {
        PassgrantError::unauthorized("dpop_invalid_signature", "Invalid DPoP signature encoding")
    })?;
    let signing_bytes = dpop_signing_input(&payload)?;
    if !verify_with_public_jwk(params.public_jwk, &sig_bytes, &signing_bytes)? {
        return Err(PassgrantError::unauthorized(
            "dpop_invalid_signature",
            "DPoP signature verification failed",
        ));
    }

    let jti_key = format!("{}:{}", params.agent_jkt, payload.jti);
    let expires_at = payload.iat + params.max_age_seconds + params.clock_skew_seconds;
    if !params
        .jti_store
        .consume_jti(&jti_key, expires_at, params.now)
    {
        return Err(PassgrantError::unauthorized(
            "dpop_replay",
            "DPoP jti replay detected",
        ));
    }

    Ok(payload)
}

/// Stateless signature-only check for DPoP proofs (used by offline conformance checks).
pub fn verify_dpop_signature_only(
    proof: &str,
    public_jwk: &PublicJwk,
) -> Result<(bool, DpopPayload)> {
    let parts: Vec<&str> = proof.trim().split('.').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(PassgrantError::unauthorized(
            "invalid_dpop",
            "Malformed DPoP proof format",
        ));
    }
    let payload_bytes = base64url_decode(parts[0])?;
    let payload: DpopPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| PassgrantError::unauthorized("invalid_dpop", "Malformed DPoP payload"))?;
    let sig_bytes = base64url_decode(parts[1])?;
    let signing_bytes = dpop_signing_input(&payload)?;
    let ok = verify_with_public_jwk(public_jwk, &sig_bytes, &signing_bytes)?;
    Ok((ok, payload))
}
