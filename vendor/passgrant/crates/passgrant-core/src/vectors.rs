use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::base64url::{base64url_decode, base64url_encode};
use crate::crypto::{
    compute_action_digest, compute_jwk_thumbprint, compute_mandate_digest,
    derive_verification_code, mandate_signing_input, verify_with_public_jwk, AgentKeyPair,
};
use crate::dpop::{compute_body_hash, create_dpop_proof, verify_dpop_signature_only};
use crate::error::{PassgrantError, Result};
use crate::jcs::{canonicalize_serializable, canonicalize_value};
use crate::mandate::assert_monotonic_attenuation;
use crate::types::{
    ActionDigestInput, DpopPayload, MandatePayload, PrivateJwk, PublicJwk, RootMandatePayload,
    SubMandatePayload,
};

#[derive(Debug, Clone, Deserialize)]
pub struct JcsVector {
    pub name: String,
    pub input: Value,
    pub canonical: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwkThumbprintVector {
    pub name: String,
    pub jwk: PublicJwk,
    pub jkt: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Ed25519Vector {
    #[serde(rename = "seedHex")]
    pub seed_hex: String,
    #[serde(rename = "publicKeyHex")]
    pub public_key_hex: String,
    #[serde(rename = "privateJwk")]
    pub private_jwk: PrivateJwk,
    #[serde(rename = "publicJwk")]
    pub public_jwk: PublicJwk,
    pub message: String,
    #[serde(rename = "signatureBase64Url")]
    pub signature_base64url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RootMandateVector {
    pub payload: RootMandatePayload,
    #[serde(rename = "canonicalJson")]
    pub canonical_json: String,
    #[serde(rename = "signingInputUtf8")]
    pub signing_input_utf8: String,
    pub digest: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubMandateVector {
    #[serde(rename = "parentPrivateJwk")]
    pub parent_private_jwk: PrivateJwk,
    #[serde(rename = "parentPublicJwk")]
    pub parent_public_jwk: PublicJwk,
    #[serde(rename = "childPrivateJwk")]
    pub child_private_jwk: PrivateJwk,
    #[serde(rename = "childPublicJwk")]
    pub child_public_jwk: PublicJwk,
    pub payload: SubMandatePayload,
    pub digest: String,
    #[serde(rename = "signatureBase64Url")]
    pub signature_base64url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DpopVector {
    #[serde(rename = "signerPrivateJwk")]
    pub signer_private_jwk: PrivateJwk,
    #[serde(rename = "signerPublicJwk")]
    pub signer_public_jwk: PublicJwk,
    pub method: String,
    pub url: String,
    pub body: String,
    #[serde(rename = "bodyHash")]
    pub body_hash: String,
    pub payload: DpopPayload,
    pub proof: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActionVector {
    pub input: ActionDigestInput,
    #[serde(rename = "actionDigest")]
    pub action_digest: String,
    #[serde(rename = "verificationCode")]
    pub verification_code: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConformanceVectors {
    pub version: String,
    pub description: String,
    pub jcs: Vec<JcsVector>,
    #[serde(rename = "jwkThumbprints")]
    pub jwk_thumbprints: Vec<JwkThumbprintVector>,
    pub ed25519: Ed25519Vector,
    #[serde(rename = "rootMandate")]
    pub root_mandate: RootMandateVector,
    #[serde(rename = "subMandate")]
    pub sub_mandate: SubMandateVector,
    pub dpop: DpopVector,
    pub action: ActionVector,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorsReport {
    pub version: String,
    pub jcs_checked: usize,
    pub jwk_thumbprints_checked: usize,
    pub ed25519_ok: bool,
    pub root_mandate_ok: bool,
    pub sub_mandate_ok: bool,
    pub dpop_ok: bool,
    pub action_ok: bool,
}

/// Verifies every single vector in `conformance/vectors.json` byte-for-byte.
pub fn verify_conformance_vectors_str(json_str: &str) -> Result<VectorsReport> {
    let vectors: ConformanceVectors = serde_json::from_str(json_str).map_err(|e| {
        PassgrantError::bad_request(
            "invalid_vectors_json",
            format!("Failed to parse vectors.json: {e}"),
        )
    })?;
    verify_conformance_vectors(&vectors)
}

pub fn verify_conformance_vectors(v: &ConformanceVectors) -> Result<VectorsReport> {
    // 1. JCS vectors
    for item in &v.jcs {
        let got = canonicalize_value(&item.input)?;
        if got != item.canonical {
            return Err(PassgrantError::forbidden(
                "jcs_vector_mismatch",
                format!(
                    "JCS vector '{}' mismatch: expected {}, got {}",
                    item.name, item.canonical, got
                ),
            ));
        }
    }

    // 2. RFC 7638 JWK Thumbprints
    for item in &v.jwk_thumbprints {
        let got = compute_jwk_thumbprint(&item.jwk)?;
        if got != item.jkt {
            return Err(PassgrantError::forbidden(
                "jkt_vector_mismatch",
                format!(
                    "JKT vector '{}' mismatch: expected {}, got {}",
                    item.name, item.jkt, got
                ),
            ));
        }
    }

    // 3. Ed25519 deterministic key derivation, signing, and verification
    let seed_bytes = hex::decode(&v.ed25519.seed_hex)
        .map_err(|e| PassgrantError::bad_request("invalid_hex", format!("Invalid seedHex: {e}")))?;
    let seed_arr: [u8; 32] = seed_bytes.try_into().map_err(|_| {
        PassgrantError::bad_request("invalid_seed", "Ed25519 seedHex must decode to 32 bytes")
    })?;
    let from_seed = AgentKeyPair::from_ed25519_seed(&seed_arr)?;
    let from_jwk = AgentKeyPair::from_private_jwk(&v.ed25519.private_jwk)?;
    if from_seed.public_jwk() != &v.ed25519.public_jwk
        || from_jwk.public_jwk() != &v.ed25519.public_jwk
    {
        return Err(PassgrantError::forbidden(
            "ed25519_pubkey_mismatch",
            "Derived Ed25519 public JWK does not match vector",
        ));
    }
    let pub_hex = hex::encode(base64url_decode(&from_seed.public_jwk().x)?);
    if pub_hex != v.ed25519.public_key_hex {
        return Err(PassgrantError::forbidden(
            "ed25519_pubkey_hex_mismatch",
            "Derived Ed25519 publicKeyHex does not match vector",
        ));
    }
    let sig = from_jwk.sign(v.ed25519.message.as_bytes())?;
    let sig_b64 = base64url_encode(&sig);
    if sig_b64 != v.ed25519.signature_base64url {
        return Err(PassgrantError::forbidden(
            "ed25519_sig_mismatch",
            format!(
                "Ed25519 signature mismatch: expected {}, got {}",
                v.ed25519.signature_base64url, sig_b64
            ),
        ));
    }
    if !verify_with_public_jwk(&v.ed25519.public_jwk, &sig, v.ed25519.message.as_bytes())? {
        return Err(PassgrantError::forbidden(
            "ed25519_verify_failed",
            "Ed25519 vector verification failed",
        ));
    }

    // 4. Root Mandate canonical JSON, signing input, and digest
    let root_payload = MandatePayload::Root(v.root_mandate.payload.clone());
    let root_canonical = canonicalize_serializable(&root_payload)?;
    if root_canonical != v.root_mandate.canonical_json {
        return Err(PassgrantError::forbidden(
            "root_mandate_jcs_mismatch",
            "Root Mandate canonical JSON mismatch",
        ));
    }
    let root_signing = String::from_utf8(mandate_signing_input(&root_payload)?).map_err(|_| {
        PassgrantError::bad_request("invalid_utf8", "Non-UTF-8 mandate signing input")
    })?;
    if root_signing != v.root_mandate.signing_input_utf8 {
        return Err(PassgrantError::forbidden(
            "root_mandate_signing_input_mismatch",
            "Root Mandate signingInputUtf8 mismatch",
        ));
    }
    let root_digest = compute_mandate_digest(&root_payload)?;
    if root_digest != v.root_mandate.digest {
        return Err(PassgrantError::forbidden(
            "root_mandate_digest_mismatch",
            "Root Mandate digest mismatch",
        ));
    }

    // 5. Sub-Mandate monotonic attenuation, digest, and Ed25519 signature
    assert_monotonic_attenuation(
        &root_payload,
        &v.sub_mandate.payload,
        v.root_mandate.payload.max_depth,
    )?;
    let sub_payload = MandatePayload::Sub(v.sub_mandate.payload.clone());
    let sub_digest = compute_mandate_digest(&sub_payload)?;
    if sub_digest != v.sub_mandate.digest {
        return Err(PassgrantError::forbidden(
            "sub_mandate_digest_mismatch",
            "Sub-Mandate digest mismatch",
        ));
    }
    let parent_pair = AgentKeyPair::from_private_jwk(&v.sub_mandate.parent_private_jwk)?;
    let sub_signing = mandate_signing_input(&sub_payload)?;
    let sub_sig = parent_pair.sign(&sub_signing)?;
    if base64url_encode(&sub_sig) != v.sub_mandate.signature_base64url {
        return Err(PassgrantError::forbidden(
            "sub_mandate_sig_mismatch",
            "Sub-Mandate signature mismatch",
        ));
    }
    let vec_sub_sig = base64url_decode(&v.sub_mandate.signature_base64url)?;
    if !verify_with_public_jwk(&v.sub_mandate.parent_public_jwk, &vec_sub_sig, &sub_signing)? {
        return Err(PassgrantError::forbidden(
            "sub_mandate_verify_failed",
            "Sub-Mandate vector verification failed",
        ));
    }

    // 6. DPoP proof deterministic generation and verification
    let body_hash = compute_body_hash(Some(v.dpop.body.as_bytes()));
    if body_hash != v.dpop.body_hash {
        return Err(PassgrantError::forbidden(
            "dpop_body_hash_mismatch",
            "DPoP vector bodyHash mismatch",
        ));
    }
    let dpop_pair = AgentKeyPair::from_private_jwk(&v.dpop.signer_private_jwk)?;
    let (proof, payload) = create_dpop_proof(crate::dpop::CreateDpopParams {
        key_pair: &dpop_pair,
        method: &v.dpop.method,
        url: &v.dpop.url,
        body: Some(v.dpop.body.as_bytes()),
        iat: v.dpop.payload.iat,
        jti: Some(v.dpop.payload.jti.clone()),
    })?;
    if payload != v.dpop.payload || proof != v.dpop.proof {
        return Err(PassgrantError::forbidden(
            "dpop_proof_mismatch",
            "DPoP vector proof mismatch",
        ));
    }
    let (dpop_ok, parsed_dpop) =
        verify_dpop_signature_only(&v.dpop.proof, &v.dpop.signer_public_jwk)?;
    if !dpop_ok || parsed_dpop != v.dpop.payload {
        return Err(PassgrantError::forbidden(
            "dpop_verify_failed",
            "DPoP vector verification failed",
        ));
    }

    // 7. ActionDigest & VerificationCode
    let action_digest = compute_action_digest(&v.action.input)?;
    if action_digest != v.action.action_digest {
        return Err(PassgrantError::forbidden(
            "action_digest_mismatch",
            "ActionDigest vector mismatch",
        ));
    }
    let vcode = derive_verification_code(&action_digest);
    if vcode != v.action.verification_code {
        return Err(PassgrantError::forbidden(
            "verification_code_mismatch",
            "VerificationCode vector mismatch",
        ));
    }

    Ok(VectorsReport {
        version: v.version.clone(),
        jcs_checked: v.jcs.len(),
        jwk_thumbprints_checked: v.jwk_thumbprints.len(),
        ed25519_ok: true,
        root_mandate_ok: true,
        sub_mandate_ok: true,
        dpop_ok: true,
        action_ok: true,
    })
}
