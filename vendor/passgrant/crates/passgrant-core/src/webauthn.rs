use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{signature::Verifier as _, Signature as P256Signature};
use serde::Deserialize;

use crate::base64url::{
    base64url_decode, base64url_encode, constant_time_eq, constant_time_str_eq,
};
use crate::crypto::{p256_verifying_key_from_jwk, sha256, AgentKeyPair};
use crate::error::{PassgrantError, Result};
use crate::types::{CoseAlgorithm, StoredCredential, WebAuthnAssertionPayload};

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub credential_id: String,
    pub sign_count: u32,
    pub user_present: bool,
    pub user_verified: bool,
    pub rp_id_hash: [u8; 32],
}

#[derive(Debug, Deserialize)]
struct ParsedClientData {
    #[serde(rename = "type")]
    client_type: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin")]
    cross_origin: Option<bool>,
}

fn parse_client_data(bytes: &[u8]) -> Result<ParsedClientData> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        PassgrantError::bad_request("invalid_client_data", "Invalid UTF-8 in clientDataJSON")
    })?;
    let parsed: ParsedClientData = serde_json::from_str(text).map_err(|_| {
        PassgrantError::bad_request("invalid_client_data", "Malformed WebAuthn clientDataJSON")
    })?;
    if parsed.cross_origin == Some(true) {
        return Err(PassgrantError::forbidden(
            "cross_origin_not_allowed",
            "Cross-origin WebAuthn is not allowed",
        ));
    }
    Ok(parsed)
}

fn parse_auth_data_header(auth_data: &[u8]) -> Result<([u8; 32], u8, u32)> {
    if auth_data.len() < 37 {
        return Err(PassgrantError::bad_request(
            "invalid_auth_data",
            "authenticatorData is shorter than 37 bytes",
        ));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&auth_data[0..32]);
    let flags = auth_data[32];
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    Ok((rp_id_hash, flags, sign_count))
}

/// Strict ASN.1 DER ECDSA signature -> 64-byte IEEE P1363 (`r || s`) converter for P-256.
pub fn der_to_p1363(der: &[u8]) -> Result<[u8; 64]> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err(PassgrantError::forbidden(
            "invalid_signature",
            "Invalid DER ECDSA signature header",
        ));
    }
    let mut offset = 1usize;
    let mut seq_len = usize::from(der[offset]);
    offset += 1;
    if (seq_len & 0x80) != 0 {
        let len_bytes = seq_len & 0x7f;
        if len_bytes == 0 || len_bytes > 2 || offset + len_bytes > der.len() {
            return Err(PassgrantError::forbidden(
                "invalid_signature",
                "Invalid DER sequence length",
            ));
        }
        seq_len = 0;
        for _ in 0..len_bytes {
            seq_len = (seq_len << 8) | usize::from(der[offset]);
            offset += 1;
        }
    }
    if offset + seq_len != der.len() {
        return Err(PassgrantError::forbidden(
            "invalid_signature",
            "DER signature length mismatch",
        ));
    }

    let read_int = |offset: &mut usize| -> Result<[u8; 32]> {
        if *offset >= der.len() || der[*offset] != 0x02 {
            return Err(PassgrantError::forbidden(
                "invalid_signature",
                "Expected DER INTEGER tag",
            ));
        }
        *offset += 1;
        if *offset >= der.len() {
            return Err(PassgrantError::forbidden(
                "invalid_signature",
                "Truncated DER INTEGER length",
            ));
        }
        let len = usize::from(der[*offset]);
        *offset += 1;
        if len == 0 || *offset + len > der.len() {
            return Err(PassgrantError::forbidden(
                "invalid_signature",
                "Invalid DER INTEGER length",
            ));
        }
        let mut slice = &der[*offset..*offset + len];
        *offset += len;

        // Strip single canonical positive-sign leading zero byte
        if slice.len() > 1 && slice[0] == 0x00 {
            if (slice[1] & 0x80) == 0 {
                return Err(PassgrantError::forbidden(
                    "invalid_signature",
                    "Non-canonical DER integer padding",
                ));
            }
            slice = &slice[1..];
        }
        if slice.len() > 32 {
            return Err(PassgrantError::forbidden(
                "invalid_signature",
                "DER integer exceeds P-256 field size",
            ));
        }
        let mut padded = [0u8; 32];
        padded[32 - slice.len()..].copy_from_slice(slice);
        Ok(padded)
    };

    let r = read_int(&mut offset)?;
    let s = read_int(&mut offset)?;
    if offset != der.len() {
        return Err(PassgrantError::forbidden(
            "invalid_signature",
            "Trailing bytes in DER ECDSA signature",
        ));
    }
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&r);
    out[32..64].copy_from_slice(&s);
    Ok(out)
}

/// Converts a 64-byte IEEE P1363 P-256 ECDSA signature (`r || s`) to canonical ASN.1 DER.
pub fn p1363_to_der(raw: &[u8; 64]) -> Vec<u8> {
    let encode_int = |bytes: &[u8]| -> Vec<u8> {
        let mut start = 0usize;
        while start < bytes.len() - 1 && bytes[start] == 0 {
            start += 1;
        }
        let trimmed = &bytes[start..];
        let mut out = Vec::with_capacity(trimmed.len() + 3);
        out.push(0x02);
        if (trimmed[0] & 0x80) != 0 {
            out.push((trimmed.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(trimmed.len() as u8);
        }
        out.extend_from_slice(trimmed);
        out
    };
    let r_der = encode_int(&raw[0..32]);
    let s_der = encode_int(&raw[32..64]);
    let seq_len = r_der.len() + s_der.len();
    let mut der = Vec::with_capacity(seq_len + 2);
    der.push(0x30);
    der.push(seq_len as u8);
    der.extend_from_slice(&r_der);
    der.extend_from_slice(&s_der);
    der
}

/// Optional signCount verification hook invoked after cryptographic assertion verification.
pub type SignCountHook<'a> = &'a mut dyn FnMut(&StoredCredential, u32) -> Result<()>;

pub struct VerifyAssertionParams<'a> {
    pub assertion: &'a WebAuthnAssertionPayload,
    pub credential: &'a StoredCredential,
    pub expected_challenge: &'a str,
    pub expected_rp_id: &'a str,
    pub expected_origins: &'a [String],
}

/// Verifies a real cryptographic WebAuthn assertion (ES256 P-256 DER or raw 64-byte P1363,
/// or EdDSA Ed25519), strictly enforcing:
/// - `credentialId` and `rpId` binding
/// - `clientDataJSON.type == "webauthn.get"` and `crossOrigin != true`
/// - `origin` allowlist
/// - constant-time `challenge` equality
/// - `authenticatorData.rpIdHash == SHA-256(rpId)`
/// - `UP=1` and `UV=1`
/// - `signCount` monotonic check (when either stored or asserted signCount > 0)
pub fn verify_webauthn_assertion(params: &VerifyAssertionParams<'_>) -> Result<VerifiedAssertion> {
    verify_webauthn_assertion_with_hook(params, None)
}

/// Same as `verify_webauthn_assertion`, plus an optional custom `sign_count_hook`.
pub fn verify_webauthn_assertion_with_hook(
    params: &VerifyAssertionParams<'_>,
    sign_count_hook: Option<SignCountHook<'_>>,
) -> Result<VerifiedAssertion> {
    if params.assertion.credential_id != params.credential.credential_id {
        return Err(PassgrantError::forbidden(
            "credential_mismatch",
            "Credential ID mismatch",
        ));
    }
    if params.credential.rp_id != params.expected_rp_id {
        return Err(PassgrantError::forbidden(
            "rpid_mismatch",
            "Credential rpId mismatch",
        ));
    }

    let client_data_bytes = base64url_decode(&params.assertion.client_data_json)?;
    let client_data = parse_client_data(&client_data_bytes)?;

    if client_data.client_type != "webauthn.get" {
        return Err(PassgrantError::bad_request(
            "invalid_client_data_type",
            "Expected webauthn.get",
        ));
    }
    if !constant_time_str_eq(&client_data.challenge, params.expected_challenge) {
        return Err(PassgrantError::forbidden(
            "challenge_mismatch",
            "WebAuthn challenge mismatch",
        ));
    }
    if !params
        .expected_origins
        .iter()
        .any(|o| o == &client_data.origin)
    {
        return Err(PassgrantError::forbidden(
            "origin_mismatch",
            format!("Origin {} not allowed", client_data.origin),
        ));
    }

    let auth_data = base64url_decode(&params.assertion.authenticator_data)?;
    let (rp_id_hash, flags, sign_count) = parse_auth_data_header(&auth_data)?;

    let expected_rp_id_hash = sha256(params.expected_rp_id.as_bytes());
    if !constant_time_eq(&rp_id_hash, &expected_rp_id_hash) {
        return Err(PassgrantError::forbidden(
            "rpid_mismatch",
            "WebAuthn rpIdHash mismatch",
        ));
    }

    let user_present = (flags & FLAG_UP) != 0;
    let user_verified = (flags & FLAG_UV) != 0;
    if !user_present {
        return Err(PassgrantError::forbidden(
            "up_required",
            "User Presence (UP=1) is required",
        ));
    }
    if !user_verified {
        return Err(PassgrantError::forbidden(
            "uv_required",
            "User Verification (UV=1) is required",
        ));
    }

    if (params.credential.sign_count > 0 || sign_count > 0)
        && sign_count <= params.credential.sign_count
    {
        return Err(PassgrantError::forbidden(
            "sign_count_regression",
            format!(
                "Authenticator signCount regression: {sign_count} <= {}",
                params.credential.sign_count
            ),
        ));
    }

    let client_data_hash = sha256(&client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let raw_sig = base64url_decode(&params.assertion.signature)?;

    let valid = match params.credential.alg {
        CoseAlgorithm::Es256 => {
            let verifying_key = p256_verifying_key_from_jwk(&params.credential.public_key_jwk)?;
            // Accept both standard WebAuthn ASN.1 DER and raw 64-byte IEEE P1363 signatures.
            let p1363_bytes: [u8; 64] = if raw_sig.len() == 64 && raw_sig[0] != 0x30 {
                raw_sig.as_slice().try_into().map_err(|_| {
                    PassgrantError::forbidden("invalid_signature", "Invalid raw P-256 signature")
                })?
            } else {
                der_to_p1363(&raw_sig)?
            };
            let sig = P256Signature::from_slice(&p1363_bytes).map_err(|_| {
                PassgrantError::forbidden("invalid_signature", "Malformed P-256 ECDSA signature")
            })?;
            verifying_key.verify(&signed_data, &sig).is_ok()
        }
        CoseAlgorithm::EdDsa => {
            if params.credential.public_key_jwk.kty != "OKP"
                || params.credential.public_key_jwk.crv != "Ed25519"
            {
                return Err(PassgrantError::forbidden(
                    "unsupported_cose_alg",
                    "Credential algorithm mismatch",
                ));
            }
            if raw_sig.len() != 64 {
                return Err(PassgrantError::forbidden(
                    "invalid_signature",
                    "EdDSA signature must be 64 bytes",
                ));
            }
            let pub_bytes = base64url_decode(&params.credential.public_key_jwk.x)?;
            let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
                PassgrantError::bad_request(
                    "invalid_public_jwk",
                    "Ed25519 public key must be 32 bytes",
                )
            })?;
            let verifying_key = Ed25519VerifyingKey::from_bytes(&pub_arr).map_err(|_| {
                PassgrantError::bad_request("invalid_public_jwk", "Invalid Ed25519 public key")
            })?;
            let sig_arr: [u8; 64] = raw_sig.as_slice().try_into().map_err(|_| {
                PassgrantError::forbidden("invalid_signature", "EdDSA signature must be 64 bytes")
            })?;
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            verifying_key.verify_strict(&signed_data, &sig).is_ok()
        }
    };

    if !valid {
        return Err(PassgrantError::forbidden(
            "invalid_signature",
            "WebAuthn signature verification failed",
        ));
    }

    if let Some(hook) = sign_count_hook {
        hook(params.credential, sign_count)?;
    }

    Ok(VerifiedAssertion {
        credential_id: params.credential.credential_id.clone(),
        sign_count,
        user_present,
        user_verified,
        rp_id_hash,
    })
}

/// Helper to create a real cryptographically signed WebAuthn assertion (for tests & simulators).
#[allow(clippy::too_many_arguments)]
pub fn sign_webauthn_assertion(
    key_pair: &AgentKeyPair,
    credential_id: &str,
    rp_id: &str,
    origin: &str,
    challenge: &str,
    flags: u8,
    sign_count: u32,
    der_encode_es256: bool,
) -> Result<WebAuthnAssertionPayload> {
    let client_data_json = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();
    let client_data_bytes = client_data_json.into_bytes();

    let rp_id_hash = sha256(rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let client_data_hash = sha256(&client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let raw_sig = key_pair.sign(&signed_data)?;
    let sig_bytes =
        if der_encode_es256 && key_pair.algorithm() == crate::types::AgentKeyAlgorithm::ES256 {
            let arr: [u8; 64] = raw_sig.try_into().map_err(|_| {
                PassgrantError::bad_request("invalid_signature", "Expected 64-byte P-256 signature")
            })?;
            p1363_to_der(&arr)
        } else {
            raw_sig
        };

    Ok(WebAuthnAssertionPayload {
        credential_id: credential_id.to_string(),
        client_data_json: base64url_encode(&client_data_bytes),
        authenticator_data: base64url_encode(&auth_data),
        signature: base64url_encode(&sig_bytes),
        user_handle: None,
    })
}
