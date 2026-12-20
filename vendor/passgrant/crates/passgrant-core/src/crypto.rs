use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, SigningKey as P256SigningKey,
    VerifyingKey as P256VerifyingKey,
};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::base64url::{base64url_decode, base64url_encode};
use crate::error::{PassgrantError, Result};
use crate::jcs::{canonicalize_serializable, canonicalize_value};
use crate::types::{ActionDigestInput, AgentKeyAlgorithm, MandatePayload, PrivateJwk, PublicJwk};

/// Domain separation prefixes per SPEC.md Section 2.1.
pub const DOMAIN_MANDATE_V1: &str = "passgrant:mandate:v1:";
pub const DOMAIN_ACTION_V1: &str = "passgrant:action:v1:";
pub const DOMAIN_DPOP_V1: &str = "passgrant:dpop:v1:";
pub const DOMAIN_VCODE_V1: &str = "passgrant:vcode:v1:";
pub const DOMAIN_REVOKE_V1: &str = "passgrant:revoke:v1:";

const VCODE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn sha256_base64url(data: &[u8]) -> String {
    base64url_encode(&sha256(data))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn random_id(prefix: &str, byte_length: usize) -> String {
    format!("{prefix}_{}", base64url_encode(&random_bytes(byte_length)))
}

/// Computes the RFC 7638 SHA-256 JWK Thumbprint (unpadded base64url)
/// for OKP (Ed25519) and EC (P-256) public keys.
pub fn compute_jwk_thumbprint(jwk: &PublicJwk) -> Result<String> {
    let canonical = match jwk.kty.as_str() {
        "OKP" => {
            if jwk.crv.is_empty() || jwk.x.is_empty() {
                return Err(PassgrantError::bad_request(
                    "invalid_jwk",
                    "Invalid OKP JWK: missing crv or x",
                ));
            }
            canonicalize_value(&json!({
                "crv": jwk.crv,
                "kty": "OKP",
                "x": jwk.x,
            }))?
        }
        "EC" => {
            let y = jwk.y.as_deref().filter(|v| !v.is_empty()).ok_or_else(|| {
                PassgrantError::bad_request("invalid_jwk", "Invalid EC JWK: missing y")
            })?;
            if jwk.crv.is_empty() || jwk.x.is_empty() {
                return Err(PassgrantError::bad_request(
                    "invalid_jwk",
                    "Invalid EC JWK: missing crv or x",
                ));
            }
            canonicalize_value(&json!({
                "crv": jwk.crv,
                "kty": "EC",
                "x": jwk.x,
                "y": y,
            }))?
        }
        other => {
            return Err(PassgrantError::bad_request(
                "unsupported_jwk",
                format!("Unsupported JWK kty for thumbprint: {other}"),
            ));
        }
    };
    Ok(sha256_base64url(canonical.as_bytes()))
}

#[derive(Zeroize, ZeroizeOnDrop)]
enum PrivateKeyMaterial {
    Ed25519([u8; 32]),
    Es256([u8; 32]),
}

/// Agent signing keypair holding secret key bytes in zeroized memory.
pub struct AgentKeyPair {
    algorithm: AgentKeyAlgorithm,
    secret: PrivateKeyMaterial,
    public_jwk: PublicJwk,
    jkt: String,
}

impl std::fmt::Debug for AgentKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentKeyPair")
            .field("algorithm", &self.algorithm)
            .field("jkt", &self.jkt)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl AgentKeyPair {
    pub fn generate(algorithm: AgentKeyAlgorithm) -> Result<Self> {
        match algorithm {
            AgentKeyAlgorithm::Ed25519 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut *seed);
                Self::from_ed25519_seed(&seed)
            }
            AgentKeyAlgorithm::ES256 => {
                let signing_key = P256SigningKey::random(&mut OsRng);
                let scalar_bytes = Zeroizing::new(signing_key.to_bytes());
                let mut raw = [0u8; 32];
                raw.copy_from_slice(&scalar_bytes);
                let result = Self::from_p256_secret_bytes(&raw);
                raw.zeroize();
                result
            }
        }
    }

    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Result<Self> {
        let signing_key = Ed25519SigningKey::from_bytes(seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let public_jwk = PublicJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: base64url_encode(&pub_bytes),
            y: None,
            alg: None,
        };
        let jkt = compute_jwk_thumbprint(&public_jwk)?;
        Ok(Self {
            algorithm: AgentKeyAlgorithm::Ed25519,
            secret: PrivateKeyMaterial::Ed25519(*seed),
            public_jwk,
            jkt,
        })
    }

    pub fn from_p256_secret_bytes(secret_bytes: &[u8; 32]) -> Result<Self> {
        let signing_key = P256SigningKey::from_slice(secret_bytes).map_err(|e| {
            PassgrantError::bad_request(
                "invalid_p256_key",
                format!("Invalid P-256 private scalar: {e}"),
            )
        })?;
        let verifying_key = signing_key.verifying_key();
        let encoded = verifying_key.to_encoded_point(false);
        let x = encoded.x().ok_or_else(|| {
            PassgrantError::bad_request("invalid_p256_key", "Missing P-256 X coordinate")
        })?;
        let y = encoded.y().ok_or_else(|| {
            PassgrantError::bad_request("invalid_p256_key", "Missing P-256 Y coordinate")
        })?;
        let public_jwk = PublicJwk {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: base64url_encode(x.as_ref()),
            y: Some(base64url_encode(y.as_ref())),
            alg: None,
        };
        let jkt = compute_jwk_thumbprint(&public_jwk)?;
        Ok(Self {
            algorithm: AgentKeyAlgorithm::ES256,
            secret: PrivateKeyMaterial::Es256(*secret_bytes),
            public_jwk,
            jkt,
        })
    }

    pub fn from_private_jwk(jwk: &PrivateJwk) -> Result<Self> {
        match (jwk.kty.as_str(), jwk.crv.as_str()) {
            ("OKP", "Ed25519") => {
                let d_bytes = Zeroizing::new(base64url_decode(&jwk.d)?);
                if d_bytes.len() != 32 {
                    return Err(PassgrantError::bad_request(
                        "invalid_ed25519_key",
                        "Ed25519 private key 'd' must be 32 bytes",
                    ));
                }
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&d_bytes);
                let pair = Self::from_ed25519_seed(&seed)?;
                if !jwk.x.is_empty() && jwk.x != pair.public_jwk.x {
                    return Err(PassgrantError::bad_request(
                        "key_mismatch",
                        "Private JWK 'x' does not match derived Ed25519 public key",
                    ));
                }
                Ok(pair)
            }
            ("EC", "P-256") => {
                let d_bytes = Zeroizing::new(base64url_decode(&jwk.d)?);
                if d_bytes.len() != 32 {
                    return Err(PassgrantError::bad_request(
                        "invalid_p256_key",
                        "P-256 private key 'd' must be 32 bytes",
                    ));
                }
                let mut scalar = Zeroizing::new([0u8; 32]);
                scalar.copy_from_slice(&d_bytes);
                let pair = Self::from_p256_secret_bytes(&scalar)?;
                if !jwk.x.is_empty() && jwk.x != pair.public_jwk.x {
                    return Err(PassgrantError::bad_request(
                        "key_mismatch",
                        "Private JWK 'x' does not match derived P-256 public key",
                    ));
                }
                if let Some(ref y) = jwk.y {
                    if pair.public_jwk.y.as_deref() != Some(y.as_str()) {
                        return Err(PassgrantError::bad_request(
                            "key_mismatch",
                            "Private JWK 'y' does not match derived P-256 public key",
                        ));
                    }
                }
                Ok(pair)
            }
            (kty, crv) => Err(PassgrantError::bad_request(
                "unsupported_private_jwk",
                format!("Unsupported private JWK: kty={kty} crv={crv}"),
            )),
        }
    }

    pub fn algorithm(&self) -> AgentKeyAlgorithm {
        self.algorithm
    }

    pub fn public_jwk(&self) -> &PublicJwk {
        &self.public_jwk
    }

    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    pub fn to_private_jwk(&self) -> PrivateJwk {
        let d = match &self.secret {
            PrivateKeyMaterial::Ed25519(seed) => base64url_encode(seed),
            PrivateKeyMaterial::Es256(scalar) => base64url_encode(scalar),
        };
        PrivateJwk {
            kty: self.public_jwk.kty.clone(),
            crv: self.public_jwk.crv.clone(),
            x: self.public_jwk.x.clone(),
            y: self.public_jwk.y.clone(),
            d,
            alg: None,
        }
    }

    /// Signs `message` producing raw 64-byte signature (Ed25519 or P-256 IEEE P1363 `r || s`).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match &self.secret {
            PrivateKeyMaterial::Ed25519(seed) => {
                let signing_key = Ed25519SigningKey::from_bytes(seed);
                let sig: Ed25519Signature = signing_key.sign(message);
                Ok(sig.to_bytes().to_vec())
            }
            PrivateKeyMaterial::Es256(scalar) => {
                let signing_key = P256SigningKey::from_slice(scalar).map_err(|e| {
                    PassgrantError::bad_request(
                        "invalid_p256_key",
                        format!("P-256 signing error: {e}"),
                    )
                })?;
                let sig: P256Signature = signing_key.sign(message);
                Ok(sig.to_bytes().to_vec())
            }
        }
    }
}

/// Verifies a raw 64-byte signature (Ed25519 or P-256 IEEE P1363 `r || s`) against `public_jwk`.
pub fn verify_with_public_jwk(
    public_jwk: &PublicJwk,
    signature: &[u8],
    message: &[u8],
) -> Result<bool> {
    match (public_jwk.kty.as_str(), public_jwk.crv.as_str()) {
        ("OKP", "Ed25519") => {
            if signature.len() != 64 {
                return Ok(false);
            }
            let pub_bytes = base64url_decode(&public_jwk.x)?;
            let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| {
                PassgrantError::bad_request(
                    "invalid_public_jwk",
                    "Ed25519 public key 'x' must be 32 bytes",
                )
            })?;
            let verifying_key = Ed25519VerifyingKey::from_bytes(&pub_arr).map_err(|e| {
                PassgrantError::bad_request(
                    "invalid_public_jwk",
                    format!("Invalid Ed25519 public key: {e}"),
                )
            })?;
            let sig_arr: [u8; 64] = match signature.try_into() {
                Ok(a) => a,
                Err(_) => return Ok(false),
            };
            let sig = Ed25519Signature::from_bytes(&sig_arr);
            Ok(verifying_key.verify_strict(message, &sig).is_ok())
        }
        ("EC", "P-256") => {
            if signature.len() != 64 {
                return Ok(false);
            }
            let verifying_key = p256_verifying_key_from_jwk(public_jwk)?;
            let sig = match P256Signature::from_slice(signature) {
                Ok(s) => s,
                Err(_) => return Ok(false),
            };
            Ok(verifying_key.verify(message, &sig).is_ok())
        }
        (kty, crv) => Err(PassgrantError::bad_request(
            "unsupported_public_jwk",
            format!("Unsupported public JWK: {kty}/{crv}"),
        )),
    }
}

pub(crate) fn p256_verifying_key_from_jwk(public_jwk: &PublicJwk) -> Result<P256VerifyingKey> {
    if public_jwk.kty != "EC" || public_jwk.crv != "P-256" {
        return Err(PassgrantError::bad_request(
            "invalid_public_jwk",
            "Expected EC P-256 public JWK",
        ));
    }
    let y_str = public_jwk.y.as_deref().ok_or_else(|| {
        PassgrantError::bad_request("invalid_public_jwk", "Missing P-256 'y' coordinate")
    })?;
    let x = base64url_decode(&public_jwk.x)?;
    let y = base64url_decode(y_str)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(PassgrantError::bad_request(
            "invalid_public_jwk",
            "P-256 public JWK coordinates must each be 32 bytes",
        ));
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..65].copy_from_slice(&y);
    P256VerifyingKey::from_sec1_bytes(&sec1).map_err(|e| {
        PassgrantError::bad_request(
            "invalid_public_jwk",
            format!("Invalid P-256 public point: {e}"),
        )
    })
}

pub fn mandate_signing_input(payload: &MandatePayload) -> Result<Vec<u8>> {
    let canonical = canonicalize_serializable(payload)?;
    Ok(format!("{DOMAIN_MANDATE_V1}{canonical}").into_bytes())
}

pub fn compute_mandate_digest(payload: &MandatePayload) -> Result<String> {
    Ok(sha256_base64url(&mandate_signing_input(payload)?))
}

pub fn action_digest_signing_input(input: &ActionDigestInput) -> Result<Vec<u8>> {
    let canonical = canonicalize_serializable(input)?;
    Ok(format!("{DOMAIN_ACTION_V1}{canonical}").into_bytes())
}

pub fn compute_action_digest(input: &ActionDigestInput) -> Result<String> {
    Ok(sha256_base64url(&action_digest_signing_input(input)?))
}

/// Derives the deterministic 8-character human verification code (`XXXX-XXXX`)
/// from `action_digest` per SPEC.md Section 2.3.
pub fn derive_verification_code(action_digest: &str) -> String {
    let hash = sha256(format!("{DOMAIN_VCODE_V1}{action_digest}").as_bytes());
    let mut bits: u64 = 0;
    for &b in &hash[0..5] {
        bits = (bits << 8) | u64::from(b);
    }
    let mut chars = String::with_capacity(9);
    for i in (0..8).rev() {
        let idx = ((bits >> (i * 5)) & 31) as usize;
        chars.push(VCODE_ALPHABET[idx] as char);
        if i == 4 {
            chars.push('-');
        }
    }
    chars
}

/// Computes the Passkey revoke challenge for O(1) Root Kill Switch (`SPEC.md` Section 2.1).
pub fn compute_revoke_challenge(mandate_id: &str) -> String {
    sha256_base64url(format!("{DOMAIN_REVOKE_V1}{mandate_id}").as_bytes())
}
