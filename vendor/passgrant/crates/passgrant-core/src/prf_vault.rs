use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey as P256PublicKey, SecretKey as P256SecretKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::base64url::{base64url_decode, base64url_encode};
use crate::crypto::random_bytes;
use crate::error::{PassgrantError, Result};
use crate::types::PrivateJwk;

pub const PRF_VAULT_INFO_PREFIX: &str = "passgrant:prf-vault:v1:";
pub const ECDH_PAIRING_INFO_PREFIX: &str = "passgrant:ecdh-pair:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrfWrappedBlob {
    pub v: u32,
    pub alg: String,
    pub salt: String,
    pub iv: String,
    pub aad: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcdhWrappedEnvelope {
    pub v: u32,
    pub alg: String,
    #[serde(rename = "ephemeralPublicKey")]
    pub ephemeral_public_key: String,
    pub salt: String,
    pub iv: String,
    pub aad: String,
    pub ciphertext: String,
}

/// P-256 ECDH keypair with guaranteed memory zeroization on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EcdhKeyPair {
    secret_bytes: [u8; 32],
    #[zeroize(skip)]
    public_key_raw: String,
    #[zeroize(skip)]
    public_x: String,
    #[zeroize(skip)]
    public_y: String,
}

impl std::fmt::Debug for EcdhKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdhKeyPair")
            .field("public_key_raw", &self.public_key_raw)
            .field("secret_bytes", &"[REDACTED]")
            .finish()
    }
}

impl EcdhKeyPair {
    pub fn generate() -> Result<Self> {
        let secret = P256SecretKey::random(&mut OsRng);
        let raw_bytes = Zeroizing::new(secret.to_bytes());
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw_bytes);
        let pair = Self::from_secret_bytes(&arr);
        arr.zeroize();
        pair
    }

    pub fn from_secret_bytes(secret_bytes: &[u8; 32]) -> Result<Self> {
        let secret = P256SecretKey::from_slice(secret_bytes).map_err(|e| {
            PassgrantError::bad_request("invalid_ecdh_key", format!("Invalid P-256 scalar: {e}"))
        })?;
        let public = secret.public_key();
        let encoded = public.to_encoded_point(false);
        let x = encoded.x().ok_or_else(|| {
            PassgrantError::bad_request("invalid_ecdh_key", "Missing P-256 X coordinate")
        })?;
        let y = encoded.y().ok_or_else(|| {
            PassgrantError::bad_request("invalid_ecdh_key", "Missing P-256 Y coordinate")
        })?;
        Ok(Self {
            secret_bytes: *secret_bytes,
            public_key_raw: base64url_encode(encoded.as_bytes()),
            public_x: base64url_encode(x.as_ref()),
            public_y: base64url_encode(y.as_ref()),
        })
    }

    pub fn from_private_jwk(jwk: &PrivateJwk) -> Result<Self> {
        if jwk.kty != "EC" || jwk.crv != "P-256" {
            return Err(PassgrantError::bad_request(
                "invalid_ecdh_key",
                "Expected EC P-256 private JWK for ECDH",
            ));
        }
        let d = Zeroizing::new(base64url_decode(&jwk.d)?);
        if d.len() != 32 {
            return Err(PassgrantError::bad_request(
                "invalid_ecdh_key",
                "ECDH P-256 private key 'd' must be 32 bytes",
            ));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&d);
        Self::from_secret_bytes(&arr)
    }

    /// Base64url-encoded 65-byte uncompressed P-256 point (`0x04 || X || Y`),
    /// identical to Web Crypto `exportKey("raw", publicKey)`.
    pub fn public_key_raw(&self) -> &str {
        &self.public_key_raw
    }

    pub fn to_private_jwk(&self) -> PrivateJwk {
        PrivateJwk {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: self.public_x.clone(),
            y: Some(self.public_y.clone()),
            d: base64url_encode(&self.secret_bytes),
            alg: None,
        }
    }

    fn secret_key(&self) -> Result<P256SecretKey> {
        P256SecretKey::from_slice(&self.secret_bytes).map_err(|e| {
            PassgrantError::bad_request("invalid_ecdh_key", format!("Invalid P-256 key: {e}"))
        })
    }
}

/// Derives a 32-byte AES-256-GCM vault key from a WebAuthn PRF output via HKDF-SHA256.
/// Returned inside `Zeroizing<[u8; 32]>` so key bytes are wiped on drop.
pub fn derive_vault_key_from_prf(
    prf_output: &[u8],
    salt: &[u8],
    context: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    if prf_output.len() < 32 {
        return Err(PassgrantError::bad_request(
            "invalid_prf_output",
            "WebAuthn PRF output must be at least 32 bytes",
        ));
    }
    let hkdf = Hkdf::<Sha256>::new(Some(salt), prf_output);
    let info = format!("{PRF_VAULT_INFO_PREFIX}{context}");
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf.expand(info.as_bytes(), &mut *okm).map_err(|_| {
        PassgrantError::bad_request("hkdf_expand_failed", "HKDF-SHA256 expand failed")
    })?;
    Ok(okm)
}

/// Wraps secret bytes using WebAuthn PRF output (`HKDF-SHA256 + AES-256-GCM`),
/// 100% compatible with `@passgrant/prf-vault`.
pub fn wrap_secret_with_prf(
    prf_output: &[u8],
    plaintext: &[u8],
    context: &str,
    salt: Option<&[u8]>,
    iv: Option<&[u8]>,
) -> Result<PrfWrappedBlob> {
    let salt_bytes = match salt {
        Some(s) => s.to_vec(),
        None => random_bytes(32),
    };
    let iv_bytes = match iv {
        Some(v) => v.to_vec(),
        None => random_bytes(12),
    };
    let iv_arr: [u8; 12] = iv_bytes.as_slice().try_into().map_err(|_| {
        PassgrantError::bad_request("invalid_iv", "AES-256-GCM IV must be 12 bytes")
    })?;

    let key = derive_vault_key_from_prf(prf_output, &salt_bytes, context)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| {
        PassgrantError::bad_request("aes_init_failed", "Failed to initialize AES-256-GCM")
    })?;
    let nonce = Nonce::from(iv_arr);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: context.as_bytes(),
            },
        )
        .map_err(|_| {
            PassgrantError::bad_request("aes_encrypt_failed", "AES-256-GCM encryption failed")
        })?;

    Ok(PrfWrappedBlob {
        v: 1,
        alg: "HKDF-SHA256+AES-256-GCM".to_string(),
        salt: base64url_encode(&salt_bytes),
        iv: base64url_encode(&iv_bytes),
        aad: context.to_string(),
        ciphertext: base64url_encode(&ct),
    })
}

/// Unwraps a PRF-protected blob into a `Zeroizing<Vec<u8>>` plaintext buffer.
/// Fails closed on PRF mismatch, AAD context mismatch, or any ciphertext tampering.
pub fn unwrap_secret_with_prf(
    prf_output: &[u8],
    blob: &PrfWrappedBlob,
    expected_context: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    if blob.v != 1 || blob.alg != "HKDF-SHA256+AES-256-GCM" {
        return Err(PassgrantError::bad_request(
            "unsupported_prf_blob",
            "Unsupported PRF vault blob version/algorithm",
        ));
    }
    if let Some(expected) = expected_context {
        if blob.aad != expected {
            return Err(PassgrantError::forbidden(
                "prf_aad_mismatch",
                "PRF vault context (AAD) mismatch",
            ));
        }
    }

    let salt = base64url_decode(&blob.salt)?;
    let iv = base64url_decode(&blob.iv)?;
    let ct = base64url_decode(&blob.ciphertext)?;
    let iv_arr: [u8; 12] = iv.as_slice().try_into().map_err(|_| {
        PassgrantError::bad_request("invalid_iv", "AES-256-GCM IV must be 12 bytes")
    })?;

    let key = derive_vault_key_from_prf(prf_output, &salt, &blob.aad)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| {
        PassgrantError::bad_request("aes_init_failed", "Failed to initialize AES-256-GCM")
    })?;
    let nonce = Nonce::from(iv_arr);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ct,
                aad: blob.aad.as_bytes(),
            },
        )
        .map_err(|_| {
            PassgrantError::forbidden("prf_decrypt_failed", "AES-256-GCM authentication failed")
        })?;

    Ok(Zeroizing::new(pt))
}

/// Wraps secret bytes for a recipient's raw 65-byte P-256 public key
/// (`ECDH-P256 + HKDF-SHA256 + AES-256-GCM`), 100% compatible with `@passgrant/prf-vault`.
pub fn wrap_secret_for_ecdh_recipient(
    recipient_public_key_raw: &str,
    plaintext: &[u8],
    context: &str,
) -> Result<EcdhWrappedEnvelope> {
    let recipient_bytes = base64url_decode(recipient_public_key_raw)?;
    let recipient_pub = P256PublicKey::from_sec1_bytes(&recipient_bytes).map_err(|e| {
        PassgrantError::bad_request(
            "invalid_ecdh_public_key",
            format!("Invalid recipient P-256 public key: {e}"),
        )
    })?;

    let ephemeral = EcdhKeyPair::generate()?;
    let eph_secret = ephemeral.secret_key()?;
    let shared = diffie_hellman(eph_secret.to_nonzero_scalar(), recipient_pub.as_affine());
    let shared_bytes = Zeroizing::new(shared.raw_secret_bytes().to_vec());

    let salt = random_bytes(32);
    let iv = random_bytes(12);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), &shared_bytes);
    let info = format!("{ECDH_PAIRING_INFO_PREFIX}{context}");
    let mut aes_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(info.as_bytes(), &mut *aes_key).map_err(|_| {
        PassgrantError::bad_request("hkdf_expand_failed", "HKDF-SHA256 expand failed")
    })?;

    let iv_arr: [u8; 12] = iv.as_slice().try_into().map_err(|_| {
        PassgrantError::bad_request("invalid_iv", "AES-256-GCM IV must be 12 bytes")
    })?;
    let cipher = Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| {
        PassgrantError::bad_request("aes_init_failed", "Failed to initialize AES-256-GCM")
    })?;
    let nonce = Nonce::from(iv_arr);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: context.as_bytes(),
            },
        )
        .map_err(|_| {
            PassgrantError::bad_request("aes_encrypt_failed", "AES-256-GCM encryption failed")
        })?;

    Ok(EcdhWrappedEnvelope {
        v: 1,
        alg: "ECDH-P256+HKDF-SHA256+AES-256-GCM".to_string(),
        ephemeral_public_key: ephemeral.public_key_raw().to_string(),
        salt: base64url_encode(&salt),
        iv: base64url_encode(&iv),
        aad: context.to_string(),
        ciphertext: base64url_encode(&ct),
    })
}

/// Unwraps an ECDH-wrapped secret using the recipient's P-256 private key.
pub fn unwrap_secret_from_ecdh_envelope(
    recipient_key_pair: &EcdhKeyPair,
    envelope: &EcdhWrappedEnvelope,
    expected_context: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    if envelope.v != 1 || envelope.alg != "ECDH-P256+HKDF-SHA256+AES-256-GCM" {
        return Err(PassgrantError::bad_request(
            "unsupported_ecdh_envelope",
            "Unsupported ECDH envelope version/algorithm",
        ));
    }
    if let Some(expected) = expected_context {
        if envelope.aad != expected {
            return Err(PassgrantError::forbidden(
                "ecdh_aad_mismatch",
                "ECDH envelope context (AAD) mismatch",
            ));
        }
    }

    let eph_bytes = base64url_decode(&envelope.ephemeral_public_key)?;
    let eph_pub = P256PublicKey::from_sec1_bytes(&eph_bytes).map_err(|e| {
        PassgrantError::bad_request(
            "invalid_ecdh_public_key",
            format!("Invalid ephemeral P-256 public key: {e}"),
        )
    })?;

    let recipient_secret = recipient_key_pair.secret_key()?;
    let shared = diffie_hellman(recipient_secret.to_nonzero_scalar(), eph_pub.as_affine());
    let shared_bytes = Zeroizing::new(shared.raw_secret_bytes().to_vec());

    let salt = base64url_decode(&envelope.salt)?;
    let iv = base64url_decode(&envelope.iv)?;
    let ct = base64url_decode(&envelope.ciphertext)?;
    let iv_arr: [u8; 12] = iv.as_slice().try_into().map_err(|_| {
        PassgrantError::bad_request("invalid_iv", "AES-256-GCM IV must be 12 bytes")
    })?;

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), &shared_bytes);
    let info = format!("{ECDH_PAIRING_INFO_PREFIX}{}", envelope.aad);
    let mut aes_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(info.as_bytes(), &mut *aes_key).map_err(|_| {
        PassgrantError::bad_request("hkdf_expand_failed", "HKDF-SHA256 expand failed")
    })?;

    let cipher = Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| {
        PassgrantError::bad_request("aes_init_failed", "Failed to initialize AES-256-GCM")
    })?;
    let nonce = Nonce::from(iv_arr);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ct,
                aad: envelope.aad.as_bytes(),
            },
        )
        .map_err(|_| {
            PassgrantError::forbidden("ecdh_decrypt_failed", "AES-256-GCM authentication failed")
        })?;

    Ok(Zeroizing::new(pt))
}
