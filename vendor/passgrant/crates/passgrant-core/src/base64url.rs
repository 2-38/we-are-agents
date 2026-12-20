use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use subtle::ConstantTimeEq;

use crate::error::{PassgrantError, Result};

/// Encodes bytes as unpadded base64url (RFC 4648 Section 5).
pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded base64url (RFC 4648 Section 5).
/// Rejects invalid characters, padding, or non-canonical trailing bits.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(input.as_bytes()).map_err(|e| {
        PassgrantError::bad_request("invalid_base64url", format!("Invalid base64url: {e}"))
    })
}

/// Constant-time byte-slice equality using `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Constant-time UTF-8 string equality.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}
