use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::base64url::constant_time_str_eq;
use crate::crypto::sha256_hex;
use crate::error::{PassgrantError, Result};

/// Identical schema to `@passgrant/provenance`'s `ProvenanceAssetEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceAssetEntry {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
    #[serde(rename = "contentType", skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// Identical schema to `@passgrant/provenance`'s `ReleaseBuildManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseBuildManifest {
    pub v: u32,
    pub repository: String,
    #[serde(rename = "commitSha")]
    pub commit_sha: String,
    pub tag: String,
    #[serde(rename = "builtAt")]
    pub built_at: String,
    pub assets: Vec<ProvenanceAssetEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceVerificationResult {
    pub ok: bool,
    pub repository: String,
    #[serde(rename = "commitSha")]
    pub commit_sha: String,
    pub tag: String,
    #[serde(rename = "checkedCount")]
    pub checked_count: usize,
    pub origin: String,
}

pub struct ManifestFileInput<'a> {
    pub path: &'a str,
    pub content: &'a [u8],
    pub content_type: Option<&'a str>,
}

/// Deterministically builds a `ReleaseBuildManifest` matching `@passgrant/provenance`.
pub fn generate_release_manifest(
    repository: &str,
    commit_sha: &str,
    tag: &str,
    built_at: &str,
    files: &[ManifestFileInput<'_>],
) -> Result<ReleaseBuildManifest> {
    if !is_valid_repository(repository) {
        return Err(PassgrantError::bad_request(
            "invalid_repository",
            "Repository must be in 'owner/repo' format",
        ));
    }
    if commit_sha.len() != 40 || !commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PassgrantError::bad_request(
            "invalid_commit_sha",
            "commitSha must be a 40-char hex SHA-1",
        ));
    }
    if files.is_empty() {
        return Err(PassgrantError::bad_request(
            "empty_manifest",
            "Manifest must contain at least one asset",
        ));
    }

    let mut sorted: Vec<&ManifestFileInput<'_>> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(b.path));

    let mut seen = BTreeSet::new();
    let mut assets = Vec::with_capacity(sorted.len());
    for file in sorted {
        if !file.path.starts_with('/') {
            return Err(PassgrantError::bad_request(
                "invalid_asset_path",
                format!("Asset path must start with '/': {}", file.path),
            ));
        }
        if !seen.insert(file.path) {
            return Err(PassgrantError::bad_request(
                "duplicate_asset_path",
                format!("Duplicate asset path: {}", file.path),
            ));
        }
        assets.push(ProvenanceAssetEntry {
            path: file.path.to_string(),
            sha256: sha256_hex(file.content),
            bytes: file.content.len(),
            content_type: file.content_type.map(ToString::to_string),
        });
    }

    Ok(ReleaseBuildManifest {
        v: 1,
        repository: repository.to_string(),
        commit_sha: commit_sha.to_ascii_lowercase(),
        tag: tag.to_string(),
        built_at: built_at.to_string(),
        assets,
    })
}

/// Validates structural invariants of a `ReleaseBuildManifest` (fail-closed).
pub fn validate_manifest_structure(manifest: &ReleaseBuildManifest) -> Result<()> {
    if manifest.v != 1 || manifest.assets.is_empty() {
        return Err(PassgrantError::bad_request(
            "invalid_manifest",
            "Malformed or empty ReleaseBuildManifest",
        ));
    }
    for entry in &manifest.assets {
        if !entry.path.starts_with('/')
            || entry.sha256.len() != 64
            || !entry
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PassgrantError::bad_request(
                "invalid_manifest_entry",
                format!("Invalid manifest entry for {}", entry.path),
            ));
        }
    }
    Ok(())
}

/// Verifies every asset in `manifest` using a caller-supplied byte loader `(bytes, optional_content_type)`.
/// Fails closed on any missing asset, 1-byte length or SHA-256 mismatch, or Content-Type mismatch.
pub fn verify_manifest_assets<F>(
    manifest: &ReleaseBuildManifest,
    origin: &str,
    mut load_asset: F,
) -> Result<ProvenanceVerificationResult>
where
    F: FnMut(&str) -> Result<(Vec<u8>, Option<String>)>,
{
    validate_manifest_structure(manifest)?;

    for entry in &manifest.assets {
        let (raw_bytes, actual_ct) = load_asset(&entry.path)?;
        if raw_bytes.len() != entry.bytes {
            return Err(PassgrantError::forbidden(
                "byte_length_mismatch",
                format!(
                    "Byte length mismatch for {}: expected {}, got {}",
                    entry.path,
                    entry.bytes,
                    raw_bytes.len()
                ),
            ));
        }
        let actual_sha = sha256_hex(&raw_bytes);
        if !constant_time_str_eq(&actual_sha, &entry.sha256) {
            return Err(PassgrantError::forbidden(
                "sha256_mismatch",
                format!(
                    "SHA-256 mismatch for {}: expected {}, got {}",
                    entry.path, entry.sha256, actual_sha
                ),
            ));
        }
        if let Some(ref expected_ct) = entry.content_type {
            if let Some(actual) = actual_ct {
                if !actual
                    .to_ascii_lowercase()
                    .starts_with(&expected_ct.to_ascii_lowercase())
                {
                    return Err(PassgrantError::forbidden(
                        "content_type_mismatch",
                        format!(
                            "Content-Type mismatch for {}: expected {}, got {}",
                            entry.path, expected_ct, actual
                        ),
                    ));
                }
            }
        }
    }

    Ok(ProvenanceVerificationResult {
        ok: true,
        repository: manifest.repository.clone(),
        commit_sha: manifest.commit_sha.clone(),
        tag: manifest.tag.clone(),
        checked_count: manifest.assets.len(),
        origin: origin.to_string(),
    })
}

fn is_valid_repository(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    let valid_part = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    valid_part(owner) && valid_part(name)
}
