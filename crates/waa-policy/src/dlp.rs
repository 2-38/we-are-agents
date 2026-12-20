use regex::Regex;

use crate::config::{DlpConfig, PolicyConfig};
use crate::error::PolicyError;

/// Sanitized DLP violation without quoting the matched secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlpViolation {
    pub rule_id: String,
    pub category: String,
}

/// Deterministic Layer 1 static DLP scanner (linear-time regex + owner literal deny list).
/// Always runs BEFORE any LLM Judge call.
pub struct DlpScanner {
    patterns: Vec<(String, String, Regex)>,
    forbidden_literals: Vec<String>,
}

impl DlpScanner {
    pub fn from_policy(policy: &PolicyConfig) -> Result<Self, PolicyError> {
        let literals = policy.forbidden_substrings()?;
        Self::new(&policy.dlp, literals)
    }

    pub fn new(config: &DlpConfig, forbidden_literals: Vec<String>) -> Result<Self, PolicyError> {
        let mut patterns = Vec::new();

        if config.block_private_keys {
            let key_rules = [
                (
                    "dlp:private_key_pem",
                    "private_key",
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
                ),
                (
                    "dlp:pgp_private_key",
                    "private_key",
                    r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
                ),
            ];
            for (rule_id, category, pat) in key_rules {
                let re = Regex::new(pat)
                    .map_err(|_| PolicyError::dlp("Failed compiling static DLP pattern"))?;
                patterns.push((rule_id.to_string(), category.to_string(), re));
            }
        }

        if config.block_common_tokens {
            let token_rules = [
                (
                    "dlp:token:github_classic",
                    "token",
                    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
                ),
                (
                    "dlp:token:github_pat",
                    "token",
                    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
                ),
                (
                    "dlp:token:openai_or_anthropic",
                    "token",
                    r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b",
                ),
                (
                    "dlp:token:slack",
                    "token",
                    r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
                ),
                (
                    "dlp:token:aws_access_key",
                    "token",
                    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                ),
                (
                    "dlp:token:google_api_key",
                    "token",
                    r"\bAIza[0-9A-Za-z_-]{30,}\b",
                ),
                (
                    "dlp:token:network_invite",
                    "token",
                    r"\b(?:waa1|rn1)-[A-Za-z0-9_-]{40,}",
                ),
            ];
            for (rule_id, category, pat) in token_rules {
                let re = Regex::new(pat)
                    .map_err(|_| PolicyError::dlp("Failed compiling static DLP pattern"))?;
                patterns.push((rule_id.to_string(), category.to_string(), re));
            }
        }

        let normalized_literals: Vec<String> = forbidden_literals
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            patterns,
            forbidden_literals: normalized_literals,
        })
    }

    /// Scans `text` deterministically. Returns `Err(DlpViolation)` on the first match
    /// without ever exposing the matched secret substring.
    pub fn scan(&self, text: &str) -> Result<(), DlpViolation> {
        for (rule_id, category, re) in &self.patterns {
            if re.is_match(text) {
                return Err(DlpViolation {
                    rule_id: rule_id.clone(),
                    category: category.clone(),
                });
            }
        }
        if !self.forbidden_literals.is_empty() {
            let lowered = text.to_lowercase();
            for (idx, literal) in self.forbidden_literals.iter().enumerate() {
                if lowered.contains(literal) {
                    return Err(DlpViolation {
                        rule_id: format!("dlp:forbidden_substring#{}", idx + 1),
                        category: "forbidden_substring".to_string(),
                    });
                }
            }
        }
        Ok(())
    }
}
