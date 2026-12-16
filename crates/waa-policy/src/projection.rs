use std::path::PathBuf;

use serde_json::Value;

use waa_core::bootstrap::atomic_write;

use crate::audit::{AuditEntry, AuditLog};
use crate::config::{AutonomyMode, MAX_POLICY_FILE_BYTES, PolicyConfig, TierName, read_owner_file};
use crate::dlp::DlpScanner;
use crate::engine::{EvaluationKind, JudgeInput, OutboundDecision, evaluate_outbound};
use crate::error::PolicyError;
use crate::llm::LlmDriver;

/// One-way Knowledge Projection store (`projections/<tier>.json`).
///
/// Writes are gated by Static DLP + Independent Fail-closed LLM Judge (`never_share` check)
/// before atomic `0600` replacement, so a rejected update never corrupts or overwrites
/// an existing valid projection.
pub struct ProjectionStore;

impl ProjectionStore {
    /// Loads a tier's projection JSON if present, or returns `Ok(None)` cleanly if absent
    /// (gracefully degrading to pure Pull / `NEEDS_OWNER` mode).
    pub fn load_tier(policy: &PolicyConfig, tier: TierName) -> Result<Option<Value>, PolicyError> {
        if tier.is_deny() {
            return Ok(None);
        }
        let path = policy.tier_projection_path(tier)?;
        if !path.exists() {
            return Ok(None);
        }
        let text = read_owner_file(&path, false, MAX_POLICY_FILE_BYTES, "projection file")?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|_| PolicyError::config("Invalid projection JSON"))?;
        Ok(Some(val))
    }

    /// Gates a candidate tier projection through Static DLP + Independent Judge,
    /// then atomically writes `0600` JSON on `ALLOW (high)`. Rejects without touching
    /// any previously valid projection file otherwise.
    pub async fn write_tier(
        policy: &PolicyConfig,
        tier: TierName,
        content: &Value,
        driver: &dyn LlmDriver,
        audit: &AuditLog,
    ) -> Result<PathBuf, PolicyError> {
        if tier.is_deny() {
            return Err(PolicyError::validation(
                "Cannot write a knowledge projection for the deny tier",
            ));
        }
        let tier_cfg = policy.tiers.get(&tier).ok_or_else(|| {
            PolicyError::validation(format!(
                "Tier '{}' is not defined in policy.toml",
                tier.as_str()
            ))
        })?;
        if !content.is_object() {
            return Err(PolicyError::validation(
                "Knowledge projection content must be a JSON object",
            ));
        }

        let compact = serde_json::to_string(content)
            .map_err(|_| PolicyError::validation("Cannot serialize projection JSON"))?;
        let dlp = DlpScanner::from_policy(policy)?;

        let judge_input = JudgeInput {
            candidate_text: compact.clone(),
            recipient_label: format!("projection:{}", tier.as_str()),
            tier_name: tier,
            tier_description: tier_cfg.description.clone(),
            peer_rules: Vec::new(),
            never_share: policy.never_share.clone(),
            autonomy: AutonomyMode::AlwaysAsk,
            kind: EvaluationKind::ProjectionPublish,
        };

        let decision = evaluate_outbound(driver, policy, None, &judge_input, &dlp).await;

        match decision {
            OutboundDecision::AutoSend {
                verdict,
                confidence,
                latency_ms,
                ..
            } => {
                let path = policy.tier_projection_path(tier)?;
                let mut pretty = serde_json::to_vec_pretty(content)
                    .map_err(|_| PolicyError::storage("Cannot format projection JSON"))?;
                pretty.push(b'\n');
                atomic_write(&path, &pretty, 0o600)
                    .map_err(|_| PolicyError::storage("Cannot atomically write projection file"))?;

                let mut entry =
                    AuditEntry::new("projection_write", "published").with_body_hash(&compact);
                entry.tier = Some(tier.as_str().to_string());
                entry.verdict = Some(verdict.as_str().to_string());
                entry.confidence = Some(confidence.as_str().to_string());
                entry.latency_ms = Some(latency_ms);
                let _ = audit.record(&entry);

                Ok(path)
            }
            OutboundDecision::Block {
                violated_rules,
                reason_ja,
                latency_ms,
            } => {
                let mut entry =
                    AuditEntry::new("projection_write", "rejected_block").with_body_hash(&compact);
                entry.tier = Some(tier.as_str().to_string());
                entry.verdict = Some("BLOCK".to_string());
                entry.rule_refs = violated_rules.clone();
                entry.latency_ms = Some(latency_ms);
                let _ = audit.record(&entry);

                Err(PolicyError::projection_rejected(format!(
                    "Projection rejected (BLOCK): {reason_ja} [rules: {}]",
                    violated_rules.join(", ")
                )))
            }
            OutboundDecision::AskOwner {
                verdict,
                confidence,
                violated_rules,
                reason_ja,
                latency_ms,
            } => {
                let mut entry = AuditEntry::new("projection_write", "rejected_not_high_allow")
                    .with_body_hash(&compact);
                entry.tier = Some(tier.as_str().to_string());
                entry.verdict = Some(verdict.as_str().to_string());
                entry.confidence = Some(confidence.as_str().to_string());
                entry.rule_refs = violated_rules.clone();
                entry.latency_ms = Some(latency_ms);
                let _ = audit.record(&entry);

                Err(PolicyError::projection_rejected(format!(
                    "Projection rejected ({}): {reason_ja}",
                    verdict.as_str()
                )))
            }
        }
    }
}
