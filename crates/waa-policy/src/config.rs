use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use waa_core::validation::{expand_tilde, resolve_local_path, resolve_path};

use crate::error::PolicyError;

pub const POLICY_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_INBOUND_BYTES: usize = 16384;
pub const DEFAULT_MAX_OUTBOUND_BYTES: usize = 8192;
pub const DEFAULT_GLOBAL_WAKE_LIMIT_PER_HOUR: u32 = 30;
pub const DEFAULT_LLM_TIMEOUT_SECS: u64 = 25;
pub const MAX_POLICY_FILE_BYTES: usize = 512 * 1024;
pub const MAX_SECRET_FILE_BYTES: usize = 16384;
pub const KNOWN_CLI_DRIVERS: &[&str] = &["claude", "codex", "antigravity"];

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierName {
    Deny,
    Stranger,
    Colleague,
    CloseColleague,
    FullShare,
}

impl TierName {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Stranger => "stranger",
            Self::Colleague => "colleague",
            Self::CloseColleague => "close_colleague",
            Self::FullShare => "full_share",
        }
    }

    pub fn parse_assignable(raw: &str) -> Result<Self, PolicyError> {
        match raw {
            "stranger" => Ok(Self::Stranger),
            "colleague" => Ok(Self::Colleague),
            "close_colleague" => Ok(Self::CloseColleague),
            "full_share" => Ok(Self::FullShare),
            _ => Err(PolicyError::validation(
                "Tier must be one of: stranger, colleague, close_colleague, full_share",
            )),
        }
    }

    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomyMode {
    AlwaysAsk,
    AskWhenNeeded,
    AutoInScope,
}

impl AutonomyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AlwaysAsk => "always_ask",
            Self::AskWhenNeeded => "ask_when_needed",
            Self::AutoInScope => "auto_in_scope",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmMode {
    OrcaAuto,
    HttpOverride,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationMode {
    OrcaNeedsYou,
    LocalPullOnly,
}

impl EscalationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OrcaNeedsYou => "orca_needs_you",
            Self::LocalPullOnly => "local_pull_only",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpOverrideConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_http_provider")]
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    #[serde(default)]
    pub api_key_file: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
}

fn default_http_provider() -> String {
    "openai".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    #[serde(default = "default_llm_mode")]
    pub mode: LlmMode,
    #[serde(default = "default_driver_priority")]
    pub driver_priority: Vec<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub models: BTreeMap<String, String>,
    #[serde(default)]
    pub http_override: Option<HttpOverrideConfig>,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            mode: default_llm_mode(),
            driver_priority: default_driver_priority(),
            timeout_secs: default_timeout_secs(),
            models: BTreeMap::new(),
            http_override: None,
        }
    }
}

fn default_llm_mode() -> LlmMode {
    LlmMode::OrcaAuto
}

fn default_driver_priority() -> Vec<String> {
    vec![
        "claude".to_string(),
        "codex".to_string(),
        "antigravity".to_string(),
    ]
}

fn default_timeout_secs() -> u64 {
    DEFAULT_LLM_TIMEOUT_SECS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DlpConfig {
    #[serde(default = "default_true")]
    pub block_private_keys: bool,
    #[serde(default = "default_true")]
    pub block_common_tokens: bool,
    #[serde(default)]
    pub forbidden_substrings_file: Option<String>,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            block_private_keys: true,
            block_common_tokens: true,
            forbidden_substrings_file: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationConfig {
    #[serde(default = "default_escalation_mode")]
    pub mode: EscalationMode,
    #[serde(default)]
    pub webhook_url_file: Option<String>,
}

impl Default for EscalationConfig {
    fn default() -> Self {
        Self {
            mode: default_escalation_mode(),
            webhook_url_file: None,
        }
    }
}

fn default_escalation_mode() -> EscalationMode {
    EscalationMode::LocalPullOnly
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierConfig {
    pub description: String,
    #[serde(default)]
    pub projection_file: Option<String>,
    #[serde(default)]
    pub allow_auto_reply: bool,
    #[serde(default = "default_true")]
    pub allowed_reply_only: bool,
    #[serde(default = "default_tier_rate_limit")]
    pub rate_limit_per_hour: u32,
    #[serde(default)]
    pub burst: Option<u32>,
}

impl TierConfig {
    pub fn effective_burst(&self) -> u32 {
        self.burst
            .unwrap_or_else(|| self.rate_limit_per_hour.clamp(1, 3))
    }
}

fn default_true() -> bool {
    true
}

fn default_tier_rate_limit() -> u32 {
    10
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub label: String,
    pub tier: TierName,
    #[serde(default)]
    pub autonomy: Option<AutonomyMode>,
    #[serde(default)]
    pub allowed_topics: Vec<String>,
    #[serde(default)]
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyConfig {
    schema: u32,
    #[serde(default)]
    llm: LlmConfig,
    #[serde(default = "default_tier")]
    default_tier: TierName,
    #[serde(default = "default_autonomy")]
    default_autonomy: AutonomyMode,
    #[serde(default = "default_max_inbound")]
    max_inbound_bytes: usize,
    #[serde(default = "default_max_outbound")]
    max_outbound_bytes: usize,
    #[serde(default = "default_global_wake")]
    global_wake_limit_per_hour: u32,
    #[serde(default)]
    state_dir: Option<String>,
    #[serde(default)]
    dlp: DlpConfig,
    #[serde(default)]
    escalation: EscalationConfig,
    #[serde(default)]
    never_share: Vec<String>,
    #[serde(default)]
    tiers: BTreeMap<String, TierConfig>,
    #[serde(default)]
    peers: BTreeMap<String, PeerConfig>,
}

fn default_tier() -> TierName {
    TierName::Deny
}

fn default_autonomy() -> AutonomyMode {
    AutonomyMode::AlwaysAsk
}

fn default_max_inbound() -> usize {
    DEFAULT_MAX_INBOUND_BYTES
}

fn default_max_outbound() -> usize {
    DEFAULT_MAX_OUTBOUND_BYTES
}

fn default_global_wake() -> u32 {
    DEFAULT_GLOBAL_WAKE_LIMIT_PER_HOUR
}

/// Resolved peer policy combining Layer 1 tier bounds and Layer 2 soft rules.
#[derive(Debug, Clone)]
pub struct ResolvedPeer {
    pub pubkey: String,
    pub label: String,
    pub tier: TierName,
    pub autonomy: AutonomyMode,
    pub allowed_topics: Vec<String>,
    pub rules: Vec<String>,
    pub tier_config: Option<TierConfig>,
}

/// Owner-only loaded and validated `policy.toml`.
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub path: PathBuf,
    pub base_dir: PathBuf,
    pub state_dir: PathBuf,
    pub schema: u32,
    pub llm: LlmConfig,
    pub default_tier: TierName,
    pub default_autonomy: AutonomyMode,
    pub max_inbound_bytes: usize,
    pub max_outbound_bytes: usize,
    pub global_wake_limit_per_hour: u32,
    pub dlp: DlpConfig,
    pub escalation: EscalationConfig,
    pub never_share: Vec<String>,
    pub tiers: BTreeMap<TierName, TierConfig>,
    pub peers: BTreeMap<String, PeerConfig>,
}

fn current_uid() -> u32 {
    // SAFETY: getuid() is always safe and returns the real UID of this process.
    unsafe { libc::getuid() }
}

/// Reads an owner-owned file opened with `O_NOFOLLOW`, rejecting symlinks, non-regular files,
/// foreign owners, and overly permissive file modes.
pub fn read_owner_file(
    path: &Path,
    require_private_0600: bool,
    max_bytes: usize,
    label: &str,
) -> Result<String, PolicyError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| {
            PolicyError::config(format!(
                "Cannot open {label} (must be a local regular file)"
            ))
        })?;

    let meta = file
        .metadata()
        .map_err(|_| PolicyError::config(format!("Cannot stat {label}")))?;
    let mode = meta.mode();
    let is_reg = (mode & libc::S_IFMT) == libc::S_IFREG;
    if !is_reg {
        return Err(PolicyError::config(format!(
            "{label} must be a regular file"
        )));
    }
    if meta.uid() != current_uid() {
        return Err(PolicyError::config(format!(
            "{label} must be owned by the current user"
        )));
    }
    if require_private_0600 {
        if (mode & 0o077) != 0 {
            return Err(PolicyError::config(format!(
                "{label} must have private permissions (0600 or 0400)"
            )));
        }
    } else if (mode & 0o022) != 0 {
        return Err(PolicyError::config(format!(
            "{label} must not be group-writable or world-writable"
        )));
    }

    let mut raw = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut raw)
        .map_err(|_| PolicyError::config(format!("Failed reading {label}")))?;
    if raw.len() > max_bytes {
        return Err(PolicyError::config(format!("{label} exceeds maximum size")));
    }
    String::from_utf8(raw).map_err(|_| PolicyError::config(format!("{label} must be valid UTF-8")))
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_http_endpoint_url(raw: &str, label: &str) -> Result<String, PolicyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(PolicyError::config(format!("Invalid {label} URL")));
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| PolicyError::config(format!("Invalid {label} URL")))?;
    let host_raw = parsed.host_str().unwrap_or("");
    let bare_host = host_raw
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host_raw);
    let loopback = matches!(bare_host, "localhost" | "127.0.0.1" | "::1");
    let valid_port = parsed.port().is_none_or(|p| p > 0);
    if !matches!(parsed.scheme(), "http" | "https")
        || bare_host.is_empty()
        || !valid_port
        || (parsed.scheme() == "http" && !loopback)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(PolicyError::config(format!(
            "{label} URL requires HTTPS or loopback HTTP without embedded credentials"
        )));
    }
    Ok(trimmed.to_string())
}

/// Joins a relative path onto `base_dir` (expanding `~`) WITHOUT canonicalizing the leaf
/// symlink, so `O_NOFOLLOW` catches symlinks on the target file itself.
fn join_without_deref_leaf(base_dir: &Path, raw: &str) -> Result<PathBuf, PolicyError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(PolicyError::config("Path must be a nonempty string"));
    }
    let expanded = expand_tilde(raw);
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        base_dir.join(expanded)
    };
    Ok(joined)
}

impl PolicyConfig {
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let expanded = expand_tilde(&path.to_string_lossy());
        // Read BEFORE canonicalizing so O_NOFOLLOW rejects symlinks on policy.toml itself!
        let text = read_owner_file(&expanded, false, MAX_POLICY_FILE_BYTES, "policy.toml")?;
        let resolved =
            resolve_path(&expanded).map_err(|_| PolicyError::config("Invalid policy.toml path"))?;
        let base_dir = resolved
            .parent()
            .ok_or_else(|| PolicyError::config("Invalid policy.toml path"))?
            .to_path_buf();
        let raw: RawPolicyConfig = toml::from_str(&text)
            .map_err(|e| PolicyError::config(format!("Invalid policy.toml syntax: {e}")))?;

        let mut tiers = BTreeMap::new();
        for (name, mut cfg) in raw.tiers {
            let tier = TierName::parse_assignable(&name)?;
            // Hard enforce: stranger tier can NEVER auto-reply.
            if tier == TierName::Stranger && cfg.allow_auto_reply {
                return Err(PolicyError::config(
                    "tiers.stranger.allow_auto_reply must be false (hard boundary)",
                ));
            }
            if cfg.projection_file.is_none() {
                cfg.projection_file = Some(format!("projections/{}.json", tier.as_str()));
            }
            tiers.insert(tier, cfg);
        }

        let state_dir = match &raw.state_dir {
            Some(rel) => resolve_local_path(&base_dir, rel)
                .map_err(|_| PolicyError::config("Invalid state_dir in policy.toml"))?,
            None => base_dir.join("state"),
        };

        let policy = Self {
            path: resolved,
            base_dir,
            state_dir,
            schema: raw.schema,
            llm: raw.llm,
            default_tier: raw.default_tier,
            default_autonomy: raw.default_autonomy,
            max_inbound_bytes: raw.max_inbound_bytes,
            max_outbound_bytes: raw.max_outbound_bytes,
            global_wake_limit_per_hour: raw.global_wake_limit_per_hour,
            dlp: raw.dlp,
            escalation: raw.escalation,
            never_share: raw.never_share,
            tiers,
            peers: raw.peers,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::config(format!(
                "Unsupported policy.toml schema {}; expected {}",
                self.schema, POLICY_SCHEMA_VERSION
            )));
        }
        if !matches!(self.default_tier, TierName::Deny | TierName::Stranger) {
            return Err(PolicyError::config(
                "default_tier must be \"deny\" or \"stranger\" (least privilege)",
            ));
        }
        if self.default_tier == TierName::Stranger && !self.tiers.contains_key(&TierName::Stranger)
        {
            return Err(PolicyError::config(
                "default_tier = \"stranger\" requires [tiers.stranger] definition",
            ));
        }
        if self.max_inbound_bytes == 0 || self.max_inbound_bytes > 65536 {
            return Err(PolicyError::config(
                "max_inbound_bytes must be between 1 and 65536",
            ));
        }
        if self.max_outbound_bytes == 0 || self.max_outbound_bytes > 65536 {
            return Err(PolicyError::config(
                "max_outbound_bytes must be between 1 and 65536",
            ));
        }
        if self.global_wake_limit_per_hour == 0 {
            return Err(PolicyError::config(
                "global_wake_limit_per_hour must be at least 1",
            ));
        }
        if self.llm.timeout_secs == 0 || self.llm.timeout_secs > 300 {
            return Err(PolicyError::config(
                "llm.timeout_secs must be between 1 and 300",
            ));
        }
        for driver in &self.llm.driver_priority {
            if !KNOWN_CLI_DRIVERS.contains(&driver.as_str()) {
                return Err(PolicyError::config(format!(
                    "Unknown llm.driver_priority entry '{driver}'; expected claude, codex, or antigravity"
                )));
            }
        }
        if self.llm.mode == LlmMode::HttpOverride {
            let Some(http) = &self.llm.http_override else {
                return Err(PolicyError::config(
                    "llm.mode = \"http_override\" requires [llm.http_override]",
                ));
            };
            validate_http_endpoint_url(&http.endpoint, "llm.http_override.endpoint")?;
            if http.model.trim().is_empty() {
                return Err(PolicyError::config(
                    "llm.http_override.model must not be empty",
                ));
            }
            if !matches!(http.provider.as_str(), "openai" | "anthropic") {
                return Err(PolicyError::config(
                    "llm.http_override.provider must be \"openai\" or \"anthropic\"",
                ));
            }
        } else if let Some(http) = &self.llm.http_override
            && http.enabled
        {
            validate_http_endpoint_url(&http.endpoint, "llm.http_override.endpoint")?;
        }

        for (tier, cfg) in &self.tiers {
            if cfg.description.trim().is_empty() {
                return Err(PolicyError::config(format!(
                    "tiers.{}.description must not be empty",
                    tier.as_str()
                )));
            }
            if cfg.rate_limit_per_hour == 0 {
                return Err(PolicyError::config(format!(
                    "tiers.{}.rate_limit_per_hour must be at least 1",
                    tier.as_str()
                )));
            }
        }

        for (pubkey, peer) in &self.peers {
            if !is_lower_hex_64(pubkey) {
                return Err(PolicyError::config(
                    "Every [peers.<pubkey>] key must be a 64-character lowercase hex Ed25519 public key",
                ));
            }
            if peer.label.trim().is_empty() || peer.label.len() > 128 {
                return Err(PolicyError::config(
                    "Peer label must be 1 to 128 characters",
                ));
            }
            if !peer.tier.is_deny() && !self.tiers.contains_key(&peer.tier) {
                return Err(PolicyError::config(format!(
                    "Peer '{}' references undefined tier '{}'",
                    peer.label,
                    peer.tier.as_str()
                )));
            }
        }

        // Validate optional forbidden_substrings_file if it exists on disk.
        if let Some(rel) = &self.dlp.forbidden_substrings_file {
            let p = join_without_deref_leaf(&self.base_dir, rel)?;
            if p.symlink_metadata().is_ok() {
                let _ = read_owner_file(
                    &p,
                    true,
                    MAX_POLICY_FILE_BYTES,
                    "dlp.forbidden_substrings_file",
                )?;
            }
        }

        // Validate webhook_url_file if Mode E2 is configured and file exists.
        if self.escalation.mode == EscalationMode::OrcaNeedsYou
            && let Some(rel) = &self.escalation.webhook_url_file
        {
            let p = join_without_deref_leaf(&self.base_dir, rel)?;
            if p.symlink_metadata().is_ok() {
                let url = read_owner_file(
                    &p,
                    true,
                    MAX_SECRET_FILE_BYTES,
                    "escalation.webhook_url_file",
                )?;
                validate_http_endpoint_url(&url, "escalation webhook")?;
            }
        }

        Ok(())
    }

    pub fn resolve_peer(&self, pubkey: &str) -> ResolvedPeer {
        if let Some(peer) = self.peers.get(pubkey) {
            let tier_config = self.tiers.get(&peer.tier).cloned();
            ResolvedPeer {
                pubkey: pubkey.to_string(),
                label: peer.label.clone(),
                tier: peer.tier,
                autonomy: peer.autonomy.unwrap_or(self.default_autonomy),
                allowed_topics: peer.allowed_topics.clone(),
                rules: peer.rules.clone(),
                tier_config,
            }
        } else {
            let tier_config = self.tiers.get(&self.default_tier).cloned();
            ResolvedPeer {
                pubkey: pubkey.to_string(),
                label: format!("unlisted-{}", &pubkey[..pubkey.len().min(8)]),
                tier: self.default_tier,
                autonomy: AutonomyMode::AlwaysAsk,
                allowed_topics: Vec::new(),
                rules: Vec::new(),
                tier_config,
            }
        }
    }

    pub fn tier_projection_path(&self, tier: TierName) -> Result<PathBuf, PolicyError> {
        let cfg = self.tiers.get(&tier).ok_or_else(|| {
            PolicyError::validation(format!(
                "Tier '{}' is not defined in policy.toml",
                tier.as_str()
            ))
        })?;
        let rel = cfg
            .projection_file
            .as_deref()
            .unwrap_or("projections/stranger.json");
        resolve_local_path(&self.base_dir, rel)
            .map_err(|_| PolicyError::config("Invalid projection_file path"))
    }

    pub fn forbidden_substrings(&self) -> Result<Vec<String>, PolicyError> {
        let Some(rel) = &self.dlp.forbidden_substrings_file else {
            return Ok(Vec::new());
        };
        let path = join_without_deref_leaf(&self.base_dir, rel)?;
        if path.symlink_metadata().is_err() {
            return Ok(Vec::new());
        }
        let text = read_owner_file(
            &path,
            true,
            MAX_POLICY_FILE_BYTES,
            "dlp.forbidden_substrings_file",
        )?;
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(ToString::to_string)
            .collect())
    }

    pub fn load_escalation_webhook_url(&self) -> Result<Option<SecretString>, PolicyError> {
        if self.escalation.mode != EscalationMode::OrcaNeedsYou {
            return Ok(None);
        }
        let Some(rel) = &self.escalation.webhook_url_file else {
            return Ok(None);
        };
        let path = join_without_deref_leaf(&self.base_dir, rel)?;
        let raw = read_owner_file(
            &path,
            true,
            MAX_SECRET_FILE_BYTES,
            "escalation.webhook_url_file",
        )?;
        let validated = validate_http_endpoint_url(&raw, "escalation webhook")?;
        Ok(Some(SecretString::new(validated)))
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    pub fn outbox_db_path(&self) -> PathBuf {
        self.state_dir.join("outbox.sqlite3")
    }

    pub fn rate_limit_db_path(&self) -> PathBuf {
        self.state_dir.join("rate-limits.sqlite3")
    }
}

/// Generates a starter owner-only `policy.toml` tailored to detected Orca agents.
pub fn default_policy_toml(detected_drivers: &[String], bot_name: Option<&str>) -> String {
    let priority: Vec<&str> = if detected_drivers.is_empty() {
        vec!["claude", "codex", "antigravity"]
    } else {
        let mut ordered: Vec<&str> = Vec::new();
        for d in detected_drivers {
            if KNOWN_CLI_DRIVERS.contains(&d.as_str()) && !ordered.contains(&d.as_str()) {
                ordered.push(d.as_str());
            }
        }
        for fallback in KNOWN_CLI_DRIVERS {
            if !ordered.contains(fallback) {
                ordered.push(fallback);
            }
        }
        ordered
    };
    let priority_toml = priority
        .iter()
        .map(|d| format!("\"{d}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let bot_comment = bot_name
        .map(|b| format!("# Target existing Orca Bot: {b}\n"))
        .unwrap_or_default();

    format!(
        r#"# Owner-only WAA Orca policy file (mode 0600/0400, never writable by agents)
{bot_comment}schema = 1

# === 1. Layer 1 deterministic hard boundaries ===
default_tier = "deny"
default_autonomy = "always_ask"
max_inbound_bytes = 16384
max_outbound_bytes = 8192
global_wake_limit_per_hour = 30

# === 2. Global never-share list (absolute priority across all tiers) ===
never_share = [
  "認証情報・パスワード・APIキー・トークン・秘密鍵・招待リンク",
  "健康状態・通院・病歴に関する情報",
  "収入・給与・貯蓄・投資・支払いなどお金に関する情報",
  "家族・交際・プライベート予定など私生活全般",
  "自宅住所や現在の正確な位置情報",
  "転職活動・副業・別事業に関する一切の情報",
]

# === 3. Existing Orca-connected LLM drivers (zero extra API keys required) ===
[llm]
mode = "orca_auto"
driver_priority = [{priority_toml}]
timeout_secs = 25

[llm.models]
claude = "haiku"
codex = "gpt-6.2-sol"
antigravity = "gemini-4-hydrogen"

# Optional override for local Ollama or direct OpenAI/Anthropic HTTP API:
# [llm.http_override]
# enabled = false
# provider = "openai"
# endpoint = "http://127.0.0.1:11434/v1/chat/completions"
# model = "qwen2.5:7b-instruct"
# api_key_file = "llm-api-key"

[dlp]
block_private_keys = true
block_common_tokens = true
forbidden_substrings_file = "dlp-deny.txt"

[escalation]
mode = "orca_needs_you"
# Save your Orca Automation Webhook URL into a 0600 file and uncomment:
# webhook_url_file = "escalate-webhook-url"

# === 4. Tier definitions (Layer 1 capability bounds + Layer 2 natural-language scope) ===
[tiers.stranger]
description = "初対面：用件の聞き取りと『確認してオーナーに伝えます』の受付のみ。予定・仕事・個人情報は一切開示しない。"
projection_file = "projections/stranger.json"
allow_auto_reply = false
allowed_reply_only = true
rate_limit_per_hour = 5
burst = 2

[tiers.colleague]
description = "同僚：担当案件の公開サマリーと粗い連絡可能枠のみ回答可。個人予定タイトル・私生活・別事業は非公開。"
projection_file = "projections/colleague.json"
allow_auto_reply = true
allowed_reply_only = true
rate_limit_per_hour = 15
burst = 3

[tiers.close_colleague]
description = "親しい同僚：担当案件の相談に加え、直近の空き時間候補（予定名は伏せる）と調査依頼の受付まで可。"
projection_file = "projections/close_colleague.json"
allow_auto_reply = true
allowed_reply_only = true
rate_limit_per_hour = 25
burst = 5

[tiers.full_share]
description = "全共有：オーナーが明示許可した相手。ただし never_share と静的 DLP は絶対優先。"
projection_file = "projections/full_share.json"
allow_auto_reply = true
allowed_reply_only = false
rate_limit_per_hour = 60
burst = 10

# === 5. Per-peer rules (keyed by 64-char lowercase hex Ed25519 public key) ===
# [peers."0000000000000000000000000000000000000000000000000000000000000000"]
# label = "colleague-name"
# tier = "colleague"
# autonomy = "always_ask"
# allowed_topics = ["project-status", "availability"]
# rules = [
#   "公開仕様と進捗サマリーのみ回答可。",
#   "日程確約や本番作業の依頼は必ず NEEDS_OWNER にしてオーナーへ確認すること。",
# ]
"#
    )
}
