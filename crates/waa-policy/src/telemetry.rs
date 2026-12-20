use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use uuid::Uuid;

use crate::config::{MAX_SECRET_FILE_BYTES, SecretString, read_owner_file};
use crate::error::PolicyError;

mod client;
mod cloudflared;
mod collector;
mod spool;
mod store;

pub use client::{ResolvedTelemetryClient, StandaloneTelemetryFile, TelemetryConfig};
pub use cloudflared::{parse_cloudflared_prometheus_metrics, scrape_loopback_cloudflared_metrics};
pub use collector::{CollectorServerConfig, run_collector_on_listener, run_collector_server};
pub use spool::TelemetrySpool;
pub use store::{IngestResult, PruneResult, TelemetryStore, format_summary_text};

pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;
pub const MAX_TELEMETRY_BATCH_SIZE: usize = 100;
pub const MAX_TELEMETRY_HTTP_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_TELEMETRY_HTTP_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CLOUDFLARED_METRICS_BYTES: usize = 256 * 1024;
pub const MAX_DURATION_MS: u64 = 3_600_000;
pub const MIN_TOKEN_LEN: usize = 24;
pub const DEFAULT_RETENTION_MAX_AGE_DAYS: u64 = 180;
pub const DEFAULT_RETENTION_MAX_ROWS: usize = 100_000;
pub const DEFAULT_SPOOL_MAX_EVENTS: usize = 2_000;
pub const DEFAULT_CLIENT_TIMEOUT_SECS: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryComponent {
    OrcaDaemon,
    GroupCli,
    Mcp,
    Projection,
    CloudflaredScraper,
}

impl TelemetryComponent {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OrcaDaemon => "orca_daemon",
            Self::GroupCli => "group_cli",
            Self::Mcp => "mcp",
            Self::Projection => "projection",
            Self::CloudflaredScraper => "cloudflared_scraper",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryEventKind {
    DmSend,
    DmReceive,
    GroupPost,
    GroupReceive,
    ManifestSync,
    ManifestCatchup,
    JudgeEval,
    DriverFallback,
    Quarantine,
}

impl TelemetryEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DmSend => "dm_send",
            Self::DmReceive => "dm_receive",
            Self::GroupPost => "group_post",
            Self::GroupReceive => "group_receive",
            Self::ManifestSync => "manifest_sync",
            Self::ManifestCatchup => "manifest_catchup",
            Self::JudgeEval => "judge_eval",
            Self::DriverFallback => "driver_fallback",
            Self::Quarantine => "quarantine",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryOutcome {
    Ok,
    Partial,
    Blocked,
    Timeout,
    Error,
    AlreadyCurrent,
    NoWake,
    AskOwner,
}

impl TelemetryOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Partial => "partial",
            Self::Blocked => "blocked",
            Self::Timeout => "timeout",
            Self::Error => "error",
            Self::AlreadyCurrent => "already_current",
            Self::NoWake => "no_wake",
            Self::AskOwner => "ask_owner",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryLink {
    Direct,
    Relay,
    Unknown,
}

impl TelemetryLink {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_network_link(link: Option<&str>) -> Self {
        match link.map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("direct") => Self::Direct,
            Some("relay") => Self::Relay,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryDriver {
    None,
    Claude,
    Codex,
    Antigravity,
    Http,
}

impl TelemetryDriver {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Http => "http",
        }
    }

    pub fn from_driver_name(name: &str) -> Self {
        match name {
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "antigravity" | "agy" => Self::Antigravity,
            "http" => Self::Http,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReasonCode {
    None,
    Unsigned,
    UnknownKey,
    BadSignature,
    ReplayedMessage,
    GroupEpochMismatch,
    ManifestEpochRollback,
    ManifestEquivocation,
    GroupMemberRevoked,
    GroupParticipantsMismatch,
    Other,
}

impl QuarantineReasonCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unsigned => "unsigned",
            Self::UnknownKey => "unknown_key",
            Self::BadSignature => "bad_signature",
            Self::ReplayedMessage => "replayed_message",
            Self::GroupEpochMismatch => "group_epoch_mismatch",
            Self::ManifestEpochRollback => "manifest_epoch_rollback",
            Self::ManifestEquivocation => "manifest_equivocation",
            Self::GroupMemberRevoked => "group_member_revoked",
            Self::GroupParticipantsMismatch => "group_participants_mismatch",
            Self::Other => "other",
        }
    }

    pub fn from_reason_str(reason: &str) -> Self {
        match reason {
            "unsigned" | "unsigned_message" => Self::Unsigned,
            "unknown_key" | "unknown_sender" | "unknown_group_member" => Self::UnknownKey,
            "bad_signature" | "invalid_signature" => Self::BadSignature,
            "replayed_message" => Self::ReplayedMessage,
            "group_epoch_mismatch" => Self::GroupEpochMismatch,
            "manifest_epoch_rollback" => Self::ManifestEpochRollback,
            "manifest_equivocation" => Self::ManifestEquivocation,
            "group_member_revoked" => Self::GroupMemberRevoked,
            "group_participants_mismatch" => Self::GroupParticipantsMismatch,
            _ => Self::Other,
        }
    }
}

/// Strictly fixed-schema operational telemetry event.
///
/// PRIVACY INVARIANT: Contains ZERO message bodies, ZERO raw logs, ZERO peer/group/thread/message
/// identifiers, ZERO public keys, ZERO file paths, ZERO hostnames/IPs, ZERO secrets, and ZERO
/// arbitrary error strings. Unknown fields are rejected on deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEvent {
    pub schema: u32,
    pub event_id: String,
    pub ts_epoch_secs: i64,
    pub waa_version: String,
    pub os_arch: String,
    pub component: TelemetryComponent,
    pub event_kind: TelemetryEventKind,
    pub outcome: TelemetryOutcome,
    pub transport_link: TelemetryLink,
    pub duration_ms: u64,
    pub driver: TelemetryDriver,
    pub fallback_count: u16,
    pub retry_count: u16,
    pub quarantine_reason: QuarantineReasonCode,
}

impl TelemetryEvent {
    pub fn new(
        component: TelemetryComponent,
        event_kind: TelemetryEventKind,
        outcome: TelemetryOutcome,
    ) -> Self {
        Self {
            schema: TELEMETRY_SCHEMA_VERSION,
            event_id: Uuid::new_v4().to_string(),
            ts_epoch_secs: now_epoch_secs(),
            waa_version: env!("CARGO_PKG_VERSION").to_string(),
            os_arch: current_os_arch().to_string(),
            component,
            event_kind,
            outcome,
            transport_link: TelemetryLink::Unknown,
            duration_ms: 0,
            driver: TelemetryDriver::None,
            fallback_count: 0,
            retry_count: 0,
            quarantine_reason: QuarantineReasonCode::None,
        }
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != TELEMETRY_SCHEMA_VERSION {
            return Err(PolicyError::validation(
                "Unsupported telemetry event schema version",
            ));
        }
        if Uuid::parse_str(&self.event_id).is_err() {
            return Err(PolicyError::validation(
                "telemetry event_id must be a valid UUID",
            ));
        }
        if self.ts_epoch_secs < 1_700_000_000 || self.ts_epoch_secs > 4_102_444_800 {
            return Err(PolicyError::validation(
                "telemetry ts_epoch_secs out of valid range",
            ));
        }
        if self.waa_version.is_empty()
            || self.waa_version.len() > 32
            || !self
                .waa_version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(PolicyError::validation("Invalid telemetry waa_version"));
        }
        if !matches!(
            self.os_arch.as_str(),
            "linux-x86_64" | "linux-aarch64" | "macos-aarch64" | "macos-x86_64" | "other"
        ) {
            return Err(PolicyError::validation(
                "telemetry os_arch must be an allowlisted platform label",
            ));
        }
        if self.duration_ms > MAX_DURATION_MS {
            return Err(PolicyError::validation(
                "telemetry duration_ms exceeds allowed maximum",
            ));
        }
        if self.fallback_count > 16 || self.retry_count > 32 {
            return Err(PolicyError::validation(
                "telemetry counter exceeds allowed maximum",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventBatchRequest {
    pub schema: u32,
    pub events: Vec<TelemetryEvent>,
}

/// Strictly allowlisted 4-metric sample scraped from a local loopback `cloudflared` metrics server.
/// Stored separately from endpoint operational events so relay tunnel counters are never conflated
/// with endpoint message/post counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflaredSample {
    pub schema: u32,
    pub sample_id: String,
    pub ts_epoch_secs: i64,
    pub total_requests: u64,
    pub request_errors: u64,
    pub ha_connections: u64,
    pub concurrent_requests: u64,
}

impl CloudflaredSample {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema != TELEMETRY_SCHEMA_VERSION {
            return Err(PolicyError::validation(
                "Unsupported cloudflared sample schema version",
            ));
        }
        if Uuid::parse_str(&self.sample_id).is_err() {
            return Err(PolicyError::validation(
                "cloudflared sample_id must be a valid UUID",
            ));
        }
        if self.ts_epoch_secs < 1_700_000_000 || self.ts_epoch_secs > 4_102_444_800 {
            return Err(PolicyError::validation(
                "cloudflared sample ts_epoch_secs out of valid range",
            ));
        }
        Ok(())
    }
}

pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn current_os_arch() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("macos", "aarch64") => "macos-aarch64",
        ("macos", "x86_64") => "macos-x86_64",
        _ => "other",
    }
}

pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1])) // RFC 6598 CGNAT / Tailscale / NetBird
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        }
    }
}

/// Validates a collector bind address (`--bind`).
/// Refuses wildcard (`0.0.0.0`, `::`) and public IPs so the collector is never exposed publicly.
pub fn validate_collector_bind_addr(bind: &str) -> Result<SocketAddr, PolicyError> {
    let addr: SocketAddr = bind
        .parse()
        .map_err(|_| PolicyError::config("Invalid collector --bind socket address"))?;
    if addr.ip().is_unspecified() {
        return Err(PolicyError::config(
            "Refusing wildcard bind (0.0.0.0 / ::); bind explicitly to loopback or a private VPN IP",
        ));
    }
    if !is_private_or_loopback_ip(addr.ip()) {
        return Err(PolicyError::config(
            "Collector bind address must be loopback or a private VPN IP (RFC1918/CGNAT/ULA)",
        ));
    }
    Ok(addr)
}

fn validated_host<'a>(parsed: &'a Url, label: &str) -> Result<&'a str, PolicyError> {
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(PolicyError::config(format!(
            "{label} URL must not contain credentials, query, or fragment"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| PolicyError::config(format!("{label} URL missing host")))?;
    Ok(host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host))
}

/// Validates a telemetry collector target URL for client emission.
/// Allows plain HTTP ONLY for loopback or private VPN IPs; requires HTTPS otherwise.
pub fn validate_collector_url(raw: &str) -> Result<String, PolicyError> {
    let parsed =
        Url::parse(raw).map_err(|_| PolicyError::config("Invalid telemetry collector URL"))?;
    let bare = validated_host(&parsed, "Telemetry collector")?;
    let is_priv = bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<IpAddr>()
            .map(is_private_or_loopback_ip)
            .unwrap_or(false);
    match parsed.scheme() {
        "https" => {}
        "http" if is_priv => {}
        _ => {
            return Err(PolicyError::config(
                "Telemetry collector URL requires HTTPS (HTTP allowed only on loopback or private VPN IP)",
            ));
        }
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Validates a local `cloudflared` Prometheus metrics URL: MUST be loopback HTTP only!
pub fn validate_loopback_metrics_url(raw: &str) -> Result<String, PolicyError> {
    let parsed =
        Url::parse(raw).map_err(|_| PolicyError::config("Invalid cloudflared metrics URL"))?;
    if parsed.scheme() != "http" {
        return Err(PolicyError::config(
            "cloudflared metrics URL must use local loopback http://",
        ));
    }
    let bare = validated_host(&parsed, "cloudflared metrics")?;
    let is_loopback = bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if !is_loopback {
        return Err(PolicyError::config(
            "cloudflared metrics URL must target loopback only (127.0.0.1, ::1, or localhost)",
        ));
    }
    Ok(parsed.as_str().to_string())
}

pub fn load_token_file(path: &Path) -> Result<SecretString, PolicyError> {
    let raw = read_owner_file(path, true, MAX_SECRET_FILE_BYTES, "telemetry token_file")?;
    let trimmed = raw.trim().to_string();
    if trimmed.len() < MIN_TOKEN_LEN {
        return Err(PolicyError::config(format!(
            "Telemetry token must be at least {MIN_TOKEN_LEN} characters"
        )));
    }
    Ok(SecretString::new(trimmed))
}

/// Generates a 256-bit cryptographically random hex token file with mode `0600`.
pub fn generate_token_file(path: &Path) -> Result<PathBuf, PolicyError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|_| PolicyError::storage("Cannot create telemetry token directory"))?;
    }
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| {
            PolicyError::storage(
                "Cannot create telemetry token file (refusing to overwrite existing file)",
            )
        })?;
    std::io::Write::write_all(&mut file, format!("{token}\n").as_bytes())
        .map_err(|_| PolicyError::storage("Cannot write telemetry token file"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|_| PolicyError::storage("Cannot set 0600 permissions on telemetry token file"))?;
    Ok(path.to_path_buf())
}

fn build_telemetry_http_client(timeout: Duration) -> Result<reqwest::Client, PolicyError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|_| PolicyError::storage("Cannot initialize telemetry HTTP client"))
}

fn ensure_sqlite_file_0600(path: &Path, label: &str) -> Result<(), PolicyError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|_| PolicyError::storage(format!("Cannot create {label} directory")))?;
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => {
            return Err(PolicyError::storage(format!(
                "Cannot create {label} database"
            )));
        }
    }
    Ok(())
}
