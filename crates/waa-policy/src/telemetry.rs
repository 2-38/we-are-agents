use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use url::Url;
use uuid::Uuid;

use waa_core::validation::resolve_local_path;

use crate::config::{MAX_SECRET_FILE_BYTES, SecretString, read_owner_file};
use crate::error::PolicyError;

pub const TELEMETRY_SCHEMA_VERSION: u32 = 1;
pub const MAX_TELEMETRY_BATCH_SIZE: usize = 100;
pub const MAX_TELEMETRY_HTTP_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_TELEMETRY_HTTP_BODY_BYTES: usize = 64 * 1024;
pub const MAX_CLOUDFLARED_METRICS_BYTES: usize = 256 * 1024;
pub const MAX_DURATION_MS: u64 = 3_600_000;
pub const MIN_TOKEN_LEN: usize = 24;
pub const DEFAULT_RETENTION_MAX_AGE_DAYS: u64 = 90;
pub const DEFAULT_RETENTION_MAX_ROWS: usize = 100_000;
pub const DEFAULT_SPOOL_MAX_EVENTS: usize = 2_000;
pub const DEFAULT_CLIENT_TIMEOUT_SECS: u64 = 3;

const ALLOWED_CLOUDFLARED_METRICS: [&str; 4] = [
    "cloudflared_tunnel_total_requests",
    "cloudflared_tunnel_request_errors",
    "cloudflared_tunnel_ha_connections",
    "cloudflared_tunnel_concurrent_requests_per_tunnel",
];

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

    pub fn from_reason_link(link: Option<&str>) -> Self {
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

/// Opt-in telemetry client configuration (default OFF).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub collector_url: Option<String>,
    #[serde(default)]
    pub token_file: Option<String>,
    #[serde(default)]
    pub spool_file: Option<String>,
    #[serde(default = "default_client_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_spool_max_events")]
    pub max_spool_events: usize,
}

fn default_client_timeout_secs() -> u64 {
    DEFAULT_CLIENT_TIMEOUT_SECS
}

fn default_spool_max_events() -> usize {
    DEFAULT_SPOOL_MAX_EVENTS
}

/// Standalone TOML wrapper for non-Orca hosts (`telemetry-client.toml`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandaloneTelemetryFile {
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

/// Resolved, validated opt-in telemetry client ready for non-blocking event recording & flush.
#[derive(Clone)]
pub struct ResolvedTelemetryClient {
    collector_url: String,
    token: Arc<SecretString>,
    spool_path: PathBuf,
    timeout: Duration,
    max_spool_events: usize,
}

impl ResolvedTelemetryClient {
    pub fn from_config(
        base_dir: &Path,
        state_dir: &Path,
        cfg: &TelemetryConfig,
    ) -> Result<Option<Self>, PolicyError> {
        if !cfg.enabled {
            return Ok(None);
        }
        let raw_url = cfg.collector_url.as_deref().ok_or_else(|| {
            PolicyError::config("telemetry.collector_url is required when telemetry.enabled = true")
        })?;
        let collector_url = validate_collector_url(raw_url)?;
        let rel_tok = cfg.token_file.as_deref().ok_or_else(|| {
            PolicyError::config("telemetry.token_file is required when telemetry.enabled = true")
        })?;
        let tok_path = resolve_local_path(base_dir, rel_tok)
            .map_err(|_| PolicyError::config("Invalid telemetry.token_file path"))?;
        let token = load_token_file(&tok_path)?;
        let spool_path = match &cfg.spool_file {
            Some(rel) => resolve_local_path(base_dir, rel)
                .map_err(|_| PolicyError::config("Invalid telemetry.spool_file path"))?,
            None => state_dir.join("telemetry-spool.sqlite3"),
        };
        let timeout_secs = cfg.timeout_secs.clamp(1, 15);
        let max_spool_events = cfg.max_spool_events.clamp(10, 50_000);
        Ok(Some(Self {
            collector_url,
            token: Arc::new(token),
            spool_path,
            timeout: Duration::from_secs(timeout_secs),
            max_spool_events,
        }))
    }

    pub fn from_standalone_file(path: &Path) -> Result<Option<Self>, PolicyError> {
        let raw = read_owner_file(path, true, 64 * 1024, "telemetry client config")?;
        let parsed: StandaloneTelemetryFile = toml::from_str(&raw)
            .map_err(|e| PolicyError::config(format!("Invalid telemetry client TOML: {e}")))?;
        let base_dir = path
            .parent()
            .ok_or_else(|| PolicyError::config("Invalid telemetry config directory"))?;
        Self::from_config(base_dir, &base_dir.join("state"), &parsed.telemetry)
    }

    pub fn collector_url(&self) -> &str {
        &self.collector_url
    }

    pub fn spool_path(&self) -> &Path {
        &self.spool_path
    }

    /// Best-effort local spool enqueue (never blocks core processing, never returns an error).
    pub fn record_event_nonblocking(&self, event: TelemetryEvent) {
        if event.validate().is_err() {
            return;
        }
        if let Ok(mut spool) = TelemetrySpool::open(&self.spool_path, self.max_spool_events) {
            let _ = spool.enqueue_event(&event);
        }
    }

    /// Best-effort non-blocking flush of spooled endpoint events (bounded timeout, no redirects).
    /// Returns `(sent_count, remaining_count)`; silently keeps unsent events in spool on outage.
    pub async fn flush_events_best_effort(&self) -> (usize, usize) {
        let Ok(mut spool) = TelemetrySpool::open(&self.spool_path, self.max_spool_events) else {
            return (0, 0);
        };
        let Ok(batch) = spool.peek_events(50) else {
            return (0, 0);
        };
        if batch.is_empty() {
            return (0, 0);
        }
        let ids: Vec<String> = batch.iter().map(|e| e.event_id.clone()).collect();
        let req_body = EventBatchRequest {
            schema: TELEMETRY_SCHEMA_VERSION,
            events: batch,
        };
        let Ok(client) = build_telemetry_http_client(self.timeout) else {
            let rem = spool.event_count().unwrap_or(ids.len());
            return (0, rem);
        };
        let url = format!("{}/v1/events", self.collector_url.trim_end_matches('/'));
        let send_ok = match client
            .post(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.token.expose()))
            .header(CONTENT_TYPE, "application/json")
            .json(&req_body)
            .send()
            .await
        {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        };
        if send_ok {
            let _ = spool.delete_events(&ids);
            let rem = spool.event_count().unwrap_or(0);
            (ids.len(), rem)
        } else {
            let rem = spool.event_count().unwrap_or(ids.len());
            (0, rem)
        }
    }

    /// Best-effort enqueue + flush of one `CloudflaredSample` (never fails core operations).
    pub async fn record_and_flush_cloudflared(
        &self,
        sample: &CloudflaredSample,
    ) -> Result<(usize, usize), PolicyError> {
        sample.validate()?;
        let mut spool = TelemetrySpool::open(&self.spool_path, self.max_spool_events)?;
        spool.enqueue_cloudflared(sample)?;
        self.flush_cloudflared_best_effort().await
    }

    pub async fn flush_cloudflared_best_effort(&self) -> Result<(usize, usize), PolicyError> {
        let mut spool = TelemetrySpool::open(&self.spool_path, self.max_spool_events)?;
        let samples = spool.peek_cloudflared(20)?;
        if samples.is_empty() {
            return Ok((0, 0));
        }
        let client = build_telemetry_http_client(self.timeout)?;
        let url = format!(
            "{}/v1/cloudflared",
            self.collector_url.trim_end_matches('/')
        );
        let mut sent = 0usize;
        for sample in &samples {
            let ok = match client
                .post(&url)
                .header(AUTHORIZATION, format!("Bearer {}", self.token.expose()))
                .header(CONTENT_TYPE, "application/json")
                .json(sample)
                .send()
                .await
            {
                Ok(resp) => resp.status().is_success(),
                Err(_) => false,
            };
            if ok {
                let _ = spool.delete_cloudflared(std::slice::from_ref(&sample.sample_id));
                sent += 1;
            } else {
                break;
            }
        }
        let remaining = spool.cloudflared_count().unwrap_or(0);
        Ok((sent, remaining))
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

/// Validates a telemetry collector target URL for client emission.
/// Allows plain HTTP ONLY for loopback or private VPN IPs; requires HTTPS otherwise.
pub fn validate_collector_url(raw: &str) -> Result<String, PolicyError> {
    let parsed =
        Url::parse(raw).map_err(|_| PolicyError::config("Invalid telemetry collector URL"))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(PolicyError::config(
            "Telemetry collector URL must not contain credentials, query, or fragment",
        ));
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| PolicyError::config("Telemetry collector URL missing host"))?;
    let bare = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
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
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(PolicyError::config(
            "cloudflared metrics URL must not contain credentials, query, or fragment",
        ));
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| PolicyError::config("cloudflared metrics URL missing host"))?;
    let bare = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn build_telemetry_http_client(timeout: Duration) -> Result<reqwest::Client, PolicyError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|_| PolicyError::storage("Cannot initialize telemetry HTTP client"))
}

/// Parses Prometheus text exposition format, extracting ONLY the 4 allowlisted `cloudflared`
/// tunnel metrics and ignoring all other metrics and label contents.
pub fn parse_cloudflared_prometheus_metrics(text: &str) -> Result<CloudflaredSample, PolicyError> {
    let mut sums: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut found_any = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Metric name ends at '{' (labels) or whitespace.
        let name_end = line
            .find(|c: char| c == '{' || c.is_ascii_whitespace())
            .unwrap_or(line.len());
        let metric_name = &line[..name_end];
        let Some(&allowed) = ALLOWED_CLOUDFLARED_METRICS
            .iter()
            .find(|&&m| m == metric_name)
        else {
            continue;
        };

        // Locate value token after optional `{...}` labels (quote-aware so `}` inside `"..."` is ignored).
        let after_labels = if line[name_end..].starts_with('{') {
            let Some(close_rel) = find_prometheus_label_end(&line[name_end..]) else {
                continue;
            };
            &line[name_end + close_rel + 1..]
        } else {
            &line[name_end..]
        };
        let Some(val_token) = after_labels.split_whitespace().next() else {
            continue;
        };
        let Ok(parsed_f64) = val_token.parse::<f64>() else {
            continue;
        };
        if !parsed_f64.is_finite() || parsed_f64 < 0.0 {
            continue;
        }
        let val_u64 = parsed_f64.round() as u64;
        *sums.entry(allowed).or_insert(0) = sums
            .get(allowed)
            .copied()
            .unwrap_or(0)
            .saturating_add(val_u64);
        found_any = true;
    }

    if !found_any {
        return Err(PolicyError::validation(
            "No allowlisted cloudflared_tunnel_* metrics found in response",
        ));
    }

    Ok(CloudflaredSample {
        schema: TELEMETRY_SCHEMA_VERSION,
        sample_id: Uuid::new_v4().to_string(),
        ts_epoch_secs: now_epoch_secs(),
        total_requests: sums
            .get("cloudflared_tunnel_total_requests")
            .copied()
            .unwrap_or(0),
        request_errors: sums
            .get("cloudflared_tunnel_request_errors")
            .copied()
            .unwrap_or(0),
        ha_connections: sums
            .get("cloudflared_tunnel_ha_connections")
            .copied()
            .unwrap_or(0),
        concurrent_requests: sums
            .get("cloudflared_tunnel_concurrent_requests_per_tunnel")
            .copied()
            .unwrap_or(0),
    })
}

/// Fetches local loopback `cloudflared` Prometheus `/metrics` with redirects disabled and parses
/// strictly the 4 allowlisted metrics.
pub async fn scrape_loopback_cloudflared_metrics(
    metrics_url: &str,
    timeout: Duration,
) -> Result<CloudflaredSample, PolicyError> {
    let valid_url = validate_loopback_metrics_url(metrics_url)?;
    let client = build_telemetry_http_client(timeout)?;
    let resp = client.get(&valid_url).send().await.map_err(|_| {
        PolicyError::storage("Failed connecting to local cloudflared metrics endpoint")
    })?;
    if !resp.status().is_success() {
        return Err(PolicyError::storage(format!(
            "Local cloudflared metrics endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| PolicyError::storage("Failed reading local cloudflared metrics body"))?;
    if bytes.len() > MAX_CLOUDFLARED_METRICS_BYTES {
        return Err(PolicyError::validation(
            "Local cloudflared metrics response exceeded size limit",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| PolicyError::validation("Non-UTF-8 cloudflared metrics body"))?;
    parse_cloudflared_prometheus_metrics(text)
}

/// Local SQLite spool (`0600`) for non-blocking client delivery with bounded capacity.
pub struct TelemetrySpool {
    db: Connection,
    max_events: usize,
}

impl TelemetrySpool {
    pub fn open(path: &Path, max_events: usize) -> Result<Self, PolicyError> {
        ensure_sqlite_file_0600(path, "telemetry spool")?;
        let db = Connection::open(path)
            .map_err(|_| PolicyError::storage("Cannot open telemetry spool database"))?;
        db.busy_timeout(Duration::from_secs(5))
            .map_err(|_| PolicyError::storage("Cannot configure telemetry spool database"))?;
        db.execute_batch(
            "PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS spool_events (
                 event_id TEXT PRIMARY KEY,
                 ts_epoch_secs INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS spool_cloudflared (
                 sample_id TEXT PRIMARY KEY,
                 ts_epoch_secs INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );",
        )
        .map_err(|_| PolicyError::storage("Cannot initialize telemetry spool schema"))?;
        Ok(Self {
            db,
            max_events: max_events.max(10),
        })
    }

    pub fn enqueue_event(&mut self, event: &TelemetryEvent) -> Result<(), PolicyError> {
        event.validate()?;
        let payload = serde_json::to_string(event)
            .map_err(|_| PolicyError::storage("Cannot serialize telemetry event"))?;
        self.db
            .execute(
                "INSERT OR IGNORE INTO spool_events (event_id, ts_epoch_secs, payload_json)
                 VALUES (?1, ?2, ?3)",
                params![event.event_id, event.ts_epoch_secs, payload],
            )
            .map_err(|_| PolicyError::storage("Cannot insert spool event"))?;
        self.enforce_cap("spool_events", "event_id")?;
        Ok(())
    }

    pub fn enqueue_cloudflared(&mut self, sample: &CloudflaredSample) -> Result<(), PolicyError> {
        sample.validate()?;
        let payload = serde_json::to_string(sample)
            .map_err(|_| PolicyError::storage("Cannot serialize cloudflared sample"))?;
        self.db
            .execute(
                "INSERT OR IGNORE INTO spool_cloudflared (sample_id, ts_epoch_secs, payload_json)
                 VALUES (?1, ?2, ?3)",
                params![sample.sample_id, sample.ts_epoch_secs, payload],
            )
            .map_err(|_| PolicyError::storage("Cannot insert spool cloudflared sample"))?;
        self.enforce_cap("spool_cloudflared", "sample_id")?;
        Ok(())
    }

    fn enforce_cap(&mut self, table: &str, pk: &str) -> Result<(), PolicyError> {
        let sql = format!(
            "DELETE FROM {table} WHERE {pk} IN (
                SELECT {pk} FROM {table}
                ORDER BY ts_epoch_secs DESC, {pk} DESC
                LIMIT -1 OFFSET ?1
            )"
        );
        self.db
            .execute(&sql, params![self.max_events as i64])
            .map_err(|_| PolicyError::storage("Cannot prune telemetry spool"))?;
        Ok(())
    }

    pub fn peek_events(&self, limit: usize) -> Result<Vec<TelemetryEvent>, PolicyError> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT payload_json FROM spool_events ORDER BY ts_epoch_secs ASC, event_id ASC LIMIT ?1",
            )
            .map_err(|_| PolicyError::storage("Cannot prepare spool events query"))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| r.get::<_, String>(0))
            .map_err(|_| PolicyError::storage("Cannot query spool events"))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(raw) = row
                && let Ok(ev) = serde_json::from_str::<TelemetryEvent>(&raw)
            {
                out.push(ev);
            }
        }
        Ok(out)
    }

    pub fn peek_cloudflared(&self, limit: usize) -> Result<Vec<CloudflaredSample>, PolicyError> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT payload_json FROM spool_cloudflared ORDER BY ts_epoch_secs ASC, sample_id ASC LIMIT ?1",
            )
            .map_err(|_| PolicyError::storage("Cannot prepare spool cloudflared query"))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| r.get::<_, String>(0))
            .map_err(|_| PolicyError::storage("Cannot query spool cloudflared"))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(raw) = row
                && let Ok(sample) = serde_json::from_str::<CloudflaredSample>(&raw)
            {
                out.push(sample);
            }
        }
        Ok(out)
    }

    pub fn delete_events(&mut self, ids: &[String]) -> Result<(), PolicyError> {
        for id in ids {
            self.db
                .execute("DELETE FROM spool_events WHERE event_id = ?1", params![id])
                .map_err(|_| PolicyError::storage("Cannot delete flushed spool event"))?;
        }
        Ok(())
    }

    pub fn delete_cloudflared(&mut self, ids: &[String]) -> Result<(), PolicyError> {
        for id in ids {
            self.db
                .execute(
                    "DELETE FROM spool_cloudflared WHERE sample_id = ?1",
                    params![id],
                )
                .map_err(|_| PolicyError::storage("Cannot delete flushed cloudflared sample"))?;
        }
        Ok(())
    }

    pub fn event_count(&self) -> Result<usize, PolicyError> {
        let cnt: i64 = self
            .db
            .query_row("SELECT COUNT(*) FROM spool_events", [], |r| r.get(0))
            .map_err(|_| PolicyError::storage("Cannot count spool events"))?;
        Ok(cnt.max(0) as usize)
    }

    pub fn cloudflared_count(&self) -> Result<usize, PolicyError> {
        let cnt: i64 = self
            .db
            .query_row("SELECT COUNT(*) FROM spool_cloudflared", [], |r| r.get(0))
            .map_err(|_| PolicyError::storage("Cannot count spool cloudflared samples"))?;
        Ok(cnt.max(0) as usize)
    }
}

/// Central SQLite collector store (`telemetry.sqlite3`, mode `0600`) with idempotent dedup,
/// automatic retention pruning, and period-based aggregation.
pub struct TelemetryStore {
    db: Connection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResult {
    pub accepted: usize,
    pub deduplicated: usize,
    pub pruned: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneResult {
    pub events_deleted: usize,
    pub cloudflared_deleted: usize,
}

impl TelemetryStore {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        ensure_sqlite_file_0600(path, "telemetry collector")?;
        let db = Connection::open(path)
            .map_err(|_| PolicyError::storage("Cannot open telemetry collector database"))?;
        db.busy_timeout(Duration::from_secs(15))
            .map_err(|_| PolicyError::storage("Cannot configure telemetry collector database"))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS telemetry_events (
                 event_id          TEXT PRIMARY KEY,
                 ts_epoch_secs     INTEGER NOT NULL,
                 waa_version       TEXT NOT NULL,
                 os_arch           TEXT NOT NULL,
                 component         TEXT NOT NULL,
                 event_kind        TEXT NOT NULL,
                 outcome           TEXT NOT NULL,
                 transport_link    TEXT NOT NULL,
                 duration_ms       INTEGER NOT NULL,
                 driver            TEXT NOT NULL,
                 fallback_count    INTEGER NOT NULL,
                 retry_count       INTEGER NOT NULL,
                 quarantine_reason TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_telemetry_events_ts
                 ON telemetry_events(ts_epoch_secs);
             CREATE TABLE IF NOT EXISTS cloudflared_samples (
                 sample_id           TEXT PRIMARY KEY,
                 ts_epoch_secs       INTEGER NOT NULL,
                 total_requests      INTEGER NOT NULL,
                 request_errors      INTEGER NOT NULL,
                 ha_connections      INTEGER NOT NULL,
                 concurrent_requests INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_cloudflared_samples_ts
                 ON cloudflared_samples(ts_epoch_secs);",
        )
        .map_err(|_| PolicyError::storage("Cannot initialize telemetry collector schema"))?;
        Ok(Self { db })
    }

    pub fn ingest_events(
        &mut self,
        events: &[TelemetryEvent],
        max_age_days: u64,
        max_rows: usize,
    ) -> Result<IngestResult, PolicyError> {
        if events.len() > MAX_TELEMETRY_BATCH_SIZE {
            return Err(PolicyError::validation(
                "Telemetry batch exceeds maximum size",
            ));
        }
        for ev in events {
            ev.validate()?;
        }

        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot begin telemetry ingest transaction"))?;

        let tx_res = (|| -> Result<(usize, usize), PolicyError> {
            let mut accepted = 0usize;
            let mut deduplicated = 0usize;
            for ev in events {
                let changed = self
                    .db
                    .execute(
                        "INSERT OR IGNORE INTO telemetry_events (
                            event_id, ts_epoch_secs, waa_version, os_arch, component,
                            event_kind, outcome, transport_link, duration_ms, driver,
                            fallback_count, retry_count, quarantine_reason
                         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                        params![
                            ev.event_id,
                            ev.ts_epoch_secs,
                            ev.waa_version,
                            ev.os_arch,
                            ev.component.as_str(),
                            ev.event_kind.as_str(),
                            ev.outcome.as_str(),
                            ev.transport_link.as_str(),
                            ev.duration_ms as i64,
                            ev.driver.as_str(),
                            ev.fallback_count as i64,
                            ev.retry_count as i64,
                            ev.quarantine_reason.as_str(),
                        ],
                    )
                    .map_err(|_| PolicyError::storage("Cannot insert telemetry event"))?;
                if changed == 1 {
                    accepted += 1;
                } else {
                    deduplicated += 1;
                }
            }
            Ok((accepted, deduplicated))
        })();

        let (accepted, deduplicated) = match tx_res {
            Ok(v) => {
                self.db
                    .execute_batch("COMMIT")
                    .map_err(|_| PolicyError::storage("Cannot commit telemetry ingest"))?;
                v
            }
            Err(err) => {
                let _ = self.db.execute_batch("ROLLBACK");
                return Err(err);
            }
        };

        let prune = self.prune(max_age_days, max_rows)?;
        Ok(IngestResult {
            accepted,
            deduplicated,
            pruned: prune.events_deleted,
        })
    }

    pub fn ingest_cloudflared(
        &mut self,
        sample: &CloudflaredSample,
        max_age_days: u64,
        max_rows: usize,
    ) -> Result<IngestResult, PolicyError> {
        sample.validate()?;
        let changed = self
            .db
            .execute(
                "INSERT OR IGNORE INTO cloudflared_samples (
                    sample_id, ts_epoch_secs, total_requests, request_errors,
                    ha_connections, concurrent_requests
                 ) VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    sample.sample_id,
                    sample.ts_epoch_secs,
                    sample.total_requests as i64,
                    sample.request_errors as i64,
                    sample.ha_connections as i64,
                    sample.concurrent_requests as i64,
                ],
            )
            .map_err(|_| PolicyError::storage("Cannot insert cloudflared sample"))?;
        let prune = self.prune(max_age_days, max_rows)?;
        Ok(IngestResult {
            accepted: changed,
            deduplicated: usize::from(changed == 0),
            pruned: prune.cloudflared_deleted,
        })
    }

    pub fn prune(
        &mut self,
        max_age_days: u64,
        max_rows: usize,
    ) -> Result<PruneResult, PolicyError> {
        let cutoff = now_epoch_secs().saturating_sub((max_age_days.max(1) * 86_400) as i64);
        let cap = max_rows.max(100) as i64;

        let ev_age = self
            .db
            .execute(
                "DELETE FROM telemetry_events WHERE ts_epoch_secs < ?1",
                params![cutoff],
            )
            .map_err(|_| PolicyError::storage("Cannot age-prune telemetry events"))?;
        let ev_cap = self
            .db
            .execute(
                "DELETE FROM telemetry_events WHERE event_id IN (
                    SELECT event_id FROM telemetry_events
                    ORDER BY ts_epoch_secs DESC, event_id DESC
                    LIMIT -1 OFFSET ?1
                 )",
                params![cap],
            )
            .map_err(|_| PolicyError::storage("Cannot cap-prune telemetry events"))?;

        let cf_age = self
            .db
            .execute(
                "DELETE FROM cloudflared_samples WHERE ts_epoch_secs < ?1",
                params![cutoff],
            )
            .map_err(|_| PolicyError::storage("Cannot age-prune cloudflared samples"))?;
        let cf_cap = self
            .db
            .execute(
                "DELETE FROM cloudflared_samples WHERE sample_id IN (
                    SELECT sample_id FROM cloudflared_samples
                    ORDER BY ts_epoch_secs DESC, sample_id DESC
                    LIMIT -1 OFFSET ?1
                 )",
                params![cap],
            )
            .map_err(|_| PolicyError::storage("Cannot cap-prune cloudflared samples"))?;

        Ok(PruneResult {
            events_deleted: ev_age + ev_cap,
            cloudflared_deleted: cf_age + cf_cap,
        })
    }

    /// Produces a period-scoped operational summary separating endpoint operational metrics from
    /// optional `cloudflared` tunnel counters (cumulative, period delta, and restart resets).
    pub fn summarize(
        &self,
        period_label: &str,
        since_epoch_secs: Option<i64>,
    ) -> Result<Value, PolicyError> {
        let min_ts = since_epoch_secs.unwrap_or(0);
        let mut stmt = self
            .db
            .prepare(
                "SELECT event_kind, outcome, transport_link, duration_ms, driver,
                        fallback_count, retry_count, quarantine_reason, os_arch
                 FROM telemetry_events
                 WHERE ts_epoch_secs >= ?1
                 ORDER BY ts_epoch_secs ASC",
            )
            .map_err(|_| PolicyError::storage("Cannot query telemetry events for summary"))?;

        type EventRow = (
            String,
            String,
            String,
            i64,
            String,
            i64,
            i64,
            String,
            String,
        );
        let rows = stmt
            .query_map(params![min_ts], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            })
            .map_err(|_| PolicyError::storage("Cannot iterate telemetry summary rows"))?;

        let mut total_events = 0usize;
        let mut by_kind: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        let mut latencies_by_kind: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let mut by_link: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_driver: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_quarantine: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_os_arch: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_fallbacks = 0u64;
        let mut total_retries = 0u64;

        for row in rows {
            let (kind, outcome, link, dur_ms, driver, fb, rt, q_reason, os_arch): EventRow =
                row.map_err(|_| PolicyError::storage("Cannot decode telemetry summary row"))?;
            total_events += 1;
            *by_kind
                .entry(kind.clone())
                .or_default()
                .entry(outcome)
                .or_insert(0) += 1;
            latencies_by_kind
                .entry(kind)
                .or_default()
                .push(dur_ms.max(0) as u64);
            *by_link.entry(link).or_insert(0) += 1;
            if driver != "none" {
                *by_driver.entry(driver).or_insert(0) += 1;
            }
            if q_reason != "none" {
                *by_quarantine.entry(q_reason).or_insert(0) += 1;
            }
            *by_os_arch.entry(os_arch).or_insert(0) += 1;
            total_fallbacks += fb.max(0) as u64;
            total_retries += rt.max(0) as u64;
        }

        let mut kind_stats = serde_json::Map::new();
        for (kind, outcomes) in &by_kind {
            let count: usize = outcomes.values().sum();
            let ok_count = outcomes.get("ok").copied().unwrap_or(0)
                + outcomes.get("already_current").copied().unwrap_or(0)
                + outcomes.get("no_wake").copied().unwrap_or(0);
            let success_rate_pct = if count > 0 {
                ((ok_count as f64 / count as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let mut lats = latencies_by_kind.remove(kind).unwrap_or_default();
            lats.sort_unstable();
            let p50 = percentile(&lats, 50);
            let p95 = percentile(&lats, 95);
            let max_ms = lats.last().copied().unwrap_or(0);
            kind_stats.insert(
                kind.clone(),
                json!({
                    "total": count,
                    "success_rate_pct": success_rate_pct,
                    "outcomes": outcomes,
                    "latency_ms": { "p50": p50, "p95": p95, "max": max_ms },
                }),
            );
        }

        // Summarize optional `cloudflared` tunnel samples separately from endpoint post counts.
        let mut cf_stmt = self
            .db
            .prepare(
                "SELECT ts_epoch_secs, total_requests, request_errors, ha_connections, concurrent_requests
                 FROM cloudflared_samples
                 WHERE ts_epoch_secs >= ?1
                 ORDER BY ts_epoch_secs ASC, sample_id ASC",
            )
            .map_err(|_| PolicyError::storage("Cannot query cloudflared samples for summary"))?;
        type CfRow = (i64, i64, i64, i64, i64);
        let cf_rows = cf_stmt
            .query_map(params![min_ts], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .map_err(|_| PolicyError::storage("Cannot iterate cloudflared summary rows"))?;

        let mut cf_samples = 0usize;
        let mut prev_req: Option<u64> = None;
        let mut prev_err: Option<u64> = None;
        let mut delta_req = 0u64;
        let mut delta_err = 0u64;
        let mut resets = 0u64;
        let mut latest_req = 0u64;
        let mut latest_err = 0u64;
        let mut latest_ha = 0u64;
        let mut min_ha: Option<u64> = None;
        let mut max_concurrent = 0u64;

        // Baseline just before the period window (if any) so a 1-sample window still tracks delta accurately.
        let pre_baseline: Option<(i64, i64)> = self
            .db
            .query_row(
                "SELECT total_requests, request_errors FROM cloudflared_samples
                 WHERE ts_epoch_secs < ?1
                 ORDER BY ts_epoch_secs DESC, sample_id DESC
                 LIMIT 1",
                params![min_ts],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| PolicyError::storage("Cannot query cloudflared baseline"))?;
        if let Some((b_req, b_err)) = pre_baseline {
            prev_req = Some(b_req.max(0) as u64);
            prev_err = Some(b_err.max(0) as u64);
        }

        for row in cf_rows {
            let (_ts, req_i, err_i, ha_i, conc_i): CfRow =
                row.map_err(|_| PolicyError::storage("Cannot decode cloudflared summary row"))?;
            let req = req_i.max(0) as u64;
            let err = err_i.max(0) as u64;
            let ha = ha_i.max(0) as u64;
            let conc = conc_i.max(0) as u64;
            cf_samples += 1;

            let mut reset_this_step = false;
            if let Some(p_req) = prev_req {
                if req < p_req {
                    reset_this_step = true;
                    delta_req = delta_req.saturating_add(req);
                } else {
                    delta_req = delta_req.saturating_add(req - p_req);
                }
            }
            if let Some(p_err) = prev_err {
                if err < p_err {
                    reset_this_step = true;
                    delta_err = delta_err.saturating_add(err);
                } else {
                    delta_err = delta_err.saturating_add(err - p_err);
                }
            }
            if reset_this_step {
                resets += 1;
            }
            prev_req = Some(req);
            prev_err = Some(err);
            latest_req = req;
            latest_err = err;
            latest_ha = ha;
            min_ha = Some(min_ha.map_or(ha, |m| m.min(ha)));
            max_concurrent = max_concurrent.max(conc);
        }

        Ok(json!({
            "schema": TELEMETRY_SCHEMA_VERSION,
            "period": period_label,
            "since_epoch_secs": since_epoch_secs,
            "endpoint_operations": {
                "note": "Endpoint-reported operational metrics (covers both direct QUIC and relayed traffic; separate from cloudflared tunnel request counters).",
                "total_events": total_events,
                "by_event_kind": kind_stats,
                "by_transport_link": by_link,
                "by_driver": by_driver,
                "by_os_arch": by_os_arch,
                "quarantine_reasons": by_quarantine,
                "total_fallbacks": total_fallbacks,
                "total_retries": total_retries,
            },
            "cloudflared_tunnel": {
                "note": "Allowlisted local cloudflared tunnel counters only (distinct from endpoint post counts; cumulative vs period delta vs counter resets reported separately).",
                "sample_count": cf_samples,
                "latest_cumulative_total_requests": latest_req,
                "latest_cumulative_request_errors": latest_err,
                "period_delta_total_requests": delta_req,
                "period_delta_request_errors": delta_err,
                "counter_resets_detected": resets,
                "latest_ha_connections": latest_ha,
                "min_ha_connections": min_ha.unwrap_or(0),
                "max_concurrent_requests": max_concurrent,
            }
        }))
    }
}

pub fn format_summary_text(summary: &Value) -> String {
    let mut lines = Vec::new();
    let period = summary["period"].as_str().unwrap_or("unknown");
    let ep = &summary["endpoint_operations"];
    let cf = &summary["cloudflared_tunnel"];

    lines.push(format!(
        "=== WAA Operational Telemetry Summary (period: {period}) ==="
    ));
    lines.push(format!(
        "Endpoint Events: {} (fallbacks={}, retries={})",
        ep["total_events"].as_u64().unwrap_or(0),
        ep["total_fallbacks"].as_u64().unwrap_or(0),
        ep["total_retries"].as_u64().unwrap_or(0),
    ));

    if let Some(links) = ep["by_transport_link"].as_object()
        && !links.is_empty()
    {
        let parts: Vec<String> = links
            .iter()
            .map(|(k, v)| format!("{k}={}", v.as_u64().unwrap_or(0)))
            .collect();
        lines.push(format!("  Transport Links: {}", parts.join(", ")));
    }
    if let Some(drivers) = ep["by_driver"].as_object()
        && !drivers.is_empty()
    {
        let parts: Vec<String> = drivers
            .iter()
            .map(|(k, v)| format!("{k}={}", v.as_u64().unwrap_or(0)))
            .collect();
        lines.push(format!("  LLM Drivers:     {}", parts.join(", ")));
    }
    if let Some(kinds) = ep["by_event_kind"].as_object() {
        for (kind, stat) in kinds {
            lines.push(format!(
                "  - {:18} total={:<5} ok_rate={:>5.1}% p50={}ms p95={}ms max={}ms",
                kind,
                stat["total"].as_u64().unwrap_or(0),
                stat["success_rate_pct"].as_f64().unwrap_or(0.0),
                stat["latency_ms"]["p50"].as_u64().unwrap_or(0),
                stat["latency_ms"]["p95"].as_u64().unwrap_or(0),
                stat["latency_ms"]["max"].as_u64().unwrap_or(0),
            ));
        }
    }
    if let Some(q) = ep["quarantine_reasons"].as_object()
        && !q.is_empty()
    {
        let parts: Vec<String> = q
            .iter()
            .map(|(k, v)| format!("{k}={}", v.as_u64().unwrap_or(0)))
            .collect();
        lines.push(format!("  Quarantined:     {}", parts.join(", ")));
    }

    lines.push(String::new());
    lines.push("Cloudflared Tunnel Counters (separate from endpoint post counts):".to_string());
    lines.push(format!(
        "  samples={} resets_detected={} ha_connections(latest/min)={}/{} max_concurrent={}",
        cf["sample_count"].as_u64().unwrap_or(0),
        cf["counter_resets_detected"].as_u64().unwrap_or(0),
        cf["latest_ha_connections"].as_u64().unwrap_or(0),
        cf["min_ha_connections"].as_u64().unwrap_or(0),
        cf["max_concurrent_requests"].as_u64().unwrap_or(0),
    ));
    lines.push(format!(
        "  cumulative:   total_requests={} request_errors={}",
        cf["latest_cumulative_total_requests"].as_u64().unwrap_or(0),
        cf["latest_cumulative_request_errors"].as_u64().unwrap_or(0),
    ));
    lines.push(format!(
        "  period_delta: total_requests={} request_errors={}",
        cf["period_delta_total_requests"].as_u64().unwrap_or(0),
        cf["period_delta_request_errors"].as_u64().unwrap_or(0),
    ));
    lines.join("\n")
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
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

/// Configuration for the hardened central collector HTTP server (`waa telemetry serve`).
pub struct CollectorServerConfig {
    pub bind_addr: SocketAddr,
    pub db_path: PathBuf,
    pub token: SecretString,
    pub max_age_days: u64,
    pub max_rows: usize,
}

/// Runs the hardened private-only HTTP/1.1 collector server until `shutdown` signals `true`.
pub async fn run_collector_server(
    cfg: CollectorServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), PolicyError> {
    // Verify DB is writable on startup.
    let _ = TelemetryStore::open(&cfg.db_path)?;
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .map_err(|_| PolicyError::storage("Cannot bind telemetry collector listener"))?;
    run_collector_on_listener(listener, cfg, &mut shutdown).await
}

/// Runs the collector server on an already-bound `TcpListener` (ideal for tests with port 0).
pub async fn run_collector_on_listener(
    listener: TcpListener,
    cfg: CollectorServerConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), PolicyError> {
    let store = Arc::new(std::sync::Mutex::new(TelemetryStore::open(&cfg.db_path)?));
    let token = Arc::new(cfg.token);
    let max_age_days = cfg.max_age_days.max(1);
    let max_rows = cfg.max_rows.max(100);
    let conn_slots = Arc::new(Semaphore::new(64));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let Ok((mut stream, _peer)) = accept_res else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&conn_slots).try_acquire_owned() else {
                    write_http_json(
                        &mut stream,
                        503,
                        &json!({"ok": false, "error": "server_busy"}),
                    )
                    .await;
                    continue;
                };
                let st = Arc::clone(&store);
                let tok = Arc::clone(&token);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_collector_conn(stream, st, tok, max_age_days, max_rows).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_collector_conn(
    mut stream: TcpStream,
    store: Arc<std::sync::Mutex<TelemetryStore>>,
    expected_token: Arc<SecretString>,
    max_age_days: u64,
    max_rows: usize,
) -> Result<(), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end: usize;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_TELEMETRY_HTTP_HEADER_BYTES {
            write_http_json(
                &mut stream,
                431,
                &json!({"ok": false, "error": "headers_too_large"}),
            )
            .await;
            return Ok(());
        }
    }

    let (method, path, content_length, auth_header) = {
        let header_str = match std::str::from_utf8(&buf[..header_end]) {
            Ok(s) => s,
            Err(_) => {
                write_http_json(
                    &mut stream,
                    400,
                    &json!({"ok": false, "error": "invalid_headers"}),
                )
                .await;
                return Ok(());
            }
        };
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();

        let mut content_length: Option<usize> = None;
        let mut auth_header: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("transfer-encoding") {
                    write_http_json(
                        &mut stream,
                        400,
                        &json!({"ok": false, "error": "transfer_encoding_not_supported"}),
                    )
                    .await;
                    return Ok(());
                } else if k.eq_ignore_ascii_case("content-length") {
                    let parsed_len = match v.trim().parse::<usize>() {
                        Ok(n) => n,
                        Err(_) => {
                            write_http_json(
                                &mut stream,
                                400,
                                &json!({"ok": false, "error": "invalid_content_length"}),
                            )
                            .await;
                            return Ok(());
                        }
                    };
                    if let Some(prev) = content_length
                        && prev != parsed_len
                    {
                        write_http_json(
                            &mut stream,
                            400,
                            &json!({"ok": false, "error": "conflicting_content_length"}),
                        )
                        .await;
                        return Ok(());
                    }
                    content_length = Some(parsed_len);
                } else if k.eq_ignore_ascii_case("authorization") {
                    auth_header = Some(v.trim().to_string());
                }
            }
        }
        (method, path, content_length.unwrap_or(0), auth_header)
    };

    if method == "GET" && path == "/healthz" {
        write_http_json(&mut stream, 200, &json!({"ok": true})).await;
        return Ok(());
    }

    // Require constant-time Bearer token authentication BEFORE reading request body.
    let provided_token = auth_header
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(
        provided_token.as_bytes(),
        expected_token.expose().as_bytes(),
    ) {
        write_http_json(
            &mut stream,
            401,
            &json!({"ok": false, "error": "unauthorized"}),
        )
        .await;
        return Ok(());
    }

    if content_length > MAX_TELEMETRY_HTTP_BODY_BYTES {
        write_http_json(
            &mut stream,
            413,
            &json!({"ok": false, "error": "payload_too_large"}),
        )
        .await;
        return Ok(());
    }

    while buf.len() < header_end + content_length {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            write_http_json(
                &mut stream,
                400,
                &json!({"ok": false, "error": "truncated_body"}),
            )
            .await;
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > header_end + MAX_TELEMETRY_HTTP_BODY_BYTES {
            write_http_json(
                &mut stream,
                413,
                &json!({"ok": false, "error": "payload_too_large"}),
            )
            .await;
            return Ok(());
        }
    }

    let body = &buf[header_end..header_end + content_length];
    match (method.as_str(), path.as_str()) {
        ("POST", "/v1/events") => {
            let batch: EventBatchRequest = match serde_json::from_slice(body) {
                Ok(b) => b,
                Err(_) => {
                    write_http_json(
                        &mut stream,
                        400,
                        &json!({"ok": false, "error": "invalid_event_schema"}),
                    )
                    .await;
                    return Ok(());
                }
            };
            if batch.schema != TELEMETRY_SCHEMA_VERSION {
                write_http_json(
                    &mut stream,
                    400,
                    &json!({"ok": false, "error": "unsupported_schema"}),
                )
                .await;
                return Ok(());
            }
            let res = {
                let Ok(mut guard) = store.lock() else {
                    write_http_json(
                        &mut stream,
                        500,
                        &json!({"ok": false, "error": "store_locked"}),
                    )
                    .await;
                    return Ok(());
                };
                guard.ingest_events(&batch.events, max_age_days, max_rows)
            };
            match res {
                Ok(ingest) => {
                    write_http_json(&mut stream, 200, &json!({"ok": true, "accepted": ingest.accepted, "deduplicated": ingest.deduplicated, "pruned": ingest.pruned})).await;
                }
                Err(PolicyError::Storage(_)) => {
                    write_http_json(
                        &mut stream,
                        500,
                        &json!({"ok": false, "error": "storage_error"}),
                    )
                    .await;
                }
                Err(_) => {
                    write_http_json(
                        &mut stream,
                        400,
                        &json!({"ok": false, "error": "invalid_event_values"}),
                    )
                    .await;
                }
            }
        }
        ("POST", "/v1/cloudflared") => {
            let sample: CloudflaredSample = match serde_json::from_slice(body) {
                Ok(s) => s,
                Err(_) => {
                    write_http_json(
                        &mut stream,
                        400,
                        &json!({"ok": false, "error": "invalid_cloudflared_schema"}),
                    )
                    .await;
                    return Ok(());
                }
            };
            let res = {
                let Ok(mut guard) = store.lock() else {
                    write_http_json(
                        &mut stream,
                        500,
                        &json!({"ok": false, "error": "store_locked"}),
                    )
                    .await;
                    return Ok(());
                };
                guard.ingest_cloudflared(&sample, max_age_days, max_rows)
            };
            match res {
                Ok(ingest) => {
                    write_http_json(&mut stream, 200, &json!({"ok": true, "accepted": ingest.accepted, "deduplicated": ingest.deduplicated, "pruned": ingest.pruned})).await;
                }
                Err(PolicyError::Storage(_)) => {
                    write_http_json(
                        &mut stream,
                        500,
                        &json!({"ok": false, "error": "storage_error"}),
                    )
                    .await;
                }
                Err(_) => {
                    write_http_json(
                        &mut stream,
                        400,
                        &json!({"ok": false, "error": "invalid_cloudflared_values"}),
                    )
                    .await;
                }
            }
        }
        _ => {
            write_http_json(
                &mut stream,
                404,
                &json!({"ok": false, "error": "not_found"}),
            )
            .await;
        }
    }
    Ok(())
}

fn find_prometheus_label_end(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '}' {
            return Some(idx);
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn write_http_json(stream: &mut TcpStream, status: u16, payload: &Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.flush().await;
}
