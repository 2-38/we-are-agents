use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use waa_core::validation::resolve_local_path;

use super::{
    CloudflaredSample, DEFAULT_CLIENT_TIMEOUT_SECS, DEFAULT_SPOOL_MAX_EVENTS, EventBatchRequest,
    TELEMETRY_SCHEMA_VERSION, TelemetryEvent, TelemetrySpool, build_telemetry_http_client,
    load_token_file, validate_collector_url,
};
use crate::config::{SecretString, read_owner_file};
use crate::error::PolicyError;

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

    async fn post(&self, client: &reqwest::Client, url: &str, payload: &impl Serialize) -> bool {
        client
            .post(url)
            .header(AUTHORIZATION, format!("Bearer {}", self.token.expose()))
            .header(CONTENT_TYPE, "application/json")
            .json(payload)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }

    /// Best-effort non-blocking flush of spooled endpoint events (bounded timeout, no redirects).
    /// Returns `(sent_count, remaining_count)`; silently keeps unsent events in spool on outage.
    /// If counting fails, the legacy estimate is the unsent batch size or zero when
    /// no batch is known. Use flush_events_with_count to distinguish this from empty.
    pub async fn flush_events_best_effort(&self) -> (usize, usize) {
        let (sent, remaining, unsent) = self.flush_events().await;
        (sent, remaining.unwrap_or(unsent))
    }

    /// Flush once and report the sent count even if reading the remaining count fails.
    pub async fn flush_events_with_count(&self) -> (usize, Result<usize, PolicyError>) {
        let (sent, remaining, _) = self.flush_events().await;
        (sent, remaining)
    }

    async fn flush_events(&self) -> (usize, Result<usize, PolicyError>, usize) {
        let mut spool = match TelemetrySpool::open(&self.spool_path, self.max_spool_events) {
            Ok(spool) => spool,
            Err(err) => return (0, Err(err), 0),
        };
        // SQL limits apply before decoding, so an empty batch can hide queued rows.
        let batch = spool.peek_events(50).unwrap_or_default();
        if batch.is_empty() {
            return (0, spool.event_count(), 0);
        }
        let ids: Vec<String> = batch.iter().map(|e| e.event_id.clone()).collect();
        let req_body = EventBatchRequest {
            schema: TELEMETRY_SCHEMA_VERSION,
            events: batch,
        };
        let Ok(client) = build_telemetry_http_client(self.timeout) else {
            return (0, spool.event_count(), ids.len());
        };
        let url = format!("{}/v1/events", self.collector_url.trim_end_matches('/'));
        if self.post(&client, &url, &req_body).await {
            let _ = spool.delete_events(&ids);
            (ids.len(), spool.event_count(), 0)
        } else {
            (0, spool.event_count(), ids.len())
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
            return Ok((0, spool.cloudflared_count()?));
        }
        let client = build_telemetry_http_client(self.timeout)?;
        let url = format!(
            "{}/v1/cloudflared",
            self.collector_url.trim_end_matches('/')
        );
        let mut sent = 0usize;
        for sample in &samples {
            if self.post(&client, &url, sample).await {
                let _ = spool.delete_cloudflared(std::slice::from_ref(&sample.sample_id));
                sent += 1;
            } else {
                break;
            }
        }
        let remaining = spool.cloudflared_count()?;
        Ok((sent, remaining))
    }
}
