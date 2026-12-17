use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

use super::{
    CloudflaredSample, MAX_CLOUDFLARED_METRICS_BYTES, TELEMETRY_SCHEMA_VERSION,
    build_telemetry_http_client, now_epoch_secs, validate_loopback_metrics_url,
};
use crate::error::PolicyError;

const ALLOWED_CLOUDFLARED_METRICS: [&str; 4] = [
    "cloudflared_tunnel_total_requests",
    "cloudflared_tunnel_request_errors",
    "cloudflared_tunnel_ha_connections",
    "cloudflared_tunnel_concurrent_requests_per_tunnel",
];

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
