use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

use super::TelemetryStore;
use crate::error::PolicyError;
use crate::telemetry::TELEMETRY_SCHEMA_VERSION;

impl TelemetryStore {
    /// Produces a period-scoped operational summary separating endpoint operational metrics from
    /// optional `cloudflared` tunnel counters (cumulative, period delta, and restart resets).
    pub fn summarize(
        &self,
        period_label: &str,
        since_epoch_secs: Option<i64>,
    ) -> Result<Value, PolicyError> {
        let min_ts = since_epoch_secs.unwrap_or(0);
        Ok(json!({
            "schema": TELEMETRY_SCHEMA_VERSION,
            "period": period_label,
            "since_epoch_secs": since_epoch_secs,
            "endpoint_operations": self.endpoint_summary(min_ts)?,
            "cloudflared_tunnel": self.tunnel_summary(min_ts)?,
        }))
    }

    fn endpoint_summary(&self, min_ts: i64) -> Result<Value, PolicyError> {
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

        Ok(json!({
                "note": "Endpoint-reported operational metrics (covers both direct QUIC and relayed traffic; separate from cloudflared tunnel request counters).",
                "total_events": total_events,
                "by_event_kind": kind_stats,
                "by_transport_link": by_link,
                "by_driver": by_driver,
                "by_os_arch": by_os_arch,
                "quarantine_reasons": by_quarantine,
                "total_fallbacks": total_fallbacks,
                "total_retries": total_retries,
        }))
    }

    fn tunnel_summary(&self, min_ts: i64) -> Result<Value, PolicyError> {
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

            let (requests, req_reset) = counter_step(prev_req, req);
            let (errors, err_reset) = counter_step(prev_err, err);
            delta_req = delta_req.saturating_add(requests);
            delta_err = delta_err.saturating_add(errors);
            if req_reset || err_reset {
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
        }))
    }
}

// A reset contributes the new cumulative value. Both counters can reset in one step.
fn counter_step(previous: Option<u64>, current: u64) -> (u64, bool) {
    match previous {
        None => (0, false),
        Some(prev) if current < prev => (current, true),
        Some(prev) => (current - prev, false),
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
