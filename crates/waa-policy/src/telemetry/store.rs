use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

use super::{
    CloudflaredSample, DEFAULT_RETENTION_MAX_AGE_DAYS, MAX_TELEMETRY_BATCH_SIZE, TelemetryEvent,
    ensure_sqlite_file_0600, now_epoch_secs,
};
use crate::error::PolicyError;

mod summary;
pub use summary::format_summary_text;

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
            "PRAGMA secure_delete=ON; PRAGMA synchronous=FULL;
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
        _max_rows: usize,
    ) -> Result<PruneResult, PolicyError> {
        // Old service files specify 90 days and a row cap. Neither may silently
        // evict in-window data. Keep support for explicitly longer windows.
        let days = max_age_days.max(DEFAULT_RETENTION_MAX_AGE_DAYS);
        let age = i64::try_from(days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        let cutoff = now_epoch_secs().saturating_sub(age);
        let tx = self
            .db
            .transaction()
            .map_err(|_| PolicyError::storage("Cannot begin telemetry pruning"))?;
        let events_deleted = tx
            .execute(
                "DELETE FROM telemetry_events WHERE ts_epoch_secs < ?1",
                [cutoff],
            )
            .map_err(|_| PolicyError::storage("Cannot age-prune telemetry events"))?;
        let cloudflared_deleted = tx
            .execute(
                "DELETE FROM cloudflared_samples WHERE ts_epoch_secs < ?1",
                [cutoff],
            )
            .map_err(|_| PolicyError::storage("Cannot age-prune cloudflared samples"))?;
        tx.commit()
            .map_err(|_| PolicyError::storage("Cannot commit telemetry pruning"))?;
        Ok(PruneResult {
            events_deleted,
            cloudflared_deleted,
        })
    }
}
