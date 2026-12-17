use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, params};
use serde::de::DeserializeOwned;

use super::{CloudflaredSample, TelemetryEvent, ensure_sqlite_file_0600};
use crate::error::PolicyError;

/// Local SQLite spool (`0600`) for non-blocking client delivery until successful delivery. Legacy size settings never evict pending records.
pub struct TelemetrySpool {
    db: Connection,
}

impl TelemetrySpool {
    pub fn open(path: &Path, _max_events: usize) -> Result<Self, PolicyError> {
        ensure_sqlite_file_0600(path, "telemetry spool")?;
        let db = Connection::open(path)
            .map_err(|_| PolicyError::storage("Cannot open telemetry spool database"))?;
        db.busy_timeout(Duration::from_secs(5))
            .map_err(|_| PolicyError::storage("Cannot configure telemetry spool database"))?;
        db.execute_batch(
            "PRAGMA secure_delete=ON; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS spool_events (
                 event_id TEXT PRIMARY KEY,
                 ts_epoch_secs INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS spool_event_order ON spool_events(ts_epoch_secs,event_id);
             CREATE TABLE IF NOT EXISTS spool_cloudflared (
                 sample_id TEXT PRIMARY KEY,
                 ts_epoch_secs INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS spool_sample_order ON spool_cloudflared(ts_epoch_secs,sample_id);",
        )
        .map_err(|_| PolicyError::storage("Cannot initialize telemetry spool schema"))?;
        Ok(Self { db })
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
        Ok(())
    }

    pub fn peek_events(&self, limit: usize) -> Result<Vec<TelemetryEvent>, PolicyError> {
        self.peek(
            "SELECT payload_json FROM spool_events
             ORDER BY ts_epoch_secs ASC, event_id ASC LIMIT ?1",
            "events",
            limit,
        )
    }

    pub fn peek_cloudflared(&self, limit: usize) -> Result<Vec<CloudflaredSample>, PolicyError> {
        self.peek(
            "SELECT payload_json FROM spool_cloudflared
             ORDER BY ts_epoch_secs ASC, sample_id ASC LIMIT ?1",
            "cloudflared",
            limit,
        )
    }

    fn peek<T: DeserializeOwned>(
        &self,
        query: &str,
        label: &str,
        limit: usize,
    ) -> Result<Vec<T>, PolicyError> {
        let mut stmt = self
            .db
            .prepare(query)
            .map_err(|_| PolicyError::storage(format!("Cannot prepare spool {label} query")))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| r.get::<_, String>(0))
            .map_err(|_| PolicyError::storage(format!("Cannot query spool {label}")))?;
        // The SQL limit applies before skipping unreadable or malformed records.
        Ok(rows
            .filter_map(|row| serde_json::from_str(&row.ok()?).ok())
            .collect())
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
