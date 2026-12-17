use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};

use crate::error::PolicyError;

const HOUR_MS: i64 = 3_600_000;
const BURST_WINDOW_MS: i64 = 60_000;

/// Persistent SQLite rate limiter enforcing global and per-peer hourly + burst limits.
pub struct RateLimiter {
    db: Connection,
}

impl RateLimiter {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|_| PolicyError::storage("Cannot create rate limiter state directory"))?;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(PolicyError::storage("Cannot create rate limiter database")),
        }

        let db = Connection::open(path)
            .map_err(|_| PolicyError::storage("Cannot open rate limiter database"))?;
        db.busy_timeout(Duration::from_secs(15))
            .map_err(|_| PolicyError::storage("Cannot configure rate limiter database"))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS rate_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 bucket TEXT NOT NULL,
                 ts_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_rate_events_bucket_ts
                 ON rate_events(bucket, ts_ms);",
        )
        .map_err(|_| PolicyError::storage("Cannot initialize rate limiter schema"))?;

        Ok(Self { db })
    }

    pub fn check_and_record(
        &mut self,
        peer_bucket: &str,
        peer_limit_per_hour: u32,
        peer_burst: u32,
        global_limit_per_hour: u32,
    ) -> Result<(), PolicyError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.check_and_record_at(
            peer_bucket,
            peer_limit_per_hour,
            peer_burst,
            global_limit_per_hour,
            now_ms,
        )
    }

    pub fn check_and_record_at(
        &mut self,
        peer_bucket: &str,
        peer_limit_per_hour: u32,
        peer_burst: u32,
        global_limit_per_hour: u32,
        now_ms: i64,
    ) -> Result<(), PolicyError> {
        self.record(
            peer_bucket,
            peer_limit_per_hour,
            peer_burst,
            global_limit_per_hour,
            now_ms,
            None,
        )
    }

    pub fn check_inbound(
        &mut self,
        peer_bucket: &str,
        peer_limit_per_hour: u32,
        peer_burst: u32,
        global_limit_per_hour: u32,
        operation: &str,
    ) -> Result<(), PolicyError> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.record(
            peer_bucket,
            peer_limit_per_hour,
            peer_burst,
            global_limit_per_hour,
            now_ms,
            Some(operation),
        )
    }

    fn record(
        &mut self,
        peer_bucket: &str,
        peer_limit_per_hour: u32,
        peer_burst: u32,
        global_limit_per_hour: u32,
        now_ms: i64,
        operation: Option<&str>,
    ) -> Result<(), PolicyError> {
        let hour_cutoff = now_ms - HOUR_MS;
        let burst_cutoff = now_ms - BURST_WINDOW_MS;

        self.db
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|_| PolicyError::storage("Cannot begin rate limit transaction"))?;

        let result = (|| -> Result<(), PolicyError> {
            // Prune expired events older than 1 hour.
            self.db
                .execute(
                    "DELETE FROM rate_events WHERE ts_ms < ?1",
                    params![hour_cutoff],
                )
                .map_err(|_| PolicyError::storage("Cannot prune rate limit table"))?;

            // The operation marker expires with the two debits and rolls back on refusal.
            if let Some(op) = operation {
                let key = format!("dm:{peer_bucket}:{op}");
                if self
                    .db
                    .execute(
                        "INSERT INTO rate_events(bucket,ts_ms)
                    SELECT ?1,?2 WHERE NOT EXISTS(SELECT 1 FROM rate_events WHERE bucket=?1)",
                        params![key, now_ms],
                    )
                    .map_err(|_| PolicyError::storage("Cannot reserve inbound operation"))?
                    == 0
                {
                    return Ok(());
                }
            }

            let global_count: i64 = self
                .db
                .query_row(
                    "SELECT COUNT(*) FROM rate_events WHERE bucket = 'global' AND ts_ms >= ?1",
                    params![hour_cutoff],
                    |row| row.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query global rate limit"))?;
            if global_count >= i64::from(global_limit_per_hour) {
                return Err(PolicyError::rate_limited(
                    "global_hourly_rate_limit_exceeded",
                ));
            }

            let peer_hour_count: i64 = self
                .db
                .query_row(
                    "SELECT COUNT(*) FROM rate_events WHERE bucket = ?1 AND ts_ms >= ?2",
                    params![peer_bucket, hour_cutoff],
                    |row| row.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query peer hourly rate limit"))?;
            if peer_hour_count >= i64::from(peer_limit_per_hour) {
                return Err(PolicyError::rate_limited("peer_hourly_rate_limit_exceeded"));
            }

            let peer_burst_count: i64 = self
                .db
                .query_row(
                    "SELECT COUNT(*) FROM rate_events WHERE bucket = ?1 AND ts_ms >= ?2",
                    params![peer_bucket, burst_cutoff],
                    |row| row.get(0),
                )
                .map_err(|_| PolicyError::storage("Cannot query peer burst rate limit"))?;
            if peer_burst_count >= i64::from(peer_burst.max(1)) {
                return Err(PolicyError::rate_limited("peer_burst_rate_limit_exceeded"));
            }

            self.db
                .execute(
                    "INSERT INTO rate_events(bucket, ts_ms) VALUES('global', ?1)",
                    params![now_ms],
                )
                .map_err(|_| PolicyError::storage("Cannot record global rate limit event"))?;
            self.db
                .execute(
                    "INSERT INTO rate_events(bucket, ts_ms) VALUES(?1, ?2)",
                    params![peer_bucket, now_ms],
                )
                .map_err(|_| PolicyError::storage("Cannot record peer rate limit event"))?;
            Ok(())
        })();

        match result {
            Ok(()) => {
                if self.db.execute_batch("COMMIT").is_err() {
                    let _ = self.db.execute_batch("ROLLBACK");
                    return Err(PolicyError::storage("Cannot commit rate limit transaction"));
                }
                Ok(())
            }
            Err(err) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }
}
