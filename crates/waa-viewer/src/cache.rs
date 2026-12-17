//! Serialized history cached by a fingerprint of the configured database files.
//!
//! The fingerprint covers every database and its `-wal` and `-journal` companions as
//! `(exists, dev, ino, len, mtime_ns, ctime_ns)`. While it is unchanged, polls reuse the
//! cached bytes and revision without opening SQLite. Refreshes run on the blocking pool
//! behind one mutex. A poll that waited for the mutex takes the result of a refresh that
//! started after it arrived (even an untrusted one, and failures too): that read is at least
//! as new as the poll, so concurrent polls share one read instead of repeating it.

use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hyper::body::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::config::Config;
use crate::history::{HistoryError, Room, VerifyMemo, read_history_with};

/// Files changed within this window are re-read on the next poll: a later write inside
/// the same filesystem timestamp tick could otherwise leave the fingerprint unchanged.
pub const DEFAULT_RACY_WINDOW: Duration = Duration::from_secs(2);

const COMPANIONS: [&str; 3] = ["", "-wal", "-journal"];

/// One serialized history: `{"revision":"<sha256 of rooms>","rooms":[...]}`.
#[derive(Debug)]
pub struct Snapshot {
    pub revision: String,
    pub body: Bytes,
}

impl Snapshot {
    pub fn of(rooms: &[Room]) -> Result<Snapshot, HistoryError> {
        let rooms = serde_json::to_vec(rooms).map_err(|_| HistoryError)?;
        let revision = hex::encode(Sha256::digest(&rooms));
        let mut body = Vec::with_capacity(rooms.len() + revision.len() + 24);
        body.extend_from_slice(b"{\"revision\":\"");
        body.extend_from_slice(revision.as_bytes());
        body.extend_from_slice(b"\",\"rooms\":");
        body.extend_from_slice(&rooms);
        body.push(b'}');
        Ok(Snapshot {
            revision,
            body: Bytes::from(body),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Successful SQLite reads (cache misses).
    pub rebuilds: u64,
    /// SQLite reads that failed; failures are never cached.
    pub failed_reads: u64,
    /// Ed25519 verifications actually performed (memo misses).
    pub verifications: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    exists: bool,
    dev: u64,
    ino: u64,
    len: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

impl Stamp {
    /// `None` when the file cannot be inspected (anything but "not there"): such a state
    /// must never match a cached fingerprint.
    fn of(path: &Path) -> Option<Stamp> {
        match fs::symlink_metadata(path) {
            Ok(m) => Some(Stamp {
                exists: true,
                dev: m.dev(),
                ino: m.ino(),
                len: m.len(),
                mtime_ns: nanos(m.mtime(), m.mtime_nsec()),
                ctime_ns: nanos(m.ctime(), m.ctime_nsec()),
            }),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Some(Stamp {
                    exists: false,
                    dev: 0,
                    ino: 0,
                    len: 0,
                    mtime_ns: 0,
                    ctime_ns: 0,
                })
            }
            Err(_) => None,
        }
    }
}

fn nanos(seconds: i64, nanoseconds: i64) -> i128 {
    i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Fingerprint(Vec<Stamp>);

impl Fingerprint {
    /// `None` when the cache must not be trusted: a file could not be inspected, or an
    /// existing database is no longer at its canonical path (a parent swapped for a
    /// symlink keeps the file's metadata, but a direct read refuses the path).
    fn of(config: &Config) -> Option<Fingerprint> {
        let mut stamps = Vec::new();
        for database in config.databases() {
            for suffix in COMPANIONS {
                let mut path = OsString::from(database.as_os_str());
                path.push(suffix);
                let stamp = Stamp::of(Path::new(&path))?;
                if suffix.is_empty()
                    && stamp.exists
                    && fs::canonicalize(database).ok().as_deref() != Some(database)
                {
                    return None;
                }
                stamps.push(stamp);
            }
        }
        Some(Fingerprint(stamps))
    }

    /// True when any file changed within `window` before `now` (or claims a future time).
    fn is_racy(&self, now: SystemTime, window: Duration) -> bool {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos() as i128);
        let window = window.as_nanos() as i128;
        self.0
            .iter()
            .filter(|stamp| stamp.exists)
            .any(|stamp| now - stamp.mtime_ns.max(stamp.ctime_ns) < window)
    }
}

struct Cached {
    fingerprint: Fingerprint,
    snapshot: Arc<Snapshot>,
    trusted: bool,
}

/// The latest refresh: when it started and what it returned.
struct Refresh {
    started: Instant,
    outcome: Result<Arc<Snapshot>, HistoryError>,
}

#[derive(Default)]
struct State {
    cached: Option<Cached>,
    last: Option<Refresh>,
    memo: VerifyMemo,
}

#[derive(Default)]
struct Counters {
    rebuilds: AtomicU64,
    failed_reads: AtomicU64,
    verifications: AtomicU64,
}

pub struct HistoryCache {
    config: Arc<Config>,
    racy_window: Duration,
    state: Arc<Mutex<State>>,
    counters: Arc<Counters>,
}

impl HistoryCache {
    pub fn new(config: Arc<Config>) -> Self {
        Self::with_racy_window(config, DEFAULT_RACY_WINDOW)
    }

    pub fn with_racy_window(config: Arc<Config>, racy_window: Duration) -> Self {
        Self {
            config,
            racy_window,
            state: Arc::default(),
            counters: Arc::default(),
        }
    }

    /// The current history; reads SQLite on the blocking pool only when files changed.
    /// The poll counts as arriving when this is called, not when the future is first polled.
    pub fn snapshot(
        &self,
    ) -> impl Future<Output = Result<Arc<Snapshot>, HistoryError>> + Send + 'static {
        let arrived = Instant::now();
        let (state, config, window, counters) = (
            self.state.clone(),
            self.config.clone(),
            self.racy_window,
            self.counters.clone(),
        );
        async move {
            let mut state = state.lock_owned().await;
            tokio::task::spawn_blocking(move || {
                refresh(&mut state, &config, window, &counters, arrived)
            })
            .await
            .map_err(|_| HistoryError)?
        }
    }

    /// [`HistoryCache::snapshot`] for synchronous callers outside the async runtime.
    pub fn snapshot_blocking(&self) -> Result<Arc<Snapshot>, HistoryError> {
        let arrived = Instant::now();
        let mut state = self.state.blocking_lock();
        refresh(
            &mut state,
            &self.config,
            self.racy_window,
            &self.counters,
            arrived,
        )
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            rebuilds: self.counters.rebuilds.load(Ordering::Relaxed),
            failed_reads: self.counters.failed_reads.load(Ordering::Relaxed),
            verifications: self.counters.verifications.load(Ordering::Relaxed),
        }
    }
}

/// Single flight: a poll that arrived before the latest refresh started gets its outcome.
fn refresh(
    state: &mut State,
    config: &Config,
    window: Duration,
    counters: &Counters,
    arrived: Instant,
) -> Result<Arc<Snapshot>, HistoryError> {
    if let Some(last) = &state.last
        && last.started > arrived
    {
        return last.outcome.clone();
    }
    let started = Instant::now();
    let outcome = check(state, config, window, counters);
    state.last = Some(Refresh {
        started,
        outcome: outcome.clone(),
    });
    outcome
}

/// Reuses the cached snapshot while the fingerprint is unchanged and trusted, else reads.
fn check(
    state: &mut State,
    config: &Config,
    window: Duration,
    counters: &Counters,
) -> Result<Arc<Snapshot>, HistoryError> {
    // Taken before reading, so a write during the read changes the next fingerprint.
    let now = SystemTime::now();
    let fingerprint = Fingerprint::of(config);
    if let (Some(cached), Some(fingerprint)) = (&state.cached, &fingerprint)
        && cached.trusted
        && &cached.fingerprint == fingerprint
    {
        return Ok(cached.snapshot.clone());
    }
    let before = state.memo.verifications;
    let rooms = read_history_with(config, &mut state.memo);
    counters
        .verifications
        .fetch_add(state.memo.verifications - before, Ordering::Relaxed);
    let snapshot = match rooms.and_then(|rooms| Snapshot::of(&rooms)) {
        Ok(snapshot) => Arc::new(snapshot),
        Err(error) => {
            counters.failed_reads.fetch_add(1, Ordering::Relaxed);
            return Err(error);
        }
    };
    counters.rebuilds.fetch_add(1, Ordering::Relaxed);
    state.cached = fingerprint.map(|fingerprint| Cached {
        trusted: !fingerprint.is_racy(now, window),
        fingerprint,
        snapshot: snapshot.clone(),
    });
    Ok(snapshot)
}
