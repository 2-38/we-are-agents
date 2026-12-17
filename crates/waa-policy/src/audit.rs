use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::PolicyError;

/// Sanitized JSONL audit record: records cryptographic hashes & metadata,
/// NEVER raw peer message bodies, draft plaintext, API keys, or webhook URLs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_round: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<usize>,
    pub outcome: String,
}

impl AuditEntry {
    pub fn new(event: impl Into<String>, outcome: impl Into<String>) -> Self {
        Self {
            timestamp: utc_now_iso8601(),
            event: event.into(),
            group_id: None,
            thread_id: None,
            turn_seq: None,
            auto_round: None,
            group_epoch: None,
            sender_role: None,
            peer_pubkey: None,
            peer_label: None,
            tier: None,
            approval_id: None,
            attachment_id: None,
            job_id: None,
            guard_event: None,
            verdict: None,
            confidence: None,
            rule_refs: Vec::new(),
            latency_ms: None,
            body_sha256: None,
            body_bytes: None,
            outcome: outcome.into(),
        }
    }

    pub fn with_body_hash(mut self, body: &str) -> Self {
        self.body_sha256 = Some(sha256_hex(body.as_bytes()));
        self.body_bytes = Some(body.len());
        self
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Formats current UTC time as RFC 3339 / ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) without extra crates.
pub fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_utc(secs)
}

fn format_unix_secs_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// The lock file every audit writer and `waa storage prune ... audit` share: the log path with
/// the extension `jsonl.lock` (`audit.jsonl` -> `audit.jsonl.lock`), beside the log. Locking
/// this stable inode serializes appends against the atomic replacement of the log.
pub fn audit_lock_path(log: &Path) -> PathBuf {
    log.with_extension("jsonl.lock")
}

/// Opens the shared audit lock (created `0600`, never through a symlink) and takes an exclusive
/// `flock`, waiting for any holder. The lock is released when the returned file is dropped.
pub fn lock_audit(log: &Path) -> std::io::Result<fs::File> {
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(audit_lock_path(log))?;
    loop {
        // SAFETY: `lock` owns this descriptor for the whole call.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(lock);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Append-only private JSONL audit log (`0600`).
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|_| PolicyError::storage("Cannot create audit log directory"))?;
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, entry: &AuditEntry) -> Result<(), PolicyError> {
        let mut line = serde_json::to_string(entry)
            .map_err(|_| PolicyError::storage("Cannot serialize audit log entry"))?;
        line.push('\n');

        // Serialize against the retention tool before opening the file it
        // atomically replaces; held until the append completes.
        let _lock =
            lock_audit(&self.path).map_err(|_| PolicyError::storage("Cannot lock audit log"))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|_| PolicyError::storage("Cannot open audit log"))?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.flush())
            .map_err(|_| PolicyError::storage("Cannot write audit log entry"))
    }

    pub fn read_recent(&self, limit: usize) -> Result<Vec<AuditEntry>, PolicyError> {
        self.read_filtered(limit, None, None)
    }

    pub fn read_filtered(
        &self,
        limit: usize,
        group_id: Option<&str>,
        thread_id: Option<&str>,
    ) -> Result<Vec<AuditEntry>, PolicyError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.path)
            .map_err(|_| PolicyError::storage("Cannot read audit log"))?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line_res in reader.lines() {
            let line = line_res.map_err(|_| PolicyError::storage("Cannot read audit log line"))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(trimmed) {
                if let Some(gid) = group_id
                    && entry.group_id.as_deref() != Some(gid)
                {
                    continue;
                }
                if let Some(tid) = thread_id
                    && entry.thread_id.as_deref() != Some(tid)
                {
                    continue;
                }
                entries.push(entry);
            }
        }
        if entries.len() > limit {
            let start = entries.len() - limit;
            Ok(entries.split_off(start))
        } else {
            Ok(entries)
        }
    }
}
