//! 180-day retention: erase expired content in SQLite stores and drop expired audit lines.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::Value;

use crate::{StorageError, WINDOW, private_file};

/// What a pruned file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Group history: message and reservation bodies (and sender labels) are blanked.
    Groups,
    /// Opt-in sent archive: rows are deleted.
    Sent,
    /// Opt-in received copy (`waa storage capture`): rows are deleted.
    Received,
    /// Telemetry collector: events and cloudflared samples are deleted.
    Collector,
    /// Orca outbox: the text of closed drafts is erased.
    Outbox,
    /// JSONL audit log: expired lines are dropped.
    Audit,
}

impl Kind {
    /// Command-line names, in the Python tool's order.
    pub const NAMES: [&'static str; 6] =
        ["groups", "sent", "received", "collector", "outbox", "audit"];
    const ALL: [Kind; 6] = [
        Kind::Groups,
        Kind::Sent,
        Kind::Received,
        Kind::Collector,
        Kind::Outbox,
        Kind::Audit,
    ];
}

impl FromStr for Kind {
    type Err = StorageError;

    fn from_str(name: &str) -> Result<Kind, StorageError> {
        Kind::NAMES
            .iter()
            .position(|known| *known == name)
            .map(|index| Kind::ALL[index])
            .ok_or(StorageError)
    }
}

/// One table's rule: `action WHERE condition` erases, `SELECT count(*) FROM table WHERE
/// condition` counts. The single parameter is the cutoff in seconds.
struct Rule {
    table: &'static str,
    action: &'static str,
    condition: &'static str,
}

// Only erase content in rows also used for replay protection / sequence allocation.
// An empty body cannot authorize a retry of an expired nonempty post.
const GROUPS: &[Rule] = &[
    Rule {
        table: "group_messages",
        action: "UPDATE group_messages SET body='', sender_label=''",
        condition: "unixepoch(recorded_at) < ? AND body <> ''",
    },
    Rule {
        table: "group_post_reservations",
        action: "UPDATE group_post_reservations SET body=''",
        condition: "unixepoch(recorded_at) < ? AND body <> ''",
    },
];
const SENT: &[Rule] = &[Rule {
    table: "sent",
    action: "DELETE FROM sent",
    condition: "sent_at < ? * 1000",
}];
const RECEIVED: &[Rule] = &[Rule {
    table: "received",
    action: "DELETE FROM received",
    condition: "sent_at < ? * 1000",
}];
const COLLECTOR: &[Rule] = &[
    Rule {
        table: "telemetry_events",
        action: "DELETE FROM telemetry_events",
        condition: "ts_epoch_secs < ?",
    },
    Rule {
        table: "cloudflared_samples",
        action: "DELETE FROM cloudflared_samples",
        condition: "ts_epoch_secs < ?",
    },
];
const OUTBOX: &[Rule] = &[Rule {
    table: "outbox",
    action: "UPDATE outbox SET draft_body=NULL, safe_summary='',
            judge_reason_ja='', rejection_reason=NULL",
    condition: "unixepoch(updated_at) < ? AND status IN
         ('approved_sent','superseded','rejected','expired') AND
         (draft_body IS NOT NULL OR safe_summary <> '' OR judge_reason_ja <> ''
          OR rejection_reason IS NOT NULL)",
}];

fn rules(kind: Kind) -> Option<&'static [Rule]> {
    match kind {
        Kind::Groups => Some(GROUPS),
        Kind::Sent => Some(SENT),
        Kind::Received => Some(RECEIVED),
        Kind::Collector => Some(COLLECTOR),
        Kind::Outbox => Some(OUTBOX),
        Kind::Audit => None,
    }
}

/// Counts (dry run) or erases (`apply`) the content of `kind` older than `cutoff` (UTC epoch
/// seconds) in an existing SQLite store, and returns how many rows matched. The dry run opens
/// the store read-only. Refuses a store with any trigger, and fails on a missing table. An
/// apply runs in one immediate transaction with `secure_delete`, then checkpoints and
/// truncates the WAL; a busy checkpoint is an error.
pub fn prune_db(path: &Path, kind: Kind, cutoff: i64, apply: bool) -> Result<u64, StorageError> {
    let rules = rules(kind).ok_or(StorageError)?;
    let mode = if apply {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let db = Connection::open_with_flags(path, mode | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")?;
    if apply {
        db.execute_batch("PRAGMA secure_delete=ON; BEGIN IMMEDIATE;")?;
    }
    let trigger = db
        .query_row(
            "SELECT 1 FROM sqlite_schema WHERE type='trigger'",
            [],
            |_| Ok(()),
        )
        .optional()?;
    if trigger.is_some() {
        return Err(StorageError);
    }
    let mut count: u64 = 0;
    for rule in rules {
        let matched = if apply {
            let sql = format!("{} WHERE {}", rule.action, rule.condition);
            u64::try_from(db.execute(&sql, [cutoff])?).map_err(|_| StorageError)?
        } else {
            let sql = format!(
                "SELECT count(*) FROM {} WHERE {}",
                rule.table, rule.condition
            );
            let rows: i64 = db.query_row(&sql, [cutoff], |row| row.get(0))?;
            u64::try_from(rows).map_err(|_| StorageError)?
        };
        count += matched;
    }
    if apply {
        db.execute_batch("COMMIT")?;
        let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        if busy != 0 {
            return Err(StorageError);
        }
    }
    Ok(count)
}

/// Counts (dry run) or drops (`apply`) the audit lines whose `timestamp` is before `cutoff`
/// (UTC epoch seconds); a line at the cutoff is kept. Holds the audit writers' shared lock
/// (`waa_policy::lock_audit`) throughout. Every line must be a JSON object whose `timestamp`
/// is exactly `YYYY-MM-DDTHH:MM:SSZ`; anything else fails and leaves the file untouched. An
/// apply that drops lines writes the kept lines byte for byte to a new private file in a
/// temporary directory beside the log, syncs it, renames it over the log and syncs the
/// directory. Returns the number of expired lines in both modes.
pub fn prune_audit(path: &Path, cutoff: i64, apply: bool) -> Result<u64, StorageError> {
    let _lock = waa_policy::lock_audit(path)?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut source = BufReader::new(File::open(path)?);
    let mut staging = if apply {
        let dir = tempfile::Builder::new().tempdir_in(parent)?;
        let target = dir.path().join("audit");
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)?;
        Some((dir, target, BufWriter::new(out)))
    } else {
        None
    };
    let mut count: u64 = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        if source.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if audit_time(&line)? < cutoff {
            count += 1;
        } else if let Some((_, _, out)) = &mut staging {
            out.write_all(&line)?;
        }
    }
    if let Some((dir, target, out)) = staging
        && count > 0
    {
        let out = out.into_inner().map_err(|_| StorageError)?;
        out.sync_all()?;
        drop(out);
        fs::rename(&target, path)?;
        sync_directory(parent)?;
        drop(dir);
    }
    Ok(count)
}

fn sync_directory(path: &Path) -> Result<(), StorageError> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(path)?;
    // SAFETY: `dir` owns the descriptor for the duration of the call.
    if unsafe { libc::fsync(dir.as_raw_fd()) } != 0 {
        return Err(StorageError);
    }
    Ok(())
}

/// The `timestamp` of one audit line in UTC epoch seconds.
fn audit_time(line: &[u8]) -> Result<i64, StorageError> {
    let value: Value = serde_json::from_slice(line).map_err(|_| StorageError)?;
    value
        .as_object()
        .and_then(|entry| entry.get("timestamp"))
        .and_then(Value::as_str)
        .and_then(utc_seconds)
        .ok_or(StorageError)
}

/// Parses exactly `YYYY-MM-DDTHH:MM:SSZ` (the format `waa_policy::utc_now_iso8601` writes)
/// into UTC epoch seconds; any other shape or an impossible date is `None`.
fn utc_seconds(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let number = |from: usize, to: usize| {
        b[from..to].iter().try_fold(0i64, |acc, c| {
            c.is_ascii_digit().then(|| acc * 10 + i64::from(c - b'0'))
        })
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if year < 1
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `waa storage prune`: checks `file` with `private_file` and prunes it with the cutoff
/// `now - WINDOW`.
pub fn prune(
    mount: &Path,
    kind: Kind,
    file: &Path,
    apply: bool,
    now: i64,
) -> Result<u64, StorageError> {
    let path = private_file(mount, file)?;
    let cutoff = now - WINDOW;
    match kind {
        Kind::Audit => prune_audit(&path, cutoff, apply),
        _ => prune_db(&path, kind, cutoff, apply),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_seconds_matches_known_instants() {
        assert_eq!(utc_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(utc_seconds("1969-12-31T23:59:59Z"), Some(-1));
        assert_eq!(utc_seconds("2000-01-01T00:00:00Z"), Some(946_684_800));
        assert_eq!(utc_seconds("2024-02-29T23:59:59Z"), Some(1_709_251_199));
        assert_eq!(utc_seconds("0001-01-01T00:00:00Z"), Some(-62_135_596_800));
        assert_eq!(utc_seconds("9999-12-31T23:59:59Z"), Some(253_402_300_799));
        assert_eq!(utc_seconds("1900-02-29T00:00:00Z"), None);
        assert_eq!(utc_seconds("2000-02-29T00:00:00Z"), Some(951_782_400));
    }
}
