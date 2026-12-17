//! Optional local copy of verified direct receipts, kept apart from the read-only viewer.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use waa_viewer::config::{Config, DirectScope};
use waa_viewer::history::{Time, incoming};

use crate::{StorageError, WINDOW, private_file};

/// Received messages are accepted up to this far in the future (clock skew), in seconds.
const FUTURE_SKEW: i64 = 300;

/// The scope identity stored in a `received` copy, as strings.
fn identity(scope: &DirectScope) -> Result<[&str; 6], StorageError> {
    Ok([
        &scope.network,
        &scope.local,
        &scope.peer,
        &scope.peer_key,
        scope.ledger.to_str().ok_or(StorageError)?,
        scope.inbox.to_str().ok_or(StorageError)?,
    ])
}

/// The path is canonical, or (when it does not exist yet) its parent is and it names a
/// plain file name in it.
fn resolves_to_itself(path: &Path) -> bool {
    if fs::symlink_metadata(path).is_ok() {
        return fs::canonicalize(path).is_ok_and(|resolved| resolved == path);
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            fs::canonicalize(parent).is_ok_and(|resolved| resolved.join(name) == path)
        }
        _ => false,
    }
}

/// Copies the scope's verified incoming messages (`waa_viewer::history::incoming`, live rows
/// only) whose `sent_at` lies within `[now - WINDOW, now + 300]` seconds into the scope's
/// `received` store, keeping the first copy of each id.
///
/// The ledger and inbox must be private files inside `mount`. `received` must be an absolute,
/// canonical path inside the mount on the mount's device; it is created empty (0600) when
/// missing and must then be a private file too. A new store records the scope identity
/// (network, local, peer, peer key, ledger, inbox); an existing store must hold exactly that
/// identity, so a copy never moves to another scope.
pub fn capture(mount: &Path, scope: &DirectScope, now: i64) -> Result<(), StorageError> {
    for path in [&scope.ledger, &scope.inbox] {
        private_file(mount, path)?;
    }
    let path = scope.received.as_deref().ok_or(StorageError)?;
    let parent = path.parent().ok_or(StorageError)?;
    if !path.starts_with(mount)
        || !resolves_to_itself(path)
        || fs::metadata(parent)?.dev() != fs::metadata(mount)?.dev()
    {
        return Err(StorageError);
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    private_file(mount, path)?;
    let identity = identity(scope)?;

    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; BEGIN IMMEDIATE;")?;
    let empty = db
        .query_row("SELECT 1 FROM sqlite_schema", [], |_| Ok(()))
        .optional()?
        .is_none();
    if empty {
        db.execute_batch("CREATE TABLE scope(network,local,peer,peer_key,ledger,inbox)")?;
        db.execute("INSERT INTO scope VALUES(?,?,?,?,?,?)", identity)?;
        db.execute_batch(
            "CREATE TABLE received(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,\
             sent_at INTEGER NOT NULL)",
        )?;
    }
    if !holds_only(&db, &identity)? {
        return Err(StorageError);
    }
    let (from, to) = ((now - WINDOW) * 1000, (now + FUTURE_SKEW) * 1000);
    let mut insert = db.prepare("INSERT OR IGNORE INTO received VALUES(?,?,?)")?;
    for message in incoming(scope, None)? {
        let sent_at = match message.sent_at {
            Time::Millis(ms) if (from..=to).contains(&ms) => SqlValue::Integer(ms),
            Time::Real(ms) if (from as f64..=to as f64).contains(&ms) => SqlValue::Real(ms),
            _ => continue,
        };
        insert.execute(params![message.id, message.wire, sent_at])?;
    }
    drop(insert);
    db.execute_batch("COMMIT")?;
    Ok(())
}

/// `SELECT * FROM scope` is exactly one row of six text values equal to `identity`.
fn holds_only(db: &Connection, identity: &[&str; 6]) -> Result<bool, StorageError> {
    let mut statement = db.prepare("SELECT * FROM scope")?;
    if statement.column_count() != identity.len() {
        return Ok(false);
    }
    let mut rows = statement.query([])?;
    let mut found = 0;
    while let Some(row) = rows.next()? {
        found += 1;
        for (index, expected) in identity.iter().enumerate() {
            match row.get_ref(index)? {
                ValueRef::Text(text) if text == expected.as_bytes() => {}
                _ => return Ok(false),
            }
        }
    }
    Ok(found == 1)
}

/// `waa storage capture`: reads the viewer config, a private file inside `mount`, and runs
/// `capture` for every direct scope that sets `received`, in order, reading the time for
/// each. The first failure stops the run; scopes already captured stay committed.
pub fn capture_config(
    mount: &Path,
    config: &Path,
    mut now: impl FnMut() -> i64,
) -> Result<(), StorageError> {
    let path = private_file(mount, config)?;
    let text = fs::read_to_string(path)?;
    let config = Config::from_json(&text).map_err(|_| StorageError)?;
    for scope in config
        .direct
        .iter()
        .filter(|scope| scope.received.is_some())
    {
        capture(mount, scope, now())?;
    }
    Ok(())
}
