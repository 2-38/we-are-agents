//! Optional owner-created, per-binding record of signed direct sends.
//! No archive is created or enabled by mailbox traffic: the owner creates one with
//! [`create`] (`waa viewer archive`) and opts a process in with `WAA_SENT_HISTORY`.
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value;

use crate::error::MailboxError;

/// The single scope a sent archive accepts; [`record`] writes only matching sends.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveScope<'a> {
    /// Absolute path of the mailbox binding used for sending.
    pub binding: &'a str,
    pub session: &'a str,
    pub adapter: &'a str,
    pub network: &'a str,
    /// The owner's signing public key (hex).
    pub public_key: &'a str,
    /// The owner's mailbox address.
    pub sender: &'a str,
    /// The peer's mailbox address.
    pub recipient: &'a str,
}

/// Whether the sent archive of a scope exists yet; see [`inspect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveState {
    /// Nothing is at the path: [`create`] can make the archive.
    Missing,
    /// An owner-only archive made for exactly this scope is already there.
    Existing,
}

/// The path rules of [`create`] (absolute, canonical private parent) and a complete scope.
fn validate<'a>(path: &Path, scope: &ArchiveScope<'a>) -> Result<[&'a str; 7], MailboxError> {
    let canonical = || MailboxError::msg("Use a canonical path in a private directory");
    let parent = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(canonical)?;
    let private_parent = fs::canonicalize(parent).ok().as_deref() == Some(parent)
        && fs::metadata(parent).is_ok_and(|m| m.permissions().mode() & 0o077 == 0);
    if !private_parent
        || !matches!(path.components().next_back(), Some(Component::Normal(_)))
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(canonical());
    }
    let values = [
        scope.binding,
        scope.session,
        scope.adapter,
        scope.network,
        scope.public_key,
        scope.sender,
        scope.recipient,
    ];
    if values.iter().any(|value| value.is_empty()) {
        return Err(MailboxError::msg("Missing archive scope"));
    }
    Ok(values)
}

/// Checks `path` and `scope` like [`create`] without writing anything, so a caller can
/// validate several archives before creating any. A file already at the path is accepted
/// only when it is an owner-only regular file (not a symlink) whose archive holds exactly
/// this scope; anything else there is an error.
pub fn inspect(path: &Path, scope: &ArchiveScope<'_>) -> Result<ArchiveState, MailboxError> {
    let values = validate(path, scope)?;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ArchiveState::Missing),
        Err(_) => return Err(MailboxError::msg("Cannot inspect the sent archive")),
    };
    let private_file = metadata.is_file() && metadata.permissions().mode() & 0o077 == 0;
    if private_file && holds_only(path, &values).unwrap_or(false) {
        Ok(ArchiveState::Existing)
    } else {
        Err(MailboxError::msg(
            "Refusing to overwrite an existing file that is not this scope's sent archive",
        ))
    }
}

/// True when the archive at `path` has a usable `sent` table and exactly one scope row, `values`.
fn holds_only(path: &Path, values: &[&str; 7]) -> rusqlite::Result<bool> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(1))?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    // `sent` must be a real table with the columns recording and reading use.
    let is_table: bool = db.query_row(
        "SELECT count(*)=1 FROM sqlite_schema WHERE type='table' AND name='sent'",
        [],
        |row| row.get(0),
    )?;
    let columns = db
        .prepare("SELECT name FROM pragma_table_info('sent')")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !is_table
        || !["id", "envelope", "sent_at"]
            .iter()
            .all(|column| columns.iter().any(|c| c == column))
    {
        return Ok(false);
    }
    let mut statement = db
        .prepare("SELECT binding,session,adapter,network,public_key,sender,recipient FROM scope")?;
    let rows = statement
        .query_map([], |row| {
            (0..7)
                .map(|i| row.get::<_, String>(i))
                .collect::<rusqlite::Result<Vec<String>>>()
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(matches!(&rows[..], [row] if row == values))
}

/// Creates an empty sent archive for one scope with mode 0600. The path must be absolute
/// with a canonical, private (0700) parent; an existing file is never overwritten.
pub fn create(path: &Path, scope: &ArchiveScope<'_>) -> Result<(), MailboxError> {
    let values = validate(path, scope)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => {
                MailboxError::msg("Refusing to overwrite an existing sent archive")
            }
            _ => MailboxError::msg("Cannot create the sent archive"),
        })?;
    let initialize = || -> rusqlite::Result<()> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
             BEGIN;
             CREATE TABLE scope(binding TEXT,session TEXT,adapter TEXT,network TEXT,
                                public_key TEXT,sender TEXT,recipient TEXT);
             CREATE TABLE sent(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,sent_at INTEGER NOT NULL);",
        )?;
        db.execute("INSERT INTO scope VALUES (?1,?2,?3,?4,?5,?6,?7)", values)?;
        db.execute_batch("COMMIT")
    };
    initialize().map_err(|_| {
        // The file was created above by this call, so removing it cannot lose data.
        let _ = fs::remove_file(path);
        MailboxError::msg("Cannot initialize the sent archive")
    })
}

pub(crate) fn record(
    path: &Path,
    binding: &Path,
    session: &str,
    adapter: &str,
    envelope: &str,
    result: &Value,
) -> Option<()> {
    let id = result.get("ids")?.as_array()?.first()?.as_str()?;
    if id.is_empty() || !path.is_absolute() || path.canonicalize().ok()? != path {
        return None;
    }
    let metadata = path.metadata().ok()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return None;
    }
    let signed: Value = serde_json::from_str(envelope.strip_prefix(waa_identity::PREFIX)?).ok()?;
    let payload = &signed["payload"];
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .ok()?;
    db.busy_timeout(Duration::from_millis(50)).ok()?;
    db.execute_batch("PRAGMA trusted_schema=OFF").ok()?;
    db.execute(
        "INSERT OR IGNORE INTO sent(id, envelope, sent_at)
         SELECT ?1, ?2, unixepoch() * 1000 FROM scope WHERE binding=?3 AND session=?4
         AND adapter=?5 AND network=?6 AND public_key=?7 AND sender=?8 AND recipient=?9",
        params![
            id,
            envelope,
            binding.to_str()?,
            session,
            adapter,
            payload["network_id"].as_str()?,
            payload["public_key"].as_str()?,
            payload["sender"].as_str()?,
            payload["recipient"].as_str()?
        ],
    )
    .ok()?;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    const SCOPE: ArchiveScope<'static> = ArchiveScope {
        binding: "/binding",
        session: "owner",
        adapter: "pi",
        network: "net",
        public_key: "key",
        sender: "a",
        recipient: "b",
    };

    fn private_dir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, root)
    }

    fn envelope(sender: &str) -> String {
        format!(
            "{}{}",
            waa_identity::PREFIX,
            json!({"payload":{"network_id":"net","public_key":"key","sender":sender,"recipient":"b"}})
        )
    }

    #[test]
    fn create_requires_canonical_private_path_and_complete_scope() {
        let (_dir, root) = private_dir();
        let canonical = "Use a canonical path in a private directory";
        let error =
            |path: &Path, scope: &ArchiveScope<'_>| create(path, scope).unwrap_err().to_string();

        assert_eq!(error(Path::new("relative.sqlite3"), &SCOPE), canonical);
        assert_eq!(error(&root.join("../x.sqlite3"), &SCOPE), canonical);
        std::os::unix::fs::symlink(&root, root.join("link")).unwrap();
        assert_eq!(error(&root.join("link/sent.sqlite3"), &SCOPE), canonical);
        let shared = root.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(error(&shared.join("sent.sqlite3"), &SCOPE), canonical);
        assert!(!shared.join("sent.sqlite3").exists());

        for empty in 0..7 {
            let mut fields = ["/binding", "owner", "pi", "net", "key", "a", "b"];
            fields[empty] = "";
            let scope = ArchiveScope {
                binding: fields[0],
                session: fields[1],
                adapter: fields[2],
                network: fields[3],
                public_key: fields[4],
                sender: fields[5],
                recipient: fields[6],
            };
            assert_eq!(
                error(&root.join("sent.sqlite3"), &scope),
                "Missing archive scope"
            );
        }
        assert!(!root.join("sent.sqlite3").exists());

        let path = root.join("sent.sqlite3");
        create(&path, &SCOPE).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let db = Connection::open(&path).unwrap();
        let row: Vec<String> = db
            .query_row("SELECT * FROM scope", [], |r| {
                (0..7).map(|i| r.get(i)).collect()
            })
            .unwrap();
        assert_eq!(row, ["/binding", "owner", "pi", "net", "key", "a", "b"]);
        let schema: String = db
            .query_row("SELECT sql FROM sqlite_master WHERE name='sent'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(
            schema.contains("id TEXT PRIMARY KEY,envelope TEXT NOT NULL,sent_at INTEGER NOT NULL")
        );
        drop(db);

        // Never overwrites: neither an archive nor an unrelated file.
        let before = fs::read(&path).unwrap();
        assert!(create(&path, &SCOPE).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let other = root.join("notes.txt");
        fs::write(&other, "keep").unwrap();
        assert!(create(&other, &SCOPE).is_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), "keep");
    }

    #[test]
    fn inspect_accepts_only_this_scopes_own_archive_and_never_writes() {
        let (_dir, root) = private_dir();
        let path = root.join("sent.sqlite3");
        let refused =
            "Refusing to overwrite an existing file that is not this scope's sent archive";
        let error =
            |path: &Path, scope: &ArchiveScope<'_>| inspect(path, scope).unwrap_err().to_string();

        assert_eq!(
            error(Path::new("relative.sqlite3"), &SCOPE),
            "Use a canonical path in a private directory"
        );
        let incomplete = ArchiveScope {
            session: "",
            ..SCOPE
        };
        assert_eq!(error(&path, &incomplete), "Missing archive scope");
        assert_eq!(inspect(&path, &SCOPE).unwrap(), ArchiveState::Missing);
        assert!(!path.exists(), "inspect never creates");

        create(&path, &SCOPE).unwrap();
        let before = fs::read(&path).unwrap();
        assert_eq!(inspect(&path, &SCOPE).unwrap(), ArchiveState::Existing);
        let other = ArchiveScope {
            recipient: "c",
            ..SCOPE
        };
        assert_eq!(error(&path, &other), refused);
        assert_eq!(fs::read(&path).unwrap(), before, "inspect never writes");

        // A link to the archive, a shared archive and an unrelated file are all refused.
        let link = root.join("link.sqlite3");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(error(&link, &SCOPE), refused);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(error(&path, &SCOPE), refused);
        let notes = root.join("notes.txt");
        fs::write(&notes, "keep").unwrap();
        fs::set_permissions(&notes, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(error(&notes, &SCOPE), refused);
        assert_eq!(fs::read_to_string(&notes).unwrap(), "keep");

        // The right scope row next to a `sent` that recording and reading cannot use.
        for sent in [
            "CREATE TABLE sent(other TEXT)",
            "CREATE TABLE stored(id,envelope,sent_at); CREATE VIEW sent AS SELECT * FROM stored",
        ] {
            let odd = root.join("odd.sqlite3");
            let _ = fs::remove_file(&odd);
            let db = Connection::open(&odd).unwrap();
            db.execute_batch(&format!(
                "CREATE TABLE scope(binding,session,adapter,network,public_key,sender,recipient);
                 {sent};"
            ))
            .unwrap();
            db.execute(
                "INSERT INTO scope VALUES(?1,?2,?3,?4,?5,?6,?7)",
                validate(&odd, &SCOPE).unwrap(),
            )
            .unwrap();
            drop(db);
            fs::set_permissions(&odd, fs::Permissions::from_mode(0o600)).unwrap();
            let before = fs::read(&odd).unwrap();
            assert_eq!(error(&odd, &SCOPE), refused, "{sent}");
            assert_eq!(fs::read(&odd).unwrap(), before);
        }
    }

    #[test]
    fn record_writes_into_an_archive_made_by_create() {
        let (_dir, root) = private_dir();
        let path = root.join("sent.sqlite3");
        create(&path, &SCOPE).unwrap();
        let result = json!({"ids":["receipt"]});
        let binding = Path::new(SCOPE.binding);
        assert_eq!(
            record(&path, binding, "other", "pi", &envelope("a"), &result),
            Some(())
        );
        assert_eq!(
            record(&path, binding, "owner", "pi", &envelope("x"), &result),
            Some(())
        );
        record(&path, binding, "owner", "pi", &envelope("a"), &result).unwrap();
        let db = Connection::open(&path).unwrap();
        let rows: Vec<(String, String)> = db
            .prepare("SELECT id, envelope FROM sent")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, [("receipt".to_owned(), envelope("a"))]);
    }

    #[test]
    fn requires_private_opt_in_matching_scope_and_transport_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("history");
        let envelope = format!(
            "{}{}",
            waa_identity::PREFIX,
            json!({
                "payload":{"network_id":"net","public_key":"key","sender":"a","recipient":"b"}
            })
        );
        let result = json!({"ids":["receipt"]});
        let save = |session: &str, result: &Value| {
            record(
                &path,
                Path::new("/binding"),
                session,
                "pi",
                &envelope,
                result,
            )
        };
        save("owner", &result);
        assert!(!path.exists());
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE scope(binding,session,adapter,network,public_key,sender,recipient);
            INSERT INTO scope VALUES('/binding','owner','pi','net','key','a','b');
            CREATE TABLE sent(id PRIMARY KEY,envelope,sent_at);",
        )
        .unwrap();
        let count = || {
            db.query_row("SELECT count(*) FROM sent", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        save("other", &result);
        save("owner", &json!({"ids":[]}));
        assert_eq!(count(), 0);
        save("owner", &result);
        save("owner", &result);
        assert_eq!(count(), 1);
    }
}
