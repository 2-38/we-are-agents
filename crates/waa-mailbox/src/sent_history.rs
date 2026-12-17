//! Optional owner-created, per-binding record of signed direct sends.
//! No archive is created or enabled by mailbox traffic.
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value;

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
    use std::os::unix::fs::OpenOptionsExt;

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
