//! Offline diagnostics for one dedicated outbox. Never open the network database,
//! initialize a store, load a profile, or select message fields.
use super::*;
use rusqlite::{Connection, OpenFlags};

pub(crate) fn summary(dir: &Path, database: Option<&Path>) -> Result<Value> {
    let default = dir.join("owner/outbox.sqlite3");
    let path = database.unwrap_or(&default);
    for p in [dir, path] {
        let md = p.symlink_metadata()?;
        require(
            md.uid() == unsafe { libc::geteuid() }
                && md.mode() & 0o077 == 0
                && if p == dir { md.is_dir() } else { md.is_file() },
        )?;
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_millis(500))?;
    // Older outboxes predate group support. Inspect them without migrating.
    let has_column = |name: &str| {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('outbox') WHERE name=?1)",
            [name],
            |r| r.get::<_, bool>(0),
        )
    };
    let direct = if has_column("group_id")? {
        "o.group_id IS NULL"
    } else {
        "1"
    };
    let receipt = if has_column("sent_message_ids")? {
        "CASE WHEN json_valid(o.sent_message_ids) THEN
          json_type(o.sent_message_ids)='array' AND json_array_length(o.sent_message_ids)>0
          AND NOT EXISTS (SELECT 1 FROM json_each(o.sent_message_ids)
            WHERE type!='text' OR length(value) NOT BETWEEN 1 AND 256 OR value GLOB '*[^A-Za-z0-9_.:-]*')
          ELSE 0 END"
    } else {
        "0"
    };
    let notices: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='chat_notices')",
        [],
        |r| r.get(0),
    )?;
    let source = if notices {
        "CASE WHEN n.target_hash IS NOT NULL THEN n.status END FROM outbox o LEFT JOIN chat_notices n USING(approval_id)"
    } else {
        "NULL FROM outbox o"
    };
    let mut query = db.prepare(&format!(
        "SELECT o.approval_id,o.status,o.reply_to IS NULL,
        o.idempotency_key GLOB 'owner-*', CASE WHEN o.status='approved_sent' THEN {receipt} ELSE 0 END, {source}
        WHERE {direct} AND o.status IN ('pending_approval','sending','approved_sent')"
    ))?;
    let mut result = json!({"unstarted":0,"pending":0,"ready":0,"accepted":0,"answered":0,"failed":0,
        "uncertain":0,"unproven":0,"unknown":0,"unsent":0,"send_unknown":0,"submitted":0});
    let increment = |obj: &mut Value, key: &str| obj[key] = json!(obj[key].as_u64().unwrap() + 1);
    let mut rows = query.query([])?;
    while let Some(r) = rows.next()? {
        let key = match r.get::<_, String>(1)?.as_str() {
            "approved_sent" if r.get::<_, bool>(4)? => "submitted",
            "approved_sent" | "sending" => "send_unknown",
            _ if legacy_claim(dir, &r.get::<_, String>(0)?).try_exists()? => "send_unknown",
            _ if r.get::<_, bool>(2)? && r.get::<_, bool>(3)? => "unsent",
            _ => {
                increment(&mut result, "pending");
                match r.get::<_, Option<String>>(5)?.as_deref() {
                    Some("unstarted") => "unstarted",
                    Some("ready") => "ready",
                    Some("accepted") => "accepted",
                    Some("answered") => "answered",
                    Some("failed") => "failed",
                    Some("uncertain") => "uncertain",
                    Some("unproven") => "unproven",
                    _ => "unknown",
                }
            }
        };
        increment(&mut result, key);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn snapshot_handles_legacy_and_unproven_states_without_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("test.db");
        assert!(summary(dir, Some(&file)).is_err());
        assert!(!file.exists());
        let db = Connection::open(&file).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        db.execute_batch("CREATE TABLE outbox(approval_id,status,reply_to,idempotency_key,group_id);
        INSERT INTO outbox VALUES ('private1','pending_approval','x','k',NULL),('private2','sending',NULL,'owner-x',NULL),
        ('private3','pending_approval',NULL,'owner-y',NULL),('private4','pending_approval','y','k',NULL),
        ('private5','pending_approval','z','k','group'),('private6','rejected','z','k',NULL);").unwrap();
        fs::write(legacy_claim(dir, "private4"), "").unwrap();
        let s = summary(dir, Some(&file)).unwrap();
        assert_eq!(s["unknown"], 1);
        assert_eq!(s["send_unknown"], 2);
        assert_eq!(s["unsent"], 1);
        db.execute_batch(
            "ALTER TABLE outbox ADD COLUMN sent_message_ids;
            INSERT INTO outbox VALUES ('private7','approved_sent',NULL,'owner-a',NULL,'[]'),
             ('private8','approved_sent',NULL,'owner-b',NULL,json_array('valid-id'));
             CREATE TABLE chat_notices(approval_id,status,target_hash);
        INSERT INTO chat_notices VALUES ('private1','uncertain','target');",
        )
        .unwrap();
        let before = fs::read(&file).unwrap();
        let s = summary(dir, Some(&file)).unwrap();
        assert_eq!(s["pending"], 1);
        assert_eq!(s["submitted"], 1);
        assert_eq!(s["send_unknown"], 3);
        assert_eq!(s["uncertain"], 1);
        assert!(!s.to_string().contains("private"));
        assert_eq!(before, fs::read(&file).unwrap());
    }

    #[test]
    fn console_excludes_other_prompts_only_for_same_pair() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let held = console_lock(first.path()).unwrap();
        assert!(console_lock(first.path()).is_err());
        assert!(console_lock(second.path()).is_ok());
        drop(held);
        assert!(console_lock(first.path()).is_ok());
    }
}
