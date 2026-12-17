//! Retention: ports of `integrations/storage/test_retention.py` (pruning and the audit log)
//! plus the file checks the Python applied before every prune.

mod common;

use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use rusqlite::Connection;

use common::{chmod, private_root, write_private};
use waa_policy::{AuditEntry, AuditLog, audit_lock_path};
use waa_storage::{
    Capacity, Kind, StorageError, WINDOW, capacity, private_file, prune, prune_audit, prune_db,
};

fn strings(db: &Connection, sql: &str) -> Vec<String> {
    db.prepare(sql)
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn group_body_and_closed_drafts_only() {
    let (_dir, root) = private_root();
    let path = root.join("db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE group_messages(body,sender_label,recorded_at);
         CREATE TABLE group_post_reservations(body,recorded_at);
         CREATE TABLE group_thread_sequences(last_seq);
         CREATE TABLE outbox(status,draft_body,safe_summary,judge_reason_ja,
                             rejection_reason,updated_at);
         INSERT INTO group_messages VALUES ('gone','label','1970-01-01T00:00:00Z'),
                                           ('stay','label','1970-01-01T00:00:01Z');
         INSERT INTO group_post_reservations VALUES ('gone','1970-01-01T00:00:00Z');
         INSERT INTO group_thread_sequences VALUES (99);
         INSERT INTO outbox SELECT status,'draft','','',NULL,'1970-01-01T00:00:00Z'
             FROM (SELECT 'pending_approval' status UNION SELECT 'sending'
                   UNION SELECT 'approved_sent');",
    )
    .unwrap();
    assert_eq!(prune_db(&path, Kind::Groups, 1, false), Ok(2));
    assert_eq!(prune_db(&path, Kind::Groups, 1, true), Ok(2));
    assert_eq!(prune_db(&path, Kind::Outbox, 1, true), Ok(1));
    assert_eq!(
        strings(&db, "SELECT body FROM group_messages"),
        ["", "stay"]
    );
    assert_eq!(
        strings(&db, "SELECT sender_label FROM group_messages"),
        ["", "label"]
    );
    let last: i64 = db
        .query_row("SELECT * FROM group_thread_sequences", [], |r| r.get(0))
        .unwrap();
    assert_eq!(last, 99);
    let drafts: i64 = db
        .query_row("SELECT count(draft_body) FROM outbox", [], |r| r.get(0))
        .unwrap();
    assert_eq!(drafts, 2);
    let bytes = fs::read(&path).unwrap();
    assert!(!bytes.windows(4).any(|w| w == b"gone"));
}

#[test]
fn audit_fails_closed_and_retains_boundary() {
    let (_dir, root) = private_root();
    let path = root.join("db");
    let old = b"{\"timestamp\":\"1970-01-01T00:00:00Z\"}\n";
    let keep = b"{\"timestamp\":\"1970-01-01T00:00:01Z\"}\n";
    let broken = [&old[..], b"broken"].concat();
    fs::write(&path, &broken).unwrap();
    assert_eq!(prune_audit(&path, 1, true), Err(StorageError));
    assert_eq!(fs::read(&path).unwrap(), broken);
    let both = [&old[..], &keep[..]].concat();
    fs::write(&path, &both).unwrap();
    assert_eq!(prune_audit(&path, 1, false), Ok(1));
    assert_eq!(fs::read(&path).unwrap(), both);
    assert_eq!(prune_audit(&path, 1, true), Ok(1));
    assert_eq!(fs::read(&path).unwrap(), keep);
}

#[test]
fn audit_timestamps_must_be_exact_utc_seconds() {
    let (_dir, root) = private_root();
    let path = root.join("audit.jsonl");
    let good = "{\"timestamp\":\"2026-01-01T00:00:00Z\"}\n";
    for bad in [
        // Python's strptime accepted these unpadded fields; the Rust tool does not.
        "{\"timestamp\":\"1970-1-1T0:0:0Z\"}",
        "{\"timestamp\":\"1970-01-01T00:00:00z\"}",
        "{\"timestamp\":\"1970-01-01 00:00:00Z\"}",
        "{\"timestamp\":\"1970-01-01T00:00:00.5Z\"}",
        "{\"timestamp\":\"1970-01-01T00:00:00+00:00\"}",
        "{\"timestamp\":\"1970-01-01T00:00:00\"}",
        "{\"timestamp\":\"1970-02-30T00:00:00Z\"}",
        "{\"timestamp\":\"2025-02-29T00:00:00Z\"}",
        "{\"timestamp\":\"0000-01-01T00:00:00Z\"}",
        "{\"timestamp\":\"1970-13-01T00:00:00Z\"}",
        "{\"timestamp\":\"1970-01-01T24:00:00Z\"}",
        "{\"timestamp\":\"1970-01-01T00:60:00Z\"}",
        "{\"timestamp\":\"1970-01-01T00:00:60Z\"}",
        "{\"timestamp\":\"１９７０-01-01T00:00:00Z\"}",
        "{\"timestamp\":5}",
        "{\"time\":\"1970-01-01T00:00:00Z\"}",
        "[\"1970-01-01T00:00:00Z\"]",
        "\"1970-01-01T00:00:00Z\"",
        "",
    ] {
        let bytes = format!("{good}{bad}\n{good}");
        write_private(&path, bytes.as_bytes());
        for apply in [false, true] {
            assert_eq!(
                prune_audit(&path, i64::MAX, apply),
                Err(StorageError),
                "{bad}"
            );
            assert_eq!(fs::read(&path).unwrap(), bytes.as_bytes(), "{bad}");
        }
    }
    // Leap day, the last second of a day, and duplicate keys (the last one counts, as in
    // Python's json.loads) are fine.
    let cutoff = 1_709_251_199; // 2024-02-29T23:59:59Z
    write_private(
        &path,
        b"{\"timestamp\":\"2024-02-29T23:59:58Z\"}\n\
          {\"timestamp\":\"2024-02-29T23:59:59Z\"}\n\
          {\"timestamp\":\"1970-01-01T00:00:00Z\",\"timestamp\":\"2099-12-31T23:59:59Z\"}\n",
    );
    assert_eq!(prune_audit(&path, cutoff, false), Ok(1));
}

#[test]
fn audit_keeps_retained_lines_byte_for_byte() {
    let (_dir, root) = private_root();
    let path = root.join("audit.jsonl");
    let lines: [&[u8]; 5] = [
        b"{\"timestamp\":\"1970-01-01T00:00:00Z\",\"event\":\"old\"}\n",
        "{ \"event\" : \"監査\",  \"timestamp\" : \"2026-01-01T00:00:00Z\" }\r\n".as_bytes(),
        b"{\"timestamp\":\"1999-12-31T23:59:59Z\"}\n",
        b"{\"timestamp\":\"2026-01-01T00:00:01Z\",\"rule_refs\":[\"a\"]}\n",
        b"{\"timestamp\":\"2026-01-02T00:00:00Z\"}",
    ];
    write_private(&path, &lines.concat());
    let cutoff = 946_684_800; // 2000-01-01T00:00:00Z
    assert_eq!(prune_audit(&path, cutoff, true), Ok(2));
    assert_eq!(
        fs::read(&path).unwrap(),
        [lines[1], lines[3], lines[4]].concat(),
        "kept lines, a CRLF line and a final line without a newline are copied unchanged"
    );
    let info = fs::metadata(&path).unwrap();
    assert_eq!(info.mode() & 0o777, 0o600);
    assert_eq!(info.nlink(), 1);
    let lock = fs::symlink_metadata(root.join("audit.jsonl.lock")).unwrap();
    assert!(lock.is_file());
    assert_eq!(lock.mode() & 0o777, 0o600);
    let mut names: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["audit.jsonl", "audit.jsonl.lock"],
        "no temp files left"
    );

    // Nothing expired: the file is not replaced.
    let inode = fs::metadata(&path).unwrap().ino();
    assert_eq!(prune_audit(&path, cutoff, true), Ok(0));
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    // An empty log has nothing to prune.
    write_private(&path, b"");
    assert_eq!(prune_audit(&path, cutoff, true), Ok(0));
    assert_eq!(fs::read(&path).unwrap(), b"");
}

#[test]
fn audit_lock_refuses_a_symlink_and_a_missing_log_fails() {
    let (_dir, root) = private_root();
    let path = root.join("audit.jsonl");
    write_private(&path, b"{\"timestamp\":\"1970-01-01T00:00:00Z\"}\n");
    let target = root.join("elsewhere");
    std::os::unix::fs::symlink(&target, root.join("audit.jsonl.lock")).unwrap();
    assert_eq!(prune_audit(&path, 1, true), Err(StorageError));
    assert!(!target.exists());
    fs::remove_file(root.join("audit.jsonl.lock")).unwrap();
    assert_eq!(
        prune_audit(&root.join("missing.jsonl"), 1, false),
        Err(StorageError)
    );
    assert!(!root.join("missing.jsonl").exists());
}

#[test]
fn audit_log_append_and_prune_share_one_lock() {
    let (_dir, root) = private_root();
    let path = root.join("audit.jsonl");
    write_private(&path, b"{\"timestamp\":\"1970-01-01T00:00:00Z\"}\n");
    let expected_lock = root.join("audit.jsonl.lock");
    assert_eq!(audit_lock_path(&path), expected_lock);

    // Hold the lock as a third party: both the writer and the retention tool must wait.
    let held = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&expected_lock)
        .unwrap();
    // SAFETY: `held` owns the descriptor for the whole test.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
    let (tx, rx) = mpsc::channel();
    let writer = {
        let (tx, path) = (tx.clone(), path.clone());
        thread::spawn(move || {
            let log = AuditLog::open(&path).unwrap();
            log.record(&AuditEntry::new("synthetic", "ok")).unwrap();
            tx.send("append").unwrap();
        })
    };
    let pruner = {
        let path = path.clone();
        thread::spawn(move || {
            tx.send(if prune_audit(&path, 1, true).is_ok() {
                "prune"
            } else {
                "prune failed"
            })
            .unwrap();
        })
    };
    thread::sleep(Duration::from_millis(300));
    assert!(rx.try_recv().is_err(), "both must wait for the shared lock");
    drop(held);
    let mut done = [
        rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        rx.recv_timeout(Duration::from_secs(10)).unwrap(),
    ];
    done.sort();
    assert_eq!(done, ["append", "prune"]);
    writer.join().unwrap();
    pruner.join().unwrap();
    // Whichever ran first, only the fresh entry remains.
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("\"event\":\"synthetic\""));
}

#[test]
fn prune_db_refuses_triggers_and_missing_tables() {
    let (_dir, root) = private_root();
    let path = root.join("db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE sent(id,envelope,sent_at);
         INSERT INTO sent VALUES(1,'x',0);
         CREATE TABLE log(n);
         CREATE TRIGGER keep AFTER DELETE ON sent BEGIN INSERT INTO log VALUES(1); END;",
    )
    .unwrap();
    for apply in [false, true] {
        assert_eq!(prune_db(&path, Kind::Sent, 1, apply), Err(StorageError));
    }
    db.execute_batch("DROP TRIGGER keep").unwrap();
    assert_eq!(prune_db(&path, Kind::Sent, 1, true), Ok(1));
    for kind in [Kind::Groups, Kind::Received, Kind::Collector, Kind::Outbox] {
        for apply in [false, true] {
            assert_eq!(
                prune_db(&path, kind, 1, apply),
                Err(StorageError),
                "{kind:?}"
            );
        }
    }
    assert_eq!(prune_db(&path, Kind::Audit, 1, false), Err(StorageError));
    // Only one of the two collector tables: still an error, and nothing changes.
    db.execute_batch(
        "CREATE TABLE telemetry_events(ts_epoch_secs); INSERT INTO telemetry_events VALUES(0);",
    )
    .unwrap();
    assert_eq!(prune_db(&path, Kind::Collector, 1, true), Err(StorageError));
    let rows: i64 = db
        .query_row("SELECT count(*) FROM telemetry_events", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

#[test]
fn prune_db_deletes_expired_rows_and_keeps_the_boundary() {
    let (_dir, root) = private_root();
    let path = root.join("db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE sent(id,envelope,sent_at);
         CREATE TABLE received(id,envelope,sent_at);
         CREATE TABLE telemetry_events(ts_epoch_secs);
         CREATE TABLE cloudflared_samples(ts_epoch_secs);
         INSERT INTO sent VALUES(1,'x',9999),(2,'x',10000),(3,'x',10001);
         INSERT INTO received VALUES(1,'x',9999),(2,'x',10000);
         INSERT INTO telemetry_events VALUES(9),(10),(11);
         INSERT INTO cloudflared_samples VALUES(8),(9),(10);",
    )
    .unwrap();
    assert_eq!(prune_db(&path, Kind::Sent, 10, false), Ok(1));
    assert_eq!(prune_db(&path, Kind::Sent, 10, true), Ok(1));
    assert_eq!(prune_db(&path, Kind::Received, 10, true), Ok(1));
    assert_eq!(prune_db(&path, Kind::Collector, 10, false), Ok(3));
    assert_eq!(prune_db(&path, Kind::Collector, 10, true), Ok(3));
    assert_eq!(prune_db(&path, Kind::Collector, 10, true), Ok(0));
    let count = |table: &str| -> i64 {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        [
            count("sent"),
            count("received"),
            count("telemetry_events"),
            count("cloudflared_samples")
        ],
        [2, 1, 2, 1]
    );
    // The WAL is checkpointed and truncated after an apply.
    assert_eq!(fs::metadata(root.join("db-wal")).unwrap().len(), 0);
}

#[test]
fn deleted_content_is_overwritten_in_the_database_file() {
    let (_dir, root) = private_root();
    let path = root.join("db");
    let expired = "synthetic-expired-envelope-".repeat(8);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE received(id,envelope,sent_at)")
        .unwrap();
    db.execute(
        "INSERT INTO received VALUES(1,?1,0),(2,'kept',5000)",
        [&expired],
    )
    .unwrap();
    assert_eq!(prune_db(&path, Kind::Received, 1, true), Ok(1));
    let bytes = fs::read(&path).unwrap();
    assert!(
        !bytes
            .windows(27)
            .any(|w| w == b"synthetic-expired-envelope-"),
        "secure_delete must zero the freed cell"
    );
}

#[test]
fn a_checkpoint_kept_busy_by_a_reader_is_an_error() {
    let (_dir, root) = private_root();
    let path = root.join("db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE sent(id,envelope,sent_at);
         INSERT INTO sent VALUES(1,'x',0),(2,'x',5000);",
    )
    .unwrap();
    // An open read transaction pins the WAL, so a truncating checkpoint stays busy.
    db.execute_batch("BEGIN; SELECT count(*) FROM sent;")
        .unwrap();
    assert_eq!(prune_db(&path, Kind::Sent, 1, true), Err(StorageError));
    db.execute_batch("COMMIT").unwrap();
    let rows: i64 = db
        .query_row("SELECT count(*) FROM sent", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        rows, 1,
        "the deletion itself was committed before the checkpoint"
    );
}

#[test]
fn outbox_erases_only_closed_drafts_that_still_hold_text() {
    let (_dir, root) = private_root();
    let path = root.join("db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE outbox(id,status,draft_body,safe_summary,judge_reason_ja,
                             rejection_reason,updated_at);
         INSERT INTO outbox VALUES
           (1,'approved_sent','d','s','j','r','1970-01-01T00:00:00Z'),
           (2,'superseded',NULL,'s','','','1970-01-01T00:00:00Z'),
           (3,'rejected',NULL,'','j',NULL,'1970-01-01T00:00:00Z'),
           (4,'expired',NULL,'','',NULL,'1970-01-01T00:00:00Z'),
           (5,'expired','d','','',NULL,'1970-01-01T00:00:10Z'),
           (6,'pending_approval','d','s','j','r','1970-01-01T00:00:00Z'),
           (7,'sending','d','s','j','r','1970-01-01T00:00:00Z');",
    )
    .unwrap();
    assert_eq!(prune_db(&path, Kind::Outbox, 10, false), Ok(3));
    assert_eq!(prune_db(&path, Kind::Outbox, 10, true), Ok(3));
    let rows: Vec<String> = strings(
        &db,
        "SELECT id||':'||coalesce(draft_body,'-')||safe_summary||judge_reason_ja||
                coalesce(rejection_reason,'-') FROM outbox ORDER BY id",
    );
    assert_eq!(
        rows,
        ["1:--", "2:--", "3:--", "4:--", "5:d-", "6:dsjr", "7:dsjr"]
    );
}

#[test]
fn prune_db_dry_run_never_creates_or_writes() {
    let (_dir, root) = private_root();
    let missing = root.join("missing");
    for apply in [false, true] {
        assert_eq!(prune_db(&missing, Kind::Sent, 1, apply), Err(StorageError));
        assert!(!missing.exists());
    }
    let path = root.join("db");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE sent(id,envelope,sent_at); INSERT INTO sent VALUES(1,'x',0);")
        .unwrap();
    let before = fs::read(&path).unwrap();
    chmod(&path, 0o400);
    assert_eq!(prune_db(&path, Kind::Sent, 1, false), Ok(1));
    assert_eq!(prune_db(&path, Kind::Sent, 1, true), Err(StorageError));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn private_file_requires_an_owned_single_link_regular_file_inside_the_mount() {
    let (_dir, root) = private_root();
    let mount = root.join("mount");
    fs::create_dir(&mount).unwrap();
    let file = mount.join("db");
    write_private(&file, b"x");
    assert_eq!(private_file(&mount, Path::new("db")), Ok(file.clone()));
    assert_eq!(private_file(&mount, &file), Ok(file.clone()));
    fs::create_dir(mount.join("state")).unwrap();
    write_private(&mount.join("state/db"), b"x");
    assert_eq!(
        private_file(&mount, Path::new("state/db")),
        Ok(mount.join("state/db"))
    );

    let outside = root.join("outside");
    write_private(&outside, b"x");
    std::os::unix::fs::symlink(&file, mount.join("link")).unwrap();
    fs::hard_link(&file, mount.join("hard")).unwrap();
    for bad in [
        outside.as_path(),
        Path::new("../outside"),
        Path::new("state/../db"),
        Path::new("link"),
        Path::new("hard"),
        Path::new("db"),
        Path::new("state"),
        Path::new("missing"),
        Path::new(""),
    ] {
        assert_eq!(private_file(&mount, bad), Err(StorageError), "{bad:?}");
    }
    fs::remove_file(mount.join("hard")).unwrap();
    assert!(private_file(&mount, Path::new("db")).is_ok());
    for mode in [0o640, 0o604, 0o610, 0o601] {
        chmod(&file, mode);
        assert_eq!(
            private_file(&mount, Path::new("db")),
            Err(StorageError),
            "{mode:o}"
        );
    }
    chmod(&file, 0o400);
    assert!(private_file(&mount, Path::new("db")).is_ok());
}

#[test]
fn prune_checks_the_file_and_expires_by_the_window() {
    let (_dir, root) = private_root();
    let path = root.join("state.sqlite3");
    let now = 1_800_000_000;
    let cutoff = now - WINDOW;
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE sent(id,envelope,sent_at)")
        .unwrap();
    db.execute(
        "INSERT INTO sent VALUES(1,'x',?1),(2,'x',?2)",
        [(cutoff - 1) * 1000, cutoff * 1000],
    )
    .unwrap();
    chmod(&path, 0o644);
    assert_eq!(
        prune(&root, Kind::Sent, Path::new("state.sqlite3"), true, now),
        Err(StorageError)
    );
    chmod(&path, 0o600);
    assert_eq!(
        prune(&root, Kind::Sent, Path::new("state.sqlite3"), false, now),
        Ok(1)
    );
    assert_eq!(prune(&root, Kind::Sent, &path, true, now), Ok(1));
    let audit = root.join("audit.jsonl");
    write_private(
        &audit,
        b"{\"timestamp\":\"2026-07-19T07:59:59Z\"}\n{\"timestamp\":\"2026-07-19T08:00:00Z\"}\n",
    );
    assert_eq!(cutoff, 1_784_448_000); // 2026-07-19T08:00:00Z
    assert_eq!(
        prune(&root, Kind::Audit, Path::new("audit.jsonl"), true, now),
        Ok(1)
    );
    assert_eq!(
        fs::read(&audit).unwrap(),
        b"{\"timestamp\":\"2026-07-19T08:00:00Z\"}\n"
    );
}

#[test]
fn kinds_parse_from_their_names_only() {
    let kinds: Vec<Kind> = Kind::NAMES.iter().map(|n| n.parse().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            Kind::Groups,
            Kind::Sent,
            Kind::Received,
            Kind::Collector,
            Kind::Outbox,
            Kind::Audit
        ]
    );
    for bad in ["", "Groups", "group", "all", "audit "] {
        assert_eq!(bad.parse::<Kind>(), Err(StorageError), "{bad}");
    }
}

#[test]
fn capacity_reports_statvfs_and_flags_low_space() {
    let (_dir, root) = private_root();
    let found = capacity(&root).unwrap();
    assert!(found.total_bytes > 0 && found.free_bytes <= found.total_bytes);
    assert_eq!(capacity(&root.join("missing")), Err(StorageError));

    const GIB: u64 = 1 << 30;
    let low = |free_bytes, total_bytes| {
        Capacity {
            free_bytes,
            total_bytes,
        }
        .is_low()
    };
    assert!(!low(20 * GIB, 100 * GIB));
    assert!(low(20 * GIB - 1, 100 * GIB));
    assert!(!low(GIB, 2 * GIB));
    assert!(low(GIB - 1, 2 * GIB));
    assert!(low(0, 0));
}

#[test]
fn now_is_the_current_unix_second() {
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let now = waa_storage::now();
    assert!(now >= before && now <= before + 5);
}

#[test]
fn window_is_180_days() {
    assert_eq!(WINDOW, 15_552_000);
}
