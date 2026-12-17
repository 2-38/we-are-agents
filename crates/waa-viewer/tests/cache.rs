//! The serialized history is cached by a fingerprint of every configured database file and
//! its `-wal` / `-journal` companions; these tests prove each invalidation path.

mod common;

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::Connection;
use serde_json::{Value, json};

use common::{
    GroupRow, admit, age, capture, config, direct_fixture, group_db, identity, private_root, signed,
};
use waa_viewer::cache::{HistoryCache, Snapshot};

const ROW: GroupRow<'static> = (
    "g",
    "t",
    "k",
    "L",
    "first",
    "2026-01-01T00:00:00Z",
    "message",
    1,
);

fn cache(value: Value) -> HistoryCache {
    HistoryCache::with_racy_window(Arc::new(config(value)), Duration::ZERO)
}

fn bodies(snapshot: &Snapshot) -> Vec<String> {
    let payload: Value = serde_json::from_slice(&snapshot.body).unwrap();
    assert_eq!(payload["revision"], snapshot.revision);
    payload["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|room| room["messages"].as_array().unwrap().clone())
        .map(|message| message["body"].as_str().unwrap().to_owned())
        .collect()
}

fn insert(db: &Connection, body: &str) {
    db.execute(
        "INSERT INTO group_messages VALUES('g','t','k','L',?1,'2026-01-01T00:00:01Z','message',2)",
        [body],
    )
    .unwrap();
}

#[test]
fn unchanged_fingerprint_reuses_bytes_and_revision() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(&db, &[ROW]);
    let cache = cache(json!({"groups": db}));
    let first = cache.snapshot_blocking().unwrap();
    let second = cache.snapshot_blocking().unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(cache.stats().rebuilds, 1);
    assert_eq!(bodies(&first), ["first"]);
    assert_eq!(first.revision.len(), 64);
}

#[test]
fn wal_mode_inserts_invalidate() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(&db, &[ROW]);
    let writer = Connection::open(&db).unwrap();
    writer.pragma_update(None, "journal_mode", "WAL").unwrap();
    insert(&writer, "second");
    let wal = root.join("groups.sqlite3-wal");
    assert!(wal.exists(), "the writer keeps the WAL open");
    age(&db);
    age(&wal);

    let cache = cache(json!({"groups": db}));
    let before = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&before), ["first", "second"]);
    insert(&writer, "third");
    let after = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&after), ["first", "second", "third"]);
    assert_ne!(before.revision, after.revision);
    assert_eq!(cache.stats().rebuilds, 2);
}

#[test]
fn rollback_journal_inserts_invalidate() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(&db, &[ROW]);
    let writer = Connection::open(&db).unwrap();
    let mode: String = writer
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    age(&db);

    let cache = cache(json!({"groups": db}));
    let before = cache.snapshot_blocking().unwrap();
    insert(&writer, "second");
    assert!(!root.join("groups.sqlite3-journal").exists());
    let after = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&after), ["first", "second"]);
    assert_ne!(before.revision, after.revision);
    assert!(Arc::ptr_eq(&after, &cache.snapshot_blocking().unwrap()));
}

#[test]
fn replacing_the_file_invalidates() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(&db, &[ROW]);
    let cache = cache(json!({"groups": db}));
    let before = cache.snapshot_blocking().unwrap();

    let next = root.join("next.sqlite3");
    group_db(
        &next,
        &[(
            "g",
            "t",
            "k",
            "L",
            "replaced",
            "2026-01-01T00:00:00Z",
            "message",
            1,
        )],
    );
    fs::rename(&next, &db).unwrap();
    let after = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&after), ["replaced"]);
    assert_ne!(before.revision, after.revision);
}

#[test]
fn a_database_that_appears_after_startup_is_read() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    let cache = cache(json!({"groups": db}));
    let empty = cache.snapshot_blocking().unwrap();
    assert!(bodies(&empty).is_empty());
    assert!(Arc::ptr_eq(&empty, &cache.snapshot_blocking().unwrap()));

    group_db(&db, &[ROW]);
    assert_eq!(bodies(&cache.snapshot_blocking().unwrap()), ["first"]);
}

#[test]
fn a_dangling_groups_link_is_never_cached_as_empty() {
    let (_dir, root) = private_root();
    let link = root.join("groups.sqlite3");
    let target = root.join("real.sqlite3");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let cache = cache(json!({"groups": link}));
    assert!(cache.snapshot_blocking().is_err());
    // Creating the target leaves the link's own metadata unchanged, so an empty snapshot
    // cached above would be served forever.
    group_db(&target, &[ROW]);
    assert!(cache.snapshot_blocking().is_err());
    assert_eq!(cache.stats().rebuilds, 0);
}

#[test]
fn a_parent_swapped_for_a_link_is_refused_even_when_cached() {
    let (_dir, root) = private_root();
    let data = root.join("data");
    fs::create_dir(&data).unwrap();
    let path = data.join("groups.sqlite3");
    group_db(&path, &[ROW]);
    let cache = cache(json!({"groups": path}));
    assert_eq!(bodies(&cache.snapshot_blocking().unwrap()), ["first"]);
    // The database keeps its metadata, but its configured path now runs through a symlink,
    // which a direct read refuses; the cache must not keep serving the old snapshot.
    let moved = root.join("moved");
    fs::rename(&data, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &data).unwrap();
    assert!(cache.snapshot_blocking().is_err());
}

#[test]
fn a_store_that_cannot_be_inspected_is_not_served_from_the_cache() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, root) = private_root();
    let data = root.join("data");
    fs::create_dir(&data).unwrap();
    let cache = cache(json!({"groups": data.join("groups.sqlite3")}));
    // Not created yet: an empty history.
    assert!(bodies(&cache.snapshot_blocking().unwrap()).is_empty());
    // Now the directory cannot be searched: that is a read error, not "still missing".
    fs::set_permissions(&data, fs::Permissions::from_mode(0o000)).unwrap();
    let result = cache.snapshot_blocking();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(result.is_err());
}

#[test]
fn recently_changed_files_are_not_trusted_until_quiet() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(&db, &[ROW]);
    let window = Duration::from_millis(1000);
    let cache = HistoryCache::with_racy_window(Arc::new(config(json!({"groups": db}))), window);
    cache.snapshot_blocking().unwrap();
    cache.snapshot_blocking().unwrap();
    assert_eq!(
        cache.stats().rebuilds,
        2,
        "a change inside the window may share its timestamp"
    );
    std::thread::sleep(window + Duration::from_millis(200));
    cache.snapshot_blocking().unwrap();
    cache.snapshot_blocking().unwrap();
    assert_eq!(cache.stats().rebuilds, 3);
}

#[test]
fn verification_memo_skips_old_messages_but_never_hides_changes() {
    let fixture = direct_fixture();
    let stores = ["inbox", "ledger", "sent"].map(|name| fixture.root.join(name));
    stores.iter().for_each(|path| age(path));
    let cache = cache(json!({"direct": [fixture.scope]}));
    let first = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&first), ["test", "test"]);
    // valid, bad (forged) and digest-mismatch admissions plus one archived send.
    assert_eq!(cache.stats().verifications, 4);

    admit(&fixture, "later", "new message", 3);
    stores.iter().for_each(|path| age(path));
    let second = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&second), ["test", "test", "new message"]);
    assert_eq!(
        cache.stats().verifications,
        5,
        "only the new row is verified"
    );

    // Replace the admitted row with a new forgery: the changed input is re-verified and hidden.
    let (forged, _) = signed(&identity(2), &identity(1).public, "b", "a", "tampered");
    let inbox = Connection::open(fixture.root.join("inbox")).unwrap();
    inbox
        .execute("UPDATE messages SET body=?1 WHERE id='valid'", [&forged])
        .unwrap();
    stores.iter().for_each(|path| age(path));
    let third = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&third), ["test", "new message"]);
    assert_eq!(cache.stats().verifications, 6);

    // A changed admission digest is a different input too.
    Connection::open(fixture.root.join("ledger"))
        .unwrap()
        .execute(
            "UPDATE admissions SET digest='changed' WHERE message_id='later'",
            [],
        )
        .unwrap();
    let fourth = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&fourth), ["test"]);
    assert_eq!(cache.stats().verifications, 7);
}

#[test]
fn received_archive_changes_invalidate() {
    let fixture = direct_fixture();
    let mut scope = fixture.scope.clone();
    let received = capture(&fixture, &["valid"]);
    scope["received"] = json!(received);
    Connection::open(fixture.root.join("inbox"))
        .unwrap()
        .execute("DELETE FROM messages WHERE id='valid'", [])
        .unwrap();
    for name in ["inbox", "ledger", "sent", "received"] {
        age(&fixture.root.join(name));
    }
    let cache = cache(json!({"direct": [scope]}));
    let before = cache.snapshot_blocking().unwrap();
    assert_eq!(bodies(&before), ["test", "test"]);
    assert!(Arc::ptr_eq(&before, &cache.snapshot_blocking().unwrap()));
    Connection::open(&received)
        .unwrap()
        .execute("DELETE FROM received", [])
        .unwrap();
    assert_eq!(bodies(&cache.snapshot_blocking().unwrap()), ["test"]);
}

#[test]
fn read_errors_are_not_cached() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    fs::write(&db, b"not a database").unwrap();
    let cache = cache(json!({"groups": db}));
    assert!(cache.snapshot_blocking().is_err());
    assert!(cache.snapshot_blocking().is_err());
    fs::remove_file(&db).unwrap();
    group_db(&db, &[ROW]);
    assert_eq!(bodies(&cache.snapshot_blocking().unwrap()), ["first"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_polls_share_one_refresh() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(&db, &[ROW]);
    age(&db);
    let cache = Arc::new(cache(json!({"groups": db})));
    let polls: Vec<_> = (0..16)
        .map(|_| {
            let cache = cache.clone();
            tokio::spawn(async move { cache.snapshot().await.unwrap() })
        })
        .collect();
    let mut revisions = Vec::new();
    for poll in polls {
        revisions.push(poll.await.unwrap().revision.clone());
    }
    revisions.dedup();
    assert_eq!(revisions.len(), 1);
    assert_eq!(cache.stats().rebuilds, 1);
}

/// Starts every poll before any of them runs, so all of them arrive before the first refresh.
async fn concurrent_polls(cache: &HistoryCache, count: usize) -> Vec<Result<Arc<Snapshot>, ()>> {
    let arrived: Vec<_> = (0..count).map(|_| cache.snapshot()).collect();
    let running: Vec<_> = arrived.into_iter().map(tokio::spawn).collect();
    let mut results = Vec::new();
    for poll in running {
        results.push(poll.await.unwrap().map_err(|_| ()));
    }
    results
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_polls_share_a_refresh_even_inside_the_racy_window() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(&db, &[ROW]);
    // Just written: with this window every read in the test stays untrusted.
    let window = Duration::from_secs(3600);
    let cache = HistoryCache::with_racy_window(Arc::new(config(json!({"groups": db}))), window);

    let results = concurrent_polls(&cache, 16).await;
    let first = results[0].clone().unwrap();
    assert!(
        results
            .iter()
            .all(|r| Arc::ptr_eq(r.as_ref().unwrap(), &first))
    );
    assert_eq!(
        cache.stats().rebuilds,
        1,
        "polls waiting for the lock reuse the refresh that started after they arrived"
    );
    assert_eq!(bodies(&first), ["first"]);

    // A poll that arrives after that refresh started still re-reads the untrusted files.
    cache.snapshot().await.unwrap();
    assert_eq!(cache.stats().rebuilds, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_polls_share_a_failed_read_but_later_polls_retry() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    fs::write(&db, b"not a database").unwrap();
    let cache = cache(json!({"groups": db}));

    let results = concurrent_polls(&cache, 16).await;
    assert!(results.iter().all(Result::is_err));
    assert_eq!(
        cache.stats().failed_reads,
        1,
        "one read for every waiting poll"
    );

    assert!(cache.snapshot().await.is_err());
    assert_eq!(cache.stats().failed_reads, 2, "failures are never cached");
    fs::remove_file(&db).unwrap();
    group_db(&db, &[ROW]);
    assert_eq!(bodies(&cache.snapshot().await.unwrap()), ["first"]);
}
