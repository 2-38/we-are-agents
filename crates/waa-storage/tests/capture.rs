//! Receipt capture: port of the capture assertions in `integrations/viewer/test_viewer.py`,
//! plus the path, scope and time-window checks of `integrations/storage/capture.py`.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde_json::{Value, json};

use common::{Direct, admit, chmod, direct_fixture, write_private};
use waa_storage::{StorageError, WINDOW, capture, capture_config};
use waa_viewer::config::{Config, DirectScope};
use waa_viewer::history::read_history;

fn config(scope: &Value) -> Config {
    Config::from_json(&json!({"direct": [scope]}).to_string()).unwrap()
}

fn scope_of(value: &Value) -> DirectScope {
    config(value).direct.remove(0)
}

/// A scope without the viewer config's path validation, for paths it would refuse.
fn raw_scope(value: &Value) -> DirectScope {
    serde_json::from_value(value.clone()).unwrap()
}

/// `mine` flags of the scope's room as the viewer shows it (empty when there is no room).
fn mine(scope: &Value) -> Vec<bool> {
    read_history(&config(scope))
        .unwrap()
        .first()
        .map(|room| room.messages.iter().map(|m| m.mine).collect())
        .unwrap_or_default()
}

fn ids(fixture: &Direct) -> Vec<String> {
    fixture
        .db("received")
        .prepare("SELECT id FROM received ORDER BY id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn with_received(fixture: &Direct) -> Value {
    let mut scope = fixture.scope.clone();
    scope["received"] = json!(fixture.path("received"));
    scope
}

#[test]
fn capture_keeps_one_verified_copy_that_shows_only_without_a_live_row() {
    let fixture = direct_fixture();
    assert_eq!(mine(&fixture.scope), [false, true]);
    let mut scope = with_received(&fixture);
    capture(&fixture.root, &scope_of(&scope), 1).unwrap();
    capture(&fixture.root, &scope_of(&scope), 1).unwrap();
    assert_eq!(ids(&fixture), ["valid"], "capturing twice keeps one row");
    let received = fs::metadata(fixture.path("received")).unwrap();
    assert_eq!(received.permissions().mode() & 0o777, 0o600);

    let inbox = fixture.db("inbox");
    inbox
        .execute("UPDATE messages SET held=1 WHERE id='valid'", [])
        .unwrap();
    assert_eq!(mine(&scope), [true], "a held live row masks the saved copy");
    inbox
        .execute("DELETE FROM messages WHERE id='valid'", [])
        .unwrap();
    assert_eq!(
        mine(&scope),
        [false, true],
        "the saved copy replaces a deleted row"
    );
    fixture
        .db("ledger")
        .execute("DELETE FROM admissions WHERE message_id='valid'", [])
        .unwrap();
    assert_eq!(mine(&scope), [true], "the ledger stays authoritative");

    scope["network"] = json!("other");
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
    assert!(read_history(&config(&scope)).unwrap().is_empty());
}

#[test]
fn capture_records_the_scope_identity_and_refuses_any_other_store() {
    let fixture = direct_fixture();
    let scope = with_received(&fixture);
    capture(&fixture.root, &scope_of(&scope), 1).unwrap();
    let identity: Vec<String> = fixture
        .db("received")
        .query_row("SELECT * FROM scope", [], |row| {
            (0..6).map(|i| row.get(i)).collect()
        })
        .unwrap();
    let text = |key: &str| scope[key].as_str().unwrap().to_owned();
    assert_eq!(
        identity,
        ["network", "local", "peer", "peer_key", "ledger", "inbox"].map(text)
    );

    for field in ["local", "peer"] {
        let mut other = scope.clone();
        other[field] = json!("z");
        assert_eq!(
            capture(&fixture.root, &scope_of(&other), 1),
            Err(StorageError),
            "{field}"
        );
    }
    // A second identity row, a store without a scope table, or not a database at all.
    let db = fixture.db("received");
    db.execute("INSERT INTO scope SELECT * FROM scope", [])
        .unwrap();
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
    db.execute_batch("DROP TABLE scope").unwrap();
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
    drop(db);
    write_private(
        &fixture.path("received"),
        b"not a database, just bytes padding it out",
    );
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
}

#[test]
fn capture_requires_private_stores_inside_the_mount() {
    let fixture = direct_fixture();
    let scope = with_received(&fixture);
    let received = fixture.path("received");

    chmod(&fixture.path("inbox"), 0o644);
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
    assert!(
        !received.exists(),
        "nothing is created before the stores pass"
    );
    chmod(&fixture.path("inbox"), 0o600);

    // The ledger and inbox must lie inside the mount.
    let mount = fixture.path("mount");
    fs::create_dir(&mount).unwrap();
    let mut inside = scope.clone();
    inside["received"] = json!(mount.join("received"));
    assert_eq!(capture(&mount, &scope_of(&inside), 1), Err(StorageError));
    assert!(!mount.join("received").exists());

    // `received` must be canonical, inside the mount, and a private regular file.
    let real = fixture.path("real");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, fixture.path("linked")).unwrap();
    std::os::unix::fs::symlink(fixture.path("target"), fixture.path("dangling")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside = outside.path().canonicalize().unwrap().join("received");
    for path in [
        fixture.path("linked/received"),
        fixture.path("real/../received"),
        fixture.path("dangling"),
        outside.clone(),
    ] {
        let mut bad = scope.clone();
        bad["received"] = json!(path);
        assert_eq!(
            capture(&fixture.root, &raw_scope(&bad), 1),
            Err(StorageError),
            "{path:?}"
        );
    }
    assert!(!real.join("received").exists());
    assert!(!fixture.path("target").exists());
    assert!(!outside.exists());
    // A relative path is never inside the mount (the viewer config refuses it too).
    let mut relative = raw_scope(&scope);
    relative.received = Some("received".into());
    assert_eq!(capture(&fixture.root, &relative, 1), Err(StorageError));

    write_private(&received, b"");
    chmod(&received, 0o640);
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
    chmod(&received, 0o600);
    fs::hard_link(&received, fixture.path("second")).unwrap();
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
    fs::remove_file(fixture.path("second")).unwrap();
    capture(&fixture.root, &scope_of(&scope), 1).unwrap();
    assert_eq!(
        ids(&fixture),
        ["valid"],
        "an empty private file is initialized"
    );
}

#[test]
fn a_failed_first_capture_leaves_an_empty_file_and_no_schema() {
    let fixture = direct_fixture();
    let scope = with_received(&fixture);
    fixture
        .db("inbox")
        .execute_batch("DROP TABLE messages")
        .unwrap();
    assert_eq!(
        capture(&fixture.root, &scope_of(&scope), 1),
        Err(StorageError)
    );
    assert_eq!(fs::metadata(fixture.path("received")).unwrap().len(), 0);
}

#[test]
fn capture_keeps_only_messages_inside_the_window() {
    let fixture = direct_fixture();
    let now = 1_800_000_000;
    let (lower, upper) = ((now - WINDOW) * 1000, (now + 300) * 1000);
    admit(&fixture, "early", "early", json!(lower - 1));
    admit(&fixture, "first", "first", json!(lower));
    admit(&fixture, "real", "real", json!(lower as f64 + 0.5));
    admit(&fixture, "last", "last", json!(upper));
    admit(&fixture, "late", "late", json!(upper + 1));
    // Python's capture failed outright on a row without a numeric time; it is skipped here,
    // as the viewer skips it.
    admit(&fixture, "untimed", "untimed", Value::Null);
    let scope = with_received(&fixture);
    capture(&fixture.root, &scope_of(&scope), now).unwrap();
    assert_eq!(ids(&fixture), ["first", "last", "real"]);
    let stored: Vec<(String, String)> = fixture
        .db("received")
        .prepare("SELECT id, typeof(sent_at) FROM received ORDER BY id")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let expected = [("first", "integer"), ("last", "integer"), ("real", "real")]
        .map(|(id, kind)| (id.to_owned(), kind.to_owned()));
    assert_eq!(stored, expected);
    // The archived envelope is the signed wire, byte for byte.
    let (saved, live): (String, String) = (
        fixture
            .db("received")
            .query_row("SELECT envelope FROM received WHERE id='first'", [], |r| {
                r.get(0)
            })
            .unwrap(),
        fixture
            .db("inbox")
            .query_row("SELECT body FROM messages WHERE id='first'", [], |r| {
                r.get(0)
            })
            .unwrap(),
    );
    assert_eq!(saved, live);
}

#[test]
fn capture_config_captures_every_scope_that_sets_received() {
    let fixture = direct_fixture();
    let with = with_received(&fixture);
    let mut without = fixture.scope.clone();
    without["name"] = json!("no copy");
    let config_path = fixture.path("config.json");
    write_private(
        &config_path,
        json!({"port": 0, "direct": [without, with]})
            .to_string()
            .as_bytes(),
    );
    let mut calls = 0;
    capture_config(&fixture.root, Path::new("config.json"), || {
        calls += 1;
        1
    })
    .unwrap();
    assert_eq!(calls, 1, "the time is read for each captured scope");
    assert_eq!(ids(&fixture), ["valid"]);

    // The config must be a private file inside the mount and a valid viewer config.
    chmod(&config_path, 0o644);
    assert_eq!(
        capture_config(&fixture.root, Path::new("config.json"), || 1),
        Err(StorageError)
    );
    for text in ["{", "[]", "{\"direct\": [{\"name\": \"x\"}]}"] {
        write_private(&config_path, text.as_bytes());
        assert_eq!(
            capture_config(&fixture.root, &config_path, || 1),
            Err(StorageError),
            "{text}"
        );
    }
    write_private(&config_path, b"{}");
    assert_eq!(capture_config(&fixture.root, &config_path, || 1), Ok(()));
    let elsewhere = tempfile::tempdir().unwrap();
    let elsewhere = elsewhere.path().canonicalize().unwrap().join("config.json");
    write_private(&elsewhere, b"{}");
    assert_eq!(
        capture_config(&fixture.root, &elsewhere, || 1),
        Err(StorageError)
    );
}

#[test]
fn a_failing_scope_stops_the_run_and_keeps_earlier_scopes() {
    let fixture = direct_fixture();
    let good = with_received(&fixture);
    // The same store under another network is refused; later scopes are not reached.
    let mut clash = good.clone();
    clash["network"] = json!("other");
    let mut later = good.clone();
    later["received"] = json!(fixture.path("received-later"));
    let config_path = fixture.path("config.json");
    write_private(
        &config_path,
        json!({"direct": [good, clash, later]})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(
        capture_config(&fixture.root, &config_path, || 1),
        Err(StorageError)
    );
    assert_eq!(ids(&fixture), ["valid"]);
    assert!(!fixture.path("received-later").exists());
}
