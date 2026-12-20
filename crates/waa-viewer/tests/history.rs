//! History reads: ports of the Python `test_group_scope_and_readonly` and
//! `test_direct_requires_exact_admission_and_signature`, plus the bilingual room contract.

mod common;

use std::fs;
use std::path::Path;

use rusqlite::Connection;
use serde_json::{Value, json};

use common::{capture, config, direct_fixture, group_db, identity, private_root};
use rusqlite::types::Value as SqlValue;
use waa_viewer::history::{Incoming, Time, digest, incoming, open_readonly, read_history};

#[test]
fn group_scope_and_readonly() {
    let (_dir, root) = private_root();
    let db = root.join("groups");
    group_db(
        &db,
        &[
            (
                "a",
                "same",
                "one",
                "X",
                "<script>",
                "2026-01-01T00:00:00Z",
                "message",
                1,
            ),
            (
                "a",
                "same",
                "two",
                "X",
                "text",
                "2026-01-01T00:00:00Z",
                "message",
                2,
            ),
            (
                "a",
                "same",
                "one",
                "X",
                "hidden",
                "2026-01-01T00:00:00Z",
                "manifest",
                3,
            ),
            (
                "b",
                "same",
                "one",
                "X",
                "text",
                "2026-01-02T00:00:00Z",
                "message",
                3,
            ),
        ],
    );
    let conn = open_readonly(&db).unwrap();
    assert!(conn.execute("DELETE FROM group_messages", []).is_err());
    drop(conn);

    let rooms = read_history(&config(json!({"groups": db, "group_key": "one"}))).unwrap();
    assert_eq!(rooms.len(), 2);
    let [a, b] = &rooms[1].messages[..] else {
        panic!("expected two messages in room a");
    };
    assert_ne!(a.author, b.author);
    assert!(a.mine);
    assert!(!b.mine);
    assert_eq!(&*a.body, "<script>");
    assert!(
        read_history(&config(json!({"groups": root.join("unused")})))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn group_rooms_follow_the_bilingual_contract() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(
        &db,
        &[
            (
                "project",
                "main",
                "k1",
                "アリス",
                "こんにちは",
                "2026-01-01T00:00:01Z",
                "message",
                1,
            ),
            (
                "project",
                "main",
                "k2",
                "",
                "no label",
                "2026-01-01T09:00:02.5+09:00",
                "message",
                2,
            ),
            (
                "project",
                "main",
                "k1",
                "アリス",
                "bad time",
                "yesterday",
                "message",
                3,
            ),
            (
                "project",
                "main",
                "k1",
                "アリス",
                "naive time",
                "2026-01-01T00:00:03",
                "message",
                4,
            ),
            (
                "other",
                "t",
                "k2",
                "B",
                "later",
                "2026-01-02T00:00:00Z",
                "message",
                1,
            ),
        ],
    );
    let conn = Connection::open(&db).unwrap();
    conn.execute(
        "INSERT INTO group_messages VALUES('project','main','k3',NULL,'null label',
         '2026-01-01T00:00:04Z','message',5)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_messages VALUES('project','main','k3','L',42,'2026-01-01T00:00:05Z',
         'message',6)",
        [],
    )
    .unwrap();
    drop(conn);

    let rooms = read_history(&config(json!({
        "groups": db, "group_key": "k1", "names": {"project": "制作チーム"}
    })))
    .unwrap();
    let message = |time: i64, key: &str, label: Value, mine: bool, body: &str| json!({"time": time, "author": digest(&[key]), "label": label, "mine": mine, "body": body});
    assert_eq!(
        serde_json::to_value(&rooms).unwrap(),
        json!([
            {"id": digest(&["other", "t"]), "name": "other", "kind": "group", "thread": "t",
             "messages": [message(1_767_312_000_000, "k2", json!("B"), false, "later")]},
            {"id": digest(&["project", "main"]), "name": "制作チーム", "kind": "group",
             "thread": "main", "messages": [
                message(1_767_225_601_000, "k1", json!("アリス"), true, "こんにちは"),
                message(1_767_225_602_500, "k2", Value::Null, false, "no label"),
                message(1_767_225_604_000, "k3", Value::Null, false, "null label"),
            ]},
        ])
    );
}

#[test]
fn direct_requires_exact_admission_and_signature() {
    let mut fixture = direct_fixture();
    let rooms = read_history(&config(json!({"direct": [fixture.scope]}))).unwrap();
    let mine: Vec<bool> = rooms[0].messages.iter().map(|m| m.mine).collect();
    assert_eq!(mine, [false, true]);

    let (peer, own) = (identity(1).public, identity(2).public);
    assert_eq!(
        serde_json::to_value(&rooms).unwrap(),
        json!([{
            "id": digest(&["net", "a", "b", &peer]), "name": "peer", "kind": "direct",
            "scope": "archived", "messages": [
                {"time": 1, "author": digest(&[&peer]), "label": "peer", "mine": false, "body": "test"},
                {"time": 2, "author": digest(&[&own]), "label": null, "mine": true, "body": "test"},
            ]
        }])
    );

    fixture.scope["network"] = json!("other");
    assert!(
        read_history(&config(json!({"direct": [fixture.scope]})))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn direct_scope_kind_and_self_name() {
    let mut fixture = direct_fixture();
    fixture.scope["self_name"] = json!("わたし");
    let rooms = read_history(&config(json!({"direct": [fixture.scope.clone()]}))).unwrap();
    assert_eq!(rooms[0].messages[1].label.as_deref(), Some("わたし"));

    fixture.scope.as_object_mut().unwrap().remove("sent");
    let rooms = read_history(&config(json!({"direct": [fixture.scope]}))).unwrap();
    let room = serde_json::to_value(&rooms[0]).unwrap();
    assert_eq!(room["scope"], "received");
    assert!(room.get("thread").is_none());
    assert_eq!(rooms[0].messages.len(), 1);
}

#[test]
fn direct_sent_at_passes_through_as_a_number() {
    let fixture = direct_fixture();
    let inbox = Connection::open(fixture.root.join("inbox")).unwrap();
    inbox
        .execute("UPDATE messages SET sent_at=1.5 WHERE id='valid'", [])
        .unwrap();
    let rooms = read_history(&config(json!({"direct": [fixture.scope.clone()]}))).unwrap();
    assert_eq!(
        serde_json::to_value(&rooms[0].messages[0]).unwrap()["time"],
        json!(1.5)
    );

    inbox
        .execute("UPDATE messages SET sent_at=NULL WHERE id='valid'", [])
        .unwrap();
    let rooms = read_history(&config(json!({"direct": [fixture.scope]}))).unwrap();
    let mine: Vec<bool> = rooms[0].messages.iter().map(|m| m.mine).collect();
    assert_eq!(mine, [true], "a row without a numeric time is skipped");
}

#[test]
fn rooms_sort_newest_first_and_ties_keep_config_order() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(
        &db,
        &[
            (
                "g1",
                "t",
                "k",
                "L",
                "first",
                "2026-01-01T00:00:00Z",
                "message",
                1,
            ),
            (
                "g2",
                "t",
                "k",
                "L",
                "second",
                "2026-01-01T00:00:00Z",
                "message",
                1,
            ),
            (
                "g3",
                "t",
                "k",
                "L",
                "newest",
                "2026-01-01T00:00:01Z",
                "message",
                1,
            ),
            (
                "g1",
                "t",
                "k",
                "L",
                "same time, later turn",
                "2026-01-01T00:00:00Z",
                "message",
                2,
            ),
        ],
    );
    let rooms = read_history(&config(json!({"groups": db}))).unwrap();
    let names: Vec<&str> = rooms.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["g3", "g1", "g2"]);
    let bodies: Vec<&str> = rooms[1].messages.iter().map(|m| &*m.body).collect();
    assert_eq!(bodies, ["first", "same time, later turn"]);
}

#[test]
fn databases_must_be_canonical_and_direct_stores_must_exist() {
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(
        &db,
        &[(
            "g",
            "t",
            "k",
            "L",
            "body",
            "2026-01-01T00:00:00Z",
            "message",
            1,
        )],
    );
    assert!(open_readonly(Path::new("groups.sqlite3")).is_err());
    std::os::unix::fs::symlink(&db, root.join("link.sqlite3")).unwrap();
    assert!(open_readonly(&root.join("link.sqlite3")).is_err());
    assert!(read_history(&config(json!({"groups": root.join("link.sqlite3")}))).is_err());

    let fixture = direct_fixture();
    fs::remove_file(fixture.root.join("inbox")).unwrap();
    assert!(read_history(&config(json!({"direct": [fixture.scope]}))).is_err());
}

#[test]
fn a_symlinked_groups_path_fails_even_before_its_target_exists() {
    let (_dir, root) = private_root();
    let link = root.join("groups.sqlite3");
    let target = root.join("real.sqlite3");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let linked = config(json!({"groups": link}));
    assert!(
        read_history(&linked).is_err(),
        "a dangling link is not 'not created yet'"
    );
    group_db(
        &target,
        &[(
            "g",
            "t",
            "k",
            "L",
            "body",
            "2026-01-01T00:00:00Z",
            "message",
            1,
        )],
    );
    assert!(read_history(&linked).is_err());
    // A groups store that does not exist yet is simply empty.
    let later = config(json!({"groups": root.join("later.sqlite3")}));
    assert!(read_history(&later).unwrap().is_empty());
}

#[test]
fn pruned_group_bodies_are_hidden() {
    let (_dir, root) = private_root();
    let db = root.join("groups");
    group_db(
        &db,
        &[
            (
                "a",
                "kept",
                "one",
                "X",
                "",
                "2026-01-01T00:00:00Z",
                "message",
                1,
            ),
            (
                "a",
                "kept",
                "one",
                "X",
                "stay",
                "2026-01-01T00:00:01Z",
                "message",
                2,
            ),
            (
                "a",
                "pruned",
                "one",
                "X",
                "",
                "2026-01-01T00:00:02Z",
                "message",
                3,
            ),
        ],
    );
    let rooms = read_history(&config(json!({"groups": db}))).unwrap();
    assert_eq!(rooms.len(), 1, "a thread with only pruned rows has no room");
    let bodies: Vec<&str> = rooms[0].messages.iter().map(|m| &*m.body).collect();
    assert_eq!(bodies, ["stay"]);
}

fn mine_flags(scope: &Value) -> Vec<bool> {
    let rooms = read_history(&config(json!({"direct": [scope]}))).unwrap();
    rooms
        .first()
        .map(|room| room.messages.iter().map(|m| m.mine).collect())
        .unwrap_or_default()
}

/// Port of the received-archive assertions of the former Python viewer tests (main #21).
#[test]
fn received_archive_only_replaces_missing_live_rows() {
    let fixture = direct_fixture();
    let mut scope = fixture.scope.clone();
    scope["received"] = json!(capture(&fixture, &["valid"]));
    capture(&fixture, &["valid"]);
    let archive = Connection::open(fixture.root.join("received")).unwrap();
    let ids: Vec<String> = archive
        .prepare("SELECT id FROM received")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(ids, ["valid"], "capturing twice keeps one row");
    assert_eq!(mine_flags(&scope), [false, true]);

    let inbox = Connection::open(fixture.root.join("inbox")).unwrap();
    inbox
        .execute("UPDATE messages SET held=1 WHERE id='valid'", [])
        .unwrap();
    assert_eq!(
        mine_flags(&scope),
        [true],
        "a held live row masks the saved copy"
    );
    inbox
        .execute("DELETE FROM messages WHERE id='valid'", [])
        .unwrap();
    assert_eq!(
        mine_flags(&scope),
        [false, true],
        "the saved copy replaces a deleted row"
    );
    Connection::open(fixture.root.join("ledger"))
        .unwrap()
        .execute("DELETE FROM admissions WHERE message_id='valid'", [])
        .unwrap();
    assert_eq!(mine_flags(&scope), [true], "the ledger stays authoritative");
    scope["network"] = json!("other");
    assert!(
        read_history(&config(json!({"direct": [scope]})))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn received_copies_are_verified_and_masked_like_live_rows() {
    let fixture = direct_fixture();
    let mut scope = fixture.scope.clone();
    scope["received"] = json!(capture(
        &fixture,
        &["valid", "bad", "digest", "unknown", "held"]
    ));
    let archive = Connection::open(fixture.root.join("received")).unwrap();
    archive
        .execute("UPDATE received SET sent_at=7 WHERE id='valid'", [])
        .unwrap();
    let inbox = Connection::open(fixture.root.join("inbox")).unwrap();
    inbox
        .execute(
            "DELETE FROM messages WHERE id IN ('valid','bad','digest','unknown')",
            [],
        )
        .unwrap();
    let rooms = read_history(&config(json!({"direct": [scope.clone()]}))).unwrap();
    let times: Vec<_> = rooms[0]
        .messages
        .iter()
        .map(|m| (m.mine, serde_json::to_value(m.time).unwrap()))
        .collect();
    // Only the admitted, correctly signed copy shows, with the archived time; forged,
    // digest-mismatched and unadmitted copies stay hidden, and the held live row masks its copy.
    assert_eq!(times, [(true, json!(2)), (false, json!(7))]);

    // A reassigned live row (other sender) still masks the saved copy.
    capture(&fixture, &["held"]);
    inbox
        .execute("UPDATE messages SET held=0, sender='c' WHERE id='held'", [])
        .unwrap();
    assert_eq!(mine_flags(&scope), [true, false]);

    // Oversized saved envelopes are never loaded.
    archive
        .execute(
            "UPDATE received SET envelope=envelope||?1 WHERE id='valid'",
            [" ".repeat(65_536)],
        )
        .unwrap();
    assert_eq!(mine_flags(&scope), [true]);

    scope["received"] = json!(fixture.root.join("missing"));
    assert!(read_history(&config(json!({"direct": [scope.clone()]}))).is_err());
    scope["received"] = json!("");
    assert_eq!(mine_flags(&scope), [true]);
}

#[test]
fn a_received_file_without_its_table_matters_only_when_a_copy_is_needed() {
    let fixture = direct_fixture();
    let mut scope = fixture.scope.clone();
    // `waa storage capture` leaves a 0-byte file when its first, schema-creating transaction
    // fails.
    let received = fixture.root.join("received");
    fs::write(&received, b"").unwrap();
    scope["received"] = json!(received);
    assert_eq!(
        mine_flags(&scope),
        [false, true],
        "every admitted message still has its live row"
    );
    Connection::open(fixture.root.join("inbox"))
        .unwrap()
        .execute("DELETE FROM messages WHERE id='valid'", [])
        .unwrap();
    assert!(
        read_history(&config(json!({"direct": [scope]}))).is_err(),
        "a needed copy from a store without the received table is an error, as in Python"
    );
}

/// The verified incoming messages of one scope, as `waa storage capture` copies them.
#[test]
fn incoming_lists_only_admitted_verified_messages_of_one_scope() {
    let fixture = direct_fixture();
    let scope = config(json!({"direct": [fixture.scope.clone()]}))
        .direct
        .remove(0);
    let inbox = Connection::open(fixture.root.join("inbox")).unwrap();
    let wire: String = inbox
        .query_row("SELECT body FROM messages WHERE id='valid'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let expected = Incoming {
        id: SqlValue::Text("valid".into()),
        wire,
        sent_at: Time::Millis(1),
        body: "test".into(),
    };
    assert_eq!(
        incoming(&scope, None).unwrap(),
        std::slice::from_ref(&expected)
    );

    // Only a missing live row reads the saved copy; a held row still masks it.
    let received = capture(&fixture, &["valid"]);
    let archive = open_readonly(&received).unwrap();
    inbox
        .execute("UPDATE messages SET held=1 WHERE id='valid'", [])
        .unwrap();
    assert!(incoming(&scope, Some(&archive)).unwrap().is_empty());
    inbox
        .execute("DELETE FROM messages WHERE id='valid'", [])
        .unwrap();
    assert!(incoming(&scope, None).unwrap().is_empty());
    assert_eq!(incoming(&scope, Some(&archive)).unwrap(), [expected]);

    fs::remove_file(fixture.root.join("ledger")).unwrap();
    assert!(incoming(&scope, None).is_err());
}

#[test]
fn archived_inbox_and_keys_survive_transport_setup_and_remain_readable() {
    let fixture = direct_fixture();
    let db = fixture.root.join("network.db");
    fs::rename(fixture.root.join("inbox"), &db).unwrap();
    let key = fixture.root.join("key");
    fs::write(&key, [42_u8; 32]).unwrap();
    let before = fs::read(&db).unwrap();
    let mut scope = fixture.scope.clone();
    scope["inbox"] = json!(db);
    assert_eq!(mine_flags(&scope), [false, true]);
    for command in ["init", "who", "daemon"] {
        assert!(
            waa_core::runtime::prepare_network(
                &fixture.root,
                "http://127.0.0.1:3340",
                &[command.into(), "team".into()]
            )
            .is_err()
        );
    }
    assert_eq!(mine_flags(&scope), [false, true]);
    assert!(fs::read(&db).unwrap() == before);
    assert!(fs::read(&key).unwrap() == [42_u8; 32]);
}
