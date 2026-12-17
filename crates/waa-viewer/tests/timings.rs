//! Measures history refreshes on a synthetic 10k-message history (8k group rows and 2k signed
//! direct messages). Ignored by default; run in release mode:
//!
//!     cargo test --release -p waa-viewer --test timings -- --ignored --nocapture
//!
//! Set `WAA_VIEWER_TIMINGS_DIR` to an empty private (0700) directory to keep the databases and
//! a `config.json` there for an end-to-end run with `waa viewer serve`.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};
use serde_json::json;

use common::{config, identity, private_root, signed};
use waa_viewer::cache::HistoryCache;
use waa_viewer::history::read_history;

const GROUP_MESSAGES: usize = 8_000;
const DIRECT_MESSAGES: usize = 2_000;

fn build(root: &std::path::Path) -> serde_json::Value {
    let groups = Connection::open(root.join("groups.sqlite3")).unwrap();
    groups
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE group_messages(group_id TEXT,thread_id TEXT,sender_pubkey TEXT,
                sender_label TEXT,body TEXT,recorded_at TEXT,kind TEXT,turn_seq INTEGER);
             BEGIN;",
        )
        .unwrap();
    for i in 0..GROUP_MESSAGES {
        let when = format!(
            "2026-03-{:02}T{:02}:{:02}:{:02}Z",
            1 + i / 1440 % 28,
            i / 60 % 24,
            i % 60,
            i % 60
        );
        groups
            .execute(
                "INSERT INTO group_messages VALUES(?1,?2,?3,?4,?5,?6,'message',?7)",
                params![
                    format!("group-{}", i % 8),
                    format!("thread-{}", i % 3),
                    format!("{:064x}", i % 5),
                    format!("参加者 {}", i % 5),
                    format!("メッセージ {i}: {}", "本文".repeat(20)),
                    when,
                    i as i64
                ],
            )
            .unwrap();
    }
    groups.execute_batch("COMMIT;").unwrap();

    let peer = identity(1);
    let inbox = Connection::open(root.join("inbox.sqlite3")).unwrap();
    let ledger = Connection::open(root.join("ledger.sqlite3")).unwrap();
    inbox
        .execute_batch(
            "CREATE TABLE messages(id TEXT PRIMARY KEY,sender,recipient,body,sent_at,held,approval);
             BEGIN;",
        )
        .unwrap();
    ledger
        .execute_batch(
            "CREATE TABLE admissions(network_id,sender_key,recipient,message_id,nonce,digest);
             BEGIN;",
        )
        .unwrap();
    for i in 0..DIRECT_MESSAGES {
        let (wire, checksum) = signed(
            &peer,
            &peer.public,
            "b",
            "a",
            &format!("direct {i} {}", "本文".repeat(20)),
        );
        let id = format!("m-{i}");
        inbox
            .execute(
                "INSERT INTO messages VALUES(?1,'b','a',?2,?3,0,NULL)",
                params![id, wire, 1_772_323_200_000i64 + i as i64],
            )
            .unwrap();
        ledger
            .execute(
                "INSERT INTO admissions VALUES('net',?1,'a',?2,'n',?3)",
                params![peer.public, id, checksum],
            )
            .unwrap();
    }
    inbox.execute_batch("COMMIT;").unwrap();
    ledger.execute_batch("COMMIT;").unwrap();
    json!({
        "port": 0,
        "groups": root.join("groups.sqlite3"),
        "direct": [{"name": "peer", "network": "net", "local": "a", "peer": "b",
                    "peer_key": peer.public, "ledger": root.join("ledger.sqlite3"),
                    "inbox": root.join("inbox.sqlite3")}],
    })
}

fn time<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let value = f();
    (value, start.elapsed())
}

#[test]
#[ignore = "timing run; use --release -- --ignored --nocapture"]
fn history_refresh_timings_on_10k_messages() {
    let (_dir, temp) = private_root();
    // Canonical, so the saved config holds the absolute paths `waa viewer serve` requires.
    let root = std::env::var_os("WAA_VIEWER_TIMINGS_DIR")
        .map_or(temp, |dir| fs::canonicalize(dir).unwrap());
    let value = build(&root);
    let path = root.join("config.json");
    fs::write(&path, value.to_string()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let config = Arc::new(config(value));

    let (rooms, uncached) = time(|| read_history(&config).unwrap());
    let messages: usize = rooms.iter().map(|room| room.messages.len()).sum();
    assert_eq!(messages, GROUP_MESSAGES + DIRECT_MESSAGES);

    let cache = HistoryCache::with_racy_window(config.clone(), Duration::ZERO);
    let (first, cold) = time(|| cache.snapshot_blocking().unwrap());
    let polls = 1_000;
    let (_, cached) = time(|| {
        for _ in 0..polls {
            cache.snapshot_blocking().unwrap();
        }
    });
    let groups = Connection::open(root.join("groups.sqlite3")).unwrap();
    groups
        .execute(
            "INSERT INTO group_messages VALUES('group-0','thread-0','00','x','new',
             '2026-04-01T00:00:00Z','message',0)",
            [],
        )
        .unwrap();
    let before = cache.stats().verifications;
    let (_, changed) = time(|| cache.snapshot_blocking().unwrap());
    let reverified = cache.stats().verifications - before;

    println!(
        "{messages} messages, {} KiB JSON\n\
         read_history (no cache, verifies {DIRECT_MESSAGES} signatures): {uncached:?}\n\
         first snapshot (cold):                    {cold:?}\n\
         unchanged poll (fingerprint only):        {:?} per poll\n\
         after one group insert (memo warm):       {changed:?}, {reverified} signatures re-verified",
        first.body.len() / 1024,
        cached / polls,
    );
    assert_eq!(reverified, 0);
    assert!(cached / polls < cold / 10);
}
