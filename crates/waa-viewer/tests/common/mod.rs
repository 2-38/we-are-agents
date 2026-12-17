//! Shared fixtures for the viewer integration tests.
#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use waa_mailbox::sent_history::{ArchiveScope, create};

use waa_viewer::config::Config;

/// A canonical, owner-only temporary directory (macOS temp paths contain symlinks).
pub fn private_root() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    (dir, root)
}

pub fn config(value: Value) -> Config {
    Config::from_json(&value.to_string()).unwrap()
}

pub struct Identity {
    pub signing: SigningKey,
    pub public: String,
}

pub fn identity(seed: u8) -> Identity {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let public = hex::encode(signing.verifying_key().to_bytes());
    Identity { signing, public }
}

/// Signs a direct message like the Rust identity gate; returns `(wire, sha256 hex)`.
pub fn signed(
    signer: &Identity,
    author: &str,
    sender: &str,
    recipient: &str,
    body: &str,
) -> (String, String) {
    let payload = json!({"version": 1, "public_key": author, "sender": sender,
        "recipient": recipient, "network_id": "net", "nonce": "n", "body": body});
    let data = waa_identity::canonical_json_bytes(&payload).unwrap();
    let signature = URL_SAFE_NO_PAD.encode(signer.signing.sign(&data).to_bytes());
    let wire = format!(
        "{}{}",
        waa_identity::PREFIX,
        json!({"payload": payload, "signature": signature})
    );
    (wire, hex::encode(Sha256::digest(&data)))
}

/// `(group_id, thread_id, sender_pubkey, sender_label, body, recorded_at, kind, turn_seq)`
pub type GroupRow<'a> = (
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    i64,
);

pub fn group_db(path: &Path, rows: &[GroupRow<'_>]) {
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS group_messages(group_id,thread_id,sender_pubkey,
            sender_label,body,recorded_at,kind,turn_seq);",
    )
    .unwrap();
    for row in rows {
        db.execute(
            "INSERT INTO group_messages VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            rusqlite::params![row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7],
        )
        .unwrap();
    }
}

pub struct Direct {
    pub _dir: tempfile::TempDir,
    pub root: PathBuf,
    pub scope: Value,
}

/// The Python fixture: valid, unknown, forged, held, rejected and digest-mismatch rows,
/// plus one archived send.
pub fn direct_fixture() -> Direct {
    let (dir, root) = private_root();
    let peer = identity(1);
    let own = identity(2);
    let sent_path = root.join("sent");
    let scope = json!({
        "inbox": root.join("inbox"), "ledger": root.join("ledger"), "local": "a", "peer": "b",
        "network": "net", "peer_key": peer.public, "name": "peer", "local_key": own.public,
        "session": "s", "adapter": "pi", "binding": "/binding", "sent": sent_path,
    });
    create(
        &sent_path,
        &ArchiveScope {
            binding: "/binding",
            session: "s",
            adapter: "pi",
            network: "net",
            public_key: &own.public,
            sender: "a",
            recipient: "b",
        },
    )
    .unwrap();

    let (wire, checksum) = signed(&peer, &peer.public, "b", "a", "test");
    let (forged, _) = signed(&own, &peer.public, "b", "a", "test");
    let (sent, _) = signed(&own, &own.public, "a", "b", "test");
    Connection::open(&sent_path)
        .unwrap()
        .execute("INSERT INTO sent VALUES('s',?1,2)", [&sent])
        .unwrap();
    let inbox = Connection::open(root.join("inbox")).unwrap();
    inbox
        .execute_batch("CREATE TABLE messages(id,sender,recipient,body,sent_at,held,approval)")
        .unwrap();
    for (id, body, held, approval) in [
        ("valid", &wire, 0, None),
        ("unknown", &wire, 0, None),
        ("bad", &forged, 0, None),
        ("held", &wire, 1, None),
        ("reject", &wire, 0, Some("rejected")),
        ("digest", &wire, 0, None),
    ] {
        inbox
            .execute(
                "INSERT INTO messages VALUES(?1,'b','a',?2,1,?3,?4)",
                params![id, body, held, approval],
            )
            .unwrap();
    }
    let ledger = Connection::open(root.join("ledger")).unwrap();
    ledger
        .execute_batch(
            "CREATE TABLE admissions(network_id,sender_key,recipient,message_id,nonce,digest)",
        )
        .unwrap();
    for id in ["valid", "bad", "held", "reject", "digest"] {
        let digest = if id == "digest" {
            "bad"
        } else {
            checksum.as_str()
        };
        ledger
            .execute(
                "INSERT INTO admissions VALUES('net',?1,'a',?2,'n',?3)",
                params![peer.public, id, digest],
            )
            .unwrap();
    }
    Direct {
        _dir: dir,
        root,
        scope,
    }
}

/// Adds one more admitted, correctly signed message from the fixture's peer.
pub fn admit(fixture: &Direct, id: &str, body: &str, sent_at: i64) {
    let peer = identity(1);
    let (wire, checksum) = signed(&peer, &peer.public, "b", "a", body);
    Connection::open(fixture.root.join("inbox"))
        .unwrap()
        .execute(
            "INSERT INTO messages VALUES(?1,'b','a',?2,?3,0,NULL)",
            params![id, wire, sent_at],
        )
        .unwrap();
    Connection::open(fixture.root.join("ledger"))
        .unwrap()
        .execute(
            "INSERT INTO admissions VALUES('net',?1,'a',?2,'n',?3)",
            params![peer.public, id, checksum],
        )
        .unwrap();
}

/// Moves a file's mtime into the past so a later write changes it regardless of the
/// filesystem's timestamp granularity.
pub fn age(path: &Path) {
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(old)
        .unwrap();
}

/// Copies live inbox rows into the received archive the way `waa storage capture`
/// (crates/waa-storage) does: same schema, `INSERT OR IGNORE`, without its checks.
pub fn capture(fixture: &Direct, ids: &[&str]) -> PathBuf {
    let path = fixture.root.join("received");
    let archive = Connection::open(&path).unwrap();
    archive
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS scope(network,local,peer,peer_key,ledger,inbox);
             CREATE TABLE IF NOT EXISTS received(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,
                                                 sent_at INTEGER NOT NULL);",
        )
        .unwrap();
    let scoped: i64 = archive
        .query_row("SELECT count(*) FROM scope", [], |r| r.get(0))
        .unwrap();
    if scoped == 0 {
        let scope = &fixture.scope;
        archive
            .execute(
                "INSERT INTO scope VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    scope["network"].as_str(),
                    scope["local"].as_str(),
                    scope["peer"].as_str(),
                    scope["peer_key"].as_str(),
                    scope["ledger"].as_str(),
                    scope["inbox"].as_str()
                ],
            )
            .unwrap();
    }
    let inbox = Connection::open(fixture.root.join("inbox")).unwrap();
    for id in ids {
        let (envelope, sent_at): (String, i64) = inbox
            .query_row("SELECT body,sent_at FROM messages WHERE id=?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        archive
            .execute(
                "INSERT OR IGNORE INTO received VALUES(?1,?2,?3)",
                params![id, envelope, sent_at],
            )
            .unwrap();
    }
    path
}
