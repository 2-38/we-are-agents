//! Synthetic, owner-only fixtures for the storage tests. Nothing here touches real stores.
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

/// A canonical, owner-only temporary directory (macOS temp paths contain symlinks).
pub fn private_root() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    (dir, root)
}

pub fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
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

/// A signed direct message like the identity gate writes; returns `(wire, sha256 hex)`.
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

pub struct Direct {
    pub _dir: tempfile::TempDir,
    pub root: PathBuf,
    /// The viewer config scope (JSON) with private (0600) inbox and ledger and a sent archive.
    pub scope: Value,
}

impl Direct {
    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    pub fn db(&self, name: &str) -> Connection {
        Connection::open(self.path(name)).unwrap()
    }
}

/// The `test_viewer.py` fixture: valid, unknown, forged, held, rejected and digest-mismatch
/// rows (all `sent_at` 1), plus one archived send (`sent_at` 2).
pub fn direct_fixture() -> Direct {
    let (dir, root) = private_root();
    let peer = identity(1);
    let own = identity(2);
    let scope = json!({
        "inbox": root.join("inbox"), "ledger": root.join("ledger"), "local": "a", "peer": "b",
        "network": "net", "peer_key": peer.public, "name": "peer", "local_key": own.public,
        "session": "s", "adapter": "pi", "binding": "/binding", "sent": root.join("sent"),
    });
    let (wire, checksum) = signed(&peer, &peer.public, "b", "a", "test");
    let (forged, _) = signed(&own, &peer.public, "b", "a", "test");
    let (sent, _) = signed(&own, &own.public, "a", "b", "test");

    let archive = Connection::open(root.join("sent")).unwrap();
    archive
        .execute_batch(
            "CREATE TABLE sent(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,sent_at INTEGER NOT NULL)",
        )
        .unwrap();
    archive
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
    for name in ["inbox", "ledger", "sent"] {
        chmod(&root.join(name), 0o600);
    }
    Direct {
        _dir: dir,
        root,
        scope,
    }
}

/// Adds one more admitted, correctly signed message from the fixture's peer.
pub fn admit(fixture: &Direct, id: &str, body: &str, sent_at: Value) {
    let peer = identity(1);
    let (wire, checksum) = signed(&peer, &peer.public, "b", "a", body);
    let sent_at = match sent_at {
        Value::Number(n) if n.is_i64() => rusqlite::types::Value::Integer(n.as_i64().unwrap()),
        Value::Number(n) => rusqlite::types::Value::Real(n.as_f64().unwrap()),
        _ => rusqlite::types::Value::Null,
    };
    fixture
        .db("inbox")
        .execute(
            "INSERT INTO messages VALUES(?1,'b','a',?2,?3,0,NULL)",
            params![id, wire, sent_at],
        )
        .unwrap();
    fixture
        .db("ledger")
        .execute(
            "INSERT INTO admissions VALUES('net',?1,'a',?2,'n',?3)",
            params![peer.public, id, checksum],
        )
        .unwrap();
}

/// Writes `bytes` as an owner-only (0600) file.
pub fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    chmod(path, 0o600);
}
