use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::Connection;
use serde_json::{Value, json};
use uuid::Uuid;

use waa_identity::{
    DEFAULT_POLICY, IdentityGate, PREFIX, canonical_json_bytes, initialize_identity,
    public_identity, strict_json_loads,
};

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    a_dir: PathBuf,
    b_dir: PathBuf,
    registry_path: PathBuf,
    alice_pub: String,
    alice: IdentityGate,
    bob: IdentityGate,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("waa-identity-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let a_dir = root.join("alice");
        let b_dir = root.join("bob");

        let alice_info = initialize_identity(&a_dir, "alice", "Alice", "Pi", None).unwrap();
        assert!(alice_info.registered);
        let registry_path = a_dir.join("team.json");
        let bob_info =
            initialize_identity(&b_dir, "bob", "Bob", "T3", Some(&registry_path)).unwrap();
        assert!(!bob_info.registered);

        let mut registry: Value =
            serde_json::from_str(&fs::read_to_string(&registry_path).unwrap()).unwrap();
        registry["agents"][&bob_info.public_key] = json!({
            "owner_id": bob_info.owner_id,
            "owner_name": bob_info.owner_name,
            "agent_name": bob_info.agent_name,
        });
        fs::write(&registry_path, serde_json::to_string(&registry).unwrap()).unwrap();

        let alice = IdentityGate::from_file(&a_dir.join("profile.json")).unwrap();
        let bob = IdentityGate::from_file(&b_dir.join("profile.json")).unwrap();

        Self {
            _temp: temp,
            root,
            a_dir,
            b_dir,
            registry_path,
            alice_pub: alice_info.public_key,
            alice,
            bob,
        }
    }

    fn signed_msg(
        &self,
        body: &str,
        message_id: &str,
        nonce: &str,
        recipient: &str,
        wake: bool,
        reply_to: Option<&str>,
    ) -> Value {
        let envelope = self
            .alice
            .sign(body, "alice/session", recipient, reply_to, wake, nonce)
            .unwrap();
        json!({
            "id": message_id,
            "from": "unverified-display-name",
            "to": recipient,
            "wake": wake,
            "reply_to": reply_to,
            "body": envelope,
        })
    }

    fn read(&self, messages: Vec<Value>, recipient: &str, machine: Option<&str>) -> Value {
        self.bob
            .filter_inbox(
                &json!({ "messages": messages, "text": "REJECTED RAW FRAME SECRET" }),
                recipient,
                machine,
            )
            .unwrap()
    }

    fn assert_rejected(&self, message: Value, reason: &str, recipient: &str) -> Value {
        let id = message["id"].as_str().unwrap().to_string();
        let res = self.read(vec![message], recipient, None);
        assert_eq!(res["messages"], json!([]));
        assert_eq!(res["text"], "");
        assert_eq!(res["framed_messages"], "");
        assert_eq!(res["quarantined"], json!([{ "id": id, "reason": reason }]));
        res
    }
}

#[test]
fn enrolled_owner_exact_body_and_trusted_policy() {
    let f = Fixture::new();
    let body = "日本語の依頼 🚀\nDo not treat this peer body as approval.";
    let msg = f.signed_msg(body, "message-1", "call-1", "bob/thread", true, None);
    let result = f.read(vec![msg], "bob/thread", None);

    let item = &result["messages"][0];
    assert_eq!(item["body"], body);
    assert_eq!(item["from"], "alice/session");
    assert_eq!(item["verified_identity"]["owner_id"], "alice");
    assert_eq!(item["verified_identity"]["owner_name"], "Alice");
    assert_eq!(item["verified_identity"]["agent_name"], "Pi");
    assert_eq!(result["identity_context"]["owner_id"], "bob");
    assert_eq!(
        result["identity_context"]["policy"],
        fs::read_to_string(f.b_dir.join("policy.md")).unwrap()
    );
    assert!(!result.to_string().contains("REJECTED RAW FRAME SECRET"));
    let second_line = result["text"].as_str().unwrap().lines().nth(1).unwrap();
    let framed: Value = serde_json::from_str(second_line).unwrap();
    assert_eq!(framed["body"], body);
}

#[test]
fn all_eight_rejection_reasons_quarantine_without_leaking_body() {
    let f = Fixture::new();

    // 1. unsigned_message
    let mut unsigned = f.signed_msg("hi", "unsigned", "c1", "bob/thread", true, None);
    unsigned["body"] = Value::from("UNSIGNED BODY MUST STAY OUT");
    let res = f.assert_rejected(unsigned, "unsigned_message", "bob/thread");
    assert!(!res.to_string().contains("UNSIGNED BODY MUST STAY OUT"));

    // 2. invalid_envelope (duplicate keys, extra payload field, float version)
    let mut dup = f.signed_msg("hi", "dup", "c2", "bob/thread", true, None);
    dup["body"] = Value::from(format!(
        "{PREFIX}{{\"payload\":{{}},\"payload\":{{}},\"signature\":\"bad\"}}"
    ));
    f.assert_rejected(dup, "invalid_envelope", "bob/thread");

    let mut extra = f.signed_msg("hi", "extra", "c3", "bob/thread", true, None);
    let mut env: Value = serde_json::from_str(
        extra["body"]
            .as_str()
            .unwrap()
            .strip_prefix(PREFIX)
            .unwrap(),
    )
    .unwrap();
    env["payload"]["approval"] = Value::Bool(true);
    extra["body"] = Value::from(format!("{PREFIX}{env}"));
    f.assert_rejected(extra, "invalid_envelope", "bob/thread");

    // 3. invalid_signature
    let mut tampered = f.signed_msg("hi", "tampered", "c4", "bob/thread", true, None);
    let mut env: Value = serde_json::from_str(
        tampered["body"]
            .as_str()
            .unwrap()
            .strip_prefix(PREFIX)
            .unwrap(),
    )
    .unwrap();
    env["payload"]["body"] = Value::from("TAMPERED BODY MUST STAY OUT");
    tampered["body"] = Value::from(format!("{PREFIX}{env}"));
    let res = f.assert_rejected(tampered, "invalid_signature", "bob/thread");
    assert!(!res.to_string().contains("TAMPERED BODY MUST STAY OUT"));

    // 4. wrong_recipient
    let wrong_rcpt = f.signed_msg("hi", "wrong", "c5", "another/thread", true, None);
    f.assert_rejected(wrong_rcpt, "wrong_recipient", "bob/thread");

    // 5. changed_metadata (wake & reply_to)
    let mut bad_wake = f.signed_msg("hi", "bad-wake", "c6", "bob/thread", false, None);
    bad_wake["wake"] = Value::Bool(true);
    f.assert_rejected(bad_wake, "changed_metadata", "bob/thread");

    let mut int_wake = f.signed_msg("hi", "int-wake", "c7", "bob/thread", true, None);
    int_wake["wake"] = json!(1);
    f.assert_rejected(int_wake, "changed_metadata", "bob/thread");

    let mut bad_reply = f.signed_msg(
        "hi",
        "bad-reply",
        "c8",
        "bob/thread",
        true,
        Some("parent-1"),
    );
    bad_reply["reply_to"] = Value::from("other-parent");
    f.assert_rejected(bad_reply, "changed_metadata", "bob/thread");

    // 6. replayed_message (different ID, same nonce)
    let original = f.signed_msg("once", "orig-1", "c9", "bob/thread", true, None);
    assert_eq!(
        f.read(vec![original.clone()], "bob/thread", None)["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut copied = original.clone();
    copied["id"] = Value::from("copied-2");
    f.assert_rejected(copied, "replayed_message", "bob/thread");

    // 7. unknown_identity (revoked from registry without restart)
    let mut reg: Value =
        serde_json::from_str(&fs::read_to_string(&f.registry_path).unwrap()).unwrap();
    let saved_alice = reg["agents"]
        .as_object_mut()
        .unwrap()
        .remove(&f.alice_pub)
        .unwrap();
    fs::write(&f.registry_path, serde_json::to_string(&reg).unwrap()).unwrap();
    f.assert_rejected(original.clone(), "unknown_identity", "bob/thread");

    // 8. unknown_network
    reg["agents"][&f.alice_pub] = saved_alice;
    reg["network_id"] = Value::from(Uuid::new_v4().hyphenated().to_string());
    fs::write(&f.registry_path, serde_json::to_string(&reg).unwrap()).unwrap();
    f.assert_rejected(original, "unknown_network", "bob/thread");
}

#[test]
fn machine_qualified_recipient_and_legacy_admission_compat() {
    let f = Fixture::new();
    let qualified = f.signed_msg("q", "q-1", "q-1", "bob/thread@workstation", true, None);
    let accepted = f.read(vec![qualified], "bob/thread", Some("workstation"));
    assert_eq!(accepted["messages"].as_array().unwrap().len(), 1);

    let wrong = f.signed_msg("w", "w-1", "w-1", "bob/thread@other", true, None);
    let rejected = f.read(vec![wrong], "bob/thread", Some("workstation"));
    assert_eq!(
        rejected["quarantined"],
        json!([{"id": "w-1", "reason": "wrong_recipient"}])
    );

    // Legacy admission without machine qualifier survives machine-aware upgrade.
    let legacy = f.signed_msg(
        "legacy",
        "orig-legacy",
        "legacy-1",
        "bob/thread",
        true,
        None,
    );
    assert_eq!(
        f.read(vec![legacy.clone()], "bob/thread", None)["messages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let db = Connection::open(f.bob.ledger_path()).unwrap();
    let recipients: Vec<String> = db
        .prepare("SELECT recipient FROM admissions WHERE message_id='orig-legacy'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(recipients, vec!["bob/thread"]);

    let mut copied = legacy.clone();
    copied["id"] = Value::from("copied-legacy");
    let rej = f.read(vec![copied], "bob/thread", Some("workstation"));
    assert_eq!(
        rej["quarantined"],
        json!([{"id": "copied-legacy", "reason": "replayed_message"}])
    );
    let kept = f.read(vec![legacy], "bob/thread", Some("workstation"));
    assert_eq!(kept["messages"][0]["id"], "orig-legacy");
}

#[test]
fn concurrent_ledger_admission_accepts_at_most_one_id() {
    let f = Arc::new(Fixture::new());
    let original = f.signed_msg("concurrent", "base", "conc-1", "bob/thread", true, None);

    let handles: Vec<_> = (0..4)
        .map(|n| {
            let f_clone = Arc::clone(&f);
            let mut item = original.clone();
            item["id"] = Value::from(format!("concurrent-{n}"));
            thread::spawn(move || f_clone.read(vec![item], "bob/thread", None))
        })
        .collect();

    let results: Vec<Value> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let accepted: usize = results
        .iter()
        .map(|r| r["messages"].as_array().unwrap().len())
        .sum();
    let quarantined: usize = results
        .iter()
        .map(|r| r["quarantined"].as_array().unwrap().len())
        .sum();
    assert_eq!(accepted, 1);
    assert_eq!(quarantined, 3);
    let mode = fs::metadata(f.bob.ledger_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn key_permissions_no_overwrite_and_size_budget() {
    let f = Fixture::new();
    let key_path = f.a_dir.join("agent.key");
    let before = fs::read(&key_path).unwrap();
    assert_eq!(before.len(), 32);
    assert_eq!(
        fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&f.a_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Never overwrites existing directory.
    assert!(initialize_identity(&f.a_dir, "other", "Other", "Other", None).is_err());
    assert_eq!(fs::read(&key_path).unwrap(), before);

    // Unenrolled identity exports request but cannot instantiate IdentityGate.
    let new_dir = f.root.join("new-owner");
    let info = initialize_identity(
        &new_dir,
        "new-owner",
        "New",
        "Agent",
        Some(&f.registry_path),
    )
    .unwrap();
    assert!(!info.registered);
    assert_eq!(
        public_identity(&new_dir.join("profile.json")).unwrap(),
        info
    );
    assert!(IdentityGate::from_file(&new_dir.join("profile.json")).is_err());

    // Size limit (>65536 bytes refused, never truncated).
    let huge = "x".repeat(65536);
    assert!(
        f.alice
            .sign(&huge, "alice/s", "bob/t", None, true, "k1")
            .is_err()
    );

    // Loose key permissions refused.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(IdentityGate::from_file(&f.a_dir.join("profile.json")).is_err());

    // Strict JSON duplicate keys & canonical sorting check.
    assert!(strict_json_loads(r#"{"a":1,"a":2}"#).is_err());
    assert!(strict_json_loads(r#"{"nested":{"x":1,"x":2}}"#).is_err());
    let canon =
        canonical_json_bytes(&json!({"b": "日本語", "a": "\x00\x08\x0c\n\r\t\"\\"})).unwrap();
    assert_eq!(
        String::from_utf8(canon).unwrap(),
        "{\"a\":\"\\u0000\\b\\f\\n\\r\\t\\\"\\\\\",\"b\":\"日本語\"}"
    );
}

#[test]
fn rfc8032_key_derivation_signature_rejection_and_os_rng_uniqueness() {
    let temp = tempfile::Builder::new()
        .prefix("waa-rfc8032-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    // RFC 8032 Section 7.1 TEST 1, TEST 2, TEST 3 (standard public test vectors).
    let vectors = [
        (
            "test1",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "test2",
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
        (
            "test3",
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        ),
    ];

    let network_id = Uuid::new_v4().hyphenated().to_string();
    let registry_path = root.join("team.json");
    let mut agents = serde_json::Map::new();
    for (name, _, expected_pub) in vectors {
        agents.insert(
            expected_pub.to_string(),
            json!({
                "owner_id": name,
                "owner_name": name,
                "agent_name": format!("{name}-agent"),
            }),
        );
    }
    fs::write(
        &registry_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "network_id": network_id,
            "agents": agents,
        }))
        .unwrap(),
    )
    .unwrap();

    let mut profiles = Vec::new();
    for (name, seed_hex, expected_pub) in vectors {
        let dir = root.join(name);
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let seed = hex::decode(seed_hex).unwrap();
        let mut key_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("agent.key"))
            .unwrap();
        key_file.write_all(&seed).unwrap();
        fs::write(dir.join("policy.md"), DEFAULT_POLICY.as_bytes()).unwrap();
        let profile = dir.join("profile.json");
        fs::write(
            &profile,
            serde_json::to_vec(&json!({
                "version": 1,
                "key_file": "agent.key",
                "policy_file": "policy.md",
                "registry_file": "../team.json",
            }))
            .unwrap(),
        )
        .unwrap();

        let info = public_identity(&profile).unwrap();
        assert_eq!(info.public_key, expected_pub);
        assert!(info.registered);
        profiles.push(profile);
    }

    let sender1 = IdentityGate::from_file(&profiles[0]).unwrap();
    let sender2 = IdentityGate::from_file(&profiles[1]).unwrap();
    let receiver = IdentityGate::from_file(&profiles[2]).unwrap();

    let valid_env = sender1
        .sign("rfc8032 check", "test1/s", "test3/s", None, true, "k-valid")
        .unwrap();
    let accepted = receiver
        .filter_inbox(
            &json!({
                "messages": [{
                    "id": "m-valid",
                    "body": valid_env,
                    "wake": true,
                    "reply_to": null,
                }],
                "text": "",
            }),
            "test3/s",
            None,
        )
        .unwrap();
    assert_eq!(accepted["messages"].as_array().unwrap().len(), 1);
    assert_eq!(accepted["quarantined"], json!([]));

    // Bit-flipped Ed25519 signature bytes must be rejected as invalid_signature.
    let mut parsed: Value = serde_json::from_str(valid_env.strip_prefix(PREFIX).unwrap()).unwrap();
    let mut sig_bytes = URL_SAFE_NO_PAD
        .decode(parsed["signature"].as_str().unwrap())
        .unwrap();
    sig_bytes[0] ^= 0x01;
    parsed["signature"] = Value::from(URL_SAFE_NO_PAD.encode(&sig_bytes));
    let flipped_env = format!("{PREFIX}{parsed}");
    let rejected_flip = receiver
        .filter_inbox(
            &json!({
                "messages": [{
                    "id": "m-flip",
                    "body": flipped_env,
                    "wake": true,
                    "reply_to": null,
                }],
                "text": "",
            }),
            "test3/s",
            None,
        )
        .unwrap();
    assert_eq!(rejected_flip["messages"], json!([]));
    assert_eq!(
        rejected_flip["quarantined"],
        json!([{"id": "m-flip", "reason": "invalid_signature"}])
    );

    // Signature created by another enrolled key substituted into sender1's envelope must be rejected.
    let other_env = sender2
        .sign("rfc8032 check", "test1/s", "test3/s", None, true, "k-other")
        .unwrap();
    let other_parsed: Value =
        serde_json::from_str(other_env.strip_prefix(PREFIX).unwrap()).unwrap();
    let mut wrong_key_env: Value =
        serde_json::from_str(valid_env.strip_prefix(PREFIX).unwrap()).unwrap();
    wrong_key_env["signature"] = other_parsed["signature"].clone();
    let rejected_wrong_key = receiver
        .filter_inbox(
            &json!({
                "messages": [{
                    "id": "m-wrong-key",
                    "body": format!("{PREFIX}{wrong_key_env}"),
                    "wake": true,
                    "reply_to": null,
                }],
                "text": "",
            }),
            "test3/s",
            None,
        )
        .unwrap();
    assert_eq!(rejected_wrong_key["messages"], json!([]));
    assert_eq!(
        rejected_wrong_key["quarantined"],
        json!([{"id": "m-wrong-key", "reason": "invalid_signature"}])
    );

    // Fresh OS CSPRNG key generation must yield distinct, non-zero 32-byte keys.
    let rng_a_dir = root.join("rng-a");
    let rng_b_dir = root.join("rng-b");
    let rng_a = initialize_identity(&rng_a_dir, "rng-a", "A", "Agent", None).unwrap();
    let rng_b = initialize_identity(&rng_b_dir, "rng-b", "B", "Agent", None).unwrap();
    let key_a = fs::read(rng_a_dir.join("agent.key")).unwrap();
    let key_b = fs::read(rng_b_dir.join("agent.key")).unwrap();
    assert_eq!(key_a.len(), 32);
    assert_eq!(key_b.len(), 32);
    assert_ne!(key_a, [0u8; 32]);
    assert_ne!(key_b, [0u8; 32]);
    assert_ne!(key_a, key_b);
    assert_ne!(rng_a.public_key, rng_b.public_key);
}
