#!/usr/bin/env python3
"""Regenerates the Python-parity golden fixtures checked by `crates/waa-viewer/tests/parity.rs`.

From the repository root:

    uv run --python 3.13 --with cryptography python crates/waa-viewer/tests/fixtures/parity/generate.py

Python 3.11 or later is required (`datetime.fromisoformat` accepts a trailing `Z` only from
3.11); `--python 3.13` matches the runtime the repository's other Python tools use.

The reference is the Python viewer's `history.py` (main #21, commit 057dc85), loaded from
`integrations/viewer/` by default. If that file is gone, extract it and pass its directory:

    mkdir -p /tmp/waa-viewer-reference
    git show 057dc85:integrations/viewer/history.py > /tmp/waa-viewer-reference/history.py
    uv run --python 3.13 --with cryptography python crates/waa-viewer/tests/fixtures/parity/generate.py \
        --reference /tmp/waa-viewer-reference

Everything here is synthetic: fixed Ed25519 seeds, invented names and bodies, no secrets.
Only timestamp shapes and signature encodings that both implementations accept are used in
the databases; the vectors in `expected.json` record Python's results for the rest.
"""
import argparse
import base64
import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing
from datetime import datetime
from pathlib import Path

if sys.version_info < (3, 11):
    sys.exit("Python 3.11 or later is required (see the module docstring)")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[4]


def identity(seed):
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    return key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


OWN, OWN_KEY = identity(1)
ALICE, ALICE_KEY = identity(2)
BOB, BOB_KEY = identity(3)
CAROL, CAROL_KEY = identity(4)
MALLORY, _ = identity(9)


def signed(private, author, network, sender, recipient, body, nonce, **extra):
    payload = dict(version=1, public_key=author, network_id=network, sender=sender,
                   recipient=recipient, nonce=nonce, body=body, **extra)
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
    signature = base64.urlsafe_b64encode(private.sign(data)).decode().rstrip("=")
    wire = "waa-signed-v1:" + json.dumps(dict(payload=payload, signature=signature),
                                         ensure_ascii=False)
    return wire, hashlib.sha256(data).hexdigest()


def database(path, script, rows=()):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("PRAGMA page_size=512; PRAGMA journal_mode=DELETE;")
        db.executescript(script)
        for sql, values in rows:
            db.execute(sql, values)
        db.commit()
        db.execute("VACUUM")


GROUP_ROWS = [
    # group_id, thread_id, sender_pubkey, sender_label, body, recorded_at, kind, turn_seq
    ("制作チーム", "デザイン🎨", OWN_KEY, "わたし", "ロゴ案を共有します 🎨",
     "2026-03-01T09:00:00+09:00", "message", 1),
    ("制作チーム", "デザイン🎨", ALICE_KEY, "アリス", "<script>alert(1)</script> は文字列のまま",
     "2026-03-01T00:00:00.250Z", "message", 2),
    ("制作チーム", "デザイン🎨", BOB_KEY, "", "空のラベル", "2026-03-01T00:00:00.250Z", "message", 3),
    ("制作チーム", "デザイン🎨", BOB_KEY, None, "NULL のラベル", "2026-03-01T00:00:01Z", "message", 4),
    ("制作チーム", "デザイン🎨", ALICE_KEY, "アリス", "同じ時刻 (+09:00)",
     "2026-03-01T09:00:01+09:00", "message", 0),
    ("制作チーム", "デザイン🎨", ALICE_KEY, "アリス", "manifest は表示しない",
     "2026-03-01T00:00:02Z", "manifest", 5),
    ("制作チーム", "デザイン🎨", ALICE_KEY, "アリス", "", "2026-03-01T00:00:03Z", "message", 6),
    ("制作チーム", "進行", ALICE_KEY, "アリス", "別スレッド\n改行あり",
     "2026-02-28T23:59:59.999999Z", "message", 1),
    ("ops", "main", BOB_KEY, "Bob 🛠", 'deploy ✅ "quoted" \\ backslash',
     "2026-03-02T12:00:00-05:30", "message", 1),
    ("ops", "main", OWN_KEY, "me", "同じ時刻と turn_seq は rowid 順",
     "2026-03-02T12:00:00-05:30", "message", 1),
    ("🚀launch", "t", CAROL_KEY, "キャロル", "  行区切りと \x7f DEL",
     "2026-01-15 10:00:00,5Z", "message", 1),
    ("🚀launch", "t", CAROL_KEY, "キャロル", "小文字 t の区切り",
     "2026-01-15t09:00:00.1234567Z", "message", 2),
]

NET_A, NET_B = "net-α", "net-β"


def alice_stores(root):
    """Archived scope: live rows, a received archive and a sent archive."""
    def peer(body, nonce, key=ALICE, **extra):
        return signed(key, ALICE_KEY, NET_A, "alice", "me", body, nonce, **extra)

    good = {
        "a-1": peer("こんにちは 👋", "n1"),
        "a-2": peer('絵文字 🧪 と "引用"', "n2", wake=True, reply_to=None),
        "a-float": peer("REAL の sent_at", "n3"),
        "a-held": peer("保留中", "n6"),
        "a-rejected": peer("却下", "n7"),
        "a-digest": peer("digest 不一致", "n8"),
        "a-nonce": peer("nonce 不一致", "n9"),
        "a-unknown": peer("台帳にない", "n10"),
        "a-reassigned": peer("宛先が書き換わった行", "n11"),
        "a-archived": peer("保存済みの受信", "n5"),
        "a-other-net": peer("別ネットワークの台帳", "n12"),
    }
    forged = peer("偽造", "n4", key=MALLORY)
    tampered = peer("保存済みだが偽造", "n13", key=MALLORY)
    _, tampered_checksum = peer("保存済みだが偽造", "n13")
    live = [
        ("a-1", "alice", "me", good["a-1"][0], 1767225601000, 0, None),
        ("a-2", "alice", "me", good["a-2"][0], 1767225603000, 0, None),
        ("a-float", "alice", "me", good["a-float"][0], 1767225602500.5, 0, None),
        ("a-forged", "alice", "me", forged[0], 1767225601100, 0, None),
        ("a-held", "alice", "me", good["a-held"][0], 1767225601200, 1, None),
        ("a-rejected", "alice", "me", good["a-rejected"][0], 1767225601300, 0, "rejected"),
        ("a-digest", "alice", "me", good["a-digest"][0], 1767225601400, 0, None),
        ("a-nonce", "alice", "me", good["a-nonce"][0], 1767225601500, 0, None),
        ("a-unknown", "alice", "me", good["a-unknown"][0], 1767225601600, 0, None),
        ("a-reassigned", "mallory", "me", good["a-reassigned"][0], 1767225601700, 0, None),
        ("a-other-net", "alice", "me", good["a-other-net"][0], 1767225601800, 0, None),
    ]
    admissions = [
        (NET_A, ALICE_KEY, "me", mid, nonce, good[mid][1])
        for mid, nonce in [("a-1", "n1"), ("a-2", "n2"), ("a-float", "n3"), ("a-held", "n6"),
                           ("a-rejected", "n7"), ("a-reassigned", "n11"), ("a-archived", "n5")]
    ] + [
        (NET_A, ALICE_KEY, "me", "a-forged", "n4", forged[1]),
        (NET_A, ALICE_KEY, "me", "a-digest", "n8", "0" * 64),
        (NET_A, ALICE_KEY, "me", "a-nonce", "other", good["a-nonce"][1]),
        (NET_A, ALICE_KEY, "me", "a-tampered", "n13", tampered_checksum),
        ("net-other", ALICE_KEY, "me", "a-other-net", "n12", good["a-other-net"][1]),
    ]
    received = [
        ("a-archived", good["a-archived"][0], 1767225600500),
        ("a-held", good["a-held"][0], 1767225601200),
        ("a-reassigned", good["a-reassigned"][0], 1767225601700),
        ("a-tampered", tampered[0], 1767225601900),
        ("a-orphan", peer("台帳にない保存済み", "n14")[0], 1767225601950),
    ]

    def own(body, nonce, recipient="alice", key=OWN):
        return signed(key, OWN_KEY, NET_A, "me", recipient, body, nonce)[0]

    sent = [
        ("s-1", own("送信 1", "s1"), 1767225601500),
        ("s-real", own("REAL の送信時刻", "s2"), 1767225602000.0),
        ("s-forged", own("偽造の送信", "s3", key=MALLORY), 1767225602100),
        ("s-wrong-peer", own("別の相手宛て", "s4", recipient="bob"), 1767225602200),
        ("s-last", own("最後のメッセージ", "s5"), 1767225604000),
    ]
    database(root / "alice.inbox.sqlite3",
             "CREATE TABLE messages(id TEXT PRIMARY KEY,sender TEXT,recipient TEXT,body TEXT,"
             "sent_at,held INTEGER,approval TEXT);",
             [("INSERT INTO messages VALUES(?,?,?,?,?,?,?)", row) for row in live])
    database(root / "alice.ledger.sqlite3",
             "CREATE TABLE admissions(network_id TEXT,sender_key TEXT,recipient TEXT,"
             "message_id TEXT,nonce TEXT,digest TEXT);",
             [("INSERT INTO admissions VALUES(?,?,?,?,?,?)", row) for row in admissions])
    database(root / "alice.received.sqlite3",
             "CREATE TABLE scope(network,local,peer,peer_key,ledger,inbox);"
             "CREATE TABLE received(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,"
             "sent_at INTEGER NOT NULL);",
             [("INSERT INTO scope VALUES(?,?,?,?,?,?)",
               (NET_A, "me", "alice", ALICE_KEY, "alice.ledger.sqlite3", "alice.inbox.sqlite3"))]
             + [("INSERT INTO received VALUES(?,?,?)", row) for row in received])
    # Same schema as `waa_mailbox::sent_history::create` (formerly archive.py).
    database(root / "alice.sent.sqlite3",
             "CREATE TABLE scope(binding TEXT,session TEXT,adapter TEXT,network TEXT,"
             "public_key TEXT,sender TEXT,recipient TEXT);"
             "CREATE TABLE sent(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,sent_at INTEGER NOT NULL);",
             [("INSERT INTO scope VALUES(?,?,?,?,?,?,?)",
               ("/binding.json", "session", "pi", NET_A, OWN_KEY, "me", "alice"))]
             + [("INSERT INTO sent VALUES(?,?,?)", row) for row in sent])


def bob_stores(root):
    """Received-only scope; a second scope over the same files has no admissions."""
    wire, checksum = signed(BOB, BOB_KEY, NET_B, "bob", "me", "受信のみのスコープ", "b1")
    impostor, impostor_checksum = signed(BOB, BOB_KEY, NET_B, "carol", "me", "送信者の不一致", "b2")
    database(root / "bob.inbox.sqlite3",
             "CREATE TABLE messages(id TEXT PRIMARY KEY,sender TEXT,recipient TEXT,body TEXT,"
             "sent_at,held INTEGER,approval TEXT);",
             [("INSERT INTO messages VALUES(?,?,?,?,?,?,?)", row) for row in [
                 ("b-1", "bob", "me", wire, 1768471200500, 0, None),
                 ("b-impostor", "bob", "me", impostor, 1768471200600, 0, None)]])
    database(root / "bob.ledger.sqlite3",
             "CREATE TABLE admissions(network_id TEXT,sender_key TEXT,recipient TEXT,"
             "message_id TEXT,nonce TEXT,digest TEXT);",
             [("INSERT INTO admissions VALUES(?,?,?,?,?,?)", row) for row in [
                 (NET_B, BOB_KEY, "me", "b-1", "b1", checksum),
                 (NET_B, BOB_KEY, "me", "b-impostor", "b2", impostor_checksum)]])


def config_template():
    return {
        "groups": "groups.sqlite3",
        "group_key": OWN_KEY,
        "names": {"ops": "運用", "unused": "未使用"},
        "direct": [
            {"name": "アリス", "network": NET_A, "local": "me", "peer": "alice",
             "peer_key": ALICE_KEY, "ledger": "alice.ledger.sqlite3",
             "inbox": "alice.inbox.sqlite3", "received": "alice.received.sqlite3",
             "sent": "alice.sent.sqlite3", "local_key": OWN_KEY, "self_name": "わたし",
             "binding": "/binding.json", "session": "session", "adapter": "pi"},
            {"name": "ボブ", "network": NET_B, "local": "me", "peer": "bob", "peer_key": BOB_KEY,
             "ledger": "bob.ledger.sqlite3", "inbox": "bob.inbox.sqlite3"},
            {"name": "キャロル", "network": NET_B, "local": "me", "peer": "carol",
             "peer_key": CAROL_KEY, "ledger": "bob.ledger.sqlite3", "inbox": "bob.inbox.sqlite3"},
        ],
    }


def absolute(config, root):
    config = json.loads(json.dumps(config))
    config["groups"] = str(root / config["groups"])
    for scope in config["direct"]:
        for key in ("ledger", "inbox", "received", "sent"):
            if key in scope:
                scope[key] = str(root / scope[key])
    return config


DIGEST_VECTORS = [
    [NET_A, "me", "alice", ALICE_KEY],
    ["制作チーム", "デザイン🎨"],
    ["🚀launch", "t"],
    [""],
    [],
    ["\x00\x1f\x7f\x80 ퟿￿"],
    ['"quoted" \\ back/slash'],
    ["é", "😀", "𝄞"],
    ["tab\tnewline\ncr\r", "\b\f"],
]

CANONICAL_VECTORS = [
    {"version": 1, "public_key": ALICE_KEY, "network_id": NET_A, "sender": "alice",
     "recipient": "me", "nonce": "n", "body": "こんにちは 👋"},
    {"b": [1, -2, 0, True, False, None, "x"], "a": {"z": "\x00\x1f\x7f ", "y": '"\\/'},
     "": 1, "😀": 2, "é": 3, "Z": 4, "a1": 5, "": 6},
    {"body": "<script>&'</script>", "nested": {"deep": {"list": [{"k": "v"}, []]}},
     "max": 9223372036854775807, "min": -9223372036854775808},
]

TIMESTAMP_VECTORS = [
    "2026-01-01T00:00:00Z", "2026-01-01t00:00:00Z", "2026-01-01 00:00:00Z",
    "2026-01-01T00:00:00.5Z", "2026-01-01T00:00:00,5Z", "2026-01-01T00:00:00.1234567Z",
    "2026-01-01T09:00:00+09:00", "2025-12-31T15:00:00-09:00", "2026-01-01T00:00:00+23:59",
    "2024-02-29T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999Z",
    "1969-12-31T23:59:59.999Z", "1970-01-01T00:00:00.0005Z", "1969-12-31T23:59:59.9995Z",
    # Python accepts these, the Rust port skips the row (documented in docs/viewer.md).
    "2026-01-01T00:00:00.Z", "2026-01-01T09:00:00+0900", "2026-01-01T09:00:00+09",
    "2026-01-01T00:00Z", "2026-01-01T00:00:00+09:00:30",
    # Naive (Python would use the local zone) or invalid: Python has no fixed value.
    "2026-01-01T00:00:00", "2026-01-01", "2026-01-01T00:00:00z", "2026-02-29T00:00:00Z",
    "2026-01-01T24:00:00Z", "2026-01-01T00:00:60Z", "2026-01-01T00:00:00+24:00", "yesterday",
]


def python_timestamp(text):
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return int(parsed.timestamp() * 1000) if parsed.tzinfo else None


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--reference", type=Path, default=REPO / "integrations" / "viewer",
                        help="directory containing the Python viewer's history.py")
    args = parser.parse_args()
    sys.path.insert(0, str(args.reference.resolve()))
    from history import digest, history

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        database(root / "groups.sqlite3",
                 "CREATE TABLE group_messages(group_id TEXT,thread_id TEXT,sender_pubkey TEXT,"
                 "sender_label TEXT,body TEXT,recorded_at TEXT,kind TEXT,turn_seq INTEGER);",
                 [("INSERT INTO group_messages VALUES(?,?,?,?,?,?,?,?)", row) for row in GROUP_ROWS])
        alice_stores(root)
        bob_stores(root)
        template = config_template()
        rooms = history(absolute(template, root))
        for path in sorted(root.glob("*.sqlite3")):
            shutil.copyfile(path, HERE / path.name)

    expected = {
        "config": template,
        "history": rooms,
        "digests": [{"fields": fields, "digest": digest(*fields)} for fields in DIGEST_VECTORS],
        "canonical": [
            {"payload": payload,
             "json": json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)}
            for payload in CANONICAL_VECTORS],
        "timestamps": [{"text": text, "ms": python_timestamp(text)} for text in TIMESTAMP_VECTORS],
    }
    (HERE / "expected.json").write_text(
        json.dumps(expected, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rooms)} rooms, {sum(len(r['messages']) for r in rooms)} messages -> {HERE}")


if __name__ == "__main__":
    main()
