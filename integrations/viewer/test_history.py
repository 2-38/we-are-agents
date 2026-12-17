"""Python reference reader kept for integrations/storage/capture.py.

The viewer itself is the Rust crate crates/waa-viewer (`waa viewer serve`); its tests,
including golden parity with this module, live there.
"""
import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from history import history, readonly


def create(scope):
    """The sent-archive schema of `waa viewer archive` (waa_mailbox::sent_history::create)."""
    fields = ("binding", "session", "adapter", "network", "local_key", "local", "peer")
    os.close(os.open(scope["sent"], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with closing(sqlite3.connect(scope["sent"])) as db:
        db.executescript("""
            CREATE TABLE scope(binding TEXT,session TEXT,adapter TEXT,network TEXT,
                               public_key TEXT,sender TEXT,recipient TEXT);
            CREATE TABLE sent(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,sent_at INTEGER NOT NULL);
        """)
        db.execute("INSERT INTO scope VALUES (?,?,?,?,?,?,?)", [scope[k] for k in fields])
        db.commit()


class HistoryTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name).resolve()

    def test_group_scope_and_readonly(self):
        db = self.root / "groups"
        with closing(sqlite3.connect(db)) as conn:
            conn.executescript("""
                CREATE TABLE group_messages(group_id,thread_id,sender_pubkey,sender_label,
                    body,recorded_at,kind,turn_seq);
                INSERT INTO group_messages VALUES
                ('a','same','one','X','<script>','2026-01-01T00:00:00Z','message',1),
                ('a','same','two','X','text','2026-01-01T00:00:00Z','message',2),
                ('a','same','one','X','hidden','2026-01-01T00:00:00Z','manifest',3),
                ('b','same','one','X','text','2026-01-02T00:00:00Z','message',3);
            """)
        with closing(readonly(db)) as conn, self.assertRaises(sqlite3.OperationalError):
            conn.execute("DELETE FROM group_messages")
        rooms = history({"groups": db, "group_key": "one"})
        self.assertEqual(len(rooms), 2)
        a, b = rooms[1]["messages"]
        self.assertNotEqual(a["author"], b["author"])
        self.assertTrue(a["mine"])
        self.assertFalse(b["mine"])
        self.assertEqual(history({"groups": self.root / "unused"}), [])

    def test_direct_requires_exact_admission_and_signature(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        def identity():
            key = Ed25519PrivateKey.generate()
            return key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        peer, key = identity()
        own, public = identity()
        scope = dict(inbox=self.root / "inbox", ledger=self.root / "ledger", local="a",
                     peer="b", network="net", peer_key=key, name="peer", local_key=public,
                     session="s", adapter="pi", binding="/binding", sent=str(self.root / "sent"))
        config = {"direct": [scope]}
        create(scope)

        def message(private, author, sender, recipient):
            payload = dict(version=1, public_key=author, sender=sender, recipient=recipient,
                           network_id="net", nonce="n", body="test")
            data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            sig = base64.urlsafe_b64encode(private.sign(data)).decode().rstrip("=")
            return ("waa-signed-v1:" + json.dumps(dict(payload=payload, signature=sig)),
                    hashlib.sha256(data).hexdigest())

        wire, checksum = message(peer, key, "b", "a")
        forged, _ = message(own, key, "b", "a")
        sent, _ = message(own, public, "a", "b")
        with closing(sqlite3.connect(scope["sent"])) as db:
            db.execute("INSERT INTO sent VALUES('s',?,2)", (sent,))
            db.commit()
        with closing(sqlite3.connect(scope["inbox"])) as db:
            db.execute("CREATE TABLE messages(id,sender,recipient,body,sent_at,held,approval)")
            db.executemany("INSERT INTO messages VALUES(?,'b','a',?,1,?,?)", [
                ("valid", wire, 0, None), ("unknown", wire, 0, None), ("bad", forged, 0, None),
                ("held", wire, 1, None), ("reject", wire, 0, "rejected"),
                ("digest", wire, 0, None)])
            db.commit()
        with closing(sqlite3.connect(scope["ledger"])) as db:
            db.execute("CREATE TABLE admissions(network_id,sender_key,recipient,message_id,nonce,digest)")
            for mid in ("valid", "bad", "held", "reject", "digest"):
                db.execute("INSERT INTO admissions VALUES('net',?,'a',?,'n',?)",
                           (key, mid, checksum if mid != "digest" else "bad"))
            db.commit()
        self.assertEqual([m["mine"] for m in history(config)[0]["messages"]], [False, True])
        # Optional receipt retention follows the original scope and does not
        # resurrect a currently held message or bypass the live replay ledger.
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "storage"))
        self.addCleanup(sys.path.pop, 0)
        from capture import capture

        for field in ("inbox", "ledger"):
            scope[field].chmod(0o600)
            scope[field] = str(scope[field])
        scope["received"] = str(self.root / "received")
        capture(self.root, scope, 1)
        capture(self.root, scope, 1)
        with closing(readonly(scope["received"])) as db:
            self.assertEqual(db.execute("SELECT id FROM received").fetchall(), [("valid",)])
        with closing(sqlite3.connect(scope["inbox"])) as db:
            db.execute("UPDATE messages SET held=1 WHERE id='valid'")
            db.commit()
            self.assertEqual(len(history(config)[0]["messages"]), 1)
            db.execute("DELETE FROM messages WHERE id='valid'")
            db.commit()
        self.assertEqual([m["mine"] for m in history(config)[0]["messages"]], [False, True])
        with closing(sqlite3.connect(scope["ledger"])) as db:
            db.execute("DELETE FROM admissions WHERE message_id='valid'")
            db.commit()
        self.assertEqual(len(history(config)[0]["messages"]), 1)
        scope["network"] = "other"
        with self.assertRaises(ValueError):
            capture(self.root, scope, 1)
        self.assertEqual(history(config), [])


if __name__ == "__main__":
    unittest.main()
