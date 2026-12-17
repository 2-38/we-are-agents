import base64
import hashlib
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from archive import create
from history import history, readonly
from viewer import Server, issue


class ViewerTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name).resolve()

    def test_auth_and_routes(self):
        code = self.root / "login"
        server = Server({"port": 0}, code)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)

        def request(path, status, body="", token="", method="POST", **extra):
            headers = {"X-WAA-Viewer": "1", "Authorization": "Bearer " + token, **extra}
            with closing(http.client.HTTPConnection(server.host)) as conn:
                conn.request(method, path, body, headers)
                res = conn.getresponse()
                self.assertEqual(res.status, status)
                self.assertIn("no-store", res.getheader("Cache-Control"))
                self.assertIn("frame-ancestors 'none'", res.getheader("Content-Security-Policy"))
                return res.read()

        request("/", 200, method="GET")
        request("/../history.py", 404, method="GET")
        request("/history", 401)
        request("/history", 403, Host="example.invalid")
        request("/login", 403, Origin="https://example.invalid")
        request("/login", 403, **{"X-WAA-Viewer": ""})
        old = issue(code)
        os.utime(code, (1, 1))
        request("/login", 401, old)
        new = issue(code)
        token = json.loads(request("/login", 200, new))
        request("/login", 401, new)
        payload = json.loads(request("/history", 200, token=token))
        self.assertEqual(payload["rooms"], [])
        request("/history", 204, token=token, **{"X-Revision": payload["revision"]})
        request("/logout", 204, token=token)
        request("/history", 401, token=token)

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
