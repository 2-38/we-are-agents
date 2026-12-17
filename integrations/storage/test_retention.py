import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from retention import prune_audit, prune_db

TOOL = Path(__file__).with_name("retention.py").resolve()


class RetentionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / "db"

    def test_group_body_and_closed_drafts_only(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript("""
                CREATE TABLE group_messages(body,sender_label,recorded_at);
                CREATE TABLE group_post_reservations(body,recorded_at);
                CREATE TABLE group_thread_sequences(last_seq);
                CREATE TABLE outbox(status,draft_body,safe_summary,judge_reason_ja,
                                    rejection_reason,updated_at);
                INSERT INTO group_messages VALUES ('gone','label','1970-01-01T00:00:00Z'),
                                                  ('stay','label','1970-01-01T00:00:01Z');
                INSERT INTO group_post_reservations VALUES ('gone','1970-01-01T00:00:00Z');
                INSERT INTO group_thread_sequences VALUES (99);
                INSERT INTO outbox SELECT status,'draft','','',NULL,'1970-01-01T00:00:00Z'
                    FROM (SELECT 'pending_approval' status UNION SELECT 'sending'
                          UNION SELECT 'approved_sent');
            """)
            self.assertEqual(prune_db(self.path, "groups", 1, False), 2)
            self.assertEqual(prune_db(self.path, "groups", 1, True), 2)
            self.assertEqual(prune_db(self.path, "outbox", 1, True), 1)
            self.assertEqual(db.execute("SELECT body FROM group_messages").fetchall(), [("",), ("stay",)])
            self.assertEqual(db.execute("SELECT * FROM group_thread_sequences").fetchone(), (99,))
            self.assertEqual(db.execute("SELECT count(draft_body) FROM outbox").fetchone(), (2,))
            self.assertNotIn(b"gone", self.path.read_bytes())

    def test_audit_fails_closed_and_retains_boundary(self):
        old = b'{"timestamp":"1970-01-01T00:00:00Z"}\n'
        keep = b'{"timestamp":"1970-01-01T00:00:01Z"}\n'
        self.path.write_bytes(old + b"broken")
        with self.assertRaises(ValueError):
            prune_audit(self.path, 1, True)
        self.assertEqual(self.path.read_bytes(), old + b"broken")
        self.path.write_bytes(old + keep)
        self.assertEqual(prune_audit(self.path, 1, False), 1)
        self.assertEqual(self.path.read_bytes(), old + keep)
        self.assertEqual(prune_audit(self.path, 1, True), 1)
        self.assertEqual(self.path.read_bytes(), keep)

    def test_no_plaintext_fallback(self):
        result = subprocess.run([sys.executable, TOOL, self.root, self.root, "run",
                                 "touch", self.path], stderr=subprocess.DEVNULL)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.path.exists())

    @unittest.skipUnless(os.getenv("WAA_TEST_FUSE") == "1", "requires Linux FUSE")
    def test_restart_recovery_rotation_and_corruption(self):
        mount = self.root / "open"
        mount.mkdir(mode=0o700)
        cipher = self.root / "encrypted"
        key = self.root / "pass"
        other = self.root / "other"
        marker = b"synthetic-sentinel-435628"

        def crypt(keyfile, *args):
            return subprocess.run(["gocryptfs", "-q", "-passfile", keyfile, *args],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode

        def unmount():
            subprocess.run(["fusermount3", "-u", mount], check=True)

        def clean():
            if mount.is_mount():
                unmount()
        self.addCleanup(clean)

        def init(backing, password):
            password.touch(mode=0o600)
            password.write_text(os.urandom(32).hex())
            backing.mkdir(mode=0o700)
            self.assertEqual(crypt(password, "-init", backing), 0)

        init(cipher, key)
        self.assertNotEqual(crypt(other, cipher, mount), 0)
        other.write_text(os.urandom(32).hex())
        self.assertNotEqual(crypt(other, cipher, mount), 0)
        self.assertFalse(mount.is_mount())
        self.assertEqual(crypt(key, cipher, mount), 0)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE sent(id,envelope,sent_at)")
            db.executemany("INSERT INTO sent VALUES(?,?,?)", [(1, marker, 999), (2, marker, 1000)])
            db.commit()
        self.path.chmod(0o600)
        (mount / "state").mkdir(mode=0o700)
        dest = mount / "history"
        shutil.copy2(self.path, dest)
        self.assertEqual(prune_db(dest, "sent", 1, True), 1)
        subprocess.run([sys.executable, TOOL, cipher, mount, "run", "test", "-f", "history"],
                       check=True)
        unmount()
        self.assertNotIn(marker, b"".join(p.read_bytes() for p in cipher.rglob("*") if p.is_file()))
        backup = self.root / "backup"
        shutil.copytree(cipher, backup)
        restored = self.root / "restored"
        shutil.copy2(key, restored)
        self.assertEqual(crypt(restored, backup, mount), 0)
        with closing(sqlite3.connect(dest)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            self.assertEqual(db.execute("SELECT * FROM sent").fetchall(), [(2, marker, 1000)])
        rotated = self.root / "rotated"
        new = self.root / "new"
        init(rotated, new)
        second = self.root / "second"
        second.mkdir(mode=0o700)
        self.assertEqual(crypt(new, rotated, second), 0)
        try:
            shutil.copy2(dest, second / "history")
            self.assertEqual(dest.read_bytes(), (second / "history").read_bytes())
        finally:
            subprocess.run(["fusermount3", "-u", second], check=True)
        unmount()
        self.assertNotEqual(crypt(key, rotated, mount), 0)
        data = max(backup.iterdir(), key=lambda p: p.stat().st_size)
        damaged = bytearray(data.read_bytes())
        damaged[-1] ^= 1
        data.write_bytes(damaged)
        self.assertEqual(crypt(restored, backup, mount), 0)
        with self.assertRaises(OSError):
            dest.read_bytes()
        unmount()


if __name__ == "__main__":
    unittest.main()
