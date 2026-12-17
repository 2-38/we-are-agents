import hashlib
import io
import json
from email.message import Message
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import check

COMMIT = "a" * 40
ARCHIVE = "b" * 64
BODY = b"sample"


def manifest(paths=check.CURRENT):
    return dict(schema=1, repository=check.REPO, commit=COMMIT, sha256=ARCHIVE,
                source=f"{check.BASE}/tree/{COMMIT}/hosted", signed=True, run="1", attempt="2",
                actions=f"{check.BASE}/actions/runs/1/attempts/2",
                attestations=f"{check.BASE}/attestations/sha256:{ARCHIVE}",
                artifact="/_deploy/artifact", bundle="/_deploy/bundle",
                files=dict.fromkeys(paths, hashlib.sha256(BODY).hexdigest()))


def probe(data, end=None, body=BODY, main=COMMIT, expected=ARCHIVE):
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    responses = iter([raw, raw if end is None else end])

    def fetch(path):
        if path == check.MANIFEST:
            return next(responses)
        if path not in check.CURRENT:
            raise AssertionError
        return body if path == "/guide" else BODY

    with patch.object(check, "get", side_effect=fetch) as get:
        result = check.delivery(main, expected)
        count = get.call_count
    return result, check.outcome(result, check.tunnel(None)), count


class Delivery(unittest.TestCase):
    def test_generations(self):
        for paths, n in [(check.OLD, 10), (check.INTERMEDIATE, 12), (check.CURRENT, 14)]:
            result, code, count = probe(manifest(paths))
            self.assertEqual((result["status"], count), ("consistent", n + 2))
            self.assertEqual(code, int(n != 14))
            self.assertFalse(result["signature_verified"])

    def test_independent_comparisons(self):
        result, code, _ = probe(manifest(), main="c" * 40)
        self.assertEqual((code, result["status"], result["archive_claim_match"]), (1, "consistent", True))
        result, code, _ = probe(manifest(), expected="d" * 64)
        self.assertEqual((code, result["main_match"], result["archive_claim_match"]), (1, True, False))
        data = manifest()
        for key in ("artifact", "bundle", "actions", "attestations", "run", "attempt"):
            del data[key]
        data["signed"] = False
        self.assertEqual(probe(data)[1], 1)

    def test_invalid_before_assets(self):
        raw = json.dumps(manifest()).encode()
        for data in [raw.replace(b'{', b'{"schema":1,', 1),
                     raw.replace(b'"files": {', b'"files": {"/":"x",'),
                     dict(manifest(), schema=True), dict(manifest(), run="01"),
                     dict(manifest(), signed="true"), dict(manifest(), commit="f"),
                     dict(manifest(), source="https://example.invalid"),
                     dict(manifest(), repository="other"), dict(manifest(), files={"/": "x"}),
                     manifest(check.CURRENT[:-1]), manifest(check.OLD + ("//other", "/agent")),
                     b"null", b"\xff"]:
            result, code, count = probe(data)
            self.assertEqual((result["status"], code, count), ("invalid_manifest", 2, 1))

    def test_switch_and_partial(self):
        self.assertEqual(probe(manifest(), end=b"changed")[0]["status"], "changed")
        self.assertEqual(probe(manifest(), body=b"changed")[0]["status"], "mismatch")

    @patch("check.http.client.HTTPSConnection")
    def test_http(self, https):
        conn = https.return_value
        with self.assertRaises(check.Invalid):
            check.get("//other")
        https.assert_not_called()
        for status, headers, body in [(302, {"Location": "https://example.invalid"}, BODY),
                                      (206, {}, BODY), (200, {"Content-Length": "20"}, BODY),
                                      (200, {"Content-Encoding": "gzip"}, BODY),
                                      (200, {}, b"x" * 16385)]:
            response = io.BytesIO(body)
            response.headers, response.status = Message(), status
            for name, value in headers.items():
                response.headers[name] = value
            conn.getresponse.return_value = response
            with self.assertRaises(check.Invalid):
                check.get(check.MANIFEST)
            self.assertEqual(https.call_args.args, ("weareagents.2-38.com",))
            conn.request.assert_called_once_with("GET", check.MANIFEST, headers={
                "Cache-Control": "no-cache", "Accept-Encoding": "identity"})
            conn.reset_mock()

    @patch("check.get", side_effect=TimeoutError("sensitive"))
    @patch("sys.argv", ["check", "--main", COMMIT, "--json", "--db", "/missing/sensitive"])
    @patch("sys.stdout", new_callable=io.StringIO)
    def test_safe_output(self, stdout, _):
        self.assertEqual(check.main(), 2)
        self.assertNotIn("sensitive", stdout.getvalue())
        self.assertEqual(json.loads(stdout.getvalue())["delivery"]["status"], "timeout")


class Tunnel(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "sample?data"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.execute("""CREATE TABLE cloudflared_samples(
            ts_epoch_secs INTEGER, total_requests INTEGER, request_errors INTEGER,
            ha_connections INTEGER, sample_id TEXT PRIMARY KEY, concurrent_requests INTEGER)""")

    def read(self, *rows):
        self.db.executemany("""INSERT INTO cloudflared_samples
            (ts_epoch_secs,total_requests,request_errors,ha_connections) VALUES (?,?,?,?)""", rows)
        self.db.commit()
        before = check.snapshot(self.path)
        with patch("check.time.time", return_value=1000):
            result = check.tunnel(self.path)
        self.assertEqual(check.snapshot(self.path), before)
        return result

    def test_freshness(self):
        self.assertEqual(self.read()["status"], "empty")
        older = self.read((100, 3, 1, 2))
        self.assertEqual((older["reported_time"], older["counters"]), ("stale", "insufficient"))
        recent = self.read((999, 5, 1, 2))
        self.assertEqual((recent["collector_freshness"], recent["reported_time"]), ("unknown", "recent"))
        self.assertTrue(recent["gap"])
        self.assertEqual((recent["request_delta"], recent["error_delta"]), (2, 0))
        self.assertEqual(check.outcome(probe(manifest())[0], recent), 3)
        self.assertEqual(self.read((1001, 7, 2, 2))["reported_time"], "future")

    def test_reset_and_ambiguity(self):
        result = self.read((900, 4, 2, 0), (960, 5, 0, 1))
        self.assertTrue(result["zero_connections"])
        self.assertEqual(result["counters"], "reset")
        self.assertNotIn("error_delta", result)
        self.assertEqual(self.read((960, 1, 0, 1))["counters"], "ambiguous")

    def test_no_side_effects(self):
        absent = self.path.with_name("absent")
        self.assertEqual(check.tunnel(absent)["status"], "unavailable")
        self.assertFalse(absent.exists())

    def test_wal_only_update(self):
        self.read((900, 1, 0, 1))
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA wal_autocheckpoint=0")
        prior = self.path.read_bytes()
        self.db.execute("INSERT INTO cloudflared_samples VALUES (960,2,1,0,NULL,0)")
        self.db.commit()
        self.assertEqual(self.db.execute("SELECT max(ts_epoch_secs) FROM cloudflared_samples").fetchone(), (960,))
        self.assertEqual(self.path.read_bytes(), prior)
        self.assertGreater(Path(str(self.path) + "-wal").stat().st_size, 0)
        with patch("check.sqlite3.connect") as connect:
            self.assertEqual(check.tunnel(self.path), {"status": "unavailable", "reason": "wal_present"})
            connect.assert_not_called()

    def test_unstable(self):
        with patch("check.snapshot", side_effect=[1, 2]):
            self.assertEqual(check.tunnel(self.path)["reason"], "file_changed")
        Path(str(self.path) + "-journal").touch()
        self.assertEqual(check.tunnel(self.path)["reason"], "journal_present")
