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

    def fetch(path, *, named=False):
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
        for paths, n in [(check.OLD, 10), (check.INTERMEDIATE, 12), (check.POPPY, 14),
                         (check.FONTS, 17), (check.CURRENT, 19)]:
            result, code, count = probe(manifest(paths))
            self.assertEqual((result["status"], count), ("consistent", n * 2 + 2))
            self.assertEqual(code, int(n != 19))
            self.assertFalse(result["signature_verified"])

    def test_registration_assets(self):
        self.assertEqual(set(check.CURRENT) - set(check.FONTS), {"/SKILL.md", "/llms.txt"})
        for path in ("/SKILL.md", "/llms.txt"):
            self.assertEqual(probe(manifest(check.FONTS + (path,)))[0]["status"],
                             "invalid_manifest")
            data = manifest()
            data["files"][path] = "a" * 64
            result, code, _ = probe(data)
            self.assertEqual((result["generation"], result["status"], code),
                             ("current", "mismatch", 2))
            for report in result["profiles"].values():
                self.assertEqual(report["issues"], {path: "sha256_mismatch"})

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

    def test_header_dependent_html_is_not_success(self):
        html = {"/", "/guide", "/verify"}

        def fetch(path, *, named=False):
            if path == check.MANIFEST:
                return json.dumps(manifest(check.OLD)).encode()
            return b"changed" if not named and path in html else BODY

        with patch("check.get", side_effect=fetch):
            result = check.delivery(COMMIT, ARCHIVE)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["generation"], "legacy")
        self.assertTrue(result["main_match"] and result["archive_claim_match"])
        self.assertEqual(result["profiles"]["release"], {"matched": 10, "issues": {}})
        self.assertEqual(result["profiles"]["identity"],
                         {"matched": 7, "issues": dict.fromkeys(html, "sha256_mismatch")})
        self.assertEqual(check.outcome(result, check.tunnel(None)), 2)

    @patch("check.http.client.HTTPSConnection")
    def test_release_headers(self, https):
        conn = https.return_value
        response = io.BytesIO(BODY)
        response.status, response.headers = 200, Message()
        conn.getresponse.return_value = response
        self.assertEqual(check.get("/", named=True), BODY)
        conn.putrequest.assert_called_once_with("GET", "/", skip_accept_encoding=True)
        self.assertEqual([call.args for call in conn.putheader.call_args_list],
                         [("User-Agent", "WAA-Release-Check/1.0"), ("Accept", "*/*")])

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

        self.db.execute("CREATE INDEX idx_cloudflared_samples_ts ON cloudflared_samples(ts_epoch_secs)")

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


class Latest(unittest.TestCase):
    def latest(self, changes=None):
        project = {"id": 1459502498, "full_name": check.REPO, "default_branch": "main"}
        ref = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": COMMIT}}
        calls = [project, ref, project, ref]
        if changes:
            calls[changes[0]] = changes[1]
        responses = iter(calls)

        def fetch(path, *, named=False):
            if path in (check.PROJECT, check.REF):
                obj = next(responses)
                if isinstance(obj, Exception):
                    raise obj
                return json.dumps(obj).encode()
            if path == check.MANIFEST:
                return json.dumps(manifest()).encode()
            return BODY

        with patch("check.get", side_effect=fetch):
            return check.delivery(None, None)

    def test_matching_and_changed_tip(self):
        result = self.latest()
        self.assertEqual(check.outcome(result, check.tunnel(None)), 0)
        change = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": "e" * 40}}
        for index, data, reason in [
            (3, change, "changed"), (0, {"id": 1}, "unavailable"),
            (2, {"id": 1459502498, "full_name": check.REPO, "default_branch": "other"}, "unavailable"),
            (1, OSError("sensitive"), "unavailable"), (3, check.RateLimit(), "rate_limited_or_denied")
        ]:
            result = self.latest((index, data))
            self.assertEqual(result["main_source"], reason)
            self.assertNotIn("main_match", result)
            self.assertEqual(check.outcome(result, check.tunnel(None)), 2)

    @patch("check.http.client.HTTPSConnection")
    def test_anonymous_fixed_api(self, https):
        for status in (403, 429, 301):
            conn = https.return_value
            response = io.BytesIO()
            response.status = status
            response.headers = Message()
            conn.getresponse.return_value = response
            with self.assertRaises(check.Invalid if status == 301 else check.RateLimit):
                check.get(check.REF)
            self.assertEqual(https.call_args.args, ("api.github.com",))
            verb, path = conn.request.call_args.args
            self.assertEqual(verb, "GET")
            self.assertRegex(path, r"^/repos/kandotrun/we-are-agents/git/ref/heads/main\?_waa=[0-9]+$")
            self.assertEqual(set(conn.request.call_args.kwargs["headers"]),
                             {"User-Agent", "Cache-Control", "Accept-Encoding"})


class Live(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).resolve() / "sample"
        self.write("CREATE TABLE cloudflared_samples(ts_epoch_secs,total_requests,request_errors,ha_connections)")
        self.write("CREATE INDEX idx_cloudflared_samples_ts ON cloudflared_samples(ts_epoch_secs)")
        self.write("INSERT INTO cloudflared_samples VALUES (900,3,0,1)")

    def write(self, sql):
        with check.closing(sqlite3.connect(self.path, timeout=0)) as db:
            db.executescript(sql)

    def interval(self, action):
        with patch("check.time.sleep", side_effect=lambda _: action()), patch("check.time.time", return_value=1000):
            return check.tunnel(self.path, 75)

    def test_idle_and_recovery(self):
        with patch("check.sqlite3.connect", wraps=sqlite3.connect) as connect:
            self.assertEqual(self.interval(lambda: self.path.touch())["observation"], "no_addition")
            self.assertEqual(connect.call_count, 2)
            for call in connect.call_args_list:
                self.assertTrue(call.args[0].endswith("?mode=ro"))
        self.assertEqual(self.interval(lambda: self.write(
            "INSERT INTO cloudflared_samples VALUES (900,3,0,1)"))["observation"], "ambiguous")
        self.assertEqual(self.interval(lambda: self.write(
            "DELETE FROM cloudflared_samples"))["observation"], "ambiguous")
        result = self.interval(lambda: self.write("INSERT INTO cloudflared_samples VALUES (100,1,1,0)"))
        self.assertEqual((result["observation"], result["reported_time"]), ("added", "stale"))
        self.assertEqual(check.outcome(probe(manifest())[0], result), 3)

    def test_rotation_and_removal(self):
        result = self.interval(lambda: self.write(
            "DELETE FROM cloudflared_samples; INSERT INTO cloudflared_samples VALUES (960,4,0,1)"))
        self.assertEqual((result["observation"], result["removed"]), ("added", True))
        self.assertEqual(self.interval(lambda: self.path.unlink())["observation"], "unavailable")

    def test_replace(self):
        def replace():
            self.path.rename(self.path.with_name("other"))
            self.write("CREATE TABLE cloudflared_samples(ts_epoch_secs,total_requests,request_errors,ha_connections)")
        self.assertEqual(self.interval(replace)["reason"], "file_changed")

    def test_no_wal_creation(self):
        self.write("PRAGMA journal_mode=WAL")
        self.assertEqual(check.tunnel(self.path, 1)["reason"], "wal_present")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_writer_during_real_wait(self):
        import subprocess
        import sys
        import time
        sleep = time.sleep

        def writer(seconds):
            subprocess.run([sys.executable, "-B", "-c", """
import sqlite3, sys
with sqlite3.connect(sys.argv[1], timeout=0) as db:
    db.execute("INSERT INTO cloudflared_samples VALUES (960,4,0,1)")
""", str(self.path)], check=True)
            sleep(seconds)

        with patch("check.time.sleep", side_effect=writer), patch("check.time.time", return_value=1000):
            result = check.tunnel(self.path, 1)
        self.assertEqual(result["observation"], "added")
        self.assertEqual(check.outcome(probe(manifest())[0], result), 0)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_busy_then_recovered(self):
        import subprocess
        import sys
        with subprocess.Popen([sys.executable, "-B", "-c", """
import sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=0)
db.execute("BEGIN EXCLUSIVE")
print("ready", flush=True)
sys.stdin.readline()
db.close()
""", str(self.path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as writer:
            self.assertEqual(writer.stdout.readline(), b"ready\n")
            with patch("check.time.sleep") as sleep:
                self.assertEqual(check.tunnel(self.path, 1)["reason"], "busy")
                sleep.assert_not_called()
            writer.communicate(input=b"done\n", timeout=3)
        self.assertEqual(self.interval(lambda: self.write(
            "INSERT INTO cloudflared_samples VALUES (960,4,0,1)"))["observation"], "added")

    def fill(self, n):
        self.write(f"""
          DELETE FROM cloudflared_samples;
          WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<{n})
          INSERT INTO cloudflared_samples SELECT i*60,i,0,1 FROM seq;
        """)

    def test_large_history(self):
        for n in (50001, 259200):
            self.fill(n)
            with patch("check.WINDOW", 512):
                result = self.interval(lambda: self.write(
                    f"INSERT INTO cloudflared_samples VALUES ({60*n+60},{n+1},0,1)"))
            self.assertTrue(result["windowed"])
            self.assertFalse(result["removed"])
            self.assertEqual(result["observation"], "added")
            # Deleting a recent row brings an older row into this window.
            result = self.interval(lambda: self.write(
                f"DELETE FROM cloudflared_samples WHERE ts_epoch_secs={60*n}"))
            self.assertEqual(result["observation"], "ambiguous")
            self.assertTrue(result["removed"])

    def test_boundary_ties_and_missing_index(self):
        self.fill(600)
        self.write("UPDATE cloudflared_samples SET ts_epoch_secs=600")
        result = self.interval(lambda: self.write("INSERT INTO cloudflared_samples VALUES (600,901,0,1)"))
        self.assertEqual(result["observation"], "ambiguous")
        self.write("DROP INDEX idx_cloudflared_samples_ts")
        self.assertEqual(check.tunnel(self.path, 1)["reason"], "index_missing")

    @patch("check.delivery", side_effect=AssertionError)
    @patch("check.http.client.HTTPSConnection", side_effect=AssertionError)
    @patch("sys.stdout", new_callable=io.StringIO)
    def test_tunnel_only(self, stdout, *_):
        args = ["check", "--tunnel-only", "--db", str(self.path), "--observe", "1", "--json"]
        with patch("sys.argv", args), patch("check.time.sleep"):
            self.assertEqual(check.main(), 3)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["delivery"], {"status": "skipped"})
        self.assertEqual(result["tunnel"]["observation"], "no_addition")
        self.assertNotIn(str(self.path), stdout.getvalue())
