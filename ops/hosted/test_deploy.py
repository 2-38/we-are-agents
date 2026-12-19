"""Synthetic tests. Never contact service managers, public hosts or real state."""

import io
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.request
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

import activate as a
import policy as p
import receiver as r
import inspect_release as audit


class Deployment(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = base = Path(temp.name)

        def replace(module, **changes):
            mock = patch.multiple(module, **changes)
            mock.start()
            self.addCleanup(mock.stop)

        replace(p, PUBLIC=base, QUEUE=base, CONF=base)
        replace(
            a,
            CURRENT=base / "app",
            RELEASES=base / "releases",
            DRAIN=base / "drain",
            CHECKING=base / "drain.checking",
            TRANSACTION=base / "switch.json",
        )
        replace(audit, STATE=base, DB=base / "db")
        self.origin = "https://unit.invalid"
        (base / "origin").write_text(self.origin)
        (base / "trusted-workflow.yml").write_bytes(b"trusted")
        a.RELEASES.mkdir()
        self.old = a.RELEASES / "old"
        self.old.mkdir()
        self.new = a.RELEASES / "new"
        self.new.mkdir()
        self.first = dict(signed=True, commit="a" * 40, sha256="1" * 64, run="7", attempt="2")
        self.info = dict(signed=True, commit="b" * 40, sha256="2" * 64, run="8", attempt="1")
        a.atomic(self.old / "waa-build.json", self.first)
        a.link(a.CURRENT, self.old)
        with closing(sqlite3.connect(audit.DB)) as db, db:
            db.execute("create table original (value integer)")
        self.actions = []

        def user(uid, cmd, *args):
            if cmd in ("backup", "restore"):
                self.assertEqual(uid, audit.APP)
                audit.db_copy(args[0], cmd == "restore")
            if cmd == "empty":
                return b"empty\n"

        replace(
            a,
            child=user,
            service=lambda *args: self.actions.append(args[0]),
            check_health=lambda *args: None,
        )

    def test_issuer_replay(self):
        secret = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        keys = {
            "keys": [
                dict(json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(secret.public_key())), kid="key")
            ]
        }
        now = int(time.time())
        payload = dict(
            iss=p.ISSUER,
            aud=self.origin,
            sub="unit",
            iat=now,
            exp=now + 300,
            nbf=now,
            jti="unique",
            sha="a" * 40,
            run_id="1",
            run_attempt="2",
            repository=p.REPO,
            repository_id=p.REPO_ID,
            repository_owner_id=p.OWNER_ID,
            ref=p.REF,
            event_name="push",
            workflow_ref=p.SIGNER,
            workflow_sha="a" * 40,
            runner_environment="github-hosted",
        )

        def auth(**kwargs):
            value = jwt.encode(payload | kwargs, secret, headers={"kid": "key"}, algorithm="RS256")
            return r.authenticate(value, keys, self.origin)

        claims = auth()
        r.consume(claims, self.home / "nonces")
        with self.assertRaises(sqlite3.IntegrityError):
            r.consume(claims, self.home / "nonces")
        for key in (
            "iss",
            "aud",
            "sha",
            "repository_id",
            "repository_owner_id",
            "workflow_ref",
            "workflow_sha",
            "runner_environment",
            "repository",
            "ref",
            "event_name",
        ):
            with self.assertRaises((ValueError, jwt.PyJWTError)):
                auth(**{key: "other"})
        with self.assertRaises(jwt.PyJWTError):
            auth(exp=now - 1)

    def test_online_gate(self):
        commit = self.info["commit"]
        repo = dict(full_name=p.REPO, id=p.REPO_ID, owner={"id": p.OWNER_ID})
        run = dict(
            id=8,
            repository=repo,
            head_branch="main",
            event="push",
            head_sha=commit,
            path=p.FLOW,
            status="in_progress",
            run_attempt=1,
        )
        checks = [
            dict(run, path=f".github/workflows/{name}.yml", conclusion="success")
            for name in ("ci", "hosted")
        ]
        tip = {"sha": commit}

        def api(path):
            if path.startswith("git/"):
                return {"object": tip}
            return run if path.endswith("/8") else {"workflow_runs": checks}

        with patch.object(p, "api", api), patch.object(p, "fetch", return_value=b"trusted"):
            p.check_run(commit, "8", "1")
            for obj, key, value in (
                (tip, "sha", "c" * 40),
                (run, "run_attempt", 2),
                (repo, "id", "9"),
                (checks[0], "conclusion", "failure"),
                (run, "status", "completed"),
            ):
                with patch.dict(obj, {key: value}), self.assertRaises(ValueError):
                    p.check_run(commit, "8", "1")
            with patch.object(p, "fetch", return_value=b"changed"), self.assertRaises(ValueError):
                p.check_run(commit, "8", "1")

    def test_paths_and_size(self):
        for name, kind in (
            ("../outside", tarfile.REGTYPE),
            ("/outside", tarfile.REGTYPE),
            ("symlink", tarfile.SYMTYPE),
            ("fifo", tarfile.FIFOTYPE),
            ("waa-build.json", tarfile.REGTYPE),
        ):
            path = self.home / "archive"
            with tarfile.open(path, "w:gz") as archive:
                for key in ("server.mjs", "bin/node", name):
                    entry = tarfile.TarInfo(key)
                    if key == name:
                        entry.type = kind
                    archive.addfile(entry, io.BytesIO())
            with self.assertRaises(ValueError):
                a.unpack(path, self.new)
            for item in ("server.mjs", "bin/node"):
                (self.new / item).unlink()
        with self.assertRaises(ValueError):
            a.split((p.BUNDLE + 1).to_bytes(4, "big") + b"x", self.new)

    def test_verified_layout_and_pre_font_rollback(self):
        for name in ("channel.js", "client.mjs", "index.html", "app.js", "style.css", "vault.js",
                     "node_modules/qrcode-generator/dist/qrcode.js",
                     "node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js"):
            path = self.old / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(name)
        (self.old / "guide.html").write_text(
            '<title>Guide</title><template id="participantPage">join</template>'
            '<template id="poppySkill">---\nname: unit\ndescription: test\n---</template>'
        )

        def responses(brand, count):
            assets = audit.expected_assets(self.old, self.origin)
            self.assertIn(f"<title>{brand}</title>".encode(), assets["/agent"])
            self.assertEqual(json.loads(assets["/.well-known/poppy.json"])["organization"]["name"], brand)
            assets["/verify"] = b"verify"
            self.assertEqual(len(assets), count)
            files = {path: p.digest(body) for path, body in assets.items()}
            assets["/.well-known/waa-build.json"] = json.dumps(dict(self.first, files=files)).encode()
            return assets

        with patch.object(audit, "web", side_effect=lambda path, external: served[path]):
            old = served = responses("We Are Agents", 14)
            audit.check_web(self.old, False)
            fonts = self.old / "fonts"
            fonts.mkdir()
            with self.assertRaises(FileNotFoundError):
                audit.check_web(self.old, False)
            for name in ("Geist-Variable.woff2", "GeistMono-Variable.woff2", "OFL.txt"):
                (fonts / name).write_text(name)
            with self.assertRaises(ValueError):
                audit.check_web(self.old, False)
            served = responses("WeAreAgents", 17)
            audit.check_web(self.old, True)
            served["/fonts/Geist-Variable.woff2"] = b"modified"
            with self.assertRaises(ValueError):
                audit.check_web(self.old, True)
            guide = self.old / "guide.html"
            original = guide.read_bytes()
            guide.write_bytes(original + b'<template id="registrationSkill">@@ORIGIN@@ @@DIGEST@@</template>')
            with self.assertRaises(ValueError):
                audit.expected_assets(self.old, self.origin)
            guide.write_bytes(guide.read_bytes() + b'<template id="agentIndex">@@ORIGIN@@/SKILL.md</template>')
            served = responses("WeAreAgents", 19)
            self.assertEqual(served["/llms.txt"], (self.origin + "/SKILL.md").encode())
            self.assertEqual(served["/SKILL.md"], self.origin.encode() + b" " +
                             p.digest(served["/waa-session.mjs"]).encode())
            audit.check_web(self.old, True)
            served["/SKILL.md"] = b"modified"
            with self.assertRaises(ValueError):
                audit.check_web(self.old, True)
            guide.write_bytes(original)
            fonts.rename(self.home / "removed")
            served = old
            audit.check_web(self.old, True)

    def test_same_bytes_updates_only_provenance(self):
        info = self.info | {"sha256": self.first["sha256"]}
        a.switch("8-1", info, self.home / "archive", self.old, {})
        self.assertEqual(json.loads((self.old / "waa-build.json").read_bytes()), info)
        self.assertFalse(self.actions)
        self.assertFalse(a.DRAIN.exists())
        a.newer(info, dict(info, attempt="2"))
        for invalid in (
            self.first,
            info,
            dict(info, sha256="3" * 64, attempt="2"),
            dict(info, commit="f" * 40, attempt="2"),
        ):
            with self.assertRaises(ValueError):
                a.newer(info, invalid)

    def test_stale_after_drain(self):
        with (
            patch.object(a, "child", side_effect=[b"empty\n", ValueError()]),
            self.assertRaises(ValueError),
        ):
            a.switch("8-1", self.info, self.home, self.new, {})
        self.assertFalse(a.DRAIN.exists())
        self.assertEqual(a.CURRENT.resolve(), self.old)
        self.assertEqual(self.actions, ["kill"])

    def test_rollback_and_wal(self):
        def health(path, external):
            if external:
                self.assertEqual(path, self.new)
                with closing(sqlite3.connect(audit.DB)) as db, db:
                    db.execute("pragma journal_mode=wal")
                    db.execute("drop table original")
                raise ValueError()

        with patch.object(a, "check_health", health), self.assertRaises(ValueError):
            a.switch("8-1", self.info, self.home, self.new, {})
        self.assertEqual(a.CURRENT.resolve(), self.old)
        self.assertFalse((self.home / "current").is_symlink())
        self.assertFalse(any(file.exists() for file in (a.CHECKING, a.DRAIN, a.TRANSACTION)))
        self.assertEqual(self.actions, ["kill", "kill", "stop", "start", "kill", "stop", "start", "kill"])
        with closing(sqlite3.connect(audit.DB)) as db, db:
            self.assertEqual(db.execute("pragma quick_check").fetchone(), ("ok",))
            db.execute("select * from original")

    def test_private_count(self):
        since = time.time_ns()
        file = self.home / "rooms.json"
        a.atomic(a.DRAIN, "a" * 64)
        with patch.object(audit.time, "sleep"):
            for n in (0, 1):
                status = dict(rooms=n, timestamp=since // 10**6, proof=audit.gate_proof(False))
                a.atomic(file, status)
                self.assertEqual(audit.empty(since), n == 0)
            for invalid in (since // 10**6, since + 10**8, since + 10**20):
                with self.assertRaises(ValueError):
                    audit.empty(invalid)
            a.atomic(a.CHECKING, "b" * 64)
            for invalid in (None, status["proof"], "a" * 64):
                a.atomic(file, dict(status, rooms=0, proof=invalid))
                with self.assertRaises(ValueError):
                    audit.empty(since + 10**20)
            a.atomic(file, dict(status, rooms=0, proof=audit.gate_proof(True)))
            self.assertTrue(audit.empty(since + 10**20))
            a.atomic(a.DRAIN, "c" * 64)
            with self.assertRaises(ValueError):
                audit.empty(since + 10**20)

    def test_unconfirmed_start_keeps_writes_blocked(self):
        with patch.object(a, "observe", side_effect=[True, True, False]), self.assertRaises(ValueError):
            a.switch("8-1", self.info, self.home, self.new, {})
        self.assertTrue(a.CHECKING.exists() and a.TRANSACTION.exists())
        self.assertEqual(self.actions[-1], "stop")
        with self.assertRaises(ValueError):
            a.rollback()
        self.assertFalse((self.home / "deployment-backups/8-1.failed").exists())

    def test_lost_final_proof_stops_without_restoring(self):
        with patch.object(a, "observe", side_effect=[True, True, True, False]), self.assertRaises(ValueError):
            a.switch("8-1", self.info, self.home, self.new, {})
        self.assertEqual(self.actions[-1], "stop")
        self.assertTrue(a.CHECKING.exists())
        self.assertFalse(json.loads(a.TRANSACTION.read_bytes())["closed"])
        self.assertEqual(a.CURRENT.resolve(), self.new)

    def test_replaced_barrier_cannot_authorize_restore(self):
        def fail(path, external):
            if external:
                a.atomic(a.CHECKING, "c" * 64)
                raise ValueError()

        with patch.object(a, "check_health", fail), self.assertRaises(ValueError):
            a.switch("8-1", self.info, self.home, self.new, {})
        self.assertTrue(a.TRANSACTION.exists())
        self.assertEqual(self.actions[-1], "stop")
        self.assertFalse((self.home / "deployment-backups/8-1.failed").exists())

    def test_barrier_survives_uncertain_journal_removal(self):
        original = a.sync_dir

        def fail(path):
            if path == p.PUBLIC and not a.TRANSACTION.exists() and a.CHECKING.exists() and a.CURRENT.resolve() == self.new:
                raise OSError()
            original(path)

        with patch.object(a, "sync_dir", fail), self.assertRaises(OSError):
            a.switch("8-1", self.info, self.home, self.new, {})
        self.assertTrue(a.CHECKING.exists())
        self.assertFalse(a.TRANSACTION.exists())
        a.rollback()
        self.assertFalse(a.CHECKING.exists())
        self.assertEqual(a.CURRENT.resolve(), self.new)

    def test_result_failure_cannot_restore_after_reopening(self):
        (self.home / "archives").mkdir()
        (self.home / "results").mkdir()
        (self.home / "request").write_bytes(b"b" * 40 + b" 8 1\n" + (2).to_bytes(4, "big") + b"{}data")
        atomic = a.atomic

        def fail(path, data):
            if path.parent == self.home / "results":
                self.assertFalse(a.TRANSACTION.exists() or a.CHECKING.exists())
                with closing(sqlite3.connect(audit.DB)) as db, db:
                    db.execute("insert into original values(1)")
                raise OSError()
            atomic(path, data)

        with (
            patch.object(a, "prepare", side_effect=lambda src, path: path.mkdir() or {}),
            patch.object(a, "atomic", fail),
            self.assertRaises(OSError),
        ):
            a.main()
        a.main()
        with closing(sqlite3.connect(audit.DB)) as db:
            self.assertEqual(db.execute("select * from original").fetchall(), [(1,)])

    def test_loopback_download(self):
        a.link(self.home / "current", self.old)
        (self.old / "bundle.json").write_bytes(b"public")
        with r.Server(("127.0.0.1", 0), r.Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:

                def get(name):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{server.server_port}/_deploy/" + name,
                        headers={"Host": "unit.invalid"},
                    )
                    with urllib.request.urlopen(req) as response:
                        return response.read()

                self.assertEqual(get("bundle"), b"public")
                for name in ("status", "request", "../origin", "bundle?query"):
                    with self.assertRaises(urllib.error.HTTPError) as failure:
                        get(name)
                    failure.exception.close()
            finally:
                server.shutdown()
                thread.join()

    def test_signed_run_binding(self):
        invocation = f"https://github.com/{p.REPO}/actions/runs/8/attempts/1"
        cert = dict(
            issuer=p.ISSUER,
            buildTrigger="push",
            runnerEnvironment="github-hosted",
            sourceRepositoryRef=p.REF,
            sourceRepositoryIdentifier=p.REPO_ID,
            sourceRepositoryOwnerIdentifier=p.OWNER_ID,
            sourceRepositoryDigest="b" * 40,
            buildSignerDigest="b" * 40,
            runInvocationURI=invocation,
            buildSignerURI="https://github.com/" + p.SIGNER,
        )
        statement = dict(
            predicateType="https://slsa.dev/provenance/v1",
            subject=[{"digest": {"sha256": "2" * 64}}],
            predicate={"runDetails": {"metadata": {"invocationId": invocation}}},
        )
        verification = [
            {"verificationResult": {"signature": {"certificate": cert}, "statement": statement}}
        ]

        def verify(attempt="1", sha="2" * 64):
            p.signed_identity(verification, "b" * 40, "8", attempt, sha)

        verify()
        for key in cert:
            with patch.dict(cert, {key: "other"}), self.assertRaises(ValueError):
                verify()
        with self.assertRaises(ValueError):
            verify("2")
        with self.assertRaises(ValueError):
            verify(sha="3" * 64)

    def test_promotion(self):
        archive = self.home / "release.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for key in ("server.mjs", "bin/node"):
                entry = tarfile.TarInfo(key)
                entry.size = 4
                tar.addfile(entry, io.BytesIO(b"test"))

        def extract(uid, cmd, path, tmp):
            self.assertEqual((uid, cmd), ("waa-verify", "unpack"))
            return json.dumps(a.unpack(Path(path), Path(tmp))).encode()

        release = a.RELEASES / "fresh"
        from types import SimpleNamespace

        with (
            patch.object(a, "child", extract),
            patch("activate.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())),
        ):
            hashes = a.prepare(archive, release)
            a.check_tree(release, hashes)
            (release / "server.mjs").write_bytes(b"modified")
            with self.assertRaises(ValueError):
                a.prepare(archive, release)

    def test_fresh_github_snapshot(self):
        with patch.object(p, "fetch", return_value=b"{}") as fetch, patch.object(
            p.time, "time_ns", side_effect=[1, 2, 3]
        ):
            p.api("git/ref/heads/main")
            p.api("git/ref/heads/main")
            p.api("actions/runs?event=push")
            urls = [call.args[0] for call in fetch.call_args_list]
            self.assertNotEqual(urls[0], urls[1])
            self.assertTrue(urls[2].endswith("?event=push&_waa=3"))
