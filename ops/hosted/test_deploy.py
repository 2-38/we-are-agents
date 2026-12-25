"""Synthetic tests. Never contact service managers, public hosts or real state."""

import fcntl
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
import entry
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
        self.assertEqual(p.REPO, "2-38/we-are-agents")
        self.assertEqual(p.REPO_ID, "1459502498")
        self.assertEqual(p.OWNER_ID, "79746996")
        self.assertEqual(p.SIGNER, "2-38/we-are-agents/.github/workflows/hosted-deploy.yml@refs/heads/main")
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

    def _seed_generation(self, run, attempt="1", tag=None, status="success", signed=True, with_build=True):
        archives = self.home / "archives"
        results = self.home / "results"
        archives.mkdir(exist_ok=True)
        results.mkdir(exist_ok=True)
        job = f"{run}-{attempt}"
        seed = (tag or job).encode()
        sha = p.digest(seed)
        commit = p.digest(b"commit-" + seed)[:40]
        release = a.RELEASES / sha[:12]
        release.mkdir(exist_ok=True)
        (release / "server.mjs").write_bytes(b"server")
        if with_build:
            info = (
                dict(signed=True, commit=commit, sha256=sha, run=str(run), attempt=str(attempt))
                if signed
                else dict(signed=False, commit=commit, sha256=sha)
            )
            a.atomic(release / "waa-build.json", info)
        archive = archives / job
        archive.mkdir(exist_ok=True)
        (archive / "bundle.json").write_bytes(b"{}")
        (archive / "waa-hosted.tar.gz").write_bytes(seed)
        if status is not None:
            record = {"status": status, "commit": commit}
            if status == "success":
                record["sha256"] = sha
            a.atomic(results / job, record)
        return release, archive, sha, commit

    def test_prune_keeps_active_and_recent_successful_generations_idempotently(self):
        gens = [self._seed_generation(100 + i) for i in range(1, 8)]
        failed_rel, failed_arch, _, _ = self._seed_generation(199, status="failure")
        orphan_rel, orphan_arch, _, _ = self._seed_generation(198, status=None, with_build=False)
        unsigned_rel, _, _, _ = self._seed_generation(1, status=None, signed=True)
        # Convert the extra entry to an old unsigned bootstrap release without an archive.
        unsigned_sha = p.digest(b"bootstrap")
        unsigned_dir = a.RELEASES / unsigned_sha[:12]
        unsigned_dir.mkdir()
        a.atomic(unsigned_dir / "waa-build.json", dict(signed=False, commit="c" * 40, sha256=unsigned_sha))

        active_rel, active_arch, _, _ = gens[-1]
        a.link(a.CURRENT, active_rel)
        a.link(self.home / "current", active_arch)

        summary = a.prune()
        expected_rels = sorted(r.name for r, _, _, _ in gens[-a.RETENTION :])
        expected_archs = sorted(ar.name for _, ar, _, _ in gens[-a.RETENTION :])
        self.assertEqual(summary["releases_kept"], expected_rels)
        self.assertEqual(summary["archives_kept"], expected_archs)
        for rel, arch, _, _ in gens[-a.RETENTION :]:
            self.assertTrue(rel.is_dir())
            self.assertTrue(arch.is_dir())
        for rel, arch, _, _ in gens[: -a.RETENTION]:
            self.assertFalse(rel.exists())
            self.assertFalse(arch.exists())
        self.assertFalse(failed_rel.exists())
        self.assertFalse(failed_arch.exists())
        self.assertFalse(orphan_rel.exists())
        self.assertFalse(orphan_arch.exists())
        self.assertFalse(unsigned_rel.exists())
        self.assertFalse(unsigned_dir.exists())
        # Results audit/idempotency records are never deleted.
        self.assertEqual(len(list((self.home / "results").iterdir())), 8)

        second = a.prune()
        self.assertEqual(second["releases_removed"], [])
        self.assertEqual(second["archives_removed"], [])
        self.assertEqual(second["releases_kept"], expected_rels)
        self.assertEqual(second["archives_kept"], expected_archs)

    def test_prune_protects_older_active_current_even_if_outside_top_n(self):
        gens = [self._seed_generation(200 + i) for i in range(1, 8)]
        oldest_rel, oldest_arch, _, _ = gens[0]
        a.link(a.CURRENT, oldest_rel)
        a.link(self.home / "current", oldest_arch)

        summary = a.prune(keep=3)
        expected_rels = sorted([oldest_rel.name, gens[-1][0].name, gens[-2][0].name])
        expected_archs = sorted([oldest_arch.name, gens[-1][1].name, gens[-2][1].name])
        self.assertEqual(summary["releases_kept"], expected_rels)
        self.assertEqual(summary["archives_kept"], expected_archs)
        self.assertTrue(oldest_rel.is_dir() and oldest_arch.is_dir())
        for rel, arch, _, _ in gens[1:-2]:
            self.assertFalse(rel.exists())
            self.assertFalse(arch.exists())

        only_current = a.prune(keep=1)
        self.assertEqual(only_current["releases_kept"], [oldest_rel.name])
        self.assertEqual(only_current["archives_kept"], [oldest_arch.name])
        self.assertTrue(oldest_rel.is_dir() and oldest_arch.is_dir())
        self.assertFalse(gens[-1][0].exists())
        self.assertFalse(gens[-1][1].exists())

    def test_prune_handles_same_bytes_releases(self):
        gens = [self._seed_generation(300 + i, tag=f"v{i}") for i in range(1, 7)]
        # Run 307 reuses the exact bytes of run 306.
        same_rel, same_arch, _, _ = self._seed_generation(307, tag="v6")
        self.assertEqual(same_rel, gens[-1][0])
        a.link(a.CURRENT, same_rel)
        a.link(self.home / "current", same_arch)

        summary = a.prune(keep=5)
        self.assertEqual(len(summary["releases_kept"]), 5)
        self.assertEqual(len(summary["archives_kept"]), 5)
        self.assertIn(same_rel.name, summary["releases_kept"])
        self.assertIn(same_arch.name, summary["archives_kept"])
        self.assertIn(gens[-1][1].name, summary["archives_kept"])
        self.assertFalse(gens[0][0].exists())
        self.assertFalse(gens[0][1].exists())
        self.assertFalse(gens[1][1].exists())
        self.assertTrue(gens[1][0].is_dir())

    def test_prune_rejects_active_transaction_barrier_or_pending_request_and_respects_lock(self):
        gens = [self._seed_generation(400 + i) for i in range(1, 8)]
        a.link(a.CURRENT, gens[-1][0])
        a.link(self.home / "current", gens[-1][1])

        for bad_keep in (0, -1, True):
            with self.assertRaises(ValueError):
                a.prune(keep=bad_keep)

        for guard in (a.TRANSACTION, a.DRAIN, a.CHECKING):
            guard.write_text("{}")
            with self.assertRaises(ValueError):
                a.prune()
            guard.unlink()
            self.assertTrue(gens[0][0].is_dir() and gens[0][1].is_dir())

        (self.home / "request").write_bytes(b"pending")
        with self.assertRaises(ValueError):
            a.prune_locked()
        (self.home / "request").unlink()
        self.assertTrue(gens[0][0].is_dir() and gens[0][1].is_dir())

        # While another holder owns the deployment lock, prune_locked waits and deletes nothing.
        started = threading.Event()
        finished = threading.Event()
        errors = []

        def worker():
            started.set()
            try:
                a.prune_locked()
            except BaseException as exc:
                errors.append(exc)
            finally:
                finished.set()

        with (self.home / "lock").open("a") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX)
            thread = threading.Thread(target=worker)
            thread.start()
            self.assertTrue(started.wait(5))
            self.assertFalse(finished.wait(0.15))
            self.assertTrue(gens[0][0].is_dir() and gens[0][1].is_dir())
            fcntl.flock(holder, fcntl.LOCK_UN)
            thread.join(5)
        self.assertTrue(finished.is_set())
        self.assertEqual(errors, [])
        self.assertFalse(gens[0][0].exists())
        self.assertFalse(gens[0][1].exists())

    def test_prune_ignores_symlinks_non_managed_names_and_nested_symlinks(self):
        gens = [self._seed_generation(500 + i) for i in range(1, 7)]
        a.link(a.CURRENT, gens[-1][0])
        a.link(self.home / "current", gens[-1][1])

        outside = self.home / "outside"
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_text("keep-me")

        # Managed-looking symlinks inside releases/ and archives/ must not be deleted or followed.
        rel_symlink = a.RELEASES / "deadbeef0000"
        rel_symlink.symlink_to(outside)
        arch_symlink = self.home / "archives" / "1-1"
        arch_symlink.symlink_to(outside)

        # Non-managed entries must be left untouched.
        manual_rel = a.RELEASES / "manual-backup"
        manual_rel.mkdir()
        manual_arch = self.home / "archives" / "notes"
        manual_arch.mkdir()

        # Symlinks nested inside doomed old generations must not traverse outside.
        (gens[0][0] / "escape").symlink_to(outside)
        (gens[0][1] / "escape").symlink_to(outside)

        a.prune(keep=5)

        self.assertFalse(gens[0][0].exists())
        self.assertFalse(gens[0][1].exists())
        self.assertTrue(secret.is_file() and secret.read_text() == "keep-me")
        self.assertTrue(rel_symlink.is_symlink())
        self.assertTrue(arch_symlink.is_symlink())
        self.assertTrue(manual_rel.is_dir())
        self.assertTrue(manual_arch.is_dir())

        # Fail closed if CURRENT points outside RELEASES.
        a.link(a.CURRENT, outside)
        with self.assertRaises(ValueError):
            a.prune(keep=1)
        self.assertTrue(secret.is_file())
        a.link(a.CURRENT, gens[-1][0])

        # Fail closed if RELEASES itself is a symlink.
        real_releases = self.home / "real-releases"
        a.RELEASES.rename(real_releases)
        a.RELEASES.symlink_to(real_releases)
        with self.assertRaises(ValueError):
            a.prune(keep=1)
        a.RELEASES.unlink()
        real_releases.rename(a.RELEASES)

    def test_main_prunes_only_after_success_and_entry_prune(self):
        gens = [self._seed_generation(600 + i) for i in range(1, 7)]
        a.link(a.CURRENT, gens[-1][0])
        a.link(self.home / "current", gens[-1][1])

        def write_request(commit, run, attempt, payload):
            packet = (2).to_bytes(4, "big") + b"{}" + payload
            (self.home / "request").write_bytes(f"{commit} {run} {attempt}\n".encode() + packet)

        # 1. Failed activation must NEVER prune existing releases or archives.
        write_request("d" * 40, "610", "1", b"failed-archive")
        with (
            patch.object(a, "prepare", side_effect=lambda src, path: path.mkdir(exist_ok=True) or {}),
            patch.object(a, "check_health", side_effect=lambda path, ext: (_ for _ in ()).throw(ValueError()) if ext else None),
            self.assertRaises(ValueError),
        ):
            a.main()
        self.assertEqual(json.loads((self.home / "results/610-1").read_bytes())["status"], "failure")
        for rel, arch, _, _ in gens:
            self.assertTrue(rel.is_dir() and arch.is_dir())

        # 2. Successful activation prunes old releases/archives and failed leftovers to RETENTION.
        good_payload = b"good-archive"
        good_sha = p.digest(good_payload)
        write_request("e" * 40, "611", "1", good_payload)
        with patch.object(a, "prepare", side_effect=lambda src, path: path.mkdir(exist_ok=True) or {}):
            a.main()
        self.assertEqual(json.loads((self.home / "results/611-1").read_bytes())["status"], "success")
        self.assertEqual(a.CURRENT.resolve(), a.RELEASES / good_sha[:12])
        self.assertEqual((self.home / "current").resolve(), self.home / "archives/611-1")

        managed_rels = sorted(
            d.name for d in a.RELEASES.iterdir() if a.RELEASE_NAME.fullmatch(d.name)
        )
        managed_archs = sorted(
            d.name for d in (self.home / "archives").iterdir() if a.ARCHIVE_NAME.fullmatch(d.name)
        )
        self.assertEqual(len(managed_rels), a.RETENTION)
        self.assertEqual(len(managed_archs), a.RETENTION)
        self.assertIn(good_sha[:12], managed_rels)
        self.assertIn("611-1", managed_archs)
        self.assertFalse((self.home / "archives/610-1").exists())
        self.assertFalse((a.RELEASES / p.digest(b"failed-archive")[:12]).exists())
        for rel, arch, _, _ in gens[-4:]:
            self.assertTrue(rel.is_dir() and arch.is_dir())
        for rel, arch, _, _ in gens[:-4]:
            self.assertFalse(rel.exists() or arch.exists())

        # 3. Post-activation prune failure must not fail a succeeded activation.
        extra_payload = b"good-archive-2"
        write_request("f" * 40, "612", "1", extra_payload)
        with (
            patch.object(a, "prepare", side_effect=lambda src, path: path.mkdir(exist_ok=True) or {}),
            patch.object(a, "prune", side_effect=OSError("disk error")),
            patch("sys.stderr"),
        ):
            a.main()
        self.assertEqual(json.loads((self.home / "results/612-1").read_bytes())["status"], "success")

        # 4. entry.main("prune") runs under the lock, propagates prune errors, and rejects extra arguments.
        entry.main("prune")
        with patch.object(a, "prune", side_effect=OSError("disk error")), self.assertRaises(OSError):
            entry.main("prune")
        with self.assertRaises(ValueError):
            entry.main("prune", "unexpected")
