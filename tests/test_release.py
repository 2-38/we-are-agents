"""Offline isolated release tests. All refs live in a temporary repository."""
from contextlib import chdir, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import release


class ReleaseTests(unittest.TestCase):
    def test_versions(self):
        for invalid in ("1.2.3", "v01.2.3", "v0.5.0-rc1", "v0.5", "v1.2.3+4", "v1.2.3\n"):
            with self.assertRaises(ValueError):
                release.semver(invalid)
        self.assertGreater(release.semver("v0.10.0"), release.semver("v0.9.9"))

    def test_candidate(self):
        with tempfile.TemporaryDirectory() as directory, chdir(directory):
            git = release.git
            git("init", "-q", "-b", "main")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "test")
            git("config", "commit.gpgsign", "false")

            def save(version):
                Path("Cargo.toml").write_text(f'[workspace.package]\nversion="{version}"\n')
                Path("Cargo.lock").write_text(f'[[package]]\nname="waa"\nversion="{version}"\n')
                Path("CHANGELOG.md").write_text(f'# Releases\n## v{version}\n- Test\n')
                git("add", ".")
                git("commit", "-qm", "fixture")
                git("update-ref", "refs/remotes/origin/main", "HEAD")
                return git("rev-parse", "HEAD")

            def evaluate(tag, commit, draft=False, build_only=False):
                with redirect_stdout(io.StringIO()) as log:
                    release.candidate(tag, commit, draft, build_only)
                return log.getvalue().strip()

            old = save("0.4.0")
            with self.assertRaises(ValueError):
                evaluate("v0.4.0", old)
            first = save("0.5.0")
            self.assertEqual(evaluate("v0.5.0", first), "changed=true")
            with self.assertRaises(ValueError):
                evaluate("v0.5.0", first, True)
            git("tag", "-a", "v0.5.0", "-m", "test")
            self.assertEqual(evaluate("v0.5.0", first, True), "changed=true")
            Path("README.md").write_text("# Another commit with the published workspace version\n")
            later = save("0.5.0")
            with self.assertRaisesRegex(ValueError, "Tag mismatch"):
                evaluate("v0.5.0", later)
            self.assertEqual(evaluate("v0.5.0", later, build_only=True), "changed=true")
            with self.assertRaisesRegex(ValueError, "cannot create a draft"):
                evaluate("v0.5.0", later, draft=True, build_only=True)
            with self.assertRaisesRegex(ValueError, "Workspace version mismatch"):
                evaluate("v0.5.1", later, build_only=True)
            second = save("0.5.1")
            self.assertEqual(evaluate("v0.5.1", second), "changed=false")
            with self.assertRaises(ValueError):
                evaluate("v0.5.0", second)
            Path("upstream.lock.json").write_text("{}")
            third = save("0.5.2")
            self.assertEqual(evaluate("v0.5.2", third), "changed=true")
            for tag in ("v0.3.9", "v0.5.3"):
                with self.assertRaises(ValueError):
                    evaluate(tag, third)

    def test_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a.tar.gz"
            root = "waa-v0.5.0"
            desc = {"version": "0.5.0"}
            data = json.dumps(desc).encode()
            path.write_bytes(release.archive(root, b"fixture", data))
            self.assertEqual(path.read_bytes(), release.archive(root, b"fixture", data))
            release.check_archive(path, root, desc)
            with self.assertRaises(ValueError):
                release.check_archive(path, root, {})
            with self.assertRaises(ValueError):
                release.assemble(path.parent, "v0.5.0", "0" * 40)

    def test_manifest_dry_run(self):
        # Synthetic payloads exercise the real descriptor and manifest commands.
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            commit = release.git("rev-parse", "HEAD")
            version = subprocess.check_output([release.WAA, "--version"], text=True).split()[1]
            import tomllib
            workspace = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]
            self.assertEqual(version, workspace["package"]["version"])
            self.assertGreaterEqual(release.semver("v" + version), (0, 5, 0))
            tag = "v" + version
            desc = release.descriptor(version, commit)
            for target in release.TARGETS:
                (out / f"waa-{tag}-{target}.tar.gz").write_bytes(
                    release.archive("waa-" + tag, target.encode(), desc))
                (out / f"waa-passgrant-{tag}-{target}").write_bytes(target.encode())
            passgrant = out / f"waa-passgrant-{tag}-{release.TARGETS[0]}"
            passgrant.unlink()
            with self.assertRaisesRegex(ValueError, "Wrong targets"):
                release.assemble(out, tag, commit)
            passgrant.touch()
            with self.assertRaisesRegex(ValueError, "Invalid Passgrant executable"):
                release.assemble(out, tag, commit)
            passgrant.write_bytes(b"fixture")
            release.assemble(out, tag, commit)
            index = json.loads((out / "session-manifest.json").read_bytes())
            manifest = json.loads((out / release.MANIFEST).read_bytes())
            for data in (manifest, index, json.loads(desc)):
                self.assertEqual(data["source_commit"], commit)
                self.assertEqual(data["version"], version)
                self.assertEqual(data["tag"], tag)
            self.assertEqual(manifest["compatibility"]["state_format"], 2)
            self.assertEqual(set(manifest["assets"]), set(release.TARGETS))
            self.assertEqual(index["sha256"], release.digest((out / release.CLIENT).read_bytes()))
            lines = (out / "SHA256SUMS").read_text().splitlines()
            self.assertEqual(len(lines), 11)
            self.assertIn(f"{release.digest(passgrant.read_bytes())}  {passgrant.name}", lines)
            for line in lines:
                sha, name = line.split("  ")
                self.assertEqual(sha, release.digest((out / name).read_bytes()))


if __name__ == "__main__":
    unittest.main()
