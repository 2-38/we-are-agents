"""Build and check stable assets in an isolated checkout. No network or release writes."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import os
import re
import subprocess
import sys
import tarfile
import tempfile

TARGETS = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl",
           "aarch64-apple-darwin", "x86_64-apple-darwin")
REPO = "kandotrun/we-are-agents"
ORIGIN = "https://weareagents.2-38.com"
CLIENT = "waa-session.mjs"
MANIFEST = "release-manifest.json"
WAA = "./target/release/waa"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def semver(tag):
    require(re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", tag),
            "Expected stable vX.Y.Z")
    numbers = tuple(map(int, tag[1:].split(".")))
    require(max(numbers) < 2**64, "Version exceeds client range")
    return numbers


def candidate(tag, commit, draft, build_only=False):
    import tomllib

    version = semver(tag)
    require(version >= (0, 5, 0), "Pre-migration release number")
    require(git("rev-parse", "HEAD") == commit, "Candidate SHA mismatch")
    git("merge-base", "--is-ancestor", commit, "origin/main")
    if build_only:
        require(not draft, "Build verification cannot create a draft")
        require(tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
                == tag[1:], "Workspace version mismatch")
        print("changed=true")
        return
    tags = git("tag", "--list").splitlines()
    if tag in tags:
        require(git("rev-parse", f"refs/tags/{tag}^{{commit}}") == commit, "Tag mismatch")
    else:
        require(not draft, "Draft requires existing tag")
    previous = [t for t in tags if t != tag and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", t)]
    if previous:
        last = max(previous, key=semver)
        ref = f"refs/tags/{last}"
        git("merge-base", "--is-ancestor", ref, commit)
        changed = git("diff", "--name-only", ref, commit, "--", "crates", "upstream.lock.json",
                      "hosted/client.mjs", "hosted/channel.js", "hosted/download.mjs",
                      "scripts/release.py", ".github/workflows/release.yml")
        if not changed:
            for name in ("Cargo.toml", "Cargo.lock"):
                before = tomllib.loads(git("show", f"{ref}:{name}"))
                after = tomllib.loads(git("show", f"{commit}:{name}"))
                for doc in (before, after):
                    if name == "Cargo.toml":
                        doc["workspace"]["package"].pop("version")
                    else:
                        for package in doc["package"]:
                            if "source" not in package:
                                package.pop("version")
                if before != after:
                    changed = True
        if not changed:
            print("changed=false")
            return
        require(version > semver(last), "Version must increase")
    require(tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
            == tag[1:], "Workspace version mismatch")
    notes = Path("CHANGELOG.md").read_text().split(f"\n## {tag}\n")
    require(len(notes) == 2 and notes[1].split("\n## ")[0].strip(), "Missing or duplicate notes")
    print("changed=true")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def metadata(name, data):
    return {"archive": name, "sha256": digest(data), "size": len(data)}


def descriptor(version, commit):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "release.json"
        subprocess.run([WAA, "update", "descriptor", "--version", version, "--commit",
                        commit, "--output", path], check=True)
        return path.read_bytes()


def archive(root, binary, desc):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=6) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in [("waa", binary), ("release.json", desc),
                               ("upstream.lock.json", Path("upstream.lock.json").read_bytes())]:
                info = tarfile.TarInfo(f"{root}/{name}")
                info.size = len(data)
                info.mode = 0o755 if name == "waa" else 0o644
                tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def check_archive(path, root, desc):
    with tarfile.open(path, "r:gz") as tar:
        expected = [f"{root}/{name}" for name in ("waa", "release.json", "upstream.lock.json")]
        require(tar.getnames() == expected and all(m.isfile() for m in tar), "Wrong payload")
        binary, release, lock = tar.getmembers()
        require(binary.mode == 0o755 and binary.size > 0, "Invalid executable")
        require(json.loads(tar.extractfile(release).read()) == desc, "Descriptor mismatch")
        require(tar.extractfile(lock).read() == Path("upstream.lock.json").read_bytes(),
                "Upstream lock mismatch")


def check_client(path):
    """Load both entry points with no command, network, credentials or agent state."""
    compile(path.read_bytes(), CLIENT, "exec")
    with tempfile.TemporaryDirectory() as home:
        for runtime in (["node"], [sys.executable, "-I"]):
            result = subprocess.run([*runtime, path.resolve()], cwd=home, timeout=15,
                                    env={"HOME": home, "PATH": os.environ["PATH"]},
                                    stdin=subprocess.DEVNULL, capture_output=True)
            # Both clients reject missing commands from their top-level handlers.
            require(result.returncode == 1 and not result.stdout and
                    result.stderr.strip() == "接続または操作に失敗しました。".encode(),
                    f"{runtime[0]} client startup failed")


def assemble(out, tag, commit):
    names = {t: f"waa-{tag}-{t}.tar.gz" for t in TARGETS}
    passgrant = [f"waa-passgrant-{tag}-{t}" for t in TARGETS]
    require(sorted(p.name for p in out.iterdir()) == sorted([*names.values(), *passgrant]),
            "Wrong targets")
    require(all((out / name).is_file() and (out / name).stat().st_size > 0 for name in passgrant),
            "Invalid Passgrant executable")
    desc = json.loads(descriptor(tag[1:], commit))
    assets = {}
    for target, name in names.items():
        check_archive(out / name, "waa-" + tag, desc)
        assets[target] = metadata(name, (out / name).read_bytes())
    subprocess.run([WAA, "update", "manifest", "--version", tag[1:], "--commit", commit,
                    "--assets-dir", out, "--output", out / MANIFEST], check=True)
    require(json.loads((out / MANIFEST).read_bytes()) == dict(desc, assets=assets),
            "Manifest mismatch")
    client = subprocess.check_output([
        "node", "--input-type=module", "-e",
        'import {clientSource} from "./download.mjs"; process.stdout.write(clientSource(process.argv[1]))',
        ORIGIN], cwd="hosted")
    (out / CLIENT).write_bytes(client)
    check_client(out / CLIENT)
    index = dict(schema=1, repository=REPO, source_commit=commit, version=tag[1:], tag=tag,
                 origin=ORIGIN, asset=CLIENT, size=len(client), sha256=digest(client))
    (out / "session-manifest.json").write_text(json.dumps(index, sort_keys=True, indent=2) + "\n")
    sums = "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(out.iterdir()))
    (out / "SHA256SUMS").write_text(sums)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["candidate", "pack", "assemble"])
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("--draft", action="store_true")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--target", choices=TARGETS)
    args = parser.parse_args()
    require(semver(args.tag) >= (0, 5, 0), "Pre-migration release number")
    require(git("rev-parse", "HEAD") == args.commit, "Wrong checkout")
    if args.action == "candidate":
        candidate(args.tag, args.commit, args.draft, args.build_only)
    elif args.action == "pack":
        require(set(json.loads(Path("upstream.lock.json").read_bytes())["tools"]) == {"iroh-relay"},
                "Expected relay-only upstream lock")
        binary = Path("target") / args.target / "release/waa"
        desc = descriptor(args.tag[1:], args.commit)
        args.out.mkdir(parents=True, exist_ok=True)
        require(json.loads(desc)["compatibility"]["state_format"] == 2, "Unexpected state format")
        require(set(json.loads(desc)["compatibility"]) == {"iroh_relay", "state_format", "adapters"},
                "Unexpected dependency in release metadata")
        path = args.out / f"waa-{args.tag}-{args.target}.tar.gz"
        path.write_bytes(archive("waa-" + args.tag, binary.read_bytes(), desc))
        check_archive(path, "waa-" + args.tag, json.loads(desc))
    else:
        assemble(args.out, args.tag, args.commit)


if __name__ == "__main__":
    main()
