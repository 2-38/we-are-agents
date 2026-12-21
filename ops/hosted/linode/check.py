"""Independent verifier installed by the operator, outside any Git checkout."""

import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
import policy as p
import inspect_release as audit
import activate

PIN = Path("/etc/waa-check/workflow-commit")
FILES = frozenset(
    """public-build.mjs verify.html README.md SECURITY.md server.mjs admin.mjs admin.css download.mjs
rooms.mjs contacts.mjs client.mjs channel.js vault.js app.js index.html guide.html style.css
watch-share.png package.json package-lock.json service.env.example waa-hosted.service
fonts/Geist-Variable.woff2 fonts/GeistMono-Variable.woff2 fonts/OFL.txt""".split()
)


def pin():
    value = PIN.read_text().strip()
    p.require(re.fullmatch("[0-9a-f]{40}", value))
    return value


def parse(tag):
    match = re.fullmatch(r"check-([a-f0-9]{40})-([1-9][0-9]{0,19})-([1-9][0-9]{0,19})", tag)
    p.require(match)
    return match.groups()


def current():
    root = (audit.INSTALL / "current").resolve(strict=True)
    info = json.loads((root / "waa-build.json").read_bytes())
    p.require(info["signed"] is True and re.fullmatch("[a-f0-9]{64}", info["sha256"]))
    p.require(root == audit.INSTALL / "releases" / info["sha256"][:12])
    job = p.identity(info["commit"], info["run"], info["attempt"])
    path = p.PUBLIC / "archives" / job
    p.require((p.PUBLIC / "current").resolve(strict=True) == path)
    result = json.loads((p.PUBLIC / "results" / job).read_bytes())
    p.require(result == {"commit": info["commit"], "sha256": info["sha256"], "status": "success"})
    return info, root, path


def tag_for(info):
    tag = "check-" + info["commit"] + "-" + info["run"] + "-" + info["attempt"]
    parse(tag)
    return tag


def sources(data, commit, destination):
    prefix = "we-are-agents-" + commit + "/hosted/"
    copied = set()
    size = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as tar:
        for i, member in enumerate(tar):
            size += member.size
            p.require(i < 10000 and size <= 64 * 1024 * 1024)
            if not member.name.startswith(prefix):
                continue
            name = member.name[len(prefix) :]
            if name not in FILES:
                continue
            p.require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.sparse)
            p.require(name not in copied and 0 <= member.size <= 2**20)
            # Only names from FILES reach here, so the parent is a fixed folder.
            (destination / name).parent.mkdir(exist_ok=True)
            (destination / name).write_bytes(tar.extractfile(member).read())
            copied.add(name)
    p.require(copied == FILES)
    package = json.loads((destination / "package.json").read_bytes())
    p.require("workspaces" not in package)
    deps = dict(package["dependencies"], **package["devDependencies"])
    p.require(all(re.fullmatch(r"[~^]?[0-9]+\.[0-9]+\.[0-9]+", dep) for dep in deps.values()))
    lock = json.loads((destination / "package-lock.json").read_bytes())
    p.require(lock["lockfileVersion"] == 3)
    for key, dep in lock["packages"].items():
        if key:
            p.require(
                re.fullmatch(r"(node_modules/(@[a-z0-9_.-]+/)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*/?)+", key)
            )
            p.require(
                re.fullmatch(r"https://registry\.npmjs\.org/[a-zA-Z0-9@_./+-]+\.tgz", dep["resolved"])
            )
            p.require(re.fullmatch(r"sha512-[A-Za-z0-9+/=]+", dep["integrity"]))


def build(commit, dest):
    data = p.fetch(f"https://codeload.github.com/{p.REPO}/tar.gz/{commit}", 16 * 1024 * 1024)
    sources(data, commit, dest)
    # Only a separately reviewed, root-installed recipe can run here.
    shutil.copyfile(BASE / "package.sh", dest / "package.sh")
    subprocess.run(
        ["/bin/sh", str(dest / "package.sh")],
        check=True,
        cwd=dest,
        timeout=600,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={
            **p.proxy_env(),
            "HOME": str(dest),
            "PATH": str(BASE / "toolchain/bin") + ":/usr/bin:/bin",
            "TMPDIR": str(dest),
            "npm_config_ignore_scripts": "true",
            "npm_config_audit": "false",
            "NODE_OPTIONS": "--max-old-space-size=192",
        },
    )
    return dest / "dist" / "waa-hosted.tar.gz"


def compare(root, hashes):
    found = {}
    for item in [root, *root.rglob("*")]:
        mode = item.lstat()
        p.require(mode.st_uid == 0 and not mode.st_mode & 0o022)
        if stat.S_ISDIR(mode.st_mode):
            continue
        p.require(stat.S_ISREG(mode.st_mode))
        if item != root / "waa-build.json":
            name = str(item.relative_to(root))
            p.require(name in hashes)
            found[name] = p.digest(item.read_bytes())
    p.require(found == hashes)


def configure_proxy():
    from ipaddress import IPv4Address
    from urllib.parse import urlsplit

    address = Path("/etc/waa-check/https-proxy").read_text().strip()
    p.require(re.fullmatch(r"http://127[.][0-9.]+:[0-9]+", address))
    endpoint = urlsplit(address)
    p.require(IPv4Address(endpoint.hostname).is_loopback and endpoint.port)
    os.environ.pop("NO_PROXY", None)
    os.environ.pop("no_proxy", None)
    p.PROXIES = {"https": address}


def verify(tag, workflow):
    commit, run, attempt = parse(tag)
    p.require(workflow == pin())
    configure_proxy()
    info, root, evidence = current()
    p.require(tag == tag_for(info))
    print("Verifying published provenance", commit, run, attempt, flush=True)
    p.verify_bundle(evidence, commit, run, attempt)
    archive = evidence / "waa-hosted.tar.gz"
    p.require(p.digest(archive.read_bytes()) == info["sha256"])
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp)
        print("Rebuilding in isolation", flush=True)
        rebuilt = build(commit, dest)
        p.require(p.digest(rebuilt.read_bytes()) == info["sha256"])
        tree = dest / "expected"
        tree.mkdir()
        print("Comparing release files", flush=True)
        compare(root, activate.unpack(rebuilt, tree))
    print("Comparing public responses", flush=True)
    audit.check_web(root, True)
    p.require(p.digest(p.fetch(p.origin() + "/_deploy/artifact", p.MAX)) == info["sha256"])
    p.require(
        p.fetch(p.origin() + "/_deploy/bundle", p.BUNDLE) == (evidence / "bundle.json").read_bytes()
    )
    p.require(current() == (info, root, evidence))
    print("Verified", info["sha256"])


if __name__ == "__main__":
    try:
        verify(*sys.argv[1:])
    except Exception as error:
        print("Verification failed", type(error).__name__, file=sys.stderr)
        sys.exit(1)
