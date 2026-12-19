"""Read-only network/verifier duties and app-UID operations. Never run release code."""

import base64
import http.client
import json
import os
import re
from pathlib import Path
import sqlite3
from contextlib import closing
import stat
import time
import policy as p

STATE = Path("/var/lib/waa-hosted/open/state")
DB = STATE / "service.sqlite"
INSTALL = Path("/opt/waa-hosted")
APP = "waa-hosted"


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def db_copy(name, restore=False):
    """Called with the app stopped, as its own UID inside the encrypted mount."""
    p.require(re.fullmatch("[1-9][0-9]{0,19}-[1-9][0-9]{0,19}", name))
    snapshots = STATE / "deployment-backups"
    snapshots.mkdir(mode=0o700, exist_ok=True)
    saved = snapshots / f"{name}.sqlite"
    source, target = (saved, DB) if restore else (DB, saved)
    p.require(stat.S_ISREG(source.lstat().st_mode))
    tmp = snapshots / f"{name}.{time.time_ns()}.part"
    p.require(not tmp.exists())
    with closing(sqlite3.connect(f"file:{source}?mode=ro", uri=True)) as src, closing(sqlite3.connect(tmp)) as dst:
        src.backup(dst)
        p.require(dst.execute("pragma quick_check").fetchall() == [("ok",)])
        dst.execute("pragma journal_mode=delete")
    with tmp.open("rb") as file:
        os.fsync(file.fileno())
    if restore:
        for suffix in ("", "-wal", "-shm", "-journal"):
            file = Path(str(target) + suffix)
            if file.exists():
                file.rename(snapshots / f"{name}.failed{suffix}")
    else:
        p.require(not target.exists())
    if restore:
        sync_dir(snapshots)
        sync_dir(STATE)
    tmp.rename(target)
    sync_dir(snapshots)
    sync_dir(STATE)


def gate_proof(blocked):
    drain = p.PUBLIC / "drain"
    checking = p.PUBLIC / "drain.checking"

    def challenge(path):
        st = path.lstat()
        p.require(stat.S_ISREG(st.st_mode) and st.st_size == 66)
        raw = path.read_text(encoding="ascii")
        p.require(re.fullmatch('"[a-f0-9]{64}"', raw))
        return raw

    try:
        closed = challenge(checking)
    except FileNotFoundError:
        closed = "-"
    p.require((closed != "-") == blocked)
    fields = ["waa-drain-v1", str(drain), str(STATE / "rooms.json"), challenge(drain), closed]
    return p.digest("\0".join(fields).encode())


def empty(since):
    # Nanoseconds distinguish this protocol from the previous millisecond-only
    # counter. A mixed pair of operator files cannot silently bypass the proof.
    blocked, since = divmod(since, 10**20)
    p.require(blocked in (0, 1) and since >= 10**18)
    expected = gate_proof(bool(blocked))
    file = STATE / "rooms.json"
    for _ in range(30):
        try:
            data = json.loads(file.read_bytes())
            if (since // 1_000_000 <= data["timestamp"] <= time.time_ns() // 1_000_000
                    and data.get("proof") == expected):
                p.require(type(data["rooms"]) is int and data["rooms"] >= 0)
                p.require(gate_proof(bool(blocked)) == expected)
                return data["rooms"] == 0
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(0.1)
    raise ValueError("no fresh proof of application gate state")


def web(path, external=False):
    if external:
        return p.fetch(p.origin() + path, 2**20)
    conn = http.client.HTTPConnection("127.0.0.1", 18476, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": p.origin()[8:]})
        res = conn.getresponse()
        p.require(res.status == 200)
        return res.read(2**20)
    finally:
        conn.close()


def expected_assets(release, origin):
    channel = (release / "channel.js").read_bytes()
    dependency = "data:text/javascript;base64," + base64.b64encode(channel).decode()
    cli = (release / "client.mjs").read_text().replace('"./channel.js"', json.dumps(dependency), 1)
    cli = cli.replace(
        "const origin = process.env.WAA_ORIGIN;", "const origin = " + json.dumps(origin) + ";", 1
    ).encode()
    guide = (release / "guide.html").read_bytes().replace(b"__DIGEST__", p.digest(cli).encode())
    guide = guide.replace(b"__AGENT_URL__", (origin + "/agent").encode())
    extra = {}
    # A rollback may serve the pre-Geist release from the same installation.
    # Select one complete layout from the verified tree, never from HTTP.
    with_fonts = (release / "fonts").is_dir()
    brand = "WeAreAgents" if with_fonts else "We Are Agents"
    marker = b'<template id="participantPage">'
    if marker in guide:
        fragment = guide.split(marker)[1].split(b"</template>")[0]
        extra["/agent"] = (
            guide.split(b"<title>")[0] + b"<title>" + brand.encode() + b"</title>"
            b'<link rel="stylesheet" href="/style.css"><script type="module" src="/channel.js"></script>'
            + fragment + b"</html>"
        )
        discovery = {
            "protocol_version": "1.0", "organization": {"name": brand, "domain": origin.split("//")[1]},
            "auth": {"disabled": True}, "web": {"disabled": False},
        }
        # Old releases have either no participant page or web discovery only.
        skill_marker = b'<template id="poppySkill">'
        if skill_marker in guide:
            tasks = "/poppy/tasks.json"
            path = "/poppy/waa-reply-draft/SKILL.md"
            skill = guide.split(skill_marker)[1].split(b"</template>")[0]
            description = skill.decode().splitlines()[2].removeprefix("description: ")
            discovery["tasks"] = {"endpoint": origin + tasks}
            extra[path] = skill
            extra[tasks] = json.dumps({
                "excluded_tasks": [{"task": "Send a message on the user's behalf"},
                                   {"task": "Access conversation history or attachments"}],
                "skill_index": {
                    "$schema": "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
                    "skills": [{"name": "waa-reply-draft", "description": description,
                                "type": "skill-md", "url": origin + path,
                                "digest": "sha256:" + p.digest(skill)}],
                },
            }, ensure_ascii=False, separators=(",", ":")).encode()
        extra["/.well-known/poppy.json"] = json.dumps(discovery, separators=(",", ":")).encode()
    # Determine the complete public layout from the verified guide, including
    # older rollbacks. Never derive a file name or a URL from a response.
    registration = b'<template id="registrationSkill">'
    index = b'<template id="agentIndex">'
    if registration in guide or index in guide:
        for marker, path in ((registration, "/SKILL.md"), (index, "/llms.txt")):
            p.require(guide.count(marker) == 1)
            text, end, _ = guide.split(marker, 1)[1].partition(b"</template>")
            p.require(end and text.strip())
            extra[path] = text.replace(b"@@ORIGIN@@", origin.encode()).replace(
                b"@@DIGEST@@", p.digest(cli).encode()
            )
    files = {
        "/": "index.html",
        "/app.js": "app.js",
        "/style.css": "style.css",
        "/vault.js": "vault.js",
        "/qr.js": "node_modules/qrcode-generator/dist/qrcode.js",
        "/auth.js": "node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js",
    }
    if with_fonts:
        for name in ("Geist-Variable.woff2", "GeistMono-Variable.woff2", "OFL.txt"):
            files["/fonts/" + name] = "fonts/" + name
    return extra | {path: (release / name).read_bytes() for path, name in files.items()} | {
        "/channel.js": channel,
        "/guide": guide,
        "/waa-session.mjs": cli,
    }


def check_web(release, external):
    info = json.loads((release / "waa-build.json").read_bytes())
    manifest = json.loads(web("/.well-known/waa-build.json", external))
    p.require(all(manifest[k] == v for k, v in info.items()))
    expected = expected_assets(release, p.origin())
    p.require(manifest["files"].keys() == expected.keys() | {"/verify"})
    for path, body in expected.items():
        p.require(web(path, external) == body and manifest["files"][path] == p.digest(body))
    p.require(p.digest(web("/verify", external)) == manifest["files"]["/verify"])
