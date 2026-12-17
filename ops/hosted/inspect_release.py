"""Read-only network/verifier duties and app-UID operations. Never run release code."""

import base64
import http.client
import json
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
    if restore:
        for suffix in ("", "-wal", "-shm", "-journal"):
            file = Path(str(target) + suffix)
            if file.exists():
                file.rename(snapshots / f"{name}.failed{suffix}")
    else:
        p.require(not target.exists())
    tmp.rename(target)


def empty(since):
    file = STATE / "rooms.json"
    for _ in range(30):
        try:
            data = json.loads(file.read_bytes())
            if since <= data["timestamp"] <= int(time.time() * 1000):
                p.require(type(data["rooms"]) is int)
                return data["rooms"] == 0
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(0.1)
    raise ValueError("no fresh count")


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
    extra = {}
    marker = b'<template id="participantPage">'
    if marker in guide:
        fragment = guide.split(marker)[1].split(b"</template>")[0]
        extra["/agent"] = (guide.split(b"<title>")[0] + b'<title>We Are Agents</title><link rel="stylesheet" href="/style.css"><script type="module" src="/channel.js"></script>' + fragment + b"</html>")
        extra["/.well-known/poppy.json"] = json.dumps({
            "protocol_version": "1.0", "organization": {"name": "We Are Agents", "domain": origin.split("//")[1]},
            "auth": {"disabled": True}, "web": {"disabled": False},
        }, separators=(",", ":")).encode()
    files = {
        "/": "index.html",
        "/app.js": "app.js",
        "/style.css": "style.css",
        "/vault.js": "vault.js",
        "/qr.js": "node_modules/qrcode-generator/dist/qrcode.js",
        "/auth.js": "node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js",
    }
    return extra | {path: (release / name).read_bytes() for path, name in files.items()} | {
        "/channel.js": channel,
        "/guide": guide,
        "/waa-session.mjs": cli,
    }


def check_web(release, external):
    info = json.loads((release / "waa-build.json").read_bytes())
    manifest = json.loads(web("/.well-known/waa-build.json", external))
    p.require(all(manifest[k] == v for k, v in info.items()))
    for path, body in expected_assets(release, p.origin()).items():
        p.require(web(path, external) == body and manifest["files"][path] == p.digest(body))
    p.require(p.digest(web("/verify", external)) == manifest["files"]["/verify"])
