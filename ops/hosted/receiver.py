"""Dedicated loopback HTTP ingress. No shell, application state or restart privileges."""

import http.server
import json
import os
import shutil
import sqlite3
from contextlib import closing
import threading
import time
import jwt
import policy as p


def authenticate(token, keyset, audience):
    header = jwt.get_unverified_header(token)
    p.require(header.get("alg") == "RS256" and not header.get("crit"))
    keys = [k for k in keyset["keys"] if k["kid"] == header["kid"] and k["kty"] == "RSA"]
    p.require(len(keys) == 1)
    claims = jwt.decode(
        token,
        jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(keys[0])),
        algorithms=["RS256"],
        issuer=p.ISSUER,
        audience=audience,
        options={"require": ["iat", "nbf", "exp", "jti", "sub"], "strict_aud": True},
    )
    commit, run, attempt = (claims[x] for x in ("sha", "run_id", "run_attempt"))
    p.identity(commit, run, attempt)
    expected = {
        "repository": p.REPO,
        "repository_id": p.REPO_ID,
        "repository_owner_id": p.OWNER_ID,
        "ref": p.REF,
        "event_name": "push",
        "workflow_ref": p.SIGNER,
        "workflow_sha": commit,
        "runner_environment": "github-hosted",
    }
    p.require(all(claims.get(k) == v for k, v in expected.items()))
    p.require(claims.get("job_workflow_ref", p.SIGNER) == p.SIGNER)
    p.require(claims.get("job_workflow_sha", commit) == commit)
    p.require(0 < claims["exp"] - claims["iat"] <= 900 and 0 < len(claims["jti"]) <= 128)
    return claims


def consume(claims, path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS tokens(id TEXT PRIMARY KEY, exp INTEGER)")
        db.execute("DELETE FROM tokens WHERE exp<=?", (time.time(),))
        db.execute("INSERT INTO tokens VALUES(?,?)", (p.digest(claims["jti"].encode()), claims["exp"]))


_keyset = {}
_expiry = 0
_lock = threading.Lock()
_submit = threading.Lock()


def keys():
    global _keyset, _expiry
    with _lock:
        if time.monotonic() >= _expiry:
            _keyset = json.loads(p.fetch(p.ISSUER + "/.well-known/jwks"))
            _expiry = time.monotonic() + 300
        return _keyset


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "waa"
    sys_version = ""

    def log_message(self, *_args):
        pass

    def common(self):
        p.require(self.headers.get_all("Host") == [p.origin()[8:]])
        p.require(not self.headers.get("Transfer-Encoding"))
        self.close_connection = True

    def headers_for(self, length, kind, code=200):
        self.send_response(code)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Type", kind)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def do_GET(self):
        try:
            self.common()
            name = {"/_deploy/artifact": "waa-hosted.tar.gz", "/_deploy/bundle": "bundle.json"}[
                self.path
            ]
            file = (p.PUBLIC / "current" / name).open("rb")
        except Exception:
            self.headers_for(0, "text/plain", 404)
            return
        with file:
            self.headers_for(os.fstat(file.fileno()).st_size, "application/octet-stream")
            if self.command == "GET":
                shutil.copyfileobj(file, self.wfile, 65536)

    do_HEAD = do_GET

    def do_POST(self):
        try:
            self.common()
            p.require(self.path in ("/_deploy/submit", "/_deploy/status"))
            (auth,) = self.headers.get_all("Authorization")
            (size,) = self.headers.get_all("Content-Length")
            length = int(size)
            p.require(0 <= length <= p.MAX and auth.startswith("Bearer ") and len(auth) <= 16384)
            p.require(auth.count(".") == 2)
            claims = authenticate(auth[7:], keys(), p.origin() + "/_deploy")
            consume(claims, p.QUEUE / "nonces.sqlite")
            commit, run, attempt = (claims[x] for x in ("sha", "run_id", "run_attempt"))
            job = p.identity(commit, run, attempt)
            result = p.PUBLIC / "results" / job
            if self.path == "/_deploy/submit":
                p.require(length > 4 and not result.exists())
                with _submit:
                    path = p.QUEUE / "request"
                    p.require(not path.exists())
                    packet = self.rfile.read(length)
                    p.require(len(packet) == length and claims["exp"] > time.time())
                    temporary = p.QUEUE / "upload"
                    temporary.write_bytes(f"{commit} {run} {attempt}\n".encode() + packet)
                    temporary.replace(path)
            else:
                p.require(length == 0)
            state = json.loads(result.read_bytes()) if result.exists() else {"status": "pending"}
            body = json.dumps(state).encode()
        except Exception:
            self.headers_for(0, "text/plain", 403)
            return
        self.headers_for(len(body), "application/json")
        self.wfile.write(body)


class Server(http.server.ThreadingHTTPServer):
    slots = threading.BoundedSemaphore(6)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            return self.shutdown_request(request)
        request.settimeout(45)
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, *_args):
        pass
