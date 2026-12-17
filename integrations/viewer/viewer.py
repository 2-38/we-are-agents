#!/usr/bin/env python3
"""Private WAA viewer. Run one process and code directory per configuration."""
import argparse
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from history import history

ROOT = Path(__file__).resolve().parent
ASSETS = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/app.css": ("app.css", "text/css")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")


def issue(path):
    code = secrets.token_hex(8)
    temp = path.with_suffix("." + secrets.token_hex(8))
    with temp.open("x") as f:
        f.write(hashlib.sha256(code.encode()).hexdigest())
    temp.replace(path)
    return code


class Access:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.sessions = {}

    def login(self, code):
        with self.lock:
            try:
                age = time.time() - self.path.stat().st_mtime
                if not 0 <= age < 180 or not secrets.compare_digest(
                        self.path.read_text(), hashlib.sha256(code).hexdigest()):
                    return
                self.path.unlink()
            except OSError:
                return
            token = secrets.token_urlsafe(32)
            self.sessions[token] = time.monotonic() + 3600
            return token

    def active(self, token, logout=False):
        with self.lock:
            now = time.monotonic()
            self.sessions = {k: v for k, v in self.sessions.items() if v > now}
            if logout:
                return self.sessions.pop(token, None)
            return token in self.sessions


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_error(self, code, *_):
        self.respond(code)

    def respond(self, status, data=b"", mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, private")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def allowed(self):
        return (self.headers.get_all("Host") == [self.server.host]
                and self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin")
                and self.headers.get_all("Origin", []) in ([], ["http://" + self.server.host]))

    def do_GET(self):
        if not self.allowed():
            return self.respond(403)
        if self.path not in ASSETS:
            return self.respond(404)
        file, mime = ASSETS[self.path]
        self.respond(200, (ROOT / file).read_bytes(), mime)

    def do_POST(self):
        if not self.allowed() or self.headers.get("X-WAA-Viewer") != "1":
            return self.respond(403)
        access = self.server.access
        if self.path == "/login":
            if self.headers.get_all("Content-Length") != ["16"]:
                return self.respond(401)
            token = access.login(self.rfile.read(16))
            if not token:
                return self.respond(401)
            return self.respond(200, json.dumps(token).encode())
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not access.active(auth[7:], self.path == "/logout"):
            return self.respond(401)
        if self.path == "/logout":
            return self.respond(204)
        if self.path != "/history":
            return self.respond(404)
        try:
            with self.server.read_lock:
                data = json.dumps(history(self.server.config), ensure_ascii=False).encode()
            revision = hashlib.sha256(data).hexdigest()
        except Exception:
            return self.respond(503)
        if self.headers.get("X-Revision") == revision:
            return self.respond(204)
        self.send_revision(data, revision)

    def send_revision(self, data, revision):
        self.respond(200, b'{"revision":"' + revision.encode() + b'","rooms":' + data + b'}')


class Server(ThreadingHTTPServer):
    def handle_error(self, *_):
        pass  # Never log request data or database exceptions.

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(5)
        return conn, addr

    def __init__(self, config, code):
        addr = config.get("address", "127.0.0.1")
        port = config.get("port", 18473)
        netbird = addr != "127.0.0.1"
        if netbird and not any(ipaddress.IPv4Address(addr) in ipaddress.ip_network(cidr)
                               for cidr in ("100.64.0.0/10", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("Use loopback or a private NetBird address")
        super().__init__((addr, port), Handler, bind_and_activate=False)
        if netbird:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wt0")
        self.server_bind()
        self.server_activate()
        self.host = "%s:%s" % self.server_address
        self.config = config
        self.access = Access(code)
        self.read_lock = threading.Lock()


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["serve", "code"])
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    config = args.config.resolve(strict=True)
    if config.parent.stat().st_mode & 0o077 or config.stat().st_mode & 0o077:
        parser.error("Use a private directory (0700) and config file (0600)")
    code_file = config.with_name(config.name + ".otp")
    if args.action == "code":
        print(issue(code_file))
    else:
        with Server(json.loads(config.read_text()), code_file) as server:
            server.serve_forever()
