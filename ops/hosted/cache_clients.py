"""One-shot CIMD refresh for a separate, low-privilege operator account."""
from datetime import timezone
from email.utils import parsedate_to_datetime
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import socket
import ssl
import sys
import tempfile
import time
from urllib.parse import urlsplit

CLIENTS = (
    ("https://chatgpt.com/oauth/client.json", "ChatGPT",
     "https://chatgpt.com/connector_platform_oauth_redirect"),
    ("https://claude.ai/oauth/mcp-oauth-client-metadata", "Claude",
     "https://claude.ai/api/mcp/auth_callback"),
)
MAX = 16384


def require(ok):
    if not ok:
        raise ValueError("invalid client metadata")


def unique(items):
    result = dict(items)
    require(len(result) == len(items))
    return result


def validate(spec, body):
    url, name, callback = spec
    require(spec in CLIENTS and len(body) <= MAX)
    obj = json.loads(body.decode("utf8"), object_pairs_hook=unique)
    require(obj["client_id"] == url and obj["client_name"] == name)
    require(obj["redirect_uris"] == [callback] and obj["response_types"] == ["code"])
    grants = obj["grant_types"]
    require(isinstance(grants, list) and "authorization_code" in grants)
    require(len(set(grants)) == len(grants) and set(grants) <= {
        "authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"
    })
    method = obj["token_endpoint_auth_method"]
    methods = obj.get("token_endpoint_auth_methods_supported", [method])
    require(isinstance(methods, list) and "none" in methods and method in methods)
    require(len(set(methods)) == len(methods) and set(methods) <= {"none", "private_key_jwt"})
    require(method == "none" or (name == "ChatGPT" and method == "private_key_jwt"))
    # Only publish the allowed intersection. Do not follow jwks_uri, logos or links.
    return {"client_id": url, "client_name": name, "redirect_uris": [callback],
            "grant_types": ["authorization_code"], "response_types": ["code"],
            "token_endpoint_auth_method": "none"}


def address(host):
    rows = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    require(rows)
    ips = [ipaddress.IPv4Address(row[4][0]) for row in rows]
    require(all(ip.is_global and not ip.is_multicast and not ip.is_reserved for ip in ips))
    return str(ips[0])


def read_response(response, spec, started):
    require(response.status == 200 and not response.getheader("Location"))
    require(not response.getheader("Content-Encoding"))
    require(response.getheader("Content-Type", "").partition(";")[0].strip().lower() == "application/json")
    directives = [x.lower().strip() for x in response.getheader("Cache-Control", "").split(",")]
    require(not any(x.partition("=")[0].strip() in ("no-cache", "no-store", "private") for x in directives))
    ages = [x for x in directives if x.startswith("max-age")]
    require(len(ages) == 1 and re.fullmatch("max-age=[0-9]{1,9}", ages[0]))
    ttl = min(int(ages[0].split("=")[1]), 300)
    age = response.getheader("Age", "0")
    require(re.fullmatch("[0-9]{1,9}", age))
    date = parsedate_to_datetime(response.getheader("Date"))
    require(date.tzinfo == timezone.utc and date.timestamp() <= started + 30)
    expires = min(int(date.timestamp()), started - int(age)) + ttl
    require(expires > started)
    return validate(spec, response.read(MAX + 1)), expires


def fetch(spec, started):
    require(spec in CLIENTS)
    url = urlsplit(spec[0])
    host = url.hostname
    # Resolve only the fixed hostname once. No proxies, redirect handler or credential store.
    ip = address(host)
    context = ssl.create_default_context()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(8)
        raw.connect((ip, 443))
        with context.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall((f"GET {url.path} HTTP/1.1\r\nHost: {host}\r\n"
                         "User-Agent: We-Are-Agents-CIMD/1.0\r\nAccept: application/json\r\n"
                         "Connection: close\r\n\r\n").encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                return read_response(response, spec, started)


def check_directory(directory):
    uid = os.geteuid()
    require(uid != 0 and uid == os.getuid() and directory.is_absolute())
    for parent in reversed(directory.parents):
        d = parent.lstat()
        require(stat.S_ISDIR(d.st_mode) and d.st_uid == 0 and not d.st_mode & 0o022)
    d = directory.lstat()
    require(stat.S_ISDIR(d.st_mode) and d.st_uid == uid and not d.st_mode & 0o022)


def refresh(directory):
    check_directory(directory)
    target = directory / "clients.json"
    # A failed refresh must not leave an earlier positive declaration.
    target.unlink(missing_ok=True)
    started = int(time.time())
    entries = [fetch(spec, started) for spec in CLIENTS]
    end = min(e[1] for e in entries)
    require(end > time.time())
    value = {"generation": secrets.token_hex(32), "issued": started, "expires": end, "clients": [e[0] for e in entries]}
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        path = Path(f.name)
        f.write(json.dumps(value, separators=(",", ":")).encode("ascii"))
    try:
        path.chmod(0o444)
        path.replace(target)
    finally:
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        require(os.getuid() != 0 and len(sys.argv) == 2)
        refresh(Path(sys.argv[1]))
    except Exception:
        sys.exit("CIMD refresh unavailable")
