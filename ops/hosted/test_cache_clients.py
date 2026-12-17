"""Synthetic fixtures only. No DNS, provider calls, or application credentials."""
from email.utils import formatdate
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch, Mock

import cache_clients as cache


def document(spec):
    url, name, callback = spec
    value = dict(client_id=url, client_name=name, redirect_uris=[callback],
                 grant_types=["authorization_code", "refresh_token"], response_types=["code"],
                 token_endpoint_auth_method="none")
    if name == "ChatGPT":
        value.update(token_endpoint_auth_method="private_key_jwt",
                     token_endpoint_auth_methods_supported=["none", "private_key_jwt"])
    return value


class ClientCache(unittest.TestCase):
    def test_identity(self):
        for spec in cache.CLIENTS:
            obj = document(spec)
            projection = cache.validate(spec, json.dumps(obj).encode())
            self.assertEqual(projection["token_endpoint_auth_method"], "none")
            self.assertEqual(projection["grant_types"], ["authorization_code"])
            for key, wrong in (
                ("client_id", spec[0] + "/"), ("client_name", "unverified"),
                ("redirect_uris", [spec[2], "https://invalid.example/"]),
                ("response_types", ["token"]), ("grant_types", ["refresh_token"]),
                ("token_endpoint_auth_method", "client_secret_post"),
                ("token_endpoint_auth_methods_supported", ["private_key_jwt"]),
            ):
                with self.assertRaises(ValueError):
                    cache.validate(spec, json.dumps({**obj, key: wrong}).encode())
            with self.assertRaises(ValueError):
                cache.validate(spec, b'{"client_name":"duplicate",' + json.dumps(obj).encode()[1:])

    def test_only_fixed_origin_and_public_dns(self):
        with patch.object(cache.socket, "getaddrinfo") as dns:
            with self.assertRaises(ValueError):
                cache.fetch(("https://invalid.example/", "", ""), 10)
            dns.assert_not_called()
            for ip in ("127.0.0.1", "10.0.0.1", "169.254.0.1", "192.0.2.1",
                       "100.64.0.1", "224.0.0.1"):
                dns.return_value = [(None, None, None, None, (ip, 443))]
                with self.assertRaises(ValueError):
                    cache.address("invalid.example")

    def test_cache_times_and_redirects(self):
        spec = cache.CLIENTS[0]
        headers = {"Cache-Control": "public, max-age=300", "Content-Type": "application/json",
                   "Date": formatdate(1000, usegmt=True), "Age": "20"}
        response = Mock(status=200)
        response.getheader.side_effect = headers.get
        response.read.return_value = json.dumps(document(spec)).encode()
        self.assertEqual(cache.read_response(response, spec, 1005)[1], 1285)
        response.status = 302
        with self.assertRaises(ValueError):
            cache.read_response(response, spec, 1005)
        response.status = 200
        for directive in ("no-cache", "private,max-age=30", "max-age=0",
                          "max-age=10", "max-age=25,max-age=30"):
            headers["Cache-Control"] = directive
            with self.assertRaises(ValueError):
                cache.read_response(response, spec, 1005)

    @patch.object(cache, "check_directory")
    @patch.object(cache.time, "time", return_value=1000)
    def test_refresh_failure_removes_previous_cache(self, clock, directory):
        with TemporaryDirectory() as d, patch.object(cache, "fetch") as fetch:
            folder = Path(d)
            fetch.side_effect = lambda spec, now: (cache.validate(
                spec, json.dumps(document(spec)).encode()), now + 300)
            cache.refresh(folder)
            path = folder / "clients.json"
            self.assertEqual(len(json.loads(path.read_bytes())["clients"]), 2)
            self.assertEqual(path.stat().st_mode & 0o222, 0)
            first = json.loads(path.read_bytes())
            cache.refresh(folder)
            second = json.loads(path.read_bytes())
            self.assertNotEqual(first.pop("generation"), second.pop("generation"))
            self.assertEqual(first, second)
            fetch.side_effect = OSError()
            with self.assertRaises(OSError):
                cache.refresh(folder)
            self.assertFalse(path.exists())

    def test_directory(self):
        folder = Path("/example/cache")
        with patch.object(cache.os, "getuid", return_value=123), patch.object(
            cache.os, "geteuid", return_value=123
        ), patch.object(Path, "lstat", autospec=True) as stat:
            for uid, mode, ancestor in [(123, 0o40755, 0o40755), (124, 0o40755, 0o40755),
                                        (123, 0o40775, 0o40755), (123, 0o40755, 0o40777),
                                        (123, 0o120755, 0o40755)]:
                stat.side_effect = lambda p: Mock(st_uid=uid if p == folder else 0,
                                                  st_mode=mode if p == folder else ancestor)
                if uid == 123 and mode == ancestor == 0o40755:
                    cache.check_directory(folder)
                else:
                    with self.assertRaises(ValueError):
                        cache.check_directory(folder)
