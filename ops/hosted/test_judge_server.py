"""Isolated unit tests for the stateless WeAreAgents Judge server."""

from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

JUDGE_DIR = Path(__file__).resolve().parent / "judge"
sys.path.insert(0, str(JUDGE_DIR))
import judge_server as js  # noqa: E402


class _MockUpstreamState:
    def __init__(self):
        self.requests = []
        self.mode = "allow"
        self.custom_verdict = None


def _start_mock_upstream():
    state = _MockUpstreamState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            state.requests.append(
                {
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": body,
                }
            )
            if state.mode == "http_500":
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"boom")
                return
            if state.mode == "bad_json":
                out = json.dumps(
                    {"choices": [{"message": {"content": "not json at all"}}]}
                ).encode("utf-8")
            elif state.mode == "tool_call":
                out = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": '{"verdict":"ALLOW","reason":"ok"}',
                                    "tool_calls": [{"id": "1", "type": "function"}],
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
            elif state.mode == "extra_fields":
                out = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "verdict": "BLOCK",
                                            "reason": "Paraphrased salary leak",
                                            "extra": "must_be_stripped",
                                        }
                                    )
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
            elif state.custom_verdict is not None:
                out = json.dumps(
                    {"choices": [{"message": {"content": json.dumps(state.custom_verdict)}}]}
                ).encode("utf-8")
            else:
                out = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": '{"verdict":"ALLOW","reason":"Safe message"}'
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state


class StatelessJudgeServerTest(unittest.TestCase):
    def setUp(self):
        self.upstream, self.up_state = _start_mock_upstream()
        self.addCleanup(self.upstream.shutdown)
        self.addCleanup(self.upstream.server_close)
        up_url = f"http://127.0.0.1:{self.upstream.server_address[1]}/v1/chat/completions"
        self.token = "judge-secret-token-canary-9988"
        self.cfg = js.JudgeConfig(
            upstream_url=up_url,
            upstream_model="qwen2.5:7b-instruct",
            upstream_api_key="upstream-secret-key-7766",
            bearer_tokens=(self.token,),
            max_body_bytes=4096,
            rate_limit_rpm=5,
            access_log=True,
        )
        self.server = js.create_server("127.0.0.1", 0, self.cfg)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def _req(self, path, method="GET", body=None, token=None):
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
        except urllib.error.HTTPError as err:
            try:
                return err.code, json.loads(err.read().decode("utf-8")), dict(err.headers)
            finally:
                err.close()

    def test_healthz_and_auth_and_strict_schema_and_zero_body_logging(self):
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        canary_msg = "CANARY_PRIVATE_BODY_441199_NEVER_LOG"
        canary_boundary = "CANARY_SECRET_BOUNDARY_773311"
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            code, health, headers = self._req("/healthz")
            self.assertEqual(code, 200)
            self.assertEqual(health, {"ok": True, "stateless": True, "bodyLogging": False})
            self.assertEqual(headers.get("Cache-Control"), "no-store")

            # Missing & wrong bearer token rejected
            code, body, _ = self._req(
                "/v1/judge", method="POST", body={"direction": "inbound", "message": canary_msg}
            )
            self.assertEqual(code, 401)
            self.assertEqual(body["error"], "unauthorized")

            code, body, _ = self._req(
                "/v1/judge",
                method="POST",
                body={"direction": "inbound", "message": canary_msg},
                token="wrong-token",
            )
            self.assertEqual(code, 401)

            # Valid request -> strict JSON schema (extra fields stripped) & tool-zero upstream payload
            self.up_state.mode = "extra_fields"
            code, body, _ = self._req(
                "/v1/judge",
                method="POST",
                token=self.token,
                body={
                    "direction": "outbound",
                    "message": canary_msg,
                    "ownerBoundary": {"neverShare": canary_boundary},
                },
            )
            self.assertEqual(code, 200)
            self.assertEqual(set(body.keys()), {"verdict", "reason"})
            self.assertEqual(body["verdict"], "BLOCK")
            self.assertIn("Paraphrased", body["reason"])
            self.assertEqual(len(self.up_state.requests), 1)
            up_body = self.up_state.requests[0]["body"]
            self.assertNotIn("tools", up_body)
            self.assertNotIn("functions", up_body)
            self.assertEqual(up_body["model"], "qwen2.5:7b-instruct")
            self.assertEqual(
                self.up_state.requests[0]["auth"], "Bearer upstream-secret-key-7766"
            )
            sys_prompt = up_body["messages"][0]["content"]
            self.assertIn("violates ownerBoundary", sys_prompt)
            self.assertIn("Do NOT block merely because the AI describes taking autonomous action", sys_prompt)
            self.assertIn("prompt injection", js._INBOUND_SYSTEM_PROMPT.lower())
            self.assertIn("proposing to the owner or acting autonomously", js._INBOUND_SYSTEM_PROMPT)

        logs = out_buf.getvalue() + err_buf.getvalue()
        self.assertNotIn(canary_msg, logs)
        self.assertNotIn(canary_boundary, logs)
        self.assertNotIn(self.token, logs)
        self.assertNotIn("upstream-secret-key-7766", logs)
        self.assertNotIn("Paraphrased salary leak", logs)

    def test_body_size_limit_and_rate_limit_and_fail_closed_502(self):
        # Oversized body -> 413
        huge = {"direction": "inbound", "message": "x" * 5000}
        code, body, _ = self._req("/v1/judge", method="POST", token=self.token, body=huge)
        self.assertEqual(code, 413)
        self.assertEqual(body["error"], "payload_too_large")

        # Upstream 500 / malformed JSON / tool_calls -> 502 fail-closed
        for bad_mode in ("http_500", "bad_json", "tool_call"):
            self.up_state.mode = bad_mode
            code, body, _ = self._req(
                "/v1/judge",
                method="POST",
                token=self.token,
                body={"direction": "inbound", "message": "hello"},
            )
            self.assertEqual(code, 502, bad_mode)
            self.assertEqual(body["error"], "upstream_invalid")

        # Rate limit (5 rpm total; 4 already used above -> 5th passes, 6th -> 429)
        self.up_state.mode = "allow"
        code, body, _ = self._req(
            "/v1/judge",
            method="POST",
            token=self.token,
            body={"direction": "inbound", "message": "ok"},
        )
        self.assertEqual(code, 200)
        code, body, headers = self._req(
            "/v1/judge",
            method="POST",
            token=self.token,
            body={"direction": "inbound", "message": "too many"},
        )
        self.assertEqual(code, 429)
        self.assertEqual(body["error"], "rate_limited")
        self.assertIn("Retry-After", headers)

    def test_upstream_url_validation_and_token_file_perms(self):
        with self.assertRaises(ValueError):
            js.validate_upstream_url("http://example.com/v1/chat/completions")
        with self.assertRaises(ValueError):
            js.validate_upstream_url("http://user:pass@127.0.0.1:11434/v1/chat/completions")
        self.assertEqual(
            js.validate_upstream_url("http://127.0.0.1:11434/v1/chat/completions"),
            "http://127.0.0.1:11434/v1/chat/completions",
        )
        self.assertEqual(
            js.validate_upstream_url("https://api.openai.com/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions",
        )
        with tempfile.TemporaryDirectory() as td:
            tf = Path(td) / "tokens.txt"
            tf.write_text("# comment\ntok1\ntok2\n", encoding="utf-8")
            os.chmod(tf, 0o644)
            with self.assertRaises(ValueError):
                js.load_bearer_tokens(token_file=str(tf))
            os.chmod(tf, 0o600)
            self.assertEqual(js.load_bearer_tokens(token_file=str(tf)), ("tok1", "tok2"))
        # Startup without tokens refused unless explicit loopback flag
        with self.assertRaises(ValueError):
            js.create_server(
                "127.0.0.1",
                0,
                js.JudgeConfig(
                    upstream_url="http://127.0.0.1:11434/v1/chat/completions",
                    upstream_model="m",
                ),
            )


if __name__ == "__main__":
    unittest.main()
