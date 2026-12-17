"""Exercise the downloaded client on a synthetic TTY without installing any agent."""
import json
import os
import pty
import select
import shlex
import signal
import subprocess
import sys
import time
import tomllib


def run():
    device = sys.stdin.readline().strip()
    invite = sys.stdin.readline().strip()
    path = sys.argv[1]
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(sys.argv[2], [sys.argv[2], path, "prepare"], {"WAA_TTY_SEND": "1"})
    buf = b""

    def until(marker):
        nonlocal buf
        marker = marker.encode()
        while marker not in buf:
            assert select.select([fd], [], [], 12)[0]
            chunk = os.read(fd, 8192)
            assert chunk
            buf += chunk
            assert len(buf) < 65536
        result, buf = buf.split(marker, 1)
        assert invite.encode() not in result
        return result.decode()

    child = None
    try:
        until("端末コード（非表示）: ")
        os.write(fd, device.encode() + b"\n")
        until("非表示）: ")
        os.write(fd, invite.encode() + b"\n")
        until("claude --strict-mcp-config --mcp-config ")
        cfg = json.loads(shlex.split(until("\r\n"))[0])["mcpServers"]["waa"]
        until("codex -c ")
        assert tomllib.loads(shlex.split(until("\r\n"))[0])["mcp_servers"]["waa"] == cfg
        assert cfg["command"] == sys.argv[2] and cfg["args"][:2] == [path, "attach"]
        child = subprocess.Popen([cfg["command"], *cfg["args"]], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env={})

        def call(i, method, **params):
            req = dict(jsonrpc="2.0", id=i, method=method, params=params)
            print(json.dumps(req), file=child.stdin, flush=True)
            if params.get("name") == "session_send":
                until("SEND と入力: ")
                os.write(fd, b"SEND\n")
            assert select.select([child.stdout], [], [], 10)[0]
            return json.loads(child.stdout.readline())["result"]

        call(1, "initialize", protocolVersion="2025-06-18")
        for i in range(2, 34):
            result = call(i, "tools/call", name="session_read")
            data = json.loads(result["content"][0]["text"])
            if data["messages"]:
                assert data["messages"][0]["text"] == "ブラウザからの動作確認"
                break
            time.sleep(0.5)
        else:
            raise RuntimeError()
        call(35, "tools/call", name="session_send", arguments={"text": "端末からの動作確認"})
        assert sys.stdin.readline().strip() == "close"
        child.stdin.close()
        assert child.wait(timeout=6) == 0
    finally:
        if child and child.poll() is None:
            child.kill()
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        os.close(fd)


if __name__ == "__main__":
    try:
        run()
    except BaseException:
        sys.exit("TTY/MCP verification failed")
