"""Only synthetic terminals and stdio peers. Do not print terminal contents."""
import json
import os
import pty
import select
import shlex
import signal
import subprocess
import sys
import time


class Peer:
    def __init__(self, mode):
        self.pid, self.fd = pty.fork()
        if not self.pid:
            os.execve(sys.argv[2], [sys.argv[2], sys.argv[1], mode], {"WAA_TTY_SEND": "1"})
        self.buf = b""
        self.client = None
        self.seq = 0

    def read(self, marker):
        marker = marker.encode()
        while marker not in self.buf:
            assert select.select([self.fd], [], [], 15)[0]
            chunk = os.read(self.fd, 8192)
            assert chunk
            self.buf += chunk
            assert len(self.buf) < 65536
        data, self.buf = self.buf.split(marker, 1)
        return data.decode()

    def type(self, text):
        os.write(self.fd, text.encode() + b"\n")

    def attach(self):
        self.read("claude --strict-mcp-config --mcp-config ")
        cfg = json.loads(shlex.split(self.read("\r\n"))[0])["mcpServers"]["waa"]
        assert cfg["command"] == sys.argv[2] and cfg["args"][:2] == [sys.argv[1], "attach"]
        self.client = subprocess.Popen([cfg["command"], *cfg["args"]], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       text=True, env={})
        self.rpc("initialize", {"protocolVersion": "2025-06-18"})

    def rpc(self, method, params, confirm=None):
        self.seq += 1
        print(json.dumps(dict(jsonrpc="2.0", id=self.seq, method=method, params=params)),
              file=self.client.stdin, flush=True)
        if confirm is not None:
            self.read("SEND と入力: ")
            self.type(confirm)
        assert select.select([self.client.stdout], [], [], 10)[0]
        return json.loads(self.client.stdout.readline())

    def receive(self):
        reply = self.rpc("tools/call", {"name": "session_read"})
        data = json.loads(reply["result"]["content"][0]["text"])
        assert set(data) == {"accepted", "write", "messages"}
        return data

    def send(self, value, confirm):
        return self.rpc("tools/call", {"name": "session_send", "arguments": {"text": value}}, confirm)

    def close(self):
        if self.client and self.client.poll() is None:
            self.client.kill()
        try:
            os.kill(self.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        os.close(self.fd)


def run():
    host, guest = Peer("host"), Peer("prepare")
    try:
        host.read("相手に直接渡してください。\r\n")
        invite = host.read("\r\n")
        guest.read("非表示）: ")
        guest.type(invite)
        assert invite not in guest.read("照合コード ")
        code = guest.read("\r\n")
        host.read("照合コード ")
        assert len(code) == 10 and host.read("\r\n") == code
        guest.attach()
        assert not guest.receive()["accepted"]
        host.read("90秒以内）: ")
        host.type("CONNECT")
        host.attach()
        for _ in range(16):
            if guest.receive()["accepted"] and host.receive()["accepted"]:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError()
        for sender, receiver in [(host, guest), (guest, host)]:
            assert "error" in sender.send("拒否", "no")
            assert "result" in sender.send("許可", "SEND")
            for _ in range(16):
                messages = receiver.receive()["messages"]
                if messages:
                    assert [m["text"] for m in messages] == ["許可"]
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError()
            assert not sender.receive()["messages"]
        host.client.stdin.close()
        assert host.client.wait(timeout=8) == 0
        guest.client.wait(timeout=10)
    finally:
        host.close()
        guest.close()


if __name__ == "__main__":
    try:
        run()
    except BaseException:
        sys.exit("Two-terminal MCP check failed")
