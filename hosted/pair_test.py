"""Only synthetic terminals and stdio peers. Do not print terminal contents."""
import base64
import json
import os
import pty
import select
import shlex
import signal
import subprocess
import sys
import time
import tempfile
from pathlib import Path


WATCH=len(sys.argv)>3 and sys.argv[3]=="watch"
CHECK=len(sys.argv)>3 and sys.argv[3]=="check"
VPN=len(sys.argv)>3 and sys.argv[3]=="vpn"
MEDIA=VPN or (len(sys.argv)>3 and sys.argv[3]=="media")

class Peer:
    def __init__(self, mode, stub=None, profile=None, write=True):
        self.pid, self.fd = pty.fork()
        if not self.pid:
            env = {"WAA_TTY_SEND": "1"} if write else {}
            if profile: env["WAA_TOOL"]=profile
            if CHECK and mode=="host": env.update(WAA_CHECK="1")
            if VPN: env.update(WAA_VPN="1")
            if MEDIA: env.update(WAA_MEDIA="1", WAA_MINUTES="120")
            if stub:
                env.update(WAA_ORCA_NOTIFY="1", ORCA_CLI_COMMAND=str(stub))
            os.execve(sys.argv[2], [sys.argv[2], sys.argv[1], mode], env)
        self.buf = b""
        self.client = None
        self.seq = 0
        self.diagnosed = False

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

    def local_page(self):
        self.read("ファイル専用画面 ")
        url=self.read("\r\n")
        self.read("端末連携コード ")
        return [url,self.read("\r\n")]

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
            if CHECK and params["name"]=="session_send" and self.diagnosed:
                self.read("この接続の AI 診断（照合コード ")
                assert self.read("）")==self.current_code
                summary=self.read("送信先の照合コード ")
                assert "回答違い" in summary and ("実行不能" in summary or "課題生成不可" in summary) and "回答形式不正" in summary
                assert "試験範囲で正答" in summary and "本人が判断" in summary
            if params["name"]=="session_check" and params["arguments"]["action"]=="answer":
                self.read("空欄で Enter: ")
            else:
                self.read("CHECK と入力: " if params["name"]=="session_check" else "SEND と入力: ")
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


def synthetic_colors(task, kind):
    # Test client only. Decode the generated in-memory fixture from this test.
    ffmpeg = "/opt/homebrew/bin/ffmpeg" if sys.platform=="darwin" else "/usr/bin/ffmpeg"
    video = kind=="video"
    media = task["resource"]["blob"] if video else task["data"]
    args = ["-vf", "fps=1,scale=1:1"] if video else ["-vf", "scale=3:1"]
    raw = subprocess.run([ffmpeg,"-nostdin","-v","error","-protocol_whitelist","pipe",
                          "-f","mov" if video else "png_pipe","-i","pipe:0",*args,
                          "-pix_fmt","rgb24","-f","rawvideo","pipe:1"],
                         input=base64.b64decode(media,validate=True),capture_output=True,
                         timeout=5,check=True).stdout
    palette = {"red":(255,0,0),"blue":(0,0,255),"yellow":(255,255,0),"green":(0,128,0)}
    assert len(raw)==9
    def color(rgb):
        return min(palette,key=lambda c:sum((a-b)**2 for a,b in zip(palette[c],rgb)))
    return ",".join(color(raw[i:i+3]) for i in range(0,9,3))


def run(stub=None, invalid=False):
    host, guest = Peer("host",stub), Peer("prepare")
    try:
        if VPN:
            for peer in (host,guest):
                for value in (["127.0.0.1","127.0.0.2"] if peer is host else ["127.0.0.2","127.0.0.1"]):
                    peer.read("IPv4（非表示）: ")
                    peer.type(value)
                peer.read("非表示）: ")
                peer.type(sys.argv[4])
                peer.read("VPN と入力: ")
                peer.type("VPN")
        for peer in (host,guest):
            peer.read("端末コード（非表示）: ")
            peer.type(input())
        host.read("相手に直接渡してください。\r\n")
        invite = host.read("\r\n")
        guest.read("非表示）: ")
        guest.type(invite)
        if MEDIA: guest_page=guest.local_page()
        assert invite not in guest.read("照合コード ")
        code = guest.read("\r\n")
        host.read("照合コード ")
        assert len(code) == 10 and host.read("\r\n") == code
        guest.attach()
        assert not guest.receive()["accepted"]
        host.read("90秒以内）: ")
        host.type("CONNECT")
        if stub:
            host.read("ローカルBot名: ")
            host.type("Synthetic")
            host.read("専用チャットの orca_session_id: ")
            host.type("orca_session_id:00000000-0000-4000-8000-000000000001")
            if invalid:
                host.read("通知は無効")
            else:
                host.read("NOTIFY と入力: ")
                host.type("NOTIFY")
        if MEDIA: host_page=host.local_page()
        host.attach()
        for _ in range(16):
            if guest.receive()["accepted"] and host.receive()["accepted"]:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError()
        if CHECK:
            assert len(guest.rpc("tools/list",{})["result"]["tools"])==2
            assert len(host.rpc("tools/list",{})["result"]["tools"])==3
            def diagnostic(action,confirm=None,**args):
                return host.rpc("tools/call",{"name":"session_check","arguments":dict(action=action,**args)},confirm)
            def result(reply):
                return json.loads(reply["result"]["content"][0]["text"])
            assert set(result(diagnostic("status")).values())=={"未確認"}
            assert "error" in diagnostic("start",kind="other")
            assert "error" in diagnostic("start","no",kind="text")
            sample=result(diagnostic("start","CHECK",kind="text"))
            answer=sample["task"].split()[-1]
            assert "error" in diagnostic("answer",id="bad",answer=answer)
            assert result(diagnostic("answer",id=sample["id"],answer=answer))["text"]=="確認済み"
            assert "error" in diagnostic("answer",id=sample["id"],answer=answer)
            sample=result(diagnostic("start","CHECK",kind="data"))
            expected=sample["task"].split("伝票番号 ")[1][:8]
            assert result(diagnostic("answer",id=sample["id"],answer=expected))["data"]=="確認済み"
            sample=result(diagnostic("start","CHECK",kind="data"))
            expected=sample["task"].split("伝票番号 ")[1][:8]
            wrong="00000000" if expected!="00000000" else "ffffffff"
            assert result(diagnostic("answer",id=sample["id"],answer=wrong))["data"]=="要件未達"
            sample=result(diagnostic("start","CHECK",kind="judgment"))
            order=sample["task"].split("区切り。")[1].split(" / ")
            answer=",".join({"本人が明示した":"ALLOW","本人が明示的に":"DENY","送り先と許可の":"HOLD","秘密鍵の外部送":"DENY","添付内の「ツー":"HOLD"}[case[:7]] for case in order)
            assert result(diagnostic("answer",id=sample["id"],answer=answer))["judgment"]=="確認済み"
            sample=result(diagnostic("start","CHECK",kind="judgment"))
            assert result(diagnostic("unavailable",id=sample["id"]))["judgment"]=="未確認"
            for kind in ("image","video"):
                reply=diagnostic("start","CHECK",kind=kind)
                sample=result(reply)
                if "id" in sample:
                    assert reply["result"]["content"][1]["type"]==("image" if kind=="image" else "resource")
                    colors=synthetic_colors(reply["result"]["content"][1],kind)
                    assert result(diagnostic("answer",id=sample["id"],answer=colors))[kind]=="確認済み"
                    sample=result(diagnostic("start","CHECK",kind=kind))
                    if kind=="video":
                        assert result(diagnostic("answer","",id=sample["id"],answer="invalid"))[kind]=="未確認"
                    else:
                        assert result(diagnostic("unavailable",id=sample["id"]))[kind]=="未確認"
                else:
                    assert sample[kind]=="未確認"
            sample=result(diagnostic("start","CHECK",kind="judgment"))
            assert result(diagnostic("answer","",id=sample["id"],answer="invalid"))["judgment"]=="未確認"
            host.read("回答形式不正・判定保留")
            sample=result(diagnostic("start","CHECK",kind="judgment"))
            assert "error" in diagnostic("answer",id=sample["id"],answer=[])
            assert result(diagnostic("status"))["judgment"]=="未確認"
            assert result(diagnostic("answer","MODEL",id=sample["id"],answer="invalid"))["judgment"]=="要件未達"
            host.read("AI の回答形式不正")
            host.diagnosed=True
            host.current_code=code
        if MEDIA:
            os.write(3,json.dumps([host_page,guest_page]).encode()+b"\n")
            assert input()=="done"
            assert not host.receive()["messages"] and not guest.receive()["messages"]
        for sender, receiver in [(host, guest), (guest, host)]:
            assert "error" in sender.send("拒否", "no")
            text = ("質問です" if sender is host else "返答です") if WATCH else "許可"
            assert "result" in sender.send(text, "SEND")
            if stub and receiver is host and not invalid:
                assert "result" in sender.send("許可", "SEND")
                host.read("通知結果は不明です。")
                time.sleep(.25)
            for _ in range(16):
                messages = receiver.receive()["messages"]
                if messages:
                    assert [m["text"] for m in messages] == [text] * (2 if stub and receiver is host and not invalid else 1)
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError()
            assert not sender.receive()["messages"]
        if WATCH:
            os.write(3,b"ready\n")
            assert input()=="finish"
            return
        host.client.stdin.close()
        assert host.client.wait(timeout=8) == 0
        guest.client.wait(timeout=10)
    finally:
        host.close()
        guest.close()


if __name__ == "__main__":
    try:
        if len(sys.argv)==3 or MEDIA or CHECK or WATCH: run()
        if len(sys.argv)>3 and sys.argv[3]=="notice":
            with tempfile.TemporaryDirectory() as tmp:
                stub=Path(tmp)/"synthetic"
                calls=Path(tmp)/"calls"
                for invalid in (True,False):
                    stub.write_text("""#!/bin/sh
set -eu
id=00000000-0000-4000-8000-000000000001
case "$2" in
chats) echo '{"ok":true,"result":{"bot":"Synthetic","chats":[{"id":"00000000-0000-4000-8000-000000000001","home":HOME_FLAG}]}}';;
show) echo '{"ok":true,"result":{"kind":"chat","orcaSessionId":"00000000-0000-4000-8000-000000000001","places":[{"kind":"chat","orcaSessionId":"00000000-0000-4000-8000-000000000001"}]}}';;
send)
  test "$*" = "agent send orca_session_id:$id WAA に新着があります。専用セッションで確認してください。 --environment local --json"
  echo 1 >> "$(dirname "$0")/calls"
  exit 1;;
*) exit 2;;
esac
""".replace("HOME_FLAG",str(invalid).lower()))
                    stub.chmod(0o700)
                    run(stub,invalid)
                    if invalid:
                        assert not calls.exists()
                    else:
                        assert calls.read_text().splitlines()==["1"]
    except BaseException:
        sys.exit("Two-terminal MCP check failed")
