"""Real stdio over two temporary PTYs. Never print configuration or peer content."""
import json
import select
import subprocess
import sys
import time
from pair_test import Peer


def pair(profile, write, allow):
    host = Peer("host", profile=profile, write=write)
    guest = Peer("prepare")
    try:
        for peer in (host,guest):
            peer.read("端末コード（非表示）: ")
            peer.type(input())
        host.read("相手に直接渡してください。\r\n")
        link = host.read("\r\n")
        guest.read("非表示）: ")
        guest.type(link)
        guest.read("照合コード ")
        code = guest.read("\r\n")
        host.read("照合コード ")
        assert code == host.read("\r\n")
        guest.attach()
        assert not guest.receive()["accepted"]
        host.read("90秒以内）: ")
        host.type("CONNECT")
        host.read("今回の設定（JSON）\r\n")
        data = host.read("\r\n")
        assert code not in data and link not in data
        cfg = json.loads(data)
        server = cfg.get("mcpServers", cfg.get("servers"))["waa"]
        host.client = subprocess.Popen([server["command"], *server["args"]],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, env={})
        meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}
        for method in ("server/discover","tools/list"):
            result=host.rpc(method,{"_meta":meta})["result"]
            assert result["ttlMs"]==0 and result["cacheScope"]=="private" and result["resultType"]=="complete"
        assert host.rpc("tools/list",{"_meta":dict(meta,**{"io.modelcontextprotocol/protocolVersion":"1900-01-01"})})["error"]["code"]==-32022
        host.client.stdin.close()
        assert host.client.wait(timeout=5)==0
        host.client = subprocess.Popen([server["command"], *server["args"]],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, env={})
        if write: host.rpc("initialize", {"protocolVersion":"2025-06-18"})
        names = [tool["name"] for tool in host.rpc("tools/list", {"_meta":meta})["result"]["tools"]]
        assert names == (["session_read","session_send"] if write else ["session_read"])
        if not write:
            assert "error" in host.send("test",None)
        for _ in range(12):
            if guest.receive()["accepted"]:
                break
            time.sleep(.25)
        assert "result" in guest.send("sample","SEND")
        request = {"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"session_read"}}
        if not write: request["params"]["_meta"]=meta
        print(json.dumps(request), file=host.client.stdin, flush=True)
        host.read("LINK と入力: ")
        assert not select.select([host.client.stdout],[],[],.12)[0]
        host.type("LINK" if allow else "no")
        assert select.select([host.client.stdout],[],[],5)[0]
        reply = json.loads(host.client.stdout.readline())
        if not allow:
            assert "error" in reply and "sample" not in json.dumps(reply)
            return
        result = json.loads(reply["result"]["content"][0]["text"])
        assert result["write"] == write
        assert [m["text"] for m in result["messages"]] == ["sample"]
        if not write: host.rpc("initialize", {"protocolVersion":"2025-06-18"})
        assert host.receive()["messages"] == []
        if write:
            assert "error" in host.send("test","no")
            assert not guest.receive()["messages"]
            assert "result" in host.send("test","SEND")
        host.client.stdin.close()
        assert host.client.wait(timeout=8)==0
        stale = subprocess.run([server["command"], *server["args"]], input=b"",
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={}, timeout=5)
        assert stale.returncode != 0
    finally:
        host.close()
        guest.close()


try:
    pair("t3-code", True, True)
    pair("vscode", False, True)
    pair("muse-code", False, False)
except BaseException:
    sys.exit("Dedicated profile test failed")
