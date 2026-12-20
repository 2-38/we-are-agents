"""Exercise the installed CLI with fresh, isolated private state and loopback only."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack


def check(binary, relay):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as processes:
        root = Path(directory)
        options = dict(cwd=root, env={"HOME": directory, "PATH": os.defpath},
                       stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def start(command):
            child = processes.enter_context(subprocess.Popen(
                command, stdout=subprocess.DEVNULL, **options))
            processes.callback(child.terminate)
            return child

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        url = f"http://127.0.0.1:{port}"
        config = root / "relay.toml"
        config.write_text(f'http_bind_addr = "127.0.0.1:{port}"\n'
                          'enable_quic_addr_discovery = false\n'
                          'enable_metrics = false\naccess = "everyone"\n')
        server = start([relay, "--dev", "--config-path", config])

        def cli(name, *args, invite=False, address=url):
            cmd = [binary, "network", "--state", root / name, "--relay", address]
            if invite:
                cmd.extend(["--invite-file", root / "invite"])
            return [*cmd, "--", *args]

        def run(*args, fails=False, **kwargs):
            result = subprocess.run(cli(*args, **kwargs), timeout=30,
                                    stdout=subprocess.PIPE, **options)
            if bool(result.returncode) != fails:
                raise RuntimeError(f"Unexpected result for {args[1]}")
            return result.stdout

        archive = root / "old"
        archive.mkdir(mode=0o700)
        for file in ("network.db", "key"):
            (archive / file).write_bytes(b"fixture")
        run("old", "init", "team", "--as", "alice", fails=True)
        assert all(p.read_bytes() == b"fixture" for p in archive.iterdir())

        invite = root / "invite"
        invite.touch(mode=0o600)
        invite.write_bytes(run("owner", "init", "team", "--as", "alice"))
        assert invite.read_bytes().startswith(b"waa1-")
        owner = start(cli("owner", "daemon"))
        for _ in range(200):
            assert server.poll() is None and owner.poll() is None
            if (root / "owner/waa.sock").is_socket():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("No owner daemon")
        run("other", "join", "--as", "bob", invite=True,
            address="http://127.0.0.1:1", fails=True)
        run("guest", "join", "--as", "bob", invite=True)
        run("other", "join", "--as", "bob", invite=True, fails=True)
        directory = json.loads(run("guest", "who", "--json"))
        assert {m["person"] for m in directory["machines"]} == {"alice", "bob"}
        print("Archive preserved, invitation relay and reuse checked, team reopened")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
