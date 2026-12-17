"""Submit one immutable check tag. This identity never runs the build."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
if __package__:
    from . import check
else:
    import check

REMOTE = "git@github.com:kandotrun/we-are-agents-linode.git"
HOME = Path("/var/lib/waa-trigger")
SSH = (
    "/usr/bin/ssh -F /dev/null -i /etc/waa-trigger/key -o BatchMode=yes "
    "-o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null "
    "-o UserKnownHostsFile=/etc/waa-trigger/known_hosts -o UpdateHostKeys=no "
    "-o ForwardAgent=no -o ConnectTimeout=12"
)


def git(directory, *args):
    return subprocess.run(
        ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=directory,
        env={
            "HOME": str(HOME),
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ALLOW_PROTOCOL": "ssh",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_SSH_COMMAND": SSH,
        },
        timeout=40,
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()


def trigger():
    info, _, _ = check.current()
    tag = check.tag_for(info)
    commit = check.pin()
    ref = "refs/tags/" + tag
    sent = HOME / tag
    if sent.exists():
        check.p.require(sent.read_text() == commit)
        return
    with tempfile.TemporaryDirectory() as directory:
        git(directory, "init", "--bare", "--template=")

        def lookup():
            return git(directory, "ls-remote", "--refs", REMOTE, ref)

        if not lookup():
            git(directory, "fetch", "--depth=1", "--no-tags", REMOTE, commit)
            check.p.require(git(directory, "rev-parse", "FETCH_HEAD^{commit}") == commit)
            check.p.require(check.current()[0] == info)
            git(directory, "push", "--no-verify", REMOTE, commit + ":" + ref)
        check.p.require(lookup() == commit + "\t" + ref)
        temp = HOME / "sent.tmp"
        temp.write_text(commit)
        temp.replace(sent)


if __name__ == "__main__":
    try:
        trigger()
    except Exception as error:
        print("Trigger failed", type(error).__name__, file=sys.stderr)
        sys.exit(1)
