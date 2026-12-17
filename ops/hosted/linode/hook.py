"""Pre-job guard. Never interpolate event data into script text or diagnostics."""

import json
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
if __package__:
    from . import check
else:
    import check

REPO = "kandotrun/we-are-agents-linode"


def guard(env):
    tag = env["GITHUB_REF_NAME"]
    check.parse(tag)
    sha = check.pin()
    ref = "refs/tags/" + tag
    expected = {
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_REF": ref,
        "GITHUB_REF_TYPE": "tag",
        "GITHUB_SHA": sha,
        "GITHUB_WORKFLOW_SHA": sha,
        "GITHUB_WORKFLOW_REF": REPO + "/.github/workflows/check.yml@" + ref,
    }
    for key, value in expected.items():
        if env.get(key) != value:
            print("Hook rejected field", key, file=sys.stderr)
            raise ValueError()
    path = Path(env["GITHUB_EVENT_PATH"])
    check.p.require(
        path.is_absolute() and stat.S_ISREG(path.lstat().st_mode) and path.stat().st_size < 2**20
    )
    event = json.loads(path.read_bytes())
    check.p.require(
        event["repository"]["full_name"] == REPO
        and event["repository"]["private"] is True
        and event["ref"] == ref
        and event["after"] == sha
        and event["created"] is True
        and event["deleted"] is False
        and event["forced"] is False
    )
    check.p.require(check.tag_for(check.current()[0]) == tag)


if __name__ == "__main__":
    try:
        guard(os.environ)
        print("Verified private workflow, commit, tag push and signed publication record")
    except Exception:
        print("Private verification job rejected", file=sys.stderr)
        sys.exit(1)
