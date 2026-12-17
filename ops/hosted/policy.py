"""Immutable upstream identities and bounded, authenticated evidence."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
import urllib.request

REPO = "kandotrun/we-are-agents"
REPO_ID = "1459502498"
OWNER_ID = "79746996"
REF = "refs/heads/main"
FLOW = ".github/workflows/hosted-deploy.yml"
SIGNER = f"{REPO}/{FLOW}@{REF}"
ISSUER = "https://token.actions.githubusercontent.com"
QUEUE = Path("/var/lib/waa-receiver")
PUBLIC = Path("/var/lib/waa-publish")
CONF = Path("/etc/waa-deploy")
MAX = 64 * 1024 * 1024
BUNDLE = 512 * 1024
PROXIES = {}


def require(value):
    if not value:
        raise ValueError("invalid deployment evidence")


def identity(commit, run, attempt):
    require(re.fullmatch("[a-f0-9]{40}", commit))
    for value in (run, attempt):
        require(re.fullmatch("[1-9][0-9]{0,19}", value))
    return f"{run}-{attempt}"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def origin():
    value = (CONF / "origin").read_text().strip()
    require(re.fullmatch(r"https://[a-z0-9.-]+", value))
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("unexpected redirect")


def fetch(url, limit=2**20):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(PROXIES), NoRedirect())
    opener.addheaders = [("User-Agent", "We-Are-Agents-Hosted-Deployment/1.0")]
    with opener.open(url, timeout=12) as response:
        data = response.read(limit + 1)
        require(response.status == 200 and len(data) <= limit)
        return data


def api(path):
    # Anonymous API responses can retain an old main tip or run attempt.
    separator = "&" if "?" in path else "?"
    fresh = f"{path}{separator}_waa={time.time_ns()}"
    return json.loads(fetch(f"https://api.github.com/repos/{REPO}/{fresh}", 4 * 1024 * 1024))


def check_tip(commit):
    require(api("git/ref/heads/main")["object"]["sha"] == commit)


def check_run(commit, run, attempt):
    identity(commit, run, attempt)
    check_tip(commit)
    actual = fetch(f"https://raw.githubusercontent.com/{REPO}/{commit}/{FLOW}")
    require(actual == (CONF / "trusted-workflow.yml").read_bytes())
    data = api(f"actions/runs/{run}")
    require(
        str(data["repository"]["id"]) == REPO_ID
        and str(data["repository"]["owner"]["id"]) == OWNER_ID
        and data["repository"]["full_name"] == REPO
        and data["event"] == "push"
        and data["head_branch"] == "main"
        and data["head_sha"] == commit
        and data["path"] == FLOW
        and str(data["run_attempt"]) == attempt
        and str(data["id"]) == run
        and data["status"] == "in_progress"
    )
    runs = api("actions/runs?event=push&branch=main&per_page=50&head_sha=" + commit)["workflow_runs"]
    for name in ("ci", "hosted"):
        selected = [
            r
            for r in runs
            if r["path"] == f".github/workflows/{name}.yml"
            and r["head_sha"] == commit
            and r["event"] == "push"
        ]
        require(selected and max(selected, key=lambda r: r["id"])["conclusion"] == "success")


def signed_identity(verified, commit, run, attempt, sha):
    identity(commit, run, attempt)
    root = f"https://github.com/{REPO}"
    invocation = f"{root}/actions/runs/{run}/attempts/{attempt}"
    require(len(verified) == 1)
    evidence = verified[0]["verificationResult"]
    cert = evidence["signature"]["certificate"]
    expected = {
        "issuer": ISSUER,
        "buildTrigger": "push",
        "runnerEnvironment": "github-hosted",
        "sourceRepositoryRef": REF,
        "sourceRepositoryIdentifier": REPO_ID,
        "sourceRepositoryOwnerIdentifier": OWNER_ID,
        "sourceRepositoryDigest": commit,
        "buildSignerDigest": commit,
        "runInvocationURI": invocation,
        "buildSignerURI": "https://github.com/" + SIGNER,
    }
    require(all(cert.get(k) == v for k, v in expected.items()))
    stmt = evidence["statement"]
    require(len(stmt["subject"]) == 1 and stmt["subject"][0]["digest"]["sha256"] == sha)
    require(stmt["predicateType"] == "https://slsa.dev/provenance/v1")
    require(stmt["predicate"]["runDetails"]["metadata"]["invocationId"] == invocation)


def verify(directory, commit, run, attempt):
    verify_bundle(directory, commit, run, attempt)
    check_run(commit, run, attempt)


def verify_bundle(directory, commit, run, attempt):
    """Executed under a separate unprivileged identity against a root-owned snapshot."""
    identity(commit, run, attempt)
    command = [
        "/opt/waa-tools/gh",
        "attestation",
        "verify",
        str(directory / "waa-hosted.tar.gz"),
        "--repo",
        REPO,
        "--bundle",
        str(directory / "bundle.json"),
        "--custom-trusted-root",
        str(CONF / "trusted-root.jsonl"),
        "--source-ref",
        REF,
        "--source-digest",
        commit,
        "--signer-digest",
        commit,
        "--signer-workflow",
        f"{REPO}/{FLOW}",
        "--deny-self-hosted-runners",
        "--format",
        "json",
    ]
    result = subprocess.run(
        command,
        capture_output=True,
        timeout=40,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": "/nonexistent",
            "GH_NO_UPDATE_NOTIFIER": "1",
            **proxy_env(),
        },
    )
    signed_identity(
        json.loads(result.stdout),
        commit,
        run,
        attempt,
        digest((directory / "waa-hosted.tar.gz").read_bytes()),
    )


def proxy_env():
    return {"https_proxy": PROXIES["https"], "HTTPS_PROXY": PROXIES["https"]} if PROXIES else {}
