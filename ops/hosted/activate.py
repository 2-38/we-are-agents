"""Root-owned, fixed-operation installer. Treat ingress and all uploaded bytes as untrusted."""

import fcntl
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import tarfile
import tempfile
import time
import policy as p
from inspect_release import APP, INSTALL, sync_dir

BASE = Path("/opt/waa-deploy")
CURRENT = INSTALL / "current"
RELEASES = INSTALL / "releases"
DRAIN = p.PUBLIC / "drain"
CHECKING = p.PUBLIC / "drain.checking"
TRANSACTION = p.PUBLIC / "switch.json"


def child(user, *args):
    print("Checking", args[0], flush=True)
    return subprocess.run(
        ["/usr/bin/python3", "-IB", str(BASE / "entry.py"), *args],
        env={"PATH": "/usr/bin:/bin"},
        cwd="/",
        user=user,
        group=user,
        extra_groups=[],
        timeout=160,
        capture_output=True,
        check=True,
    ).stdout


def service(*args):
    subprocess.run(
        ["/usr/bin/systemctl", *args, "waa-hosted.service"], check=True, capture_output=True, timeout=60
    )


def atomic(path, data):
    temporary = path.with_suffix(".writing")
    with temporary.open("w") as file:
        file.write(json.dumps(data))
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)
    sync_dir(path.parent)


def link(path, destination):
    temporary = path.with_suffix(".swap")
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(destination)
    os.replace(temporary, path)
    sync_dir(path.parent)


def read_request():
    path = p.QUEUE / "request"
    try:
        fd = os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
    except OSError:
        path.unlink(missing_ok=True)
        raise
    try:
        st = os.fstat(fd)
        p.require(stat.S_ISREG(st.st_mode) and st.st_size <= p.MAX + 128)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            line = stream.readline(128)
            packet = stream.read(p.MAX + 1)
    finally:
        os.close(fd)
        path.unlink(missing_ok=True)
    commit, run, attempt = line.decode("ascii").split()
    p.identity(commit, run, attempt)
    return commit, run, attempt, packet


def split(packet, directory):
    size = int.from_bytes(packet[:4], "big")
    p.require(len(packet) <= p.MAX and 0 < size <= p.BUNDLE and 4 + size < len(packet))
    (directory / "bundle.json").write_bytes(packet[4 : 4 + size])
    archive = packet[4 + size :]
    (directory / "waa-hosted.tar.gz").write_bytes(archive)
    return p.digest(archive)


def unpack(archive, directory):
    # Explicit regular files only. Ignore uid/gid, xattrs, modes, links and archive metadata.
    total = 0
    hashes = {}
    with tarfile.open(archive, "r|gz") as source:
        for i, entry in enumerate(source):
            p.require(i < 12000 and len(entry.name) <= 512)
            parts = Path(entry.name).parts
            p.require(not Path(entry.name).is_absolute() and ".." not in parts)
            path = directory.joinpath(*parts)
            if entry.isdir():
                path.mkdir(parents=True, exist_ok=True)
                continue
            p.require(
                entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                and not entry.sparse
                and entry.size >= 0
            )
            total += entry.size
            p.require(total <= 256 * 1024 * 1024 and path != directory / "waa-build.json")
            path.parent.mkdir(parents=True, exist_ok=True)
            data = source.extractfile(entry).read()
            p.require(len(data) == entry.size)
            with path.open("xb") as out:
                out.write(data)
            hashes[str(path.relative_to(directory))] = p.digest(data)
    p.require("server.mjs" in hashes and "bin/node" in hashes)
    (directory / "bin/node").chmod(0o755)
    return hashes


def prepare(archive, release):
    # Only the verifier parses the archive. Copy the validated allowlist through
    # no-follow descriptors into a separate, never user-writable release.
    with tempfile.TemporaryDirectory(dir=RELEASES) as tmp:
        stage = Path(tmp)
        os.chown(stage, pwd.getpwnam("waa-verify").pw_uid, -1)
        hashes = json.loads(child("waa-verify", "unpack", str(archive), tmp))
        os.chown(stage, os.getuid(), -1)
        p.require(
            "server.mjs" in hashes
            and "bin/node" in hashes
            and "waa-build.json" not in hashes
            and len(hashes) <= 12000
        )
        if release.exists():
            check_tree(release, hashes)
            return hashes
        with tempfile.TemporaryDirectory(dir=RELEASES) as target:
            dest = Path(target)
            size = 0
            for name, digest in hashes.items():
                parts = name.split("/")
                p.require(len(name) <= 512 and all(v not in ("", ".", "..") for v in parts))
                fd = os.open(stage, os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    for index, part in enumerate(parts):
                        flags = os.O_DIRECTORY if index < len(parts) - 1 else os.O_NONBLOCK
                        new = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | flags, dir_fd=fd)
                        os.close(fd)
                        fd = new
                    st = os.fstat(fd)
                    size += st.st_size
                    p.require(stat.S_ISREG(st.st_mode) and size <= 256 * 1024 * 1024)
                    with os.fdopen(fd, "rb", closefd=False) as stream:
                        data = stream.read(st.st_size + 1)
                    p.require(len(data) == st.st_size and p.digest(data) == digest)
                finally:
                    os.close(fd)
                out = dest / name
                out.parent.mkdir(parents=True, exist_ok=True)
                with out.open("xb") as file:
                    file.write(data)
            (dest / "bin/node").chmod(0o755)
            dest.chmod(0o755)
            sync_tree(dest)
            dest.rename(release)
            sync_dir(RELEASES)
        return hashes


def sync_tree(directory):
    def fail(error):
        raise error

    for root, _, files in os.walk(directory, topdown=False, onerror=fail):
        for name in files:
            with (Path(root) / name).open("rb") as file:
                os.fsync(file.fileno())
        sync_dir(root)


def check_tree(directory, hashes):
    actual = {}
    for path in directory.rglob("*"):
        st = path.lstat()
        p.require(st.st_uid == os.getuid() and not st.st_mode & 0o022)
        if stat.S_ISDIR(st.st_mode):
            continue
        p.require(stat.S_ISREG(st.st_mode))
        if path != directory / "waa-build.json":
            actual[str(path.relative_to(directory))] = p.digest(path.read_bytes())
    p.require(actual == hashes)


def check_health(release, external):
    for i in range(12 if not external else 2):
        try:
            child("waa-verify", "public" if external else "local", str(release))
            return
        except subprocess.CalledProcessError:
            time.sleep(1)
    raise ValueError("health check failed")


def observe(blocked=True):
    # Only root changes the gate. The running service reports what it actually
    # sees via the existing private signal and app-UID status reader.
    atomic(DRAIN, os.urandom(32).hex())
    # Encode the required phase in the existing integer-only empty command.
    since = time.time_ns() + (10**20 if blocked else 0)
    service("kill", "--kill-whom=main", "--signal=SIGUSR2")
    return child(APP, "empty", str(since)) == b"empty\n"


def wait_empty():
    deadline = time.monotonic() + 3700
    while time.monotonic() < deadline:
        if observe(False):
            return
        time.sleep(10)
    raise TimeoutError()


def reopen():
    # A previous unlink may have succeeded while its directory sync failed.
    # Flush that absence before removing the write barrier, including on restart.
    p.require(not TRANSACTION.exists())
    sync_dir(p.PUBLIC)
    CHECKING.unlink(missing_ok=True)
    sync_dir(p.PUBLIC)
    DRAIN.unlink(missing_ok=True)
    sync_dir(p.PUBLIC)


def rollback():
    if TRANSACTION.exists():
        tx = json.loads(TRANSACTION.read_bytes())
        previous = Path(tx["previous"])
        p.require(previous.parent == RELEASES and previous.is_dir())
        if tx["reload"]:
            atomic(previous / "waa-build.json", tx["old"])
        else:
            service("stop")
        if tx["restore"]:
            # Never restore across an unproven window of possible user writes.
            p.require(tx.get("closed") is True and tx.get("gate") == p.digest(CHECKING.read_bytes()))
            child(APP, "restore", tx["job"])
            tx["restore"] = False
            atomic(TRANSACTION, tx)
        link(CURRENT, previous)
        if tx["published"]:
            link(p.PUBLIC / "current", tx["published"])
        else:
            (p.PUBLIC / "current").unlink(missing_ok=True)
            sync_dir(p.PUBLIC)
        if not tx["reload"]:
            service("start")
        check_health(previous, False)
        if not tx["reload"]:
            p.require(observe())
        TRANSACTION.unlink()
    reopen()


def newer(current, info):
    if current["signed"]:
        old, new = int(current["run"]), int(info["run"])
        p.require(
            new > old
            or (
                new == old
                and current["commit"] == info["commit"]
                and int(info["attempt"]) > int(current["attempt"])
            )
        )
    if current["commit"] == info["commit"]:
        p.require(current["sha256"] == info["sha256"])


def switch(job, info, directory, release, hashes):
    previous = CURRENT.resolve(strict=True)
    p.require(previous.parent == RELEASES and previous.is_dir())
    old = json.loads((previous / "waa-build.json").read_bytes())
    newer(old, info)
    same = old["sha256"] == info["sha256"]
    p.require(same == (previous == release))
    public = p.PUBLIC / "current"
    tx = dict(
        job=job,
        previous=str(previous),
        restore=False,
        reload=same,
        old=old,
        published=str(public.resolve(strict=True)) if public.is_symlink() else None,
    )
    evidence = (info["commit"], info["run"], info["attempt"])
    try:
        if not same:
            wait_empty()
        child("waa-verify", "tip", *evidence)
        check_tree(release, hashes)
        if not same:
            atomic(CHECKING, os.urandom(32).hex())
            p.require(observe())
            tx["gate"] = p.digest(CHECKING.read_bytes())
        atomic(TRANSACTION, tx)
        if not same:
            service("stop")
            child(APP, "backup", job)
            tx["restore"] = True
            tx["closed"] = False
            atomic(TRANSACTION, tx)
        atomic(release / "waa-build.json", info)
        if not same:
            link(CURRENT, release)
            service("start")
        check_health(release, False)
        if not same:
            p.require(observe())
            tx["closed"] = True
            atomic(TRANSACTION, tx)
        link(public, directory)
        check_health(release, True)
        child("waa-verify", "tip", *evidence)
        if not same:
            # Losing the final proof is not evidence that writes stayed blocked.
            tx["closed"] = False
            atomic(TRANSACTION, tx)
            p.require(observe() and tx["gate"] == p.digest(CHECKING.read_bytes()))
        TRANSACTION.unlink()
    except BaseException:
        rollback()
        raise
    reopen()


def main():
    os.umask(0o022)
    with (p.PUBLIC / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rollback()
        if not (p.QUEUE / "request").is_symlink() and not (p.QUEUE / "request").exists():
            return
        commit, run, attempt, packet = read_request()
        job = p.identity(commit, run, attempt)
        result = p.PUBLIC / "results" / job
        p.require(not result.exists())
        status = {"status": "failure", "commit": commit}
        try:
            released = p.PUBLIC / "archives"
            with tempfile.TemporaryDirectory(dir=released) as tmp:
                stage = Path(tmp)
                stage.chmod(0o755)
                sha = split(packet, stage)
                del packet
                child("waa-verify", "verify", str(stage), commit, run, attempt)
                info = dict(signed=True, commit=commit, sha256=sha, run=run, attempt=attempt)
                newer(json.loads((CURRENT / "waa-build.json").read_bytes()), info)
                release = RELEASES / sha[:12]
                directory = released / job
                hashes = prepare(stage / "waa-hosted.tar.gz", release)
                sync_tree(stage)
                stage.rename(directory)
                sync_dir(released)
            switch(job, info, directory, release, hashes)
            status.update(status="success", sha256=sha)
        finally:
            atomic(result, status)
