"""Linux owner-operated retention for one private gocryptfs mount at a time."""
import argparse
import fcntl
import json
import os
import resource
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

WINDOW = 180 * 86400


def enter(cipher, mount):
    # Pin the mount as cwd before checking. Normal unmount must fail while in use.
    if not mount.is_absolute() or mount.resolve(strict=True) != mount:
        raise ValueError
    os.chdir(mount)
    info = mount.stat()
    if (info.st_uid != os.getuid() or info.st_mode & 0o077 or
            not os.path.samestat(info, os.stat("."))):
        raise ValueError
    subprocess.run(["findmnt", "--mountpoint", str(mount), "--source",
                    str(cipher.resolve(strict=True)), "--types", "fuse.gocryptfs"],
                   stdout=subprocess.DEVNULL, check=True)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    tmp = mount / "state"
    if (tmp.resolve(strict=True) != tmp or tmp.stat().st_dev != info.st_dev or
            not tmp.is_dir() or tmp.stat().st_mode & 0o077 or not os.access(tmp, os.W_OK)):
        raise ValueError
    os.environ.update(TMPDIR=str(tmp), SQLITE_TMPDIR=str(tmp))
    tempfile.tempdir = str(tmp)


def private_file(mount, path):
    path = mount / path
    info = path.stat()
    if (not path.is_relative_to(mount) or path.resolve(strict=True) != path
            or not path.is_file() or info.st_nlink != 1 or info.st_dev != mount.stat().st_dev
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError
    return path


# Only erase content in rows also used for replay protection / sequence allocation.
# An empty body cannot authorize a retry of an expired nonempty post.
RULES = {
    "groups": [
        ("group_messages", "UPDATE group_messages SET body='', sender_label=''",
         "unixepoch(recorded_at) < ? AND body <> ''"),
        ("group_post_reservations", "UPDATE group_post_reservations SET body=''",
         "unixepoch(recorded_at) < ? AND body <> ''"),
    ],
    "sent": [("sent", "DELETE FROM sent", "sent_at < ? * 1000")],
    "received": [("received", "DELETE FROM received", "sent_at < ? * 1000")],
    "collector": [
        ("telemetry_events", "DELETE FROM telemetry_events", "ts_epoch_secs < ?"),
        ("cloudflared_samples", "DELETE FROM cloudflared_samples", "ts_epoch_secs < ?"),
    ],
    "outbox": [
        ("outbox", """UPDATE outbox SET draft_body=NULL, safe_summary='',
            judge_reason_ja='', rejection_reason=NULL""",
         """unixepoch(updated_at) < ? AND status IN
         ('approved_sent','superseded','rejected','expired') AND
         (draft_body IS NOT NULL OR safe_summary <> '' OR judge_reason_ja <> ''
          OR rejection_reason IS NOT NULL)"""),
    ],
}


def prune_db(path, kind, cutoff, apply):
    mode = "rw" if apply else "ro"
    count = 0
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True)) as db:
        db.executescript("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")
        if apply:
            db.executescript("PRAGMA secure_delete=ON; BEGIN IMMEDIATE;")
        if db.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger'").fetchone():
            raise ValueError
        for table, action, condition in RULES[kind]:
            if apply:
                count += db.execute(f"{action} WHERE {condition}", (cutoff,)).rowcount
            else:
                count += db.execute(f"SELECT count(*) FROM {table} WHERE {condition}",
                                    (cutoff,)).fetchone()[0]
        if apply:
            db.commit()
            if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                raise RuntimeError("checkpoint busy")
    return count


def prune_audit(path, cutoff, apply):
    with closing(os.fdopen(os.open(path.with_suffix(".jsonl.lock"), os.O_CREAT |
                                   os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "ab")) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        count = 0
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            target = Path(tmp) / "audit"
            with path.open("rb") as source, target.open("xb") as out:
                for line in source:
                    when = datetime.strptime(json.loads(line)["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
                    if when.replace(tzinfo=timezone.utc).timestamp() < cutoff:
                        count += 1
                    elif apply:
                        out.write(line)
                if apply and count:
                    out.flush()
                    os.fsync(out.fileno())
            if apply and count:
                os.replace(target, path)
                fd = os.open(path.parent, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cipher", type=Path)
    parser.add_argument("mount", type=Path)
    commands = parser.add_subparsers(dest="action", required=True)
    run = commands.add_parser("run")
    run.add_argument("command", nargs=argparse.REMAINDER)
    prune = commands.add_parser("prune")
    prune.add_argument("--apply", action="store_true")
    prune.add_argument("kind", choices=[*RULES, "audit"])
    prune.add_argument("file", type=Path)
    commands.add_parser("capacity")
    args = parser.parse_args()
    enter(args.cipher, args.mount)
    if args.action == "run":
        if not args.command:
            parser.error("missing command")
        os.execvp(args.command[0], args.command)
    if args.action == "capacity":
        size, _, free = shutil.disk_usage(args.mount)
        print(json.dumps({"free_bytes": free, "total_bytes": size}))
        return 1 if free < max(size // 5, 1024**3) else 0
    path = private_file(args.mount, args.file)
    cutoff = int(time.time()) - WINDOW
    count = (prune_audit(path, cutoff, args.apply) if args.kind == "audit"
             else prune_db(path, args.kind, cutoff, args.apply))
    print(json.dumps({"apply": args.apply, "expired": count}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Storage check or maintenance failed. Check mount, permissions, schema and space.")
