"""Owner-only, offline creation of a scoped, opt-in WAA direct send archive."""
import argparse
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path


def create(scope):
    path = Path(scope["sent"])
    if not path.is_absolute() or path.resolve() != path or path.parent.stat().st_mode & 0o077:
        raise ValueError("Use a canonical path in a private directory")
    fields = ("binding", "session", "adapter", "network", "local_key", "local", "peer")
    values = [scope[k] for k in fields]
    if not all(isinstance(v, str) and v for v in values):
        raise ValueError("Missing archive scope")
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE scope(binding TEXT,session TEXT,adapter TEXT,network TEXT,
                               public_key TEXT,sender TEXT,recipient TEXT);
            CREATE TABLE sent(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,sent_at INTEGER NOT NULL);
        """)
        db.execute("INSERT INTO scope VALUES (?,?,?,?,?,?,?)", values)
        db.commit()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    for scope in json.loads(args.config.read_text())["direct"]:
        if scope.get("sent"):
            create(scope)
