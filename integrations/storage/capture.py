"""Optional local copy of verified direct receipts. Run separately from the read-only viewer."""
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from retention import WINDOW, enter, private_file

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "viewer"))
from history import incoming


def capture(mount, scope, now):
    for key in ("ledger", "inbox"):
        private_file(mount, Path(scope[key]))
    path = Path(scope["received"])
    if (not path.is_relative_to(mount) or path.resolve() != path
            or path.parent.stat().st_dev != mount.stat().st_dev):
        raise ValueError
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        pass
    private_file(mount, path)
    identity = tuple(scope[k] for k in ("network", "local", "peer", "peer_key", "ledger", "inbox"))
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
        db.executescript("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; BEGIN IMMEDIATE;")
        if not db.execute("SELECT 1 FROM sqlite_schema").fetchone():
            db.execute("CREATE TABLE scope(network,local,peer,peer_key,ledger,inbox)")
            db.execute("INSERT INTO scope VALUES(?,?,?,?,?,?)", identity)
            db.execute("CREATE TABLE received(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,"
                       "sent_at INTEGER NOT NULL)")
        if db.execute("SELECT * FROM scope").fetchall() != [identity]:
            raise ValueError
        for mid, wire, timestamp, _ in incoming(scope):
            if (now - WINDOW) * 1000 <= timestamp <= (now + 300) * 1000:
                db.execute("INSERT OR IGNORE INTO received VALUES(?,?,?)", (mid, wire, timestamp))
        db.commit()


if __name__ == "__main__":
    try:
        cipher, mount, config = map(Path, sys.argv[1:])
        enter(cipher, mount)
        for item in json.loads(private_file(mount, config).read_text()).get("direct", []):
            if item.get("received"):
                capture(mount, item, int(time.time()))
    except Exception:
        sys.exit("Cannot archive incoming messages. Check encrypted storage and scope.")
