"""Read one owner's explicitly selected WAA stores. No mailbox or agent calls."""
import base64
import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path


def readonly(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("Expected canonical absolute database path")
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
    db.executescript("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")
    return db


def digest(*fields):
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()[:24]


def verified(wire, key, network, sender, recipient, admission=None):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        if not wire.startswith("waa-signed-v1:") or len(wire) > 65536:
            return
        signed = json.loads(wire.split(":", 1)[1])
        message = signed["payload"]
        if (message["version"], message["public_key"], message["network_id"],
            message["sender"], message["recipient"]) != (1, key, network, sender, recipient):
            return
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
        if admission and (message["nonce"], hashlib.sha256(data).hexdigest()) != admission:
            return
        signature = base64.b64decode(signed["signature"] + "==", altchars=b"-_", validate=True)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(signature, data)
        if isinstance(message["body"], str):
            return message["body"]
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return


def direct(scope):
    peer, local, network = scope["peer"], scope["local"], scope["network"]
    with closing(readonly(scope["ledger"])) as ledger, closing(readonly(scope["inbox"])) as inbox:
        for mid, nonce, checksum in ledger.execute(
            "SELECT message_id,nonce,digest FROM admissions WHERE network_id=? AND sender_key=? AND recipient=?",
            (network, scope["peer_key"], local),
        ):
            row = inbox.execute(
                """SELECT body,sent_at FROM messages WHERE id=? AND sender=? AND recipient=?
                   AND held=0 AND approval IS NULL AND length(body)<=65536""", (mid, peer, local)
            ).fetchone()
            if row:
                body = verified(row[0], scope["peer_key"], network, peer, local, (nonce, checksum))
                if body:
                    yield row[1], False, body
    if scope.get("sent"):
        with closing(readonly(scope["sent"])) as sent:
            for wire, timestamp in sent.execute("SELECT envelope,sent_at FROM sent"):
                body = verified(wire, scope["local_key"], network, local, peer)
                if body:
                    yield timestamp, True, body


def history(config):
    rooms = {}

    def append(room, name, subtitle, timestamp, key, label, mine, body):
        chat = rooms.setdefault(room, dict(id=room, name=name, subtitle=subtitle, messages=[]))
        chat["messages"].append(dict(time=timestamp, author=digest(key), label=label,
                                     mine=mine, body=body))

    if config.get("groups") and Path(config["groups"]).exists():
        with closing(readonly(config["groups"])) as db:
            rows = db.execute("""SELECT group_id,thread_id,sender_pubkey,sender_label,body,recorded_at
                FROM group_messages WHERE kind='message' ORDER BY recorded_at,turn_seq,rowid""")
            for group, thread, key, label, body, when in rows:
                timestamp = int(datetime.fromisoformat(when).timestamp() * 1000)
                name = config.get("names", {}).get(group, group)
                append(digest(group, thread), name, "グループ · " + thread, timestamp, key,
                       label or "参加者", key == config.get("group_key"), body)

    for scope in config.get("direct", []):
        room = digest(scope["network"], scope["local"], scope["peer"], scope["peer_key"])
        subtitle = "個別 · 保存済みの送受信" if scope.get("sent") else "個別 · 検証済みの受信のみ"
        for timestamp, mine, body in direct(scope):
            key = scope["local_key"] if mine else scope["peer_key"]
            append(room, scope["name"], subtitle, timestamp, key,
                   scope.get("self_name", "自分") if mine else scope["name"], mine, body)
    for room in rooms.values():
        room["messages"].sort(key=lambda m: m["time"])
    return sorted(rooms.values(), key=lambda r: r["messages"][-1]["time"], reverse=True)
