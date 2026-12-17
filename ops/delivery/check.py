"""One-shot public delivery diagnostics. Run on Linux with Python 3.10+."""

import argparse
import fcntl
import hashlib
import http.client
import json
from pathlib import Path
import os
import re
import signal
import sqlite3
import ssl
import sys
import time
from contextlib import closing
from collections import Counter

HOST = "weareagents.2-38.com"
REPO = "kandotrun/we-are-agents"
PROJECT = "/repos/" + REPO
REF = PROJECT + "/git/ref/heads/main"
BASE = "https://github.com/" + REPO
MANIFEST = "/.well-known/waa-build.json"
# Independent allowlist. Never fetch links supplied by the manifest.
OLD = ("/", "/vault.js", "/app.js", "/channel.js", "/qr.js", "/style.css",
       "/auth.js", "/waa-session.mjs", "/guide", "/verify")
INTERMEDIATE = OLD + ("/agent", "/.well-known/poppy.json")
CURRENT = INTERMEDIATE + ("/poppy/tasks.json", "/poppy/waa-reply-draft/SKILL.md")
LIMIT = 2 * 1024 * 1024


class Invalid(Exception):
    pass


def require(condition):
    if not condition:
        raise Invalid


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def hexadecimal(value, length):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{%d}" % length, value)


def parse(raw):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    commit, sha, signed = data["commit"], data["sha256"], data["signed"]
    require(type(data["schema"]) is int and data["schema"] == 1)
    require(data["repository"] == REPO and type(signed) is bool)
    require(hexadecimal(commit, 40) and hexadecimal(sha, 64))
    require(data["source"] == f"{BASE}/tree/{commit}/hosted")
    keys = {"schema", "repository", "commit", "sha256", "source", "signed", "files"}
    if signed:
        run, attempt = data["run"], data["attempt"]
        for number in (run, attempt):
            require(isinstance(number, str) and re.fullmatch("[1-9][0-9]{0,19}", number))
        keys.update(("run", "attempt", "actions", "attestations", "artifact", "bundle"))
        require(data["actions"] == f"{BASE}/actions/runs/{run}/attempts/{attempt}")
        require(data["attestations"] == f"{BASE}/attestations/sha256:{sha}")
        require(data["artifact"] == "/_deploy/artifact" and data["bundle"] == "/_deploy/bundle")
    require(data.keys() == keys)
    files = data["files"]
    require(type(files) is dict and all(hexadecimal(v, 64) for v in files.values()))
    for paths in (OLD, INTERMEDIATE, CURRENT):
        if files.keys() == set(paths):
            return data, paths
    raise Invalid


class RateLimit(Exception):
    pass


def get(path):
    api = path in (PROJECT, REF)
    require(api or path in CURRENT or path == MANIFEST)
    limit = 65536 if api else 16384 if path == MANIFEST else LIMIT
    host = "api.github.com" if api else HOST
    headers = {"Cache-Control": "no-cache", "Accept-Encoding": "identity"}
    if api:
        headers["User-Agent"] = "waa-delivery-check"
        path += "?_waa=" + str(time.time_ns())
    # Direct connection. No proxy, cookie jar, netrc, redirects or TLS key log.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    with closing(http.client.HTTPSConnection(host, timeout=5, context=context)) as conn:
        conn.request("GET", path, headers=headers)
        with conn.getresponse() as res:
            if api and res.status in (403, 429):
                raise RateLimit
            require(res.status == 200 and "Content-Range" not in res.headers)
            require("Content-Encoding" not in res.headers)
            sizes = res.headers.get_all("Content-Length", [])
            transfer = res.headers.get_all("Transfer-Encoding", [])
            if transfer:
                require(not sizes and transfer == ["chunked"])
            elif sizes:
                require(len(sizes) == 1 and re.fullmatch("[0-9]{1,10}", sizes[0]))
                require(int(sizes[0]) <= limit)
            body = res.read(limit + 1)
            require(0 < len(body) <= limit and (not sizes or len(body) == int(sizes[0])))
            return body


def deadline(*_):
    raise TimeoutError


def inspect_public(expected):
    result = {"status": "fetch_failed", "signature_verified": False}
    try:
        raw = get(MANIFEST)
        try:
            data, paths = parse(raw)
        except (Invalid, ValueError, TypeError, KeyError, RecursionError):
            result["status"] = "invalid_manifest"
            return result
        result.update(commit=data["commit"], files=len(paths), signed_claim=data["signed"],
                      archive_claim_match=None if expected is None else data["sha256"] == expected)
        mismatch = False
        for path in paths:
            if hashlib.sha256(get(path)).hexdigest() != data["files"][path]:
                mismatch = True
        if get(MANIFEST) != raw:
            result["status"] = "changed"
        else:
            result["status"] = "mismatch" if mismatch else "consistent"
    except TimeoutError:
        result["status"] = "timeout"
    except (Invalid, OSError, http.client.HTTPException, ValueError):
        pass
    return result


def tip():
    project = json.loads(get(PROJECT).decode("utf-8"), object_pairs_hook=unique)
    require(type(project["id"]) is int and project["id"] == 1459502498
            and project["full_name"] == REPO and project["default_branch"] == "main")
    ref = json.loads(get(REF).decode("utf-8"), object_pairs_hook=unique)
    require(ref["ref"] == "refs/heads/main" and ref["object"]["type"] == "commit")
    sha = ref["object"]["sha"]
    require(hexadecimal(sha, 40))
    return sha


def delivery(main, expected):
    result = {"status": "not_checked", "signature_verified": False}
    source = "explicit" if main else "latest"
    signal.setitimer(signal.ITIMER_REAL, 45)
    try:
        start = main or tip()
        result = inspect_public(expected)
        if main is None and result["status"] == "timeout":
            source = "unavailable"
        elif main is None and tip() != start:
            source = "changed"
        else:
            result["main"] = start
            if "commit" in result and result["status"] != "changed":
                result["main_match"] = result["commit"] == start
    except RateLimit:
        source = "rate_limited_or_denied"
    except (Invalid, OSError, http.client.HTTPException, ValueError, TypeError, KeyError, RecursionError):
        source = "unavailable"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    result["main_source"] = source
    return result


class Unstable(Exception):
    pass


def snapshot(path):
    require(path.is_file())
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            Path(str(path) + suffix).lstat()
        except FileNotFoundError:
            continue
        raise Unstable("journal_present" if suffix == "-journal" else "wal_present")
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_ctime_ns, stat.st_mtime_ns


def read_rows(path, live):
    before = snapshot(path)
    uri = path.as_uri() + "?mode=ro" + ("" if live else "&immutable=1")
    with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        table = db.execute("SELECT type FROM sqlite_schema WHERE name='cloudflared_samples'").fetchone()
        require(table == ("table",))
        columns = "SELECT ts_epoch_secs,total_requests,request_errors,ha_connections FROM cloudflared_samples "
        # Never infer insertion from a moving LIMIT window.
        suffix = "LIMIT 50001" if live else "ORDER BY ts_epoch_secs DESC LIMIT 61"
        rows = db.execute(columns + suffix).fetchall()
    if snapshot(path) != before:
        raise Unstable("file_changed")
    if len(rows) > 50000:
        raise Unstable("too_many_rows")
    return rows


def live_read(path, handle):
    # Standalone Linux process, local SQLite Unix VFS. Guard the lock-byte
    # page during header preflight so a concurrent WAL transition cannot
    # slip between checking the file format and opening SQLite read-only.
    fd = handle.fileno()
    signal.setitimer(signal.ITIMER_REAL, 0.25)
    try:
        fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB, 512, 1 << 30)
        if not os.path.samestat(path.stat(), os.fstat(fd)):
            raise Unstable("file_changed")
        snapshot(path)
        header = os.pread(fd, 20, 0)
        require(header[:16] == b"SQLite format 3\x00")
        if header[18:20] != b"\x01\x01":
            raise Unstable("wal_present")
        rows = read_rows(path, True)
        if not os.path.samestat(path.stat(), os.fstat(fd)):
            raise Unstable("file_changed")
    except (BlockingIOError, TimeoutError, sqlite3.OperationalError):
        raise Unstable("busy")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        fcntl.lockf(fd, fcntl.LOCK_UN, 512, 1 << 30)
    require(all(type(n) is int and n >= 0 for row in rows for n in row))
    require(all(row[0] > 0 for row in rows))
    return Counter(rows)


def observe(path, seconds):
    # Keep the inode alive across the wait, without a database connection
    # or a lock. The collector inserts and prunes, never updates samples.
    require(path.is_file() and path.absolute() == path.resolve(strict=True))
    with path.open("rb", buffering=0) as handle:
        first = live_read(path, handle)
        time.sleep(seconds)
        last = live_read(path, handle)
    if first == last:
        state = "no_addition"
    elif last.keys() - first.keys():
        state = "added"
    else:
        state = "ambiguous"
    rows = sorted(last.elements())[-61:]
    return rows, {"observation": state, "seconds": seconds, "removed": bool(first - last)}


def tunnel(filename, seconds=None):
    if filename is None:
        return {"status": "skipped"}
    try:
        if seconds is None:
            signal.setitimer(signal.ITIMER_REAL, 5)
            rows = read_rows(Path(filename).resolve(strict=True), False)[::-1]
            extra = {}
        else:
            rows, extra = observe(Path(filename), seconds)
        return dict(summary(rows), **extra)
    except Unstable as exc:
        reason = exc.args[0]
    except (Invalid, sqlite3.Error, OSError, ValueError, RuntimeError):
        reason = "read_failed"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    result = {"status": "unavailable", "reason": reason}
    if seconds is not None:
        result["observation"] = "unavailable"
    return result


def summary(rows):
    if not rows:
        return {"status": "empty"}
    require(all(type(n) is int and n >= 0 for row in rows for n in row))
    require(rows[0][0] > 0)
    age = int(time.time()) - rows[-1][0]
    pairs = list(zip(rows, rows[1:]))
    ambiguous = any(a[0] == b[0] for a, b in pairs)
    reset = any(a[1] > b[1] or a[2] > b[2] for a, b in pairs)
    result = dict(status="observed", collector_freshness="unknown",
                  reported_age_seconds=age, samples=len(rows),
                  reported_time="future" if age < 0 else "stale" if age > 300 else "recent",
                  zero_connections=any(r[3] == 0 for r in rows),
                  gap=any(b[0] - a[0] > 300 for a, b in pairs),
                  counters="insufficient" if not pairs else "ambiguous" if ambiguous
                  else "reset" if reset else "ordered")
    if result["counters"] == "ordered":
        result.update(request_delta=rows[-1][1] - rows[0][1],
                      error_delta=rows[-1][2] - rows[0][2])
    return result


def outcome(public, metrics):
    if public["status"] != "consistent" or "main_match" not in public:
        return 2
    if (not public["main_match"] or public["archive_claim_match"] is False
            or not public["signed_claim"] or public["files"] != len(CURRENT)):
        return 1
    if metrics["status"] == "skipped":
        return 0
    if (metrics.get("observation") == "added" and metrics.get("reported_time") == "recent"
            and metrics["counters"] == "ordered" and not metrics["zero_connections"]
            and not metrics["gap"] and not metrics["error_delta"]):
        return 0
    return 3


def explain(public, metrics):
    if "main" in public:
        print("main", public["main"])
    else:
        print({"changed": "照合中に main が変化。再試行。",
               "rate_limited_or_denied": "GitHub API の制限。時間を置いて再試行。",
               "unavailable": "GitHub API を確認不能。信頼済みの --main で再確認。"}[public["main_source"]])
    print({
        "not_checked": "公開ファイルの照合は未実施。",
        "consistent": "公開ファイルはマニフェストと一致。",
        "invalid_manifest": "マニフェストが不正または未対応。公開ファイル一覧を確認。",
        "timeout": "取得時間を超過。接続を確認して再試行。",
        "fetch_failed": "取得失敗。HTTPS 応答と容量制限を確認。",
        "changed": "照合中に版が変化。配信が落ち着いてから再試行。",
        "mismatch": "ファイルのハッシュに差異。部分更新やキャッシュを確認。",
    }[public["status"]])
    if "commit" in public:
        print(f'公開申告 {public["commit"]} ({public["files"]} 件)',
              {None: "版差保留", True: "main 一致", False: "main と別版。Deploy hosted の進捗を確認。"}[public.get("main_match")],
              "署名ありの申告" if public["signed_claim"] else "署名なし")
        if public["files"] != len(CURRENT):
            print("旧形式。期待する配備版とファイル構成を確認。")
        print("配布物 SHA-256 の申告", {None: "比較なし", True: "一致", False: "相違"}[
            public["archive_claim_match"]])
    print("署名未検証。hosted/README.md の署名検証と verify-public.mjs で確認。")
    if metrics.get("removed"):
        print("既存の計測が減少。保存期間と削除を確認。")
    if "observation" in metrics:
        print({"added": "観測中に新しい計測を確認。遅延到着の可能性あり。",
               "no_addition": "観測中の追加を確認できず。停止とは断定できない。",
               "ambiguous": "削除や重複を検出。新しい計測の有無は確認不能。",
               "unavailable": "観測中の追加は確認不能。"}[metrics["observation"]])
    if metrics["status"] == "observed":
        print("トンネルの正確な受信日時は不明。送信側時刻と収集状況を確認。")
        print(f'直近 {metrics["samples"]} 件、送信側の最終申告は {metrics["reported_age_seconds"]} 秒前。',
              {"recent": "5 分以内", "stale": "古い", "future": "未来時刻"}[metrics["reported_time"]])
        if metrics["gap"]:
            print("申告時刻に 5 分超の間隔あり。")
        if metrics["zero_connections"]:
            print("接続数 0 の記録あり。切断や計測欠落を確認。")
        if metrics["counters"] == "ordered":
            print(f'トンネル差分 要求 {metrics["request_delta"]}、エラー {metrics["error_delta"]}')
        else:
            print({"insufficient": "比較用の観測なし。", "reset": "カウンター減少。再起動や欠測を確認。",
                   "ambiguous": "同一時刻の観測があり順序不明。"}[metrics["counters"]])
    elif metrics["status"] == "unavailable":
        print({"busy": "DB 競合または読み取り時間超過。時間を置いて再試行。",
               "too_many_rows": "観測の上限 5 万件を超過。判定保留。",
               "wal_present": "WAL または共有メモリあり。未反映の観測があり得るため照会を中止。",
               "journal_present": "ジャーナルあり。更新の確定を確認できないため照会を中止。",
               "file_changed": "読み取り中に DB が変化。結果を破棄。",
               "read_failed": "計測 DB を確認不能。アクセスと形式を確認。"}[metrics["reason"]])
    elif metrics["status"] != "skipped":
        print("トンネルの観測なし。収集状況を確認。")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, '{"status":"invalid_arguments"}\n')


def main():
    parser = Parser(allow_abbrev=False)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--main", help="trusted full main commit")
    target.add_argument("--latest", action="store_true", help="check main via anonymous GitHub API")
    parser.add_argument("--sha256", help="trusted archive digest")
    parser.add_argument("--db", help="collector database")
    parser.add_argument("--observe", type=int, help="compare two live reads 1 to 300 seconds apart")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if (not args.latest and not hexadecimal(args.main, 40)) or (args.sha256 is not None and not hexadecimal(args.sha256, 64)):
        parser.error("")
    if args.observe is not None and (not args.db or not 1 <= args.observe <= 300):
        parser.error("")
    signal.signal(signal.SIGALRM, deadline)
    public = delivery(args.main, args.sha256)
    metrics = tunnel(args.db, args.observe)
    code = outcome(public, metrics)
    if args.json:
        print(json.dumps(dict(delivery=public, tunnel=metrics, exit_code=code)))
    else:
        explain(public, metrics)
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit('{"status":"diagnostic_failed"}')
