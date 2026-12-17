"""One-shot public delivery diagnostics. Run on Linux with Python 3.10+."""

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import signal
import sqlite3
import ssl
import sys
import time
from contextlib import closing

HOST = "weareagents.2-38.com"
REPO = "kandotrun/we-are-agents"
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


def get(path):
    require(path in CURRENT or path == MANIFEST)
    limit = 16384 if path == MANIFEST else LIMIT
    # Direct connection. No proxy, cookie jar, netrc, redirects or TLS key log.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    with closing(http.client.HTTPSConnection(HOST, timeout=5, context=context)) as conn:
        conn.request("GET", path, headers={"Cache-Control": "no-cache", "Accept-Encoding": "identity"})
        with conn.getresponse() as res:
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


def delivery(main, expected):
    result = {"status": "fetch_failed", "signature_verified": False}
    signal.setitimer(signal.ITIMER_REAL, 45)
    try:
        raw = get(MANIFEST)
        try:
            data, paths = parse(raw)
        except (Invalid, ValueError, TypeError, KeyError, RecursionError):
            result["status"] = "invalid_manifest"
            return result
        result.update(commit=data["commit"], files=len(paths), signed_claim=data["signed"],
                      main_match=data["commit"] == main,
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
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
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


def samples(path):
    # immutable ignores journals. Require a stable, standalone collector file.
    path = Path(path).resolve(strict=True)
    before = snapshot(path)
    uri = path.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        table = db.execute("SELECT type FROM sqlite_schema WHERE name='cloudflared_samples'").fetchone()
        require(table == ("table",))
        rows = db.execute("""
            SELECT ts_epoch_secs, total_requests, request_errors, ha_connections
            FROM cloudflared_samples ORDER BY ts_epoch_secs DESC LIMIT 61
        """).fetchall()
    if snapshot(path) != before:
        raise Unstable("file_changed")
    return rows[::-1]


def tunnel(filename):
    if filename is None:
        return {"status": "skipped"}
    signal.setitimer(signal.ITIMER_REAL, 5)
    try:
        rows = samples(filename)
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
    except Unstable as exc:
        return {"status": "unavailable", "reason": exc.args[0]}
    except (Invalid, sqlite3.Error, OSError, ValueError, RuntimeError):
        return {"status": "unavailable", "reason": "read_failed"}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


def outcome(public, metrics):
    if public["status"] != "consistent":
        return 2
    if (not public["main_match"] or public["archive_claim_match"] is False
            or not public["signed_claim"] or public["files"] != len(CURRENT)):
        return 1
    return 0 if metrics["status"] == "skipped" else 3


def explain(public, metrics):
    print({
        "consistent": "公開ファイルはマニフェストと一致。",
        "invalid_manifest": "マニフェストが不正または未対応。公開ファイル一覧を確認。",
        "timeout": "取得時間を超過。接続を確認して再試行。",
        "fetch_failed": "取得失敗。HTTPS 応答と容量制限を確認。",
        "changed": "照合中に版が変化。配信が落ち着いてから再試行。",
        "mismatch": "ファイルのハッシュに差異。部分更新やキャッシュを確認。",
    }[public["status"]])
    if "commit" in public:
        print(f'公開申告 {public["commit"]} ({public["files"]} 件)',
              "main 一致" if public["main_match"] else "main と別版。Deploy hosted の進捗を確認。",
              "署名ありの申告" if public["signed_claim"] else "署名なし")
        if public["files"] != len(CURRENT):
            print("旧形式。期待する配備版とファイル構成を確認。")
        print("配布物 SHA-256 の申告", {None: "比較なし", True: "一致", False: "相違"}[
            public["archive_claim_match"]])
    print("署名未検証。hosted/README.md の署名検証と verify-public.mjs で確認。")
    if metrics["status"] == "observed":
        print("トンネルの収集鮮度は不明。送信側時刻と収集状況を確認。")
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
        print({"wal_present": "WAL または共有メモリあり。未反映の観測があり得るため照会を中止。",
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
    parser.add_argument("--main", required=True, help="trusted full main commit")
    parser.add_argument("--sha256", help="trusted archive digest")
    parser.add_argument("--db", help="standalone collector database")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if not hexadecimal(args.main, 40) or (args.sha256 is not None and not hexadecimal(args.sha256, 64)):
        parser.error("")
    signal.signal(signal.SIGALRM, deadline)
    public = delivery(args.main, args.sha256)
    metrics = tunnel(args.db)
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
