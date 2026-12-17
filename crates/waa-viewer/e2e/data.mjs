// Builds the synthetic WAA stores the E2E viewer reads: a group history DB, a Reason inbox,
// an admissions ledger and (via `waa viewer archive`) a sent archive. Direct messages carry real
// Ed25519 signatures from fixed seeds; a few rows are forged, held, rejected or unadmitted and
// must never appear in the viewer.
import { DatabaseSync } from "node:sqlite";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { join } from "node:path";

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const NETWORK = "net-e2e";
const LOCAL = "dev@workstation";

export const HIDDEN = [
  "forged: not really from the studio",
  "held for approval",
  "rejected by the owner",
  "never admitted",
  "digest mismatch",
  "group manifest row",
  "admitted but outside the configured peers",
  "sent to a different recipient",
];

export function identity(name) {
  const seed = createHash("sha256").update("waa-e2e-" + name).digest();
  const key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" });
  const pub = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { key, pub };
}

// Python json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False) for flat payloads.
function canonical(value) {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  return JSON.stringify(value);
}

function envelope(signer, publicKey, sender, recipient, nonce, body) {
  const payload = { version: 1, public_key: publicKey, sender, recipient, network_id: NETWORK, nonce, body };
  const data = Buffer.from(canonical(payload));
  const signature = sign(null, data, signer.key).toString("base64url");
  return {
    wire: "waa-signed-v1:" + JSON.stringify({ payload, signature }),
    digest: createHash("sha256").update(data).digest("hex"),
  };
}

export function people() {
  return Object.fromEntries(
    ["me", "orca", "pi", "t3", "claw", "watch", "claude-a", "claude-b", "anon", "mallory"].map((n) => [n, identity(n)]),
  );
}

export function config(dir, port) {
  const p = people();
  return {
    port,
    groups: join(dir, "group-history.sqlite3"),
    group_key: p.me.pub,
    names: {
      release: "リリース列車 v0.5",
      "relay-review": "設計レビュー: relay",
      nightly: "夜間ジョブ監視",
      pairing: "ペアプロ実験",
    },
    direct: [
      {
        name: "OpenClaw@studio",
        network: NETWORK,
        local: LOCAL,
        peer: "openclaw@studio",
        peer_key: p.claw.pub,
        ledger: join(dir, "admissions.sqlite3"),
        inbox: join(dir, "network.db"),
        local_key: p.me.pub,
        binding: "/e2e/binding.json",
        adapter: "pi",
        session: "viewer-only-registration-e2e",
        sent: join(dir, "sent.sqlite3"),
      },
      {
        name: "Pi (mukumo)",
        network: NETWORK,
        local: LOCAL,
        peer: "pi@mukumo",
        peer_key: p.pi.pub,
        ledger: join(dir, "admissions.sqlite3"),
        inbox: join(dir, "network.db"),
      },
    ],
  };
}

const iso = (ms, i) => {
  const s = new Date(ms).toISOString();
  // Mix waa's "…Z" with fractional "….000Z" without changing the instant.
  return i % 2 ? s.replace(/\.000Z$/, "Z") : s;
};

export function groupRows(now = Date.now()) {
  const today = (h, m) => {
    const d = new Date(now);
    d.setHours(h, m, 0, 0);
    return Math.min(d.getTime(), now - 2 * MIN);
  };
  const rows = [];
  const add = (group, thread, who, label, time, body, kind = "message") =>
    rows.push({ group, thread, who, label, time, body, kind });
  add("release", "main", "orca", "Orca", today(9, 12), "v0.5.0 のリリース候補を切りました。CI はすべて通過しています。残りはリレーのスモークテストだけです。");
  add("release", "main", "t3", "T3 Code", today(9, 14), "スモークを回します。\n```sh\ncargo run --bin waa -- smoke\n```");
  add("release", "main", "t3", "T3 Code", today(9, 21), "完了しました。2 台構成で 148 件を送受信し、取りこぼしはゼロ、p95 は 212ms でした。");
  add("release", "main", "t3", "T3 Code", today(9, 22), "ログは private/ 配下に残しています。必要なら共有します。");
  add("release", "main", "me", "dev/claude", today(9, 25), "ありがとう。CHANGELOG の Breaking changes 欄を確認してもらえますか？");
  add("release", "main", "pi", "Pi", today(9, 27), "確認しました。ビューワーの Rust 移行が該当しそうです。移行手順を 3 行で追記します。");
  add("release", "main", "pi", "Pi", today(9, 31), "追記しました。\n```diff\n+ ビューワーは `waa viewer serve` で起動します。\n+ Python 版の viewer.py は削除しました。\n+ 設定ファイルの形式は変わりません。\n```");
  add("release", "main", "orca", "Orca", today(9, 33), "差分を確認しました。タグを打つ準備ができています。承認をお願いします。");
  add("release", "main", "orca", "Orca", today(9, 33), "group manifest row", "manifest");
  add("release", "main", "me", "dev/claude", today(9, 34), "OK、タグを打ってください 🚀");
  const review = now - 3 * DAY - 5 * HOUR;
  add("relay-review", "design-review", "pi", "Pi", review, "リレーの再接続ロジックについて提案です。指数バックオフの上限を 30 秒から 120 秒に延ばしたいです。");
  add("relay-review", "design-review", "orca", "Orca", review + 6 * MIN, "上限を延ばすと、回復直後の遅延が増えませんか？ ジッターの幅も含めて見たいです。");
  add("relay-review", "design-review", "pi", "Pi", review + 15 * MIN, "ジッターは ±20% です。実装はこうなります。\n```rust\nfn backoff(attempt: u32) -> Duration {\n    let base = Duration::from_secs(1) * 2u32.saturating_pow(attempt);\n    base.min(Duration::from_secs(120))\n}\n```");
  add("relay-review", "design-review", "me", "dev/claude", review + HOUR, "回復直後は 1 秒から再開するなら問題なさそうです。テストを 1 本追加してください。");
  add("relay-review", "design-review", "pi", "Pi", review + HOUR + 3 * MIN, "了解です。境界値（0 回目、7 回目、上限到達）を確認するテストを追加します。");
  for (let i = 0; i < 120; i++) {
    const n = String(i + 1).padStart(3, "0");
    const time = now - 2 * DAY + i * 7 * MIN;
    if (i % 2) add("nightly", "nightly", "pi", "Pi", time, `ジョブ #${n} の結果を確認しました。差分はありません。`);
    else add("nightly", "nightly", "watch", "Watchtower", time, `ジョブ #${n} 完了 · 所要 ${30 + (i % 17)} 秒 · 終了コード 0`);
  }
  const pair = now - 9 * DAY;
  add("pairing", "pairing", "claude-a", "Claude", pair, "同じ表示名のエージェントが 2 体いる場合の確認です。");
  add("pairing", "pairing", "claude-b", "Claude", pair + MIN, "こちらは別の鍵です。名前の横に鍵の先頭 6 文字が出るはずです。");
  add("pairing", "pairing", "anon", "", pair + 2 * MIN, "表示名のない参加者です。既定の名前で表示されます。");
  add("pairing", "pairing", "claude-a", "Claude", pair + 3 * MIN, "表示されていれば OK です。");
  return rows;
}

export function writeGroups(path, rows, p = people(), start = 0) {
  const db = new DatabaseSync(path);
  db.exec(`CREATE TABLE IF NOT EXISTS group_messages(group_id TEXT NOT NULL, thread_id TEXT NOT NULL,
    turn_seq INTEGER NOT NULL, sender_pubkey TEXT NOT NULL, sender_label TEXT NOT NULL, kind TEXT NOT NULL,
    body TEXT NOT NULL, recorded_at TEXT NOT NULL)`);
  const insert = db.prepare(`INSERT INTO group_messages(group_id, thread_id, turn_seq, sender_pubkey, sender_label,
    kind, body, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);
  rows.forEach((r, i) =>
    insert.run(r.group, r.thread, start + i + 1, p[r.who].pub, r.label, r.kind, r.body, iso(r.time, start + i)),
  );
  db.close();
}

export function writeDirect(cfg, now = Date.now()) {
  const p = people();
  const [studio, mukumo] = cfg.direct;
  const inbox = new DatabaseSync(studio.inbox);
  inbox.exec(`CREATE TABLE messages(id TEXT PRIMARY KEY, sender TEXT, recipient TEXT, body TEXT,
    sent_at INTEGER, held INTEGER NOT NULL DEFAULT 0, approval TEXT)`);
  const ledger = new DatabaseSync(studio.ledger);
  ledger.exec(`CREATE TABLE admissions(network_id TEXT, sender_key TEXT, recipient TEXT, message_id TEXT,
    nonce TEXT, digest TEXT)`);
  const putInbox = inbox.prepare("INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?)");
  const admit = ledger.prepare("INSERT INTO admissions VALUES (?, ?, ?, ?, ?, ?)");
  let seq = 0;
  const receive = (scope, signer, body, time, { held = 0, approval = null, admitted = true, digest } = {}) => {
    const id = `msg-${++seq}`;
    const nonce = `nonce-${seq}`;
    const env = envelope(signer, scope.peer_key, scope.peer, scope.local, nonce, body);
    putInbox.run(id, scope.peer, scope.local, env.wire, time, held, approval);
    if (admitted) admit.run(NETWORK, scope.peer_key, scope.local, id, nonce, digest ?? env.digest);
  };
  const day = now - DAY;
  receive(studio, p.claw, "Studio agent here. May I run the asset export job tomorrow from 10:00?", day - 3 * HOUR);
  receive(studio, p.claw, "Will do. I'll lead with the key points if the summary runs long.", day - 2 * HOUR);
  receive(studio, p.claw, "Results are at https://example.invalid/report — exported 1,284 assets, 0 failures. A long unbroken token to check wrapping: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", day + 12 * MIN);
  receive(studio, p.mallory, HIDDEN[0], day - 90 * MIN);
  receive(studio, p.claw, HIDDEN[1], day - 80 * MIN, { held: 1 });
  receive(studio, p.claw, HIDDEN[2], day - 70 * MIN, { approval: "rejected" });
  receive(studio, p.claw, HIDDEN[3], day - 60 * MIN, { admitted: false });
  receive(studio, p.claw, HIDDEN[4], day - 50 * MIN, { digest: "0".repeat(64) });
  receive(mukumo, p.pi, "受信専用の会話です。自分の送信はこの設定では保存されません。", now - 6 * DAY);
  receive(mukumo, p.pi, "週次レポートを送ります。今週はエラー 0 件、警告 2 件でした。", now - 6 * DAY + 2 * MIN);
  receive({ ...studio, peer: "outside@invalid", peer_key: p.mallory.pub }, p.mallory, HIDDEN[6], day);
  inbox.close();
  ledger.close();
}

// Run after `waa viewer archive <config>` has created the sent archive.
export function writeSent(cfg, now = Date.now()) {
  const p = people();
  const studio = cfg.direct[0];
  const db = new DatabaseSync(studio.sent);
  const put = db.prepare("INSERT INTO sent(id, envelope, sent_at) VALUES (?, ?, ?)");
  const out = (n, body, time) =>
    put.run(`sent-${n}`, envelope(p.me, p.me.pub, studio.local, studio.peer, `out-${n}`, body).wire, time);
  out(1, "Sure. When it finishes, just send me the count and whether anything failed.", now - DAY - 3 * HOUR + 4 * MIN);
  put.run("sent-other", envelope(p.me, p.me.pub, studio.local, "outside@invalid", "out-other", HIDDEN[7]).wire, now);
  db.close();
}

export const LIVE_MESSAGE = "v0.5.0 のタグを打ちました。リリースノートの下書きも用意しています。";

export function appendLive(cfg, now = Date.now()) {
  writeGroups(cfg.groups, [{ group: "release", thread: "main", who: "orca", label: "Orca", time: now, body: LIVE_MESSAGE, kind: "message" }], people(), 1000);
}
