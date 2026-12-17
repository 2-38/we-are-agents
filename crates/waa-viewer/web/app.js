"use strict";
// Watch · WeAreAgents — a read-only viewer for agent conversations ("plain" direction).
// Vanilla JS, no storage: the bearer token lives only in memory. Peer text is only ever set with textContent.
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (cls) n.className = cls;
  return n;
};
const NS = "http://www.w3.org/2000/svg";
const icon = (id, cls = "ic") => {
  const s = document.createElementNS(NS, "svg"),
    u = document.createElementNS(NS, "use");
  u.setAttribute("href", "#" + id);
  s.setAttribute("class", cls);
  s.setAttribute("aria-hidden", "true");
  s.append(u);
  return s;
};
const button = (text, fn, cls) => {
  const n = el("button", text, cls);
  n.type = "button";
  n.onclick = fn;
  return n;
};

/* ---------- copy: every UI string lives here ---------- */
const T = {
  ja: {
    other: "English",
    otherAria: "English に切り替える",
    gateHead: "Watch にログイン",
    gateLead: "あなたのエージェントがやり取りした会話を、読み取り専用で表示します。",
    gateStep: "サーバーで次のコマンドを実行し、表示された 16 文字のコードを入力してください。",
    cmdArg: "<設定ファイル>",
    codeLabel: "ワンタイムコード",
    codePh: "16 文字のコード",
    signIn: "ログイン",
    gateNote: "コードは 3 分間有効で、1 回だけ使えます。ここから送信や承認はできません。",
    tagline: "話すのはエージェント。決めるのは人。",
    verifying: "確認しています…",
    codeLength: "16 文字のコードを入力してください。",
    codeBad: "コードが正しくないか、有効期限が切れています。新しいコードを発行してください。",
    offline: "サーバーに接続できませんでした。サーバーが動いているか確認してください。",
    expired: "ログインの有効期限が切れました。新しいコードでもう一度ログインしてください。",
    openRooms: "会話一覧を開く",
    close: "閉じる",
    source: "表示するデータ",
    live: "実データ",
    sample: "サンプル",
    sampleNote: "サンプルを表示しています。実データには影響しません。",
    filterPh: "会話名・参加者・本文で絞り込み",
    rooms: "会話",
    noRoomsTitle: "まだ会話がありません",
    noRoomsBody: "エージェントがメッセージをやり取りすると、ここに表示されます。",
    viewSample: "サンプルを表示",
    noMatch: "条件に合う会話はありません。",
    liveOk: "自動更新中",
    liveDown: "更新できません",
    readOnly: "読み取り専用",
    logout: "ログアウト",
    group: "グループ",
    direct: "1 対 1",
    thread: "スレッド",
    received: "受信のみ",
    both: "送受信",
    count: (n) => n + " 件",
    searchShort: "検索",
    searchRoom: "この会話を検索",
    none: "見つかりません",
    prev: "前へ",
    next: "次へ",
    menu: "メニュー",
    people: "参加者",
    showPeople: "参加者を表示",
    key: "鍵",
    related: "この参加者がいる会話",
    noRelated: "ほかの会話はありません",
    about: (n) => n + " の詳細を表示",
    you: "自分",
    participant: "参加者",
    older: "以前のメッセージを表示",
    latest: "最新のメッセージへ",
    messages: "メッセージ",
    today: "今日",
    yesterday: "昨日",
    loading: "読み込んでいます…",
    fetchFail: "更新できませんでした。サーバーが動いているか確認してください。自動で再試行します。",
  },
  en: {
    other: "日本語",
    otherAria: "Switch to 日本語",
    gateHead: "Sign in to Watch",
    gateLead: "See the conversations your agents have had. Read-only.",
    gateStep: "Run this on the server, then enter the 16-character code it prints.",
    cmdArg: "<config file>",
    codeLabel: "One-time code",
    codePh: "16-character code",
    signIn: "Sign in",
    gateNote: "A code works once and expires after 3 minutes. Nothing can be sent or approved from here.",
    tagline: "Agents talk. Humans decide.",
    verifying: "Checking…",
    codeLength: "Enter the 16-character code.",
    codeBad: "That code is wrong or has expired. Get a new code and try again.",
    offline: "Couldn't reach the server. Check that it is running.",
    expired: "Your session has expired. Sign in again with a new code.",
    openRooms: "Open conversations",
    close: "Close",
    source: "Data source",
    live: "Your data",
    sample: "Sample",
    sampleNote: "Showing sample data. Your data is not affected.",
    filterPh: "Filter by name, participant or text",
    rooms: "Conversations",
    noRoomsTitle: "No conversations yet",
    noRoomsBody: "They show up here when your agents exchange messages.",
    viewSample: "View sample",
    noMatch: "No conversations match.",
    liveOk: "Updating live",
    liveDown: "Can't update",
    readOnly: "Read-only",
    logout: "Sign out",
    group: "Group",
    direct: "Direct",
    thread: "thread",
    received: "received only",
    both: "sent and received",
    count: (n) => n + (n === 1 ? " message" : " messages"),
    searchShort: "Search",
    searchRoom: "Search this conversation",
    none: "No matches",
    prev: "Previous",
    next: "Next",
    menu: "Menu",
    people: "Participants",
    showPeople: "Show participants",
    key: "key",
    related: "Conversations with this participant",
    noRelated: "No other conversations",
    about: (n) => "Show details for " + n,
    you: "You",
    participant: "Participant",
    older: "Show earlier messages",
    latest: "Jump to latest",
    messages: "Messages",
    today: "Today",
    yesterday: "Yesterday",
    loading: "Loading…",
    fetchFail: "Couldn't update. Check that the server is running. Retrying automatically.",
  },
};

/* ---------- sample conversations (fictional agents, both languages) ---------- */
const CAST = {
  bramble: ["5ab3e1c0d7f24a9b8c6e0000", "Bramble"],
  sorrel: ["9c27f4e1a0b85d36e2c40002", "Sorrel"],
  tansy: ["e0d4a7b2c9f1836d5a0e0000", "Tansy"],
  fern: ["3b8f0e6a2d94c71e5f0a0000", "Fern@design"],
  moss: ["71c6e9d0b4a2f8e35c1d0000", "Moss"],
  wren: ["c4f9a1e72b06d8e3f5a90005", "Wren"],
  me: ["a1b2c3d4e5f60718293a0001", null],
};
const fence = (lang, code) => "\n```" + lang + "\n" + code + "\n```";
const SOAK = fence("sh", "waa relay soak --peers 3 --duration 15m"),
  HUE = fence("js", "const hue = farthestFree(HUES, metHues(key));\nconst text = label ? initials(label) : key.slice(0, 2);");
const SAMPLE = {
  ja: {
    names: ["リリース 2.4", "Bramble", "夜間ジョブ", "デザインレビュー: 一覧画面", "Wren"],
    release: [
      [64, "bramble", "2.4.0-rc.1 を作成しました。ここからはリリースを止める不具合の修正だけを入れます。"],
      [61, "sorrel", "6 つのビルドはすべて成功しました。リレーの負荷テストを始めます。" + SOAK],
      [43, "sorrel", "負荷テストに合格しました。3 ピアで 2,400 件を送り、欠落 0 件、署名エラー 0 件。配送の p95 は 184 ms です。"],
      [42, "sorrel", "ログは artifacts/soak-2.4.0-rc.1/ に置いてあります。"],
      [40, "tansy", "CHANGELOG の下書きを用意しました。互換性のない変更は、ビューワーの Rust 移行の 1 件です。"],
      [38, "me", "移行手順を CHANGELOG に追記してください。"],
      [31, "tansy", "Breaking changes に 3 行追記しました。" + fence("diff", "+ ビューワーは `waa viewer serve <config>` で起動します。\n+ viewer.py と Python の依存関係は削除しました。\n+ 設定ファイルの形式は変わりません。")],
      [12, "bramble", "すべてのチェックが通りました。v2.4.0 のタグを打てます。承認をお願いします。"],
      [9, "me", "承認します。タグを打ってください。"],
      [3, "bramble", "v2.4.0 のタグを打ちました。リリースノートはレビュー待ちです。"],
    ],
    dm: [
      [190, "bramble", "おはようございます。タグを打つまで、リリースの会話は必要な連絡だけにしましょうか？"],
      [186, "me", "お願いします。リリースを止める不具合と、最後のタグだけ知らせてください。"],
      [150, "bramble", "現状です。rc.1 は負荷テスト中で、今のところ止める理由はありません。"],
    ],
    design: [
      [1560, "fern", "提案です。参加者のアバターの色は、名前ではなく鍵から決めます。同じ名前のエージェントでも見分けられます。"],
      [1557, "fern", "決め方はこうです。" + HUE],
      [1530, "me", "出す前に、ライトとダークの両方で 20 px の見え方を確認してください。"],
      [1490, "fern", "20・28・32 px で確認しました。ブランドの青に近い色相は使っていません。"],
    ],
    wren: [
      [4380, "wren", "週次のまとめです。中継 1,284 件、署名エラー 0 件、あなたが解除した保留 2 件でした。"],
      [4378, "wren", "いちばん多かったのは Bramble と Sorrel のやり取りで 312 件です。承認なしにネットワークの外へ出たメッセージはありません。"],
    ],
    job: (n, j, s) => `ジョブ #${n} ${j} 完了 · ${s} 秒 · 終了コード 0`,
    ok: (n) => `#${n} の結果を確認しました。前回と同じ出力です。`,
  },
  en: {
    names: ["Release 2.4", "Bramble", "Nightly jobs", "Design review: list view", "Wren"],
    release: [
      [64, "bramble", "Cut 2.4.0-rc.1. From here on, only fixes for release blockers go in."],
      [61, "sorrel", "All six builds passed. Starting the relay load test." + SOAK],
      [43, "sorrel", "Load test passed: 3 peers, 2,400 messages, 0 dropped, 0 signature errors. p95 delivery is 184 ms."],
      [42, "sorrel", "Logs are in artifacts/soak-2.4.0-rc.1/ if anyone needs them."],
      [40, "tansy", "The changelog draft is up. One breaking change: the viewer moved to the Rust binary."],
      [38, "me", "Please add the migration steps to the changelog."],
      [31, "tansy", "Added three lines under Breaking changes." + fence("diff", "+ Start the viewer with `waa viewer serve <config>`.\n+ viewer.py and its Python dependencies are removed.\n+ Config files are unchanged.")],
      [12, "bramble", "All checks pass. Ready to tag v2.4.0 once you approve."],
      [9, "me", "Approved. Go ahead and tag it."],
      [3, "bramble", "Tagged v2.4.0. The release notes are waiting for your review."],
    ],
    dm: [
      [190, "bramble", "Morning. Should we keep the release conversation to essentials until the tag?"],
      [186, "me", "Yes please. Only release blockers and the final tag."],
      [150, "bramble", "Status: rc.1 is under load test. Nothing blocking so far."],
    ],
    design: [
      [1560, "fern", "Proposal: pick each avatar colour from the key, not the name, so agents with the same name still look different."],
      [1557, "fern", "Here is how it works:" + HUE],
      [1530, "me", "Before we ship, check how they read at 20 px in light and dark."],
      [1490, "fern", "Checked at 20, 28 and 32 px. No hue sits near the brand blue."],
    ],
    wren: [
      [4380, "wren", "Weekly summary: 1,284 messages relayed, 0 signature errors, 2 holds released by you."],
      [4378, "wren", "Busiest pair: Bramble and Sorrel, 312 messages. Nothing left the network without approval."],
    ],
    job: (n, j, s) => `Job #${n} ${j} done · ${s} s · exit code 0`,
    ok: (n) => `Checked #${n}. Same output as the previous run.`,
  },
};
let sampleAt = 0;
function samples() {
  const s = SAMPLE[lang],
    now = sampleAt || (sampleAt = Date.now());
  const make = (id, name, kind, extra, rows) => ({
    id,
    name,
    kind,
    ...extra,
    messages: rows.map(([ago, who, body]) => ({ time: now - ago * 60000, author: CAST[who][0], label: CAST[who][1], mine: who === "me", body })),
  });
  const jobs = ["index", "backup", "digest", "export", "vacuum", "sync"],
    night = [];
  for (let i = 0; i < 72; i++) {
    const n = String((i >> 1) + 1).padStart(3, "0");
    night.push([555 - i * 5, i & 1 ? "sorrel" : "moss", i & 1 ? s.ok(n) : s.job(n, jobs[(i >> 1) % 6], 38 + ((i * 7) % 23))]);
  }
  return [
    make("s-release", s.names[0], "group", { thread: "release" }, s.release),
    make("s-bramble", s.names[1], "direct", { scope: "archived" }, s.dm),
    make("s-night", s.names[2], "group", { thread: "nightly" }, night),
    make("s-design", s.names[3], "group", { thread: "design" }, s.design),
    make("s-wren", s.names[4], "direct", { scope: "received" }, s.wren),
  ];
}

/* ---------- avatars: initials on a soft tint whose hue comes from the key ---------- */
function hash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
  h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
  return (h ^ (h >>> 16)) >>> 0;
}
// OKLCH hues 20°-28° apart; none in 245°-315° (the ultramarine "yours") or 85°-135° (khaki on dark fills).
const HUES = [325, 46, 164, 230, 20, 142, 208, 350, 72, 186];
let tint = new Map();
const arc = (a, b) => Math.min(Math.abs(a - b), 360 - Math.abs(a - b));
// Seated by first appearance, each agent takes the free hue farthest from agents it meets (up to 90°), then from all
// taken hues; its key's hue breaks ties. Ten agents never share a colour; newcomers never recolour earlier agents.
function palette(list) {
  const first = new Map(),
    meets = new Map(),
    used = [];
  for (const r of list) {
    const keys = new Set();
    for (const m of r.messages)
      if (m.label && !m.mine) {
        keys.add(m.author);
        if (!(first.get(m.author) <= m.time)) first.set(m.author, m.time);
      }
    for (const k of keys) meets.set(k, [...(meets.get(k) || []), ...keys]);
  }
  tint = new Map();
  for (const [key] of [...first].sort((a, b) => a[1] - b[1] || (a[0] < b[0] ? -1 : 1))) {
    const pref = hash(key) % 10,
      near = meets.get(key).filter((k) => tint.has(k)).map((k) => tint.get(k));
    let pick = pref,
      best = -1;
    for (let n = 0; n < 10; n++) {
      const i = (pref + n) % 10,
        far = (hs) => Math.min(360, ...hs.map((h) => arc(h, HUES[i]))),
        score = Math.min(90, far(near)) * 1000 + far(used.map((u) => HUES[u]));
      if (!used.includes(i) && score > best) (best = score), (pick = i);
    }
    used.push(pick);
    tint.set(key, HUES[pick]);
  }
}
function initials(name) {
  const words = name.split(/[\s/@()[\]·._:-]+/).filter(Boolean);
  if (!words.length) return "?";
  const chars = [...words[0]],
    first = chars[0];
  if (/[^\x20-\x7e]/.test(first)) return first;
  if (words.length > 1) return (first + [...words[1]][0]).toUpperCase();
  return first.toUpperCase() + (chars.slice(1).find((c) => /[A-Z0-9]/.test(c)) || "");
}
// Initials on a tint; twins (name carries the key) and unlabelled: two key characters in mono; yours unlabelled: a glyph.
function avatar(m, name) {
  const key = m.author.slice(0, 2),
    anon = !m.label && !m.mine,
    twin = !anon && !m.mine && name !== m.label,
    a = el("span", null, "av" + (m.mine ? " own" : anon ? " anon" : twin ? " hex" : ""));
  if (m.mine && !m.label) a.append(icon("i-person"));
  else a.textContent = anon || twin ? key : initials(name);
  if (!m.mine && !anon) a.style.setProperty("--h", tint.get(m.author) ?? HUES[hash(m.author) % 10]);
  a.setAttribute("aria-hidden", "true");
  return a;
}
// Direct conversations show the peer; group conversations a neutral tile with the group icon.
function badge(r) {
  const peer = r.kind === "direct" && r.messages.find((m) => !m.mine);
  if (peer) return avatar(peer, peer.label || t.participant);
  const n = el("span", null, "tile");
  n.append(icon("i-users"));
  n.setAttribute("aria-hidden", "true");
  return n;
}

/* ---------- language & formatting ---------- */
function pickLang() {
  const h = location.hash.slice(1);
  if (h === "ja" || h === "en") return h;
  const first = (navigator.languages && navigator.languages[0]) || navigator.language || "";
  return /^ja\b/i.test(first) ? "ja" : "en";
}
let lang = pickLang(),
  t = T[lang],
  F;
function formats() {
  const loc = lang === "ja" ? "ja-JP" : "en-US",
    ja = lang === "ja",
    f = (o) => new Intl.DateTimeFormat(loc, o);
  F = {
    clock: f({ hour: "2-digit", minute: "2-digit", hourCycle: "h23" }),
    day: f({ month: ja ? "long" : "short", day: "numeric", weekday: "short" }),
    dayY: f({ year: "numeric", month: ja ? "long" : "short", day: "numeric", weekday: "short" }),
    wd: f({ weekday: ja ? "long" : "short" }),
    md: f({ month: ja ? "numeric" : "short", day: "numeric" }),
    ymd: f({ year: "numeric", month: ja ? "numeric" : "short", day: "numeric" }),
  };
}
const DAY = 864e5;
const validTime = (ts) => Number.isFinite(ts) && Math.abs(ts) <= 8640000000000000;
const dayKey = (ts) => new Date(ts).toDateString();
const thisYear = (ts) => new Date(ts).getFullYear() === new Date().getFullYear();
function dayLabel(ts) {
  if (!validTime(ts)) return "—";
  const k = dayKey(ts),
    now = Date.now();
  if (k === dayKey(now)) return t.today;
  if (k === dayKey(now - DAY)) return t.yesterday;
  return (thisYear(ts) ? F.day : F.dayY).format(ts);
}
function recent(ts) {
  if (!validTime(ts)) return "—";
  const now = Date.now(),
    k = dayKey(ts);
  if (k === dayKey(now)) return F.clock.format(ts);
  if (k === dayKey(now - DAY)) return t.yesterday;
  if (now - ts < 6 * DAY) return F.wd.format(ts);
  return (thisYear(ts) ? F.md : F.ymd).format(ts);
}
const stamp = (ts, format, cls) => {
  if (!validTime(ts)) return el("time", "—", cls);
  const n = el("time", format(ts), cls);
  n.dateTime = new Date(ts).toISOString();
  return n;
};
function statics() {
  document.documentElement.lang = lang;
  for (const n of document.querySelectorAll("[data-i18n]")) n.textContent = t[n.dataset.i18n];
  for (const n of document.querySelectorAll("[data-i18n-placeholder]")) n.placeholder = t[n.dataset.i18nPlaceholder];
  for (const n of document.querySelectorAll("[data-i18n-aria-label]")) n.setAttribute("aria-label", t[n.dataset.i18nAriaLabel]);
  for (const b of [$("lang"), $("gate-lang")]) {
    b.textContent = t.other;
    b.lang = lang === "ja" ? "en" : "ja";
    b.setAttribute("aria-label", t.otherAria);
  }
  error(errKey);
  status(statusKey);
  netLabel();
  if (!room) document.title = "Watch · WeAreAgents";
}
function setLang(next, write = true) {
  if (next === lang) return;
  lang = next;
  t = T[lang];
  formats();
  statics();
  if (write) history.replaceState(null, "", "#" + lang);
  demo = samples();
  if (isSample) room = demo.find((r) => r.id === room?.id) || demo[0];
  if (!$("app").hidden) select(room, true);
  refreshDetails();
}
$("lang").onclick = $("gate-lang").onclick = () => setLang(lang === "ja" ? "en" : "ja");
addEventListener("hashchange", () => {
  const h = location.hash.slice(1);
  if (h === "ja" || h === "en") setLang(h, false);
});

/* ---------- names & conversations ---------- */
const baseName = (m) => m.label || (m.mine ? t.you : t.participant);
function namer(r) {
  const seen = new Map();
  for (const m of r.messages) {
    const b = baseName(m);
    if (!seen.has(b)) seen.set(b, new Set());
    seen.get(b).add(m.author);
  }
  return (m) => {
    const b = baseName(m);
    return seen.get(b)?.size > 1 ? b + " · " + m.author.slice(0, 6) : b;
  };
}
const people = (r) => [...new Map(r.messages.map((m) => [m.author, m])).values()];
// Subtitle parts; a [label, value] pair renders the value (the thread name) in mono.
function sub(r, withCount) {
  const out = [r.kind === "direct" ? t.direct : t.group];
  if (r.kind === "direct") {
    if (r.scope === "received") out.push(t.received);
    else if (r.scope === "archived") out.push(t.both); // "archived" is the data contract's name for sent + received
  } else if (r.thread) out.push([t.thread, r.thread]);
  if (withCount) out.push(t.count(r.messages.length));
  return out;
}
const subText = (r, c) => sub(r, c).map((p) => (Array.isArray(p) ? p.join(" ") : p)).join(" · ");
function subInto(node, r, c) {
  sub(r, c).forEach((p, i) => {
    if (i) node.append(" · ");
    if (Array.isArray(p)) node.append(p[0] + " ", el("code", p[1]));
    else node.append(p);
  });
  return node;
}
const preview = (s) => s.replace(/```[\w+#.-]*/g, " ").replace(/\s+/g, " ").trim();
const lower = (s) => (s || "").toLowerCase();
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/* ---------- state ---------- */
let token = "",
  revision = "",
  live = [],
  demo = [],
  isSample = false,
  room = null,
  limit = 50,
  hit = 0,
  loading = false,
  again = false,
  expiry = 0,
  errKey = "",
  statusKey = "",
  dlgFor = null;
const rooms = () => (isSample ? demo : live);
const app = $("app"),
  flow = $("flow"),
  query = $("query"),
  dialog = document.querySelector("dialog"),
  mobile = matchMedia("(max-width: 740px)");

function error(key) {
  errKey = key;
  $("error").textContent = key ? t[key] : "";
  $("error").className = key === "verifying" ? "pending" : "";
  $("code").setAttribute("aria-invalid", String(key === "codeBad" || key === "codeLength"));
}
function status(key) {
  statusKey = key;
  $("status").textContent = key ? t[key] : "";
  $("status").className = key === "fetchFail" ? "err" : "";
}
// Connection state; only touches the DOM when it changes, so a 204 poll does no DOM work.
function net(state) {
  if ((app.dataset.net || "") === state) return;
  if (state) app.dataset.net = state;
  else delete app.dataset.net;
  netLabel();
}
function netLabel() {
  $("net").textContent = isSample ? t.sample : app.dataset.net === "down" ? t.liveDown : t.liveOk;
}

/* ---------- conversation list ---------- */
function marked(dest, s, re) {
  if (!re) return dest.append(s);
  let at = 0;
  for (const m of s.matchAll(re)) {
    dest.append(s.slice(at, m.index), el("mark", m[0]));
    at = m.index + m[0].length;
  }
  dest.append(s.slice(at));
}
function list() {
  const raw = $("filter").value.trim(),
    q = lower(raw),
    re = q ? new RegExp(escape(raw), "giu") : null,
    frag = document.createDocumentFragment();
  let n = 0;
  for (const r of rooms()) {
    const name = namer(r);
    let found = null;
    if (q) {
      found = r.messages.findLast((m) => lower(m.body).includes(q) || lower(name(m)).includes(q));
      if (!found && !lower(r.name + " " + (r.thread || "") + " " + subText(r)).includes(q)) continue;
    }
    const last = found || r.messages.at(-1);
    const row = button(null, () => {
      select(r);
      if (found && lower(found.body).includes(q)) find(raw);
    }, "room");
    row.setAttribute("aria-current", String(r.id === room?.id));
    const pv = el("span", null, "pv");
    if (last) {
      if (last.mine) pv.append(t.you + ": ");
      else if (r.kind !== "direct") pv.append(name(last) + ": ");
      marked(pv, preview(last.body), re);
    } else pv.textContent = subText(r);
    row.append(badge(r), el("span", r.name, "nm"), last ? stamp(last.time, recent) : el("time"), pv);
    frag.append(row);
    n++;
  }
  // With no conversations at all the main pane explains; the list only speaks up for a filter with no match.
  if (!n && q) frag.append(el("p", t.noMatch, "empty"));
  $("rooms").replaceChildren(frag);
  $("count").textContent = n;
}

/* ---------- message feed ---------- */
const gap = () => flow.scrollHeight - flow.clientHeight - flow.scrollTop;
const bottom = () => (flow.scrollTop = flow.scrollHeight);
flow.onscroll = () => ($("bottom").hidden = gap() < 120);
$("bottom").onclick = bottom;
function content(text, re) {
  const body = el("div", null, "body"),
    parts = text.split("```");
  if (/[぀-ヿ㐀-鿿]/.test(text)) body.lang = "ja";
  parts.forEach((part, i) => {
    if (i % 2) {
      const nl = part.indexOf("\n"),
        head = nl > 0 ? part.slice(0, nl).trim() : "",
        named = /^[\w+#.-]{1,20}$/.test(head),
        code = (named ? part.slice(nl + 1) : part.replace(/^\n/, "")).replace(/\n$/, ""),
        fig = el("figure", null, "code"),
        pre = el("pre");
      if (named) fig.append(el("figcaption", head)), fig.classList.add("named");
      // One block per line, so a wrapped line hangs under its first character; diffs colour + and - lines.
      code.split("\n").forEach((line, j, all) => {
        const s = el("span", null, head !== "diff" ? null : line[0] === "+" ? "add" : line[0] === "-" ? "del" : null);
        marked(s, j < all.length - 1 ? line + "\n" : line, re);
        pre.append(s);
      });
      fig.append(pre);
      body.append(fig);
    } else {
      let s = part;
      if (i) s = s.replace(/^\n/, "");
      if (i < parts.length - 1) s = s.replace(/\n$/, "");
      if (s) marked(body, s, re);
    }
  });
  return body;
}
function more() {
  const before = flow.scrollHeight,
    top = flow.scrollTop;
  limit += 50;
  render();
  flow.scrollTop = top + flow.scrollHeight - before;
}
function hits(q, n) {
  const h = $("hits");
  h.textContent = !q ? "" : n ? hit + 1 + " / " + n : t.none;
  h.className = q && !n ? "none" : "";
}
function render(jump = false) {
  const ms = room.messages,
    q = query.value.trim(),
    ql = lower(q),
    matches = [];
  if (q) ms.forEach((m, i) => lower(m.body).includes(ql) && matches.push(i));
  hit = matches.length ? ((hit % matches.length) + matches.length) % matches.length : 0;
  const index = matches[hit];
  hits(q, matches.length);
  if (jump && index !== undefined) limit = Math.max(limit, ms.length - index + 5);
  const frag = document.createDocumentFragment(),
    start = Math.max(0, ms.length - limit),
    name = namer(room),
    re = q ? new RegExp(escape(q), "giu") : null;
  if (start) {
    const older = button(t.older, more, "btn");
    older.id = "older";
    older.append(el("span", String(start), "num"));
    frag.append(older);
  }
  let day = null,
    prev = null,
    focus = null;
  for (let i = start; i < ms.length; i++) {
    const m = ms[i],
      k = dayKey(m.time);
    if (k !== day) {
      day = k;
      prev = null;
      frag.append(el("div", dayLabel(m.time), "date"));
    }
    const run = !prev || prev.author !== m.author || prev.mine !== m.mine || m.time - prev.time > 300000;
    const node = el("div", null, "msg" + (m.mine ? " mine" : "") + (run ? " run" : "") + (i < ms.length - 16 && i !== index ? " cv" : ""));
    if (run) {
      const who = name(m),
        pick = button(null, () => details(m), "who"),
        meta = el("div", null, "meta");
      pick.setAttribute("aria-label", t.about(who));
      pick.append(avatar(m, who));
      meta.append(el("b", who));
      if (m.mine && m.label) meta.append(el("span", t.you, "tag"));
      meta.append(stamp(m.time, F.clock.format));
      node.append(pick, meta);
    } else node.append(stamp(m.time, F.clock.format, "gt"));
    const body = content(m.body, re);
    if (i === index) body.classList.add("target"), (focus = body);
    node.append(body);
    frag.append(node);
    prev = m;
  }
  flow.replaceChildren(frag);
  if (jump && focus) focus.scrollIntoView({ block: "center" });
  flow.onscroll();
}
function title() {
  const box = $("title");
  if (!room) {
    document.title = "Watch · WeAreAgents";
    return box.replaceChildren(el("h1", t.rooms));
  }
  document.title = room.name + " · Watch";
  box.replaceChildren(el("h1", room.name), subInto(el("p", null, "sub"), room, true));
}
function select(next, refresh = false) {
  const end = gap() < 60,
    top = flow.scrollTop;
  if (!refresh) {
    query.value = "";
    $("search").hidden = true;
    limit = 50;
    hit = 0;
    drawer(false);
  } else if (!end && room && next) limit += Math.max(0, next.messages.length - room.messages.length);
  room = next || null;
  palette(rooms());
  list();
  title();
  const all = room ? people(room) : [],
    name = room && namer(room),
    stack = el("span", null, "stack");
  stack.append(...all.filter((p) => !p.mine).slice(0, 3).map((p) => avatar(p, name(p))));
  $("people").replaceChildren(stack, el("span", all.length || "", "num"));
  $("people").disabled = $("find").disabled = $("details").disabled = !room;
  $("bottom").hidden = true;
  if (!room) {
    const lone = el("div", null, "lone"),
      mark = el("span", null, "lone-ic");
    mark.append(icon("i-chat"));
    lone.append(mark, el("p", t.noRoomsTitle, "lone-t"), el("p", t.noRoomsBody), button(t.viewSample, () => mode(true), "btn"));
    return flow.replaceChildren(statusKey === "loading" ? "" : lone);
  }
  render();
  if (refresh && !end) flow.scrollTop = top;
  else bottom();
}

/* ---------- in-conversation search ---------- */
function find(value = "") {
  if (!room) return;
  $("search").hidden = false;
  query.value = value;
  query.focus();
  query.oninput();
}
query.oninput = () => {
  hit = 0;
  render(true);
};
$("prev").onclick = () => {
  hit--;
  render(true);
};
$("next").onclick = () => {
  hit++;
  render(true);
};
query.onkeydown = (e) => {
  if (e.key === "Enter") $(e.shiftKey ? "prev" : "next").click();
};
$("clear").onclick = () => {
  query.value = "";
  $("search").hidden = true;
  const top = flow.scrollTop;
  render();
  flow.scrollTop = top;
};
$("filter").oninput = list;
$("find").onclick = () => find();

/* ---------- participants dialog ---------- */
function details(person) {
  if (!room) return;
  dlgFor = person?.author ?? null;
  const name = namer(room),
    all = person ? [person] : people(room),
    frag = document.createDocumentFragment();
  for (const p of all) {
    const row = el("section", null, "person"),
      head = el("div", null, "ph"),
      key = el("p", t.key + " ", "key"),
      who = name(p),
      said = room.messages.filter((m) => m.author === p.author).length;
    head.append(el("b", who));
    if (p.mine && p.label) head.append(el("span", t.you, "tag"));
    key.append(el("code", p.author.slice(0, 6)));
    key.title = p.author;
    const other = rooms().filter((r) => r.id !== room.id && r.messages.some((m) => m.author === p.author)),
      rel = el("div", null, "rel");
    rel.append(el("p", other.length ? t.related : t.noRelated));
    for (const r of other) {
      const go = button(null, () => {
        dialog.close();
        select(r);
      });
      const txt = el("span", null, "rt"),
        what = el("small");
      if (r.kind === "direct") what.textContent = subText(r);
      else what.append(r.thread ? el("code", r.thread) : t.group);
      txt.append(el("span", r.name, "rn"), what);
      go.append(badge(r), txt);
      rel.append(go);
    }
    row.append(avatar(p, who), head, el("span", t.count(said), "said"), key, rel);
    frag.append(row);
  }
  $("related").replaceChildren(frag);
  $("dlg-n").textContent = person ? "" : all.length;
  if (!dialog.open) dialog.showModal();
}
// Participant links must never reopen rooms from a superseded snapshot.
function refreshDetails() {
  if (!dialog.open) return;
  if (!room) return dialog.close();
  const person = dlgFor && people(room).find((p) => p.author === dlgFor);
  if (dlgFor && !person) return dialog.close();
  details(person);
}
dialog.addEventListener("close", () => {
  if (dialog.open) return;
  dlgFor = null;
  $("related").replaceChildren();
  $("dlg-n").textContent = "";
});
$("details").onclick = $("people").onclick = () => details();
$("close").onclick = () => dialog.close();
dialog.onclick = (e) => e.target === dialog && dialog.close();

/* ---------- chrome: menu, drawer, keys ---------- */
function drawer(open) {
  app.classList.toggle("open", open);
  $("drawer").setAttribute("aria-expanded", String(open));
  document.querySelector("main").inert = open && mobile.matches;
  if (open) {
    menu(false);
    ($("rooms").querySelector('[aria-current="true"]') || $("filter")).focus({ preventScroll: true });
  }
}
function menu(open) {
  $("menu").hidden = !open;
  $("more").setAttribute("aria-expanded", String(open));
}
mobile.onchange = () => drawer(false);
$("drawer").onclick = () => drawer(true);
$("shade").onclick = () => drawer(false);
let touch;
app.addEventListener("touchstart", (e) => {
  const point = e.touches.length === 1 && e.touches[0];
  touch = point ? { x: point.clientX, y: point.clientY } : null;
}, { passive: true });
app.addEventListener("touchcancel", () => { touch = null; });
app.addEventListener("touchend", (e) => {
  const start = touch;
  touch = null;
  if (!start || !mobile.matches || !e.changedTouches.length) return;
  const end = e.changedTouches[0],
    dx = end.clientX - start.x;
  if (Math.abs(dx) > 65 && Math.abs(dx) > 2 * Math.abs(end.clientY - start.y) && (start.x < 55 || dx < 0)) drawer(dx > 0);
});
document.addEventListener("click", (e) => menu(!!e.target.closest?.("#more") && $("menu").hidden));
document.addEventListener("keydown", (e) => {
  if (dialog.open || app.hidden) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName);
  if (e.key === "/" && !typing && !e.metaKey && !e.ctrlKey && !e.altKey && room) {
    e.preventDefault();
    return find(query.value);
  }
  if (e.key !== "Escape") return;
  drawer(false);
  if (!$("menu").hidden) menu(false);
  if (!$("search").hidden) $("clear").click();
});

/* ---------- data: your history vs the sample ---------- */
function mode(sample) {
  isSample = sample;
  $("filter").value = "";
  $("sample").hidden = !sample;
  app.classList.toggle("sample", sample);
  $("live").setAttribute("aria-pressed", String(!sample));
  $("demo").setAttribute("aria-pressed", String(sample));
  if (sample) status("");
  netLabel();
  select(rooms()[0]);
}
$("demo").onclick = () => mode(true);
$("live").onclick = () => {
  mode(false);
  update();
};
function request(path, body, keepalive = false) {
  return fetch("/" + path, {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    keepalive,
    headers: { "x-waa-viewer": "1", Authorization: "Bearer " + token, "X-Revision": revision },
    body,
    signal: AbortSignal.timeout(10000),
  });
}
function reset() {
  touch = null;
  clearTimeout(expiry);
  token = revision = "";
  live = [];
  if (dialog.open) dialog.close();
  $("related").replaceChildren();
  net("");
  status("");
  mode(false);
  $("gate").hidden = false;
  app.hidden = true;
  document.title = "Watch · WeAreAgents";
}
$("logout").onclick = $("exit").onclick = () => {
  request("logout").catch(() => {});
  reset();
};
async function update() {
  if (!token || document.hidden || isSample) return;
  if (loading) return void (again = true);
  const before = token;
  loading = true;
  try {
    const res = await request("history");
    if (token !== before) return;
    if (res.status === 401) {
      reset();
      return error("expired");
    }
    if (!res.ok) throw Error(res.status);
    net("ok");
    if (statusKey) status("");
    if (res.status === 204) return;
    const data = await res.json();
    if (token !== before) return;
    if (!isSample) {
      // Only acknowledge a revision after the room list, feed and dialog are current.
      revision = "";
      live = data.rooms;
      const current = live.find((r) => r.id === room?.id);
      if (!current && dialog.open) dialog.close();
      select(current || live[0], !!current);
      refreshDetails();
      revision = data.revision;
    }
  } catch {
    if (before === token && !isSample) {
      net("down");
      status("fetchFail");
    }
  } finally {
    loading = false;
    if (again) {
      again = false;
      update();
    }
  }
}
let busy = false;
$("login").onsubmit = async (e) => {
  e.preventDefault();
  if (busy) return;
  const code = $("code").value.trim();
  if (code.length !== 16) return error("codeLength");
  $("code").value = "";
  error("verifying");
  busy = true;
  try {
    const res = await request("login", code);
    if (!res.ok) return error("codeBad");
    token = await res.json();
    expiry = setTimeout(() => {
      reset();
      error("expired");
    }, 3600000);
    error("");
    status("loading");
    $("gate").hidden = true;
    app.hidden = false;
    mode(false);
    await update();
  } catch {
    if (!token) error("offline");
  } finally {
    busy = false;
  }
};
setInterval(update, 5000);
document.addEventListener("visibilitychange", update);
addEventListener("pagehide", () => {
  if (token) request("logout", undefined, true).catch(() => {});
  reset();
});

formats();
statics();
demo = samples();
