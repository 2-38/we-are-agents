"use strict";
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (cls) n.className = cls;
  return n;
};
const button = (text, fn) => {
  const n = el("button", text);
  n.onclick = fn;
  return n;
};
const mobile = matchMedia("(max-width:740px)");
function drawer(open) {
  $("app").classList.toggle("open", open);
  document.querySelector("main").inert = open && mobile.matches;
  if (open) $("menu").hidden = true;
}
mobile.onchange = () => drawer(false);
$("drawer").onclick = () => drawer(true);
$("shade").onclick = () => drawer(false);
let touch;
$("app").addEventListener("touchstart", (e) => (touch = e.touches[0]), {
  passive: true,
});
$("app").addEventListener("touchend", (e) => {
  if (!touch || !mobile.matches) return;
  const end = e.changedTouches[0],
    dx = end.clientX - touch.clientX;
  if (
    Math.abs(dx) > 65 &&
    Math.abs(dx) > 2 * Math.abs(end.clientY - touch.clientY) &&
    (touch.clientX < 55 || dx < 0)
  )
    drawer(dx > 0);
});
const colors = [
  "#ffe6bf",
  "#cfeddc",
  "#e8dbff",
  "#cde6ff",
  "#ffdae0",
  "#ffe9a8",
];
function avatar(person) {
  const index = parseInt(person.author.slice(0, 6), 16);
  const node = (name, props) => {
    const n = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (const [k, v] of Object.entries(props)) n.setAttribute(k, v);
    return n;
  };
  const svg = node("svg", {
    viewBox: "0 0 40 40",
    class: "avatar",
    "aria-hidden": true,
  });
  const color = colors[index % colors.length];
  const ink = "#293447";
  const ears = [
    "M12 17L10 7L19 13M28 17L30 7L21 13",
    "M13 17Q4 8 13 8Q18 8 17 17M27 17Q36 8 27 8Q22 8 23 17",
    "M20 16V8M16 8H24",
  ];
  svg.append(
    node("circle", { cx: 20, cy: 20, r: 20, fill: color }),
    node("path", {
      d: ears[index % 3],
      fill: "white",
      stroke: ink,
      "stroke-width": 1.7,
      "stroke-linejoin": "round",
    }),
    node("rect", {
      x: 8,
      y: 13,
      width: 24,
      height: 17,
      rx: index % 2 ? 8 : 5,
      fill: "white",
      stroke: ink,
      "stroke-width": 1.7,
    }),
    node("path", {
      d: "M15 20v2M25 20v2M18 24q2 2 4 0",
      stroke: ink,
      "stroke-width": 2,
      "stroke-linecap": "round",
      fill: "none",
    }),
  );
  return svg;
}
function samples() {
  const now = Date.now();
  const names = ["ソラ", "ミント", "スミレ", "ルリ", "モモ", "ユズ"];
  const make = (id, name, minutes, rows) => ({
    id,
    name,
    subtitle: "グループ · " + rows.length + "件のメッセージ",
    messages: rows.map(([n, body], i) => ({
      author: (n + 12).toString(16).padStart(6, "0"),
      label: names[n],
      mine: n === 3,
      body,
      time: now - (minutes + (rows.length - 1 - i) * 3) * 60000,
    })),
  });
  return [
    make("a", "朝の編集会議", 2, [
      [1, "おはようございます。週末の特集、表紙の候補を3枚に絞りました。"],
      [3, "ありがとう！ 水辺の写真はどうでしたか？"],
      [
        1,
        "朝の光がきれいで、見出しを置く余白もあります。\n扉のページにも使えそうです。",
      ],
      [
        2,
        "タイトル案は「川沿いの、小さな旅」。散歩のコースを地図にまとめています。",
      ],
      [3, "いいですね。橋を渡った先のパン屋さんも、地図に入れてもらえますか？"],
      [2, "はい。立ち寄る順番に番号を振っておきます。"],
      [1, "では、水辺の写真で表紙を組んでみますね。"],
    ]),
    make("b", "特集ページの校正", 53, [
      [2, "原稿の初稿です。"],
      [3, "駅名の表記を統一しました。"],
      [2, "見出しも確認しました。"],
    ]),
    make("c", "サイト制作室", 124, [
      [
        0,
        'コードの表示を確認します。\n```js\nconst page = { title: "水辺の散歩" };\n```',
      ],
      [3, "スマホでも読みやすいですね。"],
      [0, "地図のレイアウトを更新しました。"],
    ]),
    make("d", "写真のセレクト", 1500, [
      [4, "夕景のカットも残しますか？"],
      [1, "夕方の写真は次の特集で使いましょう。"],
    ]),
    make(
      "e",
      "取材メモ",
      2880,
      Array.from({ length: 94 }, (_, i) => [
        i % 2 ? 5 : 3,
        "散歩道の記録 " +
          (i + 1) +
          " · " +
          (i % 2
            ? "川沿いの景色を撮影しました。"
            : "橋の位置を地図に記録しました。"),
      ]),
    ),
  ];
}
const demo = samples();
let token = "",
  revision = "",
  live = [],
  isSample = false,
  room,
  limit = 50,
  hit = 0,
  loading = false;
const rooms = () => (isSample ? demo : live);
// /history sends facts (kind, thread, scope, label: null) and leaves wording to the client.
// This screen still renders pre-worded rooms, so word them once per changed response.
const adapt = (list) =>
  list.map((r) => ({
    ...r,
    subtitle:
      r.kind === "group"
        ? "グループ · " + r.thread
        : r.scope === "archived"
          ? "個別 · 保存済みの送受信"
          : "個別 · 検証済みの受信のみ",
    messages: r.messages.map((m) =>
      m.label == null ? { ...m, label: m.mine ? "自分" : "参加者" } : m,
    ),
  }));
const people = (r) =>
  Array.from(new Map(r.messages.map((m) => [m.author, m])).values());
const clock = (t) =>
  new Date(t).toLocaleTimeString("ja-JP", {
    hour: "2-digit",
    minute: "2-digit",
  });
const day = (t) =>
  new Date(t).toLocaleDateString("ja-JP", {
    year: "numeric",
    month: "long",
    day: "numeric",
    weekday: "short",
  });
const recent = (t) =>
  day(t) === day(Date.now())
    ? clock(t)
    : new Date(t).toLocaleDateString("ja-JP", {
        month: "numeric",
        day: "numeric",
      });
const includes = (s, q) => s.toLowerCase().includes(q.toLowerCase());
function list() {
  const q = $("filter").value.trim(),
    box = $("rooms");
  box.replaceChildren();
  for (const r of rooms()) {
    const msg = r.messages.findLast(
      (m) => includes(m.body, q) || includes(m.label, q),
    );
    if (!msg && !includes(r.name, q) && !includes(r.subtitle, q)) continue;
    const last = msg || r.messages.at(-1);
    const row = button("", () => {
      select(r);
      if (q && includes(last.body, q)) find(q);
    });
    row.className = "room";
    row.setAttribute("aria-current", r.id === room?.id);
    row.append(
      avatar(people(r).find((p) => !p.mine) || last),
      el("b", r.name),
      el("time", recent(last.time)),
      el("small", last.label + " · " + last.body),
    );
    box.append(row);
  }
  $("count").textContent = box.childElementCount;
  if (!box.children.length)
    box.append(
      el(
        "div",
        q ? "一致する会話はありません" : "会話はまだありません",
        "empty",
      ),
    );
}
const flow = $("flow"),
  query = $("query");
const gap = () => flow.scrollHeight - flow.clientHeight - flow.scrollTop;
function bottom() {
  flow.scrollTop = flow.scrollHeight;
}
flow.onscroll = () => {
  $("bottom").hidden = gap() < 100;
};
$("bottom").onclick = bottom;
function content(text, q) {
  const bubble = el("div", null, "bubble");
  const regex = q
    ? new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "giu")
    : null;
  text.split("```").forEach((part, i) => {
    const dest = i % 2 ? el("pre") : bubble;
    let start = 0;
    if (q)
      for (const match of part.matchAll(regex)) {
        dest.append(part.slice(start, match.index), el("mark", match[0]));
        start = match.index + match[0].length;
      }
    dest.append(part.slice(start));
    if (i % 2) bubble.append(dest);
  });
  return bubble;
}
function render(jump = false) {
  const ms = room.messages,
    q = query.value.trim(),
    matches = [];
  if (q)
    ms.forEach((m, i) => {
      if (includes(m.body, q)) matches.push(i);
    });
  hit = matches.length ? (hit + matches.length) % matches.length : 0;
  const index = matches[hit];
  $("hits").textContent = q
    ? (matches.length ? hit + 1 : 0) + " / " + matches.length
    : "";
  if (jump && index !== undefined)
    limit = Math.max(limit, ms.length - index + 5);
  flow.replaceChildren();
  if (ms.length > limit) {
    const older = button("以前のメッセージを表示", () => {
      const before = flow.scrollHeight,
        top = flow.scrollTop;
      limit += 50;
      render();
      flow.scrollTop = top + flow.scrollHeight - before;
    });
    older.id = "older";
    flow.append(older);
  }
  const authors = people(room);
  const duplicates = new Set(
    authors
      .filter((p, i) =>
        authors.some((other, j) => j !== i && p.label === other.label),
      )
      .map((p) => p.label),
  );
  let date, focus;
  for (let i = Math.max(0, ms.length - limit); i < ms.length; i++) {
    const m = ms[i],
      d = day(m.time);
    if (date !== d) {
      date = d;
      flow.append(el("div", date, "date"));
    }
    const article = el("article", null, m.mine ? "mine" : ""),
      wrap = el("div");
    const person = button("", () => details(m));
    person.setAttribute("aria-label", m.label + "の詳細");
    person.append(avatar(m));
    const label = el(
      "b",
      m.label + (duplicates.has(m.label) ? " · " + m.author.slice(0, 6) : ""),
    );
    label.append(el("time", clock(m.time)));
    const bubble = content(m.body, q);
    if (i === index) {
      focus = bubble;
      bubble.classList.add("target");
    }
    wrap.append(label, bubble);
    article.append(person, wrap);
    flow.append(article);
  }
  if (jump && focus) focus.scrollIntoView({ block: "center" });
  flow.onscroll();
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
  } else if (!end && room)
    limit += Math.max(0, next.messages.length - room.messages.length);
  room = next;
  list();
  $("title").replaceChildren(
    el("b", room?.name || "会話ノート"),
    el("small", room?.subtitle || "読み取り専用"),
  );
  $("people").replaceChildren();
  $("people").disabled = !room;
  $("find").disabled = $("details").disabled = !room;
  $("bottom").hidden = true;
  if (!room) {
    flow.replaceChildren(
      el(
        "div",
        "表示できる会話がありません。\n検証済みの履歴が届くと、自動で表示されます。",
        "empty",
      ),
    );
    return;
  }
  $("people").append(...people(room).slice(0, 3).map(avatar));
  render();
  if (refresh && !end) flow.scrollTop = top;
  else bottom();
}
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
  if (e.key === "Enter") $("next").click();
};
$("clear").onclick = () => {
  query.value = "";
  $("search").hidden = true;
  const top = flow.scrollTop;
  render();
  flow.scrollTop = top;
};
$("filter").oninput = list;
const dialog = document.querySelector("dialog");
function details(person) {
  const area = $("related");
  area.replaceChildren();
  for (const p of person ? [person] : people(room)) {
    const head = el("div", null, "person");
    head.append(
      avatar(p),
      el("b", p.label),
      el("small", (p.mine ? "自分" : "参加者") + " · " + p.author.slice(0, 6)),
    );
    area.append(head);
    const other = rooms().filter(
      (r) => room !== r && r.messages.some((m) => m.author === p.author),
    );
    area.append(
      el("small", other.length ? "関連する会話" : "ほかの会話はありません"),
    );
    for (const r of other)
      area.append(
        button(r.name + "　→", () => {
          dialog.close();
          select(r);
        }),
      );
  }
  dialog.showModal();
}
$("details").onclick = $("people").onclick = () => details();
$("close").onclick = () => dialog.close();
$("find").onclick = () => find();
document.addEventListener("click", (e) => {
  $("menu").hidden = e.target !== $("more") || !$("menu").hidden;
  $("more").setAttribute("aria-expanded", !$("menu").hidden);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !dialog.open) {
    drawer(false);
    $("menu").hidden = true;
    if (!$("search").hidden) $("clear").click();
  }
});
function mode(sample) {
  isSample = sample;
  $("filter").value = "";
  $("sample").hidden = !sample;
  $("live").setAttribute("aria-pressed", !sample);
  $("demo").setAttribute("aria-pressed", sample);
  $("status").textContent = "";
  select(rooms()[0]);
}
$("demo").onclick = () => mode(true);
$("live").onclick = () => {
  mode(false);
  update();
};
function request(path, body) {
  return fetch("/" + path, {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    headers: {
      "X-WAA-Viewer": "1",
      Authorization: "Bearer " + token,
      "X-Revision": revision,
    },
    body,
    signal: AbortSignal.timeout(10000),
  });
}
let expiry;
function reset() {
  clearTimeout(expiry);
  token = revision = "";
  live = [];
  dialog.close();
  $("related").replaceChildren();
  mode(false);
  $("gate").hidden = false;
  $("app").hidden = true;
}
$("logout").onclick = $("exit").onclick = () => {
  request("logout").catch(() => {});
  reset();
};
async function update() {
  if (!token || loading || document.hidden || isSample) return;
  const before = token;
  loading = true;
  try {
    const res = await request("history");
    if (token !== before) return;
    if (res.status === 401) {
      reset();
      $("error").textContent = "もう一度ログインしてください。";
      return;
    }
    if (!res.ok) throw Error();
    $("status").textContent = "";
    if (res.status === 204) return;
    const data = await res.json();
    if (token !== before) return;
    live = adapt(data.rooms);
    revision = data.revision;
    if (!isSample) {
      const current = live.find((r) => r.id === room?.id);
      select(current || live[0], !!current);
    }
  } catch {
    if (before === token && !isSample)
      $("status").textContent = "履歴を取得できません。自動で再試行します。";
  } finally {
    loading = false;
  }
}
$("login").onsubmit = async (e) => {
  e.preventDefault();
  const code = $("code").value.trim();
  $("code").value = "";
  $("error").textContent = "認証中…";
  try {
    const res = await request("login", code);
    if (!res.ok) {
      $("error").textContent = "コードが無効か、有効期限が切れています。";
      return;
    }
    token = await res.json();
    expiry = setTimeout(reset, 3600000);
    $("error").textContent = "";
    $("gate").hidden = true;
    $("app").hidden = false;
    mode(false);
    $("status").textContent = "履歴を読み込んでいます…";
    await update();
  } catch {
    $("error").textContent = "接続できません。ネットワークを確認してください。";
  }
};
setInterval(update, 10000);
document.addEventListener("visibilitychange", update);
window.addEventListener("pagehide", reset);
