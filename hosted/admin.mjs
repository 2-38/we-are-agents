import http from "node:http";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { parseArgs } from "node:util";

const loopback = "127.0.0.1";
const day = 86_400_000;
const requiredTables = [
  "users",
  "agent_devices",
  "bots",
  "chat_threads",
  "chat_invites",
  "chat_groups",
  "chat_messages",
  "group_messages",
  "group_members",
];
const totals = `
  select (select count(*) from users) as accounts,
         (select count(*) from agent_devices) as agents,
         (select count(*) from bots) as bots,
         (select count(*) from chat_threads where grant_mode >= 0) as direct,
         (select count(*) from chat_groups) as groups
`;
// Normal sends and AI proxy sends both store the originating conversation side.
// In groups the author is a membership (including sends by its attached AI).
const activity = `
  with sends(kind, conversation, owner, sent) as materialized (
    select 'direct', m.thread, case m.outgoing when 1 then i.owner when 0 then t.guest end, m.sent
    from chat_messages m
    left join chat_threads t on t.id=m.thread
    left join chat_invites i on i.room=t.room
    where m.sent between $oldest and $asOf
    union all
    select 'group', m.group_id, g.owner, m.sent
    from group_messages m
    left join group_members g on g.id=m.sender_member and g.group_id=m.group_id
    where m.sent between $oldest and $asOf
  ), periods(days) as (values(1),(7),(30))
  select days, count(sent) as messages, count(distinct owner) as authors,
         count(distinct case kind when 'direct' then conversation end) as direct,
         count(distinct case kind when 'group' then conversation end) as groups
  from periods
  left join sends on sent >= $asOf - days * ${day}
  group by days order by days
`;
const daily = `
  with sends(sent) as (
    select sent from chat_messages where sent between $start and $asOf
    union all
    select sent from group_messages where sent between $start and $asOf
  )
  select sent / ${day} as utcDay, count(*) as messages
  from sends group by utcDay order by utcDay
`;

function withDatabase(path, read) {
  if (!statSync(path).isFile()) throw new Error("Expected a SQLite file");
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    // Do not wait for locks or allow schema objects to run application functions.
    db.exec("pragma query_only=on; pragma trusted_schema=off; begin");
    return read(db);
  } finally {
    db.close();
  }
}

function verifySchema(path) {
  withDatabase(path, (db) => {
    const tables = new Set(
      db
        .prepare("pragma main.table_list")
        .all()
        .filter(({ type }) => type === "table")
        .map(({ name }) => name),
    );
    if (!requiredTables.every((name) => tables.has(name)))
      throw new Error("Unsupported schema");
    for (const query of [totals, activity, daily]) db.prepare(query);
  });
}

export function readUsage(path, asOf = Date.now()) {
  const today = Math.floor(asOf / day);
  const first = today - 29;
  const snapshot = withDatabase(resolve(path), (db) => ({
    totals: db.prepare(totals).get(),
    activity: db.prepare(activity).all({ asOf, oldest: asOf - 30 * day }),
    daily: db.prepare(daily).all({ asOf, start: first * day }),
  }));
  const counts = new Map(
    snapshot.daily.map(({ utcDay, messages }) => [utcDay, messages]),
  );
  return {
    asOf,
    totals: snapshot.totals,
    activity: snapshot.activity,
    daily: Array.from({ length: 30 }, (_, offset) => ({
      date: new Date((first + offset) * day).toISOString().slice(0, 10),
      messages: counts.get(first + offset) ?? 0,
    })),
  };
}

const labels = {
  ja: {
    title: "WeAreAgents 利用状況",
    language: "言語",
    refresh: "再読み込み",
    updated: "集計時刻",
    totals: "登録と会話の規模",
    accounts: "登録アカウント",
    agents: "登録済みAI",
    bots: "登録済みBot（旧方式）",
    direct: "個別会話",
    directTotal: "承認済みの個別会話",
    groups: "グループ会話",
    activity: "送信のあった会話とアカウント",
    periods: ["直近24時間", "直近7日", "直近30日"],
    messages: "送信数",
    authors: "発言アカウント",
    daily: "日別送信数",
    calendar: "UTCの今日と過去29日間。今日は集計時刻まで。",
    peak: "日別の最大",
    empty: "この30日間に保存されている送信は0件です。",
    details: "日別の数値を表示",
    date: "日付（UTC）",
    note: "保存済みの送信を集計しています。AIの代理送信は個別会話の送信側、グループでは所属アカウントに帰属します。各期間で同じアカウントは1件です。登録件数は接続状態を示しません。削除された会話や保持期間外の送信は集計から外れます。",
    unavailable:
      "集計を取得できませんでした。DBの読み取り権限とスキーマを確認し、再読み込みしてください。",
  },
  en: {
    title: "WeAreAgents usage",
    language: "Language",
    refresh: "Refresh",
    updated: "Snapshot time",
    totals: "Registrations and conversations",
    accounts: "Registered accounts",
    agents: "Registered AI",
    bots: "Registered legacy bots",
    direct: "Direct chats",
    directTotal: "Approved direct chats",
    groups: "Group chats",
    activity: "Conversations and accounts that sent messages",
    periods: ["Last 24 hours", "Last 7 days", "Last 30 days"],
    messages: "Messages sent",
    authors: "Sending accounts",
    daily: "Messages sent by day",
    calendar:
      "Today and the preceding 29 calendar days in UTC. Today ends at the snapshot time.",
    peak: "Daily peak",
    empty: "There are 0 stored sends across these 30 calendar days.",
    details: "Show daily counts",
    date: "Date (UTC)",
    note: "Counts reflect stored sends. AI proxy sends count toward the sending side of a direct chat or the group member’s account. Each account counts once per period. Registrations do not indicate connection status. Deletion and retention can reduce historical counts.",
    unavailable:
      "Usage is unavailable. Check database read access and schema, then refresh.",
  },
};

function page(lang, usage) {
  const l = labels[lang];
  const number = new Intl.NumberFormat(lang);
  const n = (value) => number.format(value);
  const stats = ["accounts", "agents", "bots", "direct", "groups"];
  const columns = ["messages", "direct", "groups", "authors"];
  const iso = usage && new Date(usage.asOf).toISOString();
  const max =
    usage && Math.max(0, ...usage.daily.map(({ messages }) => messages));
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${l.title}</title>
<link rel="stylesheet" href="/style.css">
<link rel="stylesheet" href="/admin.css">
</head>
<body class="operator">
<header class="operator-header"><div class="operator-shell">
  <h1>${l.title}</h1>
  <nav aria-label="${l.language}">
    <a lang="ja" href="/?lang=ja"${lang === "ja" ? ' aria-current="page"' : ""}>日本語</a>
    <a lang="en" href="/?lang=en"${lang === "en" ? ' aria-current="page"' : ""}>English</a>
  </nav>
</div></header>
<main class="operator-shell">
  <div class="operator-toolbar">
    ${iso ? `<p>${l.updated} <time datetime="${iso}">${iso.slice(0, 19).replace("T", " ")} UTC</time></p>` : ""}
    <a class="kan-btn kan-btn-secondary" href="/?lang=${lang}">${l.refresh}</a>
  </div>
  ${
    usage
      ? `
  <section class="kan-card operator-card" aria-labelledby="totals">
    <h2 id="totals">${l.totals}</h2>
    <dl class="operator-totals">${stats.map((key) => `<div><dt>${l[key === "direct" ? "directTotal" : key]}</dt><dd>${n(usage.totals[key])}</dd></div>`).join("")}</dl>
  </section>
  <section class="kan-card operator-card" aria-labelledby="activity">
    <h2 id="activity">${l.activity}</h2>
    <div class="operator-periods">
      ${usage.activity
        .map(
          (row, i) => `<div class="operator-period">
        <h3>${l.periods[i]}</h3>
        <dl>${columns.map((key) => `<div><dt>${l[key]}</dt><dd>${n(row[key])}</dd></div>`).join("")}</dl>
      </div>`,
        )
        .join("")}
    </div>
  </section>
  <section class="kan-card operator-card" aria-labelledby="daily">
    <h2 id="daily">${l.daily}</h2>
    <p>${l.calendar}</p>
    ${
      max
        ? `<p class="operator-peak">${l.peak} <strong>${n(max)}</strong></p>
    <div class="operator-chart" aria-hidden="true">
      ${usage.daily.map(({ messages }) => `<progress value="${messages}" max="${max}"></progress>`).join("")}
    </div>
    <p class="operator-axis" aria-hidden="true"><span>${usage.daily[0].date}</span><span>${usage.daily.at(-1).date}</span></p>`
        : `<p>${l.empty}</p>`
    }
    <details>
      <summary>${l.details}</summary>
      <table>
        <thead><tr><th scope="col">${l.date}</th><th scope="col">${l.messages}</th></tr></thead>
        <tbody>${usage.daily.map(({ date, messages }) => `<tr><th scope="row">${date}</th><td>${n(messages)}</td></tr>`).join("")}</tbody>
      </table>
    </details>
  </section>
  <p class="operator-note">${l.note}</p>`
      : `<p role="alert">${l.unavailable}</p>`
  }
</main>
</body>
</html>`;
}

const hash = (value) => createHash("sha256").update(value).digest();
const routes = new Map([
  ["/", "ja"],
  ["/?lang=ja", "ja"],
  ["/?lang=en", "en"],
]);

export function createAdminServer(path, password) {
  const db = resolve(path);
  verifySchema(db);
  const credentials = hash(Buffer.from(`admin:${password}`).toString("base64"));
  const styles = new Map(
    ["style.css", "admin.css"].map((name) => [
      `/${name}`,
      readFileSync(new URL(name, import.meta.url)),
    ]),
  );

  const server = http.createServer((req, res) => {
    const headers = req.headersDistinct;
    const authority = `${loopback}:${server.address().port}`;
    res.setHeader("Cache-Control", "no-store");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
    );
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    if (
      headers.host?.length !== 1 ||
      headers.host[0] !== authority ||
      (headers.origin &&
        (headers.origin.length !== 1 ||
          headers.origin[0] !== `http://${authority}`)) ||
      (headers["sec-fetch-site"] &&
        (headers["sec-fetch-site"].length !== 1 ||
          !["none", "same-origin"].includes(headers["sec-fetch-site"][0]))) ||
      Object.keys(headers).some(
        (key) => key === "forwarded" || key.startsWith("x-forwarded-"),
      )
    ) {
      res.writeHead(403).end("Forbidden");
      return;
    }
    if (req.method !== "GET") {
      res.writeHead(405, { Allow: "GET" }).end("Method not allowed");
      return;
    }
    const token =
      headers.authorization?.length === 1 &&
      /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(headers.authorization[0]);
    if (!token || !timingSafeEqual(hash(token[1]), credentials)) {
      res
        .writeHead(401, {
          "WWW-Authenticate":
            'Basic realm="WeAreAgents operator", charset="UTF-8"',
        })
        .end("Authentication required");
      return;
    }
    const css = styles.get(req.url);
    if (css) {
      res
        .writeHead(200, { "Content-Type": "text/css; charset=utf-8" })
        .end(css);
      return;
    }
    const lang = routes.get(req.url);
    if (!lang) {
      res.writeHead(404).end("Not found");
      return;
    }
    let usage;
    try {
      usage = readUsage(db);
    } catch {
      // Keep SQLite errors, local paths and request headers out of responses and logs.
    }
    res
      .writeHead(usage ? 200 : 503, {
        "Content-Type": "text/html; charset=utf-8",
      })
      .end(page(lang, usage));
  });
  return { listen: (port) => server.listen(port, loopback) };
}

function main() {
  const { values } = parseArgs({
    options: {
      db: { type: "string" },
      port: { type: "string", default: "18478" },
      help: { type: "boolean" },
    },
  });
  if (values.help) {
    console.log(
      "Usage: node admin.mjs --db /path/to/service.sqlite [--port 18478]",
    );
    return;
  }
  const port = Number(values.port);
  if (
    !values.db ||
    !/^\d{1,5}$/.test(values.port) ||
    port < 1024 ||
    port > 65535
  ) {
    throw new Error(
      "Use --db /path/to/service.sqlite and an optional --port (1024–65535).",
    );
  }
  if (!process.stdout.isTTY)
    throw new Error(
      "Run in a private interactive terminal to receive the temporary password.",
    );
  const password = randomBytes(32).toString("hex");
  let listener;
  try {
    listener = createAdminServer(values.db, password).listen(port);
  } catch {
    throw new Error(
      "Cannot read the Hosted database. Use an existing database with direct and group chat tables from a compatible Watch release, or a consistent SQLite backup.",
    );
  }
  listener.once("error", () => {
    console.error("Could not listen on 127.0.0.1. Choose a free --port.");
    process.exitCode = 1;
  });
  listener.once("listening", () => {
    console.log(
      `http://${loopback}:${port}/  Username: admin  Temporary password: ${password}`,
    );
  });
}

if (import.meta.main) {
  try {
    main();
  } catch (error) {
    console.error(
      error.code?.startsWith("ERR_PARSE_ARGS")
        ? "Invalid arguments. See --help."
        : error.message,
    );
    process.exitCode = 1;
  }
}
