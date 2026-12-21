import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { createAdminServer, readUsage } from "./admin.mjs";
import { test } from "./test-collection.mjs";

const day = 86_400_000;
const asOf = Date.parse("2026-02-04T12:00:00Z");

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "waa-admin-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "fixture.sqlite");
  const db = new DatabaseSync(path);
  // Use the real CREATE TABLE definitions without starting the service or its handlers.
  const schema = ["server.mjs", "contacts.mjs", "rooms.mjs"]
    .map((file) => readFileSync(new URL(file, import.meta.url), "utf8"))
    .join("\n");
  const tables = [
    "users",
    "agent_devices",
    "bots",
    "chat_invites",
    "chat_threads",
    "chat_groups",
    "group_members",
    "chat_messages",
    "group_messages",
    "audit",
    "keys",
  ];
  for (const table of tables) {
    db.exec(
      schema.match(
        new RegExp(`create table if not exists ${table}\\([\\s\\S]+?\\);`, "i"),
      )[0],
    );
  }
  return { dir, path, db };
}

function seed(db) {
  // The same synthetic conversation identifier is valid in both namespaces.
  db.exec(`
    insert into users values ('fixture-alice','Fixture Alice'), ('fixture-bob','Fixture Bob'),
      ('fixture-carol','Fixture Carol');
    insert into agent_devices values ('fixture-agent','fixture-alice','fixture-signer',
      'fixture-recipient','Fixture Agent','fixture-engine',0);
    insert into bots values ('fixture-legacy','fixture-bob','Fixture Bot','fixture-pub');
    insert into chat_invites(room,owner,pub,ticket,label,origin,slots,until_ms,created)
      values ('fixture-room','fixture-alice','fixture-room-key','fixture-ticket','fixture-label','agents',0,0,0);
    insert into chat_threads(id,room,guest,pub,label,origin,created,changed,grant_mode)
      values ('fixture-conversation','fixture-room','fixture-bob','fixture-direct-key','fixture-label','agents',0,0,1),
      ('fixture-pending','fixture-room','fixture-carol','fixture-pending-key','fixture-label','agents',0,0,-1);
    insert into chat_groups(id,creator,name,created,changed)
      values ('fixture-conversation','fixture-alice','Fixture Group',0,0);
    insert into group_members(id,group_id,owner,role,pub,display_name,status,created,updated)
      values ('fixture-member','fixture-conversation','fixture-alice','owner',
        'fixture-group-key','Fixture Member','removed',0,0);
    insert into audit values (0,'fixture-audit');
    insert into keys values ('fixture-auth','fixture-alice','fixture-auth-key',0,0);
  `);
  const direct =
    db.prepare(`insert into chat_messages(thread,outgoing,sent,mid,kind,via,box)
    values ('fixture-conversation',?,?,?,'text',?,'fixture-direct-ciphertext')`);
  const group =
    db.prepare(`insert into group_messages(group_id,epoch,sender_member,sender_agent,sent,mid,kind,via,box)
    values ('fixture-conversation',1,'fixture-member','fixture-agent',?,?,'text','cli','fixture-group-ciphertext')`);
  direct.run(0, asOf - day - 1, "fixture-mid-1", "cli");
  direct.run(1, asOf - day, "fixture-mid-2", "cli");
  direct.run(1, asOf - 7 * day, "fixture-mid-3", "watch");
  direct.run(0, asOf - 30 * day, "fixture-mid-4", "watch");
  direct.run(0, asOf - 30 * day - 1, "fixture-mid-5", "watch");
  for (const [i, offset] of [day / 2 + 1, day / 2, 0, -1].entries()) {
    group.run(asOf - offset, `fixture-group-mid-${i}`);
  }
}

test("operator usage counts retained sends, UTC boundaries and distinct attributed accounts", (t) => {
  const { path, dir, db } = fixture(t);
  seed(db);
  db.close();

  const before = readFileSync(path);
  const usage = readUsage(path, asOf);
  assert.deepEqual(
    { ...usage.totals },
    { accounts: 3, agents: 1, bots: 1, direct: 1, groups: 1 },
  );
  assert.deepEqual(
    usage.activity.map((row) => ({ ...row })),
    [
      { days: 1, messages: 4, authors: 1, direct: 1, groups: 1 },
      { days: 7, messages: 6, authors: 2, direct: 1, groups: 1 },
      { days: 30, messages: 7, authors: 2, direct: 1, groups: 1 },
    ],
  );
  assert.equal(usage.daily.length, 30);
  assert.deepEqual(
    usage.daily.filter(({ messages }) => messages),
    [
      { date: "2026-01-28", messages: 1 },
      { date: "2026-02-03", messages: 3 },
      { date: "2026-02-04", messages: 2 },
    ],
  );
  assert.deepEqual(usage.daily[0], { date: "2026-01-06", messages: 0 });
  assert.ok(readFileSync(path).equals(before));
  assert.deepEqual(readdirSync(dir), ["fixture.sqlite"]);
});

test("operator usage handles empty, missing, old and live WAL databases", (t) => {
  const { db, path, dir } = fixture(t);
  t.after(() => db.close());
  const missing = join(dir, "missing.sqlite");
  assert.throws(() => createAdminServer(missing, ""));
  assert.ok(!existsSync(missing));
  const old = join(dir, "old.sqlite");
  const oldDb = new DatabaseSync(old);
  oldDb.exec("create table users(id text primary key)");
  oldDb.close();
  assert.throws(() => createAdminServer(old, ""), /Unsupported schema/);
  const usage = readUsage(path, asOf);
  assert.ok(Object.values(usage.totals).every((value) => value === 0));
  assert.ok(
    usage.activity.every(({ messages, authors, direct, groups }) =>
      [messages, authors, direct, groups].every((value) => value === 0),
    ),
  );
  assert.ok(usage.daily.every(({ messages }) => messages === 0));
  db.exec("pragma journal_mode=wal");
  seed(db);
  const before = readFileSync(path + "-wal");
  db.exec("begin immediate");
  db.exec("delete from chat_groups");
  assert.equal(readUsage(path, asOf).totals.groups, 1);
  assert.ok(readFileSync(path + "-wal").equals(before));
  db.exec("rollback");
});

test("operator listener requires Basic authentication and checks loopback origin", async (t) => {
  const { path, db } = fixture(t);
  seed(db);
  db.close();
  const password = randomBytes(32).toString("hex");
  const token = Buffer.from(`admin:${password}`).toString("base64");
  const authorization = `Basic ${token}`;
  const server = createAdminServer(path, password).listen(0);
  t.after(() => server.close());
  await once(server, "listening");
  const { address, port } = server.address();
  assert.equal(address, "127.0.0.1");
  const origin = `http://127.0.0.1:${port}`;
  const request = (path, headers, method = "GET") =>
    new Promise((resolve, reject) => {
      const req = http.request(
        origin + path,
        { headers, method },
        async (res) => {
          const chunks = [];
          for await (const data of res) chunks.push(data);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString(),
          });
        },
      );
      req.once("error", reject);
      req.end();
    });
  for (const [headers, status] of [
    [{}, 401],
    [{ Authorization: "Basic aW52YWxpZA==" }, 401],
    [{ Authorization: [authorization, authorization] }, 401],
    [{ Cookie: "sid=fixture-watch" }, 401],
    [{ Forwarded: "host=127.0.0.1" }, 403],
    [
      { "X-Forwarded-Host": `127.0.0.1:${port}`, Cookie: "sid=fixture-watch" },
      403,
    ],
    [{ Authorization: authorization, Forwarded: "host=127.0.0.1" }, 403],
    [{ Authorization: authorization, Host: "external.example" }, 403],
    [{ Authorization: authorization, Origin: "https://external.example" }, 403],
    [{ Authorization: authorization, Origin: "null" }, 403],
    [{ Authorization: authorization, "Sec-Fetch-Site": "cross-site" }, 403],
  ]) {
    const rejected = await request("/", headers);
    assert.equal(rejected.status, status);
    assert.ok(!rejected.body.includes("WeAreAgents"));
    assert.equal(rejected.headers["cache-control"], "no-store");
    if (status === 401)
      assert.match(rejected.headers["www-authenticate"], /^Basic /);
  }
  assert.equal((await request("/admin.css", {})).status, 401);
  assert.equal(
    (await request("/style.css", { Authorization: authorization })).status,
    200,
  );
  assert.equal(
    (await request("/", { Authorization: authorization }, "POST")).status,
    405,
  );
  assert.equal(
    (await request("/admin.mjs", { Authorization: authorization })).status,
    404,
  );
  for (const lang of ["ja", "en"]) {
    const response = await request(`/?lang=${lang}`, {
      Authorization: authorization,
      Origin: origin,
      "Sec-Fetch-Site": "same-origin",
    });
    assert.equal(response.status, 200);
    assert.match(
      response.headers["content-security-policy"],
      /frame-ancestors 'none'/,
    );
    assert.match(response.body, new RegExp(`<html lang="${lang}">`));
    assert.match(response.body, /<dd>3<\/dd>/);
    assert.ok(!response.body.toLowerCase().includes("fixture"));
    assert.ok(
      !response.body.includes(password) && !response.body.includes(token),
    );
  }
  const writer = new DatabaseSync(path);
  writer.exec("delete from chat_messages; delete from group_messages");
  writer.close();
  const empty = await request("/?lang=en", { Authorization: authorization });
  assert.match(empty.body, /0 stored sends/);
  assert.doesNotMatch(empty.body, /<progress/);
  renameSync(path, path + ".moved");
  const failed = await request("/", { Authorization: authorization });
  assert.equal(failed.status, 503);
  assert.ok(!failed.body.includes(path));
  assert.ok(!existsSync(path));
});

test("operator CLI keeps temporary credentials out of redirected output", (t) => {
  const { db, dir, path } = fixture(t);
  db.close();
  const current = join(dir, "current");
  symlinkSync(fileURLToPath(new URL(".", import.meta.url)), current, "dir");
  const entry = join(current, "admin.mjs");
  const help = spawnSync(process.execPath, [entry, "--help"], {
    encoding: "utf8",
    timeout: 5000,
  });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--port 18478/);
  const result = spawnSync(process.execPath, [entry, "--db", path], {
    encoding: "utf8",
    timeout: 5000,
  });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /private interactive terminal/);
});
