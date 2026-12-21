import { test } from "node:test";
import { once } from "node:events";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { authenticator, otherMethods, register } from "./account-test.mjs";
import { clientSource } from "./download.mjs";
import {
  identity,
  chatToken,
  dialogChannel,
  cliIdentity,
  deviceWrapper,
  unwrapIdentity,
  requestGate,
} from "./channel.js";
import { monitorChild } from "./child-test.mjs";

const origin = "http://localhost:18476";
async function usingServer(t, drain) {
  const clock =
    "let offset=0;const real=Date.now;Date.now=()=>real()+offset;process.on('message',ms=>{offset+=ms;process.send(true)})";
  const server = spawn(
    process.execPath,
    [
      "--import",
      "data:text/javascript," + encodeURIComponent(clock),
      "server.mjs",
    ],
    {
      env: { WAA_TEST: "1", WAA_DRAIN_FILE: drain },
      stdio: ["ignore", "ignore", "ignore", "ipc"],
    },
  );
  t.after(async () => {
    if (server.exitCode === null && server.signalCode === null) {
      const ended = once(server, "exit");
      server.kill();
      await ended;
    }
  });
  for (let n = 0; n < 100; n++) {
    assert.equal(server.exitCode, null);
    if (await fetch(origin).catch(() => null)) break;
    await delay(80);
  }
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  async function owner(name, width = 390) {
    const context = await browser.newContext({
      viewport: { width, height: 844 },
      locale: "ja-JP",
    });
    const p = await context.newPage();
    p.setDefaultTimeout(8000);
    await p.goto(origin);
    const auth = await register(p, false, name);
    const { credentials } = await auth.cdp.send("WebAuthn.getCredentials", {
      authenticatorId: auth.authenticatorId,
    });
    async function restorePasskey(page) {
      const { cdp, authenticatorId } = await authenticator(page);
      await cdp.send("WebAuthn.addCredential", {
        authenticatorId,
        credential: credentials[0],
      });
    }
    return { context, p, auth, restorePasskey };
  }
  return {
    browser,
    owner,
    advance: async (ms) => {
      const r = once(server, "message");
      server.send(ms);
      await r;
    },
  };
}
test("dialog packets authenticate both endpoints, direction, packet kind and message identity", async () => {
  const alice = await identity(),
    wrapper = await deviceWrapper(chatToken()),
    bob = await cliIdentity(wrapper);
  const pair = {
    room: chatToken(),
    id: chatToken(),
    pub: alice.pub,
    peer: bob.pub,
    host: true,
  };
  const a = await dialogChannel(alice, pair);
  const reopened = await unwrapIdentity(wrapper, bob.pub, bob.backup);
  const b = await dialogChannel(reopened, {
    ...pair,
    host: false,
    pub: bob.pub,
    peer: alice.pub,
  });
  assert.equal(reopened.privateKey.extractable, false);
  assert.ok(a.code === b.code);
  const m = { ...(await a.seal("同じ文")), outgoing: 1 };
  const n = { ...(await a.seal("同じ文")), outgoing: 1 };
  assert.ok(m.mid !== n.mid && m.box !== n.box);
  assert.equal(await b.open(m), "同じ文");
  assert.equal(await a.open(m), "同じ文");
  await assert.rejects(a.seal("あ".repeat(1366)));
  for (const patch of [
    { outgoing: 0 },
    { via: "cli" },
    { kind: "video" },
    { box: n.box },
    { mid: n.mid },
  ]) {
    await assert.rejects(b.open({ ...m, ...patch }));
  }
  await assert.rejects(
    unwrapIdentity(await deviceWrapper(chatToken()), bob.pub, bob.backup),
  );
  await assert.rejects(unwrapIdentity(wrapper, alice.pub, bob.backup));
  const route = { from: chatToken(), to: chatToken(), n: 1 };
  const signal = { ...(await a.seal("offer", route)), outgoing: 1 };
  assert.equal(await b.open(signal, route), "offer");
  for (const patch of [{ from: chatToken() }, { to: chatToken() }, { n: 2 }])
    await assert.rejects(b.open(signal, { ...route, ...patch }));
  await assert.rejects(b.open(signal));
  await assert.rejects(b.open(m, route));
  const other = await dialogChannel(alice, { ...pair, id: chatToken() });
  await assert.rejects(other.open(m));
});

test(
  "two CLI owners can close both Watch pages before the first MCP exchange",
  { timeout: 65000 },
  async (t) => {
    const { owner } = await usingServer(t);
    const dir = mkdtempSync(tmpdir() + "/waa-dialog-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    writeFileSync(dir + "/cli.mjs", clientSource(origin));
    const users = [await owner("招待者"), await owner("参加者")];
    const codes = [];
    for (const { p } of users) {
      const role = codes.length ? "join" : "create";
      await p.bringToFront();
      await p.click('nav a[href="#devices"]');
      await otherMethods(p);
      await p.click("#phoneMore");
      await p.selectOption("#role", role);
      assert.equal(await p.inputValue("#terminalMode"), "cloud");
      await p.click("#issue");
      await p.waitForSelector("#deviceCode:not(:empty)");
      const code = (await p.textContent("#deviceCode")).trim();
      assert.ok(code.endsWith(".chat1"));
      codes.push(code);
      await p.close();
    }
    const proc = spawn(
      "python3",
      ["pair_test.py", dir + "/cli.mjs", process.execPath, "watch"],
      { stdio: ["pipe", "ignore", "ignore", "pipe"] },
    );
    const helper = monitorChild(proc);
    try {
      const ready = once(proc.stdio[3], "data");
      for (const code of codes) await helper.write(code + "\n");
      const approver = await users[0].context.newPage();
      await users[0].restorePasskey(approver);
      await approver.goto(origin + "/#account");
      await approver.waitForSelector("#pendingApprovals");
      for (let i = 0; i < 40; i++) {
        await approver.click("#pendingApprovals");
        await delay(200);
        if (await approver.isVisible("#approvalQueue button")) break;
      }
      await approver.locator("#approvalQueue button").first().click();
      await approver.waitForSelector("#approvalQueue button", {
        state: "detached",
      });
      await approver.close();
      await helper.wait(ready, "closed-page exchange");
      await helper.write("finish\n");
      await helper.finish();
    } finally {
      await helper.stop();
    }
    for (const { context } of users) {
      const p = await context.newPage();
      await p.goto(origin);
      await p.waitForSelector("#watch");
      const result = await p.evaluate(async () => {
        const { openDialog } = await import("/vault.js");
        const api = async (a, b) =>
          (
            await fetch("/api/" + a, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(b),
            })
          ).json();
        const { login, archiveScope } = await api("me", {});
        const { threads } = await api("dialog", { op: "list", login });
        if (threads.length !== 1 || threads[0].local !== "cli")
          throw Error("conversation");
        const t = await api("dialog", { op: "read", login, id: threads[0].id });
        const [link] = await Promise.all(
          Array.from({ length: 4 }, () => openDialog(archiveScope, t)),
        );
        const { identity } = await import("/channel.js");
        const impostor = await identity();
        let changed = false;
        try {
          await openDialog(archiveScope, { ...t, peer: impostor.pub });
        } catch {
          changed = true;
        }
        if (!changed) throw Error("binding");
        if (/質問です|返答です/.test(JSON.stringify(t)))
          throw Error("cleartext");
        return Promise.all(t.messages.map((m) => link.open(m)));
      });
      assert.deepEqual(result, ["質問です", "返答です"]);
      await p.click("#cloudIndex button.cloudRow", { timeout: 6000 });
      await p.waitForSelector("#chatLog .message p", { timeout: 6000 });
      assert.deepEqual(
        await p.locator("#chatLog .message p").allTextContents(),
        result,
      );
      assert.deepEqual(await p.locator("#chatLog .via").allTextContents(), [
        "CLI・MCP",
        "CLI・MCP",
      ]);
      await p.close();
    }
  },
);

async function inbox(context, entry = "#cloudIndex") {
  const p = await context.newPage();
  p.setDefaultTimeout(8000);
  await p.goto(origin);
  await p.waitForSelector("#navigation");
  if (entry === "#cloudHistory") await p.click('nav a[href="#history"]');
  await p.waitForSelector(entry + " button.cloudRow");
  return p;
}
async function fromInvite(p, url) {
  await p.goto(url).catch(() => {
    throw Error("invitation page");
  });
  await p.waitForSelector("#preview:not(:empty)");
  assert.ok(!p.url().includes("chat1."));
  await p.waitForSelector("#start:enabled");
  await p.click("#useDisplay");
  await p.click("#start");
  await p.waitForSelector("#comparison:not(:empty)");
}
async function messageVia(p, text) {
  await p.bringToFront();
  await p.fill("#chatComposer textarea", text);
  await p.click("#chatSend");
  await p
    .locator("#chatLog .message p")
    .filter({ hasText: text })
    .first()
    .waitFor();
}
async function fullWidth(p) {
  assert.ok(
    await p.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  );
}
test(
  "asynchronous mobile applications, peer approval and replies survive closing each tab; server login alone cannot recover history",
  { timeout: 60000 },
  async (t) => {
    const { owner, browser } = await usingServer(t);
    const host = await owner("あおい", 360),
      a = host.p;
    await a.evaluate(() => {
      window.copies = 0;
      window.shared = false;
      Object.defineProperty(navigator, "share", {
        value: async ({ url }) => {
          window.shared = url === document.querySelector("#cloudLink").value;
          throw new DOMException("", "AbortError");
        },
      });
      Object.defineProperty(navigator, "clipboard", {
        value: {
          writeText() {
            window.copies++;
          },
        },
      });
    });
    await a.click('nav a[href="#setup"]');
    assert.equal(await a.getAttribute("#openCloud", "aria-pressed"), "true");
    await a.click("#useDisplay");
    await a.click("#start");
    await a.waitForSelector("#cloudLink");
    const url = await a.inputValue("#cloudLink");
    assert.ok(url.startsWith(origin + "/#chat1."));
    await a.click("#shareCloud");
    assert.ok(await a.evaluate(() => window.shared && window.copies === 0));
    await a.click("#showCloudQR summary");
    await a.waitForSelector("#cloudQR[src]");
    await fullWidth(a);
    await a.close();
    const guest = await owner("みどり", 375),
      b = guest.p;
    await fromInvite(b, url);
    const compare = await b.textContent("#comparison");
    assert.ok(compare.length > 0);
    assert.ok(await b.isHidden("#chatDecisions"));
    assert.ok(await b.isHidden("#chatComposer"));
    await fullWidth(b);
    await b.close();
    const p = await inbox(host.context);
    await host.restorePasskey(p);
    await p.click("#cloudIndex button.cloudRow");
    await p.waitForSelector("#comparison:not(:empty)");
    assert.ok(compare === (await p.textContent("#comparison")));
    assert.ok(await p.isDisabled("#bothWays"));
    await p.check("#compared");
    await p.click("#bothWays");
    await p.click("#signStepUp");
    await messageVia(p, "一緒に確認しましょう");
    await fullWidth(p);
    await p.close();
    const q = await inbox(guest.context);
    await q.waitForSelector("#cloudIndex .attention");
    await q.click("#cloudIndex button.cloudRow");
    await q.waitForSelector("#chatLog .message p");
    await messageVia(q, "確認できました");
    assert.deepEqual(await q.locator("#chatLog .message p").allTextContents(), [
      "一緒に確認しましょう",
      "確認できました",
    ]);
    const who = await q.evaluate(async () => {
      async function request(op, data = {}) {
        const r = await fetch("/api/" + op, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(data),
        });
        if (!r.ok) throw Error("backing data");
        return r.json();
      }
      const { login } = await request("me");
      const { threads } = await request("dialog", { op: "list", login });
      return { login, id: threads[0].id };
    });
    await q.close();
    // A broken packet must not become a forged attribution or obscure the
    // following authenticated message. Reopen to get unmodified data again.
    const damaged = await inbox(guest.context);
    await damaged.route("**/api/dialog", async (route) => {
      if (route.request().postDataJSON().op !== "read") return route.continue();
      const response = await route.fetch();
      const json = await response.json();
      if (json.messages.length) json.messages[0].box = chatToken();
      await route.fulfill({ response, json });
    });
    await damaged.click("#cloudIndex button.cloudRow");
    await damaged.waitForSelector("#chatLog .unverified");
    assert.deepEqual(
      await damaged.locator("#chatLog .message p").allTextContents(),
      ["確認できました"],
    );
    assert.equal(await damaged.locator("#chatLog .via").count(), 1);
    await damaged.close();
    const unrelated = await owner("さくら");
    assert.ok(
      await unrelated.p.evaluate(async ({ id, login }) => {
        const request = (op, body) =>
          fetch("/api/" + op, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body),
          });
        const me = await (await request("me", {})).json();
        for (const key of [me.login, login, undefined]) {
          for (const op of ["read", "allow", "send", "end", "forget", "mark"]) {
            const r = await request("dialog", { id, login: key, op });
            if (r.ok) return false;
          }
        }
        return true;
      }, who),
    );
    await unrelated.context.close();
    const other = await browser.newContext();
    await other.addCookies(await guest.context.cookies());
    const missing = await inbox(other);
    await missing.click("#cloudIndex button.cloudRow");
    await missing
      .locator("#chatStatus")
      .filter({ hasText: "同期済みの鍵が見つかりません" })
      .waitFor();
    assert.ok(await missing.isHidden("#chatLog"));
    assert.ok(await missing.isHidden("#chatComposer"));
    await other.close();
    const restored = await inbox(host.context, "#cloudHistory");
    await restored.click("#cloudHistory button.cloudRow");
    await restored.waitForSelector("#chatLog .message p");
    assert.deepEqual(
      await restored.locator("#chatLog .message p").allTextContents(),
      ["一緒に確認しましょう", "確認できました"],
    );
    restored.on("dialog", (d) => d.accept());
    await restored.click("#chatMenuToggle");
    await restored.click("#chatEnd");
    await restored.waitForSelector("#chatComposer textarea", {
      state: "hidden",
    });
    await restored.click("#chatMenuToggle");
    await restored.waitForSelector("#chatForget");
    assert.ok(await restored.isHidden("#chatComposer textarea"));
    await restored.click("#chatForget");
    await restored.waitForSelector("#watch");
    await restored.waitForSelector("#cloudIndex button.cloudRow", {
      state: "hidden",
    });
    const remaining = await inbox(guest.context, "#cloudHistory");
    await remaining.click("#cloudHistory button.cloudRow");
    await remaining.click("#chatMenuToggle");
    await remaining.waitForSelector("#chatForget");
    assert.deepEqual(
      await remaining.locator("#chatLog .message p").allTextContents(),
      ["一緒に確認しましょう", "確認できました"],
    );
    assert.ok(await remaining.isHidden("#chatComposer textarea"));
  },
);

import { DatabaseSync } from "node:sqlite";
import { dialogStore } from "./contacts.mjs";
function database(t) {
  const dir = mkdtempSync(tmpdir() + "/waa-history-");
  let now = Date.now(),
    db,
    store;
  const day = 86400000;
  const sql = (q) => db.prepare(q);
  const check = (ok) => {
    if (!ok) throw Error("invalid");
  };
  function open(maxPages = 131072) {
    db?.close();
    db = new DatabaseSync(dir + "/test.db");
    db.exec(
      `pragma journal_mode=WAL; pragma foreign_keys=ON; pragma max_page_count=` +
        maxPages +
        `;
    create table if not exists users(id text primary key);
    insert or ignore into users values ('host'),('guest'),('other'),('fourth')`,
    );
    store = dialogStore({
      db,
      sql,
      token: chatToken,
      now: () => now,
      check,
      key: (x) => x,
      name: (x) => x,
      limit: () => {},
      minute: 60000,
    });
  }
  t.after(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  open();
  const run = (s, op, data = {}) =>
    store.handle(
      typeof s === "string" ? { owner: s } : s,
      { op, ...data },
      "local",
    );
  const add = (pub) => ({ name: "test", pub, retain: true });
  function invite(pub = chatToken(), max = 1) {
    const ticket = chatToken();
    const { room } = run("host", "create", { ticket, max, ...add(pub) });
    return { ticket, room, pinned: pub };
  }
  function join(link, owner = "guest", pub = chatToken()) {
    return run(owner, "join", { ...link, ...add(pub) });
  }
  return {
    run,
    sql,
    open,
    invite,
    join,
    advance: (days) => {
      now += day * days;
      store.expire();
    },
    has: (owner) => store.has(owner),
  };
}

test("server restart and a year of expiry leave approved text intact while invitations and unapproved requests expire", async (t) => {
  const { sql, run, advance, open, invite, join, has } = database(t);
  const a = await identity(),
    b = await identity(),
    other = await identity();
  const first = invite(a.pub, 4),
    row = join(first, "guest", b.pub),
    id = row.id;
  const link = await dialogChannel(b, row);
  const also = join(first, "other", other.pub);
  const read = (s) => run(s, "read", { id });
  const count = () => sql("select count(*) as n from chat_messages").get().n;
  const list = (s) => run(s, "list").threads;
  assert.ok(has("host") && has("guest") && has("other") && !has("fourth"));
  assert.throws(() => run("guest", "allow", { id, peer: b.pub, write: true }));
  assert.throws(() =>
    run("host", "allow", { id, peer: other.pub, write: true }),
  );
  assert.throws(() => join(first, "guest"));
  assert.throws(() => join({ ...first, pinned: b.pub }, "fourth"));
  assert.equal(run("host", "list").invites[0].slots, 2);
  const packet = { id, ...(await link.seal("先頭の発言")) };
  assert.throws(() => run("guest", "send", packet));
  run("host", "allow", { id, peer: b.pub, write: true });
  run("host", "allow", { id, peer: b.pub, write: true });
  assert.throws(() => run("host", "allow", { id, peer: b.pub, write: false }));
  const receipt = run("guest", "send", packet);
  assert.deepEqual(run("guest", "send", packet), receipt);
  assert.equal(count(), 1);
  const replacement = await link.seal("書き換えない");
  for (const change of [
    { box: replacement.box },
    { via: "cli" },
    { kind: "video" },
    { kind: "image" },
    { kind: "signal" },
    { media: true },
    { file: "photo.jpg" },
  ])
    assert.throws(() => run("guest", "send", { ...packet, ...change }));
  assert.throws(() => run("host", "send", packet));
  const otherCLI = {
    parent: {},
    role: "create",
    cloud: true,
    chatRoom: chatToken(),
    owner: "host",
  };
  assert.throws(() => run(otherCLI, "read", { id, after: 0 }));
  assert.throws(() => read("other"));
  assert.throws(() => run("guest", "mark", { id, seq: receipt.seq + 1 }));
  assert.equal(list("host").find((t) => t.id === id).unread, true);
  assert.equal(list("guest")[0].unread, false);
  for (let n = 1; n <= 105; n++) {
    const message = await link.seal("テキスト " + n);
    run("guest", "send", { id, ...message });
  }
  advance(1);
  assert.throws(() =>
    run("host", "allow", { id: also.id, peer: other.pub, write: true }),
  );
  assert.throws(() => join(first, "fourth"));
  assert.ok(!has("other"));
  assert.equal(run("host", "list").invites.length, 0);
  assert.equal(list("host").length, 1);
  open();
  advance(365);
  const tx = await dialogChannel(a, read("host"));
  const last = read("host");
  assert.equal(last.messages.length, 50);
  assert.ok(last.more);
  assert.equal(await tx.open(last.messages.at(-1)), "テキスト 105");
  const middle = run("host", "read", { id, before: last.messages[0].seq });
  const initial = run("host", "read", { id, before: middle.messages[0].seq });
  assert.ok(middle.more && !initial.more);
  assert.equal(initial.messages.length, 6);
  const rows = [...initial.messages, ...middle.messages, ...last.messages];
  assert.equal(new Set(rows.map((m) => m.seq)).size, 106);
  assert.equal(await tx.open(rows[0]), "先頭の発言");
  assert.ok(
    !/テキスト|先頭の発言/.test(
      JSON.stringify(sql("select * from chat_messages").all()),
    ),
  );
  assert.equal(
    sql(
      "select count(*) n from sqlite_master where type='table' and name like 'chat_%'",
    ).get().n,
    3,
  );
  run("host", "mark", { id, seq: rows.at(-1).seq });
  run("host", "mark", { id, seq: receipt.seq });
  assert.equal(list("host")[0].unread, false);
  assert.deepEqual(run("guest", "send", packet), receipt);
  run("host", "send", { id, ...(await tx.seal("翌年の返信")) });
  const next = run("guest", "read", { id, after: rows.at(-1).seq });
  assert.equal(await link.open(next.messages[0]), "翌年の返信");
  assert.ok(list("guest")[0].unread);
  assert.throws(() => run("host", "forget", { id }));
  run("guest", "end", { id });
  assert.throws(() => run("host", "send", { id, ...replacement }));
  run("host", "forget", { id });
  assert.throws(() => read("host"));
  assert.ok(!has("host") && has("guest"));
  assert.ok(read("guest").closed);
  run("guest", "forget", { id });
  assert.equal(count(), 0);
  advance(1);
  assert.equal(sql("select count(*) n from chat_invites").get().n, 0);
});
test("no silent eviction or partial writes under storage pressure; read-only grants, link renewal, revocation and account removal", (t) => {
  const { sql, run, open, invite, join, has } = database(t);
  const first = invite(chatToken(), 4);
  const ticket = chatToken();
  run("host", "renew", { room: first.room, ticket });
  assert.throws(() => join(first));
  const row = join({ ...first, ticket }),
    id = row.id;
  run("host", "revoke", { room: first.room });
  assert.throws(() => join({ ...first, ticket }, "other"));
  run("host", "allow", { id, peer: row.pub, write: false });
  const fake = () => ({
    via: "watch",
    kind: "text",
    box: chatToken(),
    mid: chatToken(),
    id,
  });
  const m = fake();
  assert.throws(() => run("guest", "send", m));
  const saved = run("host", "send", m);
  const pages = sql("pragma page_count").get().page_count;
  open(pages + 8);
  assert.throws(() => run("host", "send", fake()), { code: "DIALOG_FULL" });
  assert.deepEqual(run("host", "send", m), saved);
  assert.equal(run("guest", "read", { id }).messages.length, 1);
  open();
  sql(
    "create trigger simulated before update of changed on chat_threads begin select raise(abort,'failure');end",
  ).run();
  assert.throws(() => run("host", "send", fake()));
  assert.equal(run("guest", "read", { id }).messages.length, 1);
  sql("delete from users where id='host'").run();
  assert.ok(!has("guest"));
  assert.equal(sql("select count(*) n from chat_messages").get().n, 0);
});

test(
  "only live direct negotiation carries encrypted signaling, without adding media to either history",
  { timeout: 60000 },
  async (t) => {
    const { owner } = await usingServer(t);
    const { p: a } = await owner("あおい");
    const { p: b } = await owner("みどり");
    const calls = [];
    for (const p of [a, b]) {
      p.setDefaultTimeout(14500);
      p.on("request", (r) => {
        if (r.url() === origin + "/api/dialog") {
          const data = r.postDataJSON();
          calls.push({
            op: data.op,
            action: data.action,
            kind: data.kind,
            hasFile:
              /specific-sample|image\/png|iVBORw0K|a=candidate|filename|thumbnail|mimeType|^data:/i.test(
                r.postData(),
              ),
          });
        }
      });
      await p.evaluate(() => {
        window.showSaveFilePicker = async (opts) => {
          const root = await navigator.storage.getDirectory();
          window.saved = await root.getFileHandle(opts.suggestedName, {
            create: true,
          });
          return window.saved;
        };
        window.RTCPeerConnection = class extends RTCPeerConnection {
          constructor(config) {
            super({ iceServers: [] });
            if (config.iceServers.length) throw Error("test is local only");
          }
        };
      });
    }
    await a.click('nav a[href="#setup"]');
    await a.click("#useDisplay");
    await a.click("#start");
    await a.waitForSelector("#cloudLink");
    const url = await a.inputValue("#cloudLink");
    await fromInvite(b, url);
    assert.ok(await b.isHidden("#directStart"));
    await a.bringToFront();
    await a.waitForSelector("#comparison:not(:empty)");
    assert.ok(
      (await a.textContent("#comparison")) ===
        (await b.textContent("#comparison")),
    );
    await a.check("#compared");
    await a.click("#bothWays");
    await a.click("#signStepUp");
    await messageVia(a, "この一言だけ残します");
    await a.click("#chatMenuToggle");
    await a.click("#directStart");
    assert.ok(await a.isHidden("#directPanel input[type=file]"));
    await b.click("#chatMenuToggle");
    await b.click("#directStart");
    for (const p of [a, b])
      await p.waitForSelector("#directPanel input[type=file]");
    const png = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
      "base64",
    );
    assert.ok(await a.isDisabled("#directPanel input[type=file]"));
    await a.locator("#directPanel input[type=checkbox]").first().check();
    await a.locator("#directPanel input[type=file]").setInputFiles({
      name: "specific-sample.png",
      mimeType: "image/png",
      buffer: png,
    });
    await a.getByText("転送を申請", { exact: true }).click();
    await b.getByText(/受信申請/).waitFor();
    assert.ok(await b.getByText("保存先を選んで受信").isDisabled());
    await b.locator("#directPanel input[type=checkbox]").first().check();
    await b.getByText("保存先を選んで受信").click();
    await b.getByText(/保存完了/).waitFor();
    await a.getByText(/送信完了/).waitFor();
    assert.ok(
      png.equals(
        Buffer.from(
          await b.evaluate(async () =>
            Array.from(
              new Uint8Array(
                await (await window.saved.getFile()).arrayBuffer(),
              ),
            ),
          ),
        ),
      ),
    );
    assert.ok(!calls.some((c) => c.hasFile));
    assert.equal(calls.filter((c) => c.op === "send").length, 1);
    assert.ok(
      calls.filter(
        (c) =>
          c.op === "direct" && c.action === "signal" && c.kind === "signal",
      ).length >= 4,
    );
    await a.click("#chatMenuToggle");
    await a.click("#directStart");
    await b.waitForSelector("#directPanel details", { state: "detached" });
    for (const p of [a, b]) {
      await p.reload();
      await p.click("#cloudIndex button.cloudRow");
      await p.waitForSelector("#chatLog .message p");
      assert.deepEqual(
        await p.locator("#chatLog .message p").allTextContents(),
        ["この一言だけ残します"],
      );
      assert.equal(await p.locator("#directPanel details").count(), 0);
      assert.ok(
        await p.evaluate(async () => {
          const api = async (op, data) =>
            (
              await fetch("/api/" + op, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify(data),
              })
            ).json();
          const { login } = await api("me", {});
          const { threads } = await api("dialog", { op: "list", login });
          const r = await api("dialog", {
            op: "read",
            login,
            id: threads[0].id,
          });
          return (
            r.messages.length === 1 &&
            r.messages[0].kind === "text" &&
            !/specific-sample|file|image|この一言だけ/.test(JSON.stringify(r))
          );
        }),
      );
    }
  },
);

test(
  "device grants are single-use and isolated; invalid joins leave no live grant, revocation and expiry stop CLI use",
  { timeout: 30000 },
  async (t) => {
    const { owner, advance } = await usingServer(t);
    const { p } = await owner("端末の範囲");
    const browser = async (action, body = {}) => {
      const r = await p.request.post(origin + "/api/" + action, {
        headers: { Origin: origin },
        data: body,
      });
      assert.ok(r.ok());
      return r.json();
    };
    const { login } = await browser("me");
    const connections = async () =>
      (await browser("permissions", { login })).connections;
    const claim = async (role, op = role) => {
      const wrapper = await deviceWrapper(chatToken());
      const { code, handle } = await browser("device", {
        role,
        cloud: wrapper.tag,
        login,
        watch: false,
      });
      const cli = async (input, action = "dialog") =>
        fetch(origin + "/api/" + action, {
          method: "POST",
          headers: { Origin: origin, "content-type": "application/json" },
          body: JSON.stringify({ ...input, device: code }),
        });
      const { pub, backup } = await cliIdentity(wrapper);
      const args = {
        name: "利用端末",
        op,
        pub,
        backup,
        retain: true,
        ticket: chatToken(),
        max: 1,
      };
      assert.ok(!(await cli({ op: "list" })).ok);
      assert.ok(!(await cli({ ...args, login })).ok);
      assert.ok(!(await cli(args, "create")).ok);
      return { cli, args, handle };
    };
    const invalid = await claim("join");
    assert.ok(!(await invalid.cli(invalid.args)).ok);
    assert.ok(!(await connections()).some((d) => d.ref === invalid.handle));
    const first = await claim("create"),
      next = await claim("create");
    for (const { cli, args } of [first, next]) {
      const started = await cli(args);
      assert.ok(started.ok);
      assert.ok(!(await cli(args)).ok);
      assert.ok((await cli({ op: "requests" })).ok);
      for (const op of ["list", "join", "end", "forget", "direct", "mark"])
        assert.ok(!(await cli({ op })).ok);
    }
    const { invites } = await browser("dialog", { op: "list", login });
    assert.equal(invites.length, 2);
    assert.ok(
      !(
        await first.cli({
          op: "revoke",
          room: invites.find((i) => i.pub === next.args.pub).room,
        })
      ).ok,
    );
    await browser("terminate", { ref: first.handle, login });
    assert.ok(!(await first.cli({ op: "requests" })).ok);
    assert.ok((await next.cli({ op: "requests" })).ok);
    await advance(121 * 60000);
    assert.ok(!(await next.cli({ op: "requests" })).ok);
    assert.equal(
      (await browser("dialog", { op: "list", login })).invites.length,
      2,
    );
    const last = await claim("create");
    assert.ok((await last.cli(last.args)).ok);
    await browser("logout", { login });
    assert.ok(!(await last.cli({ op: "requests" })).ok);
  },
);

test(
  "a temporary feed does not obscure cloud approvals or apply its grants to them",
  { timeout: 35000 },
  async (t) => {
    const { owner } = await usingServer(t);
    const host = await owner("発行者", 320),
      visitor = await owner("参加者", 375);
    const a = host.p,
      b = visitor.p;
    await a.bringToFront();
    await a.goto(origin + "/#chat");
    await a.waitForSelector("#watch");
    await a.click('nav a[href="#setup"]');
    await a.click("#useDisplay");
    await a.click("#start");
    await a.waitForSelector("#cloudLink");
    const invitation = await a.inputValue("#cloudLink");
    await b.bringToFront();
    await fromInvite(b, invitation);
    const code = await b.textContent("#comparison");
    await a.bringToFront();
    await a.reload();
    await a.waitForSelector("#cloudIndex button.cloudRow");
    await a.click('nav a[href="#setup"]');
    await a.click("#openLive");
    await a.fill("#nickname", "一時利用");
    await a.click("#start");
    await a.waitForSelector("#session");
    const another = await a.inputValue("#link");
    const other = await owner("確認用");
    const c = other.p;
    await c.goto(another).catch(() => {
      throw Error("temporary invite");
    });
    await c.waitForSelector("#preview:not(:empty)");
    await c.fill("#nickname", "確認用");
    await c.click("#start");
    await a.bringToFront();
    await a.getByRole("button", { name: "承認する", exact: true }).click();
    await a.click('nav a[href="#watch"]');
    await a.waitForSelector("#threads button");
    await a.waitForSelector("aside #cloudIndex .attention");
    await fullWidth(a);
    await a.click("aside #cloudIndex button.cloudRow");
    await a.waitForSelector("#comparison:not(:empty)");
    assert.ok((await a.textContent("#comparison")) === code);
    assert.ok(await a.isDisabled("#oneWay"));
    await a.check("#compared");
    await a.click("#oneWay");
    await a.click("#signStepUp");
    await messageVia(a, "お知らせ");
    await b.bringToFront();
    await b.waitForSelector("#chatLog .message");
    assert.ok(await b.isHidden("#chatComposer textarea"));
    assert.ok(await b.isHidden("#directStart"));
    await b.click(".chatBackCompact");
    const badge = b.locator("#cloudIndex button.cloudRow .chatBadge");
    await b.waitForSelector("#cloudIndex .chatBadge:not(.attention)");
    await a.bringToFront();
    await messageVia(a, "追加のお知らせ");
    await b.bringToFront();
    await b.waitForSelector("#cloudIndex .chatBadge.attention");
    assert.equal(await badge.innerText(), "未読 · 受信のみ");
    await fullWidth(b);
    await b.click("#cloudIndex button.cloudRow");
    await b.waitForSelector("#chatLog .message:has-text('追加のお知らせ')");
    await b.click(".chatBackCompact");
    await b.waitForSelector("#cloudIndex .chatBadge:not(.attention)");
    assert.equal(await badge.innerText(), "受信のみ");
    await a.bringToFront();
    await a.click("#activeLink");
    await a.waitForSelector("#session textarea");
    await fullWidth(a);
  },
);

test("rate limiting honors Retry-After and only replays reads once", async () => {
  let now = Date.UTC(2026, 11, 18);
  const sleeps = [],
    notices = [];
  const gate = requestGate(
    (ms) => notices.push(ms),
    () => now,
    async (ms) => {
      sleeps.push(ms);
      now += ms;
    },
  );
  function limit(seconds) {
    return new Response("busy", {
      status: 429,
      headers: seconds === undefined ? {} : { "Retry-After": seconds },
    });
  }
  let writes = 0;
  await assert.rejects(
    gate(() => {
      writes++;
      return limit("2");
    }),
    { name: "RateLimitError" },
  );
  assert.equal(writes, 1);
  assert.deepEqual(sleeps, []);
  let reads = 0;
  const ok = await gate(
    () =>
      ++reads === 1
        ? limit(new Date(now + 4000).toUTCString())
        : new Response("ok"),
    true,
  );
  assert.equal(await ok.text(), "ok");
  assert.deepEqual(sleeps, [2000, 4000]);
  assert.equal(reads, 2);
  await assert.rejects(
    gate(() => {
      reads++;
      return limit();
    }, true),
    { name: "RateLimitError" },
  );
  assert.equal(reads, 4);
  assert.deepEqual(sleeps, [2000, 4000, 11000]);
  assert.deepEqual(notices, [2000, 4000, 11000, 11000]);
  now += 11000;
  await assert.rejects(
    gate(() => {
      reads++;
      return limit("120");
    }, true),
    { name: "RateLimitError" },
  );
  await assert.rejects(
    gate(() => {
      reads++;
      return new Response();
    }, true),
    { name: "RateLimitError" },
  );
  assert.equal(reads, 5);
  assert.equal(writes, 1);
});

test(
  "a throttled account read recovers in place and creating an invitation still requires a tap",
  { timeout: 30000 },
  async (t) => {
    const { owner } = await usingServer(t);
    const { p } = await owner("空", 320);
    const limited = {
      status: 429,
      headers: { "retry-after": "1" },
      body: "busy",
    };
    let me = 0,
      loading = 0,
      blocked = 0,
      created = 0,
      passkeys = 0;
    p.on("request", (req) => {
      const path = new URL(req.url()).pathname;
      if (["/api/bots", "/api/contacts", "/qr.js"].includes(path)) loading++;
      if (["/api/begin", "/api/finish"].includes(path)) passkeys++;
    });
    await p.route("**/api/me", (r) =>
      ++me === 1 ? r.fulfill(limited) : r.continue(),
    );
    await p.reload();
    await p.waitForSelector("#traffic");
    await fullWidth(p);
    await p.waitForSelector("#watch");
    assert.equal(me, 2);
    assert.equal(loading, 0);
    assert.equal(passkeys, 0);
    assert.ok(await p.isHidden("#accessFailure"));
    await p.route("**/api/dialog", (r) => {
      if (r.request().postDataJSON().op !== "create") return r.continue();
      if (!blocked++) {
        return r.fulfill(limited);
      }
      created++;
      return r.continue();
    });
    await p.click('nav a[href="#setup"]');
    await p.click("#useDisplay");
    await p.click("#start");
    await p.waitForSelector("#traffic");
    await p.waitForSelector("#traffic", { state: "hidden" });
    await delay(120);
    assert.equal(created, 0);
    assert.ok(await p.isHidden("#cloudLink"));
    assert.ok(await p.isEnabled("#start"));
    assert.equal(await p.inputValue("#nickname"), "空");
    assert.equal(loading, 0);
    await p.click("#start");
    await p.waitForSelector("#cloudLink");
    assert.equal(created, 1);
    assert.equal(loading, 0);
    await p.click("#showCloudQR summary");
    await p.waitForSelector("#cloudQR[src]");
    assert.equal(loading, 1);
    await p.click('nav a[href="#account"]');
    await p.waitForSelector("#contacts:not(:empty)", { state: "attached" });
    assert.equal(loading, 3);
    assert.equal(passkeys, 0);
  },
);

test(
  "a blocked grant or send is not replayed, a blocked cloud read recovers and only incoming messages are marked",
  { timeout: 45000 },
  async (t) => {
    const { owner } = await usingServer(t);
    const host = await owner("夏"),
      guest = await owner("秋");
    await host.p.bringToFront();
    await host.p.click('nav a[href="#setup"]');
    await host.p.click("#useDisplay");
    await host.p.click("#start");
    await host.p.waitForSelector("#cloudLink");
    const url = await host.p.inputValue("#cloudLink");
    await host.p.close();
    await fromInvite(guest.p, url);
    await guest.p.close();
    const p = await inbox(host.context);
    await host.restorePasskey(p);
    const calls = { allow: 0, send: 0, mark: 0 };
    await p.route("**/api/dialog", (route) => {
      const op = route.request().postDataJSON().op;
      if (Object.hasOwn(calls, op) && ++calls[op] === 1 && op !== "mark")
        return route.fulfill({ status: 429, headers: { "Retry-After": "1" } });
      return route.continue();
    });
    const cooled = async () => {
      await p.waitForSelector("#traffic");
      await p.waitForSelector("#traffic", { state: "hidden" });
      await delay(150);
    };
    await p.click("#cloudIndex button.cloudRow");
    await p.waitForSelector("#comparison:not(:empty)");
    await p.check("#compared");
    await p.click("#bothWays");
    await cooled();
    assert.equal(calls.allow, 1);
    assert.ok(await p.isHidden("#chatComposer textarea"));
    await p.check("#compared");
    await p.click("#bothWays");
    await p.click("#signStepUp");
    const text = "確認して送信";
    await p.fill("#chatComposer textarea", text);
    await p.click("#chatSend");
    await cooled();
    assert.equal(await p.inputValue("#chatComposer textarea"), text);
    assert.equal(calls.send, 1);
    await p.click("#chatSend");
    await p.waitForSelector("#chatLog .message p");
    assert.equal(await p.locator("#chatLog .message p").count(), 1);
    // One throttled request, one approval request, one proof-bound resume.
    assert.deepEqual(calls, { allow: 3, send: 2, mark: 0 });
    await p.close();
    const q = await inbox(guest.context);
    let reads = 0,
      marks = 0;
    await q.route("**/api/dialog", (route) => {
      const op = route.request().postDataJSON().op;
      if (op === "read" && ++reads === 1)
        return route.fulfill({ status: 429, headers: { "Retry-After": "1" } });
      if (op === "mark") marks++;
      return route.continue();
    });
    const marked = q.waitForResponse(
      (r) =>
        r.url().endsWith("/api/dialog") &&
        r.request().postDataJSON().op === "mark" &&
        r.ok(),
    );
    await q.click("#cloudIndex button.cloudRow");
    await q.waitForSelector("#traffic");
    await q.waitForSelector("#chatLog .message p");
    await marked;
    assert.ok(reads >= 2);
    assert.equal(marks, 1);
    assert.deepEqual(await q.locator("#chatLog .message p").allTextContents(), [
      text,
    ]);
    await q.reload();
    await q.click("#cloudIndex button.cloudRow");
    await q.waitForSelector("#chatLog .message p");
    await delay(200);
    assert.equal(marks, 1);
  },
);

// Test the shipped CLI without a terminal, a real agent or network credentials.
test("cloud MCP reads serialize with delivery and recheck permission even with queued text", async (t) => {
  const root = mkdtempSync(tmpdir() + "/waa-read-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const src = clientSource("https://invalid.example");
  const at = src.lastIndexOf("\nmain().then(");
  assert.ok(at > 0);
  const file = root + "/conversation.mjs";
  writeFileSync(file, src.slice(0, at) + "\nexport {conversation};");
  const { conversation } = await import(pathToFileURL(file));
  let revoked = false,
    seq = 0,
    inflight = 0,
    maximum = 0;
  const relay = async (op, body) => {
    if (op === "leave") return {};
    assert.equal(op, "poll");
    assert.ok(body.wait);
    maximum = Math.max(maximum, ++inflight);
    await delay(10);
    inflight--;
    if (revoked) throw Error("revoked");
    return { accepted: true, write: true, messages: [{ n: ++seq }] };
  };
  const link = { code: "fixture", open: async (m) => String(m.n) };
  const begin = () =>
    conversation(
      { id: "fixture" },
      link,
      "member",
      Date.now() + 12000,
      true,
      false,
      relay,
    );
  const a = begin(),
    b = begin();
  const wait = [a.poll(), b.poll()];
  try {
    for (let i = 0; i < 50 && (!a.connected() || !b.connected()); i++)
      await delay(10);
    assert.ok(a.connected() && b.connected());
    assert.equal(seq, 2);
    maximum = 0;
    const [one, two] = await Promise.all([a.readForTool(), a.readForTool()]);
    assert.equal(maximum, 1);
    assert.equal(seq, 4);
    assert.deepEqual(one.messages.map((m) => m.text).slice(-1), ["3"]);
    assert.equal(one.messages.length, 2);
    assert.deepEqual(
      two.messages.map((m) => m.text),
      ["4"],
    );
    revoked = true;
    await assert.rejects(b.readForTool(), /revoked/);
    await assert.rejects(b.readForTool(), /revoked/);
    assert.equal(seq, 4);
  } finally {
    await Promise.all([a.leave(), b.leave()]);
    await Promise.all(wait);
  }
});
import { rooms } from "./rooms.mjs";

test("closed and declined conversations release both CLI grants even if detach was lost", async (t) => {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  db.exec(`create table users(id text primary key, name text);
    insert into users values ('host','Host'),('guest','Guest'),('other','Other')`);
  const check = (ok) => {
    if (!ok) throw Error("invalid");
  };
  const dispatch = rooms({
    origin,
    db,
    sql: (q) => db.prepare(q),
    live: (s) => s.end > Date.now(),
    writable() {},
    limit() {},
    name: (x) => x,
    token: chatToken,
    hash: (x) => x,
    check,
    minute: 60000,
    now: Date.now,
  });
  const session = (owner) => ({
    id: chatToken(),
    owner,
    end: Date.now() + 8 * 3600000,
  });
  const host = session("host"),
    guest = session("guest"),
    other = session("other");
  function watch(s, op, body = {}) {
    return dispatch("dialog", { login: s.id, op, ...body }, s, "local");
  }
  async function attach(s, role, body) {
    const wrapper = await deviceWrapper(chatToken());
    const { code, handle } = await dispatch(
      "device",
      { login: s.id, role, cloud: wrapper.tag },
      s,
      "local",
    );
    const { pub, backup } = await cliIdentity(wrapper);
    const call = (op, data = {}) =>
      dispatch("dialog", { op, device: code, ...data }, null, "local");
    const created = await call(role, {
      name: "CLI",
      pub,
      backup,
      retain: true,
      ...body,
    });
    return {
      call,
      pub,
      ...created,
      connected: () => dispatch.connections(s).some((d) => d.ref === handle),
    };
  }
  const invite = async () => {
    const ticket = chatToken();
    const a = await attach(host, "create", { max: 1, ticket });
    return { ...a, join: { ticket, room: a.room, pinned: a.pub } };
  };
  // A waiting CLI host still needs protection, including during code comparison.
  const waiting = await invite();
  assert.equal(dispatch.count(), 1);
  const a = await invite();
  const b = await attach(guest, "join", a.join);
  assert.equal(dispatch.count(), 3);
  await watch(host, "allow", { id: b.id, peer: b.pub, write: true });
  const packet = {
    id: b.id,
    kind: "text",
    via: "cli",
    mid: chatToken(),
    box: chatToken(),
  };
  await b.call("send", packet);
  assert.equal(dispatch.count(), 3);
  await watch(guest, "end", { id: b.id });
  assert.equal(dispatch.count(), 1);
  assert.ok(!a.connected() && !b.connected() && waiting.connected());
  for (const device of [a, b]) {
    await assert.rejects(device.call("read", { id: b.id, after: 0 }));
  }
  for (const s of [host, guest]) {
    const old = await watch(s, "read", { id: b.id });
    assert.ok(
      old.closed &&
        old.messages.length === 1 &&
        old.messages[0].box === packet.box,
    );
  }
  const c = await invite();
  const d = await attach(guest, "join", c.join);
  await watch(host, "decline", { id: d.id });
  assert.equal(dispatch.count(), 1);
  assert.ok(!c.connected() && !d.connected() && waiting.connected());
  await watch(host, "revoke", { room: waiting.room });
  assert.equal(dispatch.count(), 0);
  assert.ok(!waiting.connected());

  const ticket = chatToken(),
    { pub } = await identity();
  const { room } = await watch(host, "create", {
    max: 4,
    ticket,
    pub,
    name: "Owner",
    retain: true,
  });
  const visit = { room, ticket, pinned: pub };
  const first = await attach(guest, "join", visit);
  const second = await attach(other, "join", visit);
  await watch(host, "revoke", { room });
  assert.equal(dispatch.count(), 2);
  await watch(guest, "decline", { id: first.id });
  assert.equal(dispatch.count(), 1);
  assert.ok(!first.connected() && second.connected());
  await watch(host, "allow", { id: second.id, peer: second.pub, write: false });
  await second.call("read", { id: second.id, after: 0 });
  await watch(host, "end", { id: second.id });
  assert.equal(dispatch.count(), 0);
  assert.ok(!second.connected());
});

test(
  "durable Watch invitations survive a deployment wait; new live connections and cutover writes stay blocked",
  { timeout: 30000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-dialog-drain-");
    // This file is only for our disposable loopback server.
    const drain = dir + "/drain";
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const { owner } = await usingServer(t, drain);
    const a = await owner("招待者"),
      b = await owner("申請者");
    const post = (p, action, body) =>
      p.request.post(origin + "/api/" + action, {
        headers: { Origin: origin },
        data: body,
      });
    const { login } = await (await post(a.p, "me", {})).json();
    const wrapper = await deviceWrapper(chatToken());
    const { code } = await (
      await post(a.p, "device", { role: "create", login, cloud: wrapper.tag })
    ).json();
    const cli = await cliIdentity(wrapper);
    writeFileSync(drain, "");
    await a.p.bringToFront();
    await a.p.setViewportSize({ width: 320, height: 756 });
    await a.p.reload();
    await a.p.click('nav a[href="#devices"]');
    await otherMethods(a.p);
    await a.p.click("#phoneMore");
    await a.p.waitForSelector("#updateStatus");
    assert.ok(await a.p.isDisabled("#issue"));
    assert.match(await a.p.textContent("#roleHint"), /許可.*2時間/);
    assert.match(await a.p.textContent("#terminalHint"), /期限なし/);
    await fullWidth(a.p);
    await a.p.click('nav a[href="#setup"]');
    assert.match(await a.p.textContent("#updateStatus"), /クラウド会話/);
    await fullWidth(a.p);
    const rejected = await fetch(origin + "/api/dialog", {
      method: "POST",
      headers: { Origin: origin, "Content-Type": "application/json" },
      body: JSON.stringify({
        device: code,
        op: "create",
        name: "CLI",
        pub: cli.pub,
        backup: cli.backup,
        retain: true,
        max: 1,
        ticket: chatToken(),
      }),
    });
    assert.equal(rejected.status, 400);
    const one = async () => ({
      op: "create",
      login,
      name: "招待者",
      pub: (await identity()).pub,
      retain: true,
      max: 1,
      ticket: chatToken(),
    });
    const invitation = await one();
    const created = await post(a.p, "dialog", invitation);
    assert.equal(created.status(), 200);
    const { room } = await created.json();
    const participation = await post(b.p, "dialog", {
      op: "join",
      login: (await (await post(b.p, "me", {})).json()).login,
      name: "申請者",
      pub: (await identity()).pub,
      retain: true,
      room,
      pinned: invitation.pub,
      ticket: invitation.ticket,
    });
    assert.equal(participation.status(), 200);
    const { id } = await participation.json();
    const reject = { op: "decline", login, id };
    writeFileSync(drain + ".checking", "");
    await a.p.reload();
    await a.p.waitForSelector("#updateStatus");
    assert.match(await a.p.textContent("#updateStatus"), /切り替え/);
    assert.equal((await post(a.p, "dialog", await one())).status(), 400);
    assert.equal((await post(a.p, "dialog", reject)).status(), 400);
    rmSync(drain + ".checking");
    const { threads, invites } = await (
      await post(a.p, "dialog", { op: "list", login })
    ).json();
    assert.ok(
      threads.length === 1 && threads[0].id === id && invites.length === 0,
    );
    rmSync(drain);
    await a.p.reload();
    await a.p.waitForSelector("#watch");
    assert.ok(await a.p.isHidden("#updateStatus"));
    await a.p.click('nav a[href="#devices"]');
    await otherMethods(a.p);
    await a.p.click("#phoneMore");
    await a.p.waitForSelector("#issue:enabled");
    assert.equal((await post(a.p, "dialog", reject)).status(), 200);
  },
);

test(
  "live language changes leave invite URLs, verification, names, encrypted messages and drafts untouched",
  { timeout: 44000 },
  async (t) => {
    const { owner } = await usingServer(t);
    const host = await owner("承認済み", 320),
      a = host.p;
    const guest = await owner("設定", 375),
      b = guest.p;
    const errors = [];
    for (const p of [a, b]) p.on("pageerror", (e) => errors.push(e.name));
    await a.click("#languageToggle");
    await a.click('nav a[href="#setup"]');
    await a.click("#useDisplay");
    await a.click("#start");
    await a.waitForSelector("#cloudLink");
    const url = await a.inputValue("#cloudLink");
    assert.ok(url.startsWith(origin + "/#chat1."));
    await a.click("#showCloudQR summary");
    await a.waitForSelector("#cloudQR[src]");
    for (const language of ["ja", "en"]) {
      await a.click("#languageToggle");
      assert.ok((await a.inputValue("#cloudLink")) === url);
      assert.ok(await a.isVisible("#cloudQR"));
      assert.equal(
        await a.getAttribute("#cloudLink", "aria-label"),
        language === "ja" ? "招待リンク" : "Invite link",
      );
      await fullWidth(a);
    }
    await b.click("#languageToggle");
    await fromInvite(b, url);
    const code = await b.textContent("#comparison");
    assert.ok(code.length > 0);
    assert.equal(await b.innerText("#chatName"), "承認済み");
    await b.click("#languageToggle");
    assert.ok((await b.textContent("#comparison")) === code);
    assert.equal(await b.innerText("#chatName"), "承認済み");
    await a.close();
    const p = await inbox(host.context);
    await host.restorePasskey(p);
    p.on("pageerror", (e) => errors.push(e.name));
    const source = p.locator("#cloudIndex .cloudRow small").first();
    assert.match(await source.innerText(), /Started in Watch/);
    await p.click("#languageToggle");
    assert.match(await source.innerText(), /Watch で開始/);
    await p.click("#languageToggle");
    assert.match(await source.innerText(), /Started in Watch/);
    await p.click("#cloudIndex button.cloudRow");
    await p.waitForSelector("#comparison:not(:empty)");
    assert.ok((await p.textContent("#comparison")) === code);
    assert.equal(await p.innerText("#chatName"), "設定");
    assert.ok(await p.isDisabled("#bothWays"));
    await p.check("#compared");
    await p.click("#languageToggle");
    assert.ok(await p.isChecked("#compared"));
    await p.click("#languageToggle");
    assert.equal(await p.innerText("#bothWays"), "Allow two-way chat");
    assert.ok((await p.textContent("#comparison")) === code);
    await p.click("#bothWays");
    await p.click("#signStepUp");
    const original = "接続済み {0} <span data-en='test'> & 設定";
    await messageVia(p, original);
    const field = p.locator("#chatComposer textarea");
    const draft = "履歴 {1} <b>質問</b>";
    await field.fill(draft);
    await field.evaluate((el) => {
      el.setSelectionRange(2, 5);
      window.composer = el;
    });
    for (const lang of ["ja", "en"]) {
      await p.click("#languageToggle");
      assert.ok(
        await field.evaluate(
          (el) =>
            el === window.composer &&
            el.selectionStart === 2 &&
            el.selectionEnd === 5,
        ),
      );
      assert.equal(await field.inputValue(), draft);
      assert.equal(
        await field.getAttribute("placeholder"),
        lang === "ja"
          ? "自分としてメッセージを入力…"
          : "Message as yourself...",
      );
      assert.equal(
        await field.getAttribute("aria-label"),
        lang === "ja" ? "メッセージ" : "Message",
      );
      assert.equal(await p.innerText("#chatName"), "設定");
      assert.equal(
        await p.innerText("#chatSend"),
        lang === "ja" ? "送信" : "Send",
      );
      assert.equal(await p.innerText("#chatLog .message p"), original);
      assert.equal(await p.locator("#chatLog [data-en='test']").count(), 0);
      await fullWidth(p);
    }
    await p.click("#chatSend");
    await b.bringToFront();
    await b.locator("#chatLog .message p").filter({ hasText: draft }).waitFor();
    await b.click("#languageToggle");
    assert.deepEqual(await b.locator("#chatLog .message p").allTextContents(), [
      original,
      draft,
    ]);
    assert.equal(await b.innerText("#chatName"), "承認済み");
    assert.deepEqual(errors, []);
  },
);

test("a full cloud MCP inbox leaves further records available for the next authorized read", async (t) => {
  const root = mkdtempSync(tmpdir() + "/waa-backlog-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const src = clientSource("https://invalid.example");
  const at = src.lastIndexOf("\nmain().then(");
  assert.ok(at > 0);
  const file = root + "/conversation.mjs";
  writeFileSync(file, src.slice(0, at) + "\nexport {conversation,cloudRelay};");
  const { conversation, cloudRelay } = await import(pathToFileURL(file));
  const id = "fixture",
    peer = "peer",
    pub = "pub";
  const cursors = [];
  const call = async (op, body) => {
    if (op === "detach") return {};
    assert.equal(op, "read");
    assert.deepEqual(Object.keys(body).sort(), ["after", "id"]);
    cursors.push(body.after);
    const messages = Array.from({ length: 50 - body.after }, (_, i) => ({
      seq: body.after + i + 1,
      kind: "text",
      outgoing: 1,
    }));
    return { id, peer, pub, host: false, mode: 1, messages };
  };
  const session = conversation(
    { id },
    { open: async (m) => String(m.seq) },
    "member",
    Date.now() + 15000,
    true,
    false,
    cloudRelay(call, id, peer, pub, false),
  );
  const background = session.poll();
  try {
    for (let i = 0; i < 100 && !session.connected(); i++) await delay(5);
    const first = await session.readForTool();
    const second = await session.readForTool();
    assert.equal(first.messages.length, 32);
    assert.equal(second.messages.length, 18);
    assert.deepEqual(
      [...first.messages, ...second.messages],
      Array.from({ length: 50 }, (_, i) => ({
        text: String(i + 1),
        gap: false,
      })),
    );
    assert.deepEqual(cursors, [0, Number.MAX_SAFE_INTEGER, 32]);
  } finally {
    await session.leave();
    await background;
  }
});
