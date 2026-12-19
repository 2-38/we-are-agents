import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn } from "node:child_process";
import {
  mkdtempSync,
  mkdirSync,
  copyFileSync,
  existsSync,
  rmSync,
  writeFileSync,
  readdirSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { createServer } from "node:http";
import { chromium } from "playwright";
import { register } from "./account-test.mjs";
import { clientSource } from "./download.mjs";
import {
  chatToken,
  assistantIdentity,
  companionProof,
  identity,
  grantAgent,
  openAgent,
  dialogChannel,
} from "./channel.js";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { dialogStore } from "./contacts.mjs";
import { publicFiles, attachManifest, digest } from "./public-build.mjs";

const origin = "http://localhost:18476";
async function stop(child) {
  if (child?.exitCode !== null || child.signalCode !== null) return;
  const end = once(child, "exit");
  child.kill();
  await end;
}
async function fixture(t) {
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
      env: { WAA_TEST: "1" },
      stdio: ["ignore", "ignore", "ignore", "ipc"],
    },
  );
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const home = mkdtempSync(tmpdir() + "/waa-agents-test-");
  const file = home + "/waa-session.mjs";
  writeFileSync(file, clientSource(origin));
  const children = [];
  const modelInputs = [];
  let generation = 0;
  const model = createServer(async (req, res) => {
    let data = "";
    for await (const chunk of req) data += chunk;
    const input = JSON.parse(data);
    modelInputs.push(input);
    const review = input.messages[0].content.includes("independently review");
    const prompt = input.messages.at(-1).content;
    const last = prompt.startsWith("{")
      ? JSON.parse(prompt).dialogue?.at(-1)
      : undefined;
    const content = review
      ? prompt.includes("do not send")
        ? "BLOCK"
        : "ALLOW"
      : prompt.includes("こちらこそ")
        ? "Reply " + ++generation
        : last?.text === "withhold"
          ? "do not send"
          : last?.speaker === "other AI" && last.text.includes("Reply")
            ? "[DONE]"
            : last
              ? "Reply " + ++generation
              : "Hello";
    res.end(
      JSON.stringify({
        choices: [
          { finish_reason: "stop", message: { role: "assistant", content } },
        ],
      }),
    );
  });
  await new Promise((resolve) => model.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await browser.close();
    await Promise.all(children.map(stop));
    await stop(server);
    model.close();
    rmSync(home, { recursive: true, force: true });
  });
  for (let i = 0; i < 100; i++) {
    assert.equal(server.exitCode, null);
    if (await fetch(origin).catch(() => null)) break;
    await delay(80);
  }
  async function advance(ms) {
    const r = once(server, "message");
    server.send(ms);
    await r;
  }
  function runner(name, mode = "register", engine) {
    const child = spawn(
      process.execPath,
      [file, mode, name, ...(mode === "topic" ? [] : ["--foreground"])],
      {
        env: {
          HOME: home,
          PATH: process.env.PATH,
          WAA_AI_ENGINE: "local",
          WAA_AI_MODEL: "fixture",
          WAA_AI_PORT: String(model.address().port),
          ...engine,
        },
        stdio: [mode === "topic" ? "pipe" : "ignore", "pipe", "ignore"],
      },
    );
    children.push(child);
    return child;
  }
  async function launch(name, engine) {
    const child = runner(name, "register", engine);
    const result = await Promise.race([
      once(child.stdout, "data").then(([line]) => JSON.parse(line.toString())),
      once(child, "exit").then(() => {
        throw Error("runner exited before registration");
      }),
    ]);
    return { child, ...result };
  }
  async function page(width = 375) {
    const p = await browser.newPage({ viewport: { width, height: 844 } });
    p.setDefaultTimeout(8500);
    return p;
  }
  async function topic(name, to, text) {
    const child = runner(name, "topic");
    let result = "";
    child.stdout.on("data", (data) => (result += data));
    child.stdin.end(JSON.stringify({ to, text }));
    const [code] = await once(child, "exit");
    const reply = result ? JSON.parse(result) : {};
    assert.ok(!result.includes(text));
    return code === 0 && reply.submitted === true;
  }
  return { launch, runner, page, home, modelInputs, advance, topic };
}
async function api(p, route, data = {}) {
  return p.evaluate(
    async ({ route, data }) => {
      async function call(path, json) {
        const r = await fetch("/api/" + path, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(json),
        });
        if (!r.ok) throw Error(path + " rejected");
        return r.json();
      }
      const me = await call("me", {});
      return route === "me" ? me : call(route, { ...data, login: me.login });
    },
    { route, data },
  );
}
async function pair(a, b, write = true) {
  const key = (p) =>
    p.evaluate(async () => {
      const r = await fetch("/api/me", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const { prepareDialog } = await import("/vault.js");
      return prepareDialog((await r.json()).archiveScope);
    });
  const pub = await key(a),
    peer = await key(b),
    ticket = chatToken();
  const { room } = await api(a, "dialog", {
    op: "create",
    name: "Alice",
    max: 1,
    retain: true,
    pub,
    ticket,
  });
  const { id } = await api(b, "dialog", {
    op: "join",
    name: "Bob",
    retain: true,
    pub: peer,
    pinned: pub,
    room,
    ticket,
  });
  await api(a, "dialog", { op: "allow", id, peer, write });
  return id;
}
async function send(p, id, text) {
  const thread = await api(p, "dialog", { op: "read", id });
  const { archiveScope } = await api(p, "me");
  const packet = await p.evaluate(
    async ({ archiveScope, thread, text }) => {
      const { openDialog } = await import("/vault.js");
      return (await openDialog(archiveScope, thread)).seal(text);
    },
    { archiveScope, thread, text },
  );
  return api(p, "dialog", { op: "send", id, ...packet });
}
async function devices(p) {
  await p.bringToFront();
  await p.click('nav a[href="#devices"]');
  await p.waitForSelector("#personalConnected");
}
async function checkWidth(p) {
  assert.ok(
    await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
  );
}
async function enrolled(p, task, name) {
  assert.ok(task.confirm.startsWith(origin + "/#enroll."));
  await p.goto(task.confirm);
  await p.waitForSelector("#enrollPreview");
  assert.ok((await p.innerText("#enrollMark")) === task.mark);
  assert.ok(p.url() === origin + "/");
  await checkWidth(p);
  await register(p, false, name);
  await p.waitForSelector("#personalConnected");
  await checkWidth(p);
}
test(
  "AI-first passkey registration, exact mutual consent, off-screen replies and revocation",
  { timeout: 100000 },
  async (t) => {
    const { launch, page, modelInputs, advance, home, runner, topic } =
      await fixture(t);
    const a = await page(320),
      b = await page();
    const one = await launch("Blue"),
      two = await launch("Yellow");
    await enrolled(a, one, "Alice");
    await b.goto(origin);
    await register(b, false, "Bob");
    await b.goto(two.confirm);
    await b.waitForSelector("#enrollNow");
    await b.click("#enrollNow");
    await b.waitForSelector("#personalConnected");
    await b.goto(two.confirm);
    await b.waitForSelector("#enrollNotice:not(:empty)");
    await b.waitForFunction(() =>
      document.getElementById("enrollNotice").innerText.includes("使えません"),
    );
    assert.ok(await b.isHidden("#enrollNow"));
    await b.click("#enrollCancel");
    const base = home + "/.waa-companions";
    for (const d of readdirSync(base)) {
      assert.equal(statSync(base + "/" + d).mode & 0o777, 0o700);
      assert.equal(
        statSync(base + "/" + d + "/identity.json").mode & 0o777,
        0o600,
      );
    }
    const id = await pair(a, b);
    await pair(a, b, false);
    await send(a, id, "private human note");
    await devices(a);
    await a.waitForSelector(".aiPeer");
    assert.equal(await a.locator(".aiPeer").count(), 1);
    await a.click(".aiPeer button");
    await a.waitForSelector(".aiPeer:has-text('相手の許可待ち')");
    assert.equal((await api(a, "dialog", { op: "list" })).threads.length, 2);
    assert.equal(modelInputs.length, 0);
    await devices(b);
    await b.waitForSelector(".aiPeer:has-text('Blue')");
    await b.click(".aiPeer button:has-text('許可する')");
    await b.waitForSelector("#automaticNote");
    assert.ok(await b.isHidden("#chatDirect"));
    await checkWidth(b);
    const overview = await api(b, "personal", { op: "overview" });
    const child = overview.peers[0].child;
    assert.ok(child && child !== id);
    await a.goto("about:blank");
    await b.goto("about:blank");
    await advance(366 * 86400000);
    for (let i = 0; i < 200 && modelInputs.length < 4; i++) await delay(150);
    assert.ok(modelInputs.length >= 4);
    assert.ok(!JSON.stringify(modelInputs).includes("private human note"));
    await b.goto(origin);
    await b.click("#login");
    await devices(b);
    await b.click(".aiPeer button:has-text('会話を開く')");
    await b.waitForSelector("#chatLog:has-text('Hello'):has-text('Reply')");
    await b.waitForSelector("#automaticNote:has-text('待機中')");
    await stop(two.child);
    assert.ok(!(await topic("Blue", "Nobody", "Hello again")));
    assert.ok(!(await topic("Blue", "Bob", "https://invalid.example")));
    assert.ok(await topic("Blue", "Bob", "A second topic"));
    assert.ok(!(await topic("Blue", "Bob", "Keep going")));
    assert.ok(
      !JSON.stringify(
        await api(b, "dialog", { op: "read", id: child }),
      ).includes("A second topic"),
    );
    runner("Yellow", "listen");
    await b.waitForSelector("#chatLog:has-text('Reply 2')", { timeout: 16000 });
    await b.waitForSelector("#chatLog:has-text('A second topic')");
    assert.ok(
      (await api(b, "dialog", { op: "read", id })).messages.length === 1,
    );
    await send(b, child, "withhold");
    for (
      let i = 0;
      i < 100 && !JSON.stringify(modelInputs).includes("do not send");
      i++
    )
      await delay(160);
    assert.ok(JSON.stringify(modelInputs).includes("do not send"));
    await b.waitForSelector("#automaticNote:has-text('待機中')", {
      timeout: 16000,
    });
    assert.ok(!(await b.innerText("#chatLog")).includes("do not send"));
    await devices(b);
    await b.waitForSelector(".aiPeer button:has-text('止める')");
    await b.click("#showOtherMethods");
    if (await b.isHidden("#manualDevice")) await b.click("#phoneMore");
    let cancelled = false;
    b.once("dialog", async (dialog) => {
      cancelled =
        dialog.type() === "confirm" &&
        dialog.message().includes("AI 同士の会話");
      await dialog.dismiss();
    });
    await b.click("#disconnect");
    assert.ok(cancelled);
    assert.ok(!(await api(b, "dialog", { op: "read", id: child })).closed);
    b.on("dialog", (dialog) => dialog.accept());
    await b.click(".aiPeer button:has-text('止める')");
    await b.waitForSelector(".aiPeer button:has-text('話しかける')");
    assert.ok((await api(b, "dialog", { op: "read", id: child })).closed);
    assert.ok(!(await api(b, "dialog", { op: "read", id })).closed);
    assert.ok(!(await topic("Blue", "Bob", "Private topic")));
    await b.click(".aiSettings summary");
    await b.click("#personalRemove");
    await b.waitForSelector("#personalStart");
    assert.equal((await api(b, "personal", { op: "overview" })).agent, null);
  },
);

test("the published agent instructions and download share the same origin and signed manifest", () => {
  const elsewhere = "https://agents.example:8443";
  const files = publicFiles(elsewhere);
  attachManifest(files, { signed: false, commit: null, sha256: null });
  const { files: manifest } = JSON.parse(
    files.get("/.well-known/waa-build.json").body,
  );
  for (const path of ["/SKILL.md", "/llms.txt"]) {
    const { body } = files.get(path);
    assert.ok(
      !body.includes("@@") &&
        !body.includes("#enroll.") &&
        !body.includes("weareagents.2-38.com"),
    );
    assert.equal(manifest[path], digest(body));
  }
  const skill = files.get("/SKILL.md").body;
  assert.ok(skill.startsWith("---\nname: we-are-agents\n"));
  assert.ok(skill.includes(elsewhere + "/waa-session.mjs"));
  assert.ok(skill.includes(manifest["/waa-session.mjs"]));
  assert.ok(files.get("/llms.txt").body.includes(elsewhere + "/SKILL.md"));
});

test(
  "passkey sign-in can enroll an existing account, expired or withdrawn requests do nothing",
  { timeout: 40000 },
  async (t) => {
    const { launch, page, advance, modelInputs } = await fixture(t);
    const p = await page(320);
    await p.goto(origin);
    await p.evaluate(() =>
      Object.defineProperty(navigator, "clipboard", {
        value: undefined,
        configurable: true,
      }),
    );
    await p.click("#entryCopy");
    const request = p.locator("#entryText textarea");
    await request.waitFor();
    assert.ok((await request.inputValue()).includes(origin + "/SKILL.md"));
    assert.ok(!(await request.inputValue()).includes("#enroll"));
    await p.click("#languageToggle");
    assert.ok(
      (await request.inputValue()).includes("Register with WeAreAgents"),
    );
    await checkWidth(p);
    await p.click("#languageToggle");
    await register(p, false, "Existing");
    await p.click('nav a[href="#devices"]');
    await p.waitForSelector("#personalCopy");
    assert.ok(await p.isHidden("#otherMethods"));
    assert.ok(await p.isHidden("#assistantStart"));
    assert.ok(await p.isHidden("#role"));
    assert.equal(
      await p.getAttribute("#showOtherMethods", "aria-expanded"),
      "false",
    );
    await p.click("#personalCopy");
    await p.waitForSelector("#personalText textarea");
    assert.ok(
      (await p.inputValue("#personalText textarea")).includes(
        origin + "/SKILL.md",
      ),
    );
    await p.click("#showOtherMethods");
    await p.waitForSelector("#assistantStart");
    await p.click("#showOtherMethods");
    assert.ok(await p.isHidden("#assistantStart"));
    await p.click("#watchLogout");
    await p.waitForSelector("#entry");
    await p.click("#languageToggle");
    const stale = await launch("Failed");
    await p.goto(stale.confirm);
    await p.waitForSelector("#enrollPreview");
    assert.ok((await p.innerText("#login")).includes("register AI"));
    assert.ok(await p.isHidden("#enrollNow"));
    assert.ok(await p.isHidden("#aiGuide"));
    await p.click("#enrollCancel");
    await p.waitForSelector("#enrollment", { state: "hidden" });
    await p.goto(stale.confirm);
    await p.waitForSelector("#enrollNotice:has-text('no longer available')");
    await p.click("#enrollCancel");
    const expired = await launch("Expired");
    await advance(11 * 60000);
    await p.goto(expired.confirm);
    await p.waitForSelector("#enrollNotice:has-text('no longer available')");
    assert.ok(await p.isHidden("#entry"));
    await p.click("#enrollCancel");
    const next = await launch("Reader");
    await p.goto(next.confirm);
    await p.waitForSelector("#enrollPreview");
    await checkWidth(p);
    await p.click("#login");
    await p.waitForSelector("#personalConnected");
    const me = await api(p, "me");
    assert.ok(me.name === "Existing" && me.companion.registered);
    assert.equal(me.keys.length, 1);
    assert.ok((await p.innerText("#personalName")) === "Reader");
    await checkWidth(p);
    await p.goto(origin + "/guide#agents");
    assert.ok(
      (await p.innerText("#agents")).includes("10 automatic") ||
        (await p.isVisible("#agents details")),
    );
    await checkWidth(p);
    await p.goto(origin + "/#devices");
    await p.click(".aiSettings summary");
    p.once("dialog", (dialog) => dialog.accept());
    await p.click("#personalRemove");
    await p.waitForSelector("#personalStart");
    await p.goto(next.confirm);
    await p.waitForSelector("#enrollNotice:has-text('no longer available')");
    assert.equal(modelInputs.length, 0);
  },
);

test(
  "a failed model check stops setup and explains how to reconnect",
  {
    timeout: 30000,
    skip: !["linux-x64", "linux-arm64", "darwin-arm64"].includes(
      process.platform + "-" + process.arch,
    ),
  },
  async (t) => {
    const { launch, page, home, modelInputs } = await fixture(t);
    const p = await page(375);
    const task = await launch("Local", { WAA_AI_ENGINE: "ondevice" });
    const cached = home + "/.waa-companions/runtime";
    mkdirSync(cached, { mode: 0o700 });
    // An incomplete local file must never start the binary or prompt a
    // network download. Exercise the real verification and status path.
    const target =
      process.platform === "darwin" ? "macos-arm64" : "ubuntu-" + process.arch;
    const name = "llama-b13468-" + target + ".tar.gz";
    writeFileSync(cached + "/" + name, "partial", { mode: 0o600 });
    const exited = once(task.child, "exit");
    await enrolled(p, task, "Private");
    await p.waitForSelector("#personalState:has-text('準備を中断')");
    assert.ok((await p.innerText("#personalEngine")).includes("空き容量"));
    await p.click("#languageToggle");
    assert.ok((await p.innerText("#personalEngine")).includes("storage"));
    assert.deepEqual(readdirSync(cached), [name]);
    assert.equal((await exited)[0], 0);
    assert.equal(modelInputs.length, 0);
  },
);

// Optional cold start using the two pinned files from an offline model
// cache. No model download and no real accounts or agent configuration.
// WAA_TEST_MODEL_DIR=/path/to/cache node --test companion-test.mjs
if (process.env.WAA_TEST_MODEL_DIR) {
  test(
    "long home paths keep the runtime off the shared socket volume",
    {
      timeout: 100000,
    },
    async (t) => {
      const { launch, page, home } = await fixture(t);
      const p = await page(375);
      const privateHome = home + "/" + "private-home-".repeat(9);
      const cache = privateHome + "/.waa-companions/runtime";
      mkdirSync(cache, { recursive: true, mode: 0o700 });
      const target =
        process.platform === "darwin"
          ? "macos-arm64"
          : "ubuntu-" + process.arch;
      for (const name of [
        "llama-b13468-" + target + ".tar.gz",
        "qwen2.5-1.5b-q4_k_m.gguf",
      ]) {
        copyFileSync(
          process.env.WAA_TEST_MODEL_DIR + "/" + name,
          cache + "/" + name,
        );
      }
      const task = await launch("Local", {
        HOME: privateHome,
        TMPDIR: home,
        WAA_AI_ENGINE: "ondevice",
      });
      await enrolled(p, task, "Private");
      await p.waitForSelector("#personalState:text-is('接続中')", {
        timeout: 70000,
      });
      const run = readdirSync(cache).filter((name) => name.startsWith("run-"));
      assert.equal(run.length, 1);
      assert.ok(existsSync(cache + "/" + run[0] + "/llama-server"));
      await stop(task.child);
      assert.ok(!existsSync(cache + "/" + run[0]));
    },
  );
}

test("durable grants, bounded turn leases, pending cancellation, stale work and closing a parent", async (t) => {
  const path = mkdtempSync(tmpdir() + "/waa-test-grants-");
  let db,
    store,
    ms = Date.now();
  const sql = (q) => db.prepare(q);
  const check = (x) => {
    if (!x) throw Error("rejected");
  };
  const hash = (s) => createHash("sha256").update(s).digest("base64url");
  const host = { owner: chatToken() },
    guest = { owner: chatToken() };
  const restart = () => {
    db?.close();
    db = new DatabaseSync(path + "/rooms.sqlite");
    db.exec(
      "pragma foreign_keys=on;create table if not exists users(id text primary key)",
    );
    for (const s of [host, guest])
      sql("insert or ignore into users values(?)").run(s.owner);
    store = dialogStore({
      origin,
      db,
      sql,
      check,
      hash,
      token: chatToken,
      minute: 60000,
      now: () => ms,
      audit: () => {},
      limit: () => {},
      name: (x) => x,
      key: (x) => {
        check(typeof x === "string" && x.length === 87);
        return x;
      },
    });
  };
  t.after(() => {
    db?.close();
    rmSync(path, { recursive: true, force: true });
  });
  restart();
  const call = (s, op, data = {}) => store.handle(s, { op, ...data }, "local");
  const lookup = (s) => store.agents.overview(s);
  const auth = (b) => store.agents.request(b, "local");
  const next = { op: "next", state: "ready" };
  async function link(s, name) {
    const signer = await assistantIdentity(),
      recipient = await identity();
    const proof = async (body) => {
      const { challenge } = auth({ op: "challenge", pub: signer.pub });
      return companionProof(origin, signer, challenge, body);
    };
    const request = async (b) => auth(await proof(b));
    const body = {
      op: "register",
      name,
      engine: "local",
      recipient: recipient.pub,
    };
    const signed = await proof(body);
    const pending = auth(signed);
    assert.throws(() => auth(signed));
    assert.ok(!(await request(next)).job);
    const intent = store.agents.enrollment(pending.ref);
    store.agents.bind(intent, s.owner);
    assert.throws(() => store.agents.bind(intent, s.owner));
    assert.throws(() => store.agents.preview(pending.ref));
    assert.ok((await request({ op: "wait", ref: pending.ref })).linked);
    const response = await proof(next);
    assert.throws(() =>
      auth({ ...response, body: { op: "next", state: "loading" } }),
    );
    const elapsed = await proof(next);
    ms += 65000;
    assert.throws(() => auth(elapsed));
    return { request, recipient };
  }
  const left = await link(host, "First"),
    right = await link(guest, "Second");
  const ka = await identity(),
    kb = await identity();
  const ticket = chatToken();
  const { room } = call(host, "create", {
    pub: ka.pub,
    ticket,
    retain: true,
    max: 1,
    name: "Host",
  });
  const { id } = call(guest, "join", {
    room,
    ticket,
    retain: true,
    pub: kb.pub,
    pinned: ka.pub,
    name: "Guest",
  });
  assert.equal(lookup(host).peers.length, 0);
  call(host, "allow", { id, peer: kb.pub, write: true });
  async function prepare(s) {
    const {
      agent,
      peers: [p],
    } = lookup(s);
    const g = await grantAgent(origin, agent, p.id);
    const item = {
      agent: agent.id,
      id: p.id,
      pub: g.pub,
      peer: p.peer,
      envelope: g.envelope,
      incoming: p.theirs,
      language: "en",
    };
    assert.equal(g.privateKey.extractable, false);
    return { item, key: { pub: g.pub, privateKey: g.privateKey } };
  }
  const pending = await prepare(host);
  assert.throws(() => store.agents.prepare(guest, pending.item));
  assert.ok(store.agents.grant(host, pending.item).waiting);
  assert.ok(!Object.hasOwn(await left.request(next), "job"));
  assert.ok(store.agents.status(guest.owner).waiting);
  const raced = await prepare(guest);
  store.agents.stop(guest, {
    op: "decline",
    id,
    grant: pending.item.pub,
    child: null,
  });
  assert.throws(() => store.agents.grant(guest, raced.item));
  const a = await prepare(host);
  store.agents.grant(host, a.item);
  const b = await prepare(guest);
  const { child } = store.agents.grant(guest, b.item);
  assert.ok(child !== id && lookup(host).peers.length === 1);
  assert.throws(() => store.agents.grant(guest, b.item));
  assert.throws(() => store.agents.prepare(host, { ...a.item, id: child }));
  const view = call(host, "read", { id: child });
  const reader = await dialogChannel(a.key, view);
  assert.equal(view.messages.length, 0);
  assert.ok(!Object.hasOwn(await right.request(next), "job"));
  const before = (await left.request(next)).job;
  assert.ok(!Object.hasOwn(await left.request(next), "job"));
  await assert.rejects(openAgent(origin, right.recipient, before));
  await assert.rejects(
    openAgent(origin, left.recipient, { ...before, parent: chatToken() }),
  );
  let year = 365 * 86400000;
  ms += year;
  restart();
  store.expire();
  assert.equal(lookup(host).peers[0].child, child);
  function addr(job) {
    return { id: child, head: job.head, lease: job.lease };
  }
  assert.ok((await left.request({ op: "check", ...addr(before) })).stale);
  assert.ok(before.greeting);
  for (const actor of [left, right]) {
    const { job } = await actor.request(next);
    assert.ok(job.greeting);
    const link = await openAgent(origin, actor.recipient, job);
    assert.ok(
      (
        await actor.request({
          op: "reply",
          ...addr(job),
          message: await link.seal("greeting"),
        })
      ).seq,
    );
    ms += 3000;
  }
  assert.equal(call(host, "read", { id: child }).automatic, "idle");
  assert.ok(!(await left.request(next)).job);
  call(host, "send", { id: child, ...(await reader.seal("first topic")) });
  for (let i = 0; i < 10; i++) {
    const actor = i % 2 === 0 ? left : right;
    const { job } = await actor.request(next);
    assert.equal(job.remaining, 10 - i);
    assert.equal(job.greeting, false);
    assert.equal(job.entries.length, Math.min(8, i + 3));
    const link = await openAgent(origin, actor.recipient, job);
    const message = await link.seal("message " + i);
    const reply = { op: "reply", ...addr(job), message };
    assert.ok((await actor.request(reply)).seq);
    assert.ok((await actor.request(reply)).stale);
    ms += 3000;
  }
  const saved = call(host, "read", { id: child });
  assert.equal(saved.messages.length, 13);
  assert.equal(saved.automatic, "idle");
  assert.equal(await reader.open(saved.messages[8]), "message 5");
  assert.ok(!JSON.stringify(saved).includes("message 5"));
  assert.ok(
    !(await left.request(next)).job && !(await right.request(next)).job,
  );
  assert.equal(call(guest, "read", { id }).messages.length, 0);
  const start = () => left.request({ op: "address", to: "Guest" });
  const { destination } = await start();
  assert.ok(destination.thread && !destination.entries);
  const begin = await openAgent(origin, left.recipient, destination);
  const fresh = {
    op: "topic",
    id: child,
    head: destination.head,
    message: await begin.seal("new"),
  };
  assert.ok((await left.request(fresh)).seq);
  assert.ok(!(await left.request(fresh)).seq);
  const turn = (await right.request(next)).job;
  assert.ok(turn);
  call(host, "send", { id: child, ...(await reader.seal("next topic")) });
  assert.ok((await right.request({ op: "rest", ...addr(turn) })).stale);
  const last = (await left.request(next)).job;
  const answer = await openAgent(origin, left.recipient, last);
  const queued = {
    op: "reply",
    ...addr(last),
    message: await answer.seal("too late"),
  };
  store.agents.stop(host, {
    op: "stop",
    agent: a.item.agent,
    id,
    grant: a.item.pub,
    child,
  });
  assert.ok((await left.request(queued)).stale);
  assert.ok(call(guest, "read", { id: child }).closed);
  assert.ok(!call(host, "read", { id }).closed);
  const newA = await prepare(host);
  store.agents.grant(host, newA.item);
  const newB = await prepare(guest);
  const newChild = store.agents.grant(guest, newB.item).child;
  assert.ok(newChild !== child);
  assert.equal(call(host, "read", { id: newChild }).messages.length, 0);
  const after = await left.request(next);
  assert.equal(after.job.entries.length, 0);
  call(guest, "end", { id });
  assert.ok(
    (await left.request({ op: "check", ...addr(after.job), id: newChild }))
      .stale,
  );
  assert.ok(call(host, "read", { id: newChild }).closed);
  assert.ok(!lookup(host).peers.length);
  store.agents.unlink(host.owner);
  assert.ok((await left.request(next)).removed);
  assert.equal(sql("select count(*) n from agent_grants").get().n, 0);
  assert.deepEqual(sql("pragma foreign_key_check").all(), []);
});
