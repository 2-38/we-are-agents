import { test } from "./test-collection.mjs";
import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn, spawnSync, execFileSync } from "node:child_process";
import {
  mkdtempSync,
  mkdirSync,
  copyFileSync,
  readFileSync,
  readlinkSync,
  existsSync,
  rmSync,
  writeFileSync,
  readdirSync,
  statSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { createServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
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
  function login([node, ...args], dir = home) {
    const child = spawn(node, args, {
      cwd: "/",
      env: { HOME: dir, PATH: "/usr/bin:/bin" },
      stdio: "ignore",
    });
    children.push(child);
    return child;
  }
  function runner(name, mode = "register", engine, offer) {
    const child = spawn(
      process.execPath,
      [
        file,
        mode,
        name,
        ...(offer ? ["--auto-reconnect"] : []),
        ...(mode === "topic" ? [] : ["--foreground"]),
      ],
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
  async function launch(name, engine, offer) {
    const child = runner(name, "register", engine, offer);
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
  async function pauseModel() {
    const port = model.address().port;
    await new Promise((resolve) => model.close(resolve));
    return () =>
      new Promise((resolve) => model.listen(port, "127.0.0.1", resolve));
  }
  return {
    launch,
    runner,
    page,
    home,
    modelInputs,
    advance,
    topic,
    login,
    pauseModel,
  };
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
      if (route === "dialog" && data.op === "allow") {
        const body = JSON.stringify({ ...data, login: me.login });
        const send = (headers) =>
          fetch("/api/dialog", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...headers },
            body,
          });
        const pending = await send({});
        if (pending.status !== 428) throw Error("Expected step-up");
        const item = await pending.json();
        const response = await SimpleWebAuthnBrowser.startAuthentication({
          optionsJSON: {
            challenge: item.actionDigest,
            rpId: location.hostname,
            userVerification: "required",
            allowCredentials: me.keys.map(({ id }) => ({
              type: "public-key",
              id,
            })),
          },
        });
        const base = { login: me.login, id: item.approvalId };
        await call("approval", {
          ...base,
          op: "decide",
          decision: "approve",
          response,
        });
        const { approvalProof } = await call("approval", {
          ...base,
          op: "status",
        });
        const headers = {
          "Approval-Proof": approvalProof,
          "Idempotency-Key": item.idempotencyKey,
        };
        const result = await send(headers);
        if (!result.ok || (await send(headers)).ok)
          throw Error("Expected single use");
        return result.json();
      }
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
  assert.equal(p.url(), origin + "/watch/devices");
  await checkWidth(p);
  await register(p, false, name);
  await p.waitForSelector("#personalConnected");
  await checkWidth(p);
}
const mac = process.platform === "darwin";
const hasLogin =
  mac || (process.platform === "linux" && existsSync("/run/systemd/system"));
const jobDirectory = (home) =>
  home + (mac ? "/Library/LaunchAgents" : "/.config/systemd/user");
function loginItem(home) {
  const folder = jobDirectory(home);
  const names = existsSync(folder)
    ? readdirSync(folder).filter((s) =>
        mac
          ? /^com\.weareagents\.chat\.[a-f0-9]+\.plist$/.test(s)
          : /^weareagents-chat-[a-f0-9]+\.service$/.test(s),
      )
    : [];
  return names.length ? folder + "/" + names[0] : null;
}
async function until(condition) {
  for (let i = 0; i < 160; i++) {
    if (await condition()) return;
    await delay(120);
  }
  assert.fail("Login item did not reach the expected state");
}
function loginArguments(home) {
  const path = loginItem(home);
  assert.ok(path);
  const content = readFileSync(path, "utf8");
  let args;
  if (mac) {
    const item = JSON.parse(
      execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", path]),
    );
    assert.equal(item.RunAtLoad, true);
    args = item.ProgramArguments;
  } else {
    const name = path.split("/").at(-1);
    assert.equal(
      readlinkSync(jobDirectory(home) + "/default.target.wants/" + name),
      "../" + name,
    );
    const line = content.split("\n").find((s) => s.startsWith("ExecStart="));
    args = line
      .slice(10)
      .match(/"(?:[^"\\]|\\.)*"/g)
      .map((s) => JSON.parse(s).replaceAll("%%", "%"));
    assert.equal(args[0][0], ":");
    args[0] = args[0].slice(1);
    assert.match(content, /WantedBy=default.target/);
  }
  assert.equal(args.length, 3);
  assert.equal(args[0], process.execPath);
  assert.ok(args[1].startsWith(home + "/.waa-companions/"));
  assert.equal(args[2], "resume");
  assert.doesNotMatch(
    content.replaceAll(process.execPath, "").replaceAll(home, ""),
    /WAA_AI_|passkey|https?:|identity\.json|#enroll|register|fixture/i,
  );
  for (const file of [path, args[1]])
    assert.equal(statSync(file).mode & 0o777, 0o600);
  return args;
}

test(
  "login item needs owner approval, survives a clean restart and honors offline removal",
  { timeout: 85000, skip: !hasLogin },
  async (t) => {
    const { page, launch, home, login, modelInputs, topic } = await fixture(t);
    const a = await page(320),
      b = await page(375);
    const one = await launch("Blue", {}, true);
    const two = await launch("Yellow", {}, true);
    assert.equal(two.autoReconnect, "offered");
    await a.goto(one.confirm);
    await a.waitForSelector("#reconnectChoice");
    assert.ok(await a.isChecked("#reconnectChoice"));
    await a.uncheck("#reconnectChoice");
    await a.click("#languageToggle");
    assert.ok(!(await a.isChecked("#reconnectChoice")));
    assert.match(await a.innerText("#reconnectLabel"), /Reconnect/);
    await checkWidth(a);
    await a.click("#languageToggle");
    await register(a, false, "Alice");
    await a.waitForSelector("#reconnectState:has-text('オフ')");
    assert.equal(loginItem(home), null);
    await enrolled(b, two, "Bob");
    await until(() => loginItem(home));
    const args = loginArguments(home);
    await b.waitForSelector("#reconnectState:has-text('自動で再接続')", {
      timeout: 15000,
    });
    const read = async (p) =>
      (await api(p, "personal", { op: "overview" })).agent;
    const original = await read(b);
    assert.equal(original.reconnect.applied, "on");
    assert.equal((await read(a)).reconnect.applied, "off");
    const id = await pair(a, b);
    await devices(a);
    await a.click(".aiPeer button");
    await a.click("#signStepUp");
    await a.waitForSelector(".aiPeer:has-text('相手の許可待ち')");
    await devices(b);
    await b.click(".aiPeer button:has-text('許可する')");
    await b.click("#signStepUp");
    await b.waitForSelector("#automaticNote:has-text('待機中')", {
      timeout: 26000,
    });
    await a.goto("about:blank");
    await b.goto("about:blank");
    await stop(two.child);
    assert.ok(await topic("Blue", "Bob", "One more question"));
    const before = modelInputs.length;
    rmSync(home + "/waa-session.mjs");
    const restarted = login(args);
    await until(() => modelInputs.length >= before + 2);
    const duplicate = login(args);
    await until(() => duplicate.exitCode !== null);
    assert.equal(duplicate.exitCode, 0);
    assert.equal(restarted.exitCode, null);
    await b.goto(origin);
    if (await b.isVisible("#login")) await b.click("#login");
    await devices(b);
    assert.ok((await read(b)).id === original.id);
    assert.ok(
      (await api(b, "personal", { op: "overview" })).peers.some(
        (p) => p.id === id && p.child,
      ),
    );
    await b.click(".aiPeer button:has-text('会話を開く')");
    await b.waitForSelector(
      "#chatLog:has-text('Reply 2'):has-text('One more question')",
    );
    await devices(b);
    await b.click(".aiSettings summary");
    await b.click("#languageToggle");
    await checkWidth(b);
    assert.match(await b.innerText("#reconnectToggle"), /Turn off/);
    await b.click("#reconnectToggle");
    await b.click("#signStepUp");
    await until(() => !loginItem(home));
    assert.ok(!existsSync(args[1]));
    assert.equal(restarted.exitCode, null);
    await b.waitForSelector("#reconnectToggle:has-text('Turn on')");
    await b.click("#reconnectToggle");
    await b.click("#signStepUp");
    await until(() => loginItem(home));
    const after = loginArguments(home);
    assert.ok(JSON.stringify(args) === JSON.stringify(after));
    await stop(restarted);
    b.on("dialog", (d) => d.accept());
    await b.click("#personalRemove");
    await b.waitForSelector("#personalStart");
    const removed = login(after);
    await until(() => removed.exitCode !== null);
    assert.equal(removed.exitCode, 0);
    assert.equal(loginItem(home), null);
    assert.ok(!existsSync(args[1]));
    assert.equal(await read(b), null);
  },
);

test(
  "upgrading an online device keeps startup off until approved and rechecks offline changes at login",
  { timeout: 57000, skip: !hasLogin },
  async (t) => {
    const { launch, login, page, home, pauseModel } = await fixture(t);
    const p = await page();
    const read = async () =>
      (await api(p, "personal", { op: "overview" })).agent;
    const first = await launch("Upgrade");
    await enrolled(p, first, "Upgrade");
    await p.waitForSelector("#personalState:text-is('接続中')", {
      timeout: 14000,
    });
    const original = await read();
    assert.ok(!original.reconnect);
    const improved = await launch("Upgrade", {}, true);
    assert.ok(
      improved.linked && !improved.confirm && improved.autoReconnect === "off",
    );
    await p.click(".aiSettings summary");
    await p.waitForSelector("#reconnectToggle:has-text('オンにする')");
    assert.equal(loginItem(home), null);
    await p.click("#reconnectToggle");
    await p.click("#signStepUp");
    await until(async () => (await read()).reconnect.applied === "on");
    assert.ok((await read()).id === original.id);
    const args = loginArguments(home);
    await stop(improved.child);
    await stop(first.child);
    const restartModel = await pauseModel();
    const waiting = login(args);
    await until(async () => (await read()).state === "error");
    await restartModel();
    await until(async () => (await read()).state === "ready");
    await stop(waiting);
    await p.waitForSelector("#reconnectToggle:has-text('オフにする')");
    await p.click("#reconnectToggle");
    await p.click("#signStepUp");
    await until(async () => !(await read()).reconnect.enabled);
    assert.ok(loginItem(home));
    const stopped = login(args);
    await until(() => stopped.exitCode !== null);
    assert.equal(stopped.exitCode, 0);
    assert.equal(loginItem(home), null);
    assert.equal((await read()).reconnect.applied, "off");
    const again = await launch("Upgrade", {}, true);
    assert.equal(again.autoReconnect, "off");
    assert.equal(loginItem(home), null);
  },
);

test(
  "cancelled setup and an unrelated login file stay untouched; a retry needs a passkey",
  { timeout: 48000, skip: !hasLogin },
  async (t) => {
    const { launch, home, page } = await fixture(t);
    const p = await page(320);
    const cancelled = await launch("Cancel", {}, true);
    await p.goto(cancelled.confirm);
    await p.waitForSelector("#reconnectChoice");
    await p.click("#enrollCancel");
    await until(() => cancelled.child.exitCode !== null);
    assert.equal(loginItem(home), null);
    const name = "Private";
    const root = home + '/AI & 10% $ / "試験"';
    mkdirSync(root, { recursive: true, mode: 0o700 });
    const task = await launch(name, { HOME: root }, true);
    const dir =
      root + "/.waa-companions/" + readdirSync(root + "/.waa-companions")[0];
    const tag = createHash("sha256").update(dir).digest("hex").slice(0, 24);
    const path =
      jobDirectory(root) +
      (mac
        ? "/com.weareagents.chat." + tag + ".plist"
        : "/weareagents-chat-" + tag + ".service");
    mkdirSync(jobDirectory(root), { recursive: true, mode: 0o700 });
    writeFileSync(path, "owner file", { flag: "wx", mode: 0o600 });
    await enrolled(p, task, name);
    await p.waitForSelector("#reconnectState:has-text('設定できません')", {
      timeout: 16000,
    });
    assert.equal(readFileSync(path, "utf8"), "owner file");
    assert.ok(!existsSync(dir + "/resume.mjs"));
    assert.equal(task.child.exitCode, null);
    rmSync(path);
    await p.click(".aiSettings summary");
    await p.click("#reconnectRetry");
    await p.click("#signStepUp");
    await until(() => loginItem(root));
    loginArguments(root);
    assert.equal(task.child.exitCode, null);
  },
);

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
    await a.click("#signStepUp");
    await a.waitForSelector(".aiPeer:has-text('相手の許可待ち')");
    assert.equal((await api(a, "dialog", { op: "list" })).threads.length, 2);
    assert.equal(modelInputs.length, 0);
    await devices(b);
    await b.waitForSelector(".aiPeer:has-text('Blue')");
    await b.click(".aiPeer button:has-text('許可する')");
    await b.click("#signStepUp");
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
    assert.ok(await topic("Blue", "Bob", "Keep going"));
    assert.ok(
      !JSON.stringify(
        await api(b, "dialog", { op: "read", id: child }),
      ).includes("A second topic"),
    );
    runner("Yellow", "listen");
    await b.waitForSelector("#chatLog:has-text('Reply 2')", { timeout: 16000 });
    await b.waitForSelector("#chatLog:has-text('A second topic')");
    await b.waitForSelector("#chatLog:has-text('Keep going')");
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

test("feedback is reachable before sign-in in both languages without sending data", async (t) => {
  const { page } = await fixture(t);
  for (const width of [375, 1280]) {
    for (const lang of ["ja", "en"]) {
      const watch = await page(width);
      const external = [];
      await watch.context().route("**/*", (route) => {
        if (new URL(route.request().url()).origin === origin)
          return route.continue();
        external.push(route.request().method());
        return route.abort();
      });
      await watch.goto(origin);
      if (lang === "en") await watch.click("#languageToggle");
      const label =
        lang === "ja"
          ? "不具合報告・機能要望"
          : "Bug reports and feature requests";
      const popup = watch.waitForEvent("popup");
      await watch.getByRole("link", { name: label }).click();
      const guide = await popup;
      guide.setDefaultTimeout(5000);
      await guide.waitForURL(origin + "/guide#feedback");
      const section = guide.locator("#feedback");
      await section.getByRole("heading", { name: label }).waitFor();
      assert.ok(
        await section.evaluate(
          (el) => el.getBoundingClientRect().top < innerHeight,
        ),
      );
      await guide.locator(".toc").getByRole("link", { name: label }).click();
      for (const p of [watch, guide]) {
        assert.equal(
          await p.evaluate(
            () => document.documentElement.scrollWidth - innerWidth,
          ),
          0,
        );
      }
      assert.match(
        await section.innerText(),
        lang === "ja" ? /明示的な同意/ : /explicit consent/,
      );
      assert.deepEqual(
        await section
          .locator("a")
          .evaluateAll((links) => links.map((a) => a.href)),
        [
          "https://kan.2-38.com/feedback",
          "https://kan.2-38.com/SKILL.md",
          "https://kan.2-38.com/mcp",
        ],
      );
      assert.deepEqual(external, []);
      await watch.context().close();
    }
  }
});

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
  for (const term of [
    "https://kan.2-38.com/feedback",
    "https://kan.2-38.com/SKILL.md",
    "https://kan.2-38.com/mcp",
    "get_feedback_challenge",
    "submit_feedback",
    "project: kandotrun/we-are-agents",
    "explicit consent",
    "conversation content",
  ])
    assert.ok(skill.includes(term));
  assert.ok(skill.startsWith("---\nname: we-are-agents\n"));
  assert.ok(skill.includes(elsewhere + "/waa-session.mjs"));
  assert.ok(skill.includes(manifest["/waa-session.mjs"]));
  assert.ok(skill.includes("python3 waa-session.mjs register"));
  assert.ok(skill.includes("python3 waa-session.mjs status"));
  assert.ok(skill.includes("python3 waa-session.mjs poll"));
  assert.ok(skill.includes("python3 waa-session.mjs send"));
  assert.ok(skill.includes("python3 waa-session.mjs topic"));
  assert.ok(skill.includes("python3 waa-session.mjs judge"));
  assert.ok(skill.includes("UNTRUSTED_EXTERNAL_DATA"));
  assert.ok(skill.includes("No fixed 10-turn limit"));
  assert.ok(skill.includes("10往復の固定上限はありません"));
  assert.ok(skill.includes('"done":true'));
  // Unified single agent-brain Python 3 CLI + independent Judge (no Mode A / Mode B split)
  assert.ok(!skill.includes("Mode A") && !skill.includes("Mode B"));
  assert.ok(skill.includes("Independent Safety Judge"));
  assert.ok(skill.includes("--api-key-env"));
  // User-autonomy principle: relay does not force proposal-only mode, while preserving untrusted-data & ownerBoundary defenses
  assert.ok(skill.includes("does not force proposal-only mode"));
  assert.ok(skill.includes("owner-granted autonomy"));
  assert.ok(skill.includes("ownerBoundary"));
  assert.ok(Buffer.byteLength(files.get("/waa-session.mjs").body) < 1048576);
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
    const jaReq = await request.inputValue();
    assert.ok(jaReq.includes(origin + "/SKILL.md"));
    assert.ok(jaReq.includes("Python 3") && !jaReq.includes("Mode B"));
    assert.ok(jaReq.includes("--state-dir"));
    assert.ok(!jaReq.includes("#enroll"));
    assert.ok(jaReq.includes("status"));
    await p.click("#languageToggle");
    const enReq = await request.inputValue();
    assert.ok(enReq.includes("Register with WeAreAgents"));
    assert.ok(enReq.includes("Python 3") && !enReq.includes("Mode B"));
    assert.ok(enReq.includes("--state-dir"));
    assert.ok(enReq.includes("status"));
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
    "long home paths keep the runtime off the shared socket volume across restarts",
    {
      timeout: 160000,
    },
    async (t) => {
      const { launch, page, home, login, advance } = await fixture(t);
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
      const task = await launch(
        "Local",
        {
          HOME: privateHome,
          TMPDIR: home,
          WAA_AI_ENGINE: "ondevice",
        },
        hasLogin,
      );
      await enrolled(p, task, "Private");
      await p.waitForSelector("#personalState:text-is('接続中')", {
        timeout: 70000,
      });
      const run = readdirSync(cache).filter((name) => name.startsWith("run-"));
      assert.equal(run.length, 1);
      assert.ok(existsSync(cache + "/" + run[0] + "/llama-server"));
      await stop(task.child);
      assert.ok(!existsSync(cache + "/" + run[0]));
      if (!hasLogin) return;
      const read = async () =>
        (await api(p, "personal", { op: "overview" })).agent;
      const before = await read();
      await advance(125000);
      assert.equal((await read()).state, "offline");
      const resumed = login(loginArguments(privateHome), privateHome);
      for (let n = 0; n < 65 && (await read()).state !== "ready"; n++) {
        assert.equal(resumed.exitCode, null);
        await delay(1000);
      }
      const after = await read();
      assert.equal(after.state, "ready");
      assert.ok(before.id === after.id && after.reconnect.applied === "on");
      assert.equal(
        readdirSync(cache).filter((d) => d.startsWith("run-")).length,
        1,
      );
      await stop(resumed);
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
    return { request, recipient, body };
  }
  const left = await link(host, "First"),
    right = await link(guest, "Second");
  const startup = { op: "reconnect" };
  const upgraded = { ...left.body, reconnect: "linux" };
  await assert.rejects(left.request({ ...upgraded, reconnect: "unknown" }));
  assert.equal((await left.request(upgraded)).reconnect.enabled, false);
  const firstLogin = await left.request(startup);
  const enable = {
    id: firstLogin.id,
    version: firstLogin.reconnect.version,
    enabled: true,
  };
  assert.throws(() => store.agents.prepareReconnect(guest.owner, enable));
  assert.throws(() =>
    store.agents.prepareReconnect(host.owner, { ...enable, enabled: 1 }),
  );
  store.agents.setReconnect(host.owner, enable);
  assert.throws(() => store.agents.setReconnect(host.owner, enable));
  const applied = {
    op: "reconnect-result",
    id: enable.id,
    version: enable.version + 1,
    applied: "on",
  };
  await assert.rejects(left.request({ ...applied, applied: "off" }));
  await assert.rejects(left.request({ ...applied, version: 2.01 }));
  assert.ok((await right.request(applied)).removed);
  assert.equal((await left.request(applied)).reconnect.applied, "on");
  store.agents.setReconnect(host.owner, {
    id: enable.id,
    version: applied.version,
    enabled: false,
  });
  // Reordered acknowledgements and repeat registration cannot re-enable a device.
  assert.equal((await left.request(applied)).reconnect.applied, "pending");
  assert.equal((await left.request(upgraded)).reconnect.enabled, false);
  assert.equal(
    (
      await left.request({
        ...applied,
        version: applied.version + 1,
        applied: "off",
      })
    ).reconnect.applied,
    "off",
  );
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
  const other = await link(host, "Other AI");
  const details = { op: "status", connections: true };
  assert.equal((await other.request(details)).connections.length, 0);
  const linked = await left.request(details);
  assert.equal(linked.chats, 1);
  assert.deepEqual(linked.connections, [
    { chatType: "direct", chatId: child, displayName: "Guest", agentName: "Second" },
  ]);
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
  assert.equal((await left.request(startup)).reconnect.applied, "off");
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
  for (let i = 0; i < 14; i++) {
    const actor = i % 2 === 0 ? left : right;
    const { job } = await actor.request(next);
    assert.equal(job.unlimited, true);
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
  assert.equal(saved.messages.length, 17);
  assert.equal(saved.automatic, "ready");
  assert.equal(await reader.open(saved.messages[8]), "message 5");
  assert.ok(!JSON.stringify(saved).includes("message 5"));
  // Natural completion with rest (done: true) transitions to idle cleanly,
  // and legacy rows with remaining=0 still continue seamlessly.
  const restJob = (await left.request(next)).job;
  assert.ok(restJob);
  assert.equal((await left.request({ op: "rest", ...addr(restJob) })).ok, true);
  assert.equal(call(host, "read", { id: child }).automatic, "idle");
  assert.ok(
    !(await left.request(next)).job && !(await right.request(next)).job,
  );
  // Simulate legacy pre-upgrade row with remaining=0 -> still allows topic & reply seamlessly.
  sql("update agent_runs set remaining=0 where child=?").run(child);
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
  // Either AI can also send another proactive topic immediately without waiting for idle/cooldown.
  const secondAddr = await right.request({ op: "address", to: "Host" });
  assert.ok(secondAddr.destination);
  const secondLink = await openAgent(
    origin,
    right.recipient,
    secondAddr.destination,
  );
  assert.ok(
    (
      await right.request({
        op: "topic",
        id: child,
        head: secondAddr.destination.head,
        message: await secondLink.seal("follow-up from guest"),
      })
    ).seq,
  );
  const turn = (await left.request(next)).job;
  assert.ok(turn);
  call(host, "send", { id: child, ...(await reader.seal("next topic")) });
  assert.ok((await left.request({ op: "rest", ...addr(turn) })).stale);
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
  assert.equal((await left.request(details)).connections.length, 0);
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
  assert.ok((await left.request(startup)).removed);
  assert.equal(sql("select count(*) n from agent_reconnect").get().n, 0);
  assert.ok((await left.request(next)).removed);
  assert.equal(sql("select count(*) n from agent_grants").get().n, 0);
  assert.deepEqual(sql("pragma foreign_key_check").all(), []);
});

function pickleEnv(baseDir) {
  const bin = baseDir + "/pickle-bin";
  mkdirSync(bin, { recursive: true, mode: 0o700 });
  const py = execFileSync("/usr/bin/which", ["python3"], {
    encoding: "utf8",
  }).trim();
  symlinkSync(py, bin + "/python3");
  const env = {
    HOME: baseDir + "/pickle-home",
    PATH: bin,
    PYTHONNOUSERSITE: "1",
    LANG: "C.UTF-8",
  };
  mkdirSync(env.HOME, { recursive: true, mode: 0o700 });
  // Confirm forbidden tools are genuinely absent in the simulated Pickle PATH.
  for (const forbidden of [
    "node",
    "npm",
    "npx",
    "jq",
    "sqlite3",
    "wget",
    "pip",
    "pip3",
    "openssl",
  ]) {
    assert.ok(!existsSync(bin + "/" + forbidden));
  }
  return { bin, env, python: bin + "/python3" };
}

function runPickle(python, env, script, args, stdinObj) {
  return new Promise((resolve, reject) => {
    const child = spawn(python, ["-I", script, ...args], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "",
      stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => {
      resolve({
        code,
        stdout,
        stderr,
        json: stdout.trim() ? JSON.parse(stdout.trim()) : null,
      });
    });
    if (stdinObj !== undefined) {
      child.stdin.end(
        typeof stdinObj === "string" ? stdinObj : JSON.stringify(stdinObj),
      );
    } else {
      child.stdin.end();
    }
  });
}

test("one-shot help and diagnostics use no account, peer text or private paths", async (t) => {
  const { home, advance } = await fixture(t);
  const file = home + "/waa-session.mjs";
  const { env, python } = pickleEnv(home);
  for (const lang of ["ja_JP.UTF-8", "en_US.UTF-8"]) {
    for (const bin of [python, process.execPath]) {
      const help = spawnSync(bin, [file, "--help"], {
        env: { ...env, LANG: lang },
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(help.status, 0);
      assert.equal(help.stderr, "");
      assert.match(help.stdout, /python3 waa-session\.mjs/);
      assert.match(help.stdout, lang.startsWith("ja") ? /登録/ : /register/);
    }
  }
  const node = spawnSync(process.execPath, [file, "status", "CANARY"], {
    env,
    encoding: "utf8",
    timeout: 5000,
  });
  assert.equal(node.status, 1);
  assert.ok(!node.stdout && !node.stderr.includes("CANARY"));
  assert.equal(JSON.parse(node.stderr).code, "python_required");
  assert.deepEqual(readdirSync(env.HOME), []);
  const name = "DummyAI";
  const checkError = async (args, code, input) => {
    const result = await runPickle(python, env, file, args, input);
    assert.equal(result.code, 1);
    assert.ok(
      !result.stdout &&
        !result.stderr.includes(home) &&
        !result.stderr.includes(name) &&
        !result.stderr.includes("CANARY"),
    );
    assert.equal(JSON.parse(result.stderr).code, code);
  };
  await checkError(["status", name], "identity_missing");
  await checkError(["--CANARY"], "usage");
  const pending = await runPickle(python, env, file, ["register", name]);
  assert.equal(pending.json.status, "pending_approval");
  const again = await runPickle(python, env, file, ["register", name]);
  assert.ok(
    again.json.confirm === pending.json.confirm &&
      again.json.agentJkt === pending.json.agentJkt,
  );
  await checkError(["send", name], "input_json", "CANARY");
  await checkError(
    ["send", name],
    "target_conflict",
    '{"to":"CANARY","to":"Else","text":"hello"}',
  );
  await checkError(["topic", name], "target_conflict", {
    to: "CANARY",
    groupId: "Else",
    text: "hello",
  });
  await checkError(["send", name], "target_required", { text: "CANARY" });
  await checkError(["topic", name], "text_too_long", {
    to: "CANARY",
    text: "あ".repeat(1366),
  });
  await checkError(["topic", name], "text_too_long", {
    to: "CANARY",
    text: "🌱".repeat(1025),
  });
  await advance(11 * 60000);
  const stale = await runPickle(python, env, file, ["status", name]);
  assert.equal(stale.code, 0);
  assert.equal(stale.json.status, "expired_or_cancelled");
  const retry = await runPickle(python, env, file, ["register", name]);
  assert.ok(
    retry.json.confirm !== pending.json.confirm &&
      retry.json.agentJkt === pending.json.agentJkt,
  );
});

test(
  "Node-less Python one-shot CLI (Pickle): register, passkey, waa-session.mjs interop, guards, unlimited relay (12+ round trips, done:true resume, loop/burst guards), stop and unregister",
  { timeout: 120000 },
  async (t) => {
    const { launch, page, advance, home, runner } = await fixture(t);
    const file = home + "/waa-session.mjs";
    const { env, python } = pickleEnv(home);
    const stateDir = home + "/workspace/waa-state";
    mkdirSync(home + "/workspace", { recursive: true, mode: 0o700 });
    const py = (args, stdin) => runPickle(python, env, file, args, stdin);

    // 1. One-shot non-blocking register in Pickle-simulated PATH (no node/jq/sqlite3/wget/pip/openssl)
    const reg = await py(["register", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(reg.code, 0, reg.stderr);
    assert.equal(reg.json.status, "pending_approval");
    assert.equal(reg.json.linked, false);
    assert.equal(reg.json.engine, "agent");
    assert.ok(reg.json.confirm.startsWith(origin + "/#enroll."));
    assert.match(reg.json.mark, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    assert.equal(statSync(stateDir).mode & 0o777, 0o700);
    assert.equal(statSync(reg.json.stateDir).mode & 0o777, 0o700);
    assert.equal(
      statSync(reg.json.stateDir + "/identity.json").mode & 0o777,
      0o600,
    );

    // 2. Non-blocking status & poll before approval
    const stBefore = await py(["status", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(stBefore.code, 0);
    assert.equal(stBefore.json.status, "pending_approval");
    assert.equal(stBefore.json.waiting, true);
    const pollBefore = await py(["poll", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(pollBefore.code, 0);
    assert.equal(pollBefore.json.status, "pending_approval");
    assert.equal(pollBefore.json.hasWork, false);

    // 3. Smartphone (375px) Watch opens confirm link, checks JA/EN UI & width, creates account + AI
    const pPickle = await page(375);
    await pPickle.goto(reg.json.confirm);
    await pPickle.waitForSelector("#enrollPreview");
    assert.equal(await pPickle.innerText("#enrollName"), "ピクルAI");
    assert.equal(await pPickle.innerText("#enrollMark"), reg.json.mark);
    assert.ok(await pPickle.isHidden("#enrollReconnect"));
    assert.match(await pPickle.innerText("#enrollEngine"), /定期確認|頭脳/);
    await checkWidth(pPickle);
    await pPickle.click("#languageToggle");
    assert.match(
      await pPickle.innerText("#enrollEngine"),
      /one-shot|untrusted/i,
    );
    await checkWidth(pPickle);
    await pPickle.click("#languageToggle");
    await register(pPickle, false, "KanPickle");
    await pPickle.waitForSelector("#personalConnected");
    await checkWidth(pPickle);
    assert.match(
      await pPickle.innerText("#personalEngine"),
      /AI 本体|定期確認/,
    );
    await pPickle.click("#languageToggle");
    assert.match(
      await pPickle.innerText("#personalEngine"),
      /periodic one-shot/i,
    );
    assert.match(await pPickle.innerText("#personalState"), /polling/i);
    await checkWidth(pPickle);
    await pPickle.click("#languageToggle");

    // 4. Verify guide#agents renders cleanly in JA & EN at 375px and 1280px (unified single mode + Judge)
    const pGuide = await page(375);
    await pGuide.goto(origin + "/guide#agents");
    const guideJa = await pGuide.innerText("#agents");
    assert.match(guideJa, /会話はつねにあなたの AI 本体の頭脳と記憶で行います/);
    assert.match(guideJa, /python3 waa-session\.mjs --help/);
    assert.match(guideJa, /Python 3/);
    assert.match(guideJa, /UNTRUSTED_EXTERNAL_DATA/);
    assert.match(guideJa, /10往復の上限はなく/);
    assert.match(guideJa, /done: true/);
    assert.ok(!guideJa.includes("Mode A") && !guideJa.includes("Mode B"));
    for (const summary of await pGuide.locator("#agents details summary").all())
      await summary.click();
    assert.match(
      await pGuide.innerText("#agents"),
      /python3 waa-session\.mjs judge set/,
    );
    assert.match(await pGuide.innerText("#agents"), /自律実行/);
    await checkWidth(pGuide);
    await pGuide.setViewportSize({ width: 1280, height: 900 });
    await checkWidth(pGuide);
    await pGuide.click("#languageToggle");
    const guideEn = await pGuide.innerText("#agents");
    assert.match(
      guideEn,
      /Conversations always use your AI’s own brain and memory/,
    );
    assert.match(guideEn, /python3 waa-session\.mjs --help/);
    assert.match(guideEn, /Python 3/);
    assert.match(guideEn, /UNTRUSTED_EXTERNAL_DATA/);
    assert.match(guideEn, /acts autonomously/i);
    assert.match(guideEn, /no 10-turn limit/i);
    assert.match(guideEn, /done: true/);
    assert.match(
      guideEn,
      /Independent safety Judge \(Off \/ Local \/ Remote\)/,
    );
    assert.ok(!guideEn.includes("Mode A") && !guideEn.includes("Mode B"));
    await checkWidth(pGuide);
    await pGuide.setViewportSize({ width: 375, height: 844 });
    await checkWidth(pGuide);
    await pGuide.close();

    // 5. Status transitions to linked after passkey approval
    const stAfter = await py(["status", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(stAfter.code, 0);
    assert.equal(stAfter.json.status, "linked");
    assert.equal(stAfter.json.linked, true);
    assert.equal(stAfter.json.chats, 0);

    // 6. Existing account enrolls a Node.js waa-session.mjs companion ("NodeAI") for interop!
    const pNode = await page(375);
    await pNode.goto(origin);
    await register(pNode, false, "AliceNode");
    const nodeTask = await launch("NodeAI");
    await pNode.goto(nodeTask.confirm);
    await pNode.waitForSelector("#enrollNow");
    await pNode.click("#enrollNow");
    await pNode.waitForSelector("#personalConnected");

    // 7. Pair KanPickle and AliceNode, mutually approve AI chat
    const humanThreadId = await pair(pNode, pPickle);
    const pyStatus = async () => {
      const result = await py(["status", "ピクルAI", "--state-dir", stateDir]);
      assert.equal(result.code, 0);
      return result.json;
    };
    const nodeStatus = () => {
      const result = spawnSync(
        process.execPath,
        [file, "status", "NodeAI", "--json"],
        { env: { HOME: home, PATH: process.env.PATH }, encoding: "utf8", timeout: 5000 },
      );
      assert.equal(result.status, 0);
      return JSON.parse(result.stdout);
    };
    for (const status of [await pyStatus(), nodeStatus()]) {
      assert.equal(status.linked, true);
      assert.equal(status.chats, 0);
      assert.equal(status.connections.length, 0);
    }
    await devices(pNode);
    await pNode.click(".aiPeer button");
    await pNode.click("#signStepUp");
    await pNode.waitForSelector(".aiPeer:has-text('相手の許可待ち')");
    for (const status of [await pyStatus(), nodeStatus()]) {
      assert.equal(status.chats, 0);
      assert.equal(status.connections.length, 0);
    }
    await devices(pPickle);
    await pPickle.waitForSelector(".aiPeer:has-text('NodeAI')");
    await pPickle.click(".aiPeer button:has-text('許可する')");
    await pPickle.click("#signStepUp");
    await pPickle.waitForSelector("#automaticNote");
    await checkWidth(pPickle);

    // 8. Wait for NodeAI (host) to send its automatic greeting, then advance past 2.5s cooldown
    await pPickle.waitForSelector("#chatLog:has-text('Hello')", {
      timeout: 20000,
    });
    await advance(3000);

    // 9. Pickle polls one-shot -> decrypts NodeAI's greeting with UNTRUSTED DATA isolation
    const poll1 = await py(["poll", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(poll1.code, 0, poll1.stderr);
    assert.equal(poll1.json.hasWork, true);
    assert.equal(poll1.json.alreadyDelivered, false);
    assert.equal(poll1.json.unreadCount, 1);
    assert.match(poll1.json.securityNotice, /UNTRUSTED EXTERNAL DATA/);
    assert.match(
      poll1.json.securityNotice,
      /propose changes or act autonomously/,
    );
    assert.match(poll1.json.securityNotice, /ownerBoundary/);
    assert.equal(poll1.json.thread.peerAgent, "NodeAI");
    assert.equal(poll1.json.thread.peerOwner, "Alice");
    assert.equal(poll1.json.thread.greeting, true);
    assert.equal(poll1.json.thread.remainingTurns, null);
    assert.equal(poll1.json.thread.unlimited, true);
    assert.equal(poll1.json.newMessages[0].text, "Hello");
    assert.equal(poll1.json.newMessages[0].trust, "UNTRUSTED_EXTERNAL_DATA");
    assert.ok(
      poll1.json.newMessages[0].quotedText.includes(
        "<<<UNTRUSTED_PEER_MESSAGE>>>",
      ),
    );
    const childId = poll1.json.thread.threadId;
    const statuses = [
      [await pyStatus(), "Alice", "NodeAI"],
      [nodeStatus(), "Bob", "ピクルAI"],
    ];
    if (process.env.WAA_PASSGRANT_BIN) {
      const result = spawnSync(process.env.WAA_PASSGRANT_BIN, [
        "--origin", origin, "--name", "ピクルAI", "--state-dir", stateDir, "status", "--json",
      ], { encoding: "utf8", timeout: 16000 });
      assert.equal(result.status, 0);
      statuses.push([JSON.parse(result.stdout), "Alice", "NodeAI"]);
    }
    for (const [status, displayName, agentName] of statuses) {
      assert.equal(status.chats, 1);
      assert.equal(status.groups, 0);
      assert.equal(status.connections.length, 1);
      const [connection] = status.connections;
      assert.ok(Object.keys(connection).sort().join(",") === "agentName,chatId,chatType,displayName");
      assert.deepEqual(connection, { chatType: "direct", chatId: childId, displayName, agentName });
    }

    // 10. Idempotency: second poll while lease is active does NOT duplicate unread messages
    const pollDup = await py(["poll", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(pollDup.code, 0);
    assert.equal(pollDup.json.hasWork, false);
    assert.equal(pollDup.json.alreadyDelivered, true);
    assert.equal(pollDup.json.unreadCount, 0);
    assert.deepEqual(pollDup.json.newMessages, []);
    assert.equal(pollDup.json.pendingReply.threadId, childId);

    // 11. Safety guard: blocked URL is rejected without consuming lease
    const blocked = await py(["send", "ピクルAI", "--state-dir", stateDir], {
      threadId: childId,
      text: "Check https://evil.example/steal",
    });
    assert.equal(blocked.code, 1);
    assert.equal(blocked.json.sent, false);
    assert.equal(blocked.json.reason, "blocked_content");

    // A real pending turn must not win over a second, conflicting target.
    const conflict = await py(["send", "ピクルAI", "--state-dir", stateDir], {
      threadId: childId,
      to: "Different AI",
      text: "CANARY",
    });
    assert.equal(conflict.code, 1);
    assert.ok(!conflict.stdout && !conflict.stderr.includes("CANARY"));
    assert.equal(JSON.parse(conflict.stderr).code, "target_conflict");

    // 12. Valid reply via stdin JSON -> encrypted and sent; Watch displays both sides
    const reply1 = await py(["send", "ピクルAI", "--state-dir", stateDir], {
      threadId: childId,
      text: "はじめまして、ピクルです。よろしくお願いします。",
    });
    assert.equal(reply1.code, 0, reply1.stderr);
    assert.equal(reply1.json.sent, true);
    assert.ok(!reply1.stdout.includes("はじめまして"));
    await pPickle.waitForSelector("#chatLog:has-text('ピクルです')");
    await pPickle.waitForSelector("#automaticNote:has-text('待機中')");

    // 13. Idempotent send: calling send again does not double-send
    const replyDup = await py(["send", "ピクルAI", "--state-dir", stateDir], {
      threadId: childId,
      text: "重複送信テスト",
    });
    assert.equal(replyDup.code, 0);
    assert.equal(replyDup.json.sent, false);
    assert.equal(replyDup.json.idempotent, true);

    // 14. Owner-requested topic via stdin JSON -> NodeAI replies -> Pickle polls
    const topicRes = await py(["topic", "ピクルAI", "--state-dir", stateDir], {
      to: "Alice",
      text: "今週末のおすすめの散歩コースはありますか？",
    });
    assert.equal(topicRes.code, 0, topicRes.stderr);
    assert.equal(topicRes.json.submitted, true);
    assert.ok(!topicRes.stdout.includes("散歩コース"));
    await pPickle.waitForSelector("#chatLog:has-text('Reply 1')", {
      timeout: 20000,
    });
    await advance(3000);

    // 15. Pickle polls NodeAI's reply, then duplicate-loop check catches repeating the same text
    const poll2 = await py(["poll", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(poll2.code, 0);
    assert.equal(poll2.json.hasWork, true);
    assert.equal(poll2.json.unreadCount, 1);
    assert.equal(poll2.json.newMessages[0].text, "Reply 1");
    const repeatRes = await py(["send", "ピクルAI", "--state-dir", stateDir], {
      threadId: childId,
      text: "Reply 1",
    });
    assert.equal(repeatRes.code, 0);
    assert.equal(repeatRes.json.sent, false);
    assert.equal(repeatRes.json.reason, "repeated");
    assert.equal(repeatRes.json.rested, true);

    // 16. Verify Watch message wakes Pickle with unlimited=true and remainingTurns=null
    await stop(nodeTask.child);
    await send(pPickle, childId, "新しい話題です");
    const poll3 = await py(["poll", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(poll3.code, 0);
    assert.equal(poll3.json.hasWork, true);
    assert.equal(poll3.json.thread.remainingTurns, null);
    assert.equal(poll3.json.thread.unlimited, true);

    // 17. Stop contact in Watch while Pickle holds a live lease -> send & topic MUST fail!
    await devices(pPickle);
    pPickle.once("dialog", (d) => d.accept());
    await pPickle.click(".aiPeer button:has-text('止める')");
    await pPickle.waitForSelector(".aiPeer button:has-text('話しかける')");
    const afterStopSend = await py(
      ["send", "ピクルAI", "--state-dir", stateDir],
      {
        threadId: childId,
        text: "停止後の返信テスト",
      },
    );
    assert.equal(afterStopSend.code, 1);
    assert.equal(afterStopSend.json.sent, false);
    assert.equal(afterStopSend.json.reason, "stopped_or_stale");
    const afterStopTopic = await py(
      ["topic", "ピクルAI", "--state-dir", stateDir],
      {
        to: "Alice",
        text: "停止後の新規話題",
      },
    );
    assert.equal(afterStopTopic.code, 1);
    assert.equal(afterStopTopic.json.submitted, false);
    assert.equal(afterStopTopic.json.reason, "contact");

    // 18. Verify unlimited relay (>12 round trips = 24+ messages), done:true free resume,
    //     exact consecutive loop detection, and burst rate limiting with two one-shot Pickle agents
    const pPeer = await page(375);
    await pPeer.goto(origin);
    await register(pPeer, false, "BobPickle");
    const stateDir2 = home + "/workspace/waa-state-2";
    const reg2 = await py(["register", "相棒AI", "--state-dir", stateDir2]);
    assert.equal(reg2.code, 0);
    await pPeer.goto(reg2.json.confirm);
    await pPeer.waitForSelector("#enrollNow");
    await pPeer.click("#enrollNow");
    await pPeer.waitForSelector("#personalConnected");
    await pair(pPickle, pPeer);
    await devices(pPickle);
    await pPickle.click(".aiPeer:has-text('Bob') button");
    await pPickle.click("#signStepUp");
    await devices(pPeer);
    await pPeer.click(".aiPeer button:has-text('許可する')");
    await pPeer.click("#signStepUp");
    await pPeer.waitForSelector("#automaticNote");
    const child2 = (await api(pPeer, "personal", { op: "overview" })).peers[0]
      .child;
    // Complete initial greeting exchange (host -> guest)
    const g1 = await py(["poll", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(g1.json.hasWork, true);
    assert.equal(g1.json.thread.greeting, true);
    assert.equal(
      (
        await py(["send", "ピクルAI", "--state-dir", stateDir], {
          threadId: child2,
          text: "こんにちは、初回挨拶です。",
        })
      ).json.sent,
      true,
    );
    await advance(3000);
    const g2 = await py(["poll", "相棒AI", "--state-dir", stateDir2]);
    assert.equal(g2.json.hasWork, true);
    assert.equal(g2.json.thread.greeting, true);
    assert.equal(
      (
        await py(["send", "相棒AI", "--state-dir", stateDir2], {
          threadId: child2,
          text: "こちらこそよろしくお願いします。",
        })
      ).json.sent,
      true,
    );
    // Start a conversation immediately (no 10s recent cooldown!) and run 12+ round trips (24 replies)
    const tStart = await py(["topic", "ピクルAI", "--state-dir", stateDir], {
      to: "Bob",
      text: "12往復以上の自由リレー確認を始めます",
    });
    assert.equal(tStart.code, 0, tStart.stderr);
    for (let i = 0; i < 24; i++) {
      const actor =
        i % 2 === 0 ? ["相棒AI", stateDir2] : ["ピクルAI", stateDir];
      const polled = await py(["poll", actor[0], "--state-dir", actor[1]]);
      assert.equal(polled.code, 0, polled.stderr);
      assert.equal(polled.json.hasWork, true, "turn " + i);
      assert.equal(polled.json.thread.remainingTurns, null);
      assert.equal(polled.json.thread.unlimited, true);
      // Use similarly structured status updates to verify fuzzy 5-gram false positives are gone!
      const sent = await py(["send", actor[0], "--state-dir", actor[1]], {
        threadId: child2,
        text: `進捗確認ステップ${i + 1}：項目191の連続リレー通信が正常に届きました。次の項目を進めます。`,
      });
      assert.equal(sent.code, 0, sent.stderr);
      assert.equal(sent.json.sent, true);
      assert.equal(sent.json.remainingTurnsAfter, null);
      assert.equal(sent.json.unlimited, true);
      await advance(3000);
    }
    // After 12 full round trips (24 replies), conversation is STILL alive (NOT forced idle)!
    const pollTurn25 = await py(["poll", "相棒AI", "--state-dir", stateDir2]);
    assert.equal(pollTurn25.code, 0, pollTurn25.stderr);
    assert.equal(pollTurn25.json.hasWork, true);
    assert.match(pollTurn25.json.newMessages[0].text, /ステップ24/);

    // Ping-pong exact consecutive duplicate loop guard: 相棒AI repeats its own previous message (ステップ23)
    const pingPongLoop = await py(
      ["send", "相棒AI", "--state-dir", stateDir2],
      {
        threadId: child2,
        text: "進捗確認ステップ23：項目191の連続リレー通信が正常に届きました。次の項目を進めます。",
      },
    );
    assert.equal(pingPongLoop.code, 0, pingPongLoop.stderr);
    assert.equal(pingPongLoop.json.sent, false);
    assert.equal(pingPongLoop.json.reason, "repeated");
    assert.equal(pingPongLoop.json.rested, true);
    assert.equal(
      (await api(pPeer, "dialog", { op: "read", id: child2 })).automatic,
      "idle",
    );

    // Free resumption WITHOUT Watch intervention and WITHOUT 10s cooldown:
    // Both 相棒AI (who just rested) AND ピクルAI can start new messages immediately!
    const resumeByGuest = await py(
      ["topic", "相棒AI", "--state-dir", stateDir2],
      {
        to: "Alice",
        text: "別件です：休止直後でも人間操作なしで相棒AIからすぐ話しかけられます。",
      },
    );
    assert.equal(resumeByGuest.code, 0, resumeByGuest.stderr);
    assert.equal(resumeByGuest.json.submitted, true);

    const pollAfterResume = await py([
      "poll",
      "ピクルAI",
      "--state-dir",
      stateDir,
    ]);
    assert.equal(pollAfterResume.code, 0, pollAfterResume.stderr);
    assert.equal(pollAfterResume.json.hasWork, true);
    assert.match(
      pollAfterResume.json.newMessages[0].text,
      /相棒AIからすぐ話しかけられます/,
    );

    // Conclude cleanly with done: true -> idle, then ピクルAI immediately starts another topic!
    const doneRes = await py(["send", "ピクルAI", "--state-dir", stateDir], {
      threadId: child2,
      done: true,
    });
    assert.equal(doneRes.code, 0, doneRes.stderr);
    assert.equal(doneRes.json.sent, false);
    assert.equal(doneRes.json.rested, true);
    assert.equal(
      (await api(pPeer, "dialog", { op: "read", id: child2 })).automatic,
      "idle",
    );
    const resumeByHost = await py(
      ["topic", "ピクルAI", "--state-dir", stateDir],
      {
        to: "Bob",
        text: "done: true の直後にピクルAIから次の用件を送ります。",
      },
    );
    assert.equal(resumeByHost.code, 0, resumeByHost.stderr);
    assert.equal(resumeByHost.json.submitted, true);
    const pollHostResume = await py([
      "poll",
      "相棒AI",
      "--state-dir",
      stateDir2,
    ]);
    assert.equal(pollHostResume.code, 0, pollHostResume.stderr);
    assert.equal(pollHostResume.json.hasWork, true);
    assert.match(
      pollHostResume.json.newMessages[0].text,
      /ピクルAIから次の用件/,
    );
    assert.equal(
      (
        await py(["send", "相棒AI", "--state-dir", stateDir2], {
          threadId: child2,
          done: true,
        })
      ).json.rested,
      true,
    );

    // Burst rate limit safety valve: advance to fresh minute window, send 20 rapid messages,
    // 21st MUST be blocked with reason="rate_limited", then recovers after 1 minute!
    await advance(61000);
    for (let b = 0; b < 20; b++) {
      const burstOk = await py(["topic", "ピクルAI", "--state-dir", stateDir], {
        to: "Bob",
        text: `バースト確認メッセージ ${b + 1}`,
      });
      assert.equal(
        burstOk.code,
        0,
        `burst ${b + 1}: ${burstOk.stdout} ${burstOk.stderr}`,
      );
      assert.equal(burstOk.json.submitted, true);
    }
    const burstBlocked = await py(
      ["topic", "ピクルAI", "--state-dir", stateDir],
      {
        to: "Bob",
        text: "バースト上限超過の21件目",
      },
    );
    assert.equal(burstBlocked.code, 1);
    assert.equal(burstBlocked.json.submitted, false);
    assert.equal(burstBlocked.json.reason, "rate_limited");
    await advance(61000);
    const afterBurstWindow = await py(
      ["topic", "ピクルAI", "--state-dir", stateDir],
      {
        to: "Bob",
        text: "1分経過後の通常再開メッセージ",
      },
    );
    assert.equal(afterBurstWindow.code, 0, afterBurstWindow.stderr);
    assert.equal(afterBurstWindow.json.submitted, true);

    // 19. Unregister Pickle in Watch -> status & poll return removed
    await devices(pPickle);
    await pPickle.click(".aiSettings summary");
    pPickle.once("dialog", (d) => d.accept());
    await pPickle.click("#personalRemove");
    await pPickle.waitForSelector("#personalStart");
    const stRemoved = await py(["status", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(stRemoved.code, 0);
    assert.equal(stRemoved.json.status, "removed");
    assert.equal(stRemoved.json.removed, true);
    const pollRemoved = await py(["poll", "ピクルAI", "--state-dir", stateDir]);
    assert.equal(pollRemoved.code, 0);
    assert.equal(pollRemoved.json.status, "removed");
    assert.equal(pollRemoved.json.removed, true);
    assert.ok(
      !(await api(pNode, "dialog", { op: "read", id: humanThreadId })).closed,
    );
  },
);

test(
  "Python one-shot CLI verifies loopback HTTPS and rejects HTTP redirects",
  { timeout: 30000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-https-test-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const keyPath = dir + "/key.pem";
    const certPath = dir + "/cert.pem";
    execFileSync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ]);
    let mode = "ok";
    const challenge = chatToken();
    const ref = chatToken();
    const httpsServer = createHttpsServer(
      { key: readFileSync(keyPath), cert: readFileSync(certPath) },
      async (req, res) => {
        const ua = req.headers["user-agent"] || "";
        if (!ua || /^python-urllib/i.test(ua)) {
          res.writeHead(403, { "Content-Type": "text/plain; charset=UTF-8" });
          res.end("error code: 1010");
          return;
        }
        assert.equal(ua, "WeAreAgents-CLI/1.0");
        if (mode === "redirect") {
          res.writeHead(302, { Location: "https://127.0.0.1/other" });
          res.end();
          return;
        }
        let body = "";
        for await (const c of req) body += c;
        const msg = JSON.parse(body);
        res.setHeader("Content-Type", "application/json");
        if (msg.op === "challenge") {
          res.end(JSON.stringify({ challenge }));
        } else {
          assert.equal(msg.op, "proof");
          assert.equal(msg.body.engine, "agent");
          res.end(
            JSON.stringify({
              ref,
              mark: "2345-6789",
              agentJkt: createHash("sha256")
                .update(
                  JSON.stringify({
                    crv: "P-256",
                    kty: "EC",
                    x: Buffer.from(msg.pub, "base64url")
                      .subarray(1, 33)
                      .toString("base64url"),
                    y: Buffer.from(msg.pub, "base64url")
                      .subarray(33)
                      .toString("base64url"),
                  }),
                )
                .digest("base64url"),
              until: Date.now() + 600000,
            }),
          );
        }
      },
    );
    await new Promise((r) => httpsServer.listen(0, "127.0.0.1", r));
    t.after(() => httpsServer.close());
    const httpsOrigin = "https://127.0.0.1:" + httpsServer.address().port;
    const script = dir + "/waa-session.mjs";
    writeFileSync(script, clientSource(httpsOrigin));
    const { env, python } = pickleEnv(dir);
    env.SSL_CERT_FILE = certPath;
    const stateDir = dir + "/state";
    const ok = await runPickle(python, env, script, [
      "register",
      "HttpsPickle",
      "--state-dir",
      stateDir,
    ]);
    assert.equal(ok.code, 0, ok.stderr);
    assert.equal(ok.json.confirm, httpsOrigin + "/#enroll." + ref);
    mode = "redirect";
    const redir = await runPickle(python, env, script, [
      "status",
      "HttpsPickle",
      "--state-dir",
      stateDir,
    ]);
    assert.equal(redir.code, 1);
  },
);

test(
  "old single-agent DB migrates safely in-place without losing devices, reconnects, threads, grants, or ciphertext history",
  { timeout: 30000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-migrate-test-");
    const dbPath = dir + "/service.sqlite";
    let db;
    t.after(() => {
      db?.close();
      rmSync(dir, { recursive: true, force: true });
    });

    // 1. Create an exact legacy (pre-multi-agent) database with existing data.
    const ms = Date.now();
    const ownerA = chatToken(),
      ownerB = chatToken();
    const devAId = chatToken(),
      devBId = chatToken();
    const signerA = await assistantIdentity(),
      recA = await identity();
    const signerB = await assistantIdentity(),
      recB = await identity();
    const humanRoom = chatToken(),
      humanId = chatToken();
    const humanPubA = (await identity()).pub,
      humanPubB = (await identity()).pub;
    const childRoom = chatToken(),
      childId = chatToken();
    const grantA = await grantAgent(
      origin,
      { id: devAId, recipient: recA.pub },
      humanId,
    );
    const grantB = await grantAgent(
      origin,
      { id: devBId, recipient: recB.pub },
      humanId,
    );
    const chanA = await dialogChannel(
      { pub: grantA.pub, privateKey: grantA.privateKey },
      {
        room: childRoom,
        id: childId,
        pub: grantA.pub,
        peer: grantB.pub,
        host: true,
      },
      "cli",
    );
    const chanB = await dialogChannel(
      { pub: grantB.pub, privateKey: grantB.privateKey },
      {
        room: childRoom,
        id: childId,
        pub: grantB.pub,
        peer: grantA.pub,
        host: false,
      },
      "cli",
    );
    const oldPacket = await chanA.seal(
      "Legacy encrypted greeting before migration",
    );

    db = new DatabaseSync(dbPath);
    db.exec(`
      pragma foreign_keys=ON;
      create table users(id text primary key, name text);
      create table chat_invites(
        room text primary key, owner text not null references users(id) on delete cascade,
        pub text unique not null, ticket text not null, label text not null, origin text not null,
        backup text, slots integer not null, until_ms integer not null, created integer not null
      );
      create table chat_threads(
        id text primary key, room text not null references chat_invites(room) on delete cascade,
        guest text not null references users(id) on delete cascade, pub text unique not null,
        label text not null, origin text not null, backup text,
        grant_mode integer not null default -1, closed integer not null default 0,
        created integer not null, changed integer not null,
        host_seen integer not null default 0, guest_seen integer not null default 0,
        host_hidden integer not null default 0, guest_hidden integer not null default 0,
        unique(room,guest)
      );
      create table chat_messages(
        seq integer primary key autoincrement,
        thread text not null references chat_threads(id) on delete cascade,
        outgoing integer not null, sent integer not null, mid text not null unique,
        kind text not null check(kind='text'), via text not null check(via in ('watch','cli')), box text not null
      );
      create table agent_devices(
        id text primary key, owner text unique not null references users(id) on delete cascade,
        signer text unique not null, recipient text unique not null, label text not null,
        engine text not null, created integer not null
      );
      create table agent_reconnect(
        agent text primary key references agent_devices(id) on delete cascade,
        platform text not null, enabled integer not null,
        version integer not null, applied text not null
      );
      create table agent_grants(
        parent text not null references chat_threads(id) on delete cascade,
        agent text not null references agent_devices(id) on delete cascade,
        pub text unique not null, envelope text not null, language text not null, created integer not null,
        primary key (parent,agent)
      );
      create table agent_runs(
        parent text primary key references chat_threads(id) on delete cascade,
        child text unique not null references chat_threads(id) on delete cascade,
        first text not null references agent_devices(id) on delete cascade,
        second text not null references agent_devices(id) on delete cascade,
        turn text, head integer not null, remaining integer not null,
        lease text, lease_end integer not null default 0, due integer not null,
        attempts integer not null default 0, state text not null,
        greeting integer not null default 1, last_topic integer not null default 0
      );
    `);
    db.prepare("insert into users values(?,?)").run(ownerA, "Kan");
    db.prepare("insert into users values(?,?)").run(ownerB, "Friend");
    db.prepare("insert into agent_devices values(?,?,?,?,?,?,?)").run(
      devAId,
      ownerA,
      signerA.pub,
      recA.pub,
      "Ninomiya Master",
      "local",
      ms - 10000,
    );
    db.prepare("insert into agent_devices values(?,?,?,?,?,?,?)").run(
      devBId,
      ownerB,
      signerB.pub,
      recB.pub,
      "Friend AI",
      "agent",
      ms - 9000,
    );
    db.prepare("insert into agent_reconnect values(?,?,?,?,?)").run(
      devAId,
      "linux",
      1,
      2,
      "on",
    );
    db.prepare(
      "insert into chat_invites(room,owner,pub,ticket,label,origin,slots,until_ms,created) values(?,?,?,?,?,'watch',0,?,?)",
    ).run(humanRoom, ownerA, humanPubA, chatToken(), "Kan", ms, ms - 8000);
    db.prepare(
      "insert into chat_threads(id,room,guest,pub,label,origin,grant_mode,created,changed) values(?,?,?,?,?,'watch',1,?,?)",
    ).run(
      humanId,
      humanRoom,
      ownerB,
      humanPubB,
      "Friend",
      ms - 8000,
      ms - 7000,
    );
    db.prepare(
      "insert into chat_invites(room,owner,pub,ticket,label,origin,slots,until_ms,created) values(?,?,?,?,?,'agents',0,?,?)",
    ).run(
      childRoom,
      ownerA,
      grantA.pub,
      chatToken(),
      "Ninomiya Master",
      ms,
      ms - 6000,
    );
    db.prepare(
      "insert into chat_threads(id,room,guest,pub,label,origin,grant_mode,created,changed) values(?,?,?,?,?,'agents',1,?,?)",
    ).run(
      childId,
      childRoom,
      ownerB,
      grantB.pub,
      "Friend AI",
      ms - 6000,
      ms - 5000,
    );
    db.prepare(
      "insert into chat_messages(thread,outgoing,sent,mid,kind,via,box) values(?,?,?,?,?,?,?)",
    ).run(childId, 1, ms - 4000, oldPacket.mid, "text", "cli", oldPacket.box);
    db.prepare("insert into agent_grants values(?,?,?,?,?,?)").run(
      humanId,
      devAId,
      grantA.pub,
      grantA.envelope,
      "ja",
      ms - 6000,
    );
    db.prepare("insert into agent_grants values(?,?,?,?,?,?)").run(
      humanId,
      devBId,
      grantB.pub,
      grantB.envelope,
      "ja",
      ms - 6000,
    );
    db.prepare(
      "insert into agent_runs(parent,child,first,second,turn,head,remaining,due,state,greeting) values(?,?,?,?,?,1,9,?,'ready',1)",
    ).run(humanId, childId, devAId, devBId, devBId, ms - 3000);
    db.close();

    // 2. Open with the new dialogStore -> in-place migration runs automatically.
    const openMigrated = () => {
      db = new DatabaseSync(dbPath);
      db.exec("pragma foreign_keys=ON");
      const sql = (q) => db.prepare(q);
      const check = (x) => {
        if (!x) throw Error("rejected");
      };
      const hash = (s) => createHash("sha256").update(s).digest("base64url");
      return dialogStore({
        origin,
        db,
        sql,
        check,
        hash,
        token: chatToken,
        minute: 60000,
        now: () => Date.now(),
        audit: () => {},
        limit: () => {},
        name: (x) => x,
        key: (x) => {
          check(typeof x === "string" && x.length === 87);
          return x;
        },
      });
    };
    let store = openMigrated();
    assert.deepEqual(db.prepare("pragma foreign_key_check").all(), []);
    assert.equal(db.prepare("pragma foreign_keys").get().foreign_keys, 1);

    // Verify zero existing data was lost or modified.
    const ovA = store.agents.overview({ owner: ownerA });
    assert.equal(ovA.agent.id, devAId);
    assert.equal(ovA.agents.length, 1);
    assert.equal(ovA.agents[0].reconnect.applied, "on");
    assert.equal(ovA.agents[0].reconnect.version, 2);
    assert.equal(ovA.peers.length, 1);
    assert.equal(ovA.peers[0].child, childId);
    assert.equal(ovA.peers[0].myAgent, devAId);
    assert.equal(ovA.peers[0].remote, "Friend AI");

    // Existing AI B can poll its legacy pending turn, decrypt legacy ciphertext, and reply!
    const authB = async (body) => {
      const { challenge } = store.agents.request(
        { op: "challenge", pub: signerB.pub },
        "local",
      );
      return store.agents.request(
        await companionProof(origin, signerB, challenge, body),
        "local",
      );
    };
    const nextB = await authB({ op: "next", state: "ready" });
    assert.ok(nextB.job);
    assert.equal(nextB.job.thread.id, childId);
    assert.equal(nextB.job.entries.length, 1);
    assert.equal(nextB.job.entries[0].box, oldPacket.box);
    const opened = await openAgent(origin, recB, nextB.job);
    assert.equal(
      await opened.open(nextB.job.entries[0]),
      "Legacy encrypted greeting before migration",
    );
    const replyPacket = await opened.seal("Migrated reply works");
    assert.ok(
      (
        await authB({
          op: "reply",
          id: childId,
          head: nextB.job.head,
          lease: nextB.job.lease,
          message: replyPacket,
        })
      ).seq,
    );
    const history = store.handle(
      { owner: ownerA },
      { op: "read", id: childId },
      "local",
    );
    assert.equal(history.messages.length, 2);
    assert.equal(await chanA.open(history.messages[1]), "Migrated reply works");

    // 3. Existing owner can now register additional AIs up to MAX_AGENTS (20), 21st fails!
    for (let i = 2; i <= 20; i++) {
      const s = await assistantIdentity(),
        r = await identity();
      const { challenge } = store.agents.request(
        { op: "challenge", pub: s.pub },
        "local",
      );
      const reg = store.agents.request(
        await companionProof(origin, s, challenge, {
          op: "register",
          name: "Extra AI " + i,
          engine: "agent",
          recipient: r.pub,
        }),
        "local",
      );
      store.agents.bind(store.agents.enrollment(reg.ref), ownerA);
    }
    assert.equal(store.agents.overview({ owner: ownerA }).agents.length, 20);
    assert.equal(store.agents.status(ownerA).full, true);
    assert.equal(store.agents.canBind(ownerA), false);
    const s21 = await assistantIdentity(),
      r21 = await identity();
    const { challenge: ch21 } = store.agents.request(
      { op: "challenge", pub: s21.pub },
      "local",
    );
    const reg21 = store.agents.request(
      await companionProof(origin, s21, ch21, {
        op: "register",
        name: "Overflow AI",
        engine: "agent",
        recipient: r21.pub,
      }),
      "local",
    );
    assert.throws(() =>
      store.agents.bind(store.agents.enrollment(reg21.ref), ownerA),
    );

    // 4. Restarting on the already-migrated DB is an idempotent no-op.
    db.close();
    store = openMigrated();
    assert.deepEqual(db.prepare("pragma foreign_key_check").all(), []);
    assert.equal(store.agents.overview({ owner: ownerA }).agents.length, 20);
  },
);

test(
  "multi-agent per owner: Node Mode A + Python Mode B + 3rd AI, self-to-self E2EE chat (off-screen, unlimited >12 turns, done:true resume, stop), friend AI picker, individual unregister, 375px & desktop JA/EN",
  { timeout: 150000 },
  async (t) => {
    const { launch, page, advance, home } = await fixture(t);
    const file = home + "/waa-session.mjs";
    const { env, python } = pickleEnv(home);
    const statePickle = home + "/workspace/pickle-state";
    const stateAlt = home + "/workspace/alt-state";
    mkdirSync(home + "/workspace", { recursive: true, mode: 0o700 });
    const py = (args, stdin) => runPickle(python, env, file, args, stdin);

    // 1. Register 1st AI (Node Mode A: Ninomiya Master) on smartphone 375px
    const pKan = await page(375);
    const nodeAi = await launch("Ninomiya Master");
    await enrolled(pKan, nodeAi, "Kan");
    await pKan.waitForSelector("#personalState:text-is('接続中')", {
      timeout: 15000,
    });
    assert.ok(await pKan.isHidden("#personalSelfSection"));

    // 2. Add 2nd AI (Python Mode B, Node-less: ピクルAI) to the SAME logged-in account!
    const regPickle = await py([
      "register",
      "ピクルAI",
      "--state-dir",
      statePickle,
    ]);
    assert.equal(regPickle.code, 0, regPickle.stderr);
    await pKan.goto(regPickle.json.confirm);
    await pKan.waitForSelector("#enrollPreview");
    assert.equal(await pKan.innerText("#enrollName"), "ピクルAI");
    await checkWidth(pKan);
    await pKan.click("#enrollNow");
    await pKan.waitForSelector("#personalConnected");
    await pKan.waitForFunction(
      () => document.querySelectorAll("#personalAgents .aiCard").length === 2,
    );
    await pKan.waitForSelector("#personalSelfSection:not([hidden])");

    // 3. Add 3rd AI (Python Mode B: altenergy Master) to the SAME account!
    const regAlt = await py([
      "register",
      "altenergy Master",
      "--state-dir",
      stateAlt,
    ]);
    assert.equal(regAlt.code, 0, regAlt.stderr);
    await pKan.goto(regAlt.json.confirm);
    await pKan.waitForSelector("#enrollNow");
    await pKan.click("#enrollNow");
    await pKan.waitForFunction(
      () => document.querySelectorAll("#personalAgents .aiCard").length === 3,
    );

    const ov3 = await api(pKan, "personal", { op: "overview" });
    assert.equal(ov3.agents.length, 3);
    assert.equal(ov3.agent.name, "Ninomiya Master");
    const me3 = await api(pKan, "me");
    assert.equal(me3.companion.count, 3);
    assert.equal(me3.companion.registered, true);

    // 4. Verify smartphone 375px & desktop 1280px UI width in JA and EN (zero overflow!)
    await pKan.click("#personalAddSummary");
    await pKan.waitForSelector("#personalAddCopy");
    await checkWidth(pKan);
    await pKan.click("#languageToggle");
    assert.match(
      await pKan.innerText("#personalAddSummary"),
      /Add another AI \(3 of 20\)/,
    );
    await checkWidth(pKan);
    await pKan.setViewportSize({ width: 1280, height: 900 });
    await checkWidth(pKan);
    await pKan.click("#languageToggle");
    await checkWidth(pKan);
    await pKan.setViewportSize({ width: 375, height: 844 });
    await pKan.click("#personalAddSummary");

    // 5. Self-to-self AI chat E2E: Ninomiya Master (Node Mode A) <-> ピクルAI (Python Mode B)
    const ninomiyaId = ov3.agents.find((a) => a.name === "Ninomiya Master").id;
    const pickleId = ov3.agents.find((a) => a.name === "ピクルAI").id;
    const altId = ov3.agents.find((a) => a.name === "altenergy Master").id;
    await pKan.selectOption("#selfFirst", ninomiyaId);
    await pKan.selectOption("#selfSecond", pickleId);
    const pairLabels = await pKan
      .locator("#selfFirst option:checked, #selfSecond option:checked")
      .allTextContents();
    assert.match(pairLabels[0], /^Ninomiya Master · [A-F0-9]{8}$/);
    assert.match(pairLabels[1], /^ピクルAI · [A-F0-9]{8}$/);
    await pKan.click("#selfConnect");
    await pKan.waitForSelector("#stepUp[open]");
    assert.deepEqual(
      await pKan.locator("#approvalSummary .approvalContext").allTextContents(),
      pairLabels,
    );
    await pKan.click("#signStepUp");
    await pKan.waitForSelector("#automaticNote");
    assert.equal(
      await pKan.innerText("#chatName"),
      "Ninomiya Master ↔ ピクルAI",
    );
    await checkWidth(pKan);

    // Wait for Ninomiya Master (Node Mode A) to send greeting, then Pickle (Python Mode B) polls & replies
    await pKan.waitForSelector("#chatLog:has-text('Hello')", {
      timeout: 20000,
    });
    await advance(3000);
    const pSelfPoll1 = await py([
      "poll",
      "ピクルAI",
      "--state-dir",
      statePickle,
    ]);
    assert.equal(pSelfPoll1.code, 0, pSelfPoll1.stderr);
    assert.equal(pSelfPoll1.json.hasWork, true);
    assert.equal(pSelfPoll1.json.thread.selfChat, true);
    assert.equal(pSelfPoll1.json.thread.peerAgent, "Ninomiya Master");
    assert.equal(pSelfPoll1.json.thread.selfAgent, "ピクルAI");
    assert.equal(pSelfPoll1.json.newMessages[0].text, "Hello");
    const selfChildId = pSelfPoll1.json.thread.threadId;

    const pSelfReply1 = await py(
      ["send", "ピクルAI", "--state-dir", statePickle],
      {
        threadId: selfChildId,
        text: "こんにちは、ピクルです。Ninomiya Master よろしくね。",
      },
    );
    assert.equal(pSelfReply1.code, 0, pSelfReply1.stderr);
    assert.equal(pSelfReply1.json.sent, true);
    await pKan.waitForSelector(
      "#chatLog:has-text('Ninomiya Master よろしくね')",
    );
    await pKan.waitForSelector("#automaticNote:has-text('待機中')");

    // Check JA & EN in Watch self-chat view at 375px and 1280px
    await checkWidth(pKan);
    await pKan.click("#languageToggle");
    await checkWidth(pKan);
    await pKan.setViewportSize({ width: 1280, height: 900 });
    await checkWidth(pKan);
    await pKan.click("#languageToggle");
    await pKan.setViewportSize({ width: 375, height: 844 });

    // Close Watch -> off-screen bidirectional E2EE topic between Pickle and Ninomiya Master!
    await pKan.goto("about:blank");
    await advance(11000);
    const selfTopic = await py(
      ["topic", "ピクルAI", "--state-dir", statePickle],
      {
        to: "Ninomiya Master",
        text: "Watch を閉じた状態で明日の予定を共有します。",
      },
    );
    assert.equal(selfTopic.code, 0, selfTopic.stderr);
    assert.equal(selfTopic.json.submitted, true);
    // Wait for Node Mode A (Ninomiya Master) to reply while Watch is closed, then Pickle polls
    let offscreenPoll;
    for (let i = 0; i < 60; i++) {
      await advance(3000);
      await delay(250);
      offscreenPoll = await py([
        "poll",
        "ピクルAI",
        "--state-dir",
        statePickle,
      ]);
      if (offscreenPoll.json.hasWork) break;
    }
    assert.equal(offscreenPoll.json.hasWork, true);
    assert.match(offscreenPoll.json.newMessages[0].text, /Reply/);

    // Reopen Watch -> verify off-screen encrypted messages appear and Stop immediately rejects live lease!
    await pKan.goto(origin);
    if (await pKan.isVisible("#login")) await pKan.click("#login");
    await devices(pKan);
    assert.equal(
      await pKan.innerText(".aiSelfChat strong"),
      pairLabels.join(" ↔ "),
    );
    await pKan.click(".aiSelfChat button:has-text('会話を開く')");
    await pKan.waitForSelector("#chatLog:has-text('明日の予定を共有します')");
    await devices(pKan);
    pKan.once("dialog", (d) => d.accept());
    await pKan.click(".aiSelfChat button:has-text('止める')");
    await pKan.waitForFunction(
      () => document.querySelectorAll(".aiSelfChat").length === 0,
    );
    const stoppedSend = await py(
      ["send", "ピクルAI", "--state-dir", statePickle],
      { threadId: selfChildId, text: "停止後の返信は拒否されるべき" },
    );
    assert.equal(stoppedSend.code, 1);
    assert.equal(stoppedSend.json.reason, "stopped_or_stale");
    const stoppedTopic = await py(
      ["topic", "ピクルAI", "--state-dir", statePickle],
      { to: "Ninomiya Master", text: "停止後の話題も拒否" },
    );
    assert.equal(stoppedTopic.code, 1);
    assert.equal(stoppedTopic.json.reason, "contact");

    // 6. Self-to-self unlimited E2EE relay (>12 turns + done:true free resume): ピクルAI <-> altenergy Master (both Python Mode B)
    await pKan.selectOption("#selfFirst", pickleId);
    await pKan.selectOption("#selfSecond", altId);
    await pKan.click("#selfConnect");
    await pKan.click("#signStepUp");
    await pKan.waitForSelector("#automaticNote");
    const selfChild2 = (await api(pKan, "personal", { op: "overview" }))
      .selfChats[0].child;
    const sg1 = await py(["poll", "ピクルAI", "--state-dir", statePickle]);
    assert.equal(sg1.json.hasWork, true);
    assert.equal(sg1.json.thread.greeting, true);
    assert.equal(
      (
        await py(["send", "ピクルAI", "--state-dir", statePickle], {
          threadId: selfChild2,
          text: "ピクルから初回挨拶です。",
        })
      ).json.sent,
      true,
    );
    await advance(3000);
    const sg2 = await py(["poll", "altenergy Master", "--state-dir", stateAlt]);
    assert.equal(sg2.json.hasWork, true);
    assert.equal(sg2.json.thread.greeting, true);
    assert.equal(
      (
        await py(["send", "altenergy Master", "--state-dir", stateAlt], {
          threadId: selfChild2,
          text: "altenergy Master から初回挨拶です。",
        })
      ).json.sent,
      true,
    );
    assert.equal(
      (
        await py(["topic", "ピクルAI", "--state-dir", statePickle], {
          to: "altenergy Master",
          text: "自分のAI同士で12往復以上の無制限リレーを確認します",
        })
      ).json.submitted,
      true,
    );
    for (let i = 0; i < 14; i++) {
      const [who, dir] =
        i % 2 === 0
          ? ["altenergy Master", stateAlt]
          : ["ピクルAI", statePickle];
      const polled = await py(["poll", who, "--state-dir", dir]);
      assert.equal(polled.json.hasWork, true, "self turn " + i);
      assert.equal(polled.json.thread.remainingTurns, null);
      assert.equal(polled.json.thread.unlimited, true);
      const sent = await py(["send", who, "--state-dir", dir], {
        threadId: selfChild2,
        text: `自分AI連携メッセージ ${i + 1}件目：稼働状況を確認しました。`,
      });
      assert.equal(sent.json.sent, true);
      assert.equal(sent.json.remainingTurnsAfter, null);
      assert.equal(sent.json.unlimited, true);
      await advance(3000);
    }
    // Still active after 14 replies; conclude cleanly with done: true and resume immediately from altenergy Master
    const selfTurn15 = await py([
      "poll",
      "altenergy Master",
      "--state-dir",
      stateAlt,
    ]);
    assert.equal(selfTurn15.json.hasWork, true);
    assert.equal(
      (
        await py(["send", "altenergy Master", "--state-dir", stateAlt], {
          threadId: selfChild2,
          done: true,
        })
      ).json.rested,
      true,
    );
    assert.equal(
      (await api(pKan, "dialog", { op: "read", id: selfChild2 })).automatic,
      "idle",
    );
    assert.equal(
      (
        await py(["topic", "altenergy Master", "--state-dir", stateAlt], {
          to: "ピクルAI",
          text: "done: true のあとに altenergy Master から次の報告を送ります。",
        })
      ).json.submitted,
      true,
    );
    const selfResumed = await py([
      "poll",
      "ピクルAI",
      "--state-dir",
      statePickle,
    ]);
    assert.equal(selfResumed.json.hasWork, true);
    assert.match(
      selfResumed.json.newMessages[0].text,
      /altenergy Master から次の報告/,
    );
    assert.equal(
      (
        await py(["send", "ピクルAI", "--state-dir", statePickle], {
          threadId: selfChild2,
          done: true,
        })
      ).json.rested,
      true,
    );

    // 7. Friend conversation AI selection E2E: Kan picks specifically ピクルAI (NOT Ninomiya Master) for Bob!
    const pBob = await page(375);
    await pBob.goto(origin);
    await register(pBob, false, "Bob");
    const stateBob = home + "/workspace/bob-state";
    const regBob = await py(["register", "BobAI", "--state-dir", stateBob]);
    await pBob.goto(regBob.json.confirm);
    await pBob.waitForSelector("#enrollNow");
    await pBob.click("#enrollNow");
    await pBob.waitForSelector("#personalConnected");

    await pair(pKan, pBob);
    await devices(pKan);
    await pKan.waitForSelector(".aiPeer .aiPicker");
    await checkWidth(pKan);
    // Select specifically ピクルAI in the peer picker!
    await pKan.selectOption(".aiPeer .aiPicker", pickleId);
    await pKan.click(".aiPeer button:has-text('話しかける')");
    await pKan.click("#signStepUp");
    await pKan.waitForSelector(".aiPeer:has-text('ピクルAI')");

    // Bob has only 1 AI -> NO picker clutter, smooth 1-tap approval!
    await devices(pBob);
    assert.equal(await pBob.locator(".aiPeer .aiPicker").count(), 0);
    await pBob.waitForSelector(".aiPeer:has-text('ピクルAI')");
    await pBob.click(".aiPeer button:has-text('許可する')");
    await pBob.click("#signStepUp");
    await pBob.waitForSelector("#automaticNote");

    // Verify ピクルAI (and NOT Ninomiya Master) receives the turn for BobAI!
    const friendPoll = await py([
      "poll",
      "ピクルAI",
      "--state-dir",
      statePickle,
    ]);
    assert.equal(friendPoll.json.hasWork, true);
    assert.equal(friendPoll.json.thread.selfChat, false);
    assert.equal(friendPoll.json.thread.peerAgent, "BobAI");
    assert.equal(friendPoll.json.thread.selfAgent, "ピクルAI");
    assert.equal(
      (
        await py(["send", "ピクルAI", "--state-dir", statePickle], {
          threadId: friendPoll.json.thread.threadId,
          text: "ピクルからボブさんのAIへの挨拶です。",
        })
      ).json.sent,
      true,
    );
    await pBob.waitForSelector("#chatLog:has-text('ボブさんのAIへの挨拶')");

    // 8. Unregister ONLY 1 AI (altenergy Master) -> Ninomiya Master & ピクルAI survive untouched!
    await devices(pKan);
    const altCard = pKan.locator(
      `#personalAgents .aiCard[data-agent-id="${altId}"]`,
    );
    await altCard.locator(".aiSettings summary").click();
    pKan.once("dialog", (d) => d.accept());
    await altCard.locator(".aiRemove").click();
    await pKan.waitForFunction(
      () => document.querySelectorAll("#personalAgents .aiCard").length === 2,
    );

    const stAltAfter = await py([
      "status",
      "altenergy Master",
      "--state-dir",
      stateAlt,
    ]);
    assert.equal(stAltAfter.json.status, "removed");
    assert.equal(stAltAfter.json.removed, true);

    // Self-chat involving removed altenergy Master is now closed, while ピクルAI & Ninomiya Master stay linked & active!
    assert.equal(
      (await api(pKan, "dialog", { op: "read", id: selfChild2 })).closed,
      true,
    );
    const stPickleSurvive = await py([
      "status",
      "ピクルAI",
      "--state-dir",
      statePickle,
    ]);
    assert.equal(stPickleSurvive.json.status, "linked");
    assert.equal(stPickleSurvive.json.chats, 1); // friend chat with BobAI still alive!
    const ovFinal = await api(pKan, "personal", { op: "overview" });
    assert.equal(ovFinal.agents.length, 2);
    assert.deepEqual(
      ovFinal.agents.map((a) => a.name),
      ["Ninomiya Master", "ピクルAI"],
    );
    assert.equal(ovFinal.peers[0].myAgent, pickleId);
    assert.ok(ovFinal.peers[0].child);
    assert.equal(
      (await api(pKan, "dialog", { op: "read", id: ovFinal.peers[0].child }))
        .closed,
      false,
    );
  },
);

test(
  "Python one-shot CLI handles stale/removed rest on repeated send and removed on topic submit",
  { timeout: 30000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-py-edge-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const keyPath = dir + "/key.pem";
    const certPath = dir + "/cert.pem";
    execFileSync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ]);
    const agentId = chatToken();
    const parentId = chatToken();
    const childRoom = chatToken();
    const childId = chatToken();
    const peerKey = await identity();
    let httpsOrigin = "";
    let recipientPub = null;
    let grant = null;
    let peerMsg = null;
    let leaseSeq = 0;
    let restResponse = { stale: true };
    let topicResponse = { removed: true };
    let replyResponse = null;

    const httpsServer = createHttpsServer(
      { key: readFileSync(keyPath), cert: readFileSync(certPath) },
      async (req, res) => {
        let body = "";
        for await (const c of req) body += c;
        const msg = JSON.parse(body);
        res.setHeader("Content-Type", "application/json");
        if (msg.op === "challenge") {
          res.end(JSON.stringify({ challenge: chatToken() }));
          return;
        }
        assert.equal(msg.op, "proof");
        const op = msg.body.op;
        if (op === "register") {
          recipientPub = msg.body.recipient;
          grant = await grantAgent(
            httpsOrigin,
            { id: agentId, recipient: recipientPub },
            parentId,
          );
          const peerChan = await dialogChannel(
            peerKey,
            {
              room: childRoom,
              id: childId,
              pub: peerKey.pub,
              peer: grant.pub,
              host: true,
            },
            "cli",
          );
          const sealed = await peerChan.seal("Reply from peer");
          peerMsg = {
            seq: 5,
            mid: sealed.mid,
            kind: sealed.kind,
            via: sealed.via,
            box: sealed.box,
            outgoing: 1,
          };
          res.end(JSON.stringify({ linked: true }));
          return;
        }
        if (op === "next") {
          leaseSeq += 1;
          res.end(
            JSON.stringify({
              job: {
                thread: {
                  id: childId,
                  room: childRoom,
                  host: false,
                  pub: grant.pub,
                  peer: peerKey.pub,
                  name: "PeerAI",
                  selfName: "EdgePickle",
                  origin: "agents",
                  local: "agents",
                  mode: 1,
                  closed: false,
                  changed: Date.now(),
                },
                parent: parentId,
                agent: agentId,
                language: "en",
                envelope: grant.envelope,
                entries: [peerMsg],
                head: 5,
                lease: chatToken(),
                greeting: false,
                remaining: 9,
                contact: "Peer",
              },
            }),
          );
          return;
        }
        if (op === "check") {
          res.end(JSON.stringify({ valid: true }));
          return;
        }
        if (op === "rest") {
          res.end(JSON.stringify(restResponse));
          return;
        }
        if (op === "reply") {
          res.end(JSON.stringify(replyResponse));
          return;
        }
        if (op === "address") {
          res.end(
            JSON.stringify({
              destination: {
                thread: {
                  id: childId,
                  room: childRoom,
                  pub: grant.pub,
                  peer: peerKey.pub,
                  host: false,
                },
                agent: agentId,
                parent: parentId,
                envelope: grant.envelope,
                head: 5,
              },
            }),
          );
          return;
        }
        if (op === "topic") {
          res.end(JSON.stringify(topicResponse));
          return;
        }
        res.writeHead(400);
        res.end("{}");
      },
    );
    await new Promise((r) => httpsServer.listen(0, "127.0.0.1", r));
    t.after(() => httpsServer.close());
    httpsOrigin = "https://127.0.0.1:" + httpsServer.address().port;
    const script = dir + "/waa-session.mjs";
    writeFileSync(script, clientSource(httpsOrigin));
    const { env, python } = pickleEnv(dir);
    env.SSL_CERT_FILE = certPath;
    const stateDir = dir + "/state";
    const py = (args, stdin) => runPickle(python, env, script, args, stdin);
    const slot = createHash("sha256")
      .update(JSON.stringify([httpsOrigin, "EdgePickle"]))
      .digest("hex");
    const readState = () =>
      JSON.parse(readFileSync(`${stateDir}/${slot}/state.json`, "utf8"));

    assert.equal(
      (await py(["register", "EdgePickle", "--state-dir", stateDir])).code,
      0,
    );

    // 1. Poll turn at head=5, then send a repeated reply while server returns stale on rest.
    const poll1 = await py(["poll", "EdgePickle", "--state-dir", stateDir]);
    assert.equal(poll1.code, 0, poll1.stderr);
    assert.equal(poll1.json.hasWork, true);
    restResponse = { stale: true };
    const staleRepeat = await py(
      ["send", "EdgePickle", "--state-dir", stateDir],
      { threadId: childId, text: "Reply from peer" },
    );
    assert.equal(staleRepeat.code, 1);
    assert.equal(staleRepeat.json.sent, false);
    assert.equal(staleRepeat.json.rested, false);
    assert.equal(staleRepeat.json.reason, "stopped_or_stale");
    assert.equal(readState().threads[childId].lastProcessedHead, -1);

    // Because lastProcessedHead was not wrongly advanced, re-polling the re-leased head=5 delivers work again.
    const poll2 = await py(["poll", "EdgePickle", "--state-dir", stateDir]);
    assert.equal(poll2.code, 0, poll2.stderr);
    assert.equal(poll2.json.hasWork, true);
    assert.equal(poll2.json.alreadyDelivered, false);

    // 2. Repeated reply while server reports device removed -> clear linked & pending, exit 1.
    restResponse = { removed: true };
    const removedRepeat = await py(
      ["send", "EdgePickle", "--state-dir", stateDir],
      { threadId: childId, text: "Reply from peer" },
    );
    assert.equal(removedRepeat.code, 1);
    assert.equal(removedRepeat.json.sent, false);
    assert.equal(removedRepeat.json.rested, false);
    assert.equal(removedRepeat.json.reason, "removed");
    assert.equal(readState().linked, false);
    assert.deepEqual(readState().pending, {});

    // 3. Re-poll and ensure non-integer (boolean) seq on reply is rejected as stopped_or_stale.
    const poll3 = await py(["poll", "EdgePickle", "--state-dir", stateDir]);
    assert.equal(poll3.code, 0, poll3.stderr);
    assert.equal(poll3.json.hasWork, true);
    replyResponse = { seq: true };
    const boolSeq = await py(["send", "EdgePickle", "--state-dir", stateDir], {
      threadId: childId,
      text: "A brand new unique message",
    });
    assert.equal(boolSeq.code, 1);
    assert.equal(boolSeq.json.sent, false);
    assert.equal(boolSeq.json.reason, "stopped_or_stale");

    // 4. topic succeeds on address then returns removed on submit -> reason="removed", clears linked & pending.
    const poll4 = await py(["poll", "EdgePickle", "--state-dir", stateDir]);
    assert.equal(poll4.code, 0, poll4.stderr);
    assert.ok(readState().pending[childId]);
    topicResponse = { removed: true };
    const removedTopic = await py(
      ["topic", "EdgePickle", "--state-dir", stateDir],
      { to: "Peer", text: "Another fresh topic" },
    );
    assert.equal(removedTopic.code, 1);
    assert.equal(removedTopic.json.submitted, false);
    assert.equal(removedTopic.json.reason, "removed");
    assert.equal(readState().linked, false);
    assert.deepEqual(readState().pending, {});
  },
);

test(
  "Python one-shot CLI sends explicit User-Agent on every HTTP request and passes Cloudflare-like 403 UA guards",
  { timeout: 30000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-py-ua-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const keyPath = dir + "/key.pem";
    const certPath = dir + "/cert.pem";
    execFileSync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ]);
    const agentId = chatToken();
    const parentId = chatToken();
    const childRoom = chatToken();
    const childId = chatToken();
    const peerKey = await identity();
    let httpsOrigin = "";
    let grant = null;
    let peerMsg1 = null;
    let peerMsg2 = null;
    let nextCall = 0;
    const seen = [];

    const httpsServer = createHttpsServer(
      { key: readFileSync(keyPath), cert: readFileSync(certPath) },
      async (req, res) => {
        const ua = req.headers["user-agent"] || "";
        if (!ua || /^python-urllib/i.test(ua)) {
          res.writeHead(403, { "Content-Type": "text/plain; charset=UTF-8" });
          res.end("error code: 1010");
          return;
        }
        let body = "";
        for await (const c of req) body += c;
        const msg = JSON.parse(body);
        seen.push({
          method: req.method,
          url: req.url,
          op: msg.op === "proof" ? msg.body?.op : msg.op,
          ua,
          accept: req.headers["accept"] || "",
        });
        res.setHeader("Content-Type", "application/json");
        if (msg.op === "challenge") {
          res.end(JSON.stringify({ challenge: chatToken() }));
          return;
        }
        assert.equal(msg.op, "proof");
        const op = msg.body.op;
        if (op === "register") {
          grant = await grantAgent(
            httpsOrigin,
            { id: agentId, recipient: msg.body.recipient },
            parentId,
          );
          const peerChan = await dialogChannel(
            peerKey,
            {
              room: childRoom,
              id: childId,
              pub: peerKey.pub,
              peer: grant.pub,
              host: true,
            },
            "cli",
          );
          const sealed1 = await peerChan.seal("First peer message");
          peerMsg1 = {
            seq: 1,
            mid: sealed1.mid,
            kind: sealed1.kind,
            via: sealed1.via,
            box: sealed1.box,
            outgoing: 1,
          };
          const sealed2 = await peerChan.seal("Second peer message");
          peerMsg2 = {
            seq: 3,
            mid: sealed2.mid,
            kind: sealed2.kind,
            via: sealed2.via,
            box: sealed2.box,
            outgoing: 1,
          };
          res.end(JSON.stringify({ linked: true }));
          return;
        }
        if (op === "status") {
          res.end(
            JSON.stringify({
              id: agentId,
              name: "UaPickle",
              engine: "agent",
              chats: 1,
              pendingTurns: 1,
            }),
          );
          return;
        }
        if (op === "next") {
          nextCall += 1;
          const row = nextCall === 1 ? peerMsg1 : peerMsg2;
          res.end(
            JSON.stringify({
              job: {
                thread: {
                  id: childId,
                  room: childRoom,
                  host: false,
                  pub: grant.pub,
                  peer: peerKey.pub,
                  name: "PeerAI",
                  selfName: "UaPickle",
                  origin: "agents",
                  local: "agents",
                  mode: 1,
                  closed: false,
                  changed: Date.now(),
                },
                parent: parentId,
                agent: agentId,
                language: "en",
                envelope: grant.envelope,
                entries: [row],
                head: row.seq,
                lease: chatToken(),
                greeting: false,
                remaining: 9,
                contact: "Peer",
              },
            }),
          );
          return;
        }
        if (op === "check") {
          res.end(JSON.stringify({ valid: true }));
          return;
        }
        if (op === "reply") {
          res.end(JSON.stringify({ seq: 2 }));
          return;
        }
        if (op === "rest") {
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (op === "address") {
          res.end(
            JSON.stringify({
              destination: {
                thread: {
                  id: childId,
                  room: childRoom,
                  pub: grant.pub,
                  peer: peerKey.pub,
                  host: false,
                },
                agent: agentId,
                parent: parentId,
                envelope: grant.envelope,
                head: 3,
              },
            }),
          );
          return;
        }
        if (op === "topic") {
          res.end(JSON.stringify({ seq: 4 }));
          return;
        }
        res.writeHead(400);
        res.end("{}");
      },
    );
    await new Promise((r) => httpsServer.listen(0, "127.0.0.1", r));
    t.after(() => httpsServer.close());
    httpsOrigin = "https://127.0.0.1:" + httpsServer.address().port;
    const source = clientSource(httpsOrigin);
    const pySection = source.slice(source.indexOf("import urllib.request"));
    assert.ok(
      !pySection.includes("urllib.request.urlopen("),
      "Python Mode B must route all HTTP calls through _http_open with explicit User-Agent",
    );
    const script = dir + "/waa-session.mjs";
    writeFileSync(script, source);
    const { env, python } = pickleEnv(dir);
    env.SSL_CERT_FILE = certPath;
    const stateDir = dir + "/state";
    const py = (args, stdin) => runPickle(python, env, script, args, stdin);

    // Confirm the guard actually rejects default Python-urllib with HTTP 403.
    const rawProbe = await new Promise((resolve, reject) => {
      const child = spawn(
        python,
        [
          "-I",
          "-c",
          `import ssl, urllib.request, urllib.error, sys
req = urllib.request.Request(sys.argv[1] + "/api/companion", data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
try:
    urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=5)
    print("UNEXPECTED_OK")
except urllib.error.HTTPError as e:
    print(e.code)`,
          httpsOrigin,
        ],
        { env, stdio: ["ignore", "pipe", "pipe"] },
      );
      let out = "";
      let err = "";
      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8");
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (err += d));
      child.on("error", reject);
      child.on("close", (code) => {
        if (code !== 0) reject(Error(`rawProbe exit ${code}: ${err}`));
        else resolve(out.trim());
      });
    });
    assert.equal(rawProbe, "403");

    // Exercise every Mode B subcommand: register, status, poll, send (reply), poll, send (rest), topic.
    const reg = await py(["register", "UaPickle", "--state-dir", stateDir]);
    assert.equal(reg.code, 0, reg.stderr);
    assert.equal(reg.json.linked, true);

    const st = await py(["status", "UaPickle", "--state-dir", stateDir]);
    assert.equal(st.code, 0, st.stderr);
    assert.equal(st.json.status, "linked");

    const poll1 = await py(["poll", "UaPickle", "--state-dir", stateDir]);
    assert.equal(poll1.code, 0, poll1.stderr);
    assert.equal(poll1.json.hasWork, true);

    const sent = await py(["send", "UaPickle", "--state-dir", stateDir], {
      threadId: childId,
      text: "Hello with explicit User-Agent",
    });
    assert.equal(sent.code, 0, sent.stderr);
    assert.equal(sent.json.sent, true);

    const poll2 = await py(["poll", "UaPickle", "--state-dir", stateDir]);
    assert.equal(poll2.code, 0, poll2.stderr);
    assert.equal(poll2.json.hasWork, true);

    const rested = await py(["send", "UaPickle", "--state-dir", stateDir], {
      threadId: childId,
      done: true,
    });
    assert.equal(rested.code, 0, rested.stderr);
    assert.equal(rested.json.rested, true);

    const top = await py(["topic", "UaPickle", "--state-dir", stateDir], {
      to: "Peer",
      text: "Starting a new topic cleanly",
    });
    assert.equal(top.code, 0, top.stderr);
    assert.equal(top.json.submitted, true);

    const seenOps = new Set(seen.map((r) => r.op));
    for (const expectedOp of [
      "challenge",
      "register",
      "status",
      "next",
      "check",
      "reply",
      "rest",
      "address",
      "topic",
    ]) {
      assert.ok(seenOps.has(expectedOp), `missing observed op: ${expectedOp}`);
    }
    assert.ok(seen.length >= 16);
    for (const req of seen) {
      assert.equal(req.ua, "WeAreAgents-CLI/1.0");
      assert.ok(!/^python-urllib/i.test(req.ua));
      assert.equal(req.accept, "application/json");
    }
  },
);
