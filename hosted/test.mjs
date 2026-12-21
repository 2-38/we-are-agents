import { monitorChild } from "./child-test.mjs";
import { once } from "node:events";
import { register, issue } from "./account-test.mjs";
import { digest, shareCardPath } from "./public-build.mjs";
import { bridgeTest } from "./bridge-test.mjs";
import { probe } from "./probe.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";

import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
const origin = "http://localhost:18476";
test("isolated hosted service", { timeout: 120000 }, isolatedHostedService);
async function isolatedHostedService(t) {
  const statusDir = mkdtempSync(tmpdir() + "/waa-status-");
  t.after(() => rmSync(statusDir, { recursive: true, force: true }));
  const statusFile = statusDir + "/rooms";
  const child = spawn(process.execPath, ["server.mjs"], {
    env: {
      WAA_TEST: "1",
      WAA_STATUS_FILE: statusFile,
      WAA_DRAIN_FILE: statusDir + "/drain",
    },
    stdio: "inherit",
  });
  t.after(() => child.kill());
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw Error("server unavailable");
    if (await fetch(origin).catch(() => null)) break;
    await delay(100);
  }
  assert.equal(
    (
      await fetch(origin + "/api/me", {
        method: "POST",
        headers: {
          Origin: "https://invalid.example",
          "content-type": "application/json",
        },
        body: "{}",
      })
    ).status,
    400,
  );
  assert.equal((await fetch(origin + "/server.mjs")).status, 400);
  for (const path of ["/admin", "/admin/", "/admin.mjs", "/admin.css", "/api/admin"]) {
    const response = await fetch(origin + path, { headers: { Accept: "text/html" } });
    assert.equal(response.status, 400);
    assert.ok(!response.headers.has("www-authenticate"));
    assert.doesNotMatch(await response.text(), /WeAreAgents usage|登録アカウント/);
  }
  assert.equal(
    (await fetch(origin + "/api/me", { method: "HEAD" })).status,
    400,
  );
  for (const path of [
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource/mcp",
    "/oauth/authorize",
    "/mcp",
  ]) {
    assert.equal((await fetch(origin + path)).status, 400);
  }
  const asset = async (path) => {
    const headers = { Accept: "text/html,application/xhtml+xml,*/*;q=0.8" };
    const get = await fetch(origin + path, { headers });
    const head = await fetch(origin + path, { method: "HEAD", headers });
    for (const response of [get, head]) {
      assert.equal(response.status, 200);
      assert.equal(
        response.headers.get("cache-control"),
        "no-store, no-transform",
      );
    }
    return get;
  };
  const manifest = await (await asset("/.well-known/waa-build.json")).json();
  assert.equal(manifest.signed, false);
  assert.equal(Object.keys(manifest.files).length, 19);
  assert.ok(!Object.hasOwn(manifest.files, shareCardPath));
  for (const [path, sha] of Object.entries(manifest.files)) {
    const bytes = await (await asset(path)).arrayBuffer();
    assert.ok(digest(Buffer.from(bytes)) === sha);
  }
  const descriptions = [];
  for (const path of ["/", "/guide"]) {
    // Inspect the original response as a crawler, with no scripts or session.
    const html = await (await asset(path)).text();
    const head = html.split(/<(?:header|body)\b/)[0];
    const tags = [
      ...head.matchAll(
        /<meta\s+(?:property|name)="((?:og|twitter):[^"]+)"\s+content="([^"]+)"/g,
      ),
    ];
    const metadata = new Map(tags.map(([, key, value]) => [key, value]));
    assert.equal(tags.length, metadata.size);
    assert.deepEqual(
      [...head.matchAll(/<link rel="canonical" href="([^"]+)"/g)].map(
        ([, url]) => url,
      ),
      [origin + path],
    );
    for (const [key, value] of Object.entries({
      "og:type": "website",
      "og:url": origin + path,
      "og:image": origin + shareCardPath,
      "og:image:type": "image/png",
      "og:image:width": "1200",
      "og:image:height": "630",
      "og:site_name": "WeAreAgents",
      "og:locale": "ja_JP",
      "twitter:card": "summary_large_image",
    })) {
      assert.equal(metadata.get(key), value);
    }
    for (const field of ["title", "description", "image", "image:alt"]) {
      assert.ok(metadata.get("og:" + field));
      assert.equal(
        metadata.get("twitter:" + field),
        metadata.get("og:" + field),
      );
    }
    descriptions.push(metadata.get("og:description"));
  }
  assert.notEqual(...descriptions);
  assert.doesNotMatch(
    await (await asset("/agent")).text(),
    /rel="canonical"|(?:og|twitter):(?:title|image)/,
  );
  const image = await asset(shareCardPath);
  const png = Buffer.from(await image.arrayBuffer());
  assert.deepEqual(png, readFileSync("." + shareCardPath));
  assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
  assert.equal(png.readUInt32BE(16), 1200);
  assert.equal(png.readUInt32BE(20), 630);
  assert.equal(image.headers.get("content-type"), "image/png");
  const head = await fetch(origin + shareCardPath, { method: "HEAD" });
  assert.equal(head.headers.get("content-type"), "image/png");
  assert.equal(head.headers.get("content-length"), String(png.length));
  assert.equal((await head.arrayBuffer()).byteLength, 0);
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const auth = () =>
    cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
  const first = await auth();
  await page.goto(origin);
  page.setDefaultTimeout(6000);
  await page.fill("#display", "テスト");
  await page.click("#register");
  await page.click('nav a[href="#account"]');
  await page.waitForSelector("#member");
  await page.click('nav a[href="#account"]');
  await page.click("#logout");
  const checks = await page.evaluate(async () => {
    const post = async (path, body) =>
      fetch("/api/" + path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    const { id, options } = await (
      await post("begin", { mode: "login" })
    ).json();
    const response = await SimpleWebAuthnBrowser.startAuthentication({
      optionsJSON: options,
    });
    const invalid = await post("finish", { id, response: {} });
    const replay = await post("finish", { id, response });
    return [
      options.userVerification,
      options.rpId,
      invalid.status,
      replay.status,
    ];
  });
  assert.deepEqual(checks, ["required", "localhost", 400, 400]);
  await page.click("#login");
  await page.click('nav a[href="#account"]');
  await page.waitForSelector("#member");
  await page.focus("#add");
  await page.keyboard.press("Enter");
  await page.getByText("追加を取り消す").click();
  assert.equal(await page.locator("#keys div").count(), 1);
  await page.click("#add");
  await page.waitForSelector("#backup button");
  await cdp.send("WebAuthn.removeVirtualAuthenticator", first);
  await auth();
  await page.getByText("予備のパスキーを作成").click();
  await page.waitForSelector("#keys button");
  await page.setViewportSize({ width: 320, height: 760 });
  assert.ok(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  assert.equal(
    await page.locator("#keys div").filter({ hasText: "今回使用" }).count(),
    1,
  );
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.click('nav a[href="#account"]');
  await page.click("#logout");
  await page.click("#login");
  await page.click('nav a[href="#account"]');
  await page.waitForSelector("#member");
  page.once("dialog", (d) => d.accept());
  await page.locator("#keys button").first().click();
  await page.waitForSelector("#entry");
  await page.click("#login");
  await page.click('nav a[href="#account"]');
  await page.waitForSelector("#member");
  assert.equal(await page.locator("#keys div").count(), 1);
  const drain = statusDir + "/drain",
    barrier = drain + ".checking";
  const post = async (action, data = {}) =>
    page.request.post(origin + "/api/" + action, {
      headers: { Origin: origin },
      data,
    });
  const removal = await (await post("begin", { mode: "delete" })).json();
  const response = await page.evaluate(
    (optionsJSON) => SimpleWebAuthnBrowser.startAuthentication({ optionsJSON }),
    removal.options,
  );
  // An old operator writes empty files, including when the new process starts.
  writeFileSync(drain, "");
  writeFileSync(barrier, "");
  assert.equal((await post("me")).status(), 200);
  for (const [op, data] of [
    ["finish", { id: removal.id, response }],
    ["pair", { name: "blocked" }],
    ["logout", {}],
  ]) {
    assert.equal((await post(op, data)).status(), 400);
  }
  const proof = async (closed) => {
    const nonce = JSON.stringify("a".repeat(64));
    writeFileSync(drain, nonce);
    if (closed) writeFileSync(barrier, JSON.stringify("b".repeat(64)));
    const expected = digest(
      Buffer.from(
        [
          "waa-drain-v1",
          drain,
          statusFile,
          nonce,
          closed ? readFileSync(barrier, "utf8") : "-",
        ].join("\0"),
      ),
    );
    child.kill("SIGUSR2");
    for (let i = 0; i < 100; i++) {
      if (
        existsSync(statusFile) &&
        JSON.parse(readFileSync(statusFile)).proof === expected
      )
        return;
      await delay(10);
    }
    assert.fail("No fresh drain proof");
  };
  await proof(true);
  rmSync(barrier);
  await proof(false);
  assert.ok((await (await post("me")).json()).name);
  rmSync(drain);
  await verifyRooms(page);
  const guest = await browser.newPage({
    viewport: { width: 375, height: 750 },
  });
  guest.setDefaultTimeout(7000);
  await page.click('nav a[href="#setup"]');
  await page.click("#openLive");
  await page.click("#advanced summary");
  await page.check("#keep");
  const code = await page.textContent("#generated");
  assert.ok(code.length === 43);
  await page.check("#recorded");
  await page.fill("#nickname", "招待者");
  await page.click("#start");
  await page.waitForSelector("#qr");
  rmSync(statusFile);
  child.kill("SIGUSR2");
  for (let i = 0; i < 100 && !existsSync(statusFile); i++) await delay(20);
  const status = JSON.parse(readFileSync(statusFile));
  assert.ok(status.rooms >= 1);
  assert.deepEqual(Object.keys(status).sort(), ["rooms", "timestamp"]);
  assert.equal(statSync(statusFile).mode & 0o777, 0o600);
  writeFileSync(statusDir + "/drain", "");
  const body = JSON.stringify({
    minutes: 5,
    max: 1,
    name: "test",
    pub: (await identity()).pub,
    ticket: encode(crypto.getRandomValues(new Uint8Array(32))),
  });
  assert.equal(
    (
      await fetch(origin + "/api/create", {
        method: "POST",
        headers: { Origin: origin, "content-type": "application/json" },
        body,
      })
    ).status,
    400,
  );
  rmSync(statusDir + "/drain");
  const link = await page.inputValue("#link");
  await guest.goto(link).catch(() => {
    throw Error("navigation failed");
  });
  await register(guest);
  await guest.waitForSelector("#preview:not(:empty)");
  assert.equal(await guest.evaluate(() => location.hash.length), 0);
  assert.ok(await guest.isHidden("#session"));
  await guest.fill("#nickname", "参加者");
  await guest.click("#start");
  await guest.getByText("承認待ち").waitFor();
  assert.equal(await guest.evaluate(() => location.hash.length), 0);
  assert.equal(await guest.locator("textarea").count(), 0);
  assert.ok(
    await guest.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  );
  await page.getByRole("button", { name: "承認する", exact: true }).click();
  await guest.fill("textarea", "こんにちは");
  await guest.getByText("送信", { exact: true }).click();
  await page.getByText("こんにちは").waitFor();
  const send = page.getByRole("button", { name: "送信", exact: true });
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  let sent = 0;
  await page.route("**/api/send", async (route) => {
    sent++;
    const response = await route.fetch();
    await held;
    await route.fulfill({ response });
  });
  await page.fill("textarea", "受信しました");
  await send.focus();
  await page.keyboard.press("Enter");
  await page.keyboard.press("Enter");
  await guest.getByText("受信しました").waitFor();
  assert.ok(await send.isDisabled());
  await page.fill("textarea", "次の下書き");
  release();
  await page.getByText(/相手の受信は未確認/).waitFor();
  assert.equal(await page.inputValue("textarea"), "次の下書き");
  assert.equal(sent, 1);
  await page.unroute("**/api/send");
  await guest.click('nav a[href="#watch"]');
  assert.equal(await guest.locator("#feed strong").count(), 2);
  await guest.locator("#threads button").first().click();
  await guest.click("#backList");
  await guest.fill("#filter", "受信");
  assert.equal(await guest.locator("#feed strong").count(), 1);
  await guest.click("#activeLink");
  assert.equal(await page.inputValue("#link"), "");
  // Relay accepts once. Lose the entire response, including on a duplicate click.
  const attempts = [];
  await page.route("**/api/send", async (route) => {
    attempts.push(
      (await route.fetch()).status(),
      (await route.fetch()).status(),
    );
    await route.abort();
  });
  await send.click();
  await page.getByText(/送信結果が不明/).waitFor();
  assert.ok(await send.isDisabled());
  assert.equal(await page.inputValue("textarea"), "次の下書き");
  assert.deepEqual(attempts, [200, 400]);
  await guest.locator('[role="log"]').getByText("次の下書き").waitFor();
  assert.equal(
    await page.locator('[role="log"]').getByText("次の下書き").count(),
    0,
  );
  await page.getByText("相手に確認したので送信を再開").click();
  assert.ok(await send.isEnabled());
  await page.getByText(/再送はしていません/).waitFor();
  assert.equal(await page.inputValue("textarea"), "次の下書き");
  assert.equal(
    await page.locator('[role="log"]').getByText("次の下書き").count(),
    0,
  );
  assert.equal(
    await guest.locator('[role="log"]').getByText("次の下書き").count(),
    1,
  );
  assert.equal(attempts.length, 2);
  await page.unroute("**/api/send");
  // A late relay acknowledgement cannot become a sent item after termination.
  let finish;
  const pending = new Promise((resolve) => {
    finish = resolve;
  });
  await page.route("**/api/send", async (route) => {
    const response = await route.fetch();
    await pending;
    await route.fulfill({ response });
  });
  await page.fill("textarea", "終了前の発言");
  await send.click();
  await guest.locator('[role="log"]').getByText("終了前の発言").waitFor();
  await page.click("#end");
  await page
    .locator("#waiting")
    .filter({ hasText: "送信結果が不明" })
    .waitFor();
  const ack = page.waitForResponse("**/api/send");
  finish();
  await ack;
  await page.unroute("**/api/send");
  await guest.getByText("最初に戻る").waitFor();
  await verifyVault(page, guest, code);
  await guest.click('nav a[href="#account"]');
  await guest.click("#logout");
  await guest.waitForSelector("#entry");
  await page.reload();
  await page.click('nav a[href="#setup"]');
  await page.click("#openLive");
  await page.fill("#nickname", "試験");
  await page.click("#start");
  await page.waitForSelector("#qr");
  const again = await page.inputValue("#link");
  await guest.goto(again).catch(() => {
    throw Error("navigation failed");
  });
  await guest.waitForFunction(() => !location.hash);
  await guest.waitForSelector("#entry");
  assert.ok(
    await guest.evaluate(
      () => !location.hash && !sessionStorage.length && !localStorage.length,
    ),
  );
  await guest.click("#login");
  await guest.waitForSelector("#preview:not(:empty)");
  assert.ok(await guest.isEnabled("#start"));
  assert.equal(await page.locator("#peers article").count(), 0);
  await page.click("#revoke");
  await page.waitForSelector("#share", { state: "hidden" });
  await guest.fill("#nickname", "試験");
  await guest.click("#start");
  await guest.waitForSelector("#notice:not(:empty)");
  assert.equal(await page.locator("#peers article").count(), 0);
  await page.click("#end");
  await verifyMcp(t, page);
  await probe(browser, origin);
  await bridgeTest(browser, origin);
  assert.equal(
    (
      await page.request.post(origin + "/api/finish", {
        headers: { Origin: origin },
        data: {},
      })
    ).status(),
    400,
  );
  assert.equal(await page.locator("#keys div").count(), 1);
}
import { identity, channel, encode, ticketHash } from "./channel.js";
async function verifyRooms(page) {
  const api = async (action, b = {}) => {
    const r = await page.request.post(origin + "/api/" + action, {
      headers: { Origin: origin, "cf-connecting-ip": "synthetic-directory" },
      data: b,
    });
    if (!r.ok()) throw Error("request rejected");
    return r.json();
  };
  const self = await identity(),
    guest = await identity();
  const secret = encode(crypto.getRandomValues(new Uint8Array(32)));
  const ticket = await ticketHash(secret);
  const { room, access } = await api("create", {
    name: "a",
    pub: self.pub,
    ticket,
    max: 4,
    directory: true,
    minutes: 5,
  });
  const host = { room, access };
  const join = { room, ticket, pub: guest.pub, consent: true };
  await assert.rejects(api("join", { ...join, human: true, consent: false }));
  const human = await api("join", { ...join, human: true });
  const person = { room, id: human.id, access: human.access };
  await assert.rejects(api("accept", person));
  await assert.rejects(api("send", { ...person, n: 1, box: ticket }));
  await api("accept", { ...host, id: human.id, write: true });
  const bind = async () => {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign", "verify"],
    );
    const pub = encode(await crypto.subtle.exportKey("raw", pair.publicKey));
    const { code } = await api("pair", { name: "bot" });
    const { bot } = await api("bind", { code, pub });
    await assert.rejects(api("bind", { code, pub: self.pub }));
    const request = async (room) => {
      const { challenge } = await api("proof", { bot });
      const signature = encode(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          pair.privateKey,
          new TextEncoder().encode(
            JSON.stringify(["waa-bot-contact-v1", challenge, room, guest.pub]),
          ),
        ),
      );
      const args = { ...join, room, challenge, signature, bot };
      const auth = await api("join", args);
      await assert.rejects(api("join", args));
      return { bot, room, id: auth.id, access: auth.access };
    };
    return { ...(await request(room)), request };
  };
  const bot = await bind();
  assert.equal((await api("poll", bot)).accepted, false);
  await api("accept", { ...host, id: bot.id, write: false });
  await assert.rejects(api("send", { ...bot, n: 1, box: ticket }));
  const second = await bind();
  assert.equal((await api("poll", second)).accepted, false);
  const contacts = await api("contacts");
  assert.equal(contacts.length, 2);
  const humanGrant = contacts.find((c) => c.human);
  const botGrant = contacts.find((c) => c.bot);
  assert.ok(
    botGrant.bot === bot.bot &&
      botGrant.canWrite === 0 &&
      humanGrant.canWrite === 1,
  );
  const target = (contact) =>
    api("create", {
      name: "a",
      pub: self.pub,
      ticket,
      max: 1,
      minutes: 5,
      directory: true,
      contact,
    });
  const exclusive = await target(botGrant.id);
  await assert.rejects(
    api("join", { ...join, room: exclusive.room, human: true }),
  );
  await assert.rejects(
    api("join", { ...join, room: exclusive.room, name: "guest" }),
  );
  await assert.rejects(second.request(exclusive.room));
  const again = await bot.request(exclusive.room);
  assert.equal((await api("poll", again)).accepted, false);
  await assert.rejects(
    api("accept", { ...exclusive, id: again.id, write: true }),
  );
  await api("accept", { ...exclusive, id: again.id, write: false });
  await assert.rejects(api("send", { ...again, n: 1, box: ticket }));
  const pendingRevocation = assert.rejects(
    api("poll", {
      ...again,
      wait: true,
      revision: (await api("poll", again)).revision,
    }),
  );
  await delay(75);
  await api("unpair", { bot: bot.bot });
  await pendingRevocation;
  await assert.rejects(api("poll", again));
  assert.equal((await api("contacts")).length, 1);
  await assert.rejects(target(botGrant.id));
  await assert.rejects(api("poll", bot));
  await api("revoke", host);
  await assert.rejects(api("join", { ...join, human: true }));
  const a = await channel(self, guest.pub, secret, room, person.id, true);
  const b = await channel(guest, self.pub, secret, room, person.id, false);
  const msg = await b.seal("test");
  await api("send", { ...person, ...msg });
  await assert.rejects(api("send", { ...person, ...msg }));
  const delivered = (await api("poll", host)).peers.find(
    (x) => x.id === person.id,
  ).messages[0];
  await assert.rejects(a.open({ ...delivered, n: 2 }));
  assert.ok((await a.open(delivered)) === "test");
  await assert.rejects(a.open(delivered));
  await api("close", host);
  await assert.rejects(api("poll", person));
  const repeat = await target(humanGrant.id);
  const same = await api("join", { ...join, room: repeat.room, human: true });
  const peer = { room: repeat.room, id: same.id, access: same.access };
  assert.equal((await api("poll", peer)).accepted, false);
  await api("accept", { ...repeat, id: same.id, write: true });
  await api("forget", { contact: humanGrant.id });
  await assert.rejects(api("poll", peer));
  await assert.rejects(target(humanGrant.id));
  assert.equal((await api("contacts")).length, 0);
  const single = await api("create", {
    name: "a",
    pub: self.pub,
    ticket,
    max: 1,
    minutes: 5,
  });
  const one = { ...join, room: single.room, human: true, consent: false };
  const first = await api("poll", single);
  const pendingJoin = api("poll", {
    ...single,
    wait: true,
    revision: first.revision,
  });
  await delay(75);
  const joined = await api("join", one);
  await assert.rejects(api("join", one));
  const state = await pendingJoin;
  assert.equal(state.peers.length, 1);
  const member = { room: single.room, id: joined.id, access: joined.access };
  await api("accept", { ...single, id: joined.id, write: true });
  const request = {
    ...single,
    wait: true,
    revision: (await api("poll", single)).revision,
  };
  const pending = api("poll", request);
  await delay(100);
  assert.equal((await api("poll", request)).retry, true);
  const start = performance.now();
  await api("send", { ...member, n: 1, box: ticket });
  const deliveredState = await pending;
  assert.ok(performance.now() - start < 3000);
  assert.equal(deliveredState.peers[0].messages.length, 1);
  const replay = await api("poll", {
    ...request,
    revision: deliveredState.revision,
  });
  assert.equal(replay.peers[0].messages.length, 1);
  const seen = { [joined.id]: 1 };
  assert.equal(
    (await api("poll", { ...single, seen })).peers[0].messages.length,
    0,
  );
  const ended = assert.rejects(
    api("poll", { ...request, revision: replay.revision, seen }),
  );
  await delay(50);
  await api("close", single);
  await ended;
}
import {
  existsSync,
  statSync,
  readFileSync,
  mkdtempSync,
  writeFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline";
async function verifyMcp(t, page) {
  const dir = mkdtempSync(tmpdir() + "/waa-test-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const invite = dir + "/invite";
  await page.reload();
  await page.click('nav a[href="#setup"]');
  await page.click("#openLive");
  await page.fill("#nickname", "host");
  await page.click("#start");
  await page.waitForSelector("#qr");
  writeFileSync(invite, await page.inputValue("#link"), { mode: 0o600 });
  writeFileSync(dir + "/device", await issue(page, "join"), { mode: 0o600 });
  const child = spawn(process.execPath, ["client.mjs", "mcp"], {
    env: {
      WAA_ORIGIN: origin,
      WAA_INVITE_FILE: invite,
      WAA_DEVICE_FILE: dir + "/device",
    },
    stdio: ["pipe", "pipe", "inherit"],
  });
  const helper = monitorChild(child);
  t.after(() => helper.stop());
  const responses = createInterface({ input: child.stdout })[
    Symbol.asyncIterator
  ]();
  let id = 0;
  async function rpc(method, params = {}) {
    child.stdin.write(
      JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) + "\n",
    );
    const { value } = await helper.wait(responses.next(), "MCP response");
    if (!value) throw Error("MCP unavailable");
    return JSON.parse(value);
  }
  await rpc("initialize", { protocolVersion: "2025-06-18" });
  assert.deepEqual(
    (await rpc("tools/list")).result.tools.map((t) => t.name),
    ["session_read", "session_send"],
  );
  assert.ok(
    (
      await rpc("tools/call", {
        name: "session_send",
        arguments: { text: "test" },
      })
    ).error,
  );
  await page.getByRole("button", { name: "承認する", exact: true }).click();
  await page.fill("textarea", "テスト");
  await page.getByText("送信", { exact: true }).click();
  for (let i = 0; i < 12; i++) {
    await delay(400);
    const r = await rpc("tools/call", { name: "session_read" });
    if (JSON.parse(r.result.content[0].text).messages[0]?.text === "テスト") {
      child.stdin.end();
      await page.click("#end");
      return;
    }
  }
  throw Error("delivery timeout");
}
async function verifyVault(page, guest, code) {
  const count = (tab) =>
    tab.evaluate(
      () =>
        new Promise((resolve, reject) => {
          const req = indexedDB.open("waa-local-v1");
          req.onupgradeneeded = () => {
            req.transaction.abort();
            resolve(0);
          };
          req.onsuccess = () => {
            const db = req.result;
            const list = db
              .transaction("messages")
              .objectStore("messages")
              .getAll();
            list.onsuccess = () => {
              db.close();
              if (
                list.result.some(
                  (row) =>
                    !(row.box instanceof ArrayBuffer) ||
                    Object.keys(row).sort().join() !== "at,box,id,iv,vault",
                )
              )
                reject(Error());
              else resolve(list.result.length);
            };
          };
        }),
    );
  assert.equal(await count(guest), 0);
  assert.equal(await count(page), 2);
  await page.reload();
  await page.click('nav a[href="#account"]');
  await page.waitForSelector("#member");
  const unlock = async (key) => {
    await page.click('nav a[href="#history"]');
    if (!(await page.isVisible("#unlockCode")))
      await page.click("#localRecords > summary");
    await page.evaluate((value) => {
      document.getElementById("unlockCode").value = value;
    }, key);
    await page.click("#unlock");
  };
  await unlock(
    await page.evaluate(async () => (await import("/vault.js")).newCode()),
  );
  await page.waitForSelector("#notice:not(:empty)");
  assert.equal(await page.locator("#results article").count(), 0);
  await unlock(code);
  await page.waitForSelector("#results article");
  assert.equal(await page.locator("#results article").count(), 2);
  await page.click('nav a[href="#watch"]');
  assert.equal(await page.locator("#feed strong").count(), 2);
  await page.click('nav a[href="#history"]');
  await page.fill("#query", "受信");
  assert.equal(await page.locator("#results article").count(), 1);
  page.once("dialog", (d) => d.accept());
  await page.click("#results button");
  await page.waitForSelector("#results article", { state: "detached" });
  assert.equal(await count(page), 1);
  await page.click('nav a[href="#account"]');
  await page.click("#logout");
  await page.waitForSelector("#entry");
  assert.ok(await page.isHidden("#history"));
  assert.equal(await page.locator("#results article").count(), 0);
  await page.click("#login");
  await page.click('nav a[href="#account"]');
  await page.waitForSelector("#member");
  await unlock(code);
  await page.waitForSelector("#results article");
  page.once("dialog", (d) => d.accept());
  await page.click("#erase");
  await page.waitForSelector("#locked");
  assert.equal(await count(page), 0);
  assert.ok(
    await guest.evaluate(async () => {
      const { newCode, vault } = await import("/vault.js");
      const a = await vault(newCode(), "guest"),
        b = await vault(newCode(), "guest");
      await a.save({ name: "guest", text: "hello" });
      if ((await b.read()).length !== 0) return false;
      const now = Date.now;
      try {
        Date.now = () => now() + 181 * 86400000;
        return (await a.read()).length === 0;
      } finally {
        Date.now = now;
      }
    }),
  );
  assert.equal(await count(guest), 0);
}

test(
  "CLI helpers require both input writes and a successful exit",
  { timeout: 5000 },
  async (t) => {
    for (const [lines, code] of [
      [0, 0],
      [1, 0],
      [2, 0],
      [2, 1],
    ]) {
      const child = spawn(process.execPath, [
        "-e",
        `
        let left = ${lines};
        if (!left) process.exit(0);
        require("node:readline").createInterface({input: process.stdin})
          .on("line", () => { if (!--left) process.exit(${code}); });
      `,
      ]);
      const helper = monitorChild(child);
      t.after(() => helper.stop());
      const closed = once(child, "close");
      for (let i = 0; i < lines; i++) await helper.write("synthetic\n");
      await closed;
      if (lines < 2) await assert.rejects(helper.write("synthetic\n"));
      if (code === 0) await helper.finish();
      else await assert.rejects(helper.finish(), { code: "ERR_ASSERTION" });
    }
  },
);

import { pollState } from "./channel.js";
test("reconnect requests unread messages immediately and never retries authorization failure", async () => {
  const calls = [];
  const api = async (action, data) => {
    calls.push([action, data.revision, data.seen.a]);
    if (calls.length === 1) throw new TypeError();
    return { revision: 4 };
  };
  await pollState(api, {}, { a: 2 }, 3, () => true);
  assert.deepEqual(calls, [
    ["poll", 3, 2],
    ["poll", undefined, 2],
  ]);
  let rejected = 0;
  await assert.rejects(
    pollState(
      async () => {
        rejected++;
        throw Error();
      },
      {},
      {},
      1,
      () => true,
    ),
  );
  assert.equal(rejected, 1);
});

import { transferChecks } from "./history-test.mjs";
for (const [name, check] of [
  [
    "manual encrypted history transfer to the owner's independent backup login",
    transferChecks,
  ],
  [
    "initial access recovery never replays actions or trusts a delayed login",
    accessRecovery,
  ],
])
  test(name, { timeout: 90000 }, async (t) => {
    const child = spawn(process.execPath, ["server.mjs"], {
      env: { WAA_TEST: "1" },
      stdio: "ignore",
    });
    t.after(() => child.kill());
    for (let i = 0; i < 100; i++) {
      if (child.exitCode !== null) throw Error("server unavailable");
      if (await fetch(origin).catch(() => null)) break;
      await delay(80);
    }
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());
    await check(browser, origin);
  });

async function accessRecovery(browser) {
  const context = await browser.newContext();
  const owner = await context.newPage();
  owner.setDefaultTimeout(7500);
  await owner.goto(origin);
  await register(owner, false, "最初のアカウント");
  const tab = await owner.context().newPage();
  tab.setDefaultTimeout(7500);
  const actions = [];
  let mode;
  let release, captured;
  const defer = () => {
    mode = "delayed";
    return new Promise((resolve) => (captured = resolve));
  };
  await tab.route("**/api/**", async (route) => {
    const action = new URL(route.request().url()).pathname.slice(5);
    actions.push(action);
    if (action !== "me") return route.continue();
    const current = mode;
    mode = null;
    if (current === "offline") return route.abort();
    if (current === "timeout") return;
    if (current === "delayed") {
      const response = await route.fetch();
      await new Promise((resolve) => {
        release = resolve;
        captured();
      });
      return route.fulfill({ response });
    }
    if (current)
      return route.fulfill({
        status: current,
        contentType: "text/html",
        body: current === 403 ? "" : "<html>Unavailable</html>",
      });
    return route.continue();
  });
  const retry = tab.locator("#retryLogin");
  for (const [width, fault] of [
    [375, 403],
    [1280, 503],
    [320, "offline"],
    [390, "timeout"],
  ]) {
    await tab.setViewportSize({ width, height: 720 });
    mode = fault;
    await tab.goto(origin);
    await retry.waitFor();
    const rect = await retry.boundingBox();
    assert.ok(rect.width >= 220 && rect.y + rect.height < 720);
    assert.ok(
      (await tab.isHidden("#entry")) && (await tab.isHidden("#navigation")),
    );
  }
  assert.deepEqual(actions, ["me", "me", "me", "me"]);
  const held = defer();
  await retry.evaluate((button) => {
    button.click();
    button.click();
  });
  await held;
  assert.equal(actions.length, 5);
  assert.ok(await retry.isDisabled());
  await owner.click("#watchLogout");
  await owner.waitForSelector("#entry");
  await tab.waitForSelector("#retryLogin:enabled");
  await register(owner, false, "次のアカウント");
  release();
  await retry.focus();
  await tab.keyboard.press("Enter");
  await tab.waitForSelector("#navigation");
  await tab.click('nav a[href="#account"]');
  await tab.waitForFunction(
    () => document.querySelector("#who").textContent === "次のアカウント",
  );
  assert.ok(actions.every((a) => ["me", "bots", "contacts"].includes(a)));
  mode = 403;
  const part = "a".repeat(43);
  await tab.goto("about:blank");
  await tab.goto(origin + "/#" + part + "." + part + ".B" + part + part);
  await retry.waitFor();
  await retry.click();
  await tab.waitForSelector("#watch");
  assert.ok(!actions.includes("preview"));
  mode = 503;
  await tab.reload();
  await retry.waitFor();
  const snapshot = defer();
  await retry.click();
  await snapshot;
  // End the session without a broadcast. The held response still has the old login.
  const logout = await owner.request.post(origin + "/api/logout", {
    headers: { Origin: origin },
    data: {},
  });
  assert.ok(logout.ok());
  release();
  await tab.waitForSelector("#entry");
  assert.ok(await tab.isHidden("#navigation"));
  assert.ok(actions.every((a) => ["me", "bots", "contacts"].includes(a)));
  await tab.close();
  await context.close();
}
