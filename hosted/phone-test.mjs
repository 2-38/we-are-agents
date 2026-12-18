import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
} from "node:crypto";
import { chromium } from "playwright";
import { register, authenticator } from "./account-test.mjs";
import { identity } from "./channel.js";
import { localBot, serve } from "../integrations/watch-bot/bridge.mjs";

const origin = "http://localhost:18476";
const word = () => randomBytes(32).toString("base64url");
const hash = (s) => createHash("sha256").update(s).digest("base64url");
const nav = (p, id) => p.click('nav a[href="#' + id + '"]');
const call = (p, action, data = {}) =>
  p.request.post(origin + "/api/" + action, {
    headers: { Origin: origin },
    data,
  });
async function ok(...args) {
  const r = await call(...args);
  assert.ok(r.ok(), "expected success: " + args[1]);
  return r.json();
}
async function deny(...args) {
  const r = await call(...args);
  assert.equal(r.status(), 400, "expected denial: " + args[1]);
}
function fixture() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const { x, y } = publicKey.export({ format: "jwk" });
  const pub = Buffer.concat([
    Buffer.from([4]),
    Buffer.from(x, "base64url"),
    Buffer.from(y, "base64url"),
  ]).toString("base64url");
  const name = "接続試験用 Bot";
  const id = word(),
    owner = hash("waa-phone-owner-v1:" + id);
  return { privateKey, id, config: { owner, pub, name } };
}

test("the pinned local check only reads the nominated, active Bot", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/watch-phone-");
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const cli = dir + "/fixture",
    id = randomUUID(),
    name = "試験";
  function install(paused) {
    const data = JSON.stringify({
      ok: true,
      result: { bots: [{ id, name, paused }] },
    });
    writeFileSync(
      cli,
      '#!/bin/sh\n[ "$*" = "bot list --environment local --json" ] || exit 1\n' +
        "echo '" +
        data +
        "'\n",
      { mode: 0o700 },
    );
  }
  install(false);
  const check = localBot({ cli, id, name });
  await check();
  await assert.rejects(localBot({ cli, id: randomUUID(), name }));
  await assert.rejects(localBot({ cli, id, name: "別名" }));
  install(true);
  await assert.rejects(localBot({ cli, id, name }));
  chmodSync(cli, 0o722);
  await assert.rejects(check);
  assert.throws(() => localBot({ cli, id, name }));
});

test(
  "mobile Watch registers and verifies the owner's live Bot, with no handoff secret",
  { timeout: 75000 },
  async (t) => {
    const { privateKey, id, config } = fixture();
    // Reserve a random account ID for the first synthetic registration.
    // This preload exists only in this isolated, in-memory test child.
    const preload = `
    import crypto from "node:crypto";
    import { syncBuiltinESMExports } from "node:module";
    const original=crypto.randomBytes;
    crypto.randomBytes=function(n,...rest) {
      if(n===32 && new Error().stack.includes("at beginPasskey (")) {
        crypto.randomBytes=original;
        syncBuiltinESMExports();
        return Buffer.from("${id}","base64url");
      }
      return original.call(this,n,...rest);
    };
    syncBuiltinESMExports();
    let offset=0;const clock=Date.now;
    Date.now=()=>clock()+offset;
    process.on("message",ms=>{offset+=ms;process.send(true)});
  `;
    const dir = mkdtempSync(tmpdir() + "/watch-proofs-");
    t.after(() => rmSync(dir, { force: true, recursive: true }));
    const drain = dir + "/drain";
    const server = spawn(
      process.execPath,
      [
        "--import",
        "data:text/javascript," + encodeURIComponent(preload),
        "server.mjs",
      ],
      {
        env: {
          WAA_TEST: "1",
          WAA_DRAIN_FILE: drain,
          WAA_PHONE_BOTS: JSON.stringify([config]),
        },
        stdio: ["ignore", "ignore", "ignore", "ipc"],
      },
    );
    t.after(() => server.kill());
    const advance = async (ms) => {
      server.send(ms);
      await once(server, "message");
    };
    for (let i = 0; i < 100; i++) {
      if (server.exitCode !== null) throw Error("isolated server unavailable");
      if (await fetch(origin).catch(() => null)) break;
      await delay(70);
    }
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());
    const mobile = {
      viewport: { width: 375, height: 760 },
      isMobile: true,
      hasTouch: true,
    };
    const a = await browser.newPage(mobile),
      b = await browser.newPage(mobile),
      second = await browser.newPage(),
      anon = await browser.newPage();
    const errors = [];
    for (const p of [a, b, second, anon]) {
      p.setDefaultTimeout(7500);
      p.on("pageerror", (err) => errors.push(err.name));
    }
    await a.goto(origin + "/#devices");
    const auth = await register(a);
    await a.waitForSelector("#phonePanel");
    const me = await ok(a, "me"),
      login = me.login,
      ref = me.phone.ref;
    assert.equal(me.phone.name, config.name);
    assert.equal(me.phone.online, false);
    assert.ok(await a.isDisabled("#phoneConnect"));
    assert.ok(await a.isHidden("#manualDevice"));
    await deny(a, "begin", { login, mode: "phone", ref });
    await b.goto(origin + "/#devices");
    await register(b); // exactly the same display name, different owner
    const stranger = await ok(b, "me");
    assert.ok(!("phone" in stranger));
    assert.ok(!("phone" in (await ok(b, "permissions"))));
    assert.ok(await b.isHidden("#phonePanel"));
    assert.ok(await b.isVisible("#manualDevice"));
    await deny(b, "begin", { mode: "phone", ref, login: stranger.login });
    await deny(anon, "begin", { mode: "phone", ref });
    await deny(a, "botlink", { op: "hello", pub: config.pub });
    await deny(anon, "botlink", { op: "hello", pub: (await identity()).pub });
    const { nonce } = await ok(anon, "botlink", {
      op: "hello",
      pub: config.pub,
    });
    const bad = {
      pub: config.pub,
      op: "listen",
      nonce,
      signature: word() + word(),
    };
    await deny(anon, "botlink", bad);
    bad.signature = sign(
      "sha256",
      Buffer.from(
        JSON.stringify(["waa-phone-v1", origin, "listen", nonce, null]),
      ),
      { key: privateKey, dsaEncoding: "ieee-p1363" },
    ).toString("base64url");
    await deny(anon, "botlink", bad); // even a valid signature cannot reuse a nonce
    assert.equal((await ok(a, "me")).phone.online, false);
    const operations = [];
    let checks = 0,
      hold,
      shape = true;
    const start = (inspect = true) => {
      const stop = new AbortController();
      const loop = serve({
        origin,
        privateKey,
        signal: stop.signal,
        current: async () => {
          checks++;
        },
        request: !inspect
          ? undefined
          : async (data) => {
              const response = await fetch(origin + "/api/botlink", {
                headers: { Origin: origin, "Content-Type": "application/json" },
                method: "POST",
                signal: stop.signal,
                body: JSON.stringify(data),
              });
              if (!response.ok) throw Error("signing request rejected");
              const r = await response.json();
              if (r.job) {
                shape =
                  shape &&
                  Object.keys(r.job).sort().join(",") === "digest,nonce,op" &&
                  /^[\w-]{43}$/.test(r.job.digest) &&
                  /^[\w-]{43}$/.test(r.job.nonce);
                operations.push(r.job.op);
                if (hold) await hold;
              }
              return r;
            },
      });
      t.after(() => stop.abort());
      return { stop, loop };
    };
    const signer = start();
    for (let i = 0; i < 100 && !(await ok(a, "me")).phone.online; i++)
      await delay(30);
    await a.click("#reloadPermissions");
    await a.waitForSelector("#phoneConnect:enabled");
    await a.click("#phoneMore");
    assert.ok(await a.isVisible("#manualDevice"));
    await a.click("#phoneMore");
    await deny(a, "begin", { mode: "phone", ref: word(), login });
    await deny(a, "begin", { mode: "phone", ref });
    const invalid = await ok(a, "begin", { mode: "phone", ref, login });
    await deny(a, "finish", { id: invalid.id, login, response: {} });
    assert.equal((await ok(a, "bots")).length, 0);
    await a.click("#phoneConnect");
    await a.waitForSelector("#phoneControls");
    const phone = (await ok(a, "me")).phone;
    const linked = phone.link;
    assert.ok(linked && phone.bot);
    assert.equal((await ok(a, "bots")).length, 1);
    assert.ok(
      await a.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    assert.ok(!JSON.stringify(me).includes(config.pub));
    assert.equal(await a.textContent("#deviceCode"), "");
    assert.equal(await a.textContent("#code"), "");
    await deny(a, "unpair", { bot: phone.bot, login });
    await deny(b, "botcheck", { ref: linked, login: stranger.login });
    await deny(a, "botcheck", { ref: word(), login });
    await a.click("#phoneCheck");
    await a.waitForFunction(() =>
      document.querySelector("#phoneNotice").textContent.includes("応答と署名"),
    );
    assert.deepEqual(operations, ["connect", "check"]);
    assert.ok(checks >= 3);
    await second.goto(origin + "/#devices");
    const other = await authenticator(second);
    const { credentials } = await auth.cdp.send("WebAuthn.getCredentials", {
      authenticatorId: auth.authenticatorId,
    });
    await other.cdp.send("WebAuthn.addCredential", {
      authenticatorId: other.authenticatorId,
      credential: credentials[0],
    });
    await second.click("#login");
    await second.waitForSelector("#phonePanel");
    const next = await ok(second, "me");
    // Carry back the virtual authenticator's new counter, as a single
    // physical authenticator shared by two browser sessions would.
    const synced = await other.cdp.send("WebAuthn.getCredentials", {
      authenticatorId: other.authenticatorId,
    });
    await auth.cdp.send("WebAuthn.removeCredential", {
      authenticatorId: auth.authenticatorId,
      credentialId: credentials[0].credentialId,
    });
    await auth.cdp.send("WebAuthn.addCredential", {
      authenticatorId: auth.authenticatorId,
      credential: synced.credentials[0],
    });
    assert.ok(next.phone.elsewhere && !next.phone.link);
    await deny(second, "botcheck", { login: next.login, ref: linked });
    await deny(second, "begin", { mode: "phone", login: next.login, ref });
    const data = {
      minutes: 5,
      max: 1,
      ticket: word(),
      pub: (await identity()).pub,
      name: "別の名前",
    };
    await deny(b, "create", { ...data, login: stranger.login, phone: linked });
    await deny(a, "create", { ...data, login, phone: linked, directory: true });
    await deny(a, "create", { ...data, login, phone: linked, human: true });
    await a.click("#phoneUse");
    await a.click("#openLive");
    assert.ok(await a.isChecked("#usePhone"));
    await a.click("#start");
    await a.waitForSelector("#share");
    assert.equal(operations.at(-1), "create");
    const invite = await a.inputValue("#link");
    await b.goto(invite).catch(() => {
      throw Error("invitation failed");
    });
    await b.waitForSelector("#preview:not(:empty)");
    assert.ok((await b.textContent("#preview")).includes(config.name));
    await b.fill("#nickname", "参加者");
    await b.click("#start");
    await b.getByText("承認待ち").waitFor();
    assert.equal(await b.locator("textarea").count(), 0);
    await a.getByRole("button", { name: "承認する", exact: true }).click();
    await b.fill("textarea", "試験用の挨拶");
    await b.getByText("送信", { exact: true }).click();
    await a.getByText("試験用の挨拶").waitFor();
    await a.fill("textarea", "確認できました");
    await a.getByText("送信", { exact: true }).click();
    await b.getByText("確認できました", { exact: true }).waitFor();
    assert.deepEqual(operations, ["connect", "check", "create"]);
    // A proof for a durable invitation does not open another live room.
    writeFileSync(drain, "");
    await deny(a, "create", { ...data, login, phone: linked });
    const held = await ok(a, "dialog", {
      op: "create",
      retain: true,
      max: 1,
      ticket: word(),
      pub: (await identity()).pub,
      login,
      phone: linked,
    });
    const persistent = await ok(a, "dialog", { op: "list", login });
    assert.ok(
      persistent.invites.some(
        (x) => x.room === held.room && x.label === config.name,
      ),
    );
    await ok(a, "dialog", { op: "revoke", room: held.room, login });
    rmSync(drain);
    await nav(a, "devices");
    a.once("dialog", (d) => d.accept());
    await a.click("#phoneStop");
    await a.waitForSelector("#phoneConnect:enabled");
    await deny(a, "botcheck", { ref: linked, login });
    assert.ok(!(await ok(a, "permissions")).connections.length);
    assert.equal((await ok(a, "bots")).length, 1);
    await a.goto(origin + "/#devices");
    await a.click("#phoneConnect");
    await a.waitForSelector("#phoneControls");
    const renewed = (await ok(a, "me")).phone;
    assert.ok(renewed.link !== linked && renewed.bot === phone.bot);
    const room = await ok(b, "create", data);
    await ok(a, "join", {
      ...data,
      room: room.room,
      pub: (await identity()).pub,
      login,
      phone: renewed.link,
    });
    const state = await ok(b, "poll", room);
    assert.ok(state.peers[0].bot === phone.bot && state.peers[0].operator);
    assert.equal(state.peers[0].name, config.name);
    assert.equal(state.peers[0].accepted, false);
    assert.equal(operations.at(-1), "join");
    await ok(b, "close", room);
    // Disconnect wins even if the already dispatched proof arrives late.
    let release;
    hold = new Promise((resolve) => {
      release = resolve;
    });
    const creating = call(a, "create", { ...data, login, phone: renewed.link });
    for (let i = 0; i < 120 && operations.at(-1) !== "create"; i++)
      await delay(30);
    assert.equal(operations.at(-1), "create");
    await ok(a, "disconnect", { login });
    release();
    assert.equal((await creating).status(), 400);
    assert.ok(shape);
    assert.ok(!(await ok(a, "permissions")).connections.length);
    signer.stop.abort();
    await signer.loop;
    await advance(61000);
    await deny(a, "begin", { mode: "phone", ref, login });
    assert.equal((await ok(a, "me")).phone.online, false);
    await a.click("#reloadPermissions");
    await a.waitForSelector("#phoneConnect:disabled");
    const again = start(false);
    for (let i = 0; i < 100 && !(await ok(a, "me")).phone.online; i++)
      await delay(30);
    await a.click("#reloadPermissions");
    await a.click("#phoneConnect");
    await a.waitForSelector("#phoneControls");
    const live = (await ok(a, "me")).phone;
    assert.ok(live.link !== renewed.link && live.bot === phone.bot);
    await deny(a, "botcheck", { ref: renewed.link, login });
    await ok(a, "botcheck", { ref: live.link, login });
    await a.click("#phoneUse");
    await a.click("#openLive");
    await again.stop.abort();
    await again.loop;
    await advance(36000);
    await deny(a, "botcheck", { ref: live.link, login });
    await deny(a, "create", { ...data, login, phone: live.link });
    await a.click("#start");
    await a.waitForFunction(() =>
      document.querySelector("#notice").textContent.includes("Bot"),
    );
    assert.ok(await a.isHidden("#share"));
    await nav(a, "account");
    a.once("dialog", (d) => d.accept());
    await a.locator("#bots button").first().click();
    await a.waitForFunction(() =>
      document
        .querySelector("#notice")
        .textContent.includes("登録を解除しました"),
    );
    assert.equal((await ok(a, "bots")).length, 0);
    assert.ok(!(await ok(a, "me")).phone.link);
    assert.deepEqual(errors, []);
  },
);
