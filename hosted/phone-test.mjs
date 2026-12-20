import { test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { dialogStore, decisionPayload } from "./contacts.mjs";
import { decisions } from "./decision-admin.mjs";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import {
  mkdtempSync,
  rmSync,
  readFileSync,
  statSync,
  readdirSync,
  writeFileSync,
  chmodSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import {
  createHash,
  generateKeyPairSync,
  createPublicKey,
  verify,
  randomBytes,
  randomUUID,
  sign,
} from "node:crypto";
import { chromium } from "playwright";
import { otherMethods, register, authenticator } from "./account-test.mjs";
import { identity, ticketHash } from "./channel.js";
import {
  invitation,
  localBot,
  serve,
} from "../integrations/watch-bot/bridge.mjs";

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

test("the invite command writes only a new private JSON file and never prints the link", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/watch-command-");
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const cli = dir + "/fake",
    config = dir + "/watch.json",
    out = dir + "/private.json";
  const id = randomUUID(),
    name = "fixture",
    site = "https://watch.invalid";
  const bots = [{ id, name, paused: false }];
  writeFileSync(
    cli,
    "#!/bin/sh\necho '" +
      JSON.stringify({ ok: true, result: { bots } }) +
      "'\n",
    { mode: 0o700 },
  );
  writeFileSync(
    config,
    JSON.stringify({ cli, id, name, origin: site, owner: word() }),
    { mode: 0o600 },
  );
  // The subprocess uses its real file and fetch paths. Only the two HTTPS
  // responses have been replaced, without opening a network connection.
  const mock = `
    import { randomBytes } from "node:crypto";
    const token = () => randomBytes(32).toString("base64url");
    const nonce = token();
    globalThis.fetch = async (url, options) => {
      const body = JSON.parse(options.body);
      if (url !== "https://watch.invalid/api/botlink" || options.redirect !== "error" ||
          options.credentials !== "omit" || options.headers.Origin !== "https://watch.invalid")
        throw Error();
      if (body.op === "hello") return Response.json({nonce});
      if (body.op !== "offer" || body.nonce !== nonce || body.commitment?.length !== 43 ||
          body.signature?.length !== 86) throw Error();
      return Response.json({room:token(),until:Date.now()+86400000});
    };
  `;
  async function run(mode, ...args) {
    const child = spawn(
      process.execPath,
      [
        "--import",
        "data:text/javascript," + encodeURIComponent(mock),
        "../integrations/watch-bot/bridge.mjs",
        mode,
        config,
        ...args,
      ],
      { env: {}, stdio: ["ignore", "pipe", "pipe"] },
    );
    let stdout = 0,
      stderr = "";
    child.stdout.on("data", (s) => {
      stdout += s.length;
    });
    child.stderr.on("data", (s) => {
      stderr += s.toString();
    });
    const [code] = await once(child, "close");
    assert.equal(stdout, 0);
    assert.ok(
      code === 0
        ? !stderr
        : stderr.trim() ===
            "Check the local Bot, Watch origin and private configuration.",
    );
    return code;
  }
  assert.equal(await run("init"), 0);
  assert.equal(await run("invite", out), 0);
  assert.equal(statSync(out).mode & 0o777, 0o600);
  const text = readFileSync(out, "utf8");
  let issued;
  try {
    issued = JSON.parse(text);
  } catch {
    throw Error("invalid private output");
  }
  assert.ok(
    /^https:\/\/watch\.invalid\/#ask1\.[\w-]{43}\.[\w-]{43}$/.test(issued.link),
  );
  assert.ok(Number.isSafeInteger(issued.until) && issued.until > Date.now());
  assert.equal(await run("invite", out), 1);
  assert.ok(readFileSync(out, "utf8") === text);
  assert.equal(await run("invite", "relative.json"), 1);
  const review = dir + "/review.json",
    witnessed = dir + "/sealed.json";
  const [{ owner, pub }] = JSON.parse(readFileSync(dir + "/provision.json"));
  const observed = {
    origin: site,
    owner,
    pub,
    mode: "two-way",
    at: Date.now(),
    rooms: [randomBytes(32).toString("hex")],
    pins: [word()],
  };
  writeFileSync(review, JSON.stringify(observed), { mode: 0o600 });
  assert.equal(await run("witness-owner-decision", witnessed, review), 0);
  assert.equal(statSync(witnessed).mode & 0o777, 0o600);
  const proof = JSON.parse(readFileSync(witnessed));
  const verifier = createPublicKey(readFileSync(dir + "/bot.pem"));
  assert.ok(
    verify(
      "sha256",
      decisionPayload(site, owner, observed.pins[0], observed.at),
      { key: verifier, dsaEncoding: "ieee-p1363" },
      Buffer.from(proof.seals[0], "base64url"),
    ),
  );
  assert.equal(await run("witness-owner-decision", witnessed, review), 1);
  writeFileSync(review, JSON.stringify({ ...observed, owner: word() }));
  assert.equal(
    await run("witness-owner-decision", dir + "/bad.json", review),
    1,
  );
  chmodSync(dir, 0o755);
  assert.equal(await run("invite", dir + "/public.json"), 1);
});

async function setupWatch(t, allowOffers = false) {
  const { privateKey, id, config } = fixture();
  if (allowOffers) config.allowOffers = true;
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
    // Test-only access over parent IPC, never a test endpoint in the service.
    import {DatabaseSync} from "node:sqlite";
    import {decisions} from ${JSON.stringify(new URL("./decision-admin.mjs", import.meta.url).href)};
    const prepare=DatabaseSync.prototype.prepare;
    let memory;
    DatabaseSync.prototype.prepare=function(...args){
      memory??=this;
      return prepare.apply(this,args);
    };
    process.on("message",msg=>{
      if(typeof msg==="number"){offset+=msg;process.send(true);return}
      try{process.send(decisions(memory, msg.config, msg.input, msg.mode))}
      catch{process.send(null)}
    });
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
  const operator = async (mode, input) => {
    server.send({ mode, config: { ...config, origin }, input });
    const [answer] = await once(server, "message");
    return answer;
  };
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
  await otherMethods(a);
  await a.waitForSelector("#phonePanel");
  const me = await ok(a, "me"),
    login = me.login,
    ref = me.phone.ref;
  return {
    privateKey,
    config,
    operator,
    advance,
    drain,
    browser,
    a,
    b,
    second,
    anon,
    errors,
    auth,
    me,
    login,
    ref,
  };
}

test(
  "mobile Watch registers and verifies the owner's live Bot, with no handoff secret",
  { timeout: 75000 },
  async (t) => {
    const {
      privateKey,
      config,
      advance,
      drain,
      browser,
      a,
      b,
      second,
      anon,
      errors,
      auth,
      me,
      login,
      ref,
    } = await setupWatch(t);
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
    assert.ok(await b.isHidden("#manualDevice"));
    await otherMethods(b);
    await b.waitForSelector("#assistantStart:enabled");
    await b.click("#phoneMore");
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
    assert.equal(phone.allowOffers, undefined);
    await assert.rejects(
      invitation({
        origin,
        owner: config.owner,
        privateKey,
        current: async () => {},
        request: (data) => ok(anon, "botlink", data),
      }),
    );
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
    await otherMethods(second);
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
    if (await a.isVisible("#editInvite")) await a.click("#editInvite");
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
    await otherMethods(a);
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
    // The connected view no longer shows an empty permissions section.
    // Check the live connection or re-enter the screen if it already changed.
    if (await a.isVisible("#phoneCheck")) await a.click("#phoneCheck");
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
    if (await a.isVisible("#editInvite")) await a.click("#editInvite");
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

test(
  "a local Bot invitation accepts one application without a host session or chat authority",
  { timeout: 85000 },
  async (t) => {
    const { privateKey, config, a, b, second, anon, errors, login } =
      await setupWatch(t, true);
    const ctl = new AbortController();
    let snapshots = 0;
    const current = async () => {
      snapshots++;
    };
    const worker = serve({ origin, privateKey, current, signal: ctl.signal });
    t.after(async () => {
      ctl.abort();
      await worker;
    });
    for (let i = 0; i < 100 && !(await ok(a, "me")).phone.online; i++)
      await delay(40);
    const act = (extra = {}) =>
      invitation({
        origin,
        privateKey,
        current,
        owner: config.owner,
        request: (data) => ok(anon, "botlink", data),
        ...extra,
      });
    await assert.rejects(act()); // not registered
    await a.click("#reloadPermissions");
    await a.click("#phoneConnect");
    await a.waitForSelector("#phoneControls");
    a.once("dialog", (d) => d.accept());
    await a.click("#phoneStop");
    await a.waitForSelector("#phoneConnect:enabled");
    assert.ok(!(await ok(a, "me")).phone.link);
    await assert.rejects(act({ owner: word() }));
    await assert.rejects(
      act({
        current: async () => {
          throw Error();
        },
      }),
    );
    for (const transform of [
      (data) => ({ ...data, commitment: word() }),
      (data) => ({ ...data, op: "listen" }),
      (data) => ({ ...data, write: true }),
    ])
      await assert.rejects(
        act({
          request: (data) =>
            ok(anon, "botlink", data.op === "offer" ? transform(data) : data),
        }),
      );
    // No host page or user-bound Bot session is active.
    await a.goto("about:blank");
    let used;
    async function issue() {
      const link = await act({
        request: async (data) => {
          if (data.op === "offer") used = data;
          return ok(anon, "botlink", data);
        },
      });
      const [mode, room, secret] = new URL(link.link).hash.slice(1).split(".");
      assert.ok(mode === "ask1" && new URL(link.link).origin === origin);
      const ticket = await ticketHash(secret);
      assert.ok(
        !JSON.stringify(used).includes(secret) &&
          !JSON.stringify(used).includes(ticket),
      );
      assert.equal(used.commitment, hash("waa-offer:" + ticket));
      return { ...link, room, ticket };
    }
    const first = await issue();
    await deny(anon, "botlink", used);
    const secondLink = await issue();
    const cancel = await issue();
    const orphan = await issue();
    const captured = await ok(a, "dialog", { op: "list", login });
    assert.equal(captured.invites.length, 4);
    assert.ok(!JSON.stringify(captured).includes(first.ticket));
    assert.ok(
      captured.invites.every((i) => i.offer && i.slots === 1 && !i.pub),
    );
    const preview = ({ room, ticket }) => ({
      room,
      ticket,
      op: "offerPreview",
    });
    await deny(anon, "dialog", preview(first));
    await deny(a, "dialog", { ...preview(first), login });
    await deny(a, "dialog", {
      op: "renew",
      room: first.room,
      login,
      ticket: word(),
    });
    await deny(a, "dialog", {
      op: "preview",
      room: first.room,
      ticket: first.ticket,
      login,
    });
    const open = async (p, link) => {
      try {
        await p.goto(link.link);
      } catch {
        throw Error("open fixture");
      }
      assert.ok(
        p.url() === origin + "/" ||
          (await p.waitForFunction(() => !location.hash)),
      );
    };
    await open(b, first);
    await register(b, false, "申請者");
    const bLogin = (await ok(b, "me")).login;
    await b.waitForSelector("#start:enabled");
    assert.ok((await b.innerText("#preview")).includes(config.name));
    assert.ok(await b.isHidden("#phoneChoice"));
    await deny(b, "dialog", {
      ...preview(first),
      ticket: secondLink.ticket,
      login: bLogin,
    });
    await deny(b, "dialog", {
      op: "withdraw",
      room: cancel.room,
      login: bLogin,
    });
    await b.click("#useDisplay");
    await b.click("#start");
    await b.waitForSelector("#chatApproval");
    assert.ok(await b.isHidden("#comparison"));
    assert.ok(await b.isHidden("#prepareChat"));
    assert.ok(await b.isHidden("#chatDecisions"));
    assert.ok((await b.innerText("#approvalTitle")).includes("申請しました"));
    assert.ok(
      (await b.innerText("#chatSource")).includes("Bot が招待し、持ち主が対応"),
    );
    const guestReq = (await ok(b, "dialog", { op: "list", login: bLogin }))
      .threads[0];
    assert.ok(guestReq.preparing && !guestReq.peer);
    const { id, pub } = guestReq;
    await deny(b, "dialog", { ...preview(first), login: bLogin });
    await deny(b, "dialog", {
      ...preview(first),
      op: "apply",
      login: bLogin,
      pub: (await identity()).pub,
      retain: true,
      name: "duplicate",
    });
    await deny(a, "dialog", { op: "withdraw", login, room: first.room });
    for (const [p, s] of [
      [a, login],
      [b, bLogin],
    ]) {
      await deny(p, "dialog", {
        op: "allow",
        id,
        login: s,
        peer: pub,
        write: true,
      });
      await deny(p, "dialog", {
        op: "send",
        id,
        login: s,
        kind: "text",
        via: "watch",
        box: word(),
        mid: word(),
      });
    }
    const prepare = {
      op: "prepare",
      id,
      retain: true,
      pub: (await identity()).pub,
      peer: pub,
    };
    await deny(b, "dialog", { ...prepare, login: bLogin });
    await deny(a, "dialog", { ...prepare, login, peer: word() });
    await deny(a, "dialog", { ...prepare, login, pub });
    await deny(a, "dialog", { ...prepare, login, write: true });
    await b.goto("about:blank");
    await open(second, secondLink);
    await register(second, false, "別の申請者");
    await second.waitForSelector("#start:enabled");
    await second.click("#useDisplay");
    await second.click("#start");
    await second.waitForSelector("#chatApproval");
    const other = (await ok(second, "me")).login;
    await deny(second, "dialog", { op: "read", login: other, id });
    await deny(second, "dialog", { op: "decline", login: other, id });
    await deny(second, "dialog", { ...prepare, login: other });
    await ok(a, "dialog", { op: "withdraw", login, room: cancel.room });
    await deny(b, "dialog", { ...preview(cancel), login: bLogin });
    await a.bringToFront();
    await a.goto(origin);
    await a.waitForSelector("#cloudIndex button.cloudRow");
    assert.equal(await a.locator("#cloudIndex button.cloudRow").count(), 2);
    await a
      .locator("#cloudIndex button.cloudRow")
      .filter({ has: a.getByText("申請者", { exact: true }) })
      .click();
    await a.waitForSelector("#prepareChat");
    assert.ok(
      (await a.innerText("#chatSource")).includes("自分の Bot から招待"),
    );
    assert.ok((await a.innerText("#chatSource")).includes("承認期限"));
    assert.ok(await a.isHidden("#chatDecisions"));
    // A failed preparation must remain retryable. Index polling should not
    // erase the explanation, issue a new invitation or approve the applicant.
    const onceFailed = (route) => {
      if (route.request().postDataJSON()?.op !== "prepare")
        return route.continue();
      return route.fulfill({ status: 400, json: {} });
    };
    await a.route("**/api/dialog", onceFailed);
    await a.click("#prepareChat");
    await a
      .locator("#chatStatus")
      .filter({ hasText: "照合コードを表示できませんでした" })
      .waitFor();
    await a.unroute("**/api/dialog", onceFailed);
    assert.ok((await ok(a, "dialog", { op: "read", id, login })).preparing);
    await a.click("#prepareChat");
    await a.waitForSelector("#comparison:not(:empty)");
    assert.ok(await a.isDisabled("#bothWays"));
    assert.ok(await a.isHidden("#prepareChat"));
    assert.equal((await ok(a, "dialog", { op: "read", id, login })).mode, -1);
    await deny(a, "dialog", { ...prepare, login });
    await b.goto(origin);
    await b.click("#cloudIndex button.cloudRow");
    await b.waitForSelector("#comparison:not(:empty)");
    assert.ok(
      (await a.textContent("#comparison")) ===
        (await b.textContent("#comparison")),
    );
    await a.check("#compared");
    await a.click("#bothWays");
    await a.click("#signStepUp");
    await a.waitForSelector("#chatComposer textarea");
    await a.fill("#chatComposer textarea", "会話を始めます");
    await a.click("#chatComposer button");
    await b.bringToFront();
    await b.waitForSelector("#chatLog .message p");
    assert.ok((await b.innerText("#chatLog")).includes("会話を始めます"));
    await b.fill("#chatComposer textarea", "返信です");
    await b.click("#chatComposer button");
    await b.getByText("返信です", { exact: true }).waitFor();
    await a.bringToFront();
    await a.reload();
    await a
      .locator("#cloudIndex button.cloudRow")
      .filter({ has: a.getByText("申請者", { exact: true }) })
      .click();
    await a.getByText("返信です", { exact: true }).waitFor();
    await a.reload();
    assert.equal(
      (await ok(second, "dialog", { op: "list", login: other })).threads[0]
        .preparing,
      true,
    );
    assert.ok(!(await ok(a, "permissions")).connections.length);
    assert.ok(snapshots > 5);
    // Removing the Bot invalidates unclaimed links and requests, never an
    // independent conversation already accepted by both people.
    await nav(a, "account");
    a.once("dialog", (d) => d.accept());
    await a.locator("#bots button").first().click();
    await a.waitForFunction(() => !document.querySelector("#bots button"));
    await deny(b, "dialog", { ...preview(orphan), login: bLogin });
    assert.ok(
      !(await ok(second, "dialog", { op: "list", login: other })).threads
        .length,
    );
    assert.equal(
      (await ok(b, "dialog", { op: "read", id, login: bLogin })).messages
        .length,
      2,
    );
    await assert.rejects(act());
    assert.deepEqual(errors, []);
  },
);

test("a Bot offer and its one application expire independently, without extending the approval window", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/watch-invite-");
  let db,
    store,
    enabled = true;
  const day = 86400000;
  let ms = Date.now();
  const check = (ok) => {
    if (!ok) throw Error("invalid");
  };
  const sql = (q) => db.prepare(q);
  function open() {
    db?.close();
    db = new DatabaseSync(dir + "/chat.db");
    db.exec(`pragma foreign_keys=on;
      create table if not exists users(id text primary key);
      create table if not exists bots(id text primary key);
      insert or ignore into users values('owner'),('guest'),('extra');
      insert or ignore into bots values('paired')`);
    store = dialogStore({
      db,
      sql,
      token: word,
      now: () => ms,
      check,
      key: (x) => x,
      name: (x) => x,
      limit: () => {},
      minute: 60000,
      hash,
      registered: (owner, bot) =>
        enabled && owner === "owner" && bot === "paired",
    });
  }
  t.after(() => {
    db?.close();
    rmSync(dir, { recursive: true, force: true });
  });
  open();
  const run = (owner, op, data = {}) =>
    store.handle({ owner }, { op, ...data }, "local");
  function issue() {
    const ticket = word();
    const info = store.offer(
      "owner",
      "paired",
      "案内係",
      hash("waa-offer:" + ticket),
      "local",
    );
    assert.equal(info.until, ms + day);
    return { room: info.room, ticket };
  }
  const make = () => ({ pub: word(), name: "申請者", retain: true });
  const first = issue(),
    next = issue(),
    revoked = issue();
  const waiting = run("guest", "apply", { ...revoked, ...make() });
  const read = { id: waiting.id };
  assert.throws(() => run("extra", "read", read));
  assert.equal(run("guest", "read", read).mode, -1);
  run("guest", "decline", read);
  assert.throws(() => run("guest", "apply", { ...revoked, ...make() }));
  ms += day - 10;
  open();
  enabled = false;
  assert.throws(() => run("guest", "offerPreview", first));
  assert.deepEqual(run("owner", "list").invites, []);
  enabled = true;
  const apply = run("guest", "apply", { ...first, ...make() });
  assert.equal(apply.until, ms + day);
  ms += 10;
  assert.throws(() => run("guest", "offerPreview", next));
  store.expire();
  open();
  const [offer] = run("owner", "list").threads;
  assert.ok(offer.preparing && offer.id === apply.id);
  assert.equal(run("guest", "list").invites.length, 0);
  assert.ok(
    sql("select commitment is null as consumed from chat_offers").get()
      .consumed,
  );
  const prepare = { id: offer.id, peer: offer.peer, pub: word(), retain: true };
  assert.throws(() => run("extra", "prepare", prepare));
  // A failed promotion must not consume the pending request.
  db.exec(
    "create trigger reject before insert on chat_threads begin select raise(abort,'fixture'); end;",
  );
  assert.throws(() => run("owner", "prepare", prepare));
  assert.equal(sql("select count(*) n from chat_invites").get().n, 0);
  assert.equal(run("guest", "list").threads.length, 1);
  db.exec("drop trigger reject");
  ms = apply.until - 1;
  const chosen = run("owner", "prepare", prepare);
  assert.ok(
    chosen.host &&
      !chosen.preparing &&
      chosen.mode === -1 &&
      chosen.until === apply.until,
  );
  assert.throws(() => run("owner", "prepare", prepare));
  assert.equal(sql("select count(*) n from chat_offers").get().n, 0);
  ms = apply.until;
  assert.throws(() =>
    run("owner", "allow", { id: offer.id, peer: offer.peer, write: true }),
  );
  store.expire();
  assert.equal(run("guest", "list").threads.length, 0);
  const old = run("guest", "apply", { ...issue(), ...make() });
  ms += day;
  assert.throws(() =>
    run("owner", "prepare", {
      id: old.id,
      peer: old.pub,
      pub: word(),
      retain: true,
    }),
  );
  store.expire();
  assert.ok(!store.has("guest") && !store.has("owner"));
  run("guest", "apply", { ...issue(), ...make() });
  db.exec("delete from users where id='guest'");
  assert.equal(sql("select count(*) n from chat_offers").get().n, 0);
  issue();
  db.exec("delete from users where id='owner'");
  assert.equal(sql("select count(*) n from chat_offers").get().n, 0);
  assert.deepEqual(sql("pragma foreign_key_check").all(), []);
});

const roomHash = (s) => createHash("sha256").update(s).digest("hex");
function witness(data, privateKey) {
  return {
    ...data,
    seals: data.pins.map((pin) =>
      sign("sha256", decisionPayload(data.origin, data.owner, pin, data.at), {
        key: privateKey,
        dsaEncoding: "ieee-p1363",
      }).toString("base64url"),
    ),
  };
}

test(
  "two exact owner decisions wait for this browser, then open together with independent keys",
  { timeout: 90000 },
  async (t) => {
    const { privateKey, config, operator, a, b, second, anon, errors, login } =
      await setupWatch(t, true);
    const ctl = new AbortController(),
      current = async () => {};
    const worker = serve({ origin, privateKey, current, signal: ctl.signal });
    t.after(async () => {
      ctl.abort();
      await worker;
    });
    for (let i = 0; i < 100 && !(await ok(a, "me")).phone.online; i++)
      await delay(40);
    await a.click("#reloadPermissions");
    await a.click("#phoneConnect");
    await a.waitForSelector("#phoneControls");
    a.once("dialog", (d) => d.accept());
    await a.click("#phoneStop");
    await a.waitForSelector("#phoneConnect:enabled");
    await a.goto("about:blank");
    const rooms = [];
    for (const [page, label] of [
      [b, "一人目"],
      [second, "二人目"],
    ]) {
      const { link } = await invitation({
        origin,
        privateKey,
        current,
        owner: config.owner,
        request: (data) => ok(anon, "botlink", data),
      });
      rooms.push(roomHash(new URL(link).hash.split(".")[1]));
      try {
        await page.goto(link);
      } catch {
        throw Error("open fixture");
      }
      await register(page, false, label);
      await page.waitForSelector("#start:enabled");
      await page.click("#useDisplay");
      await page.click("#start");
      await page.waitForSelector("#chatApproval");
    }
    const list = async () =>
      (await ok(a, "dialog", { op: "list", login })).threads;
    const pending = await list();
    assert.equal(pending.length, 2);
    const keys = await Promise.all(
      pending.map(async (t) => ({
        id: t.id,
        peer: t.peer,
        pub: (await identity()).pub,
      })),
    );
    const receive = { op: "receive", login, keys, retain: true };
    const input = { owner: config.owner, rooms, at: Date.now() };
    await deny(a, "dialog", receive);
    await deny(a, "dialog", { op: "record", login, ...input });
    assert.ok(
      !(await operator("inspect", {
        ...input,
        rooms: [rooms[0], roomHash(word())],
      })),
    );
    assert.ok(!(await operator("inspect", { ...input, at: input.at - 60000 })));
    const plan = await operator("inspect", input);
    assert.ok(plan && plan.pins.length === 2, "exact claims located");
    const sealed = witness(plan, privateKey);
    for (const change of [
      { pins: [...sealed.pins].reverse() },
      { seals: [sealed.seals[0], sealed.seals[0]] },
      { rooms: [sealed.rooms[0], sealed.rooms[0]] },
      { at: sealed.at - 1 },
      { mode: "other" },
      { origin: origin + "/other" },
      { owner: word() },
    ])
      assert.ok(!(await operator("record", { ...sealed, ...change })));
    assert.ok((await list()).every((t) => !t.approved && t.preparing));
    assert.equal((await operator("record", sealed))?.count, 2);
    assert.ok(!(await operator("record", sealed)));
    const approved = await list();
    assert.ok(
      approved.every(
        (t) => t.approved && t.preparing && t.mode === -1 && !t.until && !t.pub,
      ),
    );
    assert.ok(!JSON.stringify(approved).includes(sealed.seals[0]));
    await deny(a, "dialog", { login, op: "prepare", ...keys[0], retain: true });
    await deny(a, "dialog", {
      login,
      op: "allow",
      id: keys[0].id,
      peer: keys[0].peer,
      write: true,
    });
    await deny(anon, "dialog", receive);
    await deny(b, "dialog", { ...receive, login: (await ok(b, "me")).login });
    for (const changes of [
      { keys: [keys[0], { ...keys[1], peer: keys[0].peer }] },
      { keys: [keys[0], { ...keys[1], pub: keys[0].pub }] },
      { keys: [keys[0], keys[0]] },
      { retain: false },
      { approved: true },
    ])
      await deny(a, "dialog", { ...receive, ...changes });
    assert.ok((await list()).every((t) => t.approved && t.preparing));
    await second.bringToFront();
    await second
      .locator("#approvalTitle")
      .filter({ hasText: "承認済み" })
      .waitFor();
    assert.ok(await second.isHidden("#prepareChat"));
    assert.ok(await second.isHidden("#chatComposer"));
    await a.bringToFront();
    await a.goto(origin + "/#watch");
    await a.waitForSelector("#receiveApproved");
    assert.equal(
      await a.textContent("#receiveApproved"),
      "このブラウザで2件を開く",
    );
    assert.ok((await list()).every((t) => t.approved && t.preparing));
    const fail = (route) =>
      route.request().postDataJSON()?.op === "receive"
        ? route.fulfill({ status: 400, json: {} })
        : route.continue();
    await a.route("**/api/dialog", fail);
    await a.tap("#receiveApproved");
    await a
      .locator("#cloudIndex [role=status]")
      .filter({ hasText: "開けませんでした" })
      .waitFor();
    await a.unroute("**/api/dialog", fail);
    assert.ok((await list()).every((t) => t.approved && t.preparing));
    await a.tap("#receiveApproved");
    await a.waitForSelector("#receiveApproved", { state: "detached" });
    const ready = await list();
    assert.equal(ready.length, 2);
    assert.ok(
      ready.every(
        (t) =>
          !t.preparing && !t.approved && t.mode === 1 && !!t.peer && !!t.pub,
      ),
    );
    assert.ok(ready[0].pub !== ready[1].pub);
    await deny(a, "dialog", receive);
    await a.goto("about:blank");
    for (const [page, label] of [
      [b, "一人目"],
      [second, "二人目"],
    ]) {
      await page.bringToFront();
      await page.waitForSelector("#chatComposer textarea");
      await page.fill("#chatComposer textarea", label + "から送信");
      await page.click("#chatComposer button");
      await page.getByText(label + "から送信", { exact: true }).waitFor();
    }
    for (const [page, label] of [
      [b, "一人目"],
      [second, "二人目"],
    ]) {
      await a.bringToFront();
      await a.goto(origin + "/#watch");
      await a
        .locator("#cloudIndex button.cloudRow")
        .filter({ has: a.getByText(label, { exact: true }) })
        .click();
      await a.getByText(label + "から送信", { exact: true }).waitFor();
      assert.equal(await a.locator("#chatLog .message").count(), 1);
      const code = await a.textContent("#activeCode");
      assert.ok(code && code === (await page.textContent("#activeCode")));
      await a.fill("#chatComposer textarea", label + "へ返信");
      await a.click("#chatComposer button");
      await page.bringToFront();
      await page.getByText(label + "へ返信", { exact: true }).waitFor();
    }
    assert.deepEqual(errors, []);
  },
);

test("an offline receipt survives restart and request expiry but never changes another claim", (t) => {
  const dir = mkdtempSync(tmpdir() + "/watch-decision-");
  const { id, config, privateKey } = fixture();
  const origin = "https://watch.invalid",
    file = dir + "/state.sqlite",
    guard = dir + "/drain";
  config.allowOffers = true;
  const slot = { ...config, origin },
    verifier = createPublicKey(privateKey);
  let db,
    store,
    ms = Date.now() - 5000,
    enabled = true;
  const sql = (q) => db.prepare(q);
  const check = (x) => {
    if (!x) throw Error("rejected");
  };
  function start() {
    db?.close();
    db = new DatabaseSync(file);
    db.exec(`pragma foreign_keys=ON;
     create table if not exists users(id text primary key);
     create table if not exists bots(id text primary key,owner text,pub text unique);`);
    for (const person of [id, "a", "b", "c", "d"])
      sql("insert or ignore into users values(?)").run(person);
    sql("insert or ignore into bots values(?,?,?)").run(
      "paired",
      id,
      config.pub,
    );
    store = dialogStore({
      db,
      sql,
      check,
      hash,
      token: word,
      minute: 60000,
      now: () => ms,
      key: (x) => x,
      name: (x) => x,
      limit: () => {},
      origin,
      audit: () => {},
      registered: (owner, bot) => enabled && owner === id && bot === "paired",
      decisionKey: () =>
        enabled ? { origin, owner: config.owner, verifier } : undefined,
    });
  }
  t.after(() => {
    db?.close();
    rmSync(dir, { force: true, recursive: true });
  });
  start();
  const run = (owner, op, data = {}) =>
    store.handle({ owner }, { op, ...data }, "local");
  function apply(guest) {
    const ticket = word();
    const { room } = store.offer(
      id,
      "paired",
      "fixture",
      hash("waa-offer:" + ticket),
      "local",
    );
    return run(guest, "apply", {
      room,
      ticket,
      pub: word(),
      name: "申請",
      retain: true,
    });
  }
  const a = apply("a"),
    b = apply("b"),
    c = apply("c"),
    d = apply("d");
  const input = {
    owner: config.owner,
    at: ms + 100,
    rooms: [a, b, c].map((o) => roomHash(o.room)),
  };
  const consoleRun = (op, data, expectOk) => {
    const result = spawnSync(
      process.execPath,
      ["decision-admin.mjs", op, file],
      {
        env: {
          WAA_PHONE_BOTS: JSON.stringify([config]),
          WAA_ORIGIN: origin,
          WAA_DRAIN_FILE: guard,
        },
        input: JSON.stringify(data),
        timeout: 4500,
      },
    );
    assert.equal(result.status, expectOk ? 0 : 1);
    if (expectOk) return JSON.parse(result.stdout);
    assert.equal(result.stdout.length, 0);
  };
  const plan = consoleRun("inspect", input, true);
  assert.throws(() =>
    decisions(db, { ...slot, allowOffers: false }, input, "inspect"),
  );
  assert.throws(() => decisions(db, slot, input, "inspect", ms + 86400000));
  const signed = witness(plan, privateKey);
  writeFileSync(guard, "1");
  consoleRun("record", signed, false);
  rmSync(guard);
  sql("update chat_offers set guest_name=? where room=?").run(
    "changed",
    c.room,
  );
  consoleRun("record", signed, false);
  assert.equal(sql("select count(*) n from chat_decisions").get().n, 0);
  sql("update chat_offers set guest_name=? where room=?").run("申請", c.room);
  assert.equal(consoleRun("record", signed, true).count, 3);
  consoleRun("record", signed, false);
  ms += 1000;
  start();
  const read = (g, o) => run(g, "read", { id: o.id });
  assert.ok(
    read(id, a).approved && read("b", b).approved && !read("d", d).approved,
  );
  // Approved Bot introductions are available to the owner directly in
  // Connect AI. Showing them neither materializes keys nor authorizes an AI.
  sql("insert into agent_devices values(?,?,?,?,?,?,?)").run(
    word(),
    id,
    word(),
    word(),
    "local AI",
    "local",
    ms,
  );
  const contacts = () => store.agents.overview({ owner: id }).peers;
  assert.deepEqual(
    contacts()
      .map((p) => p.id)
      .sort(),
    [a.id, b.id, c.id].sort(),
  );
  assert.ok(
    contacts().every((p) => p.preparing && p.approved && !p.mine && !p.child),
  );
  assert.equal(store.agents.overview({ owner: "d" }).peers.length, 0);
  const key = { id: a.id, peer: a.pub, pub: word() };
  const receive = { keys: [key], retain: true };
  assert.throws(() =>
    store.handle(
      { owner: id, parent: "other" },
      { op: "receive", ...receive },
      "local",
    ),
  );
  sql("update chat_offers set guest_pub=? where room=?").run(word(), a.room);
  assert.throws(() => read(id, a));
  assert.throws(() => run(id, "receive", receive));
  sql("update chat_offers set guest_pub=? where room=?").run(a.pub, a.room);
  enabled = false;
  assert.throws(() => run(id, "receive", receive));
  enabled = true;
  run("b", "decline", { id: b.id });
  run(id, "decline", { id: c.id });
  assert.equal(sql("select count(*) n from chat_decisions").get().n, 1);
  ms += 86400000 * 7;
  store.expire();
  start();
  assert.equal(run(id, "list").threads.length, 1);
  assert.ok(read(id, a).approved && read("a", a).approved);
  assert.throws(() => read(id, b));
  assert.throws(() => read(id, d));
  assert.deepEqual(
    contacts().map((p) => p.id),
    [a.id],
  );
  assert.equal(run(id, "receive", receive).ready[0].mode, 1);
  assert.ok(
    contacts().length === 1 &&
      contacts()[0].id === a.id &&
      !contacts()[0].preparing &&
      !contacts()[0].mine,
  );
  assert.equal(sql("select count(*) n from chat_decisions").get().n, 0);
  start();
  store.expire();
  assert.equal(read("a", a).mode, 1);
  assert.throws(() => run(id, "receive", receive));
  assert.deepEqual(sql("pragma foreign_key_check").all(), []);
});

async function startAssistant(p, native = false) {
  await p.goto(origin + "/#devices");
  const auth = await register(p);
  await otherMethods(p);
  await p.waitForSelector("#assistantStart:enabled");
  for (const item of [
    "#phonePanel",
    "#manualDevice",
    "#role",
    "#terminalMode",
    "#issue",
    "#permissions",
    "#disconnect",
  ]) {
    assert.ok(await p.isHidden(item));
  }
  assert.doesNotMatch(
    await p.innerText("#devices"),
    /端末コード|CLI|MCP|登録コード/,
  );
  await p.evaluate((native) => {
    const save = async (s) => {
      window.instruction = s;
    };
    Object.defineProperty(navigator, "share", {
      configurable: true,
      value: native ? ({ text }) => save(text) : undefined,
    });
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: save },
    });
  }, native);
  await p.click("#assistantStart");
  await p.waitForSelector("#assistantCancel");
  const prompt = await p.evaluate(() => window.instruction);
  const link = prompt.split("\n").at(-1);
  const me = await ok(p, "me");
  const state = await ok(p, "permissions");
  assert.ok(
    state.setup.active && link === origin + "/agent#setup." + state.setup.id,
  );
  assert.ok(!prompt.includes(me.login) && !prompt.includes(me.archiveScope));
  assert.equal(await p.textContent("#deviceCode"), "");
  return { ...auth, link, login: me.login, id: state.setup.id };
}

test(
  "assisted setup uses the AI browser, one passkey and no entered codes",
  { timeout: 42000 },
  async (t) => {
    const { b, anon, a, errors } = await setupWatch(t);
    const { link, login, id } = await startAssistant(b, true);
    await anon.goto(link);
    await anon.waitForSelector("#agentStop");
    assert.ok(await anon.isHidden("#deviceField"));
    assert.ok(
      anon.url().startsWith(origin + "/agent#resume.") &&
        !anon.url().includes(id),
    );
    await b.bringToFront();
    await b.waitForSelector("#phoneConnect:enabled");
    const pending = (await ok(b, "me")).phone;
    assert.ok(
      pending.online && pending.pending && !pending.bot && !pending.link,
    );
    assert.ok(!pending.allowOffers && pending.kind === "browser");
    assert.equal((await ok(b, "bots")).length, 0);
    assert.equal((await ok(b, "permissions")).connections.length, 0);
    assert.ok(!(await ok(a, "permissions")).setup);
    await deny(a, "begin", {
      mode: "phone",
      ref: pending.ref,
      login: (await ok(a, "me")).login,
    });
    await deny(b, "begin", { mode: "phone", ref: word(), login });
    await deny(b, "dialog", {
      op: "create",
      retain: true,
      login,
      phone: pending.ref,
      ticket: word(),
      pub: (await identity()).pub,
      max: 1,
    });
    await b.click("#phoneConnect");
    await b.waitForSelector("#phoneControls");
    const active = (await ok(b, "me")).phone;
    assert.ok(
      active.link && active.bot && !active.pending && !active.allowOffers,
    );
    assert.ok(!(await ok(b, "permissions")).setup);
    await deny(b, "unpair", { bot: active.bot });
    await deny(b, "setup", { op: "start", login, id });
    await b.click("#phoneCheck");
    await b.waitForFunction(() =>
      document
        .querySelector("#phoneNotice")
        .textContent.includes("AI から応答"),
    );
    await b.click("#phoneUse");
    assert.ok(await b.isChecked("#usePhone"));
    assert.ok(await b.isVisible("#simpleInvite"));
    assert.ok(await b.isHidden("#chatSlots"));
    assert.ok(await b.isHidden("#chatMode"));
    assert.ok(await b.isHidden("#nickname"));
    await b.click("#start");
    await b.waitForSelector("#chat");
    assert.ok(
      (await ok(b, "dialog", { op: "list", login })).invites.some(
        (x) => x.label === active.name,
      ),
    );
    await nav(b, "account");
    assert.ok(await b.isHidden("#botname"));
    b.once("dialog", (d) => d.accept());
    await b.locator("#bots button").first().click();
    await b.waitForFunction(() => !document.querySelector("#bots button"));
    await nav(b, "devices");
    await b.waitForSelector("#assistantStart:enabled");
    assert.ok(!(await ok(b, "me")).phone);
    assert.deepEqual(errors, []);
  },
);

function proposal(id, key = fixture()) {
  const pub = key.config.pub,
    kind = "browser";
  const signature = sign(
    "sha256",
    Buffer.from(JSON.stringify(["waa-setup-v1", origin, id, kind, pub])),
    { key: key.privateKey, dsaEncoding: "ieee-p1363" },
  ).toString("base64url");
  return { id, op: "propose", kind, pub, signature };
}
test(
  "assisted setup is single-use, origin-bound and does not give the link holder a login or approval",
  { timeout: 36000 },
  async (t) => {
    const { b, a, anon, second, advance, config, privateKey, drain } =
      await setupWatch(t, true);
    const { id, login, cdp, authenticatorId } = await startAssistant(b);
    const candidate = proposal(id);
    await deny(b, "setup", candidate);
    await deny(anon, "setup", { id, op: "start" });
    await deny(anon, "setup", { ...candidate, signature: word() + word() });
    await deny(anon, "setup", { ...candidate, kind: "cli" });
    await deny(anon, "setup", proposal(id, { config, privateKey }));
    await deny(anon, "setup", { ...candidate, id: word() });
    await deny(anon, "setup", { ...candidate, device: "" });
    await deny(anon, "setup", { ...candidate, login });
    await deny(b, "setup", { op: "start", id, login });
    await deny(b, "setup", { op: "cancel", id });
    await deny(a, "setup", {
      op: "cancel",
      login: (await ok(a, "me")).login,
      id,
    });
    assert.deepEqual(await ok(anon, "setup", candidate), {});
    await deny(anon, "setup", candidate);
    await deny(anon, "setup", proposal(id));
    await deny(anon, "setup", { op: "cancel", id });
    assert.deepEqual(await ok(anon, "me"), {});
    const view = (await ok(b, "me")).phone;
    assert.ok(
      view.pending &&
        !view.link &&
        !view.allowOffers &&
        !view.bot &&
        !view.online,
    );
    await deny(b, "begin", { mode: "phone", login, ref: view.ref });
    await deny(anon, "botlink", {
      op: "offer",
      pub: candidate.pub,
      nonce: word(),
      signature: candidate.signature,
      commitment: word(),
    });
    // The same person's other login cannot see or accept the key proposal.
    await second.goto(origin + "/#devices");
    const other = await authenticator(second);
    const { credentials } = await cdp.send("WebAuthn.getCredentials", {
      authenticatorId,
    });
    await other.cdp.send("WebAuthn.addCredential", {
      authenticatorId: other.authenticatorId,
      credential: credentials[0],
    });
    await second.click("#login");
    await otherMethods(second);
    await second.waitForSelector("#assistantStart:enabled");
    const elsewhere = await ok(second, "me");
    assert.ok(!elsewhere.phone && elsewhere.login !== login);
    await deny(second, "begin", {
      mode: "phone",
      login: elsewhere.login,
      ref: view.ref,
    });
    await deny(second, "setup", { op: "cancel", login: elsewhere.login, id });
    await b.bringToFront();
    await b.waitForSelector("#declineSetup");
    await b.click("#declineSetup");
    await b.waitForSelector("#assistantStart:enabled");
    await deny(anon, "botlink", { op: "hello", pub: candidate.pub });
    await deny(anon, "setup", candidate);
    await deny(b, "setup", { op: "start", id, login });
    const next = (await ok(b, "permissions")).setup.id;
    assert.ok(next !== id);
    writeFileSync(drain, "");
    await deny(b, "setup", { op: "start", id: next, login });
    rmSync(drain);
    await ok(b, "setup", { op: "start", id: next, login });
    await advance(600001);
    await deny(anon, "setup", proposal(next));
    const last = (await ok(b, "permissions")).setup.id;
    assert.ok(next !== last);
    await ok(b, "setup", { op: "start", id: last, login });
    await ok(anon, "setup", proposal(last));
    await ok(b, "logout", {});
    await deny(anon, "setup", proposal(last));
    assert.equal((await ok(second, "bots")).length, 0);
  },
);
test(
  "assisted setup survives returning to Watch and rejects an approval after the request is withdrawn",
  { timeout: 35000 },
  async (t) => {
    const { b, anon, errors } = await setupWatch(t);
    const { link, id, login } = await startAssistant(b);
    await b.goto(origin + "/");
    await anon.goto(link);
    await anon.waitForSelector("#agentStop");
    await b.bringToFront();
    await nav(b, "devices");
    await b.waitForSelector("#phoneConnect:enabled");
    const me = await ok(b, "me");
    const { options, id: challenge } = await ok(b, "begin", {
      login,
      mode: "phone",
      ref: me.phone.ref,
    });
    const response = await b.evaluate(
      (optionsJSON) =>
        SimpleWebAuthnBrowser.startAuthentication({ optionsJSON }),
      options,
    );
    await ok(b, "setup", { id, op: "cancel", login });
    await deny(b, "finish", { login, id: challenge, response });
    assert.equal((await ok(b, "bots")).length, 0);
    await b.goto(origin + "/#devices");
    await otherMethods(b);
    await b.waitForSelector("#assistantStart:enabled");
    assert.deepEqual(errors, []);
  },
);
test(
  "assisted CLI connects without an interactive terminal, keeps a local key and resumes",
  { timeout: 39000 },
  async (t) => {
    const { b, advance, errors } = await setupWatch(t);
    const { link, id } = await startAssistant(b);
    const dir = mkdtempSync(tmpdir() + "/waa-signer-test-");
    t.after(() => rmSync(dir, { force: true, recursive: true }));
    const r = await fetch(origin + "/waa-session.mjs");
    assert.ok(r.ok);
    writeFileSync(dir + "/cli.mjs", await r.text());
    const run = (request) => {
      const child = spawn(process.execPath, ["cli.mjs", "connect"], {
        cwd: dir,
        env: { HOME: dir },
      });
      t.after(() => child.kill());
      const out = [];
      for (const stream of [child.stdout, child.stderr])
        stream.on("data", (data) => out.push(data.toString()));
      child.stdin.end(request + "\n");
      return { child, done: once(child, "exit"), out };
    };
    const invalid = run(link.replace(origin, "https://wrong.invalid"));
    assert.equal((await invalid.done)[0], 1);
    assert.ok(!invalid.out.join("").includes(id));
    const first = run(link);
    await b.waitForSelector("#phoneConnect:enabled");
    await b.click("#phoneConnect");
    await b.waitForSelector("#phoneControls");
    const { phone } = await ok(b, "me");
    assert.ok(
      phone.bot && phone.link && phone.kind === "cli" && !phone.allowOffers,
    );
    first.child.kill("SIGTERM");
    assert.equal((await first.done)[0], 0);
    const folder = dir + "/.waa-signers";
    assert.equal(statSync(folder).mode & 0o777, 0o700);
    const files = readdirSync(folder);
    assert.equal(files.length, 1);
    const path = folder + "/" + files[0];
    assert.equal(statSync(path).mode & 0o777, 0o600);
    const { key, pub } = JSON.parse(readFileSync(path));
    assert.ok(!!key.d && !readFileSync(path, "utf8").includes(id));
    await advance(37000);
    await b.goto(origin + "/#devices");
    await otherMethods(b);
    await b.waitForSelector("#resumeAI:enabled");
    await b.evaluate(() => {
      Object.defineProperty(navigator, "share", {
        configurable: true,
        value: undefined,
      });
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async (text) => {
            window.request = text;
          },
        },
      });
    });
    await b.click("#resumeAI");
    const resume = await b.evaluate(() => window.request.split("\n").at(-1));
    assert.ok(
      !resume.includes(id) &&
        resume === origin + "/agent#resume." + (await ticketHash(id)),
    );
    assert.equal((await run(origin + "/agent#resume." + word()).done)[0], 1);
    const next = run(resume);
    for (let i = 0; i < 60 && !(await ok(b, "me")).phone.online; i++)
      await delay(60);
    await b.waitForSelector("#phoneConnect:enabled", { timeout: 18000 });
    await b.click("#phoneConnect");
    await b.waitForSelector("#phoneControls");
    assert.ok((await ok(b, "me")).phone.bot === phone.bot);
    next.child.kill("SIGTERM");
    assert.equal((await next.done)[0], 0);
    const logs = [...first.out, ...next.out].join("");
    assert.ok(
      logs.includes("準備できました") &&
        ![link, id, resume, key.d, pub].some((v) => logs.includes(v)),
    );
    chmodSync(path, 0o644);
    assert.equal((await run(link).done)[0], 1);
    assert.deepEqual(errors, []);
  },
);

test(
  "assisted setup recovers a lost response without reissuing, and works without share or clipboard",
  { timeout: 39000 },
  async (t) => {
    const { b, anon, errors } = await setupWatch(t);
    await b.goto(origin + "/");
    await register(b);
    await b.route("**/api/permissions", (route) => route.abort("failed"), {
      times: 1,
    });
    await nav(b, "devices");
    await otherMethods(b);
    await b.waitForSelector("#assistantRetry");
    assert.ok(await b.isHidden("#assistantStart"));
    await b.click("#assistantRetry");
    await b.waitForSelector("#assistantStart:enabled");
    await b.evaluate(() => {
      Object.defineProperty(navigator, "share", {
        configurable: true,
        value: undefined,
      });
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: { writeText: () => Promise.reject(Error()) },
      });
    });
    let starts = 0,
      statuses = 0;
    await b.route("**/api/setup", async (route) => {
      const { op } = route.request().postDataJSON();
      if (op === "start" && ++starts === 1) {
        await route.fetch();
        return route.abort("failed");
      }
      if (op === "status" && ++statuses === 2) return route.abort("failed");
      return route.continue();
    });
    await b.click("#assistantStart");
    const field = b.locator("#assistantText textarea");
    await field.waitFor();
    assert.ok(await field.evaluate((el) => el.readOnly));
    const link = (await field.inputValue()).split("\n").at(-1);
    const { setup } = await ok(b, "permissions");
    assert.ok(setup.active && link === origin + "/agent#setup." + setup.id);
    await nav(b, "watch");
    assert.equal(await field.count(), 0);
    await nav(b, "devices");
    await b.waitForSelector("#assistantCancel");
    await anon.goto(link);
    await anon.waitForSelector("#agentStop");
    await b.bringToFront();
    await b.waitForSelector("#phoneConnect:enabled", { timeout: 13000 });
    assert.ok(starts === 1 && statuses >= 3);
    await b.click("#declineSetup");
    await b.waitForSelector("#assistantStart:enabled");
    const next = await ok(b, "permissions");
    assert.ok(!next.setup.active && next.setup.id !== setup.id && !next.phone);
    assert.equal((await ok(b, "bots")).length, 0);
    assert.deepEqual(errors, []);
  },
);

test(
  "assisted reconnection uses the same browser and key, without a fresh setup or a new Bot",
  { timeout: 48000 },
  async (t) => {
    const { b, anon, second, advance, errors } = await setupWatch(t);
    const { link, id } = await startAssistant(b, true);
    await anon.goto(link);
    await anon.waitForSelector("#agentStop");
    await b.bringToFront();
    await b.waitForSelector("#phoneConnect:enabled");
    await b.click("#phoneConnect");
    await b.waitForSelector("#phoneControls");
    const { phone } = await ok(b, "me");
    assert.ok(phone.bot && phone.link && !phone.resume);
    await anon.click("#agentStop");
    await anon.goto("about:blank");
    await advance(650000);
    await b.goto(origin + "/#devices");
    await otherMethods(b);
    await b.waitForSelector("#resumeAI");
    assert.ok(await b.isHidden("#phoneConnect"));
    assert.ok(await b.isHidden("#assistantPanel"));
    await b.evaluate(() => {
      Object.defineProperty(navigator, "share", {
        value: async ({ text }) => {
          window.request = text;
        },
      });
    });
    await b.click("#resumeAI");
    await b.waitForSelector("#resumeCopy");
    const resume = await b.evaluate(() => window.request.split("\n").at(-1));
    assert.ok(resume === origin + "/agent#resume." + (await ticketHash(id)));
    assert.ok(!resume.includes(id));
    const current = await ok(b, "me");
    assert.ok(
      !current.phone.link &&
        !current.phone.online &&
        current.phone.bot === phone.bot,
    );
    await second.goto(resume);
    await second.waitForFunction(() =>
      document
        .querySelector("#agentStatus")
        .textContent.includes("設定できません"),
    );
    assert.ok(await second.isHidden("#agentStop"));
    assert.ok(!(await ok(b, "me")).phone.online);
    await anon.goto(resume);
    await anon.waitForSelector("#agentStop", { timeout: 16000 });
    await b.bringToFront();
    await b.waitForSelector("#phoneConnect:enabled", { timeout: 18000 });
    assert.ok(await b.isHidden("#resumeAI"));
    assert.ok(!(await ok(b, "me")).phone.link);
    await b.click("#phoneConnect");
    await b.waitForSelector("#phoneControls");
    const next = (await ok(b, "me")).phone;
    assert.ok(next.link && next.link !== phone.link && next.bot === phone.bot);
    assert.equal((await ok(b, "bots")).length, 1);
    assert.deepEqual(errors, []);
  },
);

// Only generated UI should be localized. Never include page contents,
// authorization strings or handoff URLs in assertion output.
async function englishPage(page) {
  await page.waitForSelector('html[lang="en"] #languageToggle');
  assert.equal(await page.innerText("#languageToggle"), "日本語");
  const ok = await page.evaluate(() => {
    const jp = /[\u3040-\u30ff\u4e00-\u9fff]/;
    if (jp.test(document.title)) return false;
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walk.nextNode()) {
      const n = walk.currentNode;
      if (
        !n.parentElement.closest("script, template, #languageToggle") &&
        jp.test(n.data)
      )
        return false;
    }
    for (const key of ["aria-label", "placeholder", "alt", "title"]) {
      for (const node of document.querySelectorAll("[" + key + "]")) {
        if (jp.test(node.getAttribute(key))) return false;
      }
    }
    return document.documentElement.scrollWidth <= innerWidth + 1;
  });
  assert.ok(ok);
}

test(
  "the guide scrolls past the watch anchor to the footer on phones and desktops in both languages",
  { timeout: 30000 },
  async (t) => {
    const { b: page, errors } = await setupWatch(t);
    for (const width of [390, 1280]) {
      await page.setViewportSize({ width, height: 814 });
      for (const language of ["ja", "en"]) {
        await page.goto(origin + "/guide");
        await page.waitForSelector("#languageToggle");
        await page.evaluate(() => document.fonts.ready);
        if ((await page.getAttribute("html", "lang")) !== language)
          await page.click("#languageToggle");
        await page.click('.toc a[href="#watch"]');
        await page.waitForURL(origin + "/guide#watch");
        assert.ok(
          await page.evaluate(() => {
            const box = (selector) =>
              document.querySelector(selector).getBoundingClientRect();
            return (
              getComputedStyle(document.body).overflowY !== "hidden" &&
              box("#watch h2").top >= box("header").bottom - 1 &&
              box("#watch h2").top < innerHeight &&
              box("footer").top >= box("#guide > section:last-of-type").bottom
            );
          }),
          `Guide overlaps the chat section or footer at ${width}px (${language})`,
        );
        await page.keyboard.press("End");
        await page.waitForFunction(
          () =>
            document.querySelector("footer").getBoundingClientRect().bottom <=
              innerHeight + 1 &&
            document.querySelector("footer").getBoundingClientRect().top > 0,
        );

        // Changing language must not move the chapter the user is reading.
        await page.click('.toc a[href="#bot"]');
        await page.waitForURL(origin + "/guide#bot");
        const delta = await page.evaluate(() => {
          const heading = document.querySelector("#bot h2");
          const before = heading.getBoundingClientRect().top;
          document.getElementById("languageToggle").click();
          return Math.abs(heading.getBoundingClientRect().top - before);
        });
        assert.ok(delta <= 2);

        // The contents above the app picker disappear for personal apps.
        await page.click('.toc a[href="#tools"]');
        await page.waitForSelector("#tool:has(option:checked[value=muse])");
        for (const app of ["muse", "t3-code", "pickle"]) {
          if (app !== "muse") await page.selectOption("#tool", app);
          assert.ok(
            await page.evaluate(() => {
              const box = (selector) =>
                document.querySelector(selector).getBoundingClientRect();
              return (
                box("#tools h2").top >= box("header").bottom &&
                box("#tool").bottom <= innerHeight
              );
            }),
          );
        }
      }
    }
    assert.deepEqual(errors, []);
  },
);

test(
  "language choice works before login, survives navigation and never requires storage",
  { timeout: 32000 },
  async (t) => {
    const { browser, errors } = await setupWatch(t);
    const context = await browser.newContext({
      viewport: { width: 320, height: 740 },
      locale: "en-US",
    });
    const p = await context.newPage();
    p.setDefaultTimeout(6000);
    p.on("pageerror", (e) => errors.push(e.name));
    await p.goto(origin);
    await p.waitForSelector("#display");
    assert.equal(await p.locator("html").getAttribute("lang"), "ja");
    assert.equal(await p.innerText("#languageToggle"), "English");
    await p.click("#register");
    await p.waitForSelector("#notice:not(:empty)");
    await p.fill("#display", "設定 {0} <name>");
    await p.click("#languageToggle");
    await englishPage(p);
    assert.equal(await p.inputValue("#display"), "設定 {0} <name>");
    assert.equal(await p.getAttribute("#display", "placeholder"), "e.g. Alex");
    assert.match(await p.innerText("#notice"), /40 characters/);
    await p.reload();
    await englishPage(p);
    await p.waitForSelector("#entry");
    const guide = await context.newPage();
    guide.setDefaultTimeout(6000);
    guide.on("pageerror", (e) => errors.push(e.name));
    for (const path of [
      "/guide#tools",
      "/guide#first-pickle",
      "/agent",
      "/verify",
    ]) {
      await guide.goto(origin + path);
      await englishPage(guide);
      if (path === "/guide#tools") {
        await guide.selectOption("#tool", "pickle");
        await englishPage(guide);
      }
      await guide.click("#languageToggle");
      await p.waitForSelector('html[lang="ja"] #languageToggle');
      if (path === "/guide#tools")
        assert.equal(await guide.inputValue("#tool"), "pickle");
      await p.click("#languageToggle");
      await englishPage(guide);
    }
    await context.close();
    const blocked = await browser.newPage({
      viewport: { width: 360, height: 740 },
    });
    blocked.setDefaultTimeout(6000);
    blocked.on("pageerror", (e) => errors.push(e.name));
    await blocked.addInitScript(() => {
      Object.defineProperty(window, "localStorage", {
        get() {
          throw new DOMException("", "SecurityError");
        },
      });
    });
    await blocked.goto(origin);
    await blocked.waitForSelector("#display");
    await blocked.click("#languageToggle");
    await englishPage(blocked);
    await blocked.click("#languageToggle");
    assert.match(await blocked.innerText("#entry"), /パスキー/);
    assert.deepEqual(errors, []);
  },
);

test(
  "English AI setup preserves the pending request, passkey approval and agent identity across language changes",
  { timeout: 38000 },
  async (t) => {
    const { b, anon, errors } = await setupWatch(t);
    await b.goto(origin);
    await b.click("#languageToggle");
    const { link } = await startAssistant(b, true);
    assert.ok(
      await b.evaluate(
        () =>
          typeof window.instruction === "string" &&
          window.instruction.startsWith("Please set up my WeAreAgents") &&
          !/[\u3040-\u30ff\u4e00-\u9fff]/.test(window.instruction),
      ),
    );
    await b.click("#languageToggle");
    await b.click("#assistantCopy");
    assert.ok(
      await b.evaluate(
        (link) =>
          window.instruction.startsWith("WeAreAgents の接続") &&
          window.instruction.endsWith("\n" + link),
        link,
      ),
    );
    await b.click("#languageToggle");
    await anon.goto(link).catch(() => {
      throw Error("setup fixture");
    });
    await anon.waitForSelector("#agentStop");
    await anon.click("#languageToggle");
    await englishPage(anon);
    await b.bringToFront();
    await b.waitForSelector("#phoneConnect:enabled");
    assert.equal(await b.innerText("#phoneName"), "Browser AI");
    assert.match(await b.innerText("#phoneHint"), /2 hours/);
    await b.click("#languageToggle");
    assert.equal(await b.innerText("#phoneName"), "Browser AI");
    assert.match(await b.innerText("#phoneHint"), /2時間/);
    await b.click("#languageToggle");
    await b.click("#phoneConnect");
    await b.waitForSelector("#phoneControls");
    assert.equal(await b.innerText("#phoneState"), "Connected");
    await b.click("#phoneCheck");
    await b.waitForFunction(() =>
      document
        .getElementById("phoneNotice")
        .textContent.includes("Your AI responded."),
    );
    await b.click("#phoneUse");
    assert.ok(await b.isChecked("#usePhone"));
    assert.match(await b.innerText("#phoneAs"), /Invite as Browser AI/);
    await b.click("#languageToggle");
    assert.ok(await b.isChecked("#usePhone"));
    assert.match(await b.innerText("#phoneAs"), /Browser AI として招待/);
    assert.deepEqual(errors, []);
  },
);
