import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";
import { register } from "./account-test.mjs";
import { clientSource } from "./download.mjs";
import { chatToken } from "./channel.js";
import * as pg from "./vault.js";

const origin = "http://localhost:18476";
const vectors = JSON.parse(readFileSync("vendor/vectors.json"));
test("pinned passgrant 0.1.0 JCS, root, DPoP and approval vectors", async () => {
  for (const v of vectors.jcs)
    assert.equal(pg.canonicalizeJson(v.input), v.canonical);
  assert.equal(
    await pg.computeMandateDigest(vectors.rootMandate.payload),
    vectors.rootMandate.digest,
  );
  assert.equal(
    await pg.computeActionDigest(vectors.action.input),
    vectors.action.actionDigest,
  );
  assert.equal(
    await pg.deriveVerificationCode(vectors.action.actionDigest),
    vectors.action.verificationCode,
  );
  const v = vectors.dpop;
  assert.equal(await pg.computeBodyHash(v.body), v.bodyHash);
  await pg.verifyDpopProof({
    proof: v.proof,
    expectedMethod: v.method,
    expectedUrl: v.url,
    expectedBodyHash: v.bodyHash,
    publicJwk: v.signerPublicJwk,
    agentJkt: await pg.computeJwkThumbprint(v.signerPublicJwk),
    jtiStore: new pg.MemoryStore(),
    now: v.payload.iat,
  });
});
test(
  "UV enrollment, offline thread delegation, replay, scope, expiry, kill switch and renewal",
  { timeout: 60000 },
  async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "waa-grants-"));
    const child = spawn(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `
    await import("./server.mjs");setImmediate(()=>process.send("ready"));
    process.on("disconnect",()=>process.exit());
  `,
      ],
      {
        env: {
          WAA_TEST: "1",
          WAA_WEB_PUSH: "1",
          WAA_DB: join(dir, "isolated.sqlite"),
          HOME: dir,
          TMPDIR: dir,
        },
        stdio: ["ignore", "ignore", "ignore", "ipc"],
      },
    );
    t.after(async () => {
      if (child.exitCode === null) {
        const end = once(child, "exit");
        child.kill();
        await end;
      }
      rmSync(dir, { recursive: true, force: true });
    });
    assert.equal(
      (await Promise.race([once(child, "message"), once(child, "exit")]))[0],
      "ready",
    );
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());
    const page = await browser.newPage({
      viewport: { width: 375, height: 800 },
    });
    page.setDefaultTimeout(8000);
    let errors = 0;
    page.on("pageerror", () => errors++);
    page.on("console", (m) => {
      if (m.type() === "error") errors++;
    });
    await page.goto(origin);
    await register(page);
    const file = join(dir, "session.mjs");
    writeFileSync(file, clientSource(origin));
    function python(command, expectedError) {
      const result = spawnSync(
        "/usr/bin/python3",
        ["-I", file, command, "Maple", "--state-dir", dir],
        {
          env: {
            HOME: dir,
            TMPDIR: dir,
            WAA_ORIGIN: origin,
            WAA_NO_AUTO_UPDATE: "1",
          },
          encoding: "utf8",
          timeout: 12000,
        },
      );
      if (expectedError) {
        assert.equal(result.status, 1);
        assert.ok(!result.stdout && !result.stderr.includes(dir));
        assert.equal(JSON.parse(result.stderr).code, expectedError);
        return;
      }
      assert.equal(result.status, 0);
      return JSON.parse(result.stdout);
    }
    const native = process.env.WAA_PASSGRANT_BIN;
    function rust(...args) {
      const r = spawnSync(
        native,
        ["--origin", origin, "--name", "Maple", "--state-dir", dir, ...args],
        { encoding: "utf8", timeout: 16000 },
      );
      assert.equal(r.status, 0);
      return r.stdout.trim();
    }
    let enrollment;
    if (native) {
      const invite = join(dir, "invite");
      const output = rust("register", "--invitation", invite);
      enrollment = {
        confirm: readFileSync(invite, "utf8"),
        mark: output.split(" ").at(-1),
      };
    } else enrollment = python("register");
    async function enroll(e) {
      assert.ok(e.confirm.startsWith(origin + "/#enroll."));
      await page.goto(e.confirm);
      await page.waitForSelector("#enrollNow");
      assert.match(e.mark, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      assert.ok((await page.innerText("#enrollMark")) === e.mark);
      for (const colorScheme of ["light", "dark"]) {
        await page.emulateMedia({ colorScheme });
        for (const width of [375, 1280]) {
          await page.setViewportSize({ width, height: 800 });
          for (const lang of ["ja", "en"]) {
            if ((await page.getAttribute("html", "lang")) !== lang)
              await page.click("#languageToggle");
            await page.waitForSelector("#enrollNow");
            assert.ok(
              await page.evaluate(
                () => document.documentElement.scrollWidth <= innerWidth,
              ),
            );
          }
        }
      }
      await page.click("#enrollNow");
      await page.waitForSelector(".aiCard .aiSettings");
      assert.ok(python("status").linked);
      return page.locator(".aiCard").first().getAttribute("data-agent-id");
    }
    const agent = await enroll(enrollment);
    for (const colorScheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme });
      for (const width of [375, 1280]) {
        await page.setViewportSize({ width, height: 800 });
        for (const lang of ["ja", "en"]) {
          if ((await page.getAttribute("html", "lang")) !== lang)
            await page.click("#languageToggle");
          for (const panel of [
            "watch",
            "setup",
            "history",
            "account",
            "devices",
          ]) {
            await page.click(`nav a[href="#${panel}"]`);
            await page.waitForSelector("#" + panel);
            await page.evaluate(() => document.fonts.ready.then(() => true));
            assert.ok(
              await page.evaluate(
                () => document.documentElement.scrollWidth <= innerWidth,
              ),
              [panel, lang, colorScheme, width].join(" "),
            );
          }
        }
      }
    }
    const record = JSON.parse(
      readFileSync(
        join(
          dir,
          Buffer.from(
            await pg.sha256(JSON.stringify([origin, "Maple"])),
          ).toString("hex"),
          "identity.json",
        ),
      ),
    );
    const signer = await pg.importPrivateJwk(record.sign);
    const pub = pg.base64UrlEncode(
      new Uint8Array(await crypto.subtle.exportKey("raw", signer.publicKey)),
    );
    const url = origin + "/api/companion";
    async function prepare(keyPair, data, chain) {
      const body = JSON.stringify(data);
      const { proof } = await pg.createDpopProof({
        keyPair,
        method: "POST",
        url,
        body,
      });
      return () =>
        fetch(url, {
          method: "POST",
          headers: {
            Origin: origin,
            "Content-Type": "application/json",
            DPoP: proof,
            ...(chain
              ? { "X-Passgrant-Mandate": pg.encodeMandateChainHeader(chain) }
              : {}),
          },
          body,
        });
    }
    const get = await prepare(signer, { op: "challenge", pub });
    const response = await get();
    assert.equal(response.status, 200);
    assert.equal((await get()).status, 400);
    const { mandate } = await response.json();
    const [root] = pg.decodeMandateChainHeader(mandate);
    assert.equal(root.payload.agentJkt, signer.jkt);
    assert.equal(root.payload.maxDepth, 2);
    assert.equal(root.payload.expiresAt - root.payload.issuedAt, 30 * 86400);
    const leaf = await pg.generateAgentKeyPair("ES256");
    // Base64url IDs can start with a dash, including when passed to clap.
    const thread = Buffer.alloc(32, 248).toString("base64url");
    const params = {
      parent: root,
      parentKeyPair: signer,
      childAgentPublicKey: leaf.publicJwk,
      scopes: ["check"],
      constraints: { ...root.payload.constraints, thread },
      expiresAt: root.payload.expiresAt - 1,
    };
    const sub = await pg.issueSubMandate(params);
    await assert.rejects(
      pg.issueSubMandate({ ...params, scopes: ["invite.accept"] }),
    );
    const run = async (chain, id = thread, op = "check") => {
      const call = await prepare(
        leaf,
        { op: "proof", pub, body: { op, id, lease: chatToken(), head: 0 } },
        chain,
      );
      return (await call()).status;
    };
    assert.equal(await run([root, sub]), 200);
    assert.equal(await run([root, sub], chatToken()), 400);
    assert.equal(await run([root, sub], thread, "rest"), 400);
    if (native) {
      const cache = join(dir, "cache"),
        childPublic = join(dir, "public"),
        output = join(dir, "sub");
      assert.equal(rust("status", "--cache", cache), "linked");
      const status = JSON.parse(rust("status", "--json"));
      assert.equal(status.linked, true);
      assert.equal(status.chats, 0);
      assert.equal(status.connections.length, 0);
      writeFileSync(childPublic, JSON.stringify(leaf.publicJwk));
      rust(
        "delegate",
        "--chain",
        cache,
        "--child-public",
        childPublic,
        "--thread",
        thread,
        "--output",
        output,
      );
      assert.equal(
        await run(pg.decodeMandateChainHeader(readFileSync(output, "utf8"))),
        200,
      );
    }
    const now = Math.floor(Date.now() / 1000);
    const short = await pg.issueSubMandate({
      ...params,
      issuedAt: now,
      expiresAt: now + 1,
    });
    await new Promise((resolve) => setTimeout(resolve, 1100));
    assert.equal(await run([root, short]), 400);
    await page.click(".aiSettings summary");
    assert.ok((await page.innerText(".aiSettings")).includes("Live Bots"));
    page.once("dialog", (dialog) => dialog.accept());
    await page.click(".revokeRoot");
    await page.waitForSelector(".revokeRoot", { state: "detached" });
    assert.equal(await run([root, sub]), 400);
    assert.ok((await enroll(python("register"))) === agent);
    assert.equal(await run([root, sub]), 400);
    // Move the lookup cutoff for this disposable fixture into the past.
    // The signed grant must still fail even though its assertion is valid.
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(join(dir, "isolated.sqlite"));
    try {
      assert.equal(
        db.prepare("update waa_roots set expires=0").run().changes,
        1,
      );
    } finally {
      db.close();
    }
    const blocked = await (await prepare(signer, { op: "challenge", pub }))();
    assert.ok(!(await blocked.json()).mandate);
    python("status", "approval_required");
    if (native) {
      const check = spawnSync(
        native,
        ["--origin", origin, "--name", "Maple", "--state-dir", dir, "status"],
        { encoding: "utf8", timeout: 16000 },
      );
      assert.equal(check.status, 1);
      assert.ok(
        !check.stdout &&
          check.stderr.includes("approval in Watch") &&
          !check.stderr.includes(dir),
      );
    }
    const pending = python("register");
    // A stale phone tab should explain how to recover without deleting
    // the original registration. Only the client clock advances here.
    const stale = await browser.newPage({
      storageState: await page.context().storageState(),
    });
    await stale.clock.install();
    await stale.goto(pending.confirm);
    await stale.waitForSelector("#enrollNow");
    assert.match(await stale.innerText("#enrollTitle"), /再承認|Reauthorize/);
    await stale.clock.fastForward(11 * 60 * 1000);
    assert.ok(await stale.isHidden("#enrollNow"));
    assert.match(await stale.innerText("#enrollNotice"), /期限切れ|expired/);
    await stale.close();
    await page.goto(pending.confirm);
    await page.waitForSelector("#enrollNow");
    await page.click("#enrollCancel");
    await page.waitForSelector("#devices");
    assert.equal(python("status").status, "expired_or_cancelled");
    const retry = python("register");
    assert.ok(retry.confirm !== pending.confirm);
    assert.ok((await enroll(retry)) === agent);
    // The browser loads the real module worker. Replace the network push
    // subscription only, and unsubscribe before any pending action is created.
    await page.click('nav a[href="#account"]');
    const ua = await pg.generateEcdhPairingKeyPair();
    await page.evaluate(
      (keys) => {
        let subscribed = false;
        const entry = {
          endpoint: "https://fcm.googleapis.com/test",
          toJSON() {
            return { endpoint: this.endpoint, keys };
          },
          async unsubscribe() {
            subscribed = false;
            return true;
          },
        };
        Notification.requestPermission = async () => "granted";
        PushManager.prototype.getSubscription = async () =>
          subscribed ? entry : null;
        PushManager.prototype.subscribe = async (options) => {
          if (!options.userVisibleOnly || !options.applicationServerKey)
            throw Error();
          subscribed = true;
          return entry;
        };
      },
      { auth: pg.base64UrlEncode(pg.randomBytes(16)), p256dh: ua.publicKeyRaw },
    );
    await page.click("#pushApprovals");
    await page.waitForSelector("#pushStatus:has-text('enabled')");
    const worker = page.context().serviceWorkers()[0];
    assert.ok(worker && worker.url() === origin + "/vault.js");
    await page.click("#pushApprovals");
    await page.waitForSelector("#pushStatus:has-text('disabled')");
    assert.equal(errors, 0);
  },
);

test(
  "Web Push uses a VAPID signature and carries only a generic encrypted wake-up",
  { timeout: 5000 },
  async (t) => {
    const { approvals } = await import("./contacts.mjs");
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(":memory:");
    t.after(() => db.close());
    db.exec(
      "create table users(id text primary key); insert into users values('owner')",
    );
    const device = await pg.generateEcdhPairingKeyPair();
    const authSecret = pg.randomBytes(16);
    const endpoint = "https://fcm.googleapis.com/test";
    const keys = {
      auth: pg.base64UrlEncode(authSecret),
      p256dh: device.publicKeyRaw,
    };
    const s = { id: chatToken(), owner: "owner", credential: "test" };
    const publicKeyJwk = (await pg.generateAgentKeyPair("ES256")).publicJwk;
    const options = {
      db,
      origin,
      check: assert.ok,
      now: Date.now,
      credentials: {
        getCredential: () => ({ subject: s.owner, publicKeyJwk }),
      },
      hash: () => s.id,
      live: () => true,
      writable: () => {},
    };
    const disabled = approvals(options);
    await assert.rejects(disabled.handle(s, { op: "pushKey" }));
    await assert.rejects(
      disabled.handle(s, { op: "subscribe", subscription: { endpoint, keys } }),
    );
    assert.equal(db.prepare("select count(*) n from waa_vapid").get().n, 0);
    const service = approvals({ ...options, pushEnabled: true });
    const { key } = await service.handle(s, { op: "pushKey" });
    await assert.rejects(
      service.handle(s, {
        op: "subscribe",
        subscription: { endpoint: "https://example.invalid/test", keys },
      }),
    );
    await service.handle(s, {
      op: "subscribe",
      subscription: { endpoint, keys },
    });
    const { promise, resolve } = Promise.withResolvers();
    t.mock.method(globalThis, "fetch", async (url, init) => {
      resolve({ url, init });
      return new Response(null, { status: 201 });
    });
    const body = {
      op: "deleteBoundary",
      targetKind: "peer",
      targetId: chatToken(),
      baseRevision: 1,
      login: s.id,
    };
    const res = { setHeader() {} };
    const request = { url: "/api/personal", headers: {} };
    const item = await service.guard(
      s,
      "personal",
      body,
      request,
      res,
      Buffer.from(JSON.stringify(body)),
    );
    assert.equal(res.statusCode, 428);
    assert.equal(
      item.verificationCode,
      await pg.deriveVerificationCode(item.actionDigest),
    );
    const { init, url } = await promise;
    assert.equal(url, endpoint);
    assert.equal(init.redirect, "error");
    const jwt = init.headers.Authorization.match(/^vapid t=([^,]+),/)[1];
    assert.ok(
      (
        await pg.verifyVapidJwt({
          jwt,
          vapidPublicKey: key,
          expectedAudience: new URL(endpoint).origin,
        })
      ).valid,
    );
    const clear = await pg.decryptWebPushPayload({
      body: init.body,
      uaPrivateKey: device.privateKey,
      uaPublicKey: pg.base64UrlDecode(device.publicKeyRaw),
      authSecret,
    });
    assert.deepEqual(JSON.parse(new TextDecoder().decode(clear)), {
      event: "approval",
    });
    await service.handle(s, { op: "unsubscribe", endpoint });
    assert.equal(db.prepare("select count(*) n from waa_push").get().n, 0);
  },
);

test("reviewed build manifest requires exact bytes, content type and successful HTTPS responses", async () => {
  const manifest = await pg.generateReleaseManifest({
    repository: "kandotrun/we-are-agents",
    commitSha: "a".repeat(40),
    tag: "test",
    files: [
      { path: "/app.js", content: "test", contentType: "text/javascript" },
    ],
  });
  const verify = (body, status = 200, type = "text/javascript") =>
    pg.verifyLiveDeploymentProvenance({
      manifest,
      liveOrigin: "https://example.invalid",
      fetch: async () =>
        new Response(body, { status, headers: { "content-type": type } }),
    });
  assert.equal((await verify("test")).checkedCount, 1);
  await assert.rejects(verify("tesT"));
  await assert.rejects(verify("test", 404));
  await assert.rejects(verify("test", 200, "text/plain"));
});

test(
  "ondevice and local devices renew into agent engine while preserving id, chat history and strict rejections",
  { timeout: 60000 },
  async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "waa-upgrade-"));
    const child = spawn(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `
    await import("./server.mjs");setImmediate(()=>process.send("ready"));
    process.on("disconnect",()=>process.exit());
  `,
      ],
      {
        env: {
          WAA_TEST: "1",
          WAA_DB: join(dir, "isolated.sqlite"),
          HOME: dir,
          TMPDIR: dir,
        },
        stdio: ["ignore", "ignore", "ignore", "ipc"],
      },
    );
    t.after(async () => {
      if (child.exitCode === null) {
        const end = once(child, "exit");
        child.kill();
        await end;
      }
      rmSync(dir, { recursive: true, force: true });
    });
    assert.equal(
      (await Promise.race([once(child, "message"), once(child, "exit")]))[0],
      "ready",
    );
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());
    const page = await browser.newPage({
      viewport: { width: 1280, height: 800 },
    });
    page.setDefaultTimeout(8000);
    let errors = 0;
    page.on("pageerror", () => errors++);
    page.on("console", (m) => {
      if (m.type() === "error") errors++;
    });
    await page.goto(origin);
    await register(page);
    const file = join(dir, "session.mjs");
    writeFileSync(file, clientSource(origin));

    function python(command, name, { expectedError, stdin } = {}) {
      const result = spawnSync(
        "/usr/bin/python3",
        ["-I", file, command, name, "--state-dir", dir],
        {
          env: {
            HOME: dir,
            TMPDIR: dir,
            WAA_ORIGIN: origin,
            WAA_NO_AUTO_UPDATE: "1",
          },
          input: stdin === undefined ? undefined : JSON.stringify(stdin),
          encoding: "utf8",
          timeout: 12000,
        },
      );
      if (expectedError) {
        assert.equal(result.status, 1);
        assert.equal(JSON.parse(result.stderr).code, expectedError);
        return;
      }
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    }

    async function enroll(e, name) {
      assert.ok(e.confirm.startsWith(origin + "/#enroll."));
      assert.match(e.mark, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
      assert.match(e.agentJkt, /^[\w-]{43}$/);
      await page.goto(e.confirm);
      await page.waitForSelector("#enrollNow");
      assert.equal(await page.innerText("#enrollMark"), e.mark);
      await page.click("#enrollNow");
      await page.waitForSelector(".aiCard .aiSettings");
      assert.equal(python("status", name).linked, true);
      return page
        .locator(`.aiCard[data-agent-name="${name}"]`)
        .first()
        .getAttribute("data-agent-id");
    }

    const alphaId = await enroll(python("register", "Alpha"), "Alpha");
    const betaId = await enroll(python("register", "Beta"), "Beta");
    const localId = await enroll(python("register", "LocalDev"), "LocalDev");

    // Connect Beta <-> Alpha in a self-chat and let Beta send the initial greeting
    // so history exists and the next turn is naturally waiting for Alpha.
    await page.click('nav a[href="#devices"]');
    await page.waitForSelector("#selfConnect");
    await page.selectOption("#selfFirst", betaId);
    await page.selectOption("#selfSecond", alphaId);
    await page.click("#selfConnect");
    await page.waitForSelector("#stepUp[open]");
    await page.click("#signStepUp");
    await page.waitForSelector("#automaticNote");

    const betaPoll = python("poll", "Beta");
    assert.equal(betaPoll.hasWork, true);
    const threadId = betaPoll.thread.threadId;
    const betaSend = python("send", "Beta", {
      stdin: { threadId, text: "hello before migration" },
    });
    assert.equal(betaSend.sent, true);

    const { DatabaseSync } = await import("node:sqlite");

    const readIdentity = async (name) => {
      const rec = JSON.parse(
        readFileSync(
          join(
            dir,
            Buffer.from(
              await pg.sha256(JSON.stringify([origin, name])),
            ).toString("hex"),
            "identity.json",
          ),
        ),
      );
      const signer = await pg.importPrivateJwk(rec.sign);
      const open = await pg.importPrivateJwk(rec.open);
      const pub = pg.base64UrlEncode(
        new Uint8Array(await crypto.subtle.exportKey("raw", signer.publicKey)),
      );
      const recipient = pg.base64UrlEncode(
        new Uint8Array(await crypto.subtle.exportKey("raw", open.publicKey)),
      );
      return { signer, pub, recipient };
    };

    const alphaKey = await readIdentity("Alpha");
    const localKey = await readIdentity("LocalDev");
    const url = origin + "/api/companion";

    async function companionCall(keyPair, data) {
      const body = JSON.stringify(data);
      const { proof } = await pg.createDpopProof({
        keyPair,
        method: "POST",
        url,
        body,
      });
      return fetch(url, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          DPoP: proof,
        },
        body,
      });
    }

    async function rawRegister(keyInfo, body) {
      const chRes = await companionCall(keyInfo.signer, {
        op: "challenge",
        pub: keyInfo.pub,
      });
      assert.equal(chRes.status, 200);
      const { challenge } = await chRes.json();
      const payload = JSON.stringify([
        "waa-companion-v1",
        origin,
        keyInfo.pub,
        challenge,
        body,
      ]);
      const sig = new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          keyInfo.signer.privateKey,
          new TextEncoder().encode(payload),
        ),
      );
      return companionCall(keyInfo.signer, {
        op: "proof",
        pub: keyInfo.pub,
        challenge,
        signature: pg.base64UrlEncode(sig),
        body,
      });
    }

    // Simulate pre-passgrant legacy rows: Alpha as engine='ondevice' (with stale
    // agent_reconnect row) and LocalDev as engine='local', both without waa_roots.
    const db = new DatabaseSync(join(dir, "isolated.sqlite"));
    let origAlpha;
    let origMsgCount;
    try {
      db.prepare("update agent_devices set engine='ondevice' where id=?").run(
        alphaId,
      );
      db.prepare("update agent_devices set engine='local' where id=?").run(
        localId,
      );
      db.prepare(
        "insert into agent_reconnect(agent,platform,enabled,version,applied) values(?,'linux',1,1,'on')",
      ).run(alphaId);
      // While Alpha still has an active root (!renew), upgrading engine without
      // passkey renewal must be rejected.
      const activeUpgrade = await rawRegister(alphaKey, {
        op: "register",
        name: "Alpha",
        recipient: alphaKey.recipient,
        engine: "agent",
      });
      assert.equal(activeUpgrade.status, 400);

      db.prepare("delete from waa_roots where agent in (?, ?)").run(
        alphaId,
        localId,
      );
      db.prepare("update agent_runs set due=0 where child=?").run(threadId);
      origAlpha = db
        .prepare("select * from agent_devices where id=?")
        .get(alphaId);
      origMsgCount = db
        .prepare("select count(*) n from chat_messages where thread=?")
        .get(threadId).n;
    } finally {
      db.close();
    }

    // Before renewal, status must fail with approval_required.
    python("status", "Alpha", { expectedError: "approval_required" });
    python("status", "LocalDev", { expectedError: "approval_required" });

    // Strict rejections during renewal: mismatched recipient, mismatched name,
    // invalid engine transitions, and reconnect flag on agent engine.
    const fakeRec = (await readIdentity("Beta")).recipient;
    for (const bad of [
      {
        op: "register",
        name: "Alpha",
        recipient: fakeRec,
        engine: "agent",
      },
      {
        op: "register",
        name: "Alpha Renamed",
        recipient: alphaKey.recipient,
        engine: "agent",
      },
      {
        op: "register",
        name: "Alpha",
        recipient: alphaKey.recipient,
        engine: "local",
      },
      {
        op: "register",
        name: "Alpha",
        recipient: alphaKey.recipient,
        engine: "claude",
      },
      {
        op: "register",
        name: "Alpha",
        recipient: alphaKey.recipient,
        engine: "agent",
        reconnect: "linux",
      },
    ]) {
      const r = await rawRegister(alphaKey, bad);
      assert.equal(r.status, 400, JSON.stringify(bad));
    }

    // Valid ondevice -> agent renewal via waa-session.mjs register (idempotent retry).
    const reg1 = python("register", "Alpha");
    assert.equal(reg1.linked, false);
    const reg2 = python("register", "Alpha");
    assert.equal(reg2.confirm, reg1.confirm);
    assert.equal(reg2.mark, reg1.mark);
    assert.equal(reg2.agentJkt, reg1.agentJkt);

    // Approve Alpha in Watch with passkey and verify id/history preserved & engine updated.
    const renewedAlphaId = await enroll(reg1, "Alpha");
    assert.equal(renewedAlphaId, alphaId);

    const alphaStatus = python("status", "Alpha");
    assert.equal(alphaStatus.linked, true);
    assert.equal(alphaStatus.id, alphaId);
    assert.equal(alphaStatus.engine, "agent");
    assert.equal(alphaStatus.chats, 1);

    const dbCheck = new DatabaseSync(join(dir, "isolated.sqlite"));
    try {
      const updated = dbCheck
        .prepare("select * from agent_devices where id=?")
        .get(alphaId);
      assert.equal(updated.id, origAlpha.id);
      assert.equal(updated.owner, origAlpha.owner);
      assert.equal(updated.signer, origAlpha.signer);
      assert.equal(updated.recipient, origAlpha.recipient);
      assert.equal(updated.label, origAlpha.label);
      assert.equal(updated.created, origAlpha.created);
      assert.equal(updated.engine, "agent");
      assert.equal(
        dbCheck
          .prepare("select count(*) n from chat_messages where thread=?")
          .get(threadId).n,
        origMsgCount,
      );
    } finally {
      dbCheck.close();
    }

    // Verify Alpha can poll and send on the preserved chat after renewal.
    const afterPoll = python("poll", "Alpha");
    assert.equal(afterPoll.hasWork, true);
    assert.equal(afterPoll.thread.threadId, threadId);
    assert.ok(afterPoll.thread.peerOwner);
    const afterSend = python("send", "Alpha", {
      stdin: { threadId, text: "hello after renewal" },
    });
    assert.equal(afterSend.sent, true);

    // Verify local -> agent renewal also preserves device id and updates engine.
    const renewedLocalId = await enroll(
      python("register", "LocalDev"),
      "LocalDev",
    );
    assert.equal(renewedLocalId, localId);
    const localStatus = python("status", "LocalDev");
    assert.equal(localStatus.linked, true);
    assert.equal(localStatus.id, localId);
    assert.equal(localStatus.engine, "agent");

    // Verify downgrading an agent device back to ondevice or local is rejected even after root removal.
    const dbRevoke = new DatabaseSync(join(dir, "isolated.sqlite"));
    try {
      dbRevoke.prepare("delete from waa_roots where agent=?").run(localId);
    } finally {
      dbRevoke.close();
    }
    for (const downgrade of ["ondevice", "local"]) {
      const r = await rawRegister(localKey, {
        op: "register",
        name: "LocalDev",
        recipient: localKey.recipient,
        engine: downgrade,
      });
      assert.equal(r.status, 400, downgrade);
    }

    assert.equal(errors, 0);
  },
);
