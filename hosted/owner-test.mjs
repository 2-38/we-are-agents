import { test } from "node:test";
import { once } from "node:events";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import {
  otherMethods,
  register,
  issue,
  authenticator,
} from "./account-test.mjs";
import { clientSource } from "./download.mjs";
import { identity, encode, watchCipher } from "./channel.js";
const origin = "http://localhost:18476";
const nav = (p, id) => p.click('nav a[href="#' + id + '"]');
test(
  "passkey owners control isolated Watch streams, capabilities and session lifetime",
  { timeout: 60000 },
  async (t) => {
    const clock =
      "let offset=0,frozen;const real=Date.now;Date.now=()=>(frozen??real())+offset;process.on('message',ms=>{if(ms==='freeze') frozen=real();else offset+=ms;process.send(true)})";
    const server = spawn(
      process.execPath,
      [
        "--import",
        "data:text/javascript," + encodeURIComponent(clock),
        "server.mjs",
      ],
      { env: { WAA_TEST: "1" }, stdio: ["ignore", "ignore", "ignore", "ipc"] },
    );
    t.after(() => server.kill());
    for (let i = 0; i < 100; i++) {
      if (server.exitCode !== null) throw Error("server");
      if (await fetch(origin).catch(() => null)) break;
      await delay(80);
    }
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());
    const a = await (await browser.newContext()).newPage(),
      b = await browser.newPage({ viewport: { width: 375, height: 800 } }),
      anon = await browser.newPage();
    const data = {
      minutes: 5,
      max: 1,
      name: "試験",
      ticket: encode(crypto.getRandomValues(new Uint8Array(32))),
      pub: (await identity()).pub,
    };
    const post = (p, action, args) =>
      p.request.post(origin + "/api/" + action, {
        headers: { Origin: origin },
        data: args,
      });
    const reject = async (...args) =>
      assert.equal((await post(...args)).status(), 400);
    const allow = async (...args) => {
      const r = await post(...args);
      assert.ok(r.ok());
      return r.json();
    };
    for (const p of [a, b]) {
      p.setDefaultTimeout(7000);
      await p.goto(origin);
      await register(p);
      await p.waitForSelector("#watch");
      await nav(p, "account");
      await p.click("#logout");
      await p.click("#login");
      await p.waitForSelector("#navigation");
    }
    await reject(anon, "permissions", {});
    const guide = await (await browser.newContext()).newPage();
    guide.setDefaultTimeout(6000);
    await guide.goto(origin + "/guide#first-pickle");
    const popup = guide.context().waitForEvent("page");
    await guide.click("#firstLogin .ownerLink");
    const owner = await popup;
    owner.setDefaultTimeout(6000);
    const key = await register(owner);
    await owner.waitForSelector("#devices");
    assert.equal(await owner.inputValue("#role"), "agent");
    assert.equal(await owner.textContent("#deviceCode"), "");
    assert.equal(
      await owner.getAttribute("#guideBack", "href"),
      "/guide#first-pickle",
    );
    await guide.waitForSelector("#firstContent");
    const second = await browser.newPage();
    second.setDefaultTimeout(6000);
    await second.goto(origin);
    const otherKey = await authenticator(second);
    const { credentials } = await key.cdp.send("WebAuthn.getCredentials", {
      authenticatorId: key.authenticatorId,
    });
    await otherKey.cdp.send("WebAuthn.addCredential", {
      authenticatorId: otherKey.authenticatorId,
      credential: credentials[0],
    });
    await second.click("#login");
    await second.waitForSelector("#watch");
    // The original tab has a valid, delayed response. Releasing it after
    // another browser revokes the device must never repaint its contents.
    await owner.selectOption("#role", "local");
    await owner.evaluate(() => {
      const fetchOriginal = window.fetch;
      let blocked = true;
      window.fetch = async (...args) => {
        const r = await fetchOriginal(...args);
        if (blocked && args[0] === "/api/watch" && r.ok) {
          const { states } = await r.clone().json();
          if (states.some((x) => x?.packets.length)) {
            blocked = false;
            await new Promise((resolve) => (window.releaseWatch = resolve));
          }
        }
        return r;
      };
      window.reappeared = false;
      new MutationObserver(() => {
        if (document.querySelector("#feed").textContent.includes("取消済み"))
          window.reappeared = true;
      }).observe(document.querySelector("#feed"), {
        subtree: true,
        childList: true,
      });
    });
    await owner.click("#issue");
    await owner.waitForSelector("#deviceCode:not(:empty)");
    const [localCode, localKey] = (
      await owner.textContent("#deviceCode")
    ).split(".");
    const localCipher = await watchCipher(localKey);
    const localPacket = {
      device: localCode,
      ...(await localCipher.seal({
        name: "テスト",
        text: "取消済み",
        sent: false,
        at: Date.now(),
      })),
    };
    await nav(owner, "watch");
    await allow(anon, "mirror", localPacket);
    await owner.waitForFunction(() => !!window.releaseWatch);
    const visibility = (hidden) =>
      owner.evaluate((hidden) => {
        Object.defineProperty(document, "hidden", {
          value: hidden,
          configurable: true,
        });
        document.dispatchEvent(new Event("visibilitychange"));
      }, hidden);
    await visibility(true);
    await allow(second, "disconnect", {});
    await visibility(false);
    await owner.evaluate(() => window.releaseWatch());
    await delay(600);
    assert.equal(await owner.evaluate(() => window.reappeared), false);
    await reject(anon, "mirror", localPacket);
    // A still-authorized one-shot message survives a visibility change exactly once.
    await nav(owner, "devices");
    await owner.click("#issue");
    await owner.waitForSelector("#deviceCode:not(:empty)");
    const [oneCode, oneKey] = (await owner.textContent("#deviceCode")).split(
      ".",
    );
    const onePacket = {
      device: oneCode,
      ...(await (
        await watchCipher(oneKey)
      ).seal({
        name: "テスト",
        text: "有効な発言",
        sent: true,
        at: Date.now(),
      })),
    };
    await nav(owner, "watch");
    await allow(anon, "mirror", onePacket);
    await owner.waitForSelector("#feed strong");
    await visibility(true);
    await visibility(false);
    await owner.waitForSelector("#feed strong");
    await reject(anon, "mirror", onePacket);
    assert.equal(await owner.locator("#feed strong").count(), 1);
    const old = await allow(owner, "device", { role: "local", watch: true });
    const packet = { device: old.code, n: 1, box: "a".repeat(80) };
    await reject(anon, "create", { ...data, device: old.code });
    await reject(anon, "mirror", { ...packet, n: 2 });
    await reject(anon, "mirror", { ...packet, room: "unexpected" });
    await reject(a, "terminate", { ref: old.handle });
    await reject(second, "watch", { handle: old.handle, seen: 0 });
    await allow(anon, "mirror", packet);
    await reject(anon, "mirror", packet);
    const read = async () =>
      (await allow(owner, "watch", { handle: old.handle, seen: 0 })).packets
        .length;
    assert.equal(await read(), 1);
    assert.equal(await read(), 0);
    const list = await allow(second, "permissions", {});
    assert.equal(list.logins.length, 2);
    const ref = list.logins.find((l) => !l.current).ref;
    await reject(a, "begin", { mode: "lost", ref });
    await nav(second, "account");
    second.on("dialog", (d) => d.accept());
    await second.click("#sessions summary");
    await second.click("#logins button");
    await second.waitForSelector("#logins button", { state: "detached" });
    await reject(owner, "permissions", {});
    await reject(anon, "mirror", packet);
    await owner.waitForSelector("#feed:empty", { state: "attached" });
    assert.ok(!(await owner.textContent("body")).includes("有効な発言"));
    // A third browser uses the same synthetic passkey to sign out everywhere.
    const third = await browser.newPage();
    third.setDefaultTimeout(6000);
    await third.goto(origin);
    const thirdKey = await authenticator(third);
    const renewed = await otherKey.cdp.send("WebAuthn.getCredentials", {
      authenticatorId: otherKey.authenticatorId,
    });
    await thirdKey.cdp.send("WebAuthn.addCredential", {
      authenticatorId: thirdKey.authenticatorId,
      credential: renewed.credentials[0],
    });
    await third.click("#login");
    await third.waitForSelector("#watch");
    await nav(third, "account");
    third.on("dialog", (d) => d.accept());
    const pendingDevice = await issue(second, "create");
    await third.click("#sessions summary");
    await third.click("#logoutAll");
    await third.waitForSelector("#entry");
    await reject(third, "permissions", {});
    await reject(anon, "create", { ...data, device: pendingDevice });
    await third.close();

    await reject(second, "permissions", {});
    await guide.context().close();
    await second.close();
    const path = mkdtempSync(tmpdir() + "/waa-watch-");
    t.after(() => rmSync(path, { recursive: true, force: true }));
    writeFileSync(path + "/cli.mjs", clientSource(origin));
    for (const both of [true, false]) {
      const child = spawn(
        "python3",
        ["pair_test.py", path + "/cli.mjs", process.execPath, "watch"],
        { stdio: ["pipe", "ignore", "inherit", "pipe"] },
      );
      const ended = once(child, "exit");
      t.after(() => child.kill());
      for (const p of [a, b]) {
        await nav(p, "devices");
        await otherMethods(p);
        if (await p.isHidden("#manualDevice")) await p.click("#phoneMore");
        await p.selectOption("#role", p === a ? "create" : "join");
        await p.selectOption("#terminalMode", "live");
        await p.setChecked("#mirror", both || p === a);
        await p.click("#issue");
        await p.waitForSelector("#deviceCode:not(:empty)");
        child.stdin.write((await p.textContent("#deviceCode")) + "\n");
        await nav(p, "watch");
      }
      assert.equal(
        await Promise.race([
          once(child.stdio[3], "data").then(() => true),
          ended.then(() => false),
        ]),
        true,
      );
      for (const p of [a, b]) {
        if (!both && p === b) {
          assert.ok(await p.isVisible("#empty"));
          continue;
        }
        await p.waitForFunction(
          () => document.querySelectorAll("#feed strong").length === 2,
        );
        assert.deepEqual(
          await p.locator("#feed strong").allTextContents(),
          p === a ? ["自分", "参加者"] : ["招待者", "自分"],
        );
        if (p === b) {
          await p.locator("#threads button").first().click();
          await p.click("#backList");
        }
        await p.fill("#filter", "返答");
        assert.equal(await p.locator("#feed strong").count(), 1);
        await p.fill("#filter", "");
        assert.ok(
          await p.evaluate(
            () => document.documentElement.scrollWidth <= innerWidth,
          ),
        );
      }
      if (both) {
        await b.locator("#threads button").first().click();
        await b.locator("#threadActions summary").click();
        await b.getByText("この端末の表示を停止").click();
        await b.waitForSelector("#empty");
        assert.equal(await a.locator("#feed strong").count(), 2);
        await nav(a, "devices");
        await a.click("#disconnect");
        await nav(a, "watch");
        await b.waitForSelector("#empty");
      } else {
        const tab = await a.context().newPage();
        await tab.goto(origin + "/#account");
        await a.fill("#filter", "返答");
        const hold = async (route) => {
          await delay(1200);
          await route.continue().catch(() => {});
        };
        await a.route("**/api/me", hold);
        await a.route("**/api/watch", hold);
        await tab.click("#logout");
        await a.waitForSelector("#feed:empty", {
          state: "attached",
          timeout: 900,
        });
        assert.equal(await a.inputValue("#filter"), "");
        await a.unroute("**/api/me", hold);
        await a.unroute("**/api/watch", hold);
        await a.waitForSelector("#entry");
        // WebAuthn needs focus after the other tab completed logout.
        await a.bringToFront();
        await a.fill("#display", "別利用者");
        await a.click("#register");
        await a.waitForSelector("#navigation");
        await nav(a, "watch");
        await a.waitForSelector("#empty");
        await tab.waitForSelector("#navigation");
        await a.goto(origin + "/guide");
        await a.goBack();
        await a.waitForSelector("#watch");
        for (const p of [tab, a])
          assert.ok(!/質問です|返答です/.test(await p.textContent("body")));
        await tab.close();
      }
      child.stdin.end("finish\n");
      assert.equal((await ended)[0], 0);
    }
    await reject(anon, "create", data);
    await reject(anon, "device", { role: "create" });
    await reject(anon, "agent", { op: "start", pub: data.pub });
    const host = await allow(a, "create", { ...data, max: 2 });
    const join = {
      room: host.room,
      name: "参加",
      pub: (await identity()).pub,
      ticket: data.ticket,
    };
    await reject(anon, "join", join);
    const peer = await allow(b, "join", join);
    const auth = { room: host.room, ...peer };
    const message = { n: 1, box: data.ticket };
    await reject(b, "send", { ...auth, ...message });
    await allow(a, "accept", { ...host, id: peer.id, write: true });
    for (const p of [a, anon])
      for (const op of ["poll", "send", "leave"])
        await reject(p, op, { ...auth, n: 1, box: data.ticket });
    for (const op of ["poll", "close", "revoke"]) await reject(b, op, host);
    const before = await allow(a, "poll", host);
    assert.equal(before.left, 1);
    await allow(a, "revoke", host);
    await reject(b, "join", join);
    const after = await allow(a, "poll", host);
    assert.equal(after.left, 0);
    assert.ok(after.revision > before.revision);
    // Revoking the invitation leaves the accepted peer and both queues live.
    await allow(b, "send", { ...auth, ...message });
    assert.equal((await allow(a, "poll", host)).peers[0].messages.length, 1);
    await allow(a, "send", { ...host, id: peer.id, ...message });
    const delivered = await allow(b, "poll", auth);
    assert.equal(delivered.messages.length, 1);
    const seen = { [peer.id]: 1 };
    assert.equal(
      (await allow(a, "poll", { ...host, seen })).peers[0].messages.length,
      0,
    );
    assert.equal(
      (await allow(b, "poll", { ...auth, seen })).messages.length,
      0,
    );
    // The retry response proves one poll is already asleep before logout.
    const poll = () =>
      post(b, "poll", {
        ...auth,
        seen,
        wait: true,
        revision: delivered.revision,
      });
    const polls = [poll(), poll()];
    const busy = await Promise.race(polls);
    assert.equal((await busy.json()).retry, true);
    await allow(b, "logout", {});
    const responses = await Promise.all(polls);
    assert.equal(responses.find((r) => r !== busy).status(), 400);
    await reject(b, "poll", auth);
    assert.equal((await allow(a, "poll", host)).peers.length, 0);
    const { handle, code: device } = await allow(a, "device", {
      role: "create",
      watch: true,
    });
    const other = await allow(anon, "create", { ...data, device });
    await reject(anon, "create", { ...data, device });
    await reject(anon, "watch", { handle, seen: 0 });
    await reject(anon, "watch", { handle, seen: 0, device });
    await allow(a, "disconnect", {});
    await reject(anon, "poll", { ...other, device });
    const unused = await issue(a, "create");
    const staleLocal = await issue(a, "local", true);
    const advance = async (ms) => {
      const moved = once(server, "message");
      server.send(ms);
      await moved;
    };
    await advance(181000);
    await reject(anon, "create", { ...data, device: unused });
    await reject(anon, "mirror", { ...packet, device: staleLocal });
    const last = await allow(a, "create", data);
    await advance(8 * 3600000);
    await reject(a, "poll", last);
    await reject(a, "create", data);
    await advance("freeze");
    await keyRaces(browser, allow, reject, anon, data, advance);
    await deletionChecks(browser, allow, advance);
  },
);

// Same cookie, independent virtual authenticators. A second login also holds a device.
async function keyRaces(browser, allow, reject, anon, data, advance) {
  const context = await browser.newContext();
  const tab = async () => {
    const p = await context.newPage();
    p.setDefaultTimeout(6000);
    await p.goto(origin);
    return p;
  };
  const a = await tab(),
    key = await register(a),
    b = await tab(),
    c = await tab();
  await authenticator(b);
  await authenticator(c);
  const {
    login,
    keys: [first],
  } = await allow(a, "me", {});
  const begin = (page, mode, ref) => allow(page, "begin", { login, mode, ref });
  const sign = async (page, { id, options }, create = false) => {
    await page.bringToFront();
    options.timeout = 4000;
    return {
      login,
      id,
      response: await page.evaluate(
        ({ options, create }) =>
          SimpleWebAuthnBrowser[
            create ? "startRegistration" : "startAuthentication"
          ]({ optionsJSON: options }),
        { options, create },
      ),
    };
  };
  await reject(a, "begin", { login, mode: "add" });
  await reject(a, "begin", { login, mode: "remove", ref: first.id });
  await reject(a, "begin", { login: "stale", mode: "backup" });
  const backup = async () =>
    allow(a, "finish", await sign(a, await begin(a, "backup")));
  const cancelled = await backup();
  await allow(a, "cancelbackup", { login, id: cancelled.id });
  await reject(a, "finish", { login, id: cancelled.id });
  const addition = await backup();
  assert.ok(addition.options.excludeCredentials.some((k) => k.id === first.id));
  const packet = await sign(b, addition, true);
  await allow(b, "finish", packet);
  await reject(b, "finish", packet);
  const { keys } = await allow(a, "me", {});
  assert.equal(keys.length, 2);
  assert.equal(keys[0].created, keys[1].created);
  assert.equal(new Set(keys.map((k) => k.mark)).size, 2);
  const other = keys.find((k) => !k.current);
  await reject(a, "remove", { login, id: other.id });
  await reject(a, "begin", { login, mode: "remove", ref: "unknown" });
  for (const survivor of [other.id, first.id]) {
    await reject(a, "begin", {
      login,
      mode: "remove",
      ref: first.id,
      survivor,
    });
  }
  const watchRemoval = await allow(a, "begin", {
    login,
    mode: "remove",
    ref: other.id,
    survivor: first.id,
  });
  assert.deepEqual(
    watchRemoval.options.allowCredentials.map(({ id }) => id),
    [first.id],
  );
  const wrongTarget = await begin(a, "remove", first.id);
  // A client cannot override the server's list by requesting the lost key.
  wrongTarget.options.allowCredentials = [{ type: "public-key", id: first.id }];
  await reject(a, "finish", await sign(a, wrongTarget));
  const delayed = await sign(c, await backup(), true);
  const second = await browser.newPage();
  second.setDefaultTimeout(6000);
  await second.goto(origin);
  const copy = await authenticator(second);
  const { credentials } = await key.cdp.send("WebAuthn.getCredentials", {
    authenticatorId: key.authenticatorId,
  });
  await copy.cdp.send("WebAuthn.addCredential", {
    authenticatorId: copy.authenticatorId,
    credential: credentials[0],
  });
  await second.click("#login");
  await second.waitForSelector("#watch");
  const device = await issue(second, "create", true);
  const connection = await allow(anon, "create", { ...data, device });
  // Advance the original counter past the copy's successful login.
  await sign(a, await begin(a, "backup"));
  const remove = async (page, target) => {
    const challenge = await begin(page, "remove", target.id);
    assert.ok(
      challenge.options.allowCredentials.length === 1 &&
        challenge.options.allowCredentials[0].id !== target.id,
    );
    return sign(page, challenge);
  };
  const left = await remove(a, other),
    right = await remove(b, first);
  const results = await Promise.all(
    [
      [a, left],
      [b, right],
    ].map(async ([page, data]) =>
      (
        await page.request.post(origin + "/api/finish", {
          headers: { Origin: origin },
          data,
        })
      ).status(),
    ),
  );
  assert.deepEqual(results.slice().sort(), [200, 400]);
  await reject(c, "finish", delayed);
  await reject(second, "permissions", {});
  await reject(anon, "poll", { ...connection, device });
  const survivor = results[0] === 200 ? a : b;
  const removed = survivor === a ? b : a;
  const stale = await sign(
    removed,
    await allow(removed, "begin", { mode: "login" }),
  );
  delete stale.login;
  await reject(removed, "finish", stale);
  const valid = await sign(
    survivor,
    await allow(survivor, "begin", { mode: "login" }),
  );
  delete valid.login;
  await allow(survivor, "finish", valid);
  const me = await allow(survivor, "me", {});
  assert.ok(
    me.keys.length === 1 &&
      me.keys[0].current &&
      me.keys[0].id === valid.response.id,
  );
  await reject(survivor, "begin", {
    login: me.login,
    mode: "remove",
    ref: me.keys[0].id,
  });
  const expired = await sign(
    survivor,
    await allow(survivor, "begin", { mode: "backup", login: me.login }),
  );
  await advance(121000);
  await reject(survivor, "finish", { ...expired, login: me.login });
  await context.close();
  await second.close();
}

async function deletionChecks(browser, allow, advance) {
  const context = await browser.newContext();
  const p = await context.newPage();
  p.setDefaultTimeout(6000);
  await p.setViewportSize({ width: 320, height: 720 });
  await p.goto(origin);
  await register(p);
  await nav(p, "account");
  const initial = await allow(p, "me", {});
  let starts = 0;
  p.on("request", (r) => {
    if (r.url() === origin + "/api/begin" && r.postDataJSON().mode === "delete")
      starts++;
  });
  await p.focus("#delete");
  for (const key of ["Enter", "Escape", "cancel"]) {
    await p.keyboard.press("Enter");
    await p.waitForSelector("#deleteDialog[open]");
    assert.ok(await p.isDisabled("#deleteConfirm"));
    assert.ok(
      await p.evaluate(
        () =>
          document.activeElement.id === "deleteCancel" &&
          document.querySelector("dialog").scrollWidth <=
            document.querySelector("dialog").clientWidth,
      ),
    );
    if (key === "cancel") {
      await p.check("#deleteConsent");
      await p.click("#deleteCancel");
    } else await p.keyboard.press(key);
    await p.waitForSelector("#deleteDialog", { state: "hidden" });
    assert.ok(await p.evaluate(() => document.activeElement.id === "delete"));
  }
  assert.equal(starts, 0);
  const confirm = async () => {
    await p.click("#delete");
    assert.ok(!(await p.isChecked("#deleteConsent")));
    await p.check("#deleteConsent");
    await p.click("#deleteConfirm");
  };
  // Hold a genuine assertion, then expire it before the server receives it.
  await p.route(
    "**/api/finish",
    async (r) => {
      await advance(121000);
      await r.continue();
    },
    { times: 1 },
  );
  await confirm();
  await p.waitForSelector("#notice:not(:empty)");
  assert.ok((await allow(p, "me", {})).login === initial.login);
  // Switch accounts before releasing a second, still correctly signed request.
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  await p.route(
    "**/api/finish",
    async (r) => {
      await held;
      await r.continue();
    },
    { times: 1 },
  );
  const requested = p.waitForRequest("**/api/finish");
  await confirm();
  await requested;
  const other = await context.newPage();
  other.setDefaultTimeout(6000);
  await allow(other, "logout", {});
  await other.goto(origin);
  await register(other, false, "別の利用者");
  const next = await allow(other, "me", {});
  const result = p.waitForResponse("**/api/finish");
  release();
  assert.equal((await result).status(), 400);
  assert.ok(
    next.login !== initial.login &&
      (await allow(other, "me", {})).login === next.login,
  );
  await nav(other, "account");
  await other.click("#logout");
  await p.bringToFront();
  await p.reload();
  await p.click("#login");
  await nav(p, "account");
  assert.ok((await allow(p, "me", {})).archiveScope === initial.archiveScope);
  // Delay only the successful response while the next owner logs in.
  let committed, deliver;
  const deleted = new Promise((resolve) => {
    committed = resolve;
  });
  const delayed = new Promise((resolve) => {
    deliver = resolve;
  });
  await p.route(
    "**/api/finish",
    async (r) => {
      const response = await r.fetch();
      committed(response.status());
      await delayed;
      await r.fulfill({ response });
    },
    { times: 1 },
  );
  await confirm();
  assert.equal(await deleted, 200);
  assert.ok(!(await allow(p, "me", {})).login);
  await other.bringToFront();
  await other.reload();
  await other.click("#login");
  await p.waitForFunction(
    () => document.querySelector("#who").textContent === "別の利用者",
  );
  const response = p.waitForResponse("**/api/finish");
  deliver();
  await (await response).finished();
  await nav(p, "account");
  assert.equal(await p.textContent("#who"), "別の利用者");
  assert.ok((await allow(p, "me", {})).archiveScope === next.archiveScope);
  await context.close();
}
