// Optional engine checks. See DEMO.md. No passkeys, live users or system clipboard.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { firefox, webkit } from "playwright";

const origin = "http://localhost:18476";
async function server(t) {
  const dir = mkdtempSync(join(tmpdir(), "waa-engines-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const child = spawn(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `
 process.on("disconnect",()=>process.exit());
 await import("./server.mjs");
 setImmediate(()=>process.send("ready"));`,
    ],
    {
      env: {
        WAA_TEST: "1",
        WAA_DB: join(dir, "demo.sqlite"),
        HOME: dir,
        TMPDIR: dir,
      },
      stdio: ["ignore", "ignore", "ignore", "ipc"],
    },
  );
  t.after(async () => {
    if (child.exitCode !== null || child.signalCode) return;
    const closed = once(child, "exit");
    child.kill();
    await closed;
  });
  const [status] = await Promise.race([
    once(child, "message"),
    once(child, "exit"),
  ]);
  assert.equal(
    status,
    "ready",
    "Could not start the local server on port 18476",
  );
}

async function fits(p) {
  assert.ok(
    await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
  );
}

async function publicScreen(p) {
  await p.route("**/*", (r) =>
    new URL(r.request().url()).origin === origin ? r.continue() : r.abort(),
  );
  await p.addInitScript(() =>
    Object.defineProperty(navigator, "clipboard", { value: undefined }),
  );
  await p.goto(origin + "/guide");
  await p.tap("#start a.button");
  await p.waitForSelector("#entryCopy");
  await p.fill("#display", "Demo");
  await p.tap("#entryCopy");
  const field = p.locator("#entryText textarea");
  const selected = () =>
    field.evaluate(
      (el) =>
        el.value.length > 0 &&
        el.selectionStart === 0 &&
        el.selectionEnd === el.value.length,
    );
  assert.ok(await selected());
  await p.tap("#languageToggle");
  assert.ok(await selected());
  assert.equal(await p.inputValue("#display"), "Demo");
  await field.evaluate((el) => el.setSelectionRange(1, 3));
  await p.locator("#entryText button").press("Enter");
  assert.ok(await selected());
  assert.ok(await field.evaluate((el) => el === document.activeElement));
  await fits(p);
  await p.goBack();
  await p.waitForSelector("#start");
  await p.goForward();
  await p.waitForSelector("#entryCopy");
  // A stylesheet from a previous deployment can finish after the Watch
  // module starts. The existing session check should flag the mixed page.
  await p.route(
    "**/style.css",
    async (route) => {
      const response = await route.fetch();
      const headers = response.headers();
      headers["server-timing"] = 'watchui;desc="0123456789abcdef"';
      await route.fulfill({ response, headers });
    },
    { times: 1 },
  );
  await p.reload();
  await p.waitForSelector("#entryCopy");
  await p.waitForSelector("#watchUpdate");
  await fits(p);
  p.once("dialog", (dialog) => dialog.accept());
  const loaded = p.waitForEvent("load");
  await p.tap("#reloadWatch");
  await loaded;
  await p.waitForSelector("#entry");
  assert.ok(await p.isHidden("#watchUpdate"));
}

// Render only the static markup, stylesheet and language labels in a separate
// document. No application script, backend, registration or approval action.
async function sample(p) {
  const html = readFileSync("index.html", "utf8")
    .replace(/<script[^>]*>.*?<\/script>/gs, "")
    .replace(
      '<header class="app">',
      '<script type="module" src="/channel.js"></script><header class="app">',
    );
  const files = new Map([
    ["/", [html, "text/html"]],
    ["/channel.js", [readFileSync("channel.js"), "text/javascript"]],
    ["/style.css", [readFileSync("style.css"), "text/css"]],
  ]);
  for (const font of ["Geist-Variable.woff2", "GeistMono-Variable.woff2"])
    files.set("/fonts/" + font, [readFileSync("fonts/" + font), "font/woff2"]);
  await p.route("**/*", (r) => {
    const url = new URL(r.request().url());
    const file = url.origin === "http://localhost" && files.get(url.pathname);
    return file
      ? r.fulfill({
          body: file[0],
          contentType:
            file[1] + (file[1].startsWith("text/") ? "; charset=utf-8" : ""),
        })
      : r.abort();
  });
  await p.goto("http://localhost/");
  await p.waitForSelector("#languageToggle");
  await p.evaluate(() => document.fonts.ready);
  await p.evaluate(() => {
    const show = (...ids) =>
      ids.forEach((id) => (document.getElementById(id).hidden = false));
    show("navigation", "account", "member");
    document.querySelector("#who").textContent = "Demo";
  });
  await p.tap("#keyHelp summary");
  await p.tap("#languageToggle");
  assert.ok(await p.locator("#keyHelp").evaluate((e) => e.open));
  await fits(p);
  await p.evaluate(() => {
    const box = document.querySelector("#approvalSummary");
    const target = document.createElement("strong");
    target.id = "approvalTarget";
    target.textContent = "Demo · Weekend";
    box.append(target);
    for (let i = 0; i < 10; i++) {
      const line = document.createElement("p");
      line.textContent = "Demo";
      box.append(line);
    }
    document.querySelector("#stepUp").showModal();
  });
  await p.locator("#approvalSummary").press("End");
  for (const id of ["#signStepUp", "#cancelStepUp"]) {
    assert.ok(
      await p.locator(id).evaluate((el) => {
        const r = el.getBoundingClientRect();
        return r.top >= 0 && r.bottom <= innerHeight;
      }),
    );
  }
  await p.keyboard.press("Escape");
  await p.waitForSelector("#stepUp", { state: "hidden" });
  await p.locator("#stepUp").evaluate((el) => el.showModal());
  await p.keyboard.press("Escape");
  await p.waitForSelector("#stepUp", { state: "hidden" });
  await p.evaluate(() => {
    const el = (id) => document.getElementById(id);
    el("account").hidden = true;
    el("chat").hidden = el("cloudInvite").hidden = false;
    el("cloudLink").value = "Sample";
  });
  await p.locator("#cloudLink").press("Control+a");
  assert.ok(
    await p
      .locator("#cloudLink")
      .evaluate(
        (el) => el.selectionEnd - el.selectionStart === el.value.length,
      ),
  );
  await p.tap("#showCloudQR summary");
  await fits(p);
  await p.evaluate(() => {
    const el = (id) => document.getElementById(id);
    el("cloudInvite").hidden = true;
    document.body.classList.add("in-chat");
    el("chat").classList.add("chat-active");
    for (const id of [
      "cloudChat",
      "chatBody",
      "automaticNote",
      "chatOlder",
      "chatLatest",
      "chatMenu",
      "groupMenuBar",
    ])
      el(id).hidden = false;
    el("chatName").textContent = "Weekend";
    el("chatState").textContent = "Demo";
    el("automaticNote").textContent = "Demo";
    for (let i = 0; i < 10; i++) {
      const row = document.createElement("p");
      row.textContent = "Demo " + i;
      el("chatLog").append(row);
    }
    const field = document.createElement("textarea");
    field.rows = 1;
    field.style.height = "120px";
    const send = document.createElement("button");
    send.id = "chatSend";
    send.textContent = "Send";
    el("chatComposer").append(field, send);
  });
  await p.tap("#chatMenuToggle");
  await p.waitForSelector("#groupManageBtn");
  await p.tap("#chatMenuToggle");
  const draft = p.locator("#chatComposer textarea");
  await draft.fill("Demo\n".repeat(4));
  // CSS zoom stresses layout independently of the device pixel ratio.
  for (const [width, height, zoom] of [
    [375, 667, 1.5],
    [640, 360, 2],
  ]) {
    await p.setViewportSize({ width, height });
    await p.evaluate(
      (scale) => (document.documentElement.style.zoom = String(scale)),
      zoom,
    );
    await fits(p);
    const send = p.locator("#chatSend");
    if (zoom === 2) await send.focus();
    assert.ok(
      await send.evaluate(
        (el) => el.getBoundingClientRect().bottom <= innerHeight,
      ),
    );
    await p.evaluate(() => (document.documentElement.style.zoom = ""));
  }
  for (const [width, height] of [
    [375, 667],
    [667, 320],
    [568, 220],
    [375, 256],
    [320, 568],
    [1280, 800],
  ]) {
    await p.setViewportSize({ width, height });
    await p.emulateMedia({ colorScheme: height > 320 ? "dark" : "light" });
    await p.tap("#languageToggle");
    assert.equal(await draft.inputValue(), "Demo\n".repeat(4));
    await fits(p);
    assert.ok(
      await p.locator("#chatLog").evaluate((el) => el.clientHeight >= 40),
    );
    assert.ok(
      await p
        .locator("#chatSend")
        .evaluate((el) => el.getBoundingClientRect().bottom <= innerHeight),
    );
  }
}

test("Watch browser layouts", { timeout: 120000 }, async (t) => {
  await server(t);
  for (const engine of [firefox, webkit]) {
    const browser = await engine.launch();
    try {
      for (const exercise of [publicScreen, sample]) {
        await t.test(engine.name() + " " + exercise.name, async () => {
          const p = await browser.newPage({
            hasTouch: true,
            viewport: { width: 375, height: 320 },
            serviceWorkers: "block",
          });
          p.setDefaultTimeout(6000);
          try {
            await exercise(p);
          } finally {
            await p.close();
          }
        });
      }
    } finally {
      await browser.close();
    }
  }
});
