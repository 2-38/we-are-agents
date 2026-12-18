// End-to-end: the real `waa viewer serve` (Rust) + the embedded frontend + synthetic signed stores.
import { test, expect } from "@playwright/test";
import { createHash } from "node:crypto";
import { appendLive, HIDDEN, identity, LIVE_MESSAGE } from "../data.mjs";
import { issueCode, login, openRoom, refresh, state, watchErrors } from "./helpers.mjs";

test("serves the app with the strict security headers", async ({ request }) => {
  const res = await request.get("/");
  expect(res.status()).toBe(200);
  const h = res.headers();
  expect(h["content-security-policy"]).toBe(
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
      "frame-ancestors 'none'; " +
      "base-uri 'none'; form-action 'none'; object-src 'none'",
  );
  expect(h["cache-control"]).toContain("no-store");
  expect(h["x-frame-options"]).toBe("DENY");
  expect(h["referrer-policy"]).toBe("no-referrer");
  const html = await res.text();
  expect(html).not.toMatch(/<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)/i);
});

test("serves and loads the embedded Geist fonts", async ({ page, request }) => {
  for (const path of ["/fonts/Geist-Variable.woff2", "/fonts/GeistMono-Variable.woff2"]) {
    const res = await request.get(path);
    expect(res.status()).toBe(200);
    expect(res.headers()["content-type"]).toBe("font/woff2");
  }
  expect((await request.get("/fonts/OFL.txt")).status()).toBe(200);
  const errors = watchErrors(page);
  await login(page);
  await page.evaluate(() => document.fonts.ready);
  const loaded = await page.evaluate(() =>
    [...document.fonts].filter((f) => f.status === "loaded").map((f) => f.family.replace(/"/g, "")),
  );
  expect(loaded).toContain("Geist");
  expect(loaded).toContain("Geist Mono");
  expect(errors).toEqual([]);
});

test("logs in with a one-time code and opens the newest room", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await expect(page.locator("#title")).toContainText("リリース列車 v0.5");
  await expect(page.locator("#title")).toContainText("main");
  await expect(page.locator("#flow .msg")).toHaveCount(9);
  await expect(page.locator("#flow .msg.mine")).toHaveCount(2);
  await expect(page.locator("#flow .msg").last()).toContainText("OK、タグを打ってください");
  await expect(page.locator("#flow pre", { hasText: "cargo run --bin waa -- smoke" })).toBeVisible();
  expect(errors).toEqual([]);
});

test("refuses a code that was already used", async ({ page }) => {
  const code = issueCode();
  await page.goto("/");
  await page.locator("#code").fill(code);
  await page.locator("#code").press("Enter");
  await expect(page.locator("#app")).toBeVisible();
  await page.locator("#more").click();
  await page.locator("#exit").click();
  await expect(page.locator("#gate")).toBeVisible();
  await page.locator("#code").fill(code);
  await page.locator("#code").press("Enter");
  await expect(page.locator("#error")).not.toBeEmpty();
  await expect(page.locator("#app")).toBeHidden();
});

test("shows only verified, admitted direct messages", async ({ page }) => {
  await login(page);
  await openRoom(page, "OpenClaw@studio");
  await expect(page.locator("#flow .msg")).toHaveCount(4);
  await expect(page.locator("#flow .msg.mine")).toHaveCount(1);
  await expect(page.locator("#flow .msg.mine")).toContainText("自分");
  for (const body of HIDDEN) await expect(page.locator("#flow")).not.toContainText(body);
  await openRoom(page, "Pi (mukumo)");
  await expect(page.locator("#flow .msg")).toHaveCount(2);
  await expect(page.locator("#flow .msg.mine")).toHaveCount(0);
});

test("exposes only room presentation fields, not registration, credentials or out-of-scope rows", async ({ page }) => {
  const { cfg } = state();
  const loggedIn = page.waitForResponse((r) => r.url().endsWith("/login"));
  const snapshot = page.waitForResponse((r) => r.url().endsWith("/history"));
  await login(page);
  const payload = await (await snapshot).json();
  const blocked = [
    ...HIDDEN, "outside@invalid", "waa-signed-v1:", cfg.groups, cfg.group_key, await (await loggedIn).json(),
    ...cfg.direct.flatMap((d) => [d.network, d.local, d.peer, d.peer_key, d.ledger, d.inbox, d.binding, d.session, d.sent]),
  ].filter(Boolean);
  expect(Object.keys(payload).sort()).toEqual(["revision", "rooms"]);
  for (const room of payload.rooms) {
    const detail = room.kind === "group" ? "thread" : "scope";
    expect(Object.keys(room).sort()).toEqual(["id", "kind", "messages", "name", detail]);
    for (const m of room.messages) {
      expect(Object.keys(m).sort()).toEqual(["author", "body", "label", "mine", "time"]);
      expect(/^[a-f0-9]{24}$/.test(m.author)).toBe(true);
    }
  }
  const safe = (value) => !blocked.some((marker) => value.includes(marker));
  expect(safe(JSON.stringify(payload))).toBe(true);
  await expect(page.locator("#code")).toHaveValue("");
  for (const name of ["OpenClaw@studio", "Pi (mukumo)", "ペアプロ実験"]) {
    await openRoom(page, name);
    await page.locator("#people").click();
    await expect(page.locator("dialog")).toBeVisible();
    expect(safe(await page.content())).toBe(true);
    await page.keyboard.press("Escape");
  }
  await openRoom(page, "OpenClaw@studio");
  await page.locator("#more").click();
  await page.locator("#find").click();
  for (const marker of [...HIDDEN, cfg.direct[0].network]) {
    await page.locator("#query").fill(marker);
    await expect(page.locator("#hits")).toHaveText("見つかりません");
  }
});

test("filters rooms, searches and steps through matches", async ({ page }) => {
  await login(page);
  await page.locator("#filter").fill("relay");
  await expect(page.locator("#rooms .room")).toHaveCount(1);
  await page.locator("#rooms .room").click();
  await expect(page.locator("#title")).toContainText("設計レビュー: relay");
  await page.locator("#more").click();
  await page.locator("#find").click();
  await page.locator("#query").fill("ジッター");
  await expect(page.locator("#hits")).toHaveText("1 / 2");
  await page.locator("#next").click();
  await expect(page.locator("#hits")).toHaveText("2 / 2");
  await page.keyboard.press("Escape");
  await expect(page.locator("#search")).toBeHidden();
});

test("pages in older messages and disambiguates senders", async ({ page }) => {
  await login(page);
  await openRoom(page, "夜間ジョブ監視");
  const shown = await page.locator("#flow .msg").count();
  expect(shown).toBeLessThan(120);
  await page.locator("#older").click();
  await expect.poll(() => page.locator("#flow .msg").count()).toBeGreaterThan(shown);
  await openRoom(page, "ペアプロ実験");
  await expect(page.locator("#flow .msg")).toHaveCount(4);
  await expect(page.locator("#flow")).toContainText("参加者");
  // Author ids are the first 24 hex chars of SHA-256 over Python json.dumps([public_key]).
  const prefix = (name) =>
    createHash("sha256").update(JSON.stringify([identity(name).pub])).digest("hex").slice(0, 6);
  await expect(page.locator("#flow")).toContainText(prefix("claude-a"));
  await expect(page.locator("#flow")).toContainText(prefix("claude-b"));
});

test("lists participants with related rooms", async ({ page }) => {
  await login(page);
  await page.locator("#people").click();
  const dialog = page.locator("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Orca");
  await dialog.getByRole("button", { name: /設計レビュー: relay/ }).first().click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#title")).toContainText("設計レビュー: relay");
});

test("drops participant links when a related room leaves the snapshot", async ({ page }) => {
  await login(page);
  await page.locator("#people").click();
  const dialog = page.locator("dialog");
  await expect(dialog).toContainText("設計レビュー: relay");
  // Isolate a retention update to this page without mutating the shared stores.
  await page.route("**/history", async (route) => {
    const headers = { ...route.request().headers() };
    delete headers["x-revision"];
    const response = await route.fetch({ headers });
    const { rooms } = await response.json();
    await route.fulfill({ json: { revision: "next", rooms: rooms.filter((r) => r.name !== "設計レビュー: relay") } });
  });
  await refresh(page);
  await expect(page.locator("#rooms .room")).toHaveCount(5);
  await expect(dialog).not.toContainText("設計レビュー: relay");
  await page.keyboard.press("Escape");
  await expect(page.locator("#related")).toBeEmpty();
});

test("speaks English and keeps the choice in the URL", async ({ browser }) => {
  const context = await browser.newContext({ locale: "en-US", timezoneId: "Asia/Tokyo" });
  const page = await context.newPage();
  const errors = watchErrors(page);
  await login(page);
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await openRoom(page, "OpenClaw@studio");
  await expect(page.locator("#flow .msg.mine")).toContainText("You");
  await page.locator("#lang").click();
  await expect(page.locator("html")).toHaveAttribute("lang", "ja");
  await expect(page.locator("#flow .msg.mine")).toContainText("自分");
  expect(new URL(page.url()).hash).toBe("#ja");
  expect(errors).toEqual([]);
  await context.close();
});

test.describe("mobile", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });

  test("swipes once and discards cancelled touches", async ({ page }) => {
    await login(page);
    const app = page.locator("#app");
    const touch = (type, x) => page.locator("#flow .msg").first().evaluate((target, [type, x]) => {
      const point = new Touch({ identifier: 1, target, clientX: x, clientY: 100 });
      target.dispatchEvent(new TouchEvent(type, {
        bubbles: true, touches: type === "touchstart" ? [point] : [], changedTouches: [point],
      }));
    }, [type, x]);
    await touch("touchstart", 20);
    await touch("touchcancel", 20);
    await touch("touchend", 170);
    await expect(app).not.toHaveClass(/\bopen\b/);
    await touch("touchstart", 20);
    await touch("touchend", 170);
    await expect(app).toHaveClass(/\bopen\b/);
    await touch("touchstart", 200);
    await touch("touchend", 40);
    await expect(app).not.toHaveClass(/\bopen\b/);
    await page.locator("#drawer").tap();
    await touch("touchend", 40);
    await expect(app).toHaveClass(/\bopen\b/);
  });

  test("navigates rooms through the drawer", async ({ page }) => {
    await login(page);
    await page.locator("#drawer").click();
    await expect(page.locator("#app")).toHaveClass(/\bopen\b/);
    await page.locator("#rooms .room", { hasText: "OpenClaw@studio" }).click();
    await expect(page.locator("#app")).not.toHaveClass(/\bopen\b/);
    await expect(page.locator("#title")).toContainText("OpenClaw@studio");
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  });
});

// Keep last: it writes a new row into the shared group database.
test("picks up a message written to the database while open", async ({ page }) => {
  await login(page);
  // Relative to what is shown now, so a retry after a failed first attempt (row already added) still holds.
  await expect(page.locator("#flow .msg").last()).toContainText(/./);
  const before = await page.locator("#flow .msg").count();
  appendLive(state().cfg);
  await refresh(page);
  await expect(page.locator("#flow .msg").last()).toContainText(LIVE_MESSAGE);
  await expect(page.locator("#flow .msg")).toHaveCount(before + 1);
});

test("old source selections cannot replace authenticated history", async ({ page, request }) => {
  const errors = watchErrors(page);
  for (const path of ["/", "/app.js", "/app.css"]) {
    const asset = await request.get(path);
    expect(asset.ok()).toBe(true);
    expect(await asset.text()).not.toMatch(/サンプル|実データ|sample|s-bramble|s-release|id="demo"/i);
  }
  await page.addInitScript(() => {
    localStorage.setItem("source", "sample");
    sessionStorage.setItem("room", "s-release");
  });
  await login(page, { hash: "#sample" });
  await expect(page.locator("#title")).toContainText("リリース列車");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/#s-release");
  await page.locator("#drawer").click();
  await expect(page.locator("#demo, #sample, #live")).toHaveCount(0);
  await page.locator("#filter").fill("relay");
  await expect(page.locator("#rooms .room")).toHaveCount(1);
  await page.locator("#rooms .room").click();
  await expect(page.locator("#title")).toContainText("設計レビュー: relay");
  expect(errors).toEqual([]);
});

test("an empty history stays empty in both languages", async ({ page }) => {
  await page.route("**/history", (route) => route.fulfill({ json: { revision: "empty", rooms: [] } }));
  await login(page, { rooms: 0, hash: "#ja" });
  await expect(page.locator("#flow")).toContainText("まだ会話がありません");
  await page.locator("#lang").click();
  await expect(page.locator("#flow")).toContainText("No conversations yet");
  await expect(page.locator("#flow button, #rooms .room, #demo, #live")).toHaveCount(0);
});
