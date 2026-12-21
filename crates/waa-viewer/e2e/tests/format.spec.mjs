// The screen words the facts /history sends (kind, thread, scope, label: null) itself, in both languages.
import { test, expect } from "@playwright/test";
import { login, openRoom, state, watchErrors } from "./helpers.mjs";

const WORDS = {
  ja: { group: "グループ · スレッド main", direct: /1 対 1 · (受信のみ|送受信)/, you: "自分" },
  en: { group: "Group · thread main", direct: /Direct · (received only|sent and received)/, you: "You" },
};

for (const [lang, words] of Object.entries(WORDS)) {
  test(`words groups and direct rooms from the facts (${lang})`, async ({ page }) => {
    const errors = watchErrors(page);
    await login(page, { hash: "#" + lang });
    await expect(page.locator("html")).toHaveAttribute("lang", lang);
    await expect(page.locator("#title")).toContainText("リリース列車 v0.5");
    await expect(page.locator("#title")).toContainText(words.group);
    await expect(page.locator("#rooms")).not.toContainText(/null|undefined/);
    await expect(page.locator("#flow")).not.toContainText(/null|undefined/);
    await expect(page.locator("#flow .msg.mine")).toHaveCount(2);
    for (const scope of state().cfg.direct) {
      await openRoom(page, scope.name);
      await expect(page.locator("#title")).toContainText(words.direct);
      await expect(page.locator("#flow")).not.toContainText(/null|undefined/);
    }
    await openRoom(page, "OpenClaw@studio");
    await expect(page.locator("#flow .msg.mine")).toContainText(words.you);
    expect(errors).toEqual([]);
  });
}

test("searching for text that matches nothing does not throw", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await page.locator("#filter").fill("zzzz-no-such-text");
  await expect(page.locator("#rooms .room")).toHaveCount(0);
  await page.locator("#filter").fill("");
  await expect(page.locator("#rooms .room")).toHaveCount(6);
  await page.locator("#more").click();
  await page.locator("#find").click();
  await page.locator("#query").fill("zzzz-no-such-text");
  await page.locator("#query").fill("タグ");
  await expect(page.locator("#hits")).not.toBeEmpty();
  expect(errors).toEqual([]);
});

test("serves the icon the page links to", async ({ request, page }) => {
  const res = await request.get("/favicon.svg");
  expect(res.status()).toBe(200);
  expect(res.headers()["content-type"]).toBe("image/svg+xml; charset=utf-8");
  expect(await res.text()).toMatch(/^<svg[\s>]/);
  await page.goto("/");
  await expect(page.locator('link[rel="icon"]')).toHaveAttribute("href", "/favicon.svg");
});

test("draws the WeAreAgents mark with the brand ultramarine in both color schemes", async ({ page }) => {
  const accent = () =>
    page.evaluate(() => getComputedStyle(document.querySelector("#mark .mark-accent")).fill);
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await expect(page.locator("#mark path")).toHaveCount(2);
  expect(await accent()).toBe("rgb(42, 50, 226)");
  await page.emulateMedia({ colorScheme: "dark" });
  expect(await accent()).toBe("rgb(110, 118, 255)");
});

test("renders normal and out-of-range times and advances the revision after rendering", async ({ page }) => {
  const errors = watchErrors(page);
  const seen = [];
  await page.route("**/history", async (route) => {
    const headers = { ...route.request().headers() };
    seen.push(headers["x-revision"]);
    if (headers["x-revision"] === "mixed") return route.fulfill({ status: 204 });
    const { rooms } = await (await route.fetch()).json();
    const first = rooms[0].messages;
    first[0].time = -8640000000000001;
    first.at(-1).time = 8640000000000001;
    await route.fulfill({ json: { rooms, revision: "mixed" } });
  });
  await login(page);
  await expect(page.locator("#flow .msg")).toHaveCount(9);
  await expect(page.locator("#flow time:not([datetime])")).toHaveCount(2);
  await expect(page.locator("#flow time[datetime]")).toHaveCount(7);
  await expect(page.locator("#rooms .room time").first()).toHaveText("—");
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => seen.at(-1)).toBe("mixed");
  expect(errors).toEqual([]);
});

test("retries a snapshot that failed to render without acknowledging it", async ({ page }) => {
  await login(page);
  const seen = [];
  await page.route("**/history", async (route) => {
    const headers = { ...route.request().headers() };
    seen.push(headers["x-revision"]);
    delete headers["x-revision"];
    const { rooms } = await (await route.fetch({ headers })).json();
    rooms[0].messages.at(-1).body = seen.length === 1 ? null : "再取得が完了しました";
    await route.fulfill({ json: { rooms, revision: "retry" } });
  });
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => seen.length).toBeGreaterThan(0);
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(page.locator("#flow")).toContainText("再取得が完了しました");
  expect(seen[1]).not.toBe("retry");
});
