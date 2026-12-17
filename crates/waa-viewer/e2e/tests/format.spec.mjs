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
