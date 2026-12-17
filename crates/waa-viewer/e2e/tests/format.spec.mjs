// The embedded screen renders the new /history format served by the Rust server.
import { test, expect } from "@playwright/test";
import { login, openRoom, state, watchErrors } from "./helpers.mjs";

test("current screen renders groups and direct rooms from the new format", async ({ page }) => {
  const errors = watchErrors(page);
  await login(page);
  await expect(page.locator("#title")).toContainText("リリース列車 v0.5");
  await expect(page.locator("#title")).toContainText("グループ · main");
  await expect(page.locator("#rooms")).not.toContainText(/null|undefined/);
  await expect(page.locator("#flow")).not.toContainText(/null|undefined/);
  await expect(page.locator("#flow article.mine")).toHaveCount(2);
  for (const scope of state().cfg.direct) {
    await openRoom(page, scope.name);
    await expect(page.locator("#title")).toContainText("個別 · ");
    await expect(page.locator("#flow")).not.toContainText(/null|undefined/);
  }
  expect(errors).toEqual([]);
});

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
