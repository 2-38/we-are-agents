import assert from "node:assert/strict";

// Lose connectivity before the first send, and check both reconnection and delivery guidance.
export async function retryOfflineDraft(page, draft) {
  const input = page.locator("#chatComposer textarea");
  const status = page.locator("#chatStatus");
  await input.fill(draft);
  await page.context().setOffline(true);
  try {
    await page.click("#chatSend");
    await page.waitForSelector("#chatSend:enabled");
    await status.filter({ hasText: /通信が戻ると|back online/ }).waitFor();
    await status
      .filter({ hasText: /送信結果を確認|confirm delivery/ })
      .waitFor();
  } finally {
    await page.context().setOffline(false);
  }
  await status
    .filter({ hasText: /送信結果を確認|confirm delivery/ })
    .waitFor({ timeout: 9000 });
  const initial = page.viewportSize();
  const lang = await page.getAttribute("html", "lang");
  for (const width of [375, 1280]) {
    await page.setViewportSize({ width, height: width === 375 ? 667 : 800 });
    for (const locale of ["ja", "en"]) {
      if ((await page.getAttribute("html", "lang")) !== locale)
        await page.click("#languageToggle");
      await status
        .filter({
          hasText: locale === "ja" ? "送信結果を確認" : "confirm delivery",
        })
        .waitFor();
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      );
      assert.ok(await input.isEditable());
    }
  }
  await page.setViewportSize(initial);
  if ((await page.getAttribute("html", "lang")) !== lang)
    await page.click("#languageToggle");
  assert.equal(await input.inputValue(), draft);
  assert.equal(await page.locator("#chatLog .owner-msg").count(), 0);
  await page.click("#chatSend");
  await page.waitForFunction(
    () => !document.querySelector("#chatComposer textarea").value,
  );
  assert.equal(await status.textContent(), "");
}
