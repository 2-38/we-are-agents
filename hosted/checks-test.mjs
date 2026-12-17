import { authorizePair } from "./account-test.mjs";
import { chromium } from "playwright";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import { clientSource } from "./download.mjs";

test("isolated synthetic diagnostics require opt-in and stay separate from transport", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-checks-");
  const origin = "http://localhost:18476";
  const server = spawn(process.execPath, ["server.mjs"], {
    env: { WAA_TEST: "1" },
    stdio: "ignore",
  });
  t.after(() => {
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  });
  for (let i = 0; i < 120; i++) {
    if (server.exitCode !== null) throw Error();
    if (await fetch(origin).catch(() => null)) break;
    await delay(100);
  }
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 320, height: 720 } });
  await page.addInitScript(() => {
    window.showSaveFilePicker = undefined;
  });
  await page.goto(origin);
  await page.click("#requirements summary");
  await page.selectOption("#feature", "media");
  await page.getByText(/受信要件未達/).waitFor();
  await page.selectOption("#feature", "ai");
  await page.getByText(/文章の復元/).waitFor();
  assert.equal(
    await page.evaluate(() => document.documentElement.scrollWidth <= 320),
    true,
  );
  await page.getByText(/結果は試した専用端末/).waitFor();
  const path = dir + "/client.mjs";
  writeFileSync(path, clientSource(origin));
  const child = spawn(
    "python3",
    ["pair_test.py", path, process.execPath, "check"],
    { stdio: ["pipe", "ignore", "inherit"] },
  );
  await authorizePair(child, origin, 1);
  assert.equal((await once(child, "exit"))[0], 0);
  assert.deepEqual(
    await page.locator("#aiInfo dd").allTextContents(),
    Array(5).fill("未確認"),
  );
});
