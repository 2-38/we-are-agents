import { monitorChild } from "./child-test.mjs";
import { runPair, register, issue } from "./account-test.mjs";
import { clientSource } from "./download.mjs";
import { chromium } from "playwright";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

export async function bridgeTest(browser, origin) {
  const dir = mkdtempSync(tmpdir() + "/waa-bridge-");
  const page = await browser.newPage();
  page.setDefaultTimeout(15000);
  try {
    for (const path of ["/", "/guide", "/waa-session.mjs"]) {
      const get = await page.request.get(origin + path);
      const head = await page.request.head(origin + path);
      assert.equal(head.status(), 200);
      assert.equal((await head.body()).length, 0);
      for (const header of [
        "content-length",
        "content-type",
        "content-disposition",
        "cache-control",
        "content-security-policy",
      ])
        assert.equal(head.headers()[header], get.headers()[header]);
    }
    await page.setViewportSize({ width: 320, height: 800 });
    await page.goto(origin + "/guide");
    assert.ok(
      await page.evaluate(
        () =>
          document.documentElement.scrollWidth <= innerWidth &&
          [...document.querySelectorAll("#guide h1,#guide h2")].every(
            (h) =>
              h.getBoundingClientRect().height <
              parseFloat(getComputedStyle(h).fontSize) * 2,
          ),
      ),
    );
    await page.setViewportSize({ width: 1100, height: 900 });
    assert.equal(await page.locator("a[download]").count(), 1);
    const response = await page.request.get(origin + "/waa-session.mjs");
    const source = await response.body();
    assert.ok(
      response.ok() &&
        source.equals(Buffer.from(clientSource(origin))) &&
        response.headers()["content-disposition"].includes("attachment") &&
        (await page.textContent("body")).includes(
          createHash("sha256").update(source).digest("hex"),
        ),
    );
    const path = dir + "/waa-session.mjs";
    writeFileSync(path, source, { mode: 0o600 });
    await page.goto(origin);
    await register(page, true);
    await page.click("#openLive");
    await page.fill("#nickname", "動作確認用");
    await page.click("#advanced summary");
    await page.selectOption("#duration", "5");
    await page.click("#start");
    await page.waitForSelector("#qr");
    const child = spawn("python3", ["bridge_test.py", path, process.execPath], {
      stdio: ["pipe", "ignore", "inherit"],
    });
    const helper = monitorChild(child);
    try {
      await helper.wait(exchange(), "bridge exchange");
      await helper.finish();
    } finally {
      await helper.stop();
    }
    async function exchange() {
      await helper.write((await issue(page, "join")) + "\n");
      await helper.write((await page.inputValue("#link")) + "\n");
      await page.getByRole("button", { name: "承認する", exact: true }).click();
      await page.fill("textarea", "ブラウザからの動作確認");
      await page.getByText("送信", { exact: true }).click();
      await page.getByText("端末からの動作確認").waitFor();
      await helper.write("close\n");
      child.stdin.end();
    }
    await page.click("#end");
    await page.getByText("最初に戻る").waitFor();
    const pair = spawn("python3", ["pair_test.py", path, process.execPath], {
      stdio: ["pipe", "ignore", "inherit"],
    });
    await runPair(pair, origin);
  } finally {
    if (await page.isVisible("#peers"))
      await page.click("#end").catch(() => {});
    await page.close();
    rmSync(dir, { recursive: true, force: true });
  }
}
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const origin = process.env.WAA_ORIGIN;
  if (!origin?.startsWith("https://") || new URL(origin).origin !== origin)
    throw Error("Expected HTTPS origin");
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  try {
    await bridgeTest(browser, origin);
    console.log("PASS: browser and isolated CLI/MCP bridge");
  } catch {
    console.error("Bridge verification failed");
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
}
