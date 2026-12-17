import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
const origin = "http://localhost:18476";
test("isolated hosted service", async (t) => {
  const child = spawn(process.execPath, ["server.mjs"], {
    env: { WAA_TEST: "1" },
    stdio: "inherit",
  });
  t.after(() => child.kill());
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw Error("server unavailable");
    if (await fetch(origin).catch(() => null)) break;
    await delay(100);
  }
  assert.equal(
    (
      await fetch(origin + "/api/me", {
        method: "POST",
        headers: {
          Origin: "https://invalid.example",
          "content-type": "application/json",
        },
        body: "{}",
      })
    ).status,
    400,
  );
  assert.equal((await fetch(origin + "/server.mjs")).status, 400);
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const auth = () =>
    cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
  const first = await auth();
  await page.goto(origin);
  page.setDefaultTimeout(6000);
  await page.fill("#display", "テスト");
  await page.click("#register");
  await page.waitForSelector("#member");
  await page.click("#logout");
  await page.click("#login");
  await page.waitForSelector("#member");
  await cdp.send("WebAuthn.removeVirtualAuthenticator", first);
  await auth();
  await page.click("#add");
  await page.waitForSelector("#keys button");
  await page.click("#logout");
  await page.click("#login");
  await page.waitForSelector("#member");
  page.once("dialog", (d) => d.accept());
  await page.locator("#keys button").first().click();
  await page.waitForSelector("#guest");
  await page.click("#login");
  await page.waitForSelector("#member");
  assert.equal(await page.locator("#keys div").count(), 1);
});
