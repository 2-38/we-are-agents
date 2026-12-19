import { monitorChild } from "./child-test.mjs";
import { chromium } from "playwright";
import assert from "node:assert/strict";
export async function authenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    },
  );
  return { cdp, authenticatorId };
}
export async function register(page, setup = false, name = "動作確認用") {
  // A different tab may have handled logout. Full Chromium requires foreground WebAuthn.
  await page.bringToFront();
  const { cdp, authenticatorId } = await authenticator(page);
  await page.waitForSelector("#entry");
  assert.ok(await page.isHidden("#setup"));
  await page.fill("#display", name);
  await page.click("#register");
  await page.waitForSelector("#navigation");
  if (setup) await page.click('nav a[href="#setup"]');
  return { cdp, authenticatorId };
}
export async function otherMethods(page) {
  await page.waitForSelector("#showOtherMethods");
  if (await page.isHidden("#otherMethods"))
    await page.click("#showOtherMethods");
  await page.waitForSelector("#otherMethods");
}

export async function issue(page, role, watch = false) {
  const origin = new URL(page.url()).origin;
  const r = await page.request.post(origin + "/api/device", {
    headers: { Origin: origin },
    data: { role, watch },
  });
  assert.ok(r.ok());
  return (await r.json()).code;
}
export async function runPair(child, origin, count = 1) {
  const helper = monitorChild(child);
  try {
    await authorizePair(helper, origin, count);
    await helper.finish();
  } finally {
    await helper.stop();
  }
}

export async function authorizePair(helper, origin, count = 1) {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  try {
    await helper.wait(authorize(), "pair authorization");
  } finally {
    await browser.close();
  }
  async function authorize() {
    const pages = await Promise.all(
      ["create", "join"].map(async (role) => {
        const p = await browser.newPage();
        p.setDefaultTimeout(6000);
        await p.goto(origin);
        await register(p);
        return { p, role };
      }),
    );
    for (let i = 0; i < count; i++)
      for (const { p, role } of pages)
        await helper.write((await issue(p, role)) + "\n");
  }
}
