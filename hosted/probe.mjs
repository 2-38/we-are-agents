import { chromium } from "playwright";
import { pathToFileURL } from "node:url";
export async function probe(browser, origin) {
  const page = await browser.newPage();
  try {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    const watch = origin + "/watch";
    const response = await page.goto(watch);
    if (!response?.ok() || page.url() !== watch) throw Error();
    if ((await page.locator("#delete").count()) !== 1) throw Error();
    await page.evaluate(async () => {
      const post = async (action, data = {}) => {
        const response = await fetch("/api/" + action, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(data),
        });
        if (!response.ok) throw Error();
        return response.json();
      };
      let credential;
      const name = "動作確認-" + crypto.randomUUID().slice(0, 12);
      const auth = async (mode) => {
        const { id, options } = await post("begin", { mode, name });
        const start =
          mode === "register"
            ? SimpleWebAuthnBrowser.startRegistration
            : SimpleWebAuthnBrowser.startAuthentication;
        const response = await start({ optionsJSON: options });
        if (mode === "register") credential = response.id;
        if (response.id !== credential) throw Error();
        await post("finish", { id, response });
      };
      try {
        await auth("register");
        await post("logout");
        await auth("login");
      } finally {
        let me = await post("me");
        if (!me.name && credential) {
          await auth("login");
          me = await post("me");
        }
        if (
          me.name !== name ||
          me.keys.length !== 1 ||
          me.keys[0].id !== credential
        )
          throw Error();
        await auth("delete");
      }
      if ((await post("me")).name) throw Error();
      const { id, options } = await post("begin", { mode: "login" });
      const response = await SimpleWebAuthnBrowser.startAuthentication({
        optionsJSON: options,
      });
      let rejected = false;
      try {
        await post("finish", { id, response });
      } catch {
        rejected = true;
      }
      if (!rejected) throw Error();
    });
  } finally {
    await page.close();
  }
}
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const origin = process.env.WAA_ORIGIN;
  if (!origin?.startsWith("https://") || new URL(origin).origin !== origin)
    throw Error("Set WAA_ORIGIN to the HTTPS origin");
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  try {
    await probe(browser, origin);
    console.log("PASS: isolated registration, login, cleanup and revocation");
  } catch {
    console.error(
      "Probe failed. Check deployment version. Cleanup not guaranteed after interruption.",
    );
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
}
