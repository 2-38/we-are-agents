import { authorizePair } from "./account-test.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { spawn } from "node:child_process";
import { monitorChild } from "./child-test.mjs";
import { createInterface } from "node:readline";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { clientSource } from "./download.mjs";
import { channel, encode, identity } from "./channel.js";
test("signal classification is authenticated", async () => {
  const a = await identity(),
    b = await identity();
  const secret = encode(crypto.getRandomValues(new Uint8Array(32)));
  const tx = await channel(a, b.pub, secret, "room", "peer", true),
    rx = await channel(b, a.pub, secret, "room", "peer", false);
  const msg = await tx.seal("test", true);
  await assert.rejects(rx.open({ ...msg, media: false }));
  assert.equal(await rx.open(msg), "test");
  await assert.rejects(rx.open(msg));
});
for (const vpn of [false, true])
  test(
    "paired CLI helpers transfer only explicitly accepted files via " +
      (vpn ? "loopback TLS" : "WebRTC"),
    { timeout: 90000, skip: vpn && process.platform !== "linux" },
    async (t) => {
      const dir = mkdtempSync(tmpdir() + "/waa-media-");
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
      const path = dir + "/client.mjs";
      const source = clientSource(origin);
      // Run two synthetic addresses on Linux loopback, never on a real VPN.
      const local = source.replace(
        "if (!isIPv4(value)) return false;",
        'return ["127.0.0.1","127.0.0.2"].includes(value);',
      );
      assert.notEqual(source === local, true);
      writeFileSync(path, vpn ? local : source);
      const child = spawn(
        "python3",
        [
          "pair_test.py",
          path,
          process.execPath,
          ...(vpn
            ? ["vpn", String(51000 + Math.floor(Math.random() * 9500))]
            : ["media"]),
        ],
        { stdio: ["pipe", "ignore", "inherit", "pipe"] },
      );
      const helper = monitorChild(child);
      t.after(() => helper.stop());
      await authorizePair(helper, origin);
      const browser = await chromium.launch({
        executablePath: process.env.CHROME,
      });
      t.after(() => browser.close());
      const { value } = await helper.wait(
        createInterface({ input: child.stdio[3] })
          [Symbol.asyncIterator]()
          .next(),
        "media clients",
      );
      if (!value) throw Error("Test clients unavailable");
      const pages = [];
      const pairs = JSON.parse(value);
      for (const [url, code] of pairs) {
        const page = await browser.newPage();
        page.setDefaultTimeout(14000);
        await page.addInitScript(() => {
          // Record requested servers, but never contact external services in CI.
          window.servers = [];
          window.RTCPeerConnection = class extends RTCPeerConnection {
            async setLocalDescription(...args) {
              await super.setLocalDescription(...args);
              if (!window.slowRoute) return;
              this.delayed = true;
              setTimeout(() => {
                this.delayed = false;
                this.dispatchEvent(new Event("icegatheringstatechange"));
              }, 4500);
            }
            get iceGatheringState() {
              return this.delayed ? "gathering" : super.iceGatheringState;
            }
            get localDescription() {
              const desc = super.localDescription;
              if (!desc || (!this.delayed && !window.noRoute)) return desc;
              return { sdp: desc.sdp.replace(/^a=candidate:.*\r?\n/gm, "") };
            }
            constructor(config) {
              super({ iceServers: [] });
              window.servers.push(config.iceServers);
            }
          };
          window.showSaveFilePicker = async (opts) => {
            const root = await navigator.storage.getDirectory();
            window.saved = await root.getFileHandle(opts.suggestedName, {
              create: true,
            });
            return window.saved;
          };
        });
        await page.goto(url);
        const denied = await page.request.post(url + "signal", {
          data: {},
          headers: { Origin: "https://unrelated.invalid" },
        });
        assert.equal(denied.status(), 403);
        const wrong = pairs.find((pair) => pair[0] !== url)[1];
        const pair = (pin) =>
          page.request.post(url + "pair", {
            headers: {
              Origin: new URL(url).origin,
              Authorization: "Bearer " + pin,
            },
            data: {},
          });
        assert.equal((await pair(wrong)).status(), 403);
        await page.fill("#key", code);
        await page.click("#pair button");
        await page.locator("details summary").first().click();
        assert.equal((await pair(code)).status(), 403);
        pages.push(page);
      }
      const [a, b] = pages;
      const png = Buffer.from(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
        "base64",
      );
      const select = async (source) => {
        await a.locator("input[type=checkbox]").first().check();
        await a.locator("input[type=file]").setInputFiles(source);
        await a.getByText("転送を申請", { exact: true }).click();
      };
      const sample = { name: "test.png", mimeType: "image/png", buffer: png };
      assert.ok(await a.locator("input[type=file]").isDisabled());
      await select({ ...sample, buffer: Buffer.alloc(55) });
      await a.getByText(/形式を確認できません/).waitFor();
      const jpg = Buffer.from(
        await a.evaluate(
          () =>
            document
              .createElement("canvas")
              .toDataURL("image/jpeg")
              .split(",")[1],
        ),
        "base64",
      );
      await select({
        name: "invalid.jpg",
        mimeType: "image/jpeg",
        buffer: Buffer.concat([jpg, Buffer.alloc(1)]),
      });
      await a.getByText(/形式を確認できません/).waitFor();
      await select(sample);
      await b.getByText(/受信申請/).waitFor();
      assert.ok(await b.getByText("保存先を選んで受信").isDisabled());
      await b.getByText("拒否・中止").click();
      await a.getByText("相手が中止しました。").waitFor();
      for (const [tx, rx] of vpn
        ? [[false, false]]
        : [
            [true, false],
            [false, true],
            [true, true],
            [false, false],
          ]) {
        const opt = (page) => page.locator("input[type=checkbox]").last();
        assert.equal(await opt(a).isChecked(), false);
        assert.equal(await opt(b).isChecked(), false);
        if (tx) await opt(a).check();
        const photo = tx && rx;
        await select(
          photo
            ? { name: "photo.jpeg", mimeType: "image/jpeg", buffer: jpg }
            : sample,
        );
        await b.getByText(/受信申請/).waitFor();
        if (!tx) assert.ok(await opt(b).isHidden());
        if (rx && tx) await opt(b).check();
        await b.locator("input[type=checkbox]").first().check();
        await b.getByText("保存先を選んで受信").click();
        await b.getByText(/保存完了/).waitFor();
        await a.getByText(/送信完了/).waitFor();
        assert.ok(
          (photo ? jpg : png).equals(
            Buffer.from(
              await b.evaluate(async () =>
                Array.from(
                  new Uint8Array(
                    await (await window.saved.getFile()).arrayBuffer(),
                  ),
                ),
              ),
            ),
          ),
        );
        for (const page of pages) {
          assert.deepEqual(
            await page.evaluate(() => window.servers.shift()),
            vpn
              ? undefined
              : tx && rx
                ? [{ urls: "stun:stun.cloudflare.com:3478" }]
                : [],
          );
        }
      }
      // Large enough to exercise the high-water mark on both transports.
      const large = Buffer.from(
        await a.evaluate(() => {
          const canvas = document.createElement("canvas");
          canvas.width = canvas.height = 768;
          const c = canvas.getContext("2d"),
            image = c.createImageData(768, 768);
          for (let i = 0; i < image.data.length; i += 4) {
            image.data[i] = ((i * 71) ^ (i >> 7)) & 255;
            image.data[i + 1] = ((i * 37) ^ (i >> 3)) & 255;
            image.data[i + 2] = ((i * 59) ^ (i >> 5)) & 255;
            image.data[i + 3] = 255;
          }
          c.putImageData(image, 0, 0);
          return canvas.toDataURL("image/jpeg", 0.98).split(",")[1];
        }),
        "base64",
      );
      assert.ok(large.length > 512 * 1024);
      if (!vpn) {
        const cdp = await b.context().newCDPSession(b);
        const origin = new URL(b.url()).origin;
        // Keep the actual file picker substitute, but force the real OPFS
        // write to run out of quota. Never send the OS error to the peer.
        await cdp.send("Storage.overrideQuotaForOrigin", {
          origin,
          quotaSize: 131072,
        });
        await b.evaluate(() => {
          const write = FileSystemWritableFileStream.prototype.write;
          FileSystemWritableFileStream.prototype.write = async function (data) {
            try {
              return await write.call(this, data);
            } catch (e) {
              window.writeFailure = e.name;
              throw e;
            }
          };
        });
        const acceptFile = async (source) => {
          await select(source);
          await b.getByText(/受信申請/).waitFor();
          await b.locator("input[type=checkbox]").first().check();
          await b.getByText("保存先を選んで受信").click();
        };
        await acceptFile({
          name: "quota.jpg",
          mimeType: "image/jpeg",
          buffer: large,
        });
        await b.getByText(/保存結果を確認できません/).waitFor();
        await a.getByText(/相手の保存結果を確認できません/).waitFor();
        assert.equal(
          await b.evaluate(() => window.writeFailure),
          "QuotaExceededError",
        );
        assert.equal(
          await b.evaluate(async () => (await window.saved.getFile()).size),
          0,
        );
        await cdp.send("Storage.overrideQuotaForOrigin", { origin });
        await b.evaluate(() => {
          const create = FileSystemFileHandle.prototype.createWritable;
          const schedule = window.setTimeout.bind(window);
          window.setTimeout = (fn, ms, ...args) =>
            schedule(fn, ms === 35000 && window.fast ? 350 : ms, ...args);
          FileSystemFileHandle.prototype.createWritable = async function (
            ...args
          ) {
            const writer = await create.apply(this, args);
            if (!window.hold) return writer;
            return {
              write: (data) => writer.write(data),
              abort: () => writer.abort(),
              close: () =>
                new Promise((resolve) => (window.releaseClose = resolve)),
            };
          };
          window.hold = window.fast = true;
        });
        await acceptFile(sample);
        await b.getByText(/保存の応答がありません/).waitFor();
        await a.getByText(/相手の保存結果を確認できません/).waitFor();
        await b.evaluate(() => {
          window.oldClose = window.releaseClose;
          window.fast = false;
        });
        await acceptFile(sample);
        await b.getByText(/保存を確定しています/).waitFor();
        // An old, late commit must not complete or cancel this new attempt.
        await b.evaluate(() => window.oldClose());
        await b.waitForFunction(() => window.releaseClose !== window.oldClose);
        assert.ok(await b.getByText(/保存を確定しています/).isVisible());
        await b.getByText("拒否・中止").click();
        await b.getByText(/保存の確認を中止/).waitFor();
        await a.getByText(/相手の保存結果を確認できません/).waitFor();
        await b.evaluate(() => {
          window.releaseClose();
          window.hold = false;
        });
        await b.waitForFunction(
          () => !document.body.innerText.includes("保存完了・照合済み"),
        );
        assert.equal(
          await b.evaluate(async () => (await window.saved.getFile()).size),
          0,
        );
      }

      await select({
        name: "large.jpg",
        mimeType: "image/jpeg",
        buffer: large,
      });
      await b.getByText(/受信申請/).waitFor();
      await b.locator("input[type=checkbox]").first().check();
      await b.getByText("保存先を選んで受信").click();
      await b.getByText(/保存完了/).waitFor();
      await a.getByText(/送信完了/).waitFor();
      assert.equal(
        await b.evaluate(async () => (await window.saved.getFile()).size),
        large.length,
      );
      if (!vpn) {
        for (const p of pages)
          await p.evaluate(() => (window.slowRoute = true));
        await select({ ...sample, name: "slow.png" });
        await b.getByText(/受信申請/).waitFor();
        await b.locator("input[type=checkbox]").first().check();
        await b.getByText("保存先を選んで受信").click();
        await b.getByText(/保存完了/).waitFor({ timeout: 19000 });
        await a.getByText(/送信完了/).waitFor();
        for (const p of pages)
          await p.evaluate(() => {
            window.slowRoute = false;
            window.noRoute = true;
          });
        await select(sample);
        await b.getByText(/受信申請/).waitFor();
        await b.locator("input[type=checkbox]").first().check();
        await b.getByText("保存先を選んで受信").click();
        await b
          .getByText(/直接接続できません.*専用 VPN/)
          .waitFor({ timeout: 8000 });
        await b.getByText("拒否・中止").click();
      }
      await helper.wait(helper.write("done\n"), "media completion");
      child.stdin.end();
      await helper.finish();
    },
  );

test("media invitation limits, no picker, expiry and cancellation abort pending writes", async (t) => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.route("http://localhost/**", (route) =>
    route.fulfill({ body: "<main></main>", contentType: "text/html" }),
  );
  await page.goto("http://localhost/");
  const { mountMedia } = await import("./channel.js");
  await page.addScriptTag({ content: mountMedia.toString() });
  const report = await page.evaluate(async () => {
    const events = [],
      parent = document.querySelector("main");
    const signal = async (data) => events.push(data.action);
    const tick = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const offer = (kind, size) => ({
      id: crypto.randomUUID(),
      action: "invite",
      kind,
      size,
    });
    window.showSaveFilePicker = undefined;
    const unsupported = mountMedia(parent, signal, Date.now() + 5000);
    unsupported.receive(offer("png", 100));
    await tick(5);
    const explained = parent.textContent.includes("分割保存に非対応");
    unsupported.close();
    parent.replaceChildren();
    let aborted = 0;
    window.showSaveFilePicker = async () => ({
      name: "synthetic.png",
      getFile: async () => ({ size: 0 }),
      createWritable: async () => ({
        abort: async () => {
          aborted++;
        },
      }),
    });
    const panel = mountMedia(parent, signal, Date.now() + 500);
    for (const data of [
      offer("png", 209715201),
      offer("mp4", 5368709121),
      offer("exe", 100),
    ])
      panel.receive(data);
    const invite = offer("png", 209715200);
    const choose = async (data) => {
      panel.receive(data);
      await tick(10);
      parent.querySelector("input").click();
      parent.querySelectorAll("button")[1].click();
      await tick(10);
    };
    await choose(invite);
    parent.querySelectorAll("button")[2].click();
    await tick(10);
    await choose(offer("png", 100));
    await tick(550);
    return {
      events,
      explained,
      aborted,
      ended: parent.textContent.includes("接続終了"),
    };
  });
  assert.deepEqual(report, {
    events: [
      "cancel",
      "cancel",
      "cancel",
      "cancel",
      "ready",
      "cancel",
      "ready",
    ],
    explained: true,
    aborted: 2,
    ended: true,
  });
});
