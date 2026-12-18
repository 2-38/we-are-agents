import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { register, authenticator } from "./account-test.mjs";

export async function transferChecks(browser, origin) {
  const page = async (width) => {
    const p = await browser.newPage({ viewport: { width, height: 810 } });
    p.setDefaultTimeout(7500);
    await p.goto(origin);
    return p;
  };
  const old = await page(1280),
    first = await register(old),
    phone = await page(375),
    other = await page(320);
  const nav = (p, id) => p.click('nav a[href="#' + id + '"]');
  await nav(old, "account");
  await old.click("#add");
  await old.waitForSelector("#backup button");
  await first.cdp.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: first.authenticatorId,
  });
  const spare = await authenticator(old);
  await old.locator("#backup button").first().click();
  await old.waitForSelector("#keys button");
  const { credentials } = await spare.cdp.send("WebAuthn.getCredentials", {
    authenticatorId: spare.authenticatorId,
  });
  const second = await authenticator(phone);
  await second.cdp.send("WebAuthn.addCredential", {
    authenticatorId: second.authenticatorId,
    credential: credentials[0],
  });
  await phone.click("#login");
  await phone.waitForSelector("#watch");
  await register(other);
  const message = "移行対象の合成発言";
  const { code, scope, ids } = await old.evaluate(async (text) => {
    const { newCode, vault } = await import("/vault.js");
    const code = newCode(),
      scope = (
        await (
          await fetch("/api/me", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}",
          })
        ).json()
      ).archiveScope;
    const store = await vault(code, scope);
    await store.save({ name: "合成", text, sent: true });
    await store.save({ name: "合成", text, sent: false });
    const different = await vault(newCode(), scope);
    await different.save({ name: "範囲外", text: "別の履歴", sent: true });
    return { code, scope, ids: (await store.read()).map((r) => [r.id, r.at]) };
  }, message);
  let leaked = false;
  for (const p of [old, phone, other]) {
    await nav(p, "history");
    if (!(await p.isVisible("#unlockCode")))
      await p.click("#localRecords > summary");
    p.on("request", (r) => {
      if (r.url().startsWith("blob:")) return;
      if (
        r.url() !== origin + "/api/me" ||
        r.postData() !== "{}" ||
        [code, scope, message].some(
          (v) => r.url().includes(v) || r.postData()?.includes(v),
        )
      )
        leaked = true;
    });
  }
  const put = (p, key) =>
    p.evaluate((value) => {
      document.querySelector("#unlockCode").value = value;
    }, key);
  await put(old, code);
  await old.click("#moveHistory summary");
  await old.click("#exportHistory");
  await old.waitForSelector("#commitTransfer:enabled");
  const downloading = old.waitForEvent("download");
  await old.click("#commitTransfer");
  const download = await downloading;
  assert.equal(download.suggestedFilename(), "watch-history.waah");
  const bytes = readFileSync(await download.path());
  for (const value of [scope, code, message, ids[0][0]])
    assert.ok(!bytes.includes(value));
  const preview = async (p, key = code, file = bytes, fail = false) => {
    if (!(await p.isVisible("#pickHistory")))
      await p.click("#moveHistory summary");
    const picked = p.waitForEvent("filechooser");
    await p.click("#pickHistory");
    await (
      await picked
    ).setFiles({
      name: "synthetic.waah",
      mimeType: "application/octet-stream",
      buffer: file,
    });
    await put(p, key);
    await p.click("#importHistory");
    await p.waitForSelector(
      fail ? "#transferStatus:not(:empty)" : "#transferPreview:not(:empty)",
    );
    if (!fail)
      await p
        .locator("#transferPreview")
        .filter({ hasText: /追加|保存済み|新しい履歴はありません/ })
        .waitFor();
    for (const value of [scope, code, message, ids[0][0]])
      assert.ok(!(await p.locator("body").innerText()).includes(value));
    assert.ok(
      await p.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
  };
  await preview(other, code, bytes, true);
  await preview(phone, "A".repeat(43), bytes, true);
  for (const pos of [4, 5, 22, bytes.length - 1]) {
    const corrupt = Buffer.from(bytes);
    corrupt[pos] ^= 1;
    await preview(phone, code, corrupt, true);
  }
  await preview(phone, code, bytes.subarray(0, -1), true);
  await preview(phone, code, Buffer.concat([bytes, bytes]), true);
  await preview(phone);
  await phone.click("#cancelTransfer");
  await preview(phone);
  await phone.evaluate(() => {
    const now = Date.now;
    window.undo = () => (Date.now = now);
    Date.now = () => now() + 301000;
  });
  await phone.click("#commitTransfer");
  await phone.waitForSelector("#transferStatus:not(:empty)");
  await phone.evaluate(() => window.undo());
  assert.ok(
    await phone.evaluate(
      async () =>
        !(await indexedDB.databases()).some((d) => d.name === "waa-local-v1"),
    ),
  );
  await preview(phone);
  await phone.click("#commitTransfer");
  await phone
    .locator("#transferStatus")
    .filter({ hasText: "2件を取り込みました" })
    .waitFor();
  await preview(phone);
  assert.ok(await phone.isHidden("#commitTransfer"));
  assert.equal(await phone.textContent("#cancelTransfer"), "閉じる");
  assert.ok(
    (await phone.textContent("#transferPreview")).includes(
      "すべてこの端末に保存済み",
    ),
  );
  await phone.click("#cancelTransfer");
  const inspect = (p) =>
    p.evaluate(
      async ({ code, scope }) => {
        const { vault } = await import("/vault.js");
        return (await (await vault(code, scope)).read()).map((r) => [
          r.id,
          r.at,
        ]);
      },
      { code, scope },
    );
  for (const p of [phone, old]) {
    assert.ok(JSON.stringify(await inspect(p)) === JSON.stringify(ids));
    await put(p, code);
    await p.click("#unlock");
    await p.waitForSelector("#results article");
    assert.equal(await p.locator("#results article").count(), 2);
    await nav(p, "watch");
    const thread = p.locator("#threads button");
    assert.equal(await thread.count(), 1);
    await p.fill("#filter", "範囲外");
    assert.equal(await thread.count(), 0);
    await p.fill("#filter", "  移行対象  ");
    await thread.click();
    assert.equal(await thread.getAttribute("aria-current"), "true");
    assert.equal(await p.locator("#feed .message").count(), 2);
    assert.equal(await p.locator("#feed .outgoing").count(), 1);
    await p.keyboard.press("Escape");
    await nav(p, "history");
    await p.click("#lock");
    await nav(p, "watch");
    assert.equal(await thread.count(), 0);
    assert.equal(await p.locator("#feed .message").count(), 0);
    await nav(p, "history");
  }
  assert.ok(!leaked);
  await verifyImportLimits(other);
  await phone.evaluate(
    async ({ code, scope }) => {
      const { vault } = await import("/vault.js");
      await (await vault(code, scope)).remove();
    },
    { code, scope },
  );
  await preview(phone);
  await old.request.post(origin + "/api/logout", {
    headers: { Origin: origin },
    data: {},
  });
  // The phone still owns a distinct login. Revoke that login before committing.
  await phone.request.post(origin + "/api/logout", {
    headers: { Origin: origin },
    data: {},
  });
  await phone.click("#commitTransfer");
  await phone.waitForSelector("#transferStatus:not(:empty)");
  assert.equal((await inspect(phone)).length, 0);
  for (const p of [old, phone, other]) await p.close();
}
async function verifyImportLimits(page) {
  const result = await page.evaluate(async () => {
    const { newCode, vault } = await import("/vault.js");
    const scope = "unit",
      code = newCode(),
      v = await vault(code, scope);
    const save = () =>
      v.save({ name: "合成", text: "a".repeat(1024), sent: false });
    const ensure = (ok) => {
      if (!ok) throw Error("invariant");
    };
    const reject = async (op) => {
      try {
        await op();
      } catch {
        return;
      }
      throw Error("unexpected success");
    };
    const signal = new AbortController().signal;
    const commit = (plan) => plan.commit(() => true);
    const original = Date.now,
      day = 86400000;
    try {
      Date.now = () => original() - 179 * day;
      await save();
      Date.now = original;
      await save();
      await save();
      const { file } = await v.exportHistory(signal);
      await v.remove();
      await save();
      const initial = (await v.read())[0].id;
      const checkOld = async () => {
        const rows = await v.read();
        ensure(rows.length === 1 && rows[0].id === initial);
      };
      const plan = () => v.previewHistory(file, signal);
      let oversizedRead = false;
      await reject(() =>
        v.previewHistory(
          {
            size: 100000000,
            arrayBuffer() {
              oversizedRead = true;
              throw Error("unexpected read");
            },
          },
          signal,
        ),
      );
      ensure(!oversizedRead);
      // Even a correctly sealed envelope must have canonical counts, rows and order.
      const { decode } = await import("/channel.js");
      const bytes = (x) => new TextEncoder().encode(JSON.stringify(x));
      const base = await crypto.subtle.importKey(
        "raw",
        decode(code),
        "HKDF",
        false,
        ["deriveKey"],
      );
      const key = await crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: bytes(["waa-local-v1", scope]),
          info: bytes("transfer-v1"),
        },
        base,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
      const raw = new Uint8Array(await file.arrayBuffer());
      const params = {
        name: "AES-GCM",
        additionalData: raw.slice(0, 5),
        iv: raw.slice(5, 17),
      };
      const plain = new Uint8Array(
        await crypto.subtle.decrypt(params, key, raw.slice(17)),
      );
      for (const mutate of [
        (data) => data[1]++,
        (data) => (data[2] = 0),
        (data) => (data[38] ^= 1),
        (data) =>
          data.set(
            data.slice(2, 38),
            2 + 58 + new DataView(data.buffer).getUint16(58),
          ),
        (data) => (data[data.length - 1] ^= 1),
      ]) {
        const data = plain.slice();
        mutate(data);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const sealed = await crypto.subtle.encrypt(
          { ...params, iv },
          key,
          data,
        );
        await reject(() =>
          v.previewHistory(
            new Blob([params.additionalData, iv, sealed]),
            signal,
          ),
        );
      }
      const aborted = new AbortController();
      const pending = await v.previewHistory(file, aborted.signal);
      aborted.abort();
      await reject(() => commit(pending));
      await checkOld();
      const expired = await plan();
      Date.now = () => original() + 2 * day;
      await reject(() => commit(expired));
      const mixed = await plan();
      ensure(mixed.expired === 1 && mixed.count === 2);
      await checkOld();
      Date.now = original;
      // Inject a transaction failure on the second add, after one pending write.
      const quota = await plan(),
        add = IDBObjectStore.prototype.add;
      let writes = 0;
      try {
        IDBObjectStore.prototype.add = function (...args) {
          if (++writes === 2) {
            this.transaction.abort();
            throw new DOMException("", "QuotaExceededError");
          }
          return add.apply(this, args);
        };
        await reject(() => commit(quota));
      } finally {
        IDBObjectStore.prototype.add = add;
      }
      ensure(writes === 2);
      await checkOld();
      const race = await Promise.all([plan(), plan()]);
      const outcomes = await Promise.allSettled(race.map(commit));
      ensure(
        outcomes.filter((r) => r.status === "fulfilled").length === 1 &&
          (await v.read()).length === 4,
      );
      await v.remove();
      for (let i = 0; i < 20; i++)
        await Promise.all(Array.from({ length: 100 }, save));
      await reject(plan);
      await reject(save);
      const start = performance.now();
      const large = await v.exportHistory(signal);
      const packed = performance.now();
      ensure(large.count === 2000);
      await v.remove();
      const ready = performance.now();
      const preview = await v.previewHistory(large.file, signal);
      const checked = performance.now();
      await commit(preview);
      const finished = performance.now();
      ensure((await v.read()).length === 2000);
      return [packed - start, checked - ready, finished - checked].map(
        Math.round,
      );
    } finally {
      Date.now = original;
    }
  });
  console.log(
    "2000 synthetic records, export/preview/commit milliseconds",
    result.join("/"),
  );
}
