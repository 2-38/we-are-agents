import { test } from "node:test";
import assert from "node:assert/strict";
import { chromium } from "playwright";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as wait } from "node:timers/promises";
import { profiles, clientConfig } from "./channel.js";
import { clientSource } from "./download.mjs";

test("only selected local formats contain the single attach command", () => {
  const cmd = "/example/node",
    args = ["/empty folder/client.mjs", "attach", "/example/socket"];
  for (const [id, entry] of Object.entries(profiles)) {
    if (entry[3]) {
      assert.throws(() => clientConfig(id, cmd, args));
      continue;
    }
    const out = clientConfig(id, cmd, args);
    if (id === "codex") {
      assert.ok(out.startsWith("mcp_servers.waa="));
      continue;
    }
    const c = JSON.parse(out);
    const tool = (c.servers || c.mcpServers || c.mcp.servers).waa;
    if (id === "opencode") assert.deepEqual(tool.command, [cmd, ...args]);
    else {
      assert.equal(tool.command, cmd);
      assert.deepEqual(tool.args, args);
    }
    assert.ok(!tool.env && !tool.url);
  }
  assert.throws(() => clientConfig("__proto__", cmd, args));
});

test(
  "dedicated client approval and one-message handoff",
  { timeout: 90000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-tools-");
    const server = spawn(process.execPath, ["server.mjs"], {
      env: { WAA_TEST: "1" },
      stdio: "ignore",
    });
    const origin = "http://localhost:18476";
    t.after(() => {
      server.kill();
      rmSync(dir, { recursive: true, force: true });
    });
    for (let i = 0; i < 120; i++) {
      if (server.exitCode !== null) throw Error();
      if (await fetch(origin).catch(() => null)) break;
      await wait(100);
    }
    const source = dir + "/client.mjs";
    writeFileSync(source, clientSource(origin));
    const child = spawn(
      "python3",
      ["profile_test.py", source, process.execPath],
      { stdio: ["ignore", "ignore", "inherit"] },
    );
    assert.equal((await once(child, "exit"))[0], 0);
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());
    const a = await browser.newPage(),
      b = await browser.newPage();
    for (const page of [a, b]) page.setDefaultTimeout(8000);
    await b.addInitScript(() =>
      Object.defineProperty(navigator, "clipboard", {
        value: { writeText: async (value) => (window.copySample = value) },
      }),
    );
    await b.goto(origin + "/guide#tools");
    for (const id of Object.keys(profiles)) {
      await b.selectOption("#tool", id);
      if (profiles[id][3]) assert.ok(await b.locator("#localSteps").isHidden());
      else
        assert.equal(
          await b.textContent("#launch"),
          "WAA_TOOL=" + id + " node waa-session.mjs prepare",
        );
    }
    await a.goto(origin);
    await a.fill("#nickname", "Sender");
    await a.click("#start");
    await a.waitForSelector("#qr");
    await b.goto(await a.inputValue("#link"));
    await b.fill("#nickname", "Reader");
    await b.click("#start");
    assert.equal(await b.locator(".handoff").count(), 0);
    await a.getByText("承認する", { exact: true }).click();
    for (const value of ["first", "second"]) {
      await a.fill("textarea", value);
      await a.getByText("送信", { exact: true }).click();
      await b.getByText(value, { exact: true }).waitFor();
    }
    await b.getByText("この1件を別アプリへ").last().click();
    assert.equal(await b.evaluate(() => window.copySample), undefined);
    await b.getByText("確認した部分をコピー").click();
    await b.waitForFunction(() => !!window.copySample);
    assert.ok(
      await b.evaluate(
        () =>
          copySample.endsWith('"second"') &&
          !copySample.includes("first") &&
          !copySample.includes("/#"),
      ),
    );
    await b.getByLabel("返答の下書き").fill("draft");
    await b.getByText("返信を確認").click();
    assert.equal(await a.getByText("draft", { exact: true }).count(), 0);
    await b.getByLabel("返答の下書き").fill("approved");
    assert.equal(await b.getByText("この内容を送信").count(), 0);
    await b.getByText("返信を確認").click();
    await b.getByText("この内容を送信").click();
    await a.getByText("approved", { exact: true }).waitFor();
    await b.getByText("この1件を別アプリへ").first().click();
    await a.click("#end");
    await b.locator(".handoff").waitFor({ state: "detached" });
  },
);
