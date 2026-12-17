import { authorizePair } from "./account-test.mjs";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import { clientSource } from "./download.mjs";

test("synthetic notification scope, fixed text, ambiguous delivery and unread batching", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-notice-");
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
  writeFileSync(path, clientSource(origin));
  const child = spawn(
    "python3",
    ["pair_test.py", path, process.execPath, "notice"],
    { stdio: ["pipe", "ignore", "inherit"] },
  );
  await authorizePair(child, origin, 2);
  assert.equal((await once(child, "exit"))[0], 0);
});
