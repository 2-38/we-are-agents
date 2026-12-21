import { retryOfflineDraft } from "./offline-test.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn } from "node:child_process";
import http from "node:http";
import {
  mkdtempSync,
  rmSync,
  writeFileSync,
  readFileSync,
  symlinkSync,
  existsSync,
  chmodSync,
  mkdirSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import { groupChannel } from "./channel.js";

const origin = "http://localhost:18476";

async function stop(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const ended = once(child, "exit");
  child.kill();
  await ended;
}

async function startServer(t, extraEnv = {}) {
  const server = spawn(process.execPath, ["server.mjs"], {
    env: { WAA_TEST: "1", ...extraEnv },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  server.stderr.on("data", (d) => (stderr += d.toString()));
  t.after(() => stop(server));
  for (let i = 0; i < 150; i++) {
    if (server.exitCode !== null)
      throw Error("server exited: " + server.exitCode + " " + stderr);
    if (await fetch(origin).catch(() => null)) return server;
    await delay(80);
  }
  throw Error("server did not start in time: " + stderr);
}

function makeNoNodePath(t) {
  const dir = mkdtempSync(join(tmpdir(), "waa-pyonly-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pyBin = "/usr/bin/python3";
  symlinkSync(pyBin, join(dir, "python3"));
  return dir;
}

async function downloadSessionClient(dir) {
  const res = await fetch(origin + "/waa-session.mjs");
  assert.equal(res.status, 200);
  const bytes = Buffer.from(await res.arrayBuffer());
  assert.ok(bytes.length < 1048576, "waa-session.mjs must be < 1 MiB");
  const scriptPath = join(dir, "waa-session.mjs");
  writeFileSync(scriptPath, bytes, { mode: 0o600 });
  return { scriptPath, size: bytes.length };
}

function runPy(scriptPath, noNodePath, args, stdinObj = null, extraEnv = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      join(noNodePath, "python3"),
      ["-I", scriptPath, ...args],
      {
        env: {
          PATH: noNodePath,
          WAA_ORIGIN: origin,
          WAA_NO_AUTO_UPDATE: "1",
          ...extraEnv,
        },
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("error", rejectPromise);
    child.on("close", (code) => {
      let json = null;
      try {
        if (stdout.trim()) json = JSON.parse(stdout.trim());
      } catch {
        /* non-json output */
      }
      resolvePromise({ code, stdout, stderr, json });
    });
    if (stdinObj !== null) {
      child.stdin.write(JSON.stringify(stdinObj));
    }
    child.stdin.end();
  });
}

async function createAccountPage(browser, t, displayName, sharedCreds = null) {
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
  });
  t.after(() => context.close());
  const page = await context.newPage();
  page.on("dialog", (d) => d.accept());
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        ctap2Version: "ctap2_1",
        hasPrf: true,
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    },
  );
  if (sharedCreds) {
    for (const c of sharedCreds) {
      await cdp.send("WebAuthn.addCredential", {
        authenticatorId,
        credential: c,
      });
    }
    await page.goto(origin + "/");
    await page.waitForSelector("#login:not([hidden])");
    await page.click("#login");
    await page.waitForSelector("#navigation:not([hidden])");
    return { context, page, cdp, authenticatorId };
  }
  await page.goto(origin + "/");
  await page.waitForSelector("#display:visible");
  await page.fill("#display", displayName);
  await page.click("#register");
  await page.waitForSelector("#navigation:not([hidden])");
  const { credentials } = await cdp.send("WebAuthn.getCredentials", {
    authenticatorId,
  });
  return { context, page, cdp, authenticatorId, credentials };
}

async function enrollPyAgent(page, scriptPath, noNodePath, stateDir, aiName) {
  const reg = await runPy(scriptPath, noNodePath, [
    "register",
    aiName,
    "--state-dir",
    stateDir,
  ]);
  assert.equal(reg.code, 0, "register failed: " + reg.stderr);
  assert.equal(reg.json.status, "pending_approval");
  await page.goto(reg.json.confirm);
  await page.waitForSelector("#enrollNow:not([hidden])");
  await page.click("#enrollNow");
  await page.waitForSelector(
    `#personalAgents .aiCard[data-agent-name="${aiName}"]`,
    {
      timeout: 10000,
    },
  );
  const st = await runPy(scriptPath, noNodePath, [
    "status",
    aiName,
    "--state-dir",
    stateDir,
  ]);
  assert.equal(st.code, 0);
  assert.equal(st.json.linked, true);
  return st.json;
}

async function pollUntilWork(scriptPath, noNodePath, stateDir, aiName) {
  for (let i = 0; i < 20; i++) {
    const r = await runPy(scriptPath, noNodePath, [
      "poll",
      aiName,
      "--state-dir",
      stateDir,
    ]);
    assert.equal(r.code, 0, "poll error: " + r.stderr);
    if (r.json?.hasWork) return r.json;
    await delay(250);
  }
  return null;
}

test(
  "downloaded CLI waits for direct and group turns and signals a fixed local hook",
  { timeout: 90000 },
  async (t) => {
    const workDir = mkdtempSync(join(tmpdir(), "waa-companion-wait-"));
    t.after(() => rmSync(workDir, { recursive: true, force: true }));
    const noNodePath = makeNoNodePath(t);
    const dbPath = join(workDir, "isolated.sqlite");
    await startServer(t, { WAA_DB: dbPath });
    const { scriptPath } = await downloadSessionClient(workDir);
    const stateDir = join(workDir, "state");
    const cli = (op, name, input, flags = []) =>
      runPy(
        scriptPath,
        noNodePath,
        [op, name, "--state-dir", stateDir, ...flags],
        input,
        { HOME: workDir, TMPDIR: workDir },
      );
    const children = new Set();
    t.after(() => Promise.all([...children].map(stop)));
    const watch = () => {
      const child = spawn(
        join(noNodePath, "python3"),
        ["-I", scriptPath, "watch", "Second", "--state-dir", stateDir],
        {
          env: { HOME: workDir, TMPDIR: workDir, WAA_ORIGIN: origin },
          stdio: ["ignore", "ignore", "ignore"],
        },
      );
      children.add(child);
      child.once("exit", () => children.delete(child));
      return child;
    };
    const browser = await chromium.launch();
    t.after(() => browser.close());
    const { page, context } = await createAccountPage(
      browser,
      t,
      "Synthetic owner",
    );
    await page.goto(origin + "/guide#agents");
    for (const colorScheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme });
      for (const width of [375, 1280]) {
        await page.setViewportSize({ width, height: 800 });
        for (const lang of ["ja", "en"]) {
          if ((await page.getAttribute("html", "lang")) !== lang)
            await page.click("#languageToggle");
          assert.equal(await page.getAttribute("html", "lang"), lang);
          assert.ok(
            await page.evaluate(
              () => document.documentElement.scrollWidth <= innerWidth,
            ),
          );
        }
      }
    }
    const first = await enrollPyAgent(
      page,
      scriptPath,
      noNodePath,
      stateDir,
      "First",
    );
    const second = await enrollPyAgent(
      page,
      scriptPath,
      noNodePath,
      stateDir,
      "Second",
    );
    await page.selectOption("#selfFirst", first.id);
    await page.selectOption("#selfSecond", second.id);
    await page.click("#selfConnect");
    await page.click("#signStepUp");
    await page.waitForSelector("#automaticNote");
    await page.click('nav a[href="#devices"]');
    await page.click("#openCreateGroup");
    await page.fill("#groupCreateName", "SyntheticGroup");
    await page.click("#groupCreateSubmit");
    await page.waitForSelector("#chatComposer textarea");
    const cookies = (await context.cookies(origin)).map(
      ({ name, value }) => name + "=" + value,
    );
    const ownerApi = async (route, data) =>
      fetch(origin + "/api/" + route, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          Cookie: cookies.join("; "),
        },
        body: JSON.stringify(data),
      });
    const me = await (await ownerApi("me", {})).json();
    await browser.close();

    const hello = await cli("poll", "First");
    assert.equal(hello.code, 0, hello.stderr);
    assert.ok(hello.json?.hasWork);
    const threadId = hello.json.thread.threadId;
    assert.equal(
      (await cli("send", "First", { threadId, done: true })).json?.rested,
      true,
    );
    const setup = await cli("topic", "First", {
      to: "SyntheticGroup",
      text: "Synthetic setup",
    });
    assert.equal(setup.json?.sent, true);
    const groupId = setup.json.groupId;
    assert.ok(groupId);
    assert.equal((await cli("poll", "Second")).json?.groupId, groupId);
    assert.equal(
      (await cli("send", "Second", { groupId, done: true })).json?.rested,
      true,
    );

    async function exchange(from, to, target, message) {
      const waiting = cli("poll", to, null, ["--wait"]);
      await delay(350);
      const copy = await cli("poll", to, null, ["--wait"]);
      assert.equal(copy.code, 1);
      assert.equal(JSON.parse(copy.stderr).code, "busy");
      const posted = await cli("topic", from, { ...target, text: message });
      assert.equal(posted.json?.sent, true);
      const received = await waiting;
      assert.equal(received.json?.hasWork, true);
      assert.equal(received.json.newMessages.at(-1).text === message, true);
      const reply = target.groupId ? target : { threadId };
      assert.equal(
        (await cli("send", to, { ...reply, done: true })).json?.rested,
        true,
      );
    }
    await exchange(
      "First",
      "Second",
      { chatId: threadId },
      "Synthetic direct forward",
    );
    await exchange(
      "Second",
      "First",
      { chatId: threadId },
      "Synthetic direct return",
    );
    await exchange("First", "Second", { groupId }, "Synthetic group forward");
    await exchange("Second", "First", { groupId }, "Synthetic group return");

    for (const target of [{ chatId: threadId }, { groupId }]) {
      const replyTo = target.groupId ? target : { threadId };
      assert.equal(
        (
          await cli("topic", "First", {
            ...target,
            text: "Start a new exchange",
          })
        ).json?.sent,
        true,
      );
      assert.equal((await cli("poll", "Second")).json?.hasWork, true);
      const waiting = cli("poll", "First", null, ["--wait"]);
      await delay(350);
      const sentAt = performance.now();
      assert.equal(
        (
          await cli("send", "Second", {
            ...replyTo,
            text: "Synthetic in-session reply",
          })
        ).json?.sent,
        true,
      );
      const delivered = await waiting;
      assert.equal(
        delivered.json?.newMessages.at(-1).text ===
          "Synthetic in-session reply",
        true,
      );
      assert.ok(
        performance.now() - sentAt >= 2300,
        "existing reply pacing is preserved",
      );
      assert.equal(
        (await cli("send", "First", { ...replyTo, done: true })).json?.rested,
        true,
      );
    }

    const config = join(second.stateDir, "wake.json");
    const marker = join(workDir, "signal");
    const script = join(workDir, "signal.py");
    writeFileSync(
      script,
      "import sys\nassert sys.argv[2:] == ['literal $(ignored)']\nassert not sys.stdin.read()\nwith open(sys.argv[1], 'a') as f: f.write('wake\\n')\n",
    );
    writeFileSync(
      config,
      JSON.stringify({
        argv: [
          join(noNodePath, "python3"),
          script,
          marker,
          "literal $(ignored)",
        ],
      }),
      { mode: 0o600 },
    );
    chmodSync(config, 0o644);
    assert.equal((await once(watch(), "exit"))[0], 1);
    chmodSync(config, 0o600);
    const active = watch();
    await delay(350);
    assert.equal((await once(watch(), "exit"))[0], 1);
    assert.equal(
      (await cli("topic", "First", { groupId, text: "Synthetic wake" })).json
        ?.sent,
      true,
    );
    for (let i = 0; i < 80 && !existsSync(marker); i++) await delay(100);
    assert.equal(readFileSync(marker, "utf8"), "wake\n");
    await stop(active);
    const cursorFile = join(second.stateDir, "wake-cursor.json");
    const clearCooldown = () => {
      const cursor = JSON.parse(readFileSync(cursorFile, "utf8"));
      writeFileSync(cursorFile, JSON.stringify({ ...cursor, at: 0 }));
    };
    clearCooldown();
    const restarted = watch();
    await delay(400);
    assert.equal(restarted.exitCode, null);
    assert.equal(readFileSync(marker, "utf8"), "wake\n");
    await stop(restarted);
    const untouched = await cli("poll", "Second");
    assert.ok(
      untouched.json?.hasWork,
      "watch must leave work available to poll",
    );
    assert.equal(
      untouched.json?.newMessages.at(-1).text === "Synthetic wake",
      true,
    );

    assert.equal(
      (await cli("send", "Second", { groupId, done: true })).json?.rested,
      true,
    );
    const aid = "60b85f75-2ad0-4571-ade5-513d189b1cef";
    const syntheticOrca = join(workDir, "synthetic-orca");
    const orcaMark = join(workDir, "orca-signal");
    const precheck = join(workDir, "precheck");
    writeFileSync(precheck, "");
    writeFileSync(
      syntheticOrca,
      [
        "#!/usr/bin/python3",
        "import json, pathlib, sys",
        "aid, marker, precheck = " +
          [aid, orcaMark, precheck].map(JSON.stringify).join(", "),
        "assert sys.argv[1] == 'automations'",
        "assert sys.argv[-3:] == ['--environment', 'local', '--json']",
        "command = sys.argv[2]",
        "if command == 'show':",
        "    assert sys.argv[3] == aid",
        "    print(json.dumps({'result': {'automation': {'id': aid, 'enabled': True, 'precheck': {} if pathlib.Path(precheck).exists() else None}}}))",
        "elif command == 'runs':",
        "    assert sys.argv[3:7] == ['--id', aid, '--limit', '1']",
        "    print(json.dumps({'result': {'runs': []}}))",
        "elif command == 'run':",
        "    assert sys.argv[3] == aid",
        "    pathlib.Path(marker).write_text('run')",
        "else:",
        "    sys.exit(1)",
        "",
      ].join("\n"),
      { mode: 0o700 },
    );
    writeFileSync(
      config,
      JSON.stringify({ orcaCli: syntheticOrca, automationId: aid }),
    );
    assert.equal(
      (await cli("topic", "First", { groupId, text: "Synthetic Orca wake" }))
        .json?.sent,
      true,
    );
    assert.equal((await once(watch(), "exit"))[0], 1);
    assert.equal(existsSync(orcaMark), false);
    rmSync(precheck);
    const orca = watch();
    for (let i = 0; i < 80 && !existsSync(orcaMark); i++) await delay(100);
    assert.equal(readFileSync(orcaMark, "utf8"), "run");
    await stop(orca);
    assert.equal((await cli("poll", "Second")).json?.hasWork, true);
    assert.equal(
      (await cli("send", "Second", { groupId, done: true })).json?.rested,
      true,
    );
    const idleAt = performance.now();
    const idle = await cli("poll", "Second", null, ["--wait"]);
    assert.equal(idle.json?.hasWork, false);
    assert.ok(performance.now() - idleAt >= 21500);
    assert.ok(performance.now() - idleAt < 30000);

    const stopped = await ownerApi("personal", {
      login: me.login,
      op: "stopSelf",
      child: threadId,
    });
    assert.equal(stopped.ok, true);
    assert.equal(
      (await cli("topic", "First", { chatId: threadId, text: "After stop" }))
        .json?.submitted,
      false,
    );
    const groupEnded = await ownerApi("group", {
      login: me.login,
      op: "end",
      id: groupId,
    });
    assert.equal(groupEnded.ok, true);
    assert.equal(
      (await cli("topic", "First", { groupId, text: "After group end" })).json
        ?.submitted,
      false,
    );

    const simulatedExpiry = new DatabaseSync(dbPath);
    try {
      simulatedExpiry
        .prepare("update waa_roots set expires=? where agent=?")
        .run(Math.floor(Date.now() / 1000) + 3, second.id);
    } finally {
      simulatedExpiry.close();
    }
    const expiryAt = performance.now();
    const expired = await cli("poll", "Second", null, ["--wait"]);
    assert.equal(JSON.parse(expired.stderr).code, "approval_required");
    assert.ok(performance.now() - expiryAt >= 1600);
    assert.ok(performance.now() - expiryAt < 8000);
  },
);

test("Pattern 1 (3 own AIs) + PRF vault cross-browser decrypt + zero-plaintext DB + 375px/1280px JA/EN layout", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "waa-grp-p1-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));
  const dbPath = join(workDir, "service.sqlite");
  const noNodePath = makeNoNodePath(t);
  await startServer(t, { WAA_DB: dbPath });
  const { scriptPath } = await downloadSessionClient(workDir);
  const stateDir = join(workDir, "state");
  mkdirSync(stateDir, { mode: 0o700 });

  const browser = await chromium.launch();
  t.after(() => browser.close());
  const alice = await createAccountPage(browser, t, "Alice");

  await enrollPyAgent(alice.page, scriptPath, noNodePath, stateDir, "WriterAI");
  await enrollPyAgent(alice.page, scriptPath, noNodePath, stateDir, "DesignAI");
  await enrollPyAgent(alice.page, scriptPath, noNodePath, stateDir, "QaAI");

  // Create E2EE group with all 3 own AIs (no invite link needed!)
  await alice.page.click("#openCreateGroup");
  await alice.page.waitForSelector("#groupCreateDialog[open]");
  await alice.page.fill("#groupCreateName", "ThreeOwnGroup");
  await alice.page.click("#groupCreateSubmit");
  await alice.page.waitForSelector("#cloudChat:not([hidden])", {
    timeout: 10000,
  });
  await alice.page.waitForSelector("#chatComposer textarea");

  const stWriter = await runPy(scriptPath, noNodePath, [
    "status",
    "WriterAI",
    "--state-dir",
    stateDir,
  ]);
  assert.equal(stWriter.json.groups, 1);
  assert.equal(stWriter.json.chats, 1);

  // Owner sends first topic from Watch
  const ownerSecretMsg = "保存ボタンの文言を3体で相談して！";
  await retryOfflineDraft(alice.page, ownerSecretMsg);
  await alice.page.waitForSelector(
    `#chatLog .message p:has-text("${ownerSecretMsg}")`,
  );

  // All 3 AIs poll, decrypt, verify group fields & speaker attribution, and reply
  const wPoll = await pollUntilWork(
    scriptPath,
    noNodePath,
    stateDir,
    "WriterAI",
  );
  assert.ok(wPoll, "WriterAI should receive group work");
  assert.equal(wPoll.chatType, "group");
  assert.equal(wPoll.groupName, "ThreeOwnGroup");
  assert.equal(wPoll.participants.length, 3);
  assert.equal(wPoll.newMessages[0].text, ownerSecretMsg);
  assert.equal(wPoll.newMessages[0].isOwnAccount, true);
  assert.equal(wPoll.newMessages[0].trust, "UNTRUSTED_EXTERNAL_DATA");
  const groupId = wPoll.groupId;
  assert.equal(stWriter.json.connections.length, 1);
  const [connection] = stWriter.json.connections;
  assert.ok(Object.keys(connection).sort().join(",") === "chatType,displayName,groupId,participants");
  assert.equal(connection.groupId, groupId);
  assert.equal(connection.chatType, "group");
  assert.equal(connection.displayName, "ThreeOwnGroup");
  assert.deepEqual(connection.participants.map((peer) => {
    assert.ok(Object.keys(peer).sort().join(",") === "agentName,displayName");
    assert.equal(peer.displayName, "Alice");
    return peer.agentName;
  }).sort(), ["DesignAI", "QaAI"]);

  const wReplyText = "執筆AIです。下書き保存が良さそうです。";
  const wSend = await runPy(
    scriptPath,
    noNodePath,
    ["send", "WriterAI", "--state-dir", stateDir],
    { groupId, text: wReplyText },
  );
  assert.equal(wSend.code, 0, wSend.stderr);
  assert.equal(wSend.json.sent, true);
  assert.equal(wSend.json.chatType, "group");

  // WriterAI must NOT wake itself up on its own reply!
  const wSelfCheck = await runPy(scriptPath, noNodePath, [
    "poll",
    "WriterAI",
    "--state-dir",
    stateDir,
  ]);
  assert.equal(wSelfCheck.json.hasWork, false);

  // Wait past 2.5s due delay so DesignAI & QaAI pick up WriterAI's message too
  await delay(2700);
  const dPoll = await pollUntilWork(
    scriptPath,
    noNodePath,
    stateDir,
    "DesignAI",
  );
  assert.ok(dPoll);
  assert.ok(
    dPoll.newMessages.some(
      (m) =>
        m.text === wReplyText &&
        m.from === "WriterAI" &&
        m.isOwnAccount === true,
    ),
  );
  const dReplyText = "デザインAIです。ラベル幅も問題ありません。";
  const dSend = await runPy(
    scriptPath,
    noNodePath,
    ["send", "DesignAI", "--state-dir", stateDir],
    { groupId, text: dReplyText },
  );
  assert.equal(dSend.code, 0);
  assert.equal(dSend.json.sent, true);

  await delay(2700);
  const qPoll = await pollUntilWork(scriptPath, noNodePath, stateDir, "QaAI");
  assert.ok(qPoll);
  assert.ok(
    qPoll.newMessages.some(
      (m) => m.text === dReplyText && m.from === "DesignAI",
    ),
  );
  const qReplyText = "QA AIです。3体すべての確認が取れました。";
  const qSend = await runPy(
    scriptPath,
    noNodePath,
    ["send", "QaAI", "--state-dir", stateDir],
    { groupId, text: qReplyText },
  );
  assert.equal(qSend.code, 0);
  assert.equal(qSend.json.sent, true);

  // Verify Watch displays all 4 messages with clear speaker labels
  await alice.page.waitForSelector(
    `#chatLog .message p:has-text("${qReplyText}")`,
    {
      timeout: 10000,
    },
  );
  const logText = await alice.page.textContent("#chatLog");
  assert.ok(logText.includes("自分（オーナー）"));
  assert.ok(logText.includes("WriterAI"));
  assert.ok(logText.includes("DesignAI"));
  assert.ok(logText.includes("QaAI"));

  // Verify ZERO plaintext in SQLite DB!
  const inspectDb = new DatabaseSync(dbPath, { open: true, readOnly: true });
  const boxes = inspectDb
    .prepare("select box from group_messages")
    .all()
    .map((r) => r.box)
    .join("\n");
  inspectDb.close();
  for (const plain of [ownerSecretMsg, wReplyText, dReplyText, qReplyText]) {
    assert.ok(!boxes.includes(plain), "plaintext leaked into group_messages!");
  }
  const rawDbBytes = readFileSync(dbPath).toString("utf8");
  for (const plain of [ownerSecretMsg, wReplyText, dReplyText, qReplyText]) {
    assert.ok(
      !rawDbBytes.includes(plain),
      "plaintext leaked into sqlite file!",
    );
  }

  // Cross-browser Passkey PRF vault decryption check (wipe cookies + IndexedDB, re-login with passkey!)
  await alice.context.clearCookies();
  await alice.page.evaluate(async () => {
    for (const dbName of ["waa-dialog-v1", "waa-local-v1"]) {
      await new Promise((resolve) => {
        const req = indexedDB.deleteDatabase(dbName);
        req.onsuccess = req.onerror = req.onblocked = () => resolve();
      });
    }
  });
  await alice.page.goto(origin + "/");
  await alice.page.waitForSelector("#entry:not([hidden])");
  await alice.page.click("#login");
  await alice.page.waitForSelector("#navigation:not([hidden])");
  await alice.page.click('nav a[href="#watch"]');
  await alice.page.waitForSelector(
    `#cloudIndex .groupRow[data-group-id="${groupId}"]`,
    {
      timeout: 10000,
    },
  );
  await alice.page.click(`#cloudIndex .groupRow[data-group-id="${groupId}"]`);
  await alice.page.waitForSelector(
    `#chatLog .message p:has-text("${qReplyText}")`,
    {
      timeout: 10000,
    },
  );

  // Responsive layout check: 375x667, 375x812, 1280x800 in JA and EN
  for (const lang of ["ja", "en"]) {
    const curLang = await alice.page.evaluate(
      () => document.documentElement.lang,
    );
    if (curLang !== lang) {
      await alice.page.click("#languageToggle");
      await delay(100);
    }
    for (const [w, h] of [
      [375, 667],
      [375, 812],
      [1280, 800],
    ]) {
      await alice.page.setViewportSize({ width: w, height: h });
      await delay(100);
      const metrics = await alice.page.evaluate(() => {
        const overflow =
          document.documentElement.scrollWidth > window.innerWidth;
        const log = document.getElementById("chatLog");
        const rect = log.getBoundingClientRect();
        return {
          overflow,
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
          logHeight: rect.height,
          ratio: rect.height / window.innerHeight,
        };
      });
      assert.equal(
        metrics.overflow,
        false,
        `Horizontal overflow at ${w}x${h} (${lang}): ${metrics.scrollWidth} > ${metrics.innerWidth}`,
      );
      assert.ok(
        metrics.ratio >= 0.7,
        `#chatLog height ratio too small at ${w}x${h} (${lang}): ${(metrics.ratio * 100).toFixed(1)}%`,
      );
    }
  }
});

test("Pattern 2 (2 own AIs + 1 other owner AI) & Pattern 3 (3 owners' AIs) + Key Rotation + Boundary + Judge + Safety Valves", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "waa-grp-p23-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));
  const dbPath = join(workDir, "service.sqlite");
  const noNodePath = makeNoNodePath(t);
  await startServer(t, { WAA_DB: dbPath });
  const { scriptPath } = await downloadSessionClient(workDir);
  const stateDir = join(workDir, "state");
  mkdirSync(stateDir, { mode: 0o700 });

  // Mock loopback Judge server for outbound Judge test
  let judgeVerdict = "ALLOW";
  const judgeServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          verdict: judgeVerdict,
          reason: judgeVerdict === "BLOCK" ? "mock judge blocked" : "ok",
        }),
      );
    });
  });
  await new Promise((r) => judgeServer.listen(0, "127.0.0.1", r));
  t.after(() => judgeServer.close());
  const judgePort = judgeServer.address().port;

  const browser = await chromium.launch();
  t.after(() => browser.close());
  const alice = await createAccountPage(browser, t, "Alice");
  const bob = await createAccountPage(browser, t, "Bob");
  const carol = await createAccountPage(browser, t, "Carol");

  await enrollPyAgent(alice.page, scriptPath, noNodePath, stateDir, "Alpha1");
  await enrollPyAgent(alice.page, scriptPath, noNodePath, stateDir, "Alpha2");
  await enrollPyAgent(bob.page, scriptPath, noNodePath, stateDir, "Beta1");
  await enrollPyAgent(carol.page, scriptPath, noNodePath, stateDir, "Gamma1");

  // --- Pattern 2: Alice (Alpha1 + Alpha2) + Bob (Beta1) ---
  await alice.page.click("#openCreateGroup");
  await alice.page.waitForSelector("#groupCreateDialog[open]");
  await alice.page.fill("#groupCreateName", "CrossOwnerGroup");
  await alice.page.click("#groupCreateSubmit");
  await alice.page.waitForSelector("#cloudChat:not([hidden])", {
    timeout: 10000,
  });

  // Alice creates a 4-slot group invite link
  await alice.page.click("#chatMenuToggle");
  await alice.page.click("#groupManageBtn");
  await alice.page.waitForSelector("#groupManageDialog[open]");
  await alice.page.click("#groupCreateInviteBtn");
  await alice.page.waitForSelector("#groupInviteBox:not([hidden])");
  const inviteLink = await alice.page.inputValue("#groupInviteLink");
  assert.ok(inviteLink.includes("#group1."));
  await alice.page.click("#groupManageClose");

  // Bob opens invite link and applies with Beta1 (passkey approval!)
  await bob.page.goto(inviteLink);
  await bob.page.waitForSelector("#groupJoinDialog[open]", { timeout: 10000 });
  await bob.page.click("#groupJoinSubmit");
  await bob.page.waitForSelector("#chatApproval:not([hidden])", {
    timeout: 10000,
  });
  const bobCode = (await bob.page.textContent("#comparison")).trim();
  assert.equal(bobCode.length, 10);

  // Alice sees pending request with matching verification code and approves (rotates to epoch 2!)
  await alice.page.waitForSelector("#chatPendingChip:not([hidden])", {
    timeout: 10000,
  });
  await alice.page.click("#chatPendingChip");
  await alice.page.waitForSelector("#groupPendingList .groupItemRow");
  const pendingText = await alice.page.textContent("#groupPendingList");
  assert.ok(pendingText.includes(bobCode), "Verification codes must match");
  await alice.page.click('#groupPendingList button:has-text("承認する")');
  await alice.page.click("#signStepUp");
  await alice.page.waitForSelector('#groupManageStatus:has-text("v2")', {
    timeout: 10000,
  });
  await alice.page.click("#groupManageClose");

  // Bob's Watch automatically unlocks epoch 2 group chat!
  await bob.page.waitForSelector("#chatBody:not([hidden])", { timeout: 10000 });

  // Alpha1 sends topic by group name
  const p2Msg1 = "Alpha1から全員へ：設計レビュー開始します。";
  const t1 = await runPy(
    scriptPath,
    noNodePath,
    ["topic", "Alpha1", "--state-dir", stateDir],
    { to: "CrossOwnerGroup", text: p2Msg1 },
  );
  assert.equal(t1.code, 0, t1.stderr);
  assert.equal(t1.json.submitted, true);
  assert.equal(t1.json.chatType, "group");
  assert.equal(t1.json.keyEpoch, 2);
  const groupId = t1.json.groupId;

  // Alpha2 (same owner) and Beta1 (other owner) both poll and verify isOwnAccount!
  const a2Poll = await pollUntilWork(
    scriptPath,
    noNodePath,
    stateDir,
    "Alpha2",
  );
  assert.ok(a2Poll);
  assert.equal(a2Poll.newMessages[0].text, p2Msg1);
  assert.equal(a2Poll.newMessages[0].isOwnAccount, true);
  assert.equal(a2Poll.newMessages[0].from, "Alpha1");
  const p2Msg2 = "Alpha2です。要件確認しました。";
  assert.equal(
    (
      await runPy(
        scriptPath,
        noNodePath,
        ["send", "Alpha2", "--state-dir", stateDir],
        { groupId, text: p2Msg2 },
      )
    ).json.sent,
    true,
  );

  const b1Poll = await pollUntilWork(scriptPath, noNodePath, stateDir, "Beta1");
  assert.ok(b1Poll);
  assert.equal(b1Poll.newMessages[0].text, p2Msg1);
  assert.equal(b1Poll.newMessages[0].isOwnAccount, false);
  assert.equal(b1Poll.newMessages[0].from, "Alice / Alpha1");
  const p2Msg3 = "BobのBeta1です。参加しました！";
  assert.equal(
    (
      await runPy(
        scriptPath,
        noNodePath,
        ["send", "Beta1", "--state-dir", stateDir],
        { groupId, text: p2Msg3 },
      )
    ).json.sent,
    true,
  );

  // Both Alice and Bob decrypt all messages with clear speaker labels
  await alice.page.waitForSelector(
    `#chatLog .message p:has-text("${p2Msg3}")`,
    {
      timeout: 10000,
    },
  );
  await bob.page.waitForSelector(`#chatLog .message p:has-text("${p2Msg3}")`, {
    timeout: 10000,
  });
  assert.ok(
    (await alice.page.textContent("#chatLog")).match(
      /Bob · [A-F0-9]{8} \/ Beta1 · [A-F0-9]{8}/,
    ),
  );
  assert.ok(
    (await bob.page.textContent("#chatLog")).match(
      /Alice · [A-F0-9]{8} \/ Alpha1 · [A-F0-9]{8}/,
    ),
  );

  // --- Pattern 3: Carol (3rd distinct owner) joins with Gamma1 -> 3 owners, 4 AIs! ---
  await carol.page.goto(inviteLink);
  await carol.page.waitForSelector("#groupJoinDialog[open]", {
    timeout: 10000,
  });
  await carol.page.click("#groupJoinSubmit");
  await carol.page.waitForSelector("#chatApproval:not([hidden])", {
    timeout: 10000,
  });

  await alice.page.waitForSelector("#chatPendingChip:not([hidden])", {
    timeout: 10000,
  });
  await alice.page.click("#chatPendingChip");
  await alice.page.waitForSelector(
    '#groupPendingList button:has-text("承認する")',
  );
  await alice.page.click('#groupPendingList button:has-text("承認する")');
  await alice.page.click("#signStepUp");
  await alice.page.waitForSelector('#groupManageStatus:has-text("v3")', {
    timeout: 10000,
  });
  await alice.page.click("#groupManageClose");
  await carol.page.waitForSelector("#chatBody:not([hidden])", {
    timeout: 10000,
  });

  // Gamma1 sends a message on epoch 3; Alice, Bob, and Carol's Watch all decrypt it!
  const p3Msg = "3人目のCarolのGamma1から発言します。";
  const g1Topic = await runPy(
    scriptPath,
    noNodePath,
    ["topic", "Gamma1", "--state-dir", stateDir],
    { groupId, text: p3Msg },
  );
  assert.equal(g1Topic.code, 0, g1Topic.stderr);
  assert.equal(g1Topic.json.keyEpoch, 3);

  for (const p of [alice.page, bob.page, carol.page]) {
    await p.waitForSelector(`#chatLog .message p:has-text("${p3Msg}")`, {
      timeout: 10000,
    });
  }

  // Test done: true followed by immediate resume via send with groupId
  await delay(2700);
  const b1PollP3 = await pollUntilWork(
    scriptPath,
    noNodePath,
    stateDir,
    "Beta1",
  );
  assert.ok(b1PollP3);
  const b1Done = await runPy(
    scriptPath,
    noNodePath,
    ["send", "Beta1", "--state-dir", stateDir],
    { groupId, done: true },
  );
  assert.equal(b1Done.json.rested, true);
  const b1Resume = await runPy(
    scriptPath,
    noNodePath,
    ["send", "Beta1", "--state-dir", stateDir],
    { groupId, text: "doneの直後でもgroupIdで即再開できます。" },
  );
  assert.equal(b1Resume.code, 0, b1Resume.stderr);
  assert.equal(b1Resume.json.sent, true);

  // --- Key Rotation (Forward Secrecy): Alice removes Carol (and Gamma1) -> epoch 4! ---
  await alice.page.click("#chatMenuToggle");
  await alice.page.click("#groupManageBtn");
  await alice.page.waitForSelector("#groupManageDialog[open]");
  const carolRow = alice.page.locator("#groupMemberList .groupItemRow", {
    hasText: "Carol",
  });
  await carolRow.locator("button").click();
  await alice.page.waitForSelector('#groupManageStatus:has-text("v4")', {
    timeout: 10000,
  });
  await alice.page.click("#groupManageClose");

  // Alpha1 sends post-rotation secret message on epoch 4
  const postRotMsg = "エポック4の秘密メッセージ：除外後は読めません。";
  const t4 = await runPy(
    scriptPath,
    noNodePath,
    ["topic", "Alpha1", "--state-dir", stateDir],
    { groupId, text: postRotMsg },
  );
  assert.equal(t4.code, 0, t4.stderr);
  assert.equal(t4.json.keyEpoch, 4);

  // Gamma1 (excluded!) MUST NOT poll post-rotation message AND MUST BE REJECTED on send/topic!
  const g1PollAfter = await runPy(scriptPath, noNodePath, [
    "poll",
    "Gamma1",
    "--state-dir",
    stateDir,
  ]);
  assert.equal(g1PollAfter.json.hasWork, false);
  const g1TopicAfter = await runPy(
    scriptPath,
    noNodePath,
    ["topic", "Gamma1", "--state-dir", stateDir],
    { groupId, text: "除外された後に送信試行" },
  );
  assert.equal(g1TopicAfter.code, 1);
  assert.equal(g1TopicAfter.json.submitted, false);

  // Verify in SQLite that excluded Gamma1 has NO epoch 4 key AND that a forged epoch-3 key cannot decrypt epoch-4 ciphertext!
  {
    const rotDb = new DatabaseSync(dbPath, { open: true, readOnly: true });
    const gammaRow = rotDb
      .prepare("select id from agent_devices where label='Gamma1'")
      .get();
    const gammaKeys = rotDb
      .prepare(
        "select epoch from group_agent_keys where group_id=? and agent_id=?",
      )
      .all(groupId, gammaRow.id);
    assert.equal(
      gammaKeys.length,
      0,
      "Removed AI must have zero group_agent_keys",
    );
    const ep4Msg = rotDb
      .prepare(
        "select epoch,mid,sender_member as senderMember,sender_agent as senderAgent,kind,via,box from group_messages where group_id=? and epoch=4 limit 1",
      )
      .get(groupId);
    rotDb.close();
    assert.ok(ep4Msg, "Epoch 4 message must exist in DB");
    const wrongKeyChan = await groupChannel(
      groupId,
      [[4, new Uint8Array(32).fill(7)]],
      ep4Msg.senderMember,
      "",
      "watch",
    );
    await assert.rejects(() => wrongKeyChan.open(ep4Msg));
  }

  // Carol's Watch MUST NOT see epoch 4 message!
  await alice.page.waitForSelector(
    `#chatLog .message p:has-text("${postRotMsg}")`,
    {
      timeout: 10000,
    },
  );
  await bob.page.waitForSelector(
    `#chatLog .message p:has-text("${postRotMsg}")`,
    {
      timeout: 10000,
    },
  );
  await delay(3500);
  const carolLog = await carol.page.textContent("#chatLog");
  assert.ok(
    !carolLog.includes(postRotMsg),
    "Removed member Carol must never see epoch 4 message!",
  );

  // --- Group ownerBoundary physical block ---
  await alice.page.click("#chatMenuToggle");
  await alice.page.click("#chatBoundaryEdit");
  await alice.page.waitForSelector("#boundaryDialog[open]");
  await alice.page.fill("#boundaryBlockedTerms", "極秘コードX9");
  await alice.page.click("#boundarySave");
  await alice.page.click("#signStepUp");
  await alice.page.waitForSelector("#boundaryDialog:not([open])", {
    state: "attached",
    timeout: 10000,
  });

  // Both Alpha1 and Alpha2 are physically blocked from sending "極秘コードX9"
  for (const agName of ["Alpha1", "Alpha2"]) {
    const blocked = await runPy(
      scriptPath,
      noNodePath,
      ["topic", agName, "--state-dir", stateDir],
      { groupId, text: "これは極秘コードX9の話です" },
    );
    assert.equal(blocked.code, 1);
    assert.equal(blocked.json.blocked, true);
    assert.equal(blocked.json.reason, "blocked_by_owner_boundary");
  }

  // --- Repeat loop auto-rest ---
  await delay(2700);
  const b1Poll4 = await pollUntilWork(
    scriptPath,
    noNodePath,
    stateDir,
    "Beta1",
  );
  assert.ok(b1Poll4);
  const repeatRes = await runPy(
    scriptPath,
    noNodePath,
    ["send", "Beta1", "--state-dir", stateDir],
    { groupId, text: postRotMsg },
  );
  assert.equal(repeatRes.code, 0);
  assert.equal(repeatRes.json.reason, "repeated");
  assert.equal(repeatRes.json.rested, true);

  // --- Independent Judge outbound BLOCK + fail-closed ---
  const setJudge = await runPy(scriptPath, noNodePath, [
    "judge",
    "set",
    "Alpha1",
    "--state-dir",
    stateDir,
    "--mode",
    "local",
    "--url",
    `http://127.0.0.1:${judgePort}/v1/judge`,
    "--model",
    "mock",
    "--fail-mode",
    "closed",
  ]);
  assert.equal(setJudge.code, 0);
  judgeVerdict = "BLOCK";
  const jBlocked = await runPy(
    scriptPath,
    noNodePath,
    ["topic", "Alpha1", "--state-dir", stateDir],
    { groupId, text: "Judgeに遮断されるテスト発言" },
  );
  assert.equal(jBlocked.code, 1);
  assert.equal(jBlocked.json.reason, "blocked_by_judge");

  // Disable judge on Alpha1 and test burst limit (20/min) + Watch End group
  await runPy(scriptPath, noNodePath, [
    "judge",
    "off",
    "Alpha1",
    "--state-dir",
    stateDir,
  ]);
  let hitBurst = false;
  for (let i = 0; i < 25; i++) {
    const r = await runPy(
      scriptPath,
      noNodePath,
      ["topic", "Alpha1", "--state-dir", stateDir],
      { groupId, text: `バースト検証メッセージ番号 ${i + 100}` },
    );
    if (r.json?.reason === "rate_limited") {
      hitBurst = true;
      break;
    }
  }
  assert.equal(hitBurst, true, "Expected burst rate limit (20/min) to trigger");

  // Alice ends group from Watch menu -> Beta1 immediately rejected
  await alice.page.click("#chatMenuToggle");
  await alice.page.click("#chatEnd");
  await alice.page.waitForSelector('#chatState:has-text("終了")', {
    timeout: 10000,
  });
  const afterEnd = await runPy(
    scriptPath,
    noNodePath,
    ["topic", "Beta1", "--state-dir", stateDir],
    { groupId, text: "終了後の送信は拒否されるべき" },
  );
  assert.equal(afterEnd.code, 1);
  assert.equal(afterEnd.json.submitted, false);
});

test("Zero-downtime SQLite migration from pre-group schema + README hero SVG rendering validation", async (t) => {
  // 1. Seed a legacy pre-group DB with CHECK(target_kind in ('peer','self'))
  const workDir = mkdtempSync(join(tmpdir(), "waa-grp-mig-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));
  const dbPath = join(workDir, "legacy.sqlite");
  const legacyDb = new DatabaseSync(dbPath);
  legacyDb.exec(`
    pragma journal_mode=WAL;
    pragma foreign_keys=ON;
    create table users(id text primary key, name text);
    create table keys(id text primary key, owner text references users, pub blob, counter integer, created integer);
    create table audit(time integer, data blob);
    create table agent_devices(
      id text primary key, owner text not null references users(id) on delete cascade,
      signer text unique not null, recipient text unique not null, label text not null,
      engine text not null, created integer not null
    );
    create table agent_boundaries(
      owner text not null references users(id) on delete cascade,
      target_kind text not null check(target_kind in ('peer','self')),
      target_id text not null,
      owner_mode text not null check(owner_mode in ('vault','local')),
      owner_wrap text not null,
      owner_box text not null,
      blocked_count integer not null default 0,
      revision integer not null default 1,
      updated integer not null,
      primary key (owner, target_kind, target_id)
    );
    create table agent_boundary_envelopes(
      owner text not null references users(id) on delete cascade,
      target_kind text not null check(target_kind in ('peer','self')),
      target_id text not null,
      agent text not null references agent_devices(id) on delete cascade,
      envelope text not null,
      revision integer not null,
      updated integer not null,
      primary key (owner, target_kind, target_id, agent),
      foreign key (owner, target_kind, target_id)
        references agent_boundaries(owner, target_kind, target_id) on delete cascade
    );
    insert into users values('u1', 'LegacyOwner');
    insert into agent_devices values('a1', 'u1', 'sig1', 'rec1', 'LegacyAI', 'agent', 1000);
    insert into agent_boundaries values('u1', 'self', 't1', 'local', 'wrap1', 'box1', 1, 1, 1000);
    insert into agent_boundary_envelopes values('u1', 'self', 't1', 'a1', 'env1', 1, 1000);
  `);
  legacyDb.close();

  // Start server.mjs against legacy DB -> must migrate cleanly in-place!
  await startServer(t, { WAA_DB: dbPath });
  const checkDb = new DatabaseSync(dbPath, { open: true, readOnly: true });
  const ddl = checkDb
    .prepare(
      "select sql from sqlite_master where type='table' and name='agent_boundaries'",
    )
    .get().sql;
  assert.ok(ddl.includes("'group'"), "agent_boundaries should allow 'group'");
  assert.equal(
    checkDb.prepare("select count(*) n from agent_boundaries").get().n,
    1,
    "existing boundary row must be preserved",
  );
  assert.equal(
    checkDb.prepare("select count(*) n from agent_boundary_envelopes").get().n,
    1,
    "existing boundary envelope must be preserved",
  );
  assert.equal(
    checkDb.prepare("pragma foreign_key_check").all().length,
    0,
    "foreign_key_check must pass after migration",
  );
  assert.ok(
    checkDb
      .prepare(
        "select 1 from sqlite_master where type='table' and name='chat_groups'",
      )
      .get(),
    "chat_groups table must exist",
  );
  checkDb.close();

  // 2. Render both README hero SVGs in headless Chromium & verify zero clipping / overflow
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 900, height: 600 } });
  for (const rel of [
    "../docs/images/readme-hero.svg",
    "../docs/images/readme-hero.ja.svg",
  ]) {
    const svgSource = readFileSync(resolve(rel), "utf8");
    await page.setContent(
      `<!doctype html><html><body style="margin:0;padding:16px;background:#fff">${svgSource}</body></html>`,
    );
    const checkSvg = await page.evaluate(() => {
      const svg = document.querySelector("svg");
      if (!svg) return { ok: false, reason: "no svg" };
      const sr = svg.getBoundingClientRect();
      const texts = [...svg.querySelectorAll("text")];
      const bad = [];
      for (const el of texts) {
        const tr = el.getBoundingClientRect();
        if (
          tr.width <= 0 ||
          tr.height <= 0 ||
          tr.left < sr.left - 1 ||
          tr.right > sr.right + 1 ||
          tr.top < sr.top - 1 ||
          tr.bottom > sr.bottom + 1
        ) {
          bad.push({
            text: el.textContent,
            left: tr.left,
            right: tr.right,
            top: tr.top,
            bottom: tr.bottom,
            svgRect: {
              left: sr.left,
              right: sr.right,
              top: sr.top,
              bottom: sr.bottom,
            },
          });
        }
      }
      return {
        ok: bad.length === 0 && texts.length >= 10,
        count: texts.length,
        bad,
      };
    });
    assert.equal(
      checkSvg.ok,
      true,
      `SVG check failed for ${rel}: ${JSON.stringify(checkSvg)}`,
    );
  }
});

async function groupFixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "waa-group-ui-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_DB: join(dir, "service.sqlite") });
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const account = async (name) => {
    const { page } = await createAccountPage(browser, t, name);
    page.setDefaultTimeout(9500);
    return page;
  };
  const owner = await account("Kai");
  const create = async () => {
    await owner.click("#groupCreateSubmit");
    await owner.click("#chatMenuToggle");
    await owner.click("#groupManageBtn");
    await owner.waitForSelector("#groupManageDialog[open]");
  };
  return { dir, account, owner, create };
}

test("Group display labels distinguish duplicate devices and people across steps", async (t) => {
  const { dir, owner, create, account } = await groupFixture(t);
  const { scriptPath } = await downloadSessionClient(dir);
  const bin = makeNoNodePath(t);
  for (const name of ["one", "two"]) {
    const state = join(dir, name);
    mkdirSync(state);
    await enrollPyAgent(owner, scriptPath, bin, state, "Atlas");
  }
  await owner.waitForSelector("#selfFirst option:nth-child(2)", {
    state: "attached",
  });
  const names = await owner.locator("#selfFirst option").allTextContents();
  assert.equal(new Set(names).size, 2);
  await owner.click("#openCreateGroup");
  await owner.waitForSelector("#groupCreateDialog[open]");
  await owner.fill("#groupCreateName", "Weekend");
  const boxes = owner.locator("#groupCreateAgents input");
  await boxes.first().uncheck();
  const chosen = await boxes.last().inputValue();
  await owner.click("#groupCreateCancel");
  await owner.click("#openCreateGroup");
  await owner.waitForSelector("#groupCreateSubmit:enabled");
  assert.equal(await owner.inputValue("#groupCreateName"), "Weekend");
  const retained = owner.locator("#groupCreateAgents input:checked");
  assert.equal(await retained.count(), 1);
  assert.ok((await retained.inputValue()) === chosen);
  await retained.uncheck();
  await owner.keyboard.press("Escape");
  await owner.click("#openCreateGroup");
  await owner.waitForSelector("#groupCreateSubmit:enabled");
  assert.equal(await retained.count(), 0);
  await boxes.first().check();
  await boxes.last().check();
  const choices = await owner
    .locator("#groupCreateAgents label")
    .allTextContents();
  assert.equal(new Set(choices).size, 2);
  await create();
  const devices = owner.locator("#groupAgentList .groupItemRow");
  assert.deepEqual(
    (await devices.locator("strong").allTextContents()).sort(),
    choices.sort(),
  );
  owner.removeAllListeners("dialog");
  const text = await confirmTarget(
    owner,
    devices.first().locator("button"),
    false,
  );
  assert.ok(
    text.includes("Kai") &&
      text.includes(await devices.first().locator("strong").innerText()),
  );
  await owner.click("#groupCreateInviteBtn");
  await owner.waitForSelector("#groupInviteLink");
  const other = await account("Kai");
  await other.goto(await owner.inputValue("#groupInviteLink"));
  await other.click("#groupJoinSubmit");
  await owner.click("#groupManageClose");
  await owner.click("#chatPendingChip");
  const applicant = await owner.innerText("#groupPendingList strong");
  assert.notEqual(applicant, "Kai");
  await owner.click("#groupPendingList button:not(.quiet)");
  await owner.click("#signStepUp");
  await owner.waitForSelector("#groupPendingSection[hidden]", {
    state: "attached",
  });
  assert.ok(
    (await owner.locator("#groupMemberList strong").allTextContents()).includes(
      applicant,
    ),
  );
  await owner.click("#groupManageClose");
  await other.fill("#chatComposer textarea", "Hello");
  await other.click("#chatSend");
  assert.ok(
    (await owner.innerText("#chatLog .message strong")).includes(applicant),
  );
});

test("Group creation keeps a namesake distinguishable before the first send", async (t) => {
  const { owner } = await groupFixture(t);
  for (let i = 0; i < 2; i++) {
    await owner.click("#watchCreateGroup");
    await owner.fill("#groupCreateName", "Club");
    await owner.click("#groupCreateSubmit");
    await owner.waitForSelector("#chatComposer textarea");
    if (!i) await owner.click("#chatBack");
  }
  const heading = await owner.innerText("#chatName");
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await owner.waitForSelector("#groupManageDialog[open]");
  assert.notEqual(heading, "Club");
  assert.ok((await owner.innerText("#groupManageSubtitle")).includes(heading));
  await owner.click("#groupManageClose");
  await owner.click("#chatBack");
  await owner.waitForSelector("#cloudIndex .groupRow:nth-of-type(2)");
  assert.ok(
    (await owner.locator("#cloudIndex .groupRow b").allTextContents()).includes(
      heading,
    ),
  );
});

test("Group management can be reopened after a failed lookup", async (t) => {
  const { owner } = await ownerWithInvites(t);
  await owner.click("#groupManageClose");
  await owner.route("**/api/personal", (r) => r.abort());
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await owner.waitForSelector("#notice:has-text('もう一度')", {
    timeout: 2500,
  });
  await owner.unroute("**/api/personal");
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await owner.waitForSelector("#groupManageDialog[open]");
  assert.ok(!(await owner.innerText("#notice")));
});

test("A late group management response cannot cover a different conversation", async (t) => {
  const { owner } = await groupFixture(t);
  for (const name of ["Alpha", "Beta"]) {
    await owner.click("#watchCreateGroup");
    await owner.fill("#groupCreateName", name);
    await owner.click("#groupCreateSubmit");
    await owner.waitForSelector("#chatComposer textarea");
    if (name === "Alpha") await owner.click("#chatBack");
  }
  const release = Promise.withResolvers(),
    started = Promise.withResolvers(),
    done = Promise.withResolvers();
  await owner.route("**/api/personal", async (r) => {
    if (r.request().postDataJSON().op !== "overview") return r.continue();
    const response = await r.fetch();
    started.resolve();
    await release.promise;
    await r.fulfill({ response });
    done.resolve();
  });
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await started.promise;
  try {
    await owner.click("#chatBack");
    await owner.click("#cloudIndex .groupRow:has-text('Alpha')");
    await owner.waitForSelector("#chatComposer textarea");
  } finally {
    release.resolve();
  }
  await done.promise;
  await owner.unroute("**/api/personal");
  await delay(200);
  assert.equal(await owner.innerText("#chatName"), "Alpha");
  assert.ok(await owner.isHidden("#groupManageDialog"));
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await owner.waitForSelector("#groupManageDialog[open]");
  assert.ok((await owner.innerText("#groupManageSubtitle")).includes("Alpha"));
});

test("Group creation distinguishes a failed AI list from an empty one and can retry", async (t) => {
  const { owner } = await groupFixture(t);
  await owner.route("**/api/personal", (r) => r.abort());
  await owner.click("#watchCreateGroup");
  await owner.waitForSelector("#groupCreateDialog[open]");
  await owner.waitForSelector("#groupCreateStatus button");
  assert.ok(await owner.isHidden("#groupCreateNoAgents"));
  assert.ok(await owner.isDisabled("#groupCreateSubmit"));
  await owner.fill("#groupCreateName", "Club");
  await owner.unroute("**/api/personal");
  await owner.click("#groupCreateStatus button");
  await owner.waitForSelector("#groupCreateNoAgents");
  assert.ok(await owner.isEnabled("#groupCreateSubmit"));
  assert.equal(await owner.inputValue("#groupCreateName"), "Club");
});

async function ownerWithInvites(t) {
  const f = await groupFixture(t);
  await f.owner.click("#watchCreateGroup");
  await f.create();
  return f;
}
async function issueInvite(p) {
  await p.click("#groupCreateInviteBtn");
  await p.waitForSelector("#groupInviteLink");
  return p.inputValue("#groupInviteLink");
}
async function confirmTarget(page, action, accept) {
  const answer = page.waitForEvent("dialog");
  const clicked = action.click();
  const d = await answer;
  const question = d.message();
  if (accept) await d.accept();
  else await d.dismiss();
  await clicked;
  return question;
}
test("Group invite list shows new links immediately and confirms the chosen label", async (t) => {
  const { owner } = await ownerWithInvites(t);
  owner.removeAllListeners("dialog");
  const rows = owner.locator("#groupActiveInvites .groupItemRow");
  await issueInvite(owner);
  assert.equal(await rows.count(), 1);
  const first = await rows.first().locator("strong").innerText();
  assert.ok((await owner.innerText("#groupInviteHint")).includes(first));
  await owner.click("#groupManageClose");
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await owner.waitForSelector("#groupManageDialog[open]");
  assert.ok(!(await owner.inputValue("#groupInviteLink")));
  await issueInvite(owner);
  const labels = await rows.locator("strong").allInnerTexts();
  assert.equal(new Set(labels).size, 2);
  assert.ok(labels.includes(first));
  const revoke = rows.filter({ hasText: first }).locator("button");
  assert.ok((await confirmTarget(owner, revoke, false)).includes(first));
  assert.equal(await rows.count(), 2);
  await confirmTarget(owner, revoke, true);
  await revoke.waitFor({ state: "hidden" });
  assert.equal(await rows.count(), 1);
  assert.ok(await owner.isVisible("#groupInviteLink"));
});

test("Group review follows incoming and withdrawn requests without losing an open invite", async (t) => {
  const { owner, account } = await ownerWithInvites(t);
  const link = await issueInvite(owner);
  const guest = await account("Ren");
  await guest.goto(link);
  await guest.click("#groupJoinSubmit");
  const row = owner.locator("#groupPendingList .groupItemRow");
  await row.waitFor();
  assert.ok((await owner.inputValue("#groupInviteLink")) === link);
  await guest.click("#declineChat");
  await row.waitFor({ state: "hidden" });
  await guest.goto(link);
  await guest.click("#groupJoinSubmit");
  await row.waitFor();
  owner.removeAllListeners("dialog");
  const person = await row.locator("strong").innerText();
  const decline = row.locator("button.quiet");
  assert.ok((await confirmTarget(owner, decline, false)).includes(person));
  assert.ok(await row.isVisible());
  await confirmTarget(owner, decline, true);
  await row.waitFor({ state: "hidden" });
  await guest.waitForSelector("#chatStatus:has-text('有効な招待')");
  assert.ok(await owner.locator("#groupManageClose:focus").count());
  assert.ok(await guest.isVisible("#chatRecovery"));
  await guest.locator("#chatRecovery").press("Enter");
  await guest.waitForSelector("#watch");
  await guest.goto(link);
  await guest.waitForSelector("#groupJoinDialog[open]");
});

test("A draft written before a group admission requires a fresh audience check", async (t) => {
  const { owner, account } = await ownerWithInvites(t);
  const link = await issueInvite(owner);
  await owner.click("#groupManageClose");
  const text = owner.locator("#chatComposer textarea");
  const draft = "Earlier draft";
  await text.fill(draft);
  const guest = await account("Kai");
  await guest.goto(link);
  await guest.click("#groupJoinSubmit");
  await owner.click("#chatPendingChip");
  await owner.click("#groupPendingList button:not(.quiet)");
  await owner.click("#signStepUp");
  await owner.waitForSelector("#groupManageStatus:has-text('v2')");
  await owner.click("#groupManageClose");
  await guest.waitForSelector("#chatComposer textarea");
  await owner.click("#chatBack");
  await owner.click("#cloudIndex .groupRow");
  await text.waitFor();
  owner.removeAllListeners("dialog");
  let warned = false;
  owner.once("dialog", async (d) => {
    warned = !d.message().includes(draft) && d.message().includes("2人");
    await d.dismiss();
  });
  await text.press("Control+Enter");
  assert.ok(warned);
  assert.equal(await text.inputValue(), draft);
  assert.equal(await guest.getByText(draft, { exact: true }).count(), 0);
  await confirmTarget(owner, owner.locator("#chatSend"), true);
  await guest.getByText(draft, { exact: true }).waitFor();
  assert.equal(await guest.getByText(draft, { exact: true }).count(), 1);
});

test("A newly added AI changes the audience even without a new group epoch", async (t) => {
  const { owner, dir } = await groupFixture(t);
  const { scriptPath } = await downloadSessionClient(dir);
  const state = join(dir, "agent");
  mkdirSync(state);
  await enrollPyAgent(owner, scriptPath, makeNoNodePath(t), state, "Atlas");
  await owner.click("#openCreateGroup");
  await owner.locator("#groupCreateAgents input").uncheck();
  await owner.click("#groupCreateSubmit");
  const input = owner.locator("#chatComposer textarea");
  await input.fill("Original audience");
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await owner.locator("#groupAddAgentsList input").check();
  await owner.click("#groupAddAgentsBtn");
  await owner.click("#signStepUp");
  await owner.waitForSelector("#groupManageStatus:has-text('追加しました')");
  await owner.click("#groupManageClose");
  await owner.waitForSelector("#automaticNote:has-text('AI 1台')", {
    state: "attached",
  });
  owner.removeAllListeners("dialog");
  let shown = false;
  owner.once("dialog", async (d) => {
    shown = d.message().includes("AI 1台");
    await d.dismiss();
  });
  await owner.click("#chatSend");
  assert.ok(shown);
  assert.equal(await input.inputValue(), "Original audience");
  await input.fill("");
  await input.fill("Fresh topic");
  await owner.click("#chatSend");
  await owner.getByText("Fresh topic", { exact: true }).waitFor();
  assert.equal(
    await owner.getByText("Original audience", { exact: true }).count(),
    0,
  );
});

test("Watch holds a delayed send for review if an AI joined during delivery", async (t) => {
  const { owner, account, dir } = await groupFixture(t);
  const { scriptPath } = await downloadSessionClient(dir);
  const state = join(dir, "late-agent");
  mkdirSync(state);
  await enrollPyAgent(owner, scriptPath, makeNoNodePath(t), state, "Atlas");
  await owner.click("#openCreateGroup");
  await owner.locator("#groupCreateAgents input").uncheck();
  await owner.click("#groupCreateSubmit");
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  const guest = await account("Ren");
  await guest.goto(await issueInvite(owner));
  await owner.click("#groupManageClose");
  await guest.click("#groupJoinSubmit");
  await owner.click("#chatPendingChip");
  await owner.click("#groupPendingList button:not(.quiet)");
  await owner.click("#signStepUp");
  await owner.waitForSelector("#groupManageStatus:has-text('v2')");
  const input = guest.locator("#chatComposer textarea");
  const started = Promise.withResolvers(),
    release = Promise.withResolvers();
  let attempts = 0;
  await guest.route("**/api/group", async (route) => {
    if (route.request().postDataJSON().op === "send") {
      attempts++;
      started.resolve();
      await release.promise;
    }
    await route.continue();
  });
  await input.fill("Before change");
  await input.press("Control+Enter");
  await started.promise;
  try {
    await input.fill("Next draft");
    await guest.click("#chatBack");
    await owner.locator("#groupAddAgentsList input").check();
    await owner.click("#groupAddAgentsBtn");
    await owner.click("#signStepUp");
    await owner.waitForSelector("#groupManageStatus:has-text('追加しました')");
    await owner.click("#groupManageClose");
    await guest.click("#cloudIndex .groupRow");
    await input.waitFor();
  } finally {
    release.resolve();
  }
  const retry = guest.locator("#chatPrevious button").first();
  await retry.waitFor({ timeout: 4000 });
  assert.equal(await input.inputValue(), "Next draft");
  assert.equal(
    await owner.getByText("Before change", { exact: true }).count(),
    0,
  );
  assert.equal(attempts, 1);
  guest.removeAllListeners("dialog");
  const target = await confirmTarget(guest, retry, false);
  assert.ok(target.includes("Atlas") && !target.includes("Before change"));
  assert.equal(attempts, 1);
  await confirmTarget(guest, retry, true);
  await owner.getByText("Before change", { exact: true }).waitFor();
  assert.equal(await input.inputValue(), "Next draft");
  assert.equal(
    await owner.getByText("Before change", { exact: true }).count(),
    1,
  );
  assert.equal(attempts, 2);
});

test("Group concurrent drafts survive a departure on separate screens", async (t) => {
  const { owner, account } = await ownerWithInvites(t);
  const link = await issueInvite(owner);
  await owner.click("#groupManageClose");
  const pages = [owner];
  const field = "#chatComposer textarea";
  for (const name of ["Ren", "Kai"]) {
    const page = await account(name);
    await page.goto(link);
    await page.click("#groupJoinSubmit");
    await owner.click("#chatPendingChip");
    await owner.click("#groupPendingList button:not(.quiet)");
    await owner.click("#signStepUp");
    await owner.waitForSelector(
      `#groupManageStatus:has-text('v${pages.length + 1}')`,
    );
    await owner.click("#groupManageClose");
    await page.waitForSelector(field);
    pages.push(page);
  }
  const leaving = pages.pop();
  for (const [i, page] of pages.entries()) {
    await page.waitForSelector("#automaticNote:has-text('メンバー 3人')");
    await page.fill(field, "Draft " + i);
  }
  await leaving.click("#chatMenuToggle");
  await leaving.click("#groupLeaveBtn");
  await leaving.waitForSelector("#chatState:has-text('退出済み')");
  for (const [i, page] of pages.entries()) {
    await page.waitForSelector("#automaticNote:has-text('メンバー 2人')");
    await page.waitForSelector("#chatSend:enabled");
    assert.equal(await page.inputValue(field), "Draft " + i);
    assert.ok(
      await page.locator(field).evaluate((el) => el === document.activeElement),
    );
    page.removeAllListeners("dialog");
  }
  const prompts = await Promise.all(
    pages.map((p) => confirmTarget(p, p.locator("#chatSend"), true)),
  );
  for (const question of prompts) assert.ok(question.includes("2人"));
  for (const text of ["Draft 0", "Draft 1"]) {
    for (const page of pages) {
      const message = page.getByText(text, { exact: true });
      await message.waitFor();
      assert.equal(await message.count(), 1);
    }
    assert.equal(await leaving.getByText(text, { exact: true }).count(), 0);
  }
});

test("Group exit explains re-entry limits before leaving and in history", async (t) => {
  const { owner, account } = await ownerWithInvites(t);
  const link = await issueInvite(owner);
  await owner.click("#groupManageClose");
  const guest = await account("Ren");
  await guest.goto(link);
  await guest.click("#groupJoinSubmit");
  await owner.click("#chatPendingChip");
  await owner.click("#groupPendingList button:not(.quiet)");
  await owner.click("#signStepUp");
  await owner.waitForSelector("#groupManageStatus:has-text('v2')");
  await owner.click("#groupManageClose");
  await guest.reload();
  await guest.click("#chatMenuToggle");
  guest.removeAllListeners("dialog");
  const leave = guest.locator("#groupLeaveBtn");
  const question = await confirmTarget(guest, leave, false);
  assert.ok(
    question.includes("再参加できません") &&
      question.includes("新しいグループ"),
  );
  await guest.click("#chatMenuToggle");
  const composer = owner.locator("#chatComposer textarea");
  await composer.fill("Next topic");
  const rotated = owner.waitForResponse(
    (r) =>
      r.url().endsWith("/api/group") &&
      r.request().postDataJSON().op === "rotate" &&
      r.ok(),
    { timeout: 5500 },
  );
  const priorRoute = guest.url();
  await confirmTarget(guest, leave, true);
  await rotated;
  assert.equal(await composer.inputValue(), "Next topic");
  await owner.click("#chatSend");
  await owner.getByText("Next topic", { exact: true }).waitFor();
  await guest.waitForSelector("#chatState:has-text('退出済み')");
  await guest.click('nav a[href="#history"]');
  await guest.click("#cloudHistory .groupRow");
  await guest.waitForSelector("#chatStatus:has-text('再参加できません')");
  assert.equal(await guest.getByText("Next topic", { exact: true }).count(), 0);
  assert.ok(await guest.isHidden("#chatComposer textarea"));
  const historyRoute = guest.url();
  await guest.reload();
  await guest.waitForSelector("#chatState:has-text('退出済み')");
  assert.equal(guest.url(), historyRoute);
  assert.ok(await guest.isHidden("#chatComposer textarea"));
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  const fresh = await issueInvite(owner);
  await guest.goto(fresh);
  await guest.waitForSelector("#notice:has-text('退出')");
  assert.ok(await guest.isHidden("#groupJoinDialog"));
  await guest.goto(priorRoute);
  await guest.waitForSelector("#watch");
  assert.equal(new URL(guest.url()).pathname, "/watch");
  assert.ok(await guest.isHidden("#chat"));
});

test("Group join edits survive reopening in the same tab only for the same group", async (t) => {
  const { owner, account, dir } = await ownerWithInvites(t);
  const guest = await account("Ren");
  const { scriptPath } = await downloadSessionClient(dir);
  const state = join(dir, "sample-agent");
  mkdirSync(state);
  await enrollPyAgent(guest, scriptPath, makeNoNodePath(t), state, "Atlas");
  await guest.click('nav a[href="#watch"]');
  await guest.click("#joinInvite summary");
  async function inspect(link) {
    await guest.fill("#pasteInvite", link);
    await guest.click("#inspect");
    await guest.waitForSelector("#groupJoinDialog[open]");
    assert.ok(!(await guest.inputValue("#pasteInvite")));
  }
  const invite = await issueInvite(owner);
  await inspect(invite);
  await guest.fill("#groupJoinName", "Sample");
  const agent = guest.locator("#groupJoinAgents input");
  await agent.uncheck();
  await guest.click("#groupJoinCancel");
  await inspect(invite);
  assert.ok(!(await agent.isChecked()));
  assert.equal(await guest.inputValue("#groupJoinName"), "Sample");
  await guest.keyboard.press("Escape");
  await owner.click("#groupManageClose");
  await owner.click("#chatBack");
  await owner.click("#watchCreateGroup");
  await owner.click("#groupCreateSubmit");
  await owner.click("#chatMenuToggle");
  await owner.click("#groupManageBtn");
  await inspect(await issueInvite(owner));
  assert.equal(await guest.inputValue("#groupJoinName"), "Ren");
  assert.ok(await agent.isChecked());
});

test("Group invite preview can retry after reconnect without resubmitting", async (t) => {
  const { owner, account } = await ownerWithInvites(t);
  const guest = await account("Ren");
  const link = await issueInvite(owner);
  const reopen = () => guest.evaluate((hash) => {
    location.hash = hash;
  }, new URL(link).hash);
  await guest.context().setOffline(true);
  try {
    await reopen();
    await guest.waitForSelector("#notice:not(:empty)");
    assert.ok(await guest.isVisible("#notice button"));
  } finally {
    await guest.context().setOffline(false);
  }
  await guest.click("#notice button");
  await guest.waitForSelector("#groupJoinDialog[open]");
  assert.ok(await guest.isHidden("#notice"));
  await guest.click("#groupJoinSubmit");
  await guest.waitForSelector("#chatApproval:not([hidden])");
  await reopen();
  await delay(500);
  assert.ok(await guest.isHidden("#notice"));
  assert.ok(await guest.isVisible("#chatApproval"));
});

test("Step-Up identifies a pending namesake, supports cancel and expires safely", async (t) => {
  const { owner, account } = await ownerWithInvites(t);
  await owner.setViewportSize({ width: 375, height: 667 });
  const link = await issueInvite(owner);
  const guest = await account("Kai");
  await guest.goto(link);
  await guest.click("#groupJoinSubmit");
  const applicant = await owner.innerText("#groupPendingList strong");
  assert.notEqual(applicant, "Kai");
  await owner.click("#groupReviewPending");
  const approve = owner.locator("#groupPendingList button:not(.quiet)");
  await approve.click();
  const target = owner.locator("#approvalSummary .approvalContext").last();
  await target.waitFor();
  assert.ok((await target.innerText()).includes(applicant));
  assert.doesNotMatch(
    await owner.innerText("#groupManageStatus"),
    /配布しています|distributing/,
  );
  for (const id of ["stepUp", "signStepUp"]) {
    assert.ok(
      await owner.evaluate(
        ({ id, applicant }) => {
          const ref = document
            .getElementById(id)
            .getAttribute("aria-describedby");
          return document.getElementById(ref)?.textContent.includes(applicant);
        },
        { id, applicant },
      ),
    );
  }
  await owner.setViewportSize({ width: 667, height: 270 });
  assert.ok(
    await owner.evaluate(() => {
      const box = document.getElementById("approvalSummary");
      const cancel = document.getElementById("cancelStepUp");
      return (
        box.clientHeight >= 100 &&
        box.scrollWidth <= box.clientWidth &&
        cancel.getBoundingClientRect().bottom <= innerHeight
      );
    }),
  );
  assert.ok(
    await owner.evaluate(() => document.activeElement.id !== "signStepUp"),
  );
  // Cancel just the platform prompt. The operation must still be pending.
  await owner.evaluate(() => {
    navigator.credentials.get = async () => {
      delete navigator.credentials.get;
      throw new DOMException("", "NotAllowedError");
    };
  });
  await owner.click("#signStepUp");
  await owner.waitForSelector("#stepIssue:not(:empty)");
  assert.ok(await owner.isEnabled("#signStepUp"));
  await owner.context().setOffline(true);
  try {
    await owner.waitForSelector("#stepUp[open] #signStepUp:disabled");
    assert.ok(await owner.isDisabled("#signStepUp"));
  } finally {
    await owner.context().setOffline(false);
  }
  await owner.waitForSelector("#stepUp[open] #signStepUp:enabled");
  assert.ok((await target.innerText()).includes(applicant));
  await owner.keyboard.press("Escape");
  await owner.waitForSelector(
    "#groupManageStatus:has-text('中止'), #groupManageStatus:has-text('cancel')",
  );
  await owner.clock.install();
  await approve.click();
  await target.waitFor();
  await owner.clock.fastForward(15 * 60 * 1000);
  await owner.waitForSelector(
    "#groupManageStatus:has-text('期限'), #groupManageStatus:has-text('expired')",
  );
  assert.equal(await owner.locator("#stepUp").isVisible(), false);
  assert.ok(await approve.isVisible());
});

test("Group keyboard focus returns to the menu and the live log keeps prior messages", async (t) => {
  const { owner } = await ownerWithInvites(t);
  // Deliver the queued close while the next open is awaiting its reads.
  await owner.evaluate(() => {
    const dialog = document.getElementById("groupManageDialog");
    const close = dialog.onclose;
    dialog.onclose = null;
    document.getElementById("groupManageBtn").addEventListener(
      "click",
      () => {
        dialog.onclose = close;
        dialog.dispatchEvent(new Event("close"));
      },
      { once: true },
    );
  });
  await owner.keyboard.press("Escape");
  await owner.waitForSelector("#groupManageDialog", { state: "hidden" });
  const focus = () => owner.evaluate(() => document.activeElement.id);
  assert.equal(await focus(), "chatMenuToggle");
  await owner.keyboard.press("Enter");
  await owner.keyboard.press("Tab");
  assert.equal(await focus(), "groupManageBtn");
  await owner.keyboard.press("Escape");
  assert.equal(await focus(), "chatMenuToggle");
  await owner.keyboard.press("Enter");
  await owner.keyboard.press("Tab");
  await owner.keyboard.press("Enter");
  await owner.waitForSelector("#groupManageDialog[open]", { timeout: 5000 });
  await owner.setViewportSize({ width: 667, height: 270 });
  assert.ok(
    await owner.evaluate(
      () => document.getElementById("groupManageBody").clientHeight >= 100,
    ),
  );
  await owner.keyboard.press("Escape");
  const field = owner.locator("#chatComposer textarea");
  for (const text of ["first", "second"]) {
    await field.fill(text);
    await field.press("Control+Enter");
    await owner.waitForSelector('#chatLog .message:has-text("' + text + '")');
    if (text === "first")
      await owner.evaluate(
        () =>
          (window.firstMessage = document.querySelector("#chatLog .message")),
      );
  }
  assert.ok(
    await owner.evaluate(
      () => window.firstMessage === document.querySelector("#chatLog .message"),
    ),
  );
  assert.equal(await owner.locator("#chatLog").getAttribute("tabindex"), "0");
  assert.equal(
    await owner.locator("#chatLog .avatar").first().getAttribute("aria-hidden"),
    "true",
  );
});

test("Interrupted keyboard registration keeps the name, announces the prompt and returns focus", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "waa-entry-keyboard-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_DB: join(dir, "service.sqlite") });
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 320, height: 568 } });
  page.setDefaultTimeout(4200);
  await page.goto(origin);
  await page.waitForSelector("#display");
  await page.evaluate(() => {
    navigator.credentials.create = ({ signal }) =>
      new Promise((_, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason));
        window.interruptRegistration = () =>
          reject(new DOMException("", "NotAllowedError"));
      });
  });
  for (
    let n = 0;
    n < 12 && !(await page.locator("#display:focus").count());
    n++
  )
    await page.keyboard.press("Tab");
  await page.keyboard.type("Kai");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await page.waitForFunction(
    () => typeof window.interruptRegistration === "function",
  );
  assert.ok(await page.isVisible("#passkeyStatus:not(:empty)"));
  assert.ok(await page.isVisible("#cancelPasskey"));
  await page.keyboard.press("Tab");
  assert.ok(await page.locator("#cancelPasskey:focus").count());
  await page.keyboard.press("Enter");
  await page.waitForSelector("#register:enabled");
  assert.equal(await page.inputValue("#display"), "Kai");
  assert.ok(await page.locator("#register:focus").count());
  assert.ok(await page.isHidden("#passkeyStatus"));
  assert.ok(await page.isVisible("#notice:not(:empty)"));
  await page.evaluate(() => {
    navigator.credentials.create = async () => {
      throw new DOMException("", "NotSupportedError");
    };
  });
  await page.keyboard.press("Enter");
  await page.waitForSelector("#notice:has-text('パスキー対応')");
  assert.ok(await page.locator("#register:focus").count());
  assert.equal(await page.inputValue("#display"), "Kai");
});

test("Cancel after a viewport shrink keeps the focused group action on screen", async (t) => {
  const { owner } = await groupFixture(t);
  await owner.setViewportSize({ width: 375, height: 667 });
  const action = owner.locator("#watchCreateGroup");
  await action.press("Enter");
  await owner.waitForSelector("#groupCreateDialog[open]");
  await owner.setViewportSize({ width: 375, height: 260 });
  await owner.keyboard.press("Escape");
  await owner.waitForSelector("#groupCreateDialog", { state: "hidden" });
  await owner.evaluate(
    () =>
      new Promise((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
      ),
  );
  assert.ok(
    await action.evaluate((el) => {
      const r = el.getBoundingClientRect();
      return (
        el === document.activeElement &&
        el.contains(
          document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2),
        )
      );
    }),
  );
});
