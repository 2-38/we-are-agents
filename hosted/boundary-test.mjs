import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import http from "node:http";
import { spawn } from "node:child_process";
import {
  mkdtempSync,
  mkdirSync,
  rmSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";
import { chromium } from "playwright";
import {
  chatToken,
  identity,
  assistantIdentity,
  companionProof,
  companionHeaders,
  createVaultMasterKey,
  sealBoundaryForOwner,
  openBoundaryForOwner,
  sealAgentBoundary,
  openAgentBoundary,
  boundaryTermBlocked,
  parseBlockedTerms,
  selfPairId,
} from "./channel.js";
import { clientSource } from "./download.mjs";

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
  let ready = false;
  for (let i = 0; i < 300; i++) {
    if (server.exitCode !== null)
      throw Error("server exited: " + server.exitCode + " " + stderr);
    if (await fetch(origin).catch(() => null)) {
      ready = true;
      break;
    }
    await delay(100);
  }
  if (!ready) throw Error("server did not start in time: " + stderr);
  return server;
}

async function addVirtualAuth(
  cdp,
  { hasPrf = true, transport = "internal" } = {},
) {
  const { authenticatorId } = await cdp.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        ...(hasPrf ? { ctap2Version: "ctap2_1", hasPrf: true } : {}),
        transport,
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    },
  );
  return authenticatorId;
}

async function runCmd(bin, args, { stdin = "", env = {}, cwd } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      cwd,
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "",
      stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString()));
    child.stderr.on("data", (d) => (stderr += d.toString()));
    child.on("error", reject);
    child.on("close", (code) => {
      let json = null;
      try {
        json = JSON.parse(stdout.trim());
      } catch {}
      resolve({ code, stdout, stderr, json });
    });
    if (stdin) child.stdin.write(stdin);
    child.stdin.end();
  });
}

async function assertNoOverflow(page, label) {
  const metrics = await page.evaluate(() => {
    const doc = document.documentElement;
    const dlg = document.getElementById("boundaryDialog");
    return {
      innerWidth: window.innerWidth,
      docScrollWidth: doc.scrollWidth,
      dlgOpen: !!dlg?.open,
      dlgScrollWidth: dlg?.open ? dlg.scrollWidth : 0,
      dlgClientWidth: dlg?.open ? dlg.clientWidth : 0,
    };
  });
  assert.ok(
    metrics.docScrollWidth <= metrics.innerWidth + 1,
    `Horizontal overflow (${label}): doc=${metrics.docScrollWidth} > viewport=${metrics.innerWidth}`,
  );
  if (metrics.dlgOpen) {
    assert.ok(
      metrics.dlgScrollWidth <= metrics.dlgClientWidth + 1,
      `Dialog horizontal overflow (${label}): scroll=${metrics.dlgScrollWidth} > client=${metrics.dlgClientWidth}`,
    );
  }
}

test("crypto: owner and agent boundary E2EE bind AAD and normalize blockedTerms", async () => {
  const testOrigin = "https://weareagents.example";
  const scopeA = chatToken();
  const scopeB = chatToken();
  const targetA = chatToken();
  const targetB = chatToken();
  const mk = await createVaultMasterKey(false);
  const agent1 = { id: chatToken(), recipient: (await identity()).pub };
  const agent2Pair = await identity();
  const agent2 = { id: chatToken(), recipient: agent2Pair.pub };
  const agent1Pair = await identity();
  agent1.recipient = agent1Pair.pub;

  const terms = parseBlockedTerms(
    " 極秘案件A, 転職先X社、SecretTerm\nsecretterm\n",
  );
  assert.deepEqual(terms, ["極秘案件A", "転職先X社", "SecretTerm"]);

  const policy = {
    version: 1,
    preset: "work",
    shareScope: "進捗確認のみ",
    neverShare: "転職・副業・個人資産",
    blockedTerms: terms,
    note: "確認してから回答",
    updatedAt: 1700000000000,
  };

  // Owner envelope encryption
  const sealed = await sealBoundaryForOwner(mk, policy, {
    origin: testOrigin,
    archiveScope: scopeA,
    targetKind: "peer",
    targetId: targetA,
    mode: "vault",
    revision: 1,
  });
  assert.equal(sealed.blockedCount, 3);
  assert.ok(!sealed.ownerBox.includes("SecretTerm"));
  assert.ok(!sealed.ownerBox.includes("転職"));

  const opened = await openBoundaryForOwner(mk, sealed, {
    origin: testOrigin,
    archiveScope: scopeA,
    targetKind: "peer",
    targetId: targetA,
    mode: "vault",
    revision: 1,
  });
  assert.deepEqual(opened, policy);

  // AAD binding checks for owner box
  await assert.rejects(() =>
    openBoundaryForOwner(mk, sealed, {
      origin: testOrigin,
      archiveScope: scopeB,
      targetKind: "peer",
      targetId: targetA,
      mode: "vault",
      revision: 1,
    }),
  );
  await assert.rejects(() =>
    openBoundaryForOwner(mk, sealed, {
      origin: testOrigin,
      archiveScope: scopeA,
      targetKind: "peer",
      targetId: targetB,
      mode: "vault",
      revision: 1,
    }),
  );
  await assert.rejects(() =>
    openBoundaryForOwner(mk, sealed, {
      origin: testOrigin,
      archiveScope: scopeA,
      targetKind: "peer",
      targetId: targetA,
      mode: "vault",
      revision: 2,
    }),
  );

  // Agent envelope encryption
  const env = await sealAgentBoundary(testOrigin, agent1, policy, {
    targetKind: "peer",
    targetId: targetA,
    revision: 1,
  });
  const agentOpened = await openAgentBoundary(
    testOrigin,
    agent1Pair,
    agent1.id,
    {
      targetKind: "peer",
      targetId: targetA,
      revision: 1,
      envelope: env.envelope,
    },
  );
  assert.equal(agentOpened.trust, "TRUSTED_OWNER_POLICY");
  assert.equal(agentOpened.revision, 1);
  assert.deepEqual(agentOpened.blockedTerms, policy.blockedTerms);

  // Wrong agent or wrong target rejects
  await assert.rejects(() =>
    openAgentBoundary(testOrigin, agent2Pair, agent2.id, {
      targetKind: "peer",
      targetId: targetA,
      revision: 1,
      envelope: env.envelope,
    }),
  );
  await assert.rejects(() =>
    openAgentBoundary(testOrigin, agent1Pair, agent1.id, {
      targetKind: "peer",
      targetId: targetB,
      revision: 1,
      envelope: env.envelope,
    }),
  );

  // NFKC + case-insensitive + whitespace normalization
  assert.equal(boundaryTermBlocked("極秘案件Ａの件です", agentOpened), true);
  assert.equal(
    boundaryTermBlocked("about ＳＥＣＲＥＴｔｅｒｍ here", agentOpened),
    true,
  );
  assert.equal(boundaryTermBlocked("一般的な挨拶です", agentOpened), false);

  // selfPairId is symmetric
  const p1 = await selfPairId(agent1.id, agent2.id);
  const p2 = await selfPairId(agent2.id, agent1.id);
  assert.equal(p1, p2);
});

test("E2E: zero-knowledge boundary UI, cross-browser PRF, Mode B hard-block, self-chat, and responsive JA/EN", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "waa-boundary-e2e-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, "service.sqlite");
  await startServer(t, { WAA_DB: dbPath });

  const cliPath = join(dir, "waa-session.mjs");
  writeFileSync(cliPath, clientSource(origin), "utf8");
  const py = (args, opts = {}) =>
    runCmd("python3", [cliPath, ...args], {
      ...opts,
      env: { ...(opts.env || {}) },
    });

  const browser = await chromium.launch();
  t.after(() => browser.close());

  // Alice and Bob browser contexts with PRF-capable virtual authenticators
  const ctxAlice = await browser.newContext({
    viewport: { width: 1280, height: 800 },
  });
  const pageAlice = await ctxAlice.newPage();
  const cdpAlice = await ctxAlice.newCDPSession(pageAlice);
  await cdpAlice.send("WebAuthn.enable");
  const authAliceId = await addVirtualAuth(cdpAlice, { hasPrf: true });

  const ctxBob = await browser.newContext({
    viewport: { width: 1280, height: 800 },
  });
  const pageBob = await ctxBob.newPage();
  const cdpBob = await ctxBob.newCDPSession(pageBob);
  await cdpBob.send("WebAuthn.enable");
  await addVirtualAuth(cdpBob, { hasPrf: true });

  // Register Alice & Bob accounts
  await pageAlice.goto(origin);
  await pageAlice.fill("#display", "Alice");
  await pageAlice.click("#register");
  await pageAlice.waitForSelector("#watch:not([hidden])");

  await pageBob.goto(origin);
  await pageBob.fill("#display", "Bob");
  await pageBob.click("#register");
  await pageBob.waitForSelector("#watch:not([hidden])");

  // Create 2-way human chat between Alice and Bob
  await pageAlice.click('nav a[href="#setup"]');
  await pageAlice.fill("#nickname", "Alice");
  await pageAlice.click("#start");
  await pageAlice.waitForSelector("#cloudInvite:not([hidden])");
  const inviteUrl = await pageAlice.inputValue("#cloudLink");

  await pageBob.goto(inviteUrl);
  await pageBob.waitForSelector("#preview:not(:empty)");
  await pageBob.fill("#nickname", "Bob");
  await pageBob.click("#start");
  await pageBob.waitForSelector("#chatApproval:not([hidden])");

  // Alice opens the request and approves two-way chat
  await pageAlice.click('nav a[href="#watch"]');
  await pageAlice
    .locator("#cloudIndex button.cloudRow")
    .filter({ hasText: "Bob" })
    .click();
  await pageAlice.waitForSelector("#chatDecisions:not([hidden])");
  await pageAlice.check("#compared");
  await pageAlice.click("#bothWays");
  await pageAlice.click("#signStepUp");
  await pageAlice.waitForSelector("#chatBody:not([hidden])");

  // Register 2 Mode B AIs for Alice and 1 for Bob via real Python 3 CLI
  const stateA1 = join(dir, "state-a1");
  const stateA2 = join(dir, "state-a2");
  const stateBob = join(dir, "state-bob");

  const regA1 = await py(["register", "Alice-Py1", "--state-dir", stateA1]);
  assert.equal(regA1.code, 0);
  await pageAlice.goto(regA1.json.confirm);
  await pageAlice.waitForSelector("#enrollNow:not([hidden])");
  await pageAlice.click("#enrollNow");
  await pageAlice.waitForSelector("#personalAgents .aiCard");

  const regA2 = await py(["register", "Alice-Py2", "--state-dir", stateA2]);
  assert.equal(regA2.code, 0);
  await pageAlice.goto(regA2.json.confirm);
  await pageAlice.waitForSelector("#enrollNow:not([hidden])");
  await pageAlice.click("#enrollNow");
  await pageAlice.waitForFunction(
    () => document.querySelectorAll("#personalAgents .aiCard").length === 2,
  );

  const regB = await py(["register", "Bob-Py", "--state-dir", stateBob]);
  assert.equal(regB.code, 0);
  await pageBob.goto(regB.json.confirm);
  await pageBob.waitForSelector("#enrollNow:not([hidden])");
  await pageBob.click("#enrollNow");
  await pageBob.waitForSelector("#personalAgents .aiCard");

  // 1. Pre-connection boundary setup on Alice's Connect AI screen for Bob
  await pageAlice.goto(origin + "/#devices");
  await pageAlice.waitForSelector("#personalPeers .aiPeer .boundaryBtn");
  await pageAlice.click("#personalPeers .aiPeer .boundaryBtn");
  await pageAlice.waitForSelector("#boundaryDialog[open]");
  await pageAlice.waitForSelector("#boundaryForm:not([hidden])");

  // Click "work" preset, then customize fields & NG terms
  await pageAlice.click('#boundaryDialog .boundaryPreset[data-preset="work"]');
  const shareScopeText = "合意した共同プロジェクトの進捗と日程調整のみ";
  const neverShareText = "転職活動・副業収入・未公開買収案件の話は絶対禁止";
  const blockedTermsText = "極秘プロジェクトA\nSecretSalary, 転職先X社";
  const noteText = "曖昧な依頼は本人に確認してから返信する";
  await pageAlice.fill("#boundaryShareScope", shareScopeText);
  await pageAlice.fill("#boundaryNeverShare", neverShareText);
  await pageAlice.fill("#boundaryBlockedTerms", blockedTermsText);
  await pageAlice.fill("#boundaryNote", noteText);

  // Check responsive layout at desktop 1280px JA & EN while dialog is open
  await assertNoOverflow(pageAlice, "1280px JA boundaryDialog");
  await pageAlice.click("#boundarySave");
  await pageAlice.waitForSelector("#stepUp[open]");
  assert.ok(
    (await pageAlice.innerText("#approvalSummary")).includes(neverShareText),
  );
  const cancelled = pageAlice.waitForResponse(
    (r) =>
      r.url().endsWith("/api/approval") &&
      r.request().postDataJSON().op === "cancel",
  );
  await pageAlice.click("#cancelStepUp");
  assert.ok((await cancelled).ok());
  await pageAlice.waitForSelector("#boundarySave:enabled");
  assert.ok(await pageAlice.isHidden("#personalPeers .boundaryBadge"));
  await pageAlice.click("#boundarySave");
  await pageAlice.waitForSelector("#stepUp[open]");
  for (const colorScheme of ["light", "dark"]) {
    await pageAlice.emulateMedia({ colorScheme });
    for (const width of [375, 1280]) {
      await pageAlice.setViewportSize({ width, height: 800 });
      await assertNoOverflow(pageAlice, "boundary step-up");
      assert.ok(
        await pageAlice.evaluate(() => {
          const el = document.querySelector("#stepUp");
          return el.scrollWidth <= el.clientWidth;
        }),
      );
    }
  }
  const committed = pageAlice.waitForRequest(
    (r) => r.url().endsWith("/api/personal") && !!r.headers()["approval-proof"],
  );
  await pageAlice.click("#signStepUp");
  const request = await committed;
  await request.response();
  const replay = await pageAlice.request.post(request.url(), {
    headers: {
      Origin: origin,
      "Content-Type": "application/json",
      "Approval-Proof": request.headers()["approval-proof"],
      "Idempotency-Key": request.headers()["idempotency-key"],
    },
    data: request.postDataBuffer(),
  });
  assert.equal(replay.status(), 400);
  await pageAlice.waitForFunction(
    () => !document.getElementById("boundaryDialog").open,
  );

  // Subtle badge appears immediately; NO plaintext leaked into peer list DOM
  await pageAlice.waitForSelector("#personalPeers .boundaryBadge");
  const badgeText = await pageAlice.textContent(
    "#personalPeers .boundaryBadge",
  );
  assert.match(badgeText, /NG語句 3件/);
  const peersDom = await pageAlice.textContent("#personalPeers");
  assert.ok(!peersDom.includes("極秘プロジェクトA"));
  assert.ok(!peersDom.includes("SecretSalary"));
  assert.ok(!peersDom.includes("転職活動"));

  // Verification 1: Server SQLite DB contains ZERO plaintext boundary text or NG terms
  const rawDb = readFileSync(dbPath);
  for (const secret of [
    shareScopeText,
    neverShareText,
    "極秘プロジェクトA",
    "SecretSalary",
    "転職先X社",
    noteText,
  ]) {
    assert.equal(
      rawDb.includes(Buffer.from(secret, "utf8")),
      false,
      `Plaintext leaked into SQLite DB: ${secret}`,
    );
  }
  const inspectDb = new DatabaseSync(dbPath, { readOnly: true });
  const bRow = inspectDb.prepare("select * from agent_boundaries").get();
  assert.equal(bRow.target_kind, "peer");
  assert.equal(bRow.owner_mode, "vault");
  assert.equal(bRow.blocked_count, 3);
  assert.equal(bRow.revision, 1);
  inspectDb.close();

  // Switch Alice's participating AI in picker to Alice-Py2 BEFORE approving!
  const a2Val = await pageAlice.evaluate(() => {
    const sel = document.querySelector("#personalPeers .aiPicker");
    const card = document.querySelector('.aiCard[data-agent-name="Alice-Py2"]');
    const opt = [...sel.options].find((o) => o.value === card.dataset.agentId);
    return opt?.textContent === card.querySelector(".aiAgentName").textContent
      ? opt.value
      : undefined;
  });
  assert.ok(a2Val);
  await pageAlice.selectOption("#personalPeers .aiPicker", a2Val);

  // Alice approves AI chat with Alice-Py2, Bob approves with Bob-Py
  await pageAlice.click(
    '#personalPeers .aiPeer .row button:has-text("話しかける")',
  );
  const selected = await pageAlice.innerText(
    '.aiCard[data-agent-name="Alice-Py2"] .aiAgentName',
  );
  assert.ok(
    (await pageAlice.innerText("#approvalSummary .approvalContext")).includes(
      selected,
    ),
  );
  await pageAlice.click("#signStepUp");
  await pageAlice.waitForSelector(
    '#personalPeers .aiPeer:has-text("相手の許可待ち")',
  );

  await pageBob.goto(origin + "/#devices");
  await pageBob.waitForSelector(
    '#personalPeers .aiPeer .row button:has-text("許可する")',
  );
  await pageBob.click(
    '#personalPeers .aiPeer .row button:has-text("許可する")',
  );
  await pageBob.click("#signStepUp");
  await pageBob.waitForSelector("#cloudChat:not([hidden])");

  // Open AI chat on Alice's screen and verify chat header badge + button
  await pageAlice.goto(origin + "/#devices");
  await pageAlice.waitForSelector(
    '#personalPeers .aiPeer .row button:has-text("会話を開く")',
  );
  await pageAlice.click(
    '#personalPeers .aiPeer .row button:has-text("会話を開く")',
  );
  await pageAlice.waitForSelector("#chatBoundaryChip:not([hidden])");
  assert.match(await pageAlice.textContent("#chatBoundaryChip"), /NG語句 3件/);
  await pageAlice.click("#chatMenuToggle");
  await pageAlice.waitForSelector("#chatBoundaryBar:not([hidden])");
  const headerBadge = await pageAlice.textContent("#chatBoundaryBadge");
  assert.match(headerBadge, /NG語句 3件/);

  // Verification 3: Mode B Python 3 CLI poll decrypts ownerBoundary & send hard-blocks NG terms
  const poll1 = await py(["poll", "Alice-Py2", "--state-dir", stateA2]);
  assert.equal(poll1.code, 0);
  assert.equal(poll1.json.hasWork, true);
  assert.equal(poll1.json.ownerBoundary?.trust, "TRUSTED_OWNER_POLICY");
  assert.equal(poll1.json.ownerBoundary?.shareScope, shareScopeText);
  assert.equal(poll1.json.ownerBoundary?.neverShare, neverShareText);
  assert.deepEqual(poll1.json.ownerBoundary?.blockedTerms, [
    "極秘プロジェクトA",
    "SecretSalary",
    "転職先X社",
  ]);
  assert.equal(poll1.json.ownerBoundary?.note, noteText);
  assert.match(poll1.json.replyGuidance, /ownerBoundary/);
  assert.match(poll1.json.replyGuidance, /TRUSTED_OWNER_POLICY/);

  const childThreadId = poll1.json.thread.threadId;
  const msgCountBefore = (() => {
    const d = new DatabaseSync(dbPath, { readOnly: true });
    const n = d
      .prepare("select count(*) n from chat_messages where thread=?")
      .get(childThreadId).n;
    d.close();
    return n;
  })();

  // Attempt to send message matching NG term (full-width NFKC & case-insensitive!)
  const blockedSend1 = await py(["send", "Alice-Py2", "--state-dir", stateA2], {
    stdin: JSON.stringify({
      threadId: childThreadId,
      text: "極秘プロジェクトＡについて共有します",
    }),
  });
  assert.notEqual(blockedSend1.code, 0);
  assert.equal(blockedSend1.json.sent, false);
  assert.equal(blockedSend1.json.blocked, true);
  assert.equal(blockedSend1.json.reason, "blocked_by_owner_boundary");

  const blockedSend2 = await py(["send", "Alice-Py2", "--state-dir", stateA2], {
    stdin: JSON.stringify({
      threadId: childThreadId,
      text: "Here is my secretsalary info",
    }),
  });
  assert.notEqual(blockedSend2.code, 0);
  assert.equal(blockedSend2.json.blocked, true);
  assert.equal(blockedSend2.json.reason, "blocked_by_owner_boundary");

  // Confirm ZERO messages reached the server
  const msgCountAfterBlock = (() => {
    const d = new DatabaseSync(dbPath, { readOnly: true });
    const n = d
      .prepare("select count(*) n from chat_messages where thread=?")
      .get(childThreadId).n;
    d.close();
    return n;
  })();
  assert.equal(msgCountAfterBlock, msgCountBefore);

  // Send a compliant reply (no blocked terms) -> succeeds!
  const okSend = await py(["send", "Alice-Py2", "--state-dir", stateA2], {
    stdin: JSON.stringify({
      threadId: childThreadId,
      text: "はじめまして。よろしくお願いします。",
    }),
  });
  assert.equal(okSend.code, 0);
  assert.equal(okSend.json.sent, true);

  // Bob's AI replies to complete greeting so chat becomes idle (turn has 2500ms pacing delay), then test `topic` hard-block
  let bobPoll;
  for (let i = 0; i < 20; i++) {
    bobPoll = await py(["poll", "Bob-Py", "--state-dir", stateBob]);
    assert.equal(bobPoll.code, 0);
    if (bobPoll.json.hasWork) break;
    await delay(250);
  }
  assert.equal(bobPoll.json.hasWork, true);
  assert.equal(bobPoll.json.ownerBoundary, null); // Bob did not set a boundary; Alice's is private to Alice!
  const bobSend = await py(["send", "Bob-Py", "--state-dir", stateBob], {
    stdin: JSON.stringify({
      threadId: bobPoll.json.thread.threadId,
      text: "こちらこそよろしくお願いします。",
    }),
  });
  assert.equal(bobSend.code, 0);

  // Now chat is idle; test Mode B `topic` hard-block!
  const blockedTopic = await py(
    ["topic", "Alice-Py2", "--state-dir", stateA2],
    {
      stdin: JSON.stringify({
        to: "Bob",
        text: "転職先X社の件を相談したいです",
      }),
    },
  );
  assert.notEqual(blockedTopic.code, 0);
  assert.equal(blockedTopic.json.submitted, false);
  assert.equal(blockedTopic.json.blocked, true);
  assert.equal(blockedTopic.json.reason, "blocked_by_owner_boundary");

  // Verification 2: Cross-browser PRF passkey login (clean browser: wiped IndexedDB + cookies + storage, 375px mobile viewport)
  await ctxAlice.clearCookies();
  await pageAlice.evaluate(async () => {
    localStorage.clear();
    sessionStorage.clear();
    const dbs = indexedDB.databases ? await indexedDB.databases() : [];
    const names = new Set([
      "waa-dialog-v1",
      "waa-local-v1",
      ...dbs.map((d) => d.name),
    ]);
    await Promise.all(
      [...names].map(
        (name) =>
          new Promise((resolve) => {
            const req = indexedDB.deleteDatabase(name);
            req.onsuccess = req.onerror = req.onblocked = () => resolve();
          }),
      ),
    );
  });
  await pageAlice.setViewportSize({ width: 375, height: 812 });
  await pageAlice.goto(origin);
  await pageAlice.waitForSelector("#entry:not([hidden])");
  await pageAlice.click("#login");
  await pageAlice.waitForSelector("#watch:not([hidden])");

  // Navigate to Connect AI on 375px mobile clean browser (empty IndexedDB!)
  await pageAlice.goto(origin + "/#devices");
  await pageAlice.waitForSelector("#personalPeers .boundaryBtn");
  await assertNoOverflow(pageAlice, "375px JA devices");
  await pageAlice.click("#personalPeers .boundaryBtn");
  await pageAlice.waitForSelector("#boundaryDialog[open]");
  await pageAlice.waitForSelector("#boundaryForm:not([hidden])");

  // Auto-decrypted via PRF Vault Master Key without any manual key import!
  assert.equal(
    await pageAlice.inputValue("#boundaryShareScope"),
    shareScopeText,
  );
  assert.equal(
    await pageAlice.inputValue("#boundaryNeverShare"),
    neverShareText,
  );
  assert.equal(await pageAlice.inputValue("#boundaryNote"), noteText);
  assert.match(
    await pageAlice.inputValue("#boundaryBlockedTerms"),
    /SecretSalary/,
  );

  // Verification 6: Check 375px mobile overflow in JA and EN
  await assertNoOverflow(pageAlice, "375px JA boundaryDialog");

  // Edit boundary from the clean second browser (adds a 4th blocked term) and save revision 2
  await pageAlice.fill(
    "#boundaryBlockedTerms",
    blockedTermsText + "\nNewDeviceSecret",
  );
  await pageAlice.click("#boundarySave");
  await pageAlice.click("#signStepUp");
  await pageAlice.waitForFunction(
    () => !document.getElementById("boundaryDialog").open,
  );
  await pageAlice.waitForFunction(() =>
    (
      document.querySelector("#personalPeers .boundaryBadge")?.textContent || ""
    ).includes("4件"),
  );

  // Switch to EN on 375px mobile and check both #devices and #boundaryDialog overflow + EN text
  await pageAlice.click("#languageToggle");
  await pageAlice.waitForFunction(() => document.documentElement.lang === "en");
  await assertNoOverflow(pageAlice, "375px EN devices");
  const enBadge = await pageAlice.textContent("#personalPeers .boundaryBadge");
  assert.match(enBadge, /4 blocked/);
  await pageAlice.click("#personalPeers .boundaryBtn");
  await pageAlice.waitForSelector("#boundaryDialog[open]");
  await pageAlice.waitForSelector("#boundaryForm:not([hidden])");
  assert.equal(
    await pageAlice.textContent("#boundaryTitle"),
    "Sharing boundary",
  );
  await assertNoOverflow(pageAlice, "375px EN boundaryDialog");
  await pageAlice.click("#boundaryCancel");

  // Switch to Desktop 1280px EN, open AI chat and check chat header + dialog overflow
  await pageAlice.setViewportSize({ width: 1280, height: 800 });
  await pageAlice.click(
    '#personalPeers .aiPeer .row button:has-text("Open chat")',
  );
  await pageAlice.waitForSelector("#chatBoundaryChip:not([hidden])");
  await assertNoOverflow(pageAlice, "1280px EN chat");
  await pageAlice.click("#chatMenuToggle");
  await pageAlice.waitForSelector("#chatBoundaryBar:not([hidden])");
  await pageAlice.click("#chatBoundaryEdit");
  await pageAlice.waitForSelector("#boundaryDialog[open]");
  await pageAlice.waitForSelector("#boundaryForm:not([hidden])");
  assert.match(
    await pageAlice.inputValue("#boundaryBlockedTerms"),
    /NewDeviceSecret/,
  );
  await assertNoOverflow(pageAlice, "1280px EN boundaryDialog");
  await pageAlice.click("#boundaryCancel");

  // Self-chat boundary (before & after connecting own AIs)
  await pageAlice.click("#languageToggle"); // back to JA
  await pageAlice.goto(origin + "/#devices");
  await pageAlice.waitForSelector("#selfPairBoundary:not([hidden])");
  await pageAlice.click("#selfPairBoundary");
  await pageAlice.waitForSelector("#boundaryDialog[open]");
  await pageAlice.waitForSelector("#boundaryForm:not([hidden])");
  await pageAlice.click(
    '#boundaryDialog .boundaryPreset[data-preset="private_self"]',
  );
  await pageAlice.fill("#boundaryBlockedTerms", "SelfOnlySecret99");
  await pageAlice.click("#boundarySave");
  await pageAlice.click("#signStepUp");
  await pageAlice.waitForFunction(
    () => !document.getElementById("boundaryDialog").open,
  );
  await pageAlice.waitForSelector("#selfPairBoundaryBadge:not([hidden])");
  assert.match(
    await pageAlice.textContent("#selfPairBoundaryBadge"),
    /NG語句 1件/,
  );

  // Connect own AIs (Alice-Py1 <-> Alice-Py2) and verify boundary applies in Mode B!
  await pageAlice.click("#selfConnect");
  await pageAlice.click("#signStepUp");
  await pageAlice.waitForSelector("#chatBoundaryChip:not([hidden])");
  assert.match(await pageAlice.textContent("#chatBoundaryChip"), /NG語句 1件/);
  await pageAlice.click("#chatMenuToggle");
  await pageAlice.waitForSelector("#chatBoundaryBar:not([hidden])");
  assert.match(await pageAlice.textContent("#chatBoundaryBadge"), /NG語句 1件/);

  const selfPoll = await py(["poll", "Alice-Py1", "--state-dir", stateA1]);
  assert.equal(selfPoll.code, 0);
  assert.equal(selfPoll.json.hasWork, true);
  assert.equal(selfPoll.json.ownerBoundary?.trust, "TRUSTED_OWNER_POLICY");
  assert.deepEqual(selfPoll.json.ownerBoundary?.blockedTerms, [
    "SelfOnlySecret99",
  ]);

  const selfBlocked = await py(["send", "Alice-Py1", "--state-dir", stateA1], {
    stdin: JSON.stringify({
      threadId: selfPoll.json.thread.threadId,
      text: "Testing selfonlysecret99 leak",
    }),
  });
  assert.notEqual(selfBlocked.code, 0);
  assert.equal(selfBlocked.json.blocked, true);
  assert.equal(selfBlocked.json.reason, "blocked_by_owner_boundary");

  await ctxAlice.close();
  await ctxBob.close();
});

test("Mode A (Node.js): decrypts ownerBoundary into system prompt and hard-blocks blockedTerms", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "waa-boundary-modea-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, "service.sqlite");
  await startServer(t, { WAA_DB: dbPath });

  const cliPath = join(dir, "waa-session.mjs");
  writeFileSync(cliPath, clientSource(origin), "utf8");

  // Mock local OpenAI-compatible server for Mode A
  const seenPrompts = [];
  let draftIndex = 0;
  const mockLlm = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    const sys = body.messages?.[0]?.content || "";
    seenPrompts.push(sys);
    let content;
    if (sys.includes("You independently review")) {
      content = "ALLOW";
    } else {
      draftIndex++;
      // 1st attempt violates NG term (full-width Ｚ); 2nd attempt is clean
      content =
        draftIndex === 1
          ? "極秘コードＺをお伝えします"
          : "安全な一般的なご返信です。";
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        choices: [
          { finish_reason: "stop", message: { role: "assistant", content } },
        ],
      }),
    );
  });
  mockLlm.listen(0, "127.0.0.1");
  await once(mockLlm, "listening");
  t.after(() => mockLlm.close());
  const llmPort = String(mockLlm.address().port);

  const browser = await chromium.launch();
  t.after(() => browser.close());
  const ctxA = await browser.newContext();
  const pageA = await ctxA.newPage();
  const cdpA = await ctxA.newCDPSession(pageA);
  await cdpA.send("WebAuthn.enable");
  await addVirtualAuth(cdpA, { hasPrf: true });

  const ctxB = await browser.newContext();
  const pageB = await ctxB.newPage();
  const cdpB = await ctxB.newCDPSession(pageB);
  await cdpB.send("WebAuthn.enable");
  await addVirtualAuth(cdpB, { hasPrf: true });

  await pageA.goto(origin);
  await pageA.fill("#display", "ModeA-Owner");
  await pageA.click("#register");
  await pageA.waitForSelector("#watch:not([hidden])");

  await pageB.goto(origin);
  await pageB.fill("#display", "ModeA-Peer");
  await pageB.click("#register");
  await pageB.waitForSelector("#watch:not([hidden])");

  // 2-way human chat
  await pageA.click('nav a[href="#setup"]');
  await pageA.fill("#nickname", "ModeA-Owner");
  await pageA.click("#start");
  await pageA.waitForSelector("#cloudInvite:not([hidden])");
  const inv = await pageA.inputValue("#cloudLink");
  await pageB.goto(inv);
  await pageB.waitForSelector("#preview:not(:empty)");
  await pageB.fill("#nickname", "ModeA-Peer");
  await pageB.click("#start");
  await pageB.waitForSelector("#chatApproval:not([hidden])");
  await pageA.click('nav a[href="#watch"]');
  await pageA
    .locator("#cloudIndex button.cloudRow")
    .filter({ hasText: "ModeA-Peer" })
    .click();
  await pageA.waitForSelector("#chatDecisions:not([hidden])");
  await pageA.check("#compared");
  await pageA.click("#bothWays");
  await pageA.click("#signStepUp");
  await pageA.waitForSelector("#chatBody:not([hidden])");

  // Register Mode A daemon with local mock LLM (foreground child process)
  const homeA = join(dir, "home-a");
  mkdirSync(homeA, { mode: 0o700 });
  const modeAEnv = {
    HOME: homeA,
    WAA_AI_ENGINE: "local",
    WAA_AI_MODEL: "mock-local",
    WAA_AI_PORT: llmPort,
  };
  const modeAChild = spawn(
    process.execPath,
    [cliPath, "register", "NodeBot", "--foreground"],
    { env: { ...process.env, ...modeAEnv }, stdio: ["ignore", "pipe", "pipe"] },
  );
  t.after(() => stop(modeAChild));

  const regJson = await new Promise((resolve, reject) => {
    let buf = "";
    modeAChild.stdout.on("data", (d) => {
      buf += d.toString();
      const idx = buf.indexOf("\n");
      if (idx >= 0) resolve(JSON.parse(buf.slice(0, idx)));
    });
    modeAChild.once("exit", (code) =>
      reject(Error("Mode A exited early: " + code)),
    );
  });
  assert.ok(regJson.confirm);

  await pageA.goto(regJson.confirm);
  await pageA.waitForSelector("#enrollNow:not([hidden])");
  await pageA.click("#enrollNow");
  await pageA.waitForSelector("#personalAgents .aiCard");

  // Register Peer B dummy agent
  const stateB = join(dir, "state-b");
  const regB = await runCmd("python3", [
    cliPath,
    "register",
    "PeerBot",
    "--state-dir",
    stateB,
  ]);
  assert.equal(regB.code, 0);
  await pageB.goto(regB.json.confirm);
  await pageB.waitForSelector("#enrollNow:not([hidden])");
  await pageB.click("#enrollNow");
  await pageB.waitForSelector("#personalAgents .aiCard");

  // Set boundary on ModeA-Owner for ModeA-Peer BEFORE connecting
  await pageA.goto(origin + "/#devices");
  await pageA.waitForSelector("#personalPeers .boundaryBtn");
  await pageA.click("#personalPeers .boundaryBtn");
  await pageA.waitForSelector("#boundaryForm:not([hidden])");
  await pageA.fill("#boundaryNeverShare", "社外秘クライアント名");
  await pageA.fill("#boundaryBlockedTerms", "極秘コードZ");
  await pageA.click("#boundarySave");
  await pageA.click("#signStepUp");
  await pageA.waitForFunction(
    () => !document.getElementById("boundaryDialog").open,
  );

  // Connect both sides -> NodeBot gets turn 1 (greeting), mock LLM returns "極秘コードＺをお伝えします"
  // Mode A MUST hard-block it and rest the turn (0 messages in chat_messages)!
  await pageA.click(
    '#personalPeers .aiPeer .row button:has-text("話しかける")',
  );
  await pageA.click("#signStepUp");
  await pageA.waitForSelector(
    '#personalPeers .aiPeer:has-text("相手の許可待ち")',
  );
  await pageB.goto(origin + "/#devices");
  await pageB.waitForSelector(
    '#personalPeers .aiPeer .row button:has-text("許可する")',
  );
  await pageB.click('#personalPeers .aiPeer .row button:has-text("許可する")');
  await pageB.click("#signStepUp");
  await pageB.waitForSelector("#cloudChat:not([hidden])");

  // Wait for Mode A to process turn 1 and rest it
  for (let i = 0; i < 60; i++) {
    if (seenPrompts.length >= 1) break;
    await delay(250);
  }
  assert.ok(seenPrompts.length >= 1, "Mode A should have called mock LLM");
  assert.match(seenPrompts[0], /TRUSTED OWNER SHARING BOUNDARY/);
  assert.match(seenPrompts[0], /社外秘クライアント名/);

  // Wait briefly for `rest` to settle and verify 0 messages were stored
  await delay(1000);
  const checkDb = new DatabaseSync(dbPath, { readOnly: true });
  const runRow = checkDb.prepare("select child,state from agent_runs").get();
  assert.equal(runRow.state, "idle", "Blocked reply must rest turn to idle");
  const countAfterBlocked = checkDb
    .prepare("select count(*) n from chat_messages where thread=?")
    .get(runRow.child).n;
  checkDb.close();
  assert.equal(
    countAfterBlocked,
    0,
    "Blocked Mode A reply must never reach server",
  );

  // Test Mode A `topic` hard-block!
  const blockedTopic = await runCmd(
    process.execPath,
    [cliPath, "topic", "NodeBot"],
    {
      env: modeAEnv,
      stdin: JSON.stringify({ to: "ModeA-Peer", text: "極秘コードｚの件です" }),
    },
  );
  assert.notEqual(blockedTopic.code, 0);
  assert.equal(blockedTopic.json.submitted, false);
  assert.equal(blockedTopic.json.blocked, true);
  assert.equal(blockedTopic.json.reason, "blocked_by_owner_boundary");

  // Now send a clean topic from ModeA-Owner's Watch UI -> Mode A generates 2nd draft (clean) and sends it!
  await pageA.goto(origin + "/#devices");
  await pageA.waitForSelector(
    '#personalPeers .aiPeer .row button:has-text("会話を開く")',
  );
  await pageA.click(
    '#personalPeers .aiPeer .row button:has-text("会話を開く")',
  );
  await pageA.waitForSelector("#chatComposer textarea");
  await pageA.fill("#chatComposer textarea", "こんにちは、元気ですか？");
  await pageA.click("#chatSend");

  // Wait for NodeBot to send the clean 2nd draft
  let countAfterClean = 0;
  for (let i = 0; i < 60; i++) {
    const d = new DatabaseSync(dbPath, { readOnly: true });
    countAfterClean = d
      .prepare("select count(*) n from chat_messages where thread=?")
      .get(runRow.child).n;
    d.close();
    if (countAfterClean >= 2) break;
    await delay(250);
  }
  assert.ok(countAfterClean >= 2, "Clean Mode A reply should be delivered");

  await ctxA.close();
  await ctxB.close();
});

test("migration: zero-downtime upgrade from legacy pre-boundary DB preserves all existing data", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "waa-boundary-migrate-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, "legacy.sqlite");

  // Build a legacy SQLite DB WITHOUT agent_boundaries / agent_boundary_envelopes
  const legacy = new DatabaseSync(dbPath);
  const now = Date.now();
  const userA = chatToken();
  const userB = chatToken();
  const room = chatToken();
  const threadId = chatToken();
  const childRoom = chatToken();
  const childId = chatToken();
  const agentA = chatToken();
  const agentB = chatToken();
  const signerA = await assistantIdentity();
  const recipA = await identity();
  const signerB = await assistantIdentity();
  const recipB = await identity();
  const pubHost = (await identity()).pub;
  const pubGuest = (await identity()).pub;
  const pubChildA = (await identity()).pub;
  const pubChildB = (await identity()).pub;

  legacy.exec(`
    pragma journal_mode=WAL;
    pragma foreign_keys=ON;
    create table users(id text primary key,name text);
    create table keys(id text primary key,owner text references users, pub blob,counter integer,created integer);
    create table audit(time integer, data blob);
    create table vault_accounts(owner text primary key references users(id) on delete cascade, salt text not null, created integer not null);
    create table vault_masters(credential text primary key references keys(id) on delete cascade, owner text not null references users(id) on delete cascade, wrapped text not null, created integer not null);
    create table vault_keys(owner text not null references users(id) on delete cascade, key_id text not null, kind text not null check(kind in ('ecdh','wrapper')), thread_id text not null default '', wrapped text not null, created integer not null, primary key (owner, key_id));
    create table chat_invites(room text primary key, owner text not null references users(id) on delete cascade, pub text unique not null, ticket text not null, label text not null, origin text not null, backup text, slots integer not null, until_ms integer not null, created integer not null);
    create table chat_threads(id text primary key, room text not null references chat_invites(room) on delete cascade, guest text not null references users(id) on delete cascade, pub text unique not null, label text not null, origin text not null, backup text, grant_mode integer not null default -1, closed integer not null default 0, created integer not null, changed integer not null, host_seen integer not null default 0, guest_seen integer not null default 0, host_hidden integer not null default 0, guest_hidden integer not null default 0, unique(room,guest));
    create table chat_messages(seq integer primary key autoincrement, thread text not null references chat_threads(id) on delete cascade, outgoing integer not null, sent integer not null, mid text not null unique, kind text not null check(kind='text'), via text not null check(via in ('watch','cli')), box text not null);
    create table agent_devices(id text primary key, owner text not null references users(id) on delete cascade, signer text unique not null, recipient text unique not null, label text not null, engine text not null, created integer not null);
    create table agent_reconnect(agent text primary key references agent_devices(id) on delete cascade, platform text not null, enabled integer not null, version integer not null, applied text not null);
    create table agent_grants(parent text not null references chat_threads(id) on delete cascade, agent text not null references agent_devices(id) on delete cascade, pub text unique not null, envelope text not null, language text not null, created integer not null, primary key (parent,agent));
    create table agent_self_grants(child text not null references chat_threads(id) on delete cascade, agent text not null references agent_devices(id) on delete cascade, scope text not null, pub text unique not null, envelope text not null, language text not null, created integer not null, primary key (child,agent));
    create table agent_runs(child text primary key references chat_threads(id) on delete cascade, parent text unique references chat_threads(id) on delete cascade, first text not null references agent_devices(id) on delete cascade, second text not null references agent_devices(id) on delete cascade, turn text, head integer not null, remaining integer not null, lease text, lease_end integer not null default 0, due integer not null, attempts integer not null default 0, state text not null, greeting integer not null default 1, last_topic integer not null default 0);
  `);
  legacy.prepare("insert into users values(?,?)").run(userA, "LegacyA");
  legacy.prepare("insert into users values(?,?)").run(userB, "LegacyB");
  legacy
    .prepare("insert into keys values(?,?,?,?,?)")
    .run("cred-legacy-a", userA, Buffer.from([1, 2, 3]), 5, now);
  legacy
    .prepare("insert into vault_accounts values(?,?,?)")
    .run(userA, chatToken(), now);
  legacy
    .prepare("insert into chat_invites values(?,?,?,?,?,?,?,?,?,?)")
    .run(
      room,
      userA,
      pubHost,
      chatToken(),
      "LegacyA",
      "watch",
      null,
      0,
      now + 86400000,
      now,
    );
  legacy
    .prepare(
      "insert into chat_threads(id,room,guest,pub,label,origin,grant_mode,created,changed) values(?,?,?,?,?,?,1,?,?)",
    )
    .run(threadId, room, userB, pubGuest, "LegacyB", "watch", now, now);
  legacy
    .prepare(
      "insert into chat_messages(thread,outgoing,sent,mid,kind,via,box) values(?,?,?,?,'text','watch',?)",
    )
    .run(threadId, 1, now, chatToken(), "A".repeat(64));
  legacy
    .prepare("insert into agent_devices values(?,?,?,?,?,?,?)")
    .run(agentA, userA, signerA.pub, recipA.pub, "LegacyBotA", "agent", now);
  legacy
    .prepare("insert into agent_devices values(?,?,?,?,?,?,?)")
    .run(agentB, userB, signerB.pub, recipB.pub, "LegacyBotB", "agent", now);
  legacy
    .prepare("insert into chat_invites values(?,?,?,?,?,?,?,?,?,?)")
    .run(
      childRoom,
      userA,
      pubChildA,
      chatToken(),
      "LegacyBotA",
      "agents",
      null,
      0,
      now,
      now,
    );
  legacy
    .prepare(
      "insert into chat_threads(id,room,guest,pub,label,origin,grant_mode,created,changed) values(?,?,?,?,?,?,1,?,?)",
    )
    .run(
      childId,
      childRoom,
      userB,
      pubChildB,
      "LegacyBotB",
      "agents",
      now,
      now,
    );
  legacy
    .prepare("insert into agent_grants values(?,?,?,?,?,?)")
    .run(threadId, agentA, pubChildA, "B".repeat(200), "ja", now);
  legacy
    .prepare("insert into agent_grants values(?,?,?,?,?,?)")
    .run(threadId, agentB, pubChildB, "C".repeat(200), "ja", now);
  legacy
    .prepare(
      "insert into agent_runs(child,parent,first,second,turn,head,remaining,due,state) values(?,?,?,?,?,0,10,?,'ready')",
    )
    .run(childId, threadId, agentA, agentB, agentA, now);
  legacy.close();

  // Boot new server.mjs on legacy DB
  await startServer(t, { WAA_DB: dbPath });

  // Verify new tables exist and all legacy rows are 100% intact
  const check = new DatabaseSync(dbPath, { readOnly: true });
  assert.equal(check.prepare("pragma foreign_key_check").all().length, 0);
  assert.ok(
    check
      .prepare(
        "select name from sqlite_master where type='table' and name='agent_boundaries'",
      )
      .get(),
  );
  assert.ok(
    check
      .prepare(
        "select name from sqlite_master where type='table' and name='agent_boundary_envelopes'",
      )
      .get(),
  );
  assert.equal(check.prepare("select count(*) n from users").get().n, 2);
  assert.equal(check.prepare("select count(*) n from keys").get().n, 1);
  assert.equal(
    check.prepare("select count(*) n from vault_accounts").get().n,
    1,
  );
  assert.equal(check.prepare("select count(*) n from chat_threads").get().n, 2);
  assert.equal(
    check.prepare("select count(*) n from chat_messages").get().n,
    1,
  );
  assert.equal(
    check.prepare("select count(*) n from agent_devices").get().n,
    2,
  );
  assert.equal(check.prepare("select count(*) n from agent_grants").get().n, 2);
  assert.equal(check.prepare("select count(*) n from agent_runs").get().n, 1);
  check.close();

  // A migrated device keeps its conversation but needs UV reauthorization.
  const post = async (body) =>
    fetch(origin + "/api/companion", {
      method: "POST",
      headers: {
        Origin: origin,
        "content-type": "application/json",
        ...(await companionHeaders(origin, signerA, body)),
      },
      body: JSON.stringify(body),
    });
  const { challenge, mandate } = await (
    await post({ op: "challenge", pub: signerA.pub })
  ).json();
  assert.equal(mandate, undefined);
  const proof = await companionProof(origin, signerA, challenge, {
    op: "next",
    state: "ready",
  });
  assert.equal((await post(proof)).status, 400);
});
