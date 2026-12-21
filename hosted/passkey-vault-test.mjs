import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";
import { chromium } from "playwright";
import {
  prfInput,
  deriveVaultKek,
  createVaultMasterKey,
  wrapMasterKey,
  unwrapMasterKey,
  wrapVaultKey,
  unwrapVaultKey,
  chatToken,
  encode,
  identity,
  assistantIdentity,
  companionProof,
  companionHeaders,
  openAgent,
  grantAgent,
  cliIdentity,
  deviceWrapper,
  ticketHash,
} from "./channel.js";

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
  for (let i = 0; i < 150; i++) {
    if (server.exitCode !== null)
      throw Error("server exited: " + server.exitCode + " " + stderr);
    if (await fetch(origin).catch(() => null)) {
      ready = true;
      break;
    }
    await delay(80);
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

async function assertPasskeySettingsFit(page, locale) {
  await page.waitForSelector("#keys button");
  await page.evaluate(() => document.fonts.ready.then(() => true));
  const settings = page.locator("#keys").locator("..");
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme });
    for (const width of [375, 1280]) {
      await page.setViewportSize({ width, height: 812 });
      assert.ok(
        await settings.evaluate(
          (card) =>
            document.documentElement.scrollWidth <= innerWidth &&
            [
              card,
              ...card.querySelectorAll("#keys, #keys > div, #keys button"),
            ].every((element) => element.scrollWidth <= element.clientWidth),
        ),
        `overflow in ${locale} ${colorScheme} passkey settings at ${width}px`,
      );
    }
  }
}

async function wipeIndexedDb(page) {
  await page.evaluate(async () => {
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
}

async function postCompanion(body, signer, mandate) {
  const res = await fetch(origin + "/api/companion", {
    method: "POST",
    headers: {
      Origin: origin,
      "content-type": "application/json",
      ...(await companionHeaders(origin, signer, body, mandate)),
    },
    body: JSON.stringify(body),
  });
  assert.equal(res.status, 200, "companion request failed");
  return res.json();
}

async function companionCall(signer, body) {
  const { challenge, mandate } = await postCompanion(
    {
      op: "challenge",
      pub: signer.pub,
    },
    signer,
  );
  const proof = await companionProof(origin, signer, challenge, body);
  return postCompanion(proof, signer, mandate);
}

async function registerAgentForLoggedInPage(page, name) {
  const signer = await assistantIdentity();
  const recipient = await identity();
  const reg = await companionCall(signer, {
    op: "register",
    name,
    recipient: recipient.pub,
    engine: "agent",
  });
  assert.ok(reg.ref);
  await page.goto(origin + "/#enroll." + reg.ref);
  await page.waitForSelector("#enrollNow:not([hidden])");
  await page.click("#enrollNow");
  await page.waitForSelector("#personalAgents .aiCard", { timeout: 10000 });
  return { signer, recipient, name };
}

async function runOneAgentTurn(agent, replyText) {
  let next = {};
  for (let i = 0; i < 25; i++) {
    next = await companionCall(agent.signer, { op: "next", state: "ready" });
    if (next.job) break;
    await delay(250);
  }
  if (!next.job) return null;
  const link = await openAgent(origin, agent.recipient, next.job);
  const received = [];
  for (const m of next.job.entries) received.push(await link.open(m));
  const packet = await link.seal(replyText);
  const settled = await companionCall(agent.signer, {
    op: "reply",
    id: next.job.thread.id,
    lease: next.job.lease,
    head: next.job.head,
    message: packet,
  });
  return { job: next.job, received, settled };
}

test("crypto: passkey PRF vault primitives bind AAD and reject tampering", async () => {
  const testOrigin = "https://weareagents.example";
  const scopeA = chatToken();
  const scopeB = chatToken();
  const credA = "cred-alpha";
  const credB = "cred-beta";
  const salt = chatToken();
  const threadA = chatToken();
  const threadB = chatToken();

  const input1 = await prfInput(testOrigin);
  const input2 = await prfInput(testOrigin);
  const inputOther = await prfInput("https://other.example");
  assert.equal(input1.length, 32);
  assert.deepEqual(input1, input2);
  assert.notDeepEqual(input1, inputOther);

  const prfA = crypto.getRandomValues(new Uint8Array(32));
  const prfB = crypto.getRandomValues(new Uint8Array(32));
  const kekA = await deriveVaultKek(prfA, testOrigin, scopeA, credA, salt, [
    "wrapKey",
    "unwrapKey",
  ]);
  const kekB = await deriveVaultKek(prfB, testOrigin, scopeA, credB, salt, [
    "wrapKey",
    "unwrapKey",
  ]);
  assert.equal(kekA.extractable, false);

  // Multi-credential wrapping: one Master Key wrapped separately for two passkeys.
  const mk = await createVaultMasterKey(true);
  const wrappedMkA = await wrapMasterKey(
    mk,
    kekA,
    testOrigin,
    scopeA,
    credA,
    salt,
  );
  const wrappedMkB = await wrapMasterKey(
    mk,
    kekB,
    testOrigin,
    scopeA,
    credB,
    salt,
  );
  assert.notEqual(wrappedMkA, wrappedMkB);

  const mkFromA = await unwrapMasterKey(
    wrappedMkA,
    kekA,
    testOrigin,
    scopeA,
    credA,
    salt,
    false,
  );
  const mkFromB = await unwrapMasterKey(
    wrappedMkB,
    kekB,
    testOrigin,
    scopeA,
    credB,
    salt,
    false,
  );
  assert.equal(mkFromA.extractable, false);
  assert.equal(mkFromB.extractable, false);

  // Tampered Master Key ciphertext or mismatched AAD must fail.
  const badMk =
    wrappedMkA.slice(0, -2) + (wrappedMkA.endsWith("AA") ? "BB" : "AA");
  await assert.rejects(() =>
    unwrapMasterKey(badMk, kekA, testOrigin, scopeA, credA, salt),
  );
  await assert.rejects(() =>
    unwrapMasterKey(wrappedMkA, kekB, testOrigin, scopeA, credB, salt),
  );
  await assert.rejects(() =>
    unwrapMasterKey(wrappedMkA, kekA, testOrigin, scopeB, credA, salt),
  );
  await assert.rejects(() =>
    unwrapMasterKey(
      wrappedMkA,
      kekA,
      "https://evil.example",
      scopeA,
      credA,
      salt,
    ),
  );

  // Wrap ECDH chat key with MK from passkey A, unwrap with MK from passkey B.
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const pub = encode(await crypto.subtle.exportKey("raw", pair.publicKey));
  const wrappedChat = await wrapVaultKey(mkFromA, pair.privateKey, {
    origin: testOrigin,
    archiveScope: scopeA,
    kind: "ecdh",
    keyId: pub,
    threadId: threadA,
  });
  const unwrappedChat = await unwrapVaultKey(mkFromB, wrappedChat, {
    origin: testOrigin,
    archiveScope: scopeA,
    kind: "ecdh",
    keyId: pub,
    threadId: threadA,
  });
  assert.equal(unwrappedChat.extractable, false);

  // Verify unwrapped private key derives identical ECDH secret.
  const peer = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  const s1 = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: peer.publicKey },
      pair.privateKey,
      256,
    ),
  );
  const s2 = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: peer.publicKey },
      unwrappedChat,
      256,
    ),
  );
  assert.deepEqual(s1, s2);

  // Tampered wrapped chat key or mismatched AAD (threadId, keyId, owner, origin, kind) must fail.
  const badChat =
    wrappedChat.slice(0, -2) + (wrappedChat.endsWith("AA") ? "BB" : "AA");
  await assert.rejects(() =>
    unwrapVaultKey(mkFromB, badChat, {
      origin: testOrigin,
      archiveScope: scopeA,
      kind: "ecdh",
      keyId: pub,
      threadId: threadA,
    }),
  );
  await assert.rejects(() =>
    unwrapVaultKey(mkFromB, wrappedChat, {
      origin: testOrigin,
      archiveScope: scopeA,
      kind: "ecdh",
      keyId: pub,
      threadId: threadB,
    }),
  );
  await assert.rejects(() =>
    unwrapVaultKey(mkFromB, wrappedChat, {
      origin: testOrigin,
      archiveScope: scopeB,
      kind: "ecdh",
      keyId: pub,
      threadId: threadA,
    }),
  );
  await assert.rejects(() =>
    unwrapVaultKey(mkFromB, wrappedChat, {
      origin: "https://evil.example",
      archiveScope: scopeA,
      kind: "ecdh",
      keyId: pub,
      threadId: threadA,
    }),
  );
});

test(
  "E2E: passkey PRF vault syncs selfChat & friend chat across clean browser, 1-tap unlock, backup passkey, zero-knowledge DB & JA/EN layout",
  { timeout: 120000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-prf-e2e-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const dbPath = dir + "/service.sqlite";
    await startServer(t, { WAA_DB: dbPath });

    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());

    // Owner with PRF-capable virtual passkey
    const ownerCtx = await browser.newContext({
      viewport: { width: 375, height: 812 },
      locale: "ja-JP",
    });
    const page = await ownerCtx.newPage();
    page.setDefaultTimeout(10000);
    const cdp = await ownerCtx.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const firstAuthId = await addVirtualAuth(cdp, { hasPrf: true });

    await page.goto(origin);
    await page.fill("#display", "貫テスト");
    await page.click("#register");
    await page.waitForSelector("#navigation");

    // Verify Account panel shows passkey vault active & zero overflow at 375px
    await page.click('nav a[href="#account"]');
    await page.waitForSelector("#vaultBox:not([hidden])");
    assert.match(
      await page.textContent("#vaultStatus"),
      /会話の鍵はパスキーで保護されています/,
    );
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      "375px JA account overflow",
    );

    // Register 2 own AIs (Alpha & Beta)
    const alpha = await registerAgentForLoggedInPage(page, "Ninomiya Master");
    const beta = await registerAgentForLoggedInPage(page, "ピクルAI");

    // Start selfChat between own AIs
    await page.click('nav a[href="#devices"]');
    await page.waitForSelector("#selfConnect");
    await page.click("#selfConnect");
    await page.click("#signStepUp");
    await page.waitForSelector("#cloudChat:not([hidden])");
    await page.waitForSelector("#chatComposer textarea");

    // Both AIs perform initial greeting -> chat transitions to idle
    const g1 = await runOneAgentTurn(alpha, "初回挨拶です、よろしく！");
    assert.ok(g1?.job?.greeting);
    const g2 = await runOneAgentTurn(beta, "こちらこそよろしくお願いします！");
    assert.ok(g2?.received.includes("初回挨拶です、よろしく！"));
    await page.getByText("こちらこそよろしくお願いします！").waitFor();
    await page
      .locator("#automaticNote")
      .filter({ hasText: "待機中" })
      .waitFor();

    // Also create a friend cloud chat and exchange messages
    const friendCtx = await browser.newContext({
      viewport: { width: 375, height: 812 },
      locale: "ja-JP",
    });
    const friendPage = await friendCtx.newPage();
    friendPage.setDefaultTimeout(10000);
    const friendCdp = await friendCtx.newCDPSession(friendPage);
    await friendCdp.send("WebAuthn.enable");
    await addVirtualAuth(friendCdp, { hasPrf: true });
    await friendPage.goto(origin);
    await friendPage.fill("#display", "宮前テスト");
    await friendPage.click("#register");
    await friendPage.waitForSelector("#navigation");

    await page.click('nav a[href="#setup"]');
    await page.fill("#nickname", "貫ホスト");
    await page.click("#start");
    await page.waitForSelector("#cloudInvite:not([hidden])");
    const inviteLink = await page.inputValue("#cloudLink");

    await friendPage.goto(inviteLink);
    await friendPage.waitForSelector("#preview:not(:empty)");
    await friendPage.fill("#nickname", "宮前ゲスト");
    await friendPage.click("#start");
    await friendPage.waitForSelector("#chatApproval:not([hidden])");

    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "宮前ゲスト" })
      .click();
    await page.waitForSelector("#chatDecisions:not([hidden])");
    await page.check("#compared");
    await page.click("#bothWays");
    await page.click("#signStepUp");
    await page.waitForSelector("#chatComposer textarea");
    await page.fill("#chatComposer textarea", "フレンド会話の秘密テスト");
    await page.click("#chatSend");
    await page.getByText("フレンド会話の秘密テスト").waitFor();
    await friendPage.getByText("フレンド会話の秘密テスト").waitFor();

    // Verify zero-knowledge on SQLite DB: no plaintext messages, no plaintext PKCS#8 private key
    const inspectDb = new DatabaseSync(dbPath, { readOnly: true });
    const rawDbBytes = readFileSync(dbPath);
    assert.ok(!rawDbBytes.includes(Buffer.from("初回挨拶です、よろしく！")));
    assert.ok(!rawDbBytes.includes(Buffer.from("フレンド会話の秘密テスト")));
    // P-256 PKCS#8 DER header starts with 30 81 87 02 01 00 30 13 06 07 2a 86 48 ce 3d 02 01
    assert.ok(
      !rawDbBytes.includes(
        Buffer.from("308187020100301306072a8648ce3d0201", "hex"),
      ),
      "plaintext PKCS#8 private key found in SQLite DB!",
    );
    const vaultMasters = inspectDb.prepare("select * from vault_masters").all();
    const vaultKeys = inspectDb.prepare("select * from vault_keys").all();
    assert.ok(
      vaultMasters.length >= 2,
      "expected master keys for owner & friend",
    );
    assert.ok(
      vaultKeys.length >= 3,
      "expected wrapped chat keys for selfChat + friend chat",
    );
    inspectDb.close();

    // Verify server refuses any /api/finish carrying clientExtensionResults.prf.results
    const rejectedPrf = await page.evaluate(async () => {
      const me = await (
        await fetch("/api/me", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        })
      ).json();
      const b = await (
        await fetch("/api/begin", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ mode: "unlock", login: me.login }),
        })
      ).json();
      const raw = await SimpleWebAuthnBrowser.startAuthentication({
        optionsJSON: b.options,
      });
      const r = await fetch("/api/finish", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          id: b.id,
          login: me.login,
          response: {
            ...raw,
            clientExtensionResults: { prf: { results: { first: "LEAK" } } },
          },
        }),
      });
      return r.status;
    });
    assert.equal(
      rejectedPrf,
      400,
      "server must reject raw PRF results in /api/finish",
    );

    // --- VERIFICATION 1: Clean browser (wipe cookies + IndexedDB) + passkey login -> auto-decrypts BOTH selfChat & friend chat ---
    await ownerCtx.clearCookies();
    await wipeIndexedDb(page);
    await page.goto(origin);
    await page.waitForSelector("#entry:not([hidden])");
    await page.click("#login");
    await page.waitForSelector("#navigation");

    // Open selfChat without any manual key import!
    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "Ninomiya Master ↔ ピクルAI" })
      .click();
    await page.waitForSelector("#chatBody:not([hidden])");
    await page.getByText("初回挨拶です、よろしく！").waitFor();
    await page.getByText("こちらこそよろしくお願いします！").waitFor();
    await page.waitForSelector("#chatComposer textarea");

    // Send a new topic from the recovered browser and verify AI replies!
    await page.fill("#chatComposer textarea", "新ブラウザから新しい話題です");
    await page.click("#chatSend");
    await page.getByText("新ブラウザから新しい話題です").waitFor();
    const reply1 = await runOneAgentTurn(alpha, "新しい話題を受け取りました！");
    assert.ok(reply1?.received.includes("新ブラウザから新しい話題です"));
    await page.getByText("新しい話題を受け取りました！").waitFor();

    // Also open friend chat and verify decrypted history!
    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "宮前ゲスト" })
      .click();
    await page.waitForSelector("#chatBody:not([hidden])");
    await page.getByText("フレンド会話の秘密テスト").waitFor();

    // --- VERIFICATION 2: Same session cookie + empty IndexedDB -> 1-tap "パスキーで会話の鍵をひらく" ---
    await wipeIndexedDb(page);
    await page.goto(origin);
    await page.waitForSelector("#navigation");
    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "Ninomiya Master ↔ ピクルAI" })
      .click();
    await page.waitForSelector("#chatKeyPanel:not([hidden])");
    assert.ok(
      await page.isHidden("#automaticNote"),
      "automaticNote must be hidden when key is locked",
    );
    assert.ok(await page.isHidden("#chatBody"));
    assert.match(
      await page.textContent("#chatKeyAction"),
      /パスキーで会話の鍵をひらく/,
    );
    // Check 375px JA no horizontal overflow on chatKeyPanel
    assert.ok(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      "375px JA chatKeyPanel overflow",
    );
    // Click 1-tap unlock button!
    await page.click("#chatKeyAction");
    await page.waitForSelector("#chatBody:not([hidden])");
    await page.getByText("新しい話題を受け取りました！").waitFor();
    await page.waitForSelector("#chatComposer textarea");

    // --- VERIFICATION 3: Multi-passkey (2nd backup passkey) wraps Master Key and decrypts all chats ---
    await page.click('nav a[href="#account"]');
    await page.waitForSelector("#add");
    await page.click("#add");
    await page.waitForSelector("#backup button");
    await cdp.send("WebAuthn.removeVirtualAuthenticator", {
      authenticatorId: firstAuthId,
    });
    await addVirtualAuth(cdp, { hasPrf: true });
    await page.getByText("予備のパスキーを作成").click();
    await page.getByText(/予備を追加し、会話の鍵も同期しました/).waitFor();
    assert.equal(
      await page
        .locator("#keys div")
        .filter({ hasText: "会話鍵同期済み" })
        .count(),
      2,
    );

    // Wipe cookies + IndexedDB and log in with ONLY the 2nd passkey!
    await ownerCtx.clearCookies();
    await wipeIndexedDb(page);
    await page.goto(origin);
    await page.waitForSelector("#entry:not([hidden])");
    await page.click("#login");
    await page.waitForSelector("#navigation");
    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "Ninomiya Master ↔ ピクルAI" })
      .click();
    await page.waitForSelector("#chatBody:not([hidden])");
    await page.getByText("新しい話題を受け取りました！").waitFor();

    // --- VERIFICATION 7: Layout check at 375px & 1280px in BOTH JA and EN ---
    for (const width of [375, 1280]) {
      await page.setViewportSize({ width, height: 812 });
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
        `overflow in JA chat at ${width}px`,
      );
    }
    // Switch to English locale check on chatKeyPanel & account vaultBox
    const enCtx = await browser.newContext({
      viewport: { width: 375, height: 812 },
      locale: "en-US",
    });
    const enPage = await enCtx.newPage();
    enPage.setDefaultTimeout(10000);
    // Copy session cookie to enCtx (empty IndexedDB -> shows English Unlock panel!)
    const cookies = await ownerCtx.cookies();
    await enCtx.addCookies(cookies);
    await enPage.goto(origin);
    await enPage.waitForSelector("#navigation");
    await enPage.getByRole("button", { name: "English", exact: true }).click();
    await enPage.click('nav a[href="#watch"]');
    await enPage
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "Ninomiya Master ↔ ピクルAI" })
      .click();
    await enPage.waitForSelector("#chatKeyPanel:not([hidden])");
    assert.match(
      await enPage.textContent("#chatKeyAction"),
      /Unlock chat key with passkey/,
    );
    for (const width of [375, 1280]) {
      await enPage.setViewportSize({ width, height: 812 });
      assert.ok(
        await enPage.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
        `overflow in EN chatKeyPanel at ${width}px`,
      );
    }
    await enPage.click('nav a[href="#account"]');
    await enPage.waitForSelector("#vaultBox:not([hidden])");
    assert.match(
      await enPage.textContent("#vaultStatus"),
      /Passkey chat keys are locked/,
    );
    await page.click('nav a[href="#account"]');
    await assertPasskeySettingsFit(page, "JA");
    await assertPasskeySettingsFit(enPage, "EN");
    const revoke = page.locator("#keys button");
    assert.equal(await revoke.count(), 1);
    assert.equal(
      await page
        .locator("#keys div")
        .filter({ hasText: "今回使用" })
        .locator("button")
        .count(),
      0,
    );
    page.once("dialog", (dialog) => dialog.dismiss());
    await revoke.click();
    assert.equal(await page.locator("#keys div").count(), 2);

    const challenge = () =>
      postCompanion({ op: "challenge", pub: alpha.signer.pub }, alpha.signer);
    const { mandate } = await challenge();
    assert.ok(mandate);

    // Revoke the first test passkey using the new passkey from the fresh login.
    await page.bringToFront();
    page.once("dialog", (dialog) => dialog.accept());
    await revoke.click();
    await page.waitForSelector("#entry:not([hidden])");
    await enPage.reload();
    await enPage.waitForSelector("#entry:not([hidden])");
    await enCtx.close();
    const revoked = await challenge();
    assert.ok(!revoked.mandate);
    const request = await companionProof(
      origin,
      alpha.signer,
      revoked.challenge,
      {
        op: "status",
      },
    );
    assert.deepEqual(await postCompanion(request, alpha.signer, mandate), {
      removed: true,
    });

    // A fresh login with the remaining passkey still opens durable history.
    await ownerCtx.clearCookies();
    await wipeIndexedDb(page);
    await page.goto(origin);
    await page.click("#login");
    await page.waitForSelector("#navigation");
    await page.click('nav a[href="#account"]');
    await page.waitForSelector("#keys div");
    assert.equal(await page.locator("#keys div").count(), 1);
    assert.equal(await page.locator("#keys button").count(), 0);
    await page
      .locator("#accountAgents")
      .getByText(/登録済みの会話用 AI はありません/)
      .waitFor();
    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "宮前ゲスト" })
      .click();
    await page.waitForSelector("#chatBody:not([hidden])");
    await page.getByText("フレンド会話の秘密テスト").waitFor();
    await friendCtx.close();
    await ownerCtx.close();
  },
);

test(
  "E2E: PRF-unsupported passkey falls back safely and legacy selfChat reconnects with 1-tap passkey rekey",
  { timeout: 120000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-prf-fallback-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const dbPath = dir + "/service.sqlite";
    await startServer(t, { WAA_DB: dbPath });

    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());

    // --- VERIFICATION 4: PRF-unsupported passkey fallback ---
    const ctx = await browser.newContext({
      viewport: { width: 375, height: 812 },
      locale: "ja-JP",
    });
    const page = await ctx.newPage();
    page.setDefaultTimeout(10000);
    const cdp = await ctx.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const nonPrfAuth = await addVirtualAuth(cdp, {
      hasPrf: false,
      transport: "usb",
    });

    await page.goto(origin);
    await page.fill("#display", "旧パスキー");
    await page.click("#register");
    await page.waitForSelector("#navigation");
    await page.click('nav a[href="#account"]');
    await page.waitForSelector("#vaultBox:not([hidden])");
    assert.match(
      await page.textContent("#vaultStatus"),
      /PRF.*非対応.*このブラウザ内に鍵を保存/,
    );

    // Create 2 AIs & a selfChat WITHOUT passkey vault (simulating pre-update selfChat)
    const a1 = await registerAgentForLoggedInPage(page, "AI-One");
    const a2 = await registerAgentForLoggedInPage(page, "AI-Two");
    await page.click('nav a[href="#devices"]');
    await page.waitForSelector("#selfConnect");
    await page.click("#selfConnect");
    await page.click("#signStepUp");
    await page.waitForSelector("#chatComposer textarea");
    await runOneAgentTurn(a1, "旧会話の挨拶1");
    await runOneAgentTurn(a2, "旧会話の挨拶2");
    await page.getByText("旧会話の挨拶2").waitFor();

    // Add a PRF-capable backup passkey (like upgrading to iCloud Keychain on iPhone Safari)
    await page.click('nav a[href="#account"]');
    await page.click("#add");
    await page.waitForSelector("#backup button");
    await cdp.send("WebAuthn.removeVirtualAuthenticator", {
      authenticatorId: nonPrfAuth,
    });
    await addVirtualAuth(cdp, { hasPrf: true });
    await page.getByText("予備のパスキーを作成").click();
    await page
      .locator("#keyStatus")
      .getByText("パスキーを追加しました。", { exact: false })
      .waitFor();

    // Now simulate opening Watch on a fresh browser (empty IndexedDB) with the PRF passkey!
    await wipeIndexedDb(page);
    await page.goto(origin);
    await page.waitForSelector("#navigation");
    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "AI-One ↔ AI-Two" })
      .click();

    // Verify legacy selfChat without key hides contradictory automaticNote & offers 1-tap rekey!
    await page.waitForSelector("#chatKeyPanel:not([hidden])");
    assert.ok(
      await page.isHidden("#automaticNote"),
      "automaticNote must not show without key",
    );
    assert.match(
      await page.textContent("#chatKeyAction"),
      /パスキーで新しい鍵を作ってつなぎ直す/,
    );

    // Click 1-tap reconnect -> FaceID -> initializes Passkey Vault + creates fresh passkey-backed selfChat!
    await page.click("#chatKeyAction");
    await page.waitForSelector("#chatComposer textarea", { timeout: 10000 });
    const g1 = await runOneAgentTurn(a1, "つなぎ直し後の挨拶！");
    assert.ok(g1?.job?.greeting);
    await page.getByText("つなぎ直し後の挨拶！").waitFor();

    // Wipe IndexedDB + cookies again and log in with PRF passkey -> new selfChat opens automatically!
    await ctx.clearCookies();
    await wipeIndexedDb(page);
    await page.goto(origin);
    await page.click("#login");
    await page.waitForSelector("#navigation");
    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "AI-One ↔ AI-Two" })
      .first()
      .click();
    await page.waitForSelector("#chatBody:not([hidden])");
    await page.getByText("つなぎ直し後の挨拶！").waitFor();
    await ctx.close();
  },
);

test("a non-PRF sign-in can revoke the only synced passkey after confirming the impact", async (t) => {
  await startServer(t);
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const first = await addVirtualAuth(cdp);
  await page.goto(origin);
  await page.fill("#display", "Passkey test");
  await page.click("#register");
  await page.click('nav a[href="#account"]');
  await page
    .locator("#keys")
    .getByText(/会話鍵同期済み/)
    .waitFor();
  await page.click("#add");
  await page.waitForSelector("#backup button");
  await cdp.send("WebAuthn.removeVirtualAuthenticator", {
    authenticatorId: first,
  });
  await addVirtualAuth(cdp, { hasPrf: false });
  await page.locator("#backup button").first().click();
  await page.waitForFunction(
    () => document.querySelectorAll("#keys div").length === 2,
  );
  await page.click("#logout");
  await page.click("#login");
  await page.click('nav a[href="#account"]');
  await page
    .locator("#keys")
    .getByText(/別の PRF 対応キー/)
    .waitFor();
  await assertPasskeySettingsFit(page, "JA");
  await page.click("#languageToggle");
  await page
    .getByRole("button", { name: "Review chat recovery impact and revoke" })
    .waitFor();
  await assertPasskeySettingsFit(page, "EN");
  await page.click("#languageToggle");
  const emergency = page
    .locator("#keys")
    .getByRole("button", { name: "会話復元の影響を確認して失効" });
  let displayedImpact = false;
  page.once("dialog", (dialog) => {
    displayedImpact = dialog
      .message()
      .includes("別のブラウザーで復元できなくなります");
    return dialog.dismiss();
  });
  await emergency.click();
  assert.ok(displayedImpact);
  const post = (op, data = {}) =>
    page.request.post(origin + "/api/" + op, {
      headers: { Origin: origin },
      data,
    });
  const { login, keys } = await (await post("me")).json();
  const current = keys.find((key) => key.current);
  const synced = keys.find((key) => key.vaultSynced);
  assert.ok(current && synced && current !== synced);
  assert.equal(
    (
      await post("begin", {
        login,
        mode: "remove",
        ref: synced.id,
        survivor: current.id,
      })
    ).status(),
    400,
  );
  page.once("dialog", (dialog) => dialog.accept());
  await emergency.click();
  await page.waitForSelector("#entry:not([hidden])");
  await page.click("#login");
  await page.click('nav a[href="#account"]');
  await page
    .locator("#keys")
    .getByText(/今回使用/)
    .waitFor();
  await page
    .locator("#vaultStatus")
    .getByText(/PRF.*非対応/)
    .waitFor();
  const after = await (await post("me")).json();
  assert.ok(after.keys.length === 1 && after.keys[0].id === current.id);
  assert.ok(!after.vault.hasMaster);
});

test(
  "Migration: zero-downtime upgrade of pre-vault SQLite DB preserves all existing accounts, AIs, selfChat & ciphertext",
  { timeout: 60000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-vault-migrate-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const dbPath = dir + "/legacy.sqlite";

    // Build an authentic pre-vault SQLite database WITHOUT vault_accounts/vault_masters/vault_keys
    const legacy = new DatabaseSync(dbPath);
    const ownerId = chatToken();
    const peerId = chatToken();
    const room1 = chatToken();
    const thread1 = chatToken();
    const roomSelf = chatToken();
    const threadSelf = chatToken();
    const now = Date.now();
    const kHost = (await identity()).pub;
    const kGuest = (await identity()).pub;
    const s1 = (await identity()).pub;
    const r1 = (await identity()).pub;
    const s2 = (await identity()).pub;
    const r2 = (await identity()).pub;
    const selfPub1 = (await identity()).pub;
    const selfPub2 = (await identity()).pub;
    const agent1 = chatToken();
    const agent2 = chatToken();
    const selfScope = chatToken();
    const mid1 = chatToken();
    const mid2 = chatToken();

    legacy.exec(`
      pragma journal_mode=WAL; pragma foreign_keys=ON;
      create table users(id text primary key,name text);
      create table keys(id text primary key,owner text references users, pub blob,counter integer,created integer);
      create table audit(time integer, data blob);
      create table bots(id text primary key,owner text references users,name text,pub text unique);
      create table chat_invites(
        room text primary key, owner text not null references users(id) on delete cascade,
        pub text unique not null, ticket text not null, label text not null, origin text not null,
        backup text, slots integer not null, until_ms integer not null, created integer not null
      );
      create table chat_threads(
        id text primary key, room text not null references chat_invites(room) on delete cascade,
        guest text not null references users(id) on delete cascade, pub text unique not null,
        label text not null, origin text not null, backup text,
        grant_mode integer not null default -1, closed integer not null default 0,
        created integer not null, changed integer not null,
        host_seen integer not null default 0, guest_seen integer not null default 0,
        host_hidden integer not null default 0, guest_hidden integer not null default 0,
        unique(room,guest)
      );
      create table chat_messages(
        seq integer primary key autoincrement,
        thread text not null references chat_threads(id) on delete cascade,
        outgoing integer not null, sent integer not null, mid text not null unique,
        kind text not null check(kind='text'), via text not null check(via in ('watch','cli')), box text not null
      );
      create table agent_devices(
        id text primary key, owner text not null references users(id) on delete cascade,
        signer text unique not null, recipient text unique not null, label text not null,
        engine text not null, created integer not null
      );
      create table agent_self_grants(
        child text not null references chat_threads(id) on delete cascade,
        agent text not null references agent_devices(id) on delete cascade,
        scope text not null, pub text unique not null, envelope text not null,
        language text not null, created integer not null, primary key (child,agent)
      );
      create table agent_runs(
        child text primary key references chat_threads(id) on delete cascade,
        parent text unique references chat_threads(id) on delete cascade,
        first text not null references agent_devices(id) on delete cascade,
        second text not null references agent_devices(id) on delete cascade,
        turn text, head integer not null, remaining integer not null,
        lease text, lease_end integer not null default 0, due integer not null,
        attempts integer not null default 0, state text not null,
        greeting integer not null default 1, last_topic integer not null default 0
      );
    `);
    legacy
      .prepare("insert into users values(?,?)")
      .run(ownerId, "既存ユーザー");
    legacy.prepare("insert into users values(?,?)").run(peerId, "既存フレンド");
    legacy
      .prepare("insert into keys values(?,?,?,?,?)")
      .run("legacy-cred-1", ownerId, Buffer.from([1, 2, 3]), 1, now);
    legacy
      .prepare("insert into chat_invites values(?,?,?,?,?,?,null,0,?,?)")
      .run(room1, ownerId, kHost, chatToken(), "既存ホスト", "watch", now, now);
    legacy
      .prepare(
        "insert into chat_threads values(?,?,?,?,?,?,null,1,0,?,?,0,0,0,0)",
      )
      .run(thread1, room1, peerId, kGuest, "既存ゲスト", "watch", now, now);
    legacy
      .prepare(
        "insert into chat_messages(thread,outgoing,sent,mid,kind,via,box) values(?,?,?,?,?,?,?)",
      )
      .run(
        thread1,
        1,
        now,
        mid1,
        "text",
        "watch",
        "CIPHERTEXT_FRIEND_PAYLOAD_000000000000000000",
      );

    legacy
      .prepare("insert into agent_devices values(?,?,?,?,?,?,?)")
      .run(agent1, ownerId, s1, r1, "Ninomiya Master", "agent", now);
    legacy
      .prepare("insert into agent_devices values(?,?,?,?,?,?,?)")
      .run(agent2, ownerId, s2, r2, "ピクルAI", "agent", now);
    legacy
      .prepare("insert into chat_invites values(?,?,?,?,?,?,null,0,?,?)")
      .run(
        roomSelf,
        ownerId,
        selfPub1,
        chatToken(),
        "Ninomiya Master",
        "agents",
        now,
        now,
      );
    legacy
      .prepare(
        "insert into chat_threads values(?,?,?,?,?,?,null,1,0,?,?,0,0,0,0)",
      )
      .run(
        threadSelf,
        roomSelf,
        ownerId,
        selfPub2,
        "ピクルAI",
        "agents",
        now,
        now,
      );
    legacy
      .prepare("insert into agent_self_grants values(?,?,?,?,?,?,?)")
      .run(threadSelf, agent1, selfScope, selfPub1, "E".repeat(200), "ja", now);
    legacy
      .prepare("insert into agent_self_grants values(?,?,?,?,?,?,?)")
      .run(threadSelf, agent2, selfScope, selfPub2, "F".repeat(200), "ja", now);
    legacy
      .prepare(
        "insert into agent_runs(child,parent,first,second,turn,head,remaining,due,state) values(?,null,?,?,null,1,8,?,'idle')",
      )
      .run(threadSelf, agent1, agent2, now);
    legacy
      .prepare(
        "insert into chat_messages(thread,outgoing,sent,mid,kind,via,box) values(?,?,?,?,?,?,?)",
      )
      .run(
        threadSelf,
        1,
        now,
        mid2,
        "text",
        "cli",
        "CIPHERTEXT_SELFCHAT_PAYLOAD_0000000000000000",
      );
    legacy.close();

    // Boot new server.mjs directly on legacy DB (zero-downtime migration)
    const server = await startServer(t, { WAA_DB: dbPath });
    await stop(server);

    // Inspect migrated DB: new tables exist, zero data loss, foreign keys clean
    const migrated = new DatabaseSync(dbPath);
    const tables = new Set(
      migrated
        .prepare("select name from sqlite_master where type='table'")
        .all()
        .map((r) => r.name),
    );
    assert.ok(tables.has("vault_accounts"));
    assert.ok(tables.has("vault_masters"));
    assert.ok(tables.has("vault_keys"));
    assert.equal(migrated.prepare("pragma foreign_key_check").all().length, 0);
    assert.equal(migrated.prepare("select count(*) n from users").get().n, 2);
    assert.equal(
      migrated.prepare("select count(*) n from agent_devices").get().n,
      2,
    );
    assert.equal(
      migrated.prepare("select count(*) n from agent_runs").get().n,
      1,
    );
    assert.equal(
      migrated.prepare("select box from chat_messages where mid=?").get(mid1)
        .box,
      "CIPHERTEXT_FRIEND_PAYLOAD_000000000000000000",
    );
    assert.equal(
      migrated.prepare("select box from chat_messages where mid=?").get(mid2)
        .box,
      "CIPHERTEXT_SELFCHAT_PAYLOAD_0000000000000000",
    );
    migrated.close();
  },
);
test(
  "Watch retries encrypted individual and group backups and restores them in a separate browser profile",
  { timeout: 75000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-vault-retry-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    await startServer(t, { WAA_DB: dir + "/watch.sqlite" });
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());

    // CDP can copy the virtual credential but does not serialize its PRF
    // state. Model that part of authenticator sync with one in-memory result.
    const syncedPrf = [...crypto.getRandomValues(new Uint8Array(32))];
    async function profile(syncPrf = false, credential = null) {
      const ctx = await browser.newContext({
        locale: "ja-JP",
        viewport: { width: 375, height: 812 },
      });
      if (syncPrf)
        await ctx.addInitScript((bytes) => {
          for (const method of ["create", "get"]) {
            const original = navigator.credentials[method].bind(
              navigator.credentials,
            );
            navigator.credentials[method] = async (options) => {
              const result = await original(options);
              if (result && options.publicKey?.extensions?.prf)
                result.getClientExtensionResults = () => ({
                  prf: {
                    enabled: true,
                    results: { first: Uint8Array.from(bytes).buffer },
                  },
                });
              return result;
            };
          }
        }, syncedPrf);
      const page = await ctx.newPage();
      page.setDefaultTimeout(12000);
      const cdp = await ctx.newCDPSession(page);
      await cdp.send("WebAuthn.enable");
      const authenticatorId = await addVirtualAuth(cdp, {
        hasPrf: !syncPrf && !credential,
      });
      if (credential)
        await cdp.send("WebAuthn.addCredential", {
          authenticatorId,
          credential,
        });
      await page.goto(origin);
      if (credential) {
        await page.click("#login");
      } else {
        await page.fill("#display", syncPrf ? "Owner" : "Guest");
        await page.click("#register");
      }
      await page.waitForSelector("#navigation");
      return { page, cdp, authenticatorId };
    }
    const { page, cdp, authenticatorId } = await profile(true);
    const { page: guest } = await profile();
    let blocked = true;
    let failedBackups = 0;
    await page.context().route("**/api/vault", (route) => {
      if (blocked && route.request().postDataJSON().op === "putKey") {
        failedBackups++;
        return route.fulfill({ status: 503 });
      }
      return route.continue();
    });

    async function send(sender, text, receiver) {
      sender.once("dialog", (dialog) => dialog.accept());
      try {
        await sender.fill("#chatComposer textarea", text);
        await sender.click("#chatSend");
        await sender.getByText(text, { exact: true }).waitFor();
        if (receiver) await receiver.getByText(text, { exact: true }).waitFor();
      } finally {
        sender.removeAllListeners("dialog");
      }
    }
    async function open(watch, group, label) {
      await watch.click('nav a[href="#watch"]');
      const rows = watch.locator(
        group
          ? "#cloudIndex .groupRow"
          : "#cloudIndex .cloudRow:not(.groupRow)",
      );
      await (label ? rows.filter({ hasText: label }) : rows).first().click();
    }

    await page.click('nav a[href="#setup"]');
    await page.fill("#nickname", "Owner");
    await page.click("#start");
    await page.waitForSelector("#cloudInvite:not([hidden])");
    await guest.goto(await page.inputValue("#cloudLink")).catch(() => {
      throw Error("Could not open the test chat invitation");
    });
    await guest.waitForSelector("#preview:not(:empty)");
    await guest.fill("#nickname", "Guest");
    await guest.click("#start");
    await guest.waitForSelector("#chatApproval:not([hidden])");
    await open(page, false);
    await page.check("#compared");
    await page.click("#bothWays");
    await page.click("#signStepUp");
    await send(page, "Individual before sync", guest);

    await page.click('nav a[href="#devices"]');
    await page.click("nav a[href='#watch']");
    await page.click("#watchCreateGroup");
    await page.fill("#groupCreateName", "Portable group");
    const committed = Promise.withResolvers();
    await page.route(
      "**/api/finish",
      async (route) => {
        const response = await route.fetch();
        committed.resolve(response.ok());
        await route.abort();
      },
      { times: 1 },
    );
    await page.click("#groupCreateSubmit");
    assert.ok(await committed.promise);
    await page.reload();
    await page.waitForSelector("#navigation");
    await open(page, true);
    await page.waitForSelector("#chatComposer textarea");
    await send(page, "Group epoch one");
    await page.click("#chatMenuToggle");
    await page.click("#groupManageBtn");
    await page.click("#groupCreateInviteBtn");
    await page.waitForSelector("#groupInviteBox:not([hidden])");
    await guest.goto(await page.inputValue("#groupInviteLink")).catch(() => {
      throw Error("Could not open the test group invitation");
    });
    await page.click("#groupManageClose");
    await guest.click("#groupJoinSubmit");
    await page.click("#chatPendingChip");
    await page.click("#groupPendingList button:not(.quiet)");
    await page.click("#signStepUp");
    await page.waitForSelector("#groupManageStatus:has-text('v2')");
    await page.click("#groupManageClose");
    await send(page, "Group epoch two", guest);
    assert.ok(failedBackups >= 1);

    // Simulate a pre-fix CLI grant with only a non-extractable local wrapper
    // and the original sealed CLI identity attached to the conversation.
    const legacy = await page.evaluate(async () => {
      const { prepareTerminal } = await import("/vault.js");
      const post = async (action, body) => {
        const response = await fetch("/api/" + action, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
        if (!response.ok) throw Error("CLI setup failed");
        return response.json();
      };
      const { archiveScope, login } = await post("me", {});
      const { secret, tag } = await prepareTerminal(archiveScope);
      const { code } = await post("device", {
        role: "create",
        cloud: tag,
        login,
        watch: false,
      });
      return { code, secret };
    });
    const { pub, backup } = await cliIdentity(
      await deviceWrapper(legacy.secret),
    );
    const inviteSecret = chatToken();
    const reply = await fetch(origin + "/api/dialog", {
      method: "POST",
      headers: { Origin: origin, "content-type": "application/json" },
      body: JSON.stringify({
        device: legacy.code,
        op: "create",
        pub,
        backup,
        name: "CLI Host",
        ticket: await ticketHash(inviteSecret),
        retain: true,
        max: 1,
      }),
    });
    assert.equal(reply.status, 200);
    const { room } = await reply.json();
    await guest
      .goto(origin + "/#chat1." + [room, inviteSecret, pub].join("."))
      .catch(() => {
        throw Error("Could not open the test CLI invitation");
      });
    await guest.waitForSelector("#preview:not(:empty)");
    await guest.fill("#nickname", "CLI-linked Guest");
    await guest.click("#start");
    await guest.waitForSelector("#chatApproval:not([hidden])");
    await open(page, false, "CLI-linked Guest");
    await page.check("#compared");
    await page.click("#bothWays");
    await page.click("#signStepUp");
    await send(page, "Legacy CLI before sync", guest);

    await page.evaluate(async () => {
      const { archiveScope } = await (
        await fetch("/api/me", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        })
      ).json();
      await new Promise((resolve, reject) => {
        const request = indexedDB.open("waa-dialog-v1");
        request.onerror = () => reject(request.error);
        request.onsuccess = () => {
          const db = request.result;
          const tx = db.transaction("keys", "readwrite");
          tx.oncomplete = () => {
            db.close();
            resolve();
          };
          tx.onabort = () => {
            db.close();
            reject(tx.error);
          };
          tx.objectStore("keys").add(
            { keyId: "broken", kind: "ecdh", threadId: "", wrapped: "broken" },
            [archiveScope, "pending:!broken"],
          );
        };
      });
    });
    await page.reload();
    await page.waitForSelector("#navigation");
    const otherTab = await page.context().newPage();
    await otherTab.goto(origin);
    await otherTab.waitForSelector("#navigation");

    const {
      credentials: [credential],
    } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    const fresh = await profile(true, credential);
    const { page: restored } = fresh;
    await open(restored, true);
    await restored.waitForSelector("#chatStatus:has-text('鍵')");
    blocked = false;
    await restored.getByText("Group epoch one", { exact: true }).waitFor();
    await restored.getByText("Group epoch two", { exact: true }).waitFor();
    for (const language of ["ja", "en"]) {
      if ((await restored.locator("html").getAttribute("lang")) !== language)
        await restored.click("#languageToggle");
      await restored.waitForSelector(`html[lang="${language}"]`);
      for (const colorScheme of ["light", "dark"]) {
        await restored.emulateMedia({ colorScheme });
        for (const width of [375, 1280]) {
          await restored.setViewportSize({ width, height: 812 });
          assert.ok(
            await restored.evaluate(
              () => document.documentElement.scrollWidth <= innerWidth,
            ),
          );
        }
      }
    }
    await open(guest, true);
    await send(restored, "Group from separate profile", guest);
    await open(restored, false, "CLI-linked Guest");
    await restored
      .getByText("Legacy CLI before sync", { exact: true })
      .waitFor();
    await open(guest, false, "CLI Host");
    await send(restored, "Legacy CLI from separate profile", guest);
    await open(restored, false, /^Guest/);
    await restored
      .getByText("Individual before sync", { exact: true })
      .waitFor();
    await open(guest, false, /^Owner/);
    await send(restored, "Individual from separate profile", guest);
    const isolated = await guest.evaluate(async (keyId) => {
      const post = (action, body) =>
        fetch("/api/" + action, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });
      const { login } = await (await post("me", {})).json();
      const response = await post("vault", { op: "getKey", keyId, login });
      return response.ok && (await response.json()).key === null;
    }, pub);
    assert.ok(isolated);

    const {
      credentials: [noPrfCredential],
    } = await fresh.cdp.send("WebAuthn.getCredentials", {
      authenticatorId: fresh.authenticatorId,
    });
    const { page: noPrf } = await profile(false, noPrfCredential);
    await noPrf.click('nav a[href="#account"]');
    assert.match(
      await noPrf.textContent("#vaultStatus"),
      /PRF.*利用できませんでした/,
    );
    await open(noPrf, true);
    await noPrf.waitForSelector("#chatKeyAction:visible");
    assert.ok(await noPrf.isHidden("#chatComposer"));
  },
);
