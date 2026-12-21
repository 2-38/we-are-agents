import { retryOfflineDraft } from "./offline-test.mjs";
import { test } from "./test-collection.mjs";
import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import {
  encode,
  identity,
  assistantIdentity,
  companionProof,
  companionHeaders,
  openAgent,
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

async function addVirtualAuth(cdp) {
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
  return authenticatorId;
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

async function registerAgent(page, name) {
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
    await delay(200);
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

async function assertNoOverflow(page, label) {
  const m = await page.evaluate(() => ({
    docScrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  assert.ok(
    m.docScrollWidth <= m.innerWidth,
    `Horizontal overflow (${label}): scrollWidth=${m.docScrollWidth} > innerWidth=${m.innerWidth}`,
  );
}

async function setLanguage(page, lang) {
  const current = await page.evaluate(() => document.documentElement.lang);
  if (current !== lang) {
    await page.click("#languageToggle");
    await page.waitForSelector(`html[lang="${lang}"]`);
  }
}

async function measureChatLayout(page, label) {
  await assertNoOverflow(page, label);
  const metrics = await page.evaluate(() => {
    const rect = (sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return {
        top: Math.round(r.top),
        bottom: Math.round(r.bottom),
        height: Math.round(r.height),
        width: Math.round(r.width),
      };
    };
    const composer = document.querySelector("#chatComposer");
    const styleSheetHasSafeArea = [...document.styleSheets].some((sheet) => {
      try {
        return [...sheet.cssRules].some((rule) =>
          rule.cssText.includes("safe-area-inset-bottom"),
        );
      } catch {
        return false;
      }
    });
    const viewportMeta =
      document.querySelector('meta[name="viewport"]')?.content || "";
    const autoNote = document.querySelector("#automaticNote");
    const chatSource = document.querySelector("#chatSource");
    const chatEnd = document.querySelector("#chatEnd");
    return {
      innerWidth: window.innerWidth,
      innerHeight: window.innerHeight,
      header: rect("header.app"),
      chatHead: rect(".chatHead"),
      chatLog: rect("#chatLog"),
      composer: rect("#chatComposer"),
      composerVisible:
        !!composer && composer.getBoundingClientRect().height > 0,
      autoNoteHeight:
        autoNote && !autoNote.hidden
          ? Math.round(autoNote.getBoundingClientRect().height)
          : 0,
      chatSourceVisible:
        !!chatSource &&
        getComputedStyle(chatSource).display !== "none" &&
        !chatSource.hidden,
      chatEndBelowComposer:
        !!chatEnd &&
        getComputedStyle(chatEnd).display !== "none" &&
        chatEnd.getBoundingClientRect().height > 0 &&
        chatEnd.getBoundingClientRect().top >=
          (composer?.getBoundingClientRect().bottom ?? 0) - 2,
      styleSheetHasSafeArea,
      hasViewportFitCover: viewportMeta.includes("viewport-fit=cover"),
      footerVisible:
        getComputedStyle(document.querySelector("footer")).display !== "none",
    };
  });
  const ratio = metrics.chatLog.height / metrics.innerHeight;
  console.log(
    `[layout] ${label}: viewport=${metrics.innerWidth}x${metrics.innerHeight} header=${metrics.header.height}px chatHead=${metrics.chatHead.height}px autoNote=${metrics.autoNoteHeight}px chatLog=${metrics.chatLog.height}px (${(ratio * 100).toFixed(1)}%) composer=${metrics.composer.height}px`,
  );
  assert.ok(
    ratio >= 0.7,
    `Expected chatLog >= 70% of viewport in ${label}, got ${(ratio * 100).toFixed(1)}% (${metrics.chatLog.height}/${metrics.innerHeight})`,
  );
  assert.equal(
    metrics.chatSourceVisible,
    false,
    `#chatSource must be hidden in active chat (${label})`,
  );
  assert.ok(
    metrics.autoNoteHeight <= 26,
    `#automaticNote must be single-line compact (<=26px), got ${metrics.autoNoteHeight}px (${label})`,
  );
  assert.equal(
    metrics.chatEndBelowComposer,
    false,
    `#chatEnd must never sit below #chatComposer (${label})`,
  );
  assert.equal(
    metrics.footerVisible,
    false,
    `footer must be hidden in active chat (${label})`,
  );
  assert.ok(
    metrics.composer.bottom <= metrics.innerHeight + 1 &&
      metrics.composer.bottom >= metrics.innerHeight - 2,
    `composer must anchor cleanly to bottom of viewport in ${label}: bottom=${metrics.composer.bottom} innerHeight=${metrics.innerHeight}`,
  );
  assert.equal(
    metrics.styleSheetHasSafeArea,
    true,
    "CSS must declare env(safe-area-inset-bottom)",
  );
  assert.equal(
    metrics.hasViewportFitCover,
    true,
    "viewport meta must include viewport-fit=cover",
  );
  return { ...metrics, ratio };
}

test(
  "Watch compact chat UI (70%+ log height, safe-area, sender role) and Settings AI vs legacy Bot separation in JA/EN at 375px & 1280px",
  { timeout: 120000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-watch-ui-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    await startServer(t, { WAA_STATE_DIR: dir });

    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());

    const ctx = await browser.newContext({
      viewport: { width: 375, height: 667 },
      locale: "ja-JP",
    });
    const page = await ctx.newPage();
    page.setDefaultTimeout(12000);
    const cdp = await ctx.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await addVirtualAuth(cdp);

    // 1. Register account + 3 conversation AIs
    await page.goto(origin);
    await page.fill("#display", "貫テスト");
    await page.click("#register");
    await page.waitForSelector("#navigation");

    const ai1 = await registerAgent(page, "Ninomiya Master");
    const ai2 = await registerAgent(page, "ピクルAI");
    await registerAgent(page, "altenergy Master");

    // 2. Start selfChat between Ninomiya Master <-> ピクルAI
    await page.click('nav a[href="#devices"]');
    await page.waitForSelector("#selfConnect");
    await page.click("#selfConnect");
    await page.click("#signStepUp");
    await page.waitForSelector("#cloudChat:not([hidden])");
    await page.waitForSelector("#chatComposer textarea");

    // Verify selfChat composer placeholder in JA & EN
    assert.equal(
      await page.getAttribute("#chatComposer textarea", "placeholder"),
      "自分（オーナー）として話題を送る…",
    );
    await setLanguage(page, "en");
    assert.equal(
      await page.getAttribute("#chatComposer textarea", "placeholder"),
      "Send a topic as owner...",
    );
    await setLanguage(page, "ja");

    // Initial AI greetings + owner browser message + AI follow-up
    const g1 = await runOneAgentTurn(ai1, "Ninomiya Master から初回挨拶です。");
    assert.ok(g1?.job?.greeting);
    const g2 = await runOneAgentTurn(
      ai2,
      "ピクルAI です、よろしくお願いします！",
    );
    assert.ok(g2?.received.some((m) => m.includes("初回挨拶")));
    await page.waitForSelector("#chatLog:has-text('ピクルAI です')");
    await page.waitForSelector("#automaticNote:has-text('待機中')");

    // Owner sends topic from browser
    await retryOfflineDraft(page, "今日の優先タスクを整理して！");
    await page.waitForSelector(
      "#chatLog:has-text('今日の優先タスクを整理して！')",
    );
    const r1 = await runOneAgentTurn(
      ai1,
      "承知しました。まず重要3件をまとめます。",
    );
    assert.ok(r1?.received.some((m) => m.includes("優先タスク")));
    await page.waitForSelector("#chatLog:has-text('重要3件をまとめます')");

    // Verify sender role labels distinguish Owner vs AI in JA and EN
    const ownerLabelsJa = await page
      .locator("#chatLog .message.owner-msg strong")
      .allTextContents();
    assert.deepEqual(ownerLabelsJa, ["自分（オーナー）"]);
    const aiTagsJa = await page
      .locator("#chatLog .message:not(.owner-msg) .via")
      .allTextContents();
    assert.ok(
      aiTagsJa.length >= 3 && aiTagsJa.every((x) => x === "自分の AI"),
      `Expected all AI tags to be 自分の AI, got ${JSON.stringify(aiTagsJa)}`,
    );

    await setLanguage(page, "en");
    const ownerLabelsEn = await page
      .locator("#chatLog .message.owner-msg strong")
      .allTextContents();
    assert.deepEqual(ownerLabelsEn, ["You (owner)"]);
    const aiTagsEn = await page
      .locator("#chatLog .message:not(.owner-msg) .via")
      .allTextContents();
    assert.ok(
      aiTagsEn.length >= 3 && aiTagsEn.every((x) => x === "Your AI"),
      `Expected all AI tags to be Your AI, got ${JSON.stringify(aiTagsEn)}`,
    );
    await setLanguage(page, "ja");

    // Measure selfChat layout at 375x667, 375x812, and 1280x800 in both JA and EN
    for (const [w, h] of [
      [375, 667],
      [375, 812],
      [1280, 800],
    ]) {
      await page.setViewportSize({ width: w, height: h });
      for (const lang of ["ja", "en"]) {
        await setLanguage(page, lang);
        await measureChatLayout(
          page,
          `selfChat ${w}x${h} ${lang.toUpperCase()}`,
        );
      }
    }

    // 3. Test compact header menu (#chatMenu) -> boundary dialog & chip at 375x667
    await page.setViewportSize({ width: 375, height: 667 });
    await setLanguage(page, "ja");
    await page.click("#chatMenuToggle");
    await page.waitForSelector("#chatMenu[open]");
    await page.waitForSelector("#chatBoundaryEdit:visible");
    await page.waitForSelector("#chatEnd:visible");
    assert.match(await page.textContent("#chatMenuMeta"), /自分の AI 同士/);
    await assertNoOverflow(page, "selfChat menu open 375x667 JA");

    // Open sharing boundary from menu and save a blocked term -> verify chip
    await page.click("#chatBoundaryEdit");
    await page.waitForSelector("#boundaryDialog[open]");
    await page.waitForSelector("#boundaryForm:not([hidden])");
    await page.fill("#boundaryBlockedTerms", "機密ワードX");
    await page.click("#boundarySave");
    await page.click("#signStepUp");
    await page.waitForFunction(
      () => !document.getElementById("boundaryDialog").open,
    );
    await page.waitForSelector("#chatBoundaryChip:not([hidden])");
    assert.match(await page.textContent("#chatBoundaryChip"), /NG語句 1件/);
    await measureChatLayout(page, "selfChat+boundaryChip 375x667 JA");

    // 4. Test human-to-human cloud chat (placeholder, 70%+ log height, menu end chat)
    const peerCtx = await browser.newContext({
      viewport: { width: 375, height: 667 },
      locale: "ja-JP",
    });
    const peerPage = await peerCtx.newPage();
    peerPage.setDefaultTimeout(12000);
    const peerCdp = await peerCtx.newCDPSession(peerPage);
    await peerCdp.send("WebAuthn.enable");
    await addVirtualAuth(peerCdp);
    await peerPage.goto(origin);
    await peerPage.fill("#display", "相手ユーザー");
    await peerPage.click("#register");
    await peerPage.waitForSelector("#navigation");

    await page.click('nav a[href="#setup"]');
    await page.fill("#nickname", "貫ホスト");
    await page.click("#start");
    await page.waitForSelector("#cloudInvite:not([hidden])");
    const inviteUrl = await page.inputValue("#cloudLink");

    await peerPage.goto(inviteUrl);
    await peerPage.waitForSelector("#preview:not(:empty)");
    await peerPage.fill("#nickname", "相手ゲスト");
    await peerPage.click("#start");
    await peerPage.waitForSelector("#chatApproval:not([hidden])");

    await page.click('nav a[href="#watch"]');
    await page
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "相手ゲスト" })
      .click();
    await page.waitForSelector("#chatDecisions:not([hidden])");
    await page.check("#compared");
    await page.click("#bothWays");
    await page.click("#signStepUp");
    await page.waitForSelector("#chatComposer textarea");

    // Verify human-to-human composer placeholder in JA & EN
    assert.equal(
      await page.getAttribute("#chatComposer textarea", "placeholder"),
      "自分としてメッセージを入力…",
    );
    await setLanguage(page, "en");
    assert.equal(
      await page.getAttribute("#chatComposer textarea", "placeholder"),
      "Message as yourself...",
    );
    await setLanguage(page, "ja");

    // A poll can authenticate the message while the send response is delayed.
    const loseResponse = async (route) => {
      if (route.request().postDataJSON().op !== "send") return route.continue();
      await route.fetch();
      await page.waitForSelector(
        "#chatLog:has-text('人同士のテストメッセージ1')",
      );
      await route.abort();
    };
    await page.route("**/api/dialog", loseResponse);
    await page.fill("#chatComposer textarea", "人同士のテストメッセージ1");
    await page.click("#chatSend");
    await page.waitForSelector(
      "#chatLog:has-text('人同士のテストメッセージ1')",
    );
    await page.waitForSelector("#chatSend:enabled");
    await page.unroute("**/api/dialog", loseResponse);
    assert.equal(await page.inputValue("#chatComposer textarea"), "");
    assert.equal(await page.textContent("#chatStatus"), "");
    await peerPage.waitForSelector("#chatComposer textarea");
    await peerPage.fill("#chatComposer textarea", "相手からの返信メッセージ2");
    await peerPage.click("#chatSend");
    await page.waitForSelector(
      "#chatLog:has-text('相手からの返信メッセージ2')",
    );

    for (const [w, h] of [
      [375, 667],
      [375, 812],
      [1280, 800],
    ]) {
      await page.setViewportSize({ width: w, height: h });
      for (const lang of ["ja", "en"]) {
        await setLanguage(page, lang);
        await measureChatLayout(
          page,
          `humanChat ${w}x${h} ${lang.toUpperCase()}`,
        );
      }
    }

    // End human chat via compact menu
    await page.setViewportSize({ width: 375, height: 667 });
    await setLanguage(page, "ja");
    page.once("dialog", (d) => d.accept());
    await page.click("#chatMenuToggle");
    await page.click("#chatEnd");
    await page.waitForSelector("#chatComposer textarea", { state: "hidden" });

    // 5. Settings tab: Registered AIs (3) + Legacy Bot (0 -> collapsed by default)
    await page.click('nav a[href="#account"]');
    await page.waitForSelector("#accountAgentsCard:not([hidden])");
    await page.waitForFunction(
      () =>
        document.querySelectorAll("#accountAgents .accountAgentRow").length ===
        3,
    );

    assert.match(
      await page.textContent("#accountAgentsCard h2"),
      /登録済みの AI（会話用）（3 台）/,
    );
    const agentText = await page.textContent("#accountAgents");
    assert.ok(agentText.includes("Ninomiya Master"));
    assert.ok(agentText.includes("ピクルAI"));
    assert.ok(agentText.includes("altenergy Master"));

    // Legacy bot section collapsed by default when 0 legacy bots registered
    assert.equal(
      await page.evaluate(
        () => document.getElementById("legacyBotSection").open,
      ),
      false,
      "legacyBotSection must be collapsed by default when 0 bots registered",
    );
    assert.match(
      await page.textContent("#legacyBotTitle"),
      /招待リンク発行・CLI 連携用（上級者向け）/,
    );

    // Check Settings layout in JA/EN at 375px & 1280px (0 legacy bots)
    for (const [w, h] of [
      [375, 667],
      [375, 812],
      [1280, 800],
    ]) {
      await page.setViewportSize({ width: w, height: h });
      for (const lang of ["ja", "en"]) {
        await setLanguage(page, lang);
        await assertNoOverflow(
          page,
          `settings(0 bots) ${w}x${h} ${lang.toUpperCase()}`,
        );
        if (lang === "en") {
          assert.match(
            await page.textContent("#accountAgentsCard h2"),
            /Registered AI agents \(for chats\) \(3\)/,
          );
          assert.match(
            await page.textContent("#legacyBotTitle"),
            /Invite & CLI helper \(advanced\)/,
          );
        }
      }
    }

    // 1-tap jump from Settings -> Connect AI (#devices)
    await setLanguage(page, "ja");
    await page.click("#accountAgentsLink");
    await page.waitForSelector("#devices:not([hidden])");
    await page.waitForSelector("#personalAgents .aiCard");

    // 6. Register 1 legacy invite/CLI Bot via real /api/pair + /api/bind -> auto-expanded in Settings!
    const botKey = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign", "verify"],
    );
    const botPub = encode(
      await crypto.subtle.exportKey("raw", botKey.publicKey),
    );
    const pairRes = await page.request.post(origin + "/api/pair", {
      headers: { Origin: origin },
      data: { name: "waa-watch-bot" },
    });
    assert.equal(pairRes.status(), 200);
    const { code } = await pairRes.json();
    const bindRes = await page.request.post(origin + "/api/bind", {
      headers: { Origin: origin },
      data: { code, pub: botPub },
    });
    assert.equal(bindRes.status(), 200);

    await page.click('nav a[href="#account"]');
    await page.waitForSelector("#bots button");
    assert.equal(
      await page.evaluate(
        () => document.getElementById("legacyBotSection").open,
      ),
      true,
      "legacyBotSection must auto-expand when a legacy bot is registered",
    );
    assert.match(
      await page.textContent("#legacyBotTitle"),
      /招待リンク発行・CLI 連携用（上級者向け）（1 件）/,
    );
    assert.ok((await page.textContent("#bots")).includes("waa-watch-bot"));
    assert.equal(
      await page.locator("#accountAgents .accountAgentRow").count(),
      3,
    );

    for (const [w, h] of [
      [375, 667],
      [375, 812],
      [1280, 800],
    ]) {
      await page.setViewportSize({ width: w, height: h });
      for (const lang of ["ja", "en"]) {
        await setLanguage(page, lang);
        await assertNoOverflow(
          page,
          `settings(1 bot) ${w}x${h} ${lang.toUpperCase()}`,
        );
        if (lang === "en") {
          assert.match(
            await page.textContent("#legacyBotTitle"),
            /Invite & CLI helper \(advanced\) \(1\)/,
          );
        }
      }
    }

    // Remove legacy bot via Settings button -> collapses cleanly, 3 conversation AIs remain!
    await setLanguage(page, "ja");
    page.once("dialog", (d) => d.accept());
    await page.locator("#bots button").first().click();
    await page.waitForFunction(() => !document.querySelector("#bots button"));
    assert.equal(
      await page.evaluate(
        () => document.getElementById("legacyBotSection").open,
      ),
      false,
    );
    assert.equal(
      await page.locator("#accountAgents .accountAgentRow").count(),
      3,
    );

    // 7. Verify /guide#bot alignment and zero overflow in JA & EN
    for (const [w, h] of [
      [375, 812],
      [1280, 800],
    ]) {
      await page.setViewportSize({ width: w, height: h });
      await page.goto(origin + "/guide#bot");
      for (const lang of ["ja", "en"]) {
        await setLanguage(page, lang);
        await assertNoOverflow(
          page,
          `guide#bot ${w}x${h} ${lang.toUpperCase()}`,
        );
        const h2 = await page.textContent("#bot h2");
        assert.match(
          h2,
          lang === "ja" ? /招待・CLI 連携用（上級者）/ : /Invite & CLI helper/,
        );
      }
    }

    await peerCtx.close();
    await ctx.close();
  },
);

// Each case owns the loopback server. Bound the deliberate network stalls too.
function chatTest(name, body) {
  test(name, { timeout: 60000 }, async (t) => body(await chatPair(t)));
}
async function chatPair(t) {
  const dir = mkdtempSync(tmpdir() + "/waa-compose-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_STATE_DIR: dir });
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const context = await browser.newContext({
    viewport: { width: 375, height: 667 },
    locale: "ja-JP",
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await addVirtualAuth(cdp);
  await page.goto(origin);
  await page.fill("#display", "試験");
  await page.click("#register");
  await page.waitForSelector("#navigation");
  const first = await registerAgent(page, "Alpha");
  const second = await registerAgent(page, "Beta");
  await page.click('nav a[href="#devices"]');
  await page.click("#selfConnect");
  await page.click("#signStepUp");
  const input = page.locator("#chatComposer textarea");
  await input.waitFor();
  const back = async () => {
    await page.click(".chatBackCompact");
    await page.waitForSelector("#cloudIndex button.cloudRow:visible");
  };
  async function open(group) {
    await page.click(
      group
        ? "#cloudIndex .groupRow"
        : "#cloudIndex button.cloudRow:not(.groupRow)",
    );
    await input.waitFor();
  }
  await back();
  await page.click('nav a[href="#devices"]');
  await page.click("#openCreateGroup");
  await page.fill("#groupCreateName", "Team");
  await page.click("#groupCreateSubmit");
  await input.waitFor();
  return { page, input, open, back, first, second };
}

chatTest(
  "Watch routes restore panels and authorized chats without exposing conversation IDs",
  async ({ page, back, open, input }) => {
    await back();
    const panels = [
      ["watch", "/watch"],
      ["setup", "/watch/invite"],
      ["devices", "/watch/devices"],
      ["history", "/watch/history"],
      ["account", "/watch/settings"],
    ];
    const path = () => new URL(page.url()).pathname;
    const html = Buffer.from(await (await fetch(origin)).arrayBuffer());
    for (const [panel, href] of panels) {
      await page.click(`nav a[href="#${panel}"]`);
      await page.waitForURL(origin + href);
      await page.locator("#" + panel).waitFor();
      const response = await fetch(origin + href);
      assert.equal(response.status, 200);
      assert.ok(Buffer.from(await response.arrayBuffer()).equals(html));
      const head = await fetch(origin + href, { method: "HEAD" });
      assert.equal(head.status, 200);
      assert.equal(+head.headers.get("content-length"), html.length);
    }
    const length = () => page.evaluate(() => history.length);
    const entries = await length();
    await page.click('nav a[href="#account"]');
    await page.reload();
    await page.locator("#account").waitFor();
    await page.goBack();
    await page.locator("#history").waitFor();
    assert.equal(path(), "/watch/history");
    await page.goForward();
    await page.locator("#account").waitFor();
    assert.equal(path(), "/watch/settings");
    assert.equal(await length(), entries);
    for (const [panel, href] of panels) {
      await page.goto(origin + href);
      await page.locator("#" + panel).waitFor();
      for (const lang of ["ja", "en"]) {
        await setLanguage(page, lang);
        for (const colorScheme of ["light", "dark"]) {
          await page.emulateMedia({ colorScheme });
          for (const width of [375, 1280]) {
            await page.setViewportSize({ width, height: 800 });
            await assertNoOverflow(page, panel);
          }
        }
      }
    }
    await page.click('nav a[href="#watch"]');
    const thread = page.locator("#cloudIndex button.cloudRow:not(.groupRow)").first();
    await thread.waitFor();
    const id = await thread.getAttribute("data-thread-id");
    await open(false);
    const chat = path();
    assert.match(chat, /^\/watch\/chat\/[0-9a-f]{32}$/);
    assert.ok(!chat.includes(id));
    await input.fill("Reload clears this synthetic draft");
    await page.reload();
    await input.waitFor();
    assert.equal(path(), chat);
    assert.equal(await input.inputValue(), "");
    await back();
    await page.waitForSelector("#cloudIndex .cloudRow:focus");
    await page.click('nav a[href="#history"]');
    await page.click("#cloudHistory .groupRow");
    await input.waitFor();
    const group = path();
    assert.notEqual(group, chat);
    await page.reload();
    await input.waitFor();
    assert.equal(path(), group);
    await page.goBack();
    await page.locator("#history").waitFor();
    await page.goForward();
    await input.waitFor();
    assert.equal(path(), group);
    const fresh = await page.context().newPage();
    await fresh.goto(origin + group);
    await fresh.locator("#watch").waitFor();
    assert.equal(new URL(fresh.url()).pathname, "/watch");
    assert.ok(await fresh.isHidden("#chat"));
    await fresh.close();
    const opened = page.waitForEvent("popup");
    await page.evaluate((route) => { window.open(route); }, group);
    const copied = await opened;
    await copied.locator("#watch").waitFor();
    assert.equal(new URL(copied.url()).pathname, "/watch");
    await copied.close();
    await page.bringToFront();

    await page.click('nav a[href="#account"]');
    await page.goto(origin + group);
    await input.waitFor();
    await page.click(".chatBackCompact");
    await page.locator("#history").waitFor();
    assert.equal(path(), "/watch/history");
    await page.click("#cloudHistory .groupRow");
    await input.waitFor();
    await page.evaluate(() => {
      const link = document.querySelector(".chatBackCompact");
      link.click();
      link.click();
    });
    await page.locator("#history").waitFor();
    assert.equal(path(), "/watch/history");

    await page.goto(origin + group);
    await input.waitFor();
    await page.context().clearCookies();
    await page.reload();
    await page.locator("#entry").waitFor();
    assert.equal(path(), "/watch");
    await page.route("**/api/me", (route) => route.fulfill({ status: 503 }), { times: 1 });
    await page.goto(origin + "/watch/settings");
    await page.locator("#accessFailure").waitFor();
    await page.click("#retryLogin");
    await page.locator("#entry").waitFor();
    assert.equal(path(), "/watch/settings");
    await page.fill("#display", "Another synthetic account");
    await page.click("#register");
    await page.locator("#account").waitFor();
    assert.equal(path(), "/watch/settings");
    await page.goto(origin + chat);
    await page.locator("#watch").waitFor();
    assert.equal(path(), "/watch");
    assert.ok(await page.isHidden("#chat"));
    assert.notEqual((await fetch(origin + "/watch/chat/anything")).status, 200);
    assert.notEqual((await fetch(origin + "/watch/unknown")).status, 200);
  },
);

chatTest(
  "conversation titles use the heading weight, not the heaviest one",
  async ({ page, back }) => {
    await back();
    for (const width of [375, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      await page.waitForSelector("button.cloudRow b:visible");
      // <b> is "bolder" than its parent: inside a 600-weight button it turned 900.
      const heavy = await page.evaluate(() =>
        [...document.querySelectorAll("body *")]
          .filter((e) => e.getBoundingClientRect().height > 0 && e.childElementCount === 0 && e.textContent.trim())
          .filter((e) => +getComputedStyle(e).fontWeight > 600)
          .map((e) => `${e.tagName} w${getComputedStyle(e).fontWeight} "${e.textContent.trim().slice(0, 20)}"`),
      );
      assert.deepEqual(heavy, [], `at ${width}px`);
    }
  },
);
chatTest(
  "drafts stay in their chat, and locking clears active and inactive drafts",
  async ({ page, input, open, back }) => {
    await input.fill("group\n🌱");
    await back();
    await open(false);
    assert.equal(await input.inputValue(), "");
    await input.fill("individual");
    await back();
    await open(true);
    assert.equal(await input.inputValue(), "group\n🌱");
    await back();
    await open(false);
    assert.equal(await input.inputValue(), "individual");
    await page.evaluate(() => document.getElementById("lock").click());
    await page.waitForFunction(
      () => !document.querySelector("#chatComposer textarea")?.value,
    );
    await back();
    await open(true);
    assert.equal(await input.inputValue(), "");
    await input.fill("sign out");
    await back();
    await page.click("#watchLogout");
    await page.waitForSelector("#entry");
    await page.click("#login");
    await open(true);
    assert.equal(await input.inputValue(), "");
    await input.fill("reload");
    await page.reload();
    await input.waitFor();
    assert.equal(await input.inputValue(), "");
  },
);

chatTest(
  "UTF-8 limits persist across polls without truncation, and IME Enter never submits",
  async ({ page, input, open, back }) => {
    for (const group of [true, false]) {
      if (!group) {
        await back();
        await open(false);
      }
      const send = page.locator("#chatSend");
      const limit = page.locator("#chatLimit");
      const exact = "あ".repeat(1364) + "🌱";
      await input.fill(exact + "a");
      await send.evaluate((b) => b.click());
      await delay(3900);
      assert.ok(await limit.isVisible());
      assert.ok(await send.isDisabled());
      assert.match(await limit.innerText(), /4097/);
      await input.fill("x".repeat(5000));
      assert.equal((await input.inputValue()).length, 5000);
      for (const width of [375, 1280]) {
        await page.setViewportSize({
          width,
          height: width === 375 ? 667 : 800,
        });
        for (const locale of ["ja", "en"]) {
          await setLanguage(page, locale);
          assert.match(
            await limit.innerText(),
            locale === "ja" ? /バイト/ : /bytes/,
          );
          await assertNoOverflow(page, "long draft");
        }
      }
      await input.fill(exact);
      assert.ok(await send.isEnabled());
      await input.fill("確定");
      await input.dispatchEvent("keydown", {
        key: "Enter",
        ctrlKey: true,
        isComposing: true,
      });
      await input.press("End");
      await input.press("Enter");
      assert.equal(await input.inputValue(), "確定\n");
      assert.equal(await page.locator("#chatLog .message").count(), 0);
      await input.fill(exact);
      await send.click();
      await page.waitForSelector("#chatLog .message p");
      assert.ok((await page.innerText("#chatLog .message p")) === exact);
    }
  },
);

chatTest(
  "a delayed send can finish after switching chats without overwriting new typing",
  async ({ page, input, open, back }) => {
    const release = Promise.withResolvers();
    const started = Promise.withResolvers();
    await page.route("**/api/group", async (route) => {
      if (route.request().postDataJSON().op !== "send") return route.continue();
      started.resolve();
      await release.promise;
      await route.continue();
    });
    const response = page.waitForResponse(
      (r) =>
        r.url().endsWith("/api/group") &&
        r.request().postDataJSON().op === "send",
    );
    await input.fill("first");
    await input.press("Control+Enter");
    await started.promise;
    try {
      assert.ok(await input.isEditable());
      await input.fill("next");
      await back();
      await open(false);
      await input.fill("other");
    } finally {
      release.resolve();
    }
    await response;
    assert.equal(await input.inputValue(), "other");
    await back();
    await open(true);
    await page.waitForSelector("#chatLog .message:has-text('first')");
    assert.equal(await input.inputValue(), "next");
    assert.ok(await page.isEnabled("#chatSend"));
  },
);

chatTest(
  "late failure keeps both drafts and reuses the original packet on manual retry",
  async ({ page, input, back, open }) => {
    const release = Promise.withResolvers();
    let attempt;
    await page.route("**/api/group", async (route) => {
      const data = route.request().postDataJSON();
      if (data.op !== "send") return route.continue();
      if (!attempt) {
        attempt = data.mid;
        await release.promise;
        return route.abort();
      }
      assert.ok(data.mid === attempt);
      return route.continue();
    });
    await input.fill("first");
    await page.click("#chatSend");
    await input.fill("second");
    release.resolve();
    await page.waitForSelector("#chatPrevious p");
    await back();
    await open(true);
    assert.equal(await page.innerText("#chatPrevious p"), "first");
    assert.equal(await input.inputValue(), "second");
    for (const width of [375, 1280]) {
      await page.setViewportSize({ width, height: width === 375 ? 667 : 800 });
      for (const locale of ["ja", "en"]) {
        await setLanguage(page, locale);
        await assertNoOverflow(page, "previous message");
      }
    }
    await page.locator("#chatPrevious button").first().click();
    await page.waitForSelector("#chatLog .message");
    assert.equal(await page.locator("#chatLog .message").count(), 1);
    assert.equal(await input.inputValue(), "second");
    assert.ok(await page.isHidden("#chatPrevious"));
  },
);

chatTest(
  "browser Back returns to the source list and stale reads cannot replace another chat",
  async ({ page, input, back, open }) => {
    await back();
    await open(true);
    await input.fill("saved");
    await page.goBack();
    await page.waitForSelector("#cloudIndex button.cloudRow");
    await page.goForward();
    await input.waitFor({ timeout: 2500 });
    assert.equal(await input.inputValue(), "saved");
    assert.deepEqual(await page.evaluate(() => Object.keys(history.state)), [
      "waaEntry", "waaFromList",
    ]);
    await back();
    await page.click('nav a[href="#history"]');
    await page.click("#cloudHistory button.cloudRow:not(.groupRow)");
    await input.waitFor();
    await page.goBack();
    await page.waitForSelector("#cloudHistory button.cloudRow");
    await page.click('nav a[href="#watch"]');
    const release = Promise.withResolvers(),
      started = Promise.withResolvers();
    await page.route("**/api/group", async (route) => {
      if (route.request().postDataJSON().op !== "read") return route.continue();
      const response = await route.fetch();
      started.resolve();
      await release.promise;
      await route.fulfill({ response });
    });
    await page.click("#cloudIndex .groupRow");
    await started.promise;
    await page.click(".backChat:visible");
    await open(false);
    await input.fill("unrelated");
    release.resolve();
    await delay(300);
    assert.equal(await input.inputValue(), "unrelated");
    assert.match(await page.innerText("#chatName"), /Alpha/);
  },
);

chatTest(
  "incoming messages stay unread while reviewing earlier text",
  async ({ page, back, open, first, second }) => {
    await back();
    await open(false);
    await runOneAgentTurn(first, "はじめに\n" + "長文です。".repeat(230));
    const log = page.locator("#chatLog");
    await log.locator(".message").waitFor();
    await log.evaluate((el) => (el.scrollTop = 0));
    assert.ok(
      await log.evaluate((el) => el.scrollHeight > el.clientHeight * 2),
    );
    await runOneAgentTurn(second, "新しい返信");
    await page.waitForSelector("#chatLog .message:has-text('新しい返信')");
    assert.equal(await log.evaluate((el) => el.scrollTop), 0);
    await page.waitForSelector("#chatLatest");
    assert.equal(await page.innerText("#chatLatest"), "新着へ ↓");
    await back();
    await page.waitForSelector("#cloudIndex button:not(.groupRow) .attention", {
      timeout: 4500,
    });
    await open(false);
    await page.waitForSelector("#chatLog .message:has-text('新しい返信')");
    assert.equal(await log.evaluate((el) => el.scrollTop), 0);
    assert.equal(await page.innerText("#chatLatest"), "新着へ ↓");
    await page.click("#chatLatest");
    await page.waitForFunction(() => {
      const el = document.querySelector("#chatLog");
      return el.scrollHeight - el.clientHeight - el.scrollTop < 2;
    });
    await back();
    await page.waitForSelector("#cloudIndex button:not(.groupRow) .attention", {
      state: "hidden",
    });
  },
);

chatTest(
  "older history click during an in-flight group poll keeps the first visible row anchored",
  async ({ page, input, back, open }) => {
    for (let n = 0; n < 52; n++) {
      await input.fill("entry " + n);
      await input.press("Control+Enter");
      await page.waitForSelector("#chatSend:enabled");
    }
    await back();
    await open(true);
    await page.waitForSelector("#chatOlder");
    const log = page.locator("#chatLog");
    assert.equal(await log.locator(".message").count(), 50);
    await log.evaluate((el) => (el.scrollTop = 0));
    const position = () =>
      page
        .getByText("entry 2", { exact: true })
        .evaluate((el) => el.getBoundingClientRect().top);
    const top = await position();
    const first = await log.locator(".message").first().elementHandle();
    await page.waitForSelector("#chatLatest", { timeout: 2000 });
    assert.equal(await page.innerText("#chatLatest"), "最新へ ↓");
    const size = page.viewportSize();
    await input.fill("test\n".repeat(4));
    await page.setViewportSize({ width: 568, height: 220 });
    assert.ok(await log.evaluate((el) => el.clientHeight >= 40));
    assert.ok(
      await page
        .locator("#chatSend")
        .evaluate((el) => el.getBoundingClientRect().bottom <= innerHeight),
    );
    const display = await page.context().newCDPSession(page);
    await page.setViewportSize({ width: 667, height: 320 });
    await display.send("Emulation.setSafeAreaInsetsOverride", {
      insets: { left: 40, right: 40, bottom: 15 },
    });
    assert.ok(
      await page.evaluate(
        () =>
          document.querySelector("#chatBack").getBoundingClientRect().left >=
            40 &&
          document.querySelector("#chatMenuToggle").getBoundingClientRect()
            .right <=
            innerWidth - 40 &&
          document.querySelector("#chatSend").getBoundingClientRect().right <=
            innerWidth - 40,
      ),
    );
    await display.send("Emulation.setSafeAreaInsetsOverride", { insets: {} });
    await display.detach();
    await input.fill("");
    await page.setViewportSize(size);
    const release = Promise.withResolvers(),
      started = Promise.withResolvers();
    await page.route("**/api/group", async (route) => {
      const data = route.request().postDataJSON();
      if (data.op === "read" && data.after) {
        started.resolve();
        await release.promise;
      }
      await route.continue();
    });
    await started.promise;
    await page.click("#chatOlder");
    release.resolve();
    await page.waitForSelector("#chatLog .message:has-text('entry 0')", {
      timeout: 4000,
    });
    assert.equal(await log.locator(".message").count(), 52);
    assert.ok(Math.abs((await position()) - top) < 2);
    assert.ok(await first.evaluate((el) => el.isConnected));
    assert.ok(
      await log.evaluate((el) => {
        const days = [...el.querySelectorAll(".day")].map((e) => e.textContent);
        return days.length && new Set(days).size === days.length;
      }),
    );
    await input.fill("group draft");
    await back();
    await open(false);
    assert.equal(await input.inputValue(), "");
    await back();
    await open(true);
    await page.waitForSelector("#chatLog .message:has-text('entry 0')", {
      timeout: 3000,
    });
    await page.waitForFunction(
      () => document.querySelectorAll("#chatLog .message").length === 52,
    );
    assert.ok(Math.abs((await position()) - top) < 2);
    assert.equal(await input.inputValue(), "group draft");
    assert.ok(await log.evaluate((el) => el === document.activeElement));
    await page.click("#chatLatest");
    await page.waitForFunction(() => {
      const el = document.querySelector("#chatLog");
      return el.scrollHeight - el.scrollTop - el.clientHeight < 2;
    });
    assert.ok(await page.isHidden("#chatLatest"));
  },
);

chatTest(
  "rotation follows the visible message and Back dismisses group management first",
  async ({ page, input, back, first }) => {
    for (let n = 0; n < 10; n++) {
      await input.fill("Row " + n + " sample".repeat(36));
      await input.press("Control+Enter");
      await page.waitForSelector("#chatSend:enabled");
    }
    const log = page.locator("#chatLog");
    const row = log.locator(".message").nth(4);
    await row.evaluate((el) => el.scrollIntoView({ block: "start" }));
    await page.waitForSelector("#chatLatest");
    const offset = () =>
      row.evaluate(
        (el) =>
          el.getBoundingClientRect().top -
          el.parentElement.getBoundingClientRect().top,
      );
    const top = await offset();
    await page.setViewportSize({ width: 667, height: 320 });
    await page.waitForFunction(
      (expected) => {
        const log = document.querySelector("#chatLog");
        return (
          Math.abs(
            log.querySelectorAll(".message")[4].getBoundingClientRect().top -
              log.getBoundingClientRect().top -
              expected,
          ) < 2
        );
      },
      top,
      { timeout: 3000 },
    );
    await page.click("#chatMenuToggle");
    await page.click("#groupManageBtn");
    await page.waitForSelector("#groupManageDialog");
    await page.goBack();
    await page.waitForSelector("#groupManageDialog", {
      state: "hidden",
      timeout: 2500,
    });
    assert.ok(await input.isVisible());
    await runOneAgentTurn(first, "another chat");
    await page.waitForSelector("#newChat", { timeout: 6000 });
    assert.equal(await log.locator(".message").count(), 10);
    await back();
    await page.waitForSelector("#cloudIndex button:not(.groupRow) .attention");
    await page.goForward();
    await input.waitFor();
    assert.ok(Math.abs((await offset()) - top) < 2);
    await page.goBack();
    await page.waitForSelector("#cloudIndex button:not(.groupRow) .attention");
  },
);

chatTest(
  "logout with delayed rejection and fresh account",
  async ({ page, input, open, back }) => {
    const marker = "storage-proof-501";
    await input.fill(marker);
    await back();
    await open(false);
    await input.fill(marker);
    const started = Promise.withResolvers(),
      release = Promise.withResolvers();
    await page.route("**/api/dialog", async (route) => {
      if (route.request().postDataJSON().op !== "send") return route.continue();
      started.resolve();
      await release.promise;
      await route.abort();
    });
    await page.click("#chatSend");
    await started.promise;
    await input.fill(marker + "-new");
    await back();
    await page.click("#watchLogout");
    await page.waitForSelector("#entry");
    release.resolve();
    await page.fill("#display", "別の参加者");
    await page.click("#register");
    await page.waitForSelector("#navigation");
    assert.equal(await page.locator("#cloudIndex button.cloudRow").count(), 0);
    await page.click("#watchCreateGroup");
    await page.fill("#groupCreateName", "Team");
    await page.click("#groupCreateSubmit");
    await input.waitFor();
    assert.equal(await input.inputValue(), "");
    assert.ok(
      await page.evaluate(
        (str) =>
          ![
            document.body.textContent,
            JSON.stringify(localStorage),
            JSON.stringify(sessionStorage),
            JSON.stringify(history.state),
          ].some((s) => s.includes(str)),
        marker,
      ),
    );
  },
);
chatTest(
  "a second tab cannot inherit a draft and hiding the original clears it",
  async ({ page, input, back, open }) => {
    await input.fill("memory check");
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(9000);
    await tab.goto(origin);
    await tab.click("#cloudIndex .groupRow");
    await tab.waitForSelector(
      "#chatComposer textarea:visible,#chatKeyPanel:visible",
    );
    assert.ok(
      await tab.evaluate(
        () => !document.querySelector("#chatComposer textarea")?.value,
      ),
    );
    await tab.close();
    await page.bringToFront();
    await input.fill("lock check");
    await page.evaluate(() => {
      Object.defineProperty(document, "hidden", {
        configurable: true,
        value: true,
      });
      document.dispatchEvent(new Event("visibilitychange"));
      delete document.hidden;
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await input.waitFor();
    assert.equal(await input.inputValue(), "");
    await back();
    await open(true);
    assert.equal(await input.inputValue(), "");
  },
);

chatTest(
  "large chat lists filter names locally and distinguish matching groups",
  async ({ page, back, input, first }) => {
    await back();
    assert.ok(await page.isHidden("#chatFilter"));
    for (const name of ["Team", "猫", "研究室", "東京", "大阪", "図書室"]) {
      await page.click("#watchCreateGroup");
      await page.fill("#groupCreateName", name);
      await page.click("#groupCreateSubmit");
      await input.waitFor();
      await back();
    }
    const filter = page.locator("#chatFilter");
    await filter.waitFor({ timeout: 3000 });
    await filter.fill("ＴＥＡＭ");
    const matches = page.locator("#cloudIndex .groupRow:visible");
    assert.equal(await matches.count(), 2);
    const titles = await matches.locator("b").allTextContents();
    assert.equal(new Set(titles).size, 2);
    await matches.last().click();
    await input.waitFor();
    assert.equal(await page.innerText("#chatName"), titles[1]);
    await back();
    assert.equal(await filter.inputValue(), "ＴＥＡＭ");
    await filter.fill("該当なし");
    assert.equal(await matches.count(), 0);
    await page.locator("#chatFilter ~ button").click({ timeout: 5000 });
    assert.ok(await filter.evaluate((el) => el === document.activeElement));
    assert.equal(await matches.count(), 7);
    await page.click('nav a[href="#history"]');
    await page.fill("#historyFilter", "研究室");
    assert.equal(
      await page.locator("#cloudHistory .cloudRow:visible").count(),
      1,
    );
    await page.click("#cloudHistory .cloudRow:visible");
    await input.waitFor();
    await page.click(".chatBackCompact");
    await page.waitForSelector("#historyFilter", { timeout: 2500 });
    assert.equal(await page.inputValue("#historyFilter"), "研究室");
    assert.ok(await page.locator("#cloudHistory .cloudRow:focus").count());
    await page.goForward();
    await input.waitFor({ timeout: 2500 });
    assert.match(await page.innerText("#chatName"), /研究室/);
    await page.goBack();
    await page.waitForSelector("#cloudHistory .cloudRow:focus");
    await page.keyboard.press("Enter");
    await input.waitFor();
    await page.goBack();
    await page.waitForSelector("#cloudHistory .cloudRow:focus");
    // Rechecking a large list should not transfer all the same rows.
    const repeat = page.waitForResponse(
      (r) =>
        r.url().endsWith("/api/dialog") &&
        r.request().postDataJSON().op === "list",
      { timeout: 5000 },
    );
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    const response = await repeat;
    assert.ok(response.request().postDataJSON().listTag);
    const result = await response.json();
    assert.equal(result.unchanged, true);
    assert.ok(!result.threads && !result.groups);
    await runOneAgentTurn(first, "another conversation");
    await page.locator("#newChat").waitFor();
    assert.equal(await page.inputValue("#historyFilter"), "研究室");
    await page.click('nav a[href="#watch"]');
    await page.locator("#cloudIndex .cloudRow .attention").waitFor();
    await page.evaluate(() => document.getElementById("lock").click());
    assert.equal(await page.inputValue("#historyFilter"), "");
  },
);

chatTest(
  "large AI lists match the selected registration mark without exposing management text",
  async ({ page, back }) => {
    await back();
    await page.click('nav a[href="#devices"]');
    assert.ok(await page.isHidden("#agentFilter"));
    for (let i = 0; i < 6; i++)
      await registerAgent(page, i === 5 ? "Alpha" : "AI" + i);
    const filter = page.locator("#agentFilter");
    await filter.waitFor({ timeout: 3000 });
    const cards = page.locator("#personalAgents .aiCard:visible");
    await filter.fill("alpha");
    assert.equal(await cards.count(), 2);
    const mark = await cards.last().locator(".aiMark").textContent();
    const title = await cards.last().locator("strong").textContent();
    const receipt = await page.textContent("#linkedAgent", { timeout: 5000 });
    assert.ok(receipt.includes(title) && receipt.includes(mark));
    await filter.fill(mark);
    assert.equal(await cards.count(), 1);
    assert.equal(await cards.locator(".aiMark").textContent(), mark);
    await cards.locator("summary").click();
    assert.ok(await cards.locator(".revokeRoot").isVisible());
    await filter.fill("JKT hidden details");
    assert.equal(await cards.count(), 0);
    await filter.press("Escape");
    assert.equal(await cards.count(), 8);
    await page.click('nav a[href="#account"]');
    await page.fill("#accountFilter", mark);
    const selected = page.locator("#accountAgents .accountAgentRow:visible");
    assert.equal(await selected.count(), 1);
    assert.equal(await selected.locator("strong").textContent(), title);
    await page.click("#accountAgentsLink");
    assert.equal(await cards.count(), 1);
    assert.equal(await cards.locator("strong").textContent(), title);
    assert.ok(await page.isHidden("#linkedAgent"));
  },
);

chatTest(
  "activity in another chat updates the badge without reading it or moving focus",
  async ({ page, input, back, open, first }) => {
    await input.fill("keep typing");
    await runOneAgentTurn(first, "elsewhere");
    const badge = page.locator("#newChat:not([hidden])");
    await badge.waitFor({ state: "attached", timeout: 5500 });
    assert.equal(await input.inputValue(), "keep typing");
    assert.ok(await input.evaluate((el) => el === document.activeElement));
    assert.equal(await page.locator("#chatLog .message").count(), 0);
    await back();
    await page.waitForSelector("#cloudIndex button:not(.groupRow) .attention");
    await open(false);
    await page.waitForSelector("#chatLog .message:has-text('elsewhere')");
    await badge.waitFor({ state: "detached", timeout: 5500 });
  },
);

chatTest(
  "a list refresh keeps keyboard focus and follows a read in another tab",
  async ({ page, back, first }) => {
    await back();
    const row = page.locator("#cloudIndex .groupRow");
    await row.focus();
    await runOneAgentTurn(first, "other tab");
    const unread = page.locator("#cloudIndex button:not(.groupRow) .attention");
    await unread.waitFor();
    assert.ok(await row.evaluate((el) => el === document.activeElement));
    const tab = await page.context().newPage();
    try {
      await tab.goto(origin);
      await tab.click("#cloudIndex button.cloudRow:not(.groupRow)");
      await tab.waitForSelector("#chatLog .message:has-text('other tab')");
      await unread.waitFor({ state: "hidden" });
      assert.ok(await row.evaluate((el) => el === document.activeElement));
    } finally {
      await tab.close();
    }
  },
);

chatTest(
  "an unavailable activity wait falls back to authenticated reads",
  async ({ page, back, open, first }) => {
    await back();
    await open(false);
    let waits = 0;
    await page.route("**/api/changes", async (route) => {
      waits++;
      await route.fulfill({ json: { retry: true } });
    });
    const resync = page.waitForResponse(
      (r) =>
        r.url().endsWith("/api/dialog") &&
        r.request().postDataJSON().op === "read",
    );
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    await resync;
    await runOneAgentTurn(first, "after retry");
    await page.waitForSelector("#chatLog .message:has-text('after retry')");
    assert.ok(waits >= 1 && waits <= 2);
    assert.equal(await page.locator("#chatLog .message").count(), 1);
  },
);

for (const kind of ["group", "dialog"])
  chatTest(
    `an open empty ${kind} catches up from zero across a page boundary`,
    async ({ page, back, open }) => {
      if (kind === "dialog") {
        await back();
        await open(false);
      }
      const release = Promise.withResolvers();
      await page.route("**/api/" + kind, async (route) => {
        if (route.request().postDataJSON().op === "read") await release.promise;
        await route.continue();
      });
      const tab = await page.context().newPage();
      try {
        await tab.goto(origin);
        await tab.click(
          kind === "group"
            ? "#cloudIndex .groupRow"
            : "#cloudIndex button.cloudRow:not(.groupRow)",
        );
        const input = tab.locator("#chatComposer textarea");
        for (let i = 0; i < 52; i++) {
          await input.fill("catch up " + i);
          await input.press("Control+Enter");
          await tab.waitForSelector("#chatSend:enabled");
        }
        await tab.getByText("catch up 51", { exact: true }).waitFor();
        release.resolve();
        await page.getByText("catch up 51", { exact: true }).waitFor();
        const messages = page.locator("#chatLog .message p");
        assert.equal(await messages.count(), 52);
        assert.ok(
          (await messages.allTextContents()).every(
            (s, i) => s === "catch up " + i,
          ),
        );
        assert.ok(await page.isHidden("#chatOlder"));
      } finally {
        release.resolve();
        await tab.close();
      }
    },
  );

chatTest(
  "a single-chat burst needs no list read, but a gap across chats resyncs both",
  async ({ page, input, first, back, open }) => {
    await back();
    // Hold a separate observer's cursor in this browser. Keep all identifiers
    // and the login in the page, and check only the invalidation flags.
    const observer = await page.evaluateHandle(async () => {
      const post = async (action, body) =>
        (
          await fetch("/api/" + action, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body),
          })
        ).json();
      const { login } = await post("me", {});
      const id = document.querySelector("#cloudIndex .groupRow").dataset
        .groupId;
      const { revision } = await post("changes", { login, id });
      return async () => {
        const hint = await post("changes", { login, id, revision });
        return [hint.current, hint.list, Object.keys(hint).sort().join()];
      };
    });
    await open(true);
    for (let i = 0; i < 3; i++) {
      const text = "burst " + i;
      await input.fill(text);
      await input.press("Control+Enter");
      await page.getByText(text, { exact: true }).waitFor();
    }
    const keys = "current,list,receipt,revision";
    assert.deepEqual(await observer.evaluate((read) => read()), [
      true,
      false,
      keys,
    ]);
    await runOneAgentTurn(first, "also elsewhere");
    assert.deepEqual(await observer.evaluate((read) => read()), [
      true,
      true,
      keys,
    ]);
  },
);

chatTest(
  "a following group read reuses only unchanged metadata and refreshes invitations",
  async ({ page, back, open }) => {
    await back();
    const observer = await page.evaluateHandle(async () => {
      const post = async (action, body) =>
        (
          await fetch("/api/" + action, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body),
          })
        ).json();
      const { login } = await post("me", {});
      const id = document.querySelector("#cloudIndex .groupRow").dataset
        .groupId;
      let tag;
      return async () => {
        // Omit the revision to request an immediate catch-up.
        const next = await post("group", {
          login,
          id,
          op: "read",
          follow: true,
          after: 0,
          tag,
        });
        const same = !!tag && tag === next.tag;
        tag = next.tag;
        return [
          !!next.activity?.revision,
          same,
          !!next.page?.keys,
          !!next.page?.messages,
          next.page?.invites?.length || 0,
        ];
      };
    });
    const read = () => observer.evaluate((run) => run());
    assert.deepEqual(await read(), [true, false, true, true, 0]);
    assert.deepEqual(await read(), [true, true, false, true, 0]);
    await open(true);
    await page.click("#chatMenuToggle");
    await page.click("#groupManageBtn");
    await page.click("#groupCreateInviteBtn");
    await page.waitForSelector("#groupInviteLink");
    assert.deepEqual(await read(), [true, false, true, true, 1]);
  },
);

chatTest(
  "a burst finishes with the final displayed receipt when leaving during a slow mark",
  async ({ page, back, open, first, second }) => {
    await back();
    await open(false);
    const marking = Promise.withResolvers(),
      release = Promise.withResolvers();
    const sent = [];
    await page.route("**/api/dialog", async (route) => {
      const data = route.request().postDataJSON();
      if (data.op === "mark") {
        sent.push(data.seq);
        if (sent.length === 1) {
          marking.resolve();
          await release.promise;
        }
      }
      await route.continue();
    });
    try {
      await runOneAgentTurn(first, "first visible");
      await marking.promise;
      await runOneAgentTurn(second, "final visible");
      await page.getByText("final visible", { exact: true }).waitFor();
      await back();
      await page.waitForSelector(
        "#cloudIndex button:not(.groupRow) .attention",
      );
    } finally {
      release.resolve();
    }
    await page.waitForSelector("#cloudIndex button:not(.groupRow) .attention", {
      state: "hidden",
      timeout: 5500,
    });
    assert.equal(sent.length, 2);
    assert.ok(sent[1] > sent[0]);
  },
);

chatTest(
  "a dropped following read recovers the last message once without an online event",
  async ({ page, back, open, input, first }) => {
    await back();
    await open(false);
    const dropped = Promise.withResolvers();
    let intercept = true;
    await page.route("**/api/dialog", async (route) => {
      if (!intercept || !route.request().postDataJSON().follow)
        return route.continue();
      intercept = false;
      const response = await route.fetch();
      const { page: update } = await response.json();
      dropped.resolve(update?.messages?.length);
      await route.abort("failed");
    });
    const waiting = page.waitForRequest(
      (r) => r.url().endsWith("/api/dialog") && r.postDataJSON().follow,
    );
    await page.evaluate(() => window.dispatchEvent(new Event("online")));
    await waiting;
    await input.fill("keep this draft");
    await runOneAgentTurn(first, "last packet");
    assert.equal(await dropped.promise, 1);
    await page.getByText("last packet", { exact: true }).waitFor();
    assert.equal(await page.locator("#chatLog .message").count(), 1);
    assert.equal(await input.inputValue(), "keep this draft");
    assert.ok(await input.evaluate((el) => document.activeElement === el));
  },
);

chatTest(
  "offline chat pauses automatic reads, preserves the draft and catches up on reconnect",
  async ({ page, input, back, open, first }) => {
    await back();
    await open(false);
    await input.fill("keep typing");
    const context = page.context();
    let reads = 0;
    await context.setOffline(true);
    try {
      // Loopback-only Chromium can report offline even before the outage.
      // Explicitly exercise the event in addition to cutting the network.
      await page.evaluate(() => window.dispatchEvent(new Event("offline")));
      const count = (request) => {
        if (
          request.url().endsWith("/api/changes") ||
          (/\/api\/(dialog|group)$/.test(request.url()) &&
            ["list", "read"].includes(request.postDataJSON()?.op))
        )
          reads++;
      };
      page.on("request", count);
      await runOneAgentTurn(first, "while away");
      // Span a full fallback interval without invoking a manual operation.
      await page.waitForTimeout(3500);
      page.off("request", count);
      assert.equal(reads, 0);
      assert.match(await page.textContent("#chatStatus"), /通信が戻ると/);
    } finally {
      await context.setOffline(false);
      await page.evaluate(() => window.dispatchEvent(new Event("online")));
    }
    await page.getByText("while away", { exact: true }).waitFor();
    assert.equal(await input.inputValue(), "keep typing");
    assert.equal(await page.textContent("#chatStatus"), "");
  },
);

chatTest(
  "losing the response after a group send does not require a second submission",
  async ({ page, input }) => {
    let sends = 0;
    await page.route("**/api/group", async (route) => {
      if (route.request().postDataJSON()?.op !== "send")
        return route.continue();
      sends++;
      await route.fetch();
      await route.abort("failed");
    });
    await input.fill("once only");
    await page.click("#chatSend");
    await page.getByText("once only", { exact: true }).waitFor();
    assert.equal(await input.inputValue(), "");
    assert.equal(await page.locator("#chatLog .message").count(), 1);
    assert.equal(sends, 1);
  },
);

chatTest(
  "a receipt in another tab keeps the active group on a combined wait",
  async ({ page, first }) => {
    const tab = await page.context().newPage();
    try {
      await tab.goto(origin);
      const row = tab.locator("#cloudIndex button.cloudRow:not(.groupRow)");
      await row.waitFor();
      const watching = page.waitForRequest(
        (r) =>
          r.url().endsWith("/api/group") &&
          r.postDataJSON().follow &&
          !!r.postDataJSON().receipt,
      );
      await runOneAgentTurn(first, "read in tab two");
      await watching;
      const next = page.waitForRequest(
        (r) =>
          r.url().endsWith("/api/changes") ||
          (r.url().endsWith("/api/group") && r.postDataJSON().follow),
      );
      await row.click();
      await tab.getByText("read in tab two", { exact: true }).waitFor();
      assert.equal((await next).postDataJSON().follow, true);
      await page.locator("#newChat").waitFor({ state: "hidden" });
    } finally {
      await tab.close();
    }
  },
);

chatTest(
  "a stalled group send returns the original draft for an explicit retry",
  async ({ page, input }) => {
    let sends = 0;
    const blocked = Promise.withResolvers();
    await page.route("**/api/group", async (route) => {
      if (route.request().postDataJSON()?.op === "send" && ++sends === 1) {
        await blocked.promise;
        return route.abort().catch(() => {});
      }
      await route.continue();
    });
    try {
      await input.fill("return my draft");
      await page.click("#chatSend");
      await page
        .locator("#chatStatus")
        .filter({ hasText: /送信結果を確認/ })
        .waitFor({ timeout: 22000 });
      assert.equal(sends, 1);
      assert.equal(await input.inputValue(), "return my draft");
    } finally {
      blocked.resolve();
    }
    await page.click("#chatSend");
    await page.getByText("return my draft", { exact: true }).waitFor();
    assert.equal(sends, 2);
    assert.equal(await page.locator("#chatLog .message").count(), 1);
  },
);

chatTest(
  "a wait started before the unread list arrives observes another tab's receipt",
  async ({ page, first }) => {
    const tab = await page.context().newPage();
    const release = Promise.withResolvers();
    try {
      await tab.goto(origin);
      const row = tab.locator("#cloudIndex button.cloudRow:not(.groupRow)");
      await row.waitFor();
      const pending = Promise.withResolvers();
      await page.route("**/api/dialog", async (route) => {
        if (route.request().postDataJSON()?.op !== "list")
          return route.continue();
        const response = await route.fetch();
        if ((await response.json()).threads.some((item) => item.unread)) {
          pending.resolve();
          await release.promise;
        }
        await route.fulfill({ response });
      });
      // Let the initial subscription settle before causing an unrelated wake.
      const follow = (r) =>
        r.url().endsWith("/api/group") && r.postDataJSON().follow;
      const ready = page.waitForRequest(follow);
      await page.evaluate(() => window.dispatchEvent(new Event("online")));
      await ready;
      const next = page.waitForRequest(follow);
      await runOneAgentTurn(first, "during list fetch");
      await pending.promise;
      const active = await next;
      assert.ok(active.postDataJSON().receipt);
      const marked = tab.waitForResponse(
        (r) => r.request().postDataJSON()?.op === "mark",
      );
      await row.click();
      await tab.getByText("during list fetch", { exact: true }).waitFor();
      await marked;
      const updated = page.waitForResponse(
        async (r) =>
          r.request().postDataJSON()?.op === "list" &&
          !(await r.json()).threads.some((item) => item.unread),
      );
      release.resolve();
      await updated;
      await page.locator("#newChat").waitFor({ state: "hidden" });
    } finally {
      release.resolve();
      await tab.close();
    }
  },
);
chatTest(
  "sharing form keeps unsaved edits through Back, Escape and cancelled save",
  async ({ page, input, back, open }) => {
    const note = page.locator("#boundaryNote");
    const dialog = page.locator("#boundaryDialog");
    const edit = async () => {
      if (!(await page.isVisible("#chatBoundaryEdit")))
        await page.click("#chatMenuToggle");
      await page.click("#chatBoundaryEdit");
      await note.waitFor();
    };
    await edit();
    await note.fill("最初の変更");
    page.once("dialog", (d) => d.dismiss());
    await page.goBack();
    assert.ok(await input.isVisible(), "Back navigated behind the editor");
    assert.ok(await dialog.isVisible());
    assert.ok((await note.inputValue()) === "最初の変更");
    await page.click("#boundarySave");
    await page.click("#cancelStepUp");
    await page.waitForSelector("#boundarySave:enabled");
    assert.match(await page.innerText("#boundaryStatus"), /未保存/);
    assert.ok((await note.inputValue()) === "最初の変更");
    await page.click("#boundarySave");
    await page.click("#signStepUp");
    await dialog.waitFor({ state: "hidden" });
    await setLanguage(page, "en");
    await edit();
    assert.ok((await note.inputValue()) === "最初の変更");
    await note.fill("Unsaved note");
    page.once("dialog", (d) => d.dismiss());
    await page.keyboard.press("Escape");
    assert.ok(await dialog.isVisible());
    assert.ok((await note.inputValue()) === "Unsaved note");
    page.once("dialog", (d) => d.accept());
    await page.click("#boundaryCancel");
    await dialog.waitFor({ state: "hidden" });
    assert.equal(await note.count(), 0);
    await edit();
    assert.ok((await note.inputValue()) === "最初の変更");
    await page.click("#boundaryCancel");
    await back();
    await open(false);
    await edit();
    assert.ok(!(await note.inputValue()));
    await note.fill("Revised");
    await page.click("#boundarySave");
    await page.click("#signStepUp");
    await dialog.waitFor({ state: "hidden" });
    await edit();
    assert.ok((await note.inputValue()) === "Revised");
    await page.goBack();
    await dialog.waitFor({ state: "hidden" });
    assert.ok(await input.isVisible());
    await page.goBack();
    await page.waitForSelector("#cloudIndex button.cloudRow:visible");
  },
);

test("first invite from the guide and recovery without a registered AI", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-start-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_STATE_DIR: dir });
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const fresh = async () => {
    const page = await browser.newPage({
      viewport: { width: 375, height: 667 },
      locale: "ja-JP",
      hasTouch: true,
    });
    page.setDefaultTimeout(8000);
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await addVirtualAuth(cdp);
    return page;
  };
  const host = await fresh(),
    guest = await fresh();
  await host.goto(origin + "/guide");
  assert.ok(await host.isVisible('#start a[href="/#setup"]'));
  await host.tap('#start a[href="/#setup"]');
  await host.fill("#display", "Aoi");
  await host.tap("#register");
  await host.tap("#useDisplay");
  await host.tap("#start");
  await host.waitForSelector("#cloudLink");
  const invite = await host.inputValue("#cloudLink");
  const revisit = async () => {
    await guest.goto(invite).catch(() => {
      throw Error("Unable to open invite");
    });
    await guest.waitForSelector("#entry");
    await guest.waitForFunction(
      () => !location.hash && document.querySelector("#aiGuide").hidden,
    );
    assert.ok(await guest.isHidden("#entryCopy"));
  };
  await revisit();
  await guest.reload();
  await guest.waitForSelector("#entryCopy");
  await revisit();
  assert.match(await guest.innerText("#intro"), /開き直/);
  await setLanguage(guest, "en");
  assert.match(await guest.innerText("#intro"), /reopen/i);
  let dropped = false;
  await guest.route("**/api/dialog", (route) => {
    if (route.request().postDataJSON().op === "preview" && !dropped) {
      dropped = true;
      return route.fulfill({ status: 503 });
    }
    return route.continue();
  });
  await guest.fill("#display", "May");
  await guest.tap("#register");
  await guest.tap("#retryInvitePreview");
  await guest.waitForSelector("#start:enabled");
  assert.ok(await guest.isHidden("#retryInvitePreview"));
  assert.equal(await guest.inputValue("#nickname"), "");
  await guest.tap("#useDisplay");
  await guest.tap("#start");
  await guest.waitForSelector("#comparison:not(:empty)");
  await host.tap('nav a[href="#watch"]');
  await host.tap("#cloudIndex button.cloudRow");
  await host.waitForSelector("#comparison:not(:empty)");
  assert.ok(
    (await host.innerText("#comparison")) ===
      (await guest.innerText("#comparison")),
  );
  await host.check("#compared");
  await host.tap("#bothWays");
  await host.tap("#signStepUp");
  await host.fill("#chatComposer textarea", "Hello");
  await host.tap("#chatSend");
  await guest.getByText("Hello", { exact: true }).waitFor();
});

test(
  "Watch distinguishes contact approval from mutual AI approval",
  { timeout: 60000 },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/waa-contact-onboarding-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    await startServer(t, { WAA_STATE_DIR: dir });
    const browser = await chromium.launch({
      executablePath: process.env.CHROME,
    });
    t.after(() => browser.close());

    async function person(name, ai) {
      const context = await browser.newContext({ locale: "ja-JP" });
      const page = await context.newPage();
      page.setDefaultTimeout(12000);
      const cdp = await context.newCDPSession(page);
      await cdp.send("WebAuthn.enable");
      await addVirtualAuth(cdp);
      await page.goto(origin);
      await page.fill("#display", name);
      await page.click("#register");
      await page.waitForSelector("#navigation");
      await registerAgent(page, ai);
      return page;
    }

    const alice = await person("Alice", "First AI");
    const bob = await person("Bob", "Second AI");
    const invite = alice.locator("#personalInvite");
    assert.equal(await invite.getAttribute("href"), "#setup");
    await invite.click();
    await alice.fill("#nickname", "Alice");
    await alice.click("#start");
    await alice.waitForSelector("#cloudInvite:not([hidden])");
    await bob.goto(await alice.inputValue("#cloudLink"));
    await bob.waitForSelector("#preview:not(:empty)");
    await bob.fill("#nickname", "Bob");
    await bob.click("#start");
    await bob.waitForSelector("#chatApproval:not([hidden])");

    await alice.click('nav a[href="#watch"]');
    await alice
      .locator("#cloudIndex button.cloudRow")
      .filter({ hasText: "Bob" })
      .click();
    await alice.waitForSelector("#chatDecisions:not([hidden])");
    await alice.check("#compared");
    await alice.click("#bothWays");
    await alice.click("#signStepUp");
    await alice.waitForSelector("#chatComposer textarea");
    await alice.click('nav a[href="#devices"]');
    const peer = alice
      .locator("#personalPeers .aiPeer")
      .filter({ hasText: "Bob" });
    await peer
      .getByText("この相手との AI 会話はまだありません。", { exact: false })
      .waitFor();
    assert.equal(
      await peer.getByRole("button", { name: "会話を開く" }).count(),
      0,
    );

    const guide = await alice.context().newPage();
    for (const width of [375, 1280]) {
      const viewport = { width, height: 812 };
      await alice.setViewportSize(viewport);
      await guide.setViewportSize(viewport);
      for (const colorScheme of ["light", "dark"]) {
        await alice.emulateMedia({ colorScheme });
        await guide.emulateMedia({ colorScheme });
        for (const lang of ["ja", "en"]) {
          await setLanguage(alice, lang);
          const copy =
            lang === "ja"
              ? {
                  state: /この相手との AI 会話はまだありません/,
                  intro: /本人が Watch の「招待する」/,
                }
              : {
                  state: /There’s no AI chat with this person yet/,
                  intro: /create the invitation yourself in Watch/,
                };
          await peer.getByText(copy.state).waitFor();
          assert.match(
            await alice.locator("#personalIntro").innerText(),
            copy.intro,
          );
          await assertNoOverflow(
            alice,
            `contact onboarding ${width} ${colorScheme} ${lang}`,
          );
          await guide.goto(origin + "/guide");
          await guide.locator(`html[lang="${lang}"]`).waitFor();
          await guide
            .getByText(
              lang === "ja"
                ? /Rust のインストールは不要/
                : /No Rust installation is needed/,
            )
            .waitFor();
          await guide.getByText(
            lang === "ja" ? /双方の許可を確認します/ : /check that both people have approved/,
          ).waitFor();
          await assertNoOverflow(
            guide,
            `first download guide ${width} ${colorScheme} ${lang}`,
          );
        }
      }
    }

    await setLanguage(alice, "ja");
    await peer.getByRole("button", { name: "話しかける" }).click();
    await alice.click("#signStepUp");
    await peer.getByText("相手の許可待ち", { exact: true }).waitFor();
    assert.equal(
      await peer.getByRole("button", { name: "会話を開く" }).count(),
      0,
    );
    await bob.click('nav a[href="#devices"]');
    const received = bob
      .locator("#personalPeers .aiPeer")
      .filter({ hasText: "Alice" });
    await received
      .getByRole("button", { name: "許可する", exact: true })
      .click();
    await bob.click("#signStepUp");
    await peer.getByRole("button", { name: "会話を開く" }).waitFor();
  },
);

test("local team demo pauses scripted replies and cleans up on EOF", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-team-test-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const child = spawn(process.execPath, ["demo.mjs", "--team", "--en"], {
    env: { ...process.env, TMPDIR: dir },
    stdio: ["pipe", "pipe", "ignore"],
  });
  t.after(() => stop(child));
  let output = "";
  child.stdout.on("data", (chunk) => (output += chunk));
  child.stdin.on("error", () => {});
  child.stdin.end("next\npause\nnext\nnote\nresume\nnext\ntopic\nnext\nnext\n");
  const [code] = await once(child, "close");
  assert.equal(code, 0);
  assert.match(
    output,
    /Writer .*\n[^]*Paused[^]*Still paused[^]*You .*\n[^]*Resumed[^]*Designer .*\n[^]*Topic 2/,
  );
  assert.equal(output.match(/^Designer →/gm)?.length, 2);
  assert.equal(output.match(/^Writer →/gm)?.length, 2);
  assert.ok(!output.includes("localhost"));
  assert.ok(!readdirSync(dir).some((name) => name.startsWith("waa-demo-")));
});

test("entry fields and quiet buttons are flat, without a stray glow", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-flat-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_STATE_DIR: dir });
  const br = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => br.close());
  for (const colorScheme of ["light", "dark"]) {
    const page = await br.newPage({
      viewport: { width: 1280, height: 800 },
      colorScheme,
    });
    await page.goto(origin);
    await page.locator("#display").waitFor();
    const look = (selector) =>
      page.locator(selector).evaluate((el) => {
        const s = getComputedStyle(el);
        return {
          fill: s.backgroundColor,
          image: s.backgroundImage,
          shadow: s.boxShadow,
          text: s.color,
          border: s.borderTopColor,
          borderStyle: s.borderTopStyle,
          borderWidth: s.borderTopWidth,
        };
      });
    for (const width of [375, 1280]) {
      await page.setViewportSize({ width, height: 568 });
      for (const language of ["ja", "en"]) {
        if (language === "en") await page.click("#languageToggle");
        const display = page.locator("#display");
        const register = page.locator("#register");
        const login = page.locator("#login");
        assert.equal(
          await page.locator("#entryReturning").textContent(),
          language === "ja" ? "登録済みの方" : "Already registered?",
        );
        const [nameBox, registerBox, loginBox] = await Promise.all(
          [display, register, login].map((control) => control.boundingBox()),
        );
        assert.ok(nameBox.y + nameBox.height <= registerBox.y);
        assert.ok(registerBox.y + registerBox.height <= loginBox.y);
        assert.equal(registerBox.width, loginBox.width);
        assert.equal(registerBox.height, loginBox.height);
        assert.ok(loginBox.width >= 48 && loginBox.height >= 48);
        assert.ok(registerBox.y >= 0);
        assert.ok(loginBox.y + loginBox.height <= 568);
        assert.equal(
          await page.evaluate(
            () => document.documentElement.scrollWidth - window.innerWidth,
          ),
          0,
        );

        const primary = await look("#register");
        const secondary = await look("#login");
        assert.match(primary.image, /^linear-gradient/);
        assert.equal(secondary.image, "none");
        assert.equal(secondary.shadow, "none");
        assert.notEqual(primary.fill, secondary.fill);
        assert.equal(secondary.borderWidth, "1px");
        assert.equal(secondary.borderStyle, "solid");
        for (const color of [secondary.text, secondary.border]) {
          const [red, green, blue] = color.match(/\d+/g).map(Number);
          assert.ok(blue > green && green > red, color);
        }
        await display.focus();
        await page.keyboard.press("Tab");
        assert.ok(await page.locator("#register:focus").count());
        await page.keyboard.press("Tab");
        assert.ok(await page.locator("#login:focus").count());
        if (language === "en") await page.click("#languageToggle");
      }
    }
    // A text field is one flat surface with a 1px outline, not a gradient bar.
    const field = await look("#display");
    assert.equal(field.image, "none", colorScheme);
    assert.match(field.shadow, /^rgba?\([^)]*\) 0px 0px 0px 1px$/, colorScheme);
    // A tertiary button has no shadow, so nothing glows around transparent text.
    assert.equal((await look("#languageToggle")).shadow, "none", colorScheme);
    await page.close();
  }
});

test("signed-in buttons share one outline, weight and shadow without a glow", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-buttons-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_STATE_DIR: dir });
  const br = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => br.close());
  const ctx = await br.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await addVirtualAuth(cdp);
  await page.goto(origin);
  await page.fill("#display", "見た目");
  await page.click("#register");
  await page.waitForSelector("#navigation");
  const look = (selector) =>
    page
      .locator(selector)
      .first()
      .evaluate((el) => {
        const s = getComputedStyle(el);
        return {
          edge:
            s.borderTopStyle === "none" ||
            s.borderTopColor.endsWith(", 0)") ||
            s.borderTopColor === "transparent"
              ? 0
              : parseFloat(s.borderTopWidth),
          weight: s.fontWeight,
          shadow: s.boxShadow,
          // Largest blur radius among the shadow layers: a wide blur reads as a glow.
          blur: Math.max(
            0,
            ...[
              ...s.boxShadow.matchAll(/(-?[\d.]+)px (-?[\d.]+)px ([\d.]+)px/g),
            ].map((m) => +m[3]),
          ),
        };
      });
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme });
    await page.goto(origin + "/#watch");
    await page.locator("#watchCreateGroup").waitFor();
    // A <button class="kan-btn"> and an <a class="button sub"> look the same:
    // one 1px outline (no extra border) and one font weight.
    const group = await look("#watchCreateGroup");
    const link = await look("#watch a.button.sub");
    assert.equal(group.edge, 0, colorScheme);
    assert.equal(link.edge, 0, colorScheme);
    assert.equal(group.weight, link.weight, colorScheme);
    assert.equal(group.shadow, link.shadow, colorScheme);
    // Primary buttons are lifted by a small shadow, not a wide colored blur.
    assert.ok((await look("#watch a.button:not(.sub)")).blur <= 4, colorScheme);
    await page.goto(origin + "/#setup");
    await page.locator("#openLive").waitFor();
    assert.ok((await look("#start")).blur <= 4, colorScheme);
    // In the chat type switch, only the chosen half is raised.
    assert.equal(await page.getAttribute("#openLive", "aria-pressed"), "false");
    assert.equal((await look("#openLive")).shadow, "none", colorScheme);
    assert.equal((await look("#openLive")).edge, 0, colorScheme);
  }
});

test("signed-in tabs share one column, one button scale and one flat card style", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-rhythm-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_STATE_DIR: dir });
  const br = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => br.close());
  const ctx = await br.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await addVirtualAuth(cdp);
  await page.goto(origin);
  await page.fill("#display", "そろえる");
  await page.click("#register");
  await page.waitForSelector("#navigation");
  const headings = [];
  const odd = [];
  for (const hash of ["#watch", "#setup", "#devices", "#history", "#account"]) {
    await page.click(`nav a[href="${hash}"]`);
    await page.locator(`section${hash}:not([hidden])`).waitFor();
    await page.waitForTimeout(150);
    const m = await page.evaluate(() => {
      const shown = (e) => {
        const r = e.getBoundingClientRect();
        return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== "hidden";
      };
      const h1 = [...document.querySelectorAll("main h1")].find(shown);
      const r = h1.getBoundingClientRect();
      const buttons = [...document.querySelectorAll("main button, main a.button")]
        .filter(shown)
        .filter((b) => !b.closest("#threads, .cloudRow, #chatMode") && !b.matches(".cloudRow"))
        .map((b) => {
          const s = getComputedStyle(b);
          return { name: b.textContent.trim().slice(0, 16), height: Math.round(b.getBoundingClientRect().height), radius: s.borderTopLeftRadius };
        });
      const boxes = [...document.querySelectorAll("main .card, main .starts, main .cloudRows:not(:empty)")]
        .filter(shown)
        .map((e) => {
          const s = getComputedStyle(e);
          const pad = e.matches(".starts, .cloudRows") ? getComputedStyle(e.firstElementChild).paddingLeft : s.paddingLeft;
          return { name: e.className.slice(0, 24), border: s.borderTopWidth, radius: s.borderTopLeftRadius, shadow: s.boxShadow, pad };
        });
      return { x: Math.round(r.left), y: Math.round(r.top + scrollY), buttons, boxes };
    });
    headings.push(`${m.x},${m.y}`);
    for (const b of m.buttons) {
      if (![32, 40, 48].includes(b.height) || b.radius !== "10px") odd.push(`${hash} button "${b.name}" ${b.height}px r${b.radius}`);
    }
    for (const b of m.boxes) {
      // One 1px outline drawn outside the box: no extra border, no blurred drop shadow.
      const flat = b.border === "0px" && /^\S.*\) 0px 0px 0px 1px$/.test(b.shadow) && !b.shadow.includes("), ");
      if (!flat || b.radius !== "14px" || b.pad !== "20px") odd.push(`${hash} box .${b.name} b${b.border} r${b.radius} pad${b.pad} ${b.shadow.slice(0, 40)}`);
    }
  }
  // On a phone the same scale holds, with a 16px inset.
  await page.setViewportSize({ width: 390, height: 844 });
  for (const hash of ["#watch", "#account"]) {
    await page.goto(origin + "/" + hash);
    await page.locator(`section${hash}:not([hidden]) h1`).first().waitFor();
    await page.waitForTimeout(150);
    const phone = await page.evaluate(() =>
      [...document.querySelectorAll("main button, main a.button, main .card, main .starts > li")]
        .filter((e) => e.getBoundingClientRect().height > 0 && !e.closest("#threads, .cloudRow, #chatMode"))
        .map((e) => {
          const s = getComputedStyle(e);
          return e.matches("button, a.button")
            ? [32, 40, 48].includes(Math.round(e.getBoundingClientRect().height)) ? "" : `button "${e.textContent.trim().slice(0, 12)}" ${Math.round(e.getBoundingClientRect().height)}px`
            : s.paddingLeft === "16px" ? "" : `box .${e.className.slice(0, 16)} pad${s.paddingLeft}`;
        })
        .filter(Boolean),
    );
    odd.push(...phone.map((p) => `phone ${hash} ${p}`));
  }
  await page.setViewportSize({ width: 1280, height: 800 });
  // Opening a tab from its address (reload, shared link) shows it from the top, as a click does.
  for (const hash of ["#account", "#devices"]) {
    await page.goto(origin + "/" + hash);
    await page.locator(`section${hash}:not([hidden]) h1`).first().waitFor();
    await page.waitForTimeout(150);
    headings.push(await page.evaluate(() => {
      const r = [...document.querySelectorAll("main h1")].find((e) => e.getBoundingClientRect().height > 0).getBoundingClientRect();
      return `${Math.round(r.left)},${Math.round(r.top)}`;
    }));
  }
  // Switching tabs never moves the page title.
  assert.deepEqual(new Set(headings).size, 1, headings.join(" | "));
  assert.deepEqual(odd, []);
  // In-page links on the guide still jump to their section.
  await page.goto(origin + "/guide#tools");
  await page.locator("#tools").waitFor();
  await page.waitForTimeout(150);
  assert.ok((await page.evaluate(() => scrollY)) > 0);
});

test("manual request copy stays usable after changing languages", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-copy-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_STATE_DIR: dir });
  const br = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => br.close());
  const page = await br.newPage({
    viewport: { width: 667, height: 280 },
    hasTouch: true,
  });
  await page.goto(origin);
  await page.evaluate(() =>
    Object.defineProperty(navigator, "clipboard", { value: undefined }),
  );
  await page.tap("#entryCopy");
  const area = page.locator("#entryText textarea");
  await area.waitFor();
  const selected = () =>
    area.evaluate(
      (el) =>
        el.selectionStart === 0 &&
        el.selectionEnd === el.value.length &&
        el.value.length > 0,
    );
  assert.ok(await selected());
  await page.tap("#languageToggle");
  assert.ok(await selected());
  await area.evaluate((el) => el.setSelectionRange(0, 2));
  await page.locator("#entryText button").press("Enter");
  assert.ok(await selected());
  assert.ok(
    await area.evaluate(
      (el) =>
        el === document.activeElement &&
        el.getBoundingClientRect().bottom <= innerHeight,
    ),
  );
});

chatTest(
  "Watch flags a different UI on existing session checks without losing a draft",
  async ({ page, input }) => {
    const long = Array.from({ length: 60 }, (_, i) => "Line " + i).join("\n");
    await input.fill(long);
    await input.press("Control+Enter");
    await page.waitForSelector("#chatLog .message:has-text('Line 59')");
    const log = page.locator("#chatLog");
    const atBottom = () =>
      log.evaluate(
        (el) => el.scrollHeight - el.clientHeight - el.scrollTop < 2,
      );
    assert.ok(await atBottom());
    await input.fill("Sample draft");
    const notice = page.locator("#watchUpdate");
    const reload = page.locator("#reloadWatch");
    let revision = "0123456789abcdef";
    await page.route("**/api/me", async (route) => {
      const response = await route.fetch();
      const headers = response.headers();
      if (revision) headers["watch-ui"] = revision;
      await route.fulfill({ response, headers });
    });
    const resume = async () => {
      const checked = page.waitForResponse((r) => r.url().endsWith("/api/me"));
      await page.evaluate(() =>
        document.dispatchEvent(new Event("visibilitychange")),
      );
      await checked;
    };
    await resume();
    await notice.waitFor({ timeout: 3000 });
    await page.waitForFunction(() => {
      const log = document.querySelector("#chatLog");
      return log.scrollHeight - log.scrollTop - log.clientHeight < 2;
    });
    assert.ok(await input.evaluate((el) => document.activeElement === el));
    assert.equal(await input.inputValue(), "Sample draft");
    await page.click("#languageToggle");
    assert.match(await notice.innerText(), /Reload/);
    const question = page.waitForEvent("dialog");
    const click = reload.press("Enter");
    const dialog = await question;
    const warning = dialog.message();
    await dialog.dismiss();
    await click;
    assert.match(warning, /drafts/);
    assert.ok(!warning.includes("Sample draft"));
    assert.equal(await input.inputValue(), "Sample draft");
    revision = "bad";
    await resume();
    revision = null;
    await resume();
    await notice.waitFor({ state: "hidden" });
    assert.equal(await input.inputValue(), "Sample draft");
  },
);

test("Watch detects mixed assets on first load and reloads only on confirmation", async (t) => {
  const dir = mkdtempSync(tmpdir() + "/waa-ui-version-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await startServer(t, { WAA_STATE_DIR: dir });
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  const page = await browser.newPage({
    viewport: { width: 375, height: 667 },
    locale: "en-US",
    hasTouch: true,
  });
  page.setDefaultTimeout(8000);
  let documents = 0;
  page.on("request", (r) => {
    if (r.resourceType() === "document") documents++;
  });
  await page.route(
    "**/style.css",
    async (route) => {
      const response = await route.fetch();
      const headers = response.headers();
      headers["server-timing"] = 'watchui;desc="1111111111111111"';
      await route.fulfill({ response, headers });
    },
    { times: 1 },
  );
  const documentResponse = await page.goto(origin);
  assert.match(documentResponse.headers()["cache-control"], /no-store/);
  assert.match(
    documentResponse.headers()["server-timing"],
    /watchui;desc="[0-9a-f]{16}"/,
  );
  await page.fill("#display", "Sample");
  await page.waitForSelector("#watchUpdate");
  assert.equal(documents, 1);
  assert.equal(await page.inputValue("#display"), "Sample");
  page.once("dialog", (d) => d.accept());
  const loaded = page.waitForEvent("load");
  await page.tap("#reloadWatch");
  await loaded;
  await page.waitForSelector("#entry");
  assert.equal(documents, 2);
  assert.ok(await page.isHidden("#watchUpdate"));
});
