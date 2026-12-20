import { retryOfflineDraft } from "./offline-test.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import {
  encode,
  identity,
  assistantIdentity,
  companionProof,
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

async function postCompanion(body) {
  const res = await fetch(origin + "/api/companion", {
    method: "POST",
    headers: { Origin: origin, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  assert.equal(
    res.status,
    200,
    "companion request failed: " + JSON.stringify(body),
  );
  return res.json();
}

async function companionCall(signer, body) {
  const { challenge } = await postCompanion({
    op: "challenge",
    pub: signer.pub,
  });
  const proof = await companionProof(origin, signer, challenge, body);
  return postCompanion(proof);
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
