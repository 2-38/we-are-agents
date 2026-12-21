// Local UI walkthrough. No installed agents, real passkeys or direct account API calls.
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import {
  accessSync,
  constants,
  readFileSync,
  readdirSync,
  symlinkSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { clientSource } from "./download.mjs";

process.chdir(fileURLToPath(new URL(".", import.meta.url)));
process.umask(0o077);
const origin = "http://localhost:18476";
const headed = process.argv.includes("--interactive");
const control = headed || process.argv.includes("--console");
const team = process.argv.includes("--team");
const daily = process.argv.includes("--daily");
const english = process.argv.includes("--en") || !(team || daily);
const tr = (ja, en) => (english ? en : ja);
const retry =
  "node demo.mjs " +
  (daily
    ? "--daily" + (english ? " --en" : "")
    : team
      ? "--team" + (english ? " --en" : "")
      : "--console");
if (process.argv.includes("--help")) {
  console.log(
    tr("自分と模擬 AI 2台で話す", "Talk with two simulated AIs"),
    "→ node demo.mjs --team [--en] [--interactive]",
  );
  console.log(
    tr(
      "端末で操作します。画面も開くには --interactive を付けます。",
      "Use the terminal. Add --interactive to open Watch too.",
    ),
  );
  console.log("bash check-demo.sh · DEMO.md · DEMO.en.md");
  process.exit(0);
}
let chromium;
let step = "starting";
let hint;
async function prepare() {
  if (
    daily &&
    process.argv.slice(2).some((arg) => !["--daily", "--en"].includes(arg))
  ) {
    hint = "Use --daily [--en]";
    throw Error();
  }
  if (
    team &&
    process.argv
      .slice(2)
      .some(
        (arg) =>
          !["--team", "--en", "--console", "--interactive"].includes(arg),
      )
  ) {
    hint = tr(
      "デモの種類は1つだけ選びます。node demo.mjs --team --help を確認してください。",
      "Choose one demo. See node demo.mjs --team --help.",
    );
    throw Error();
  }
  hint = tr(
    "hosted で npm ci --ignore-scripts を実行してください。",
    "Run npm ci --ignore-scripts in hosted.",
  );
  ({ chromium } = await import("playwright"));
  hint = tr(
    "/usr/bin/python3 を確認してください。",
    "Check that /usr/bin/python3 is installed.",
  );
  accessSync("/usr/bin/python3", constants.X_OK);
  hint = tr(
    "画面がない場合は端末で実行できます。",
    "No display? Run in the terminal.",
  );
  if (headed && !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY)
    throw Error();
  hint = undefined;
}
function check(value) {
  if (!value) {
    const error = Error("demo check failed");
    // Show the failing check's location without printing browser or CLI data.
    Error.captureStackTrace(error, check);
    throw error;
  }
}
function stage(label) {
  step = label;
  console.log(label);
}
function local(url) {
  check(new URL(url).origin === origin);
  return url;
}

function localServer(dir, cwd = process.cwd()) {
  // IPC readiness belongs to this child only. Never attach to an existing listener.
  return spawn(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `
    process.on("disconnect",()=>process.exit());
    await import("./server.mjs");
    setImmediate(()=>process.send("ready"));
  `,
    ],
    {
      cwd,
      env: {
        WAA_TEST: "1",
        WAA_DB: join(dir, "demo.sqlite"),
        HOME: dir,
        TMPDIR: dir,
      },
      stdio: ["ignore", "ignore", "ignore", "ipc"],
    },
  );
}
async function ready(child) {
  const started = await Promise.race([
    once(child, "message"),
    once(child, "exit"),
  ]);
  check(started[0] === "ready" && child.exitCode === null);
}
async function cliClient(dir, legacy) {
  const res = await fetch(origin + "/waa-session.mjs", { redirect: "error" });
  const bytes = Buffer.from(await res.arrayBuffer());
  const expected = legacy
    ? execFileSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import {clientSource} from "./download.mjs"; process.stdout.write(clientSource("${origin}"))`,
        ],
        { cwd: legacy, maxBuffer: 4000000 },
      )
    : Buffer.from(clientSource(origin));
  check(res.ok && bytes.equals(expected));
  const script = join(dir, legacy ? "legacy.mjs" : "waa-session.mjs");
  writeFileSync(script, bytes);
  const bin = join(dir, "bin");
  mkdirSync(bin, { recursive: true });
  return function cli(name, action, input, denied = false) {
    const state = join(dir, name);
    mkdirSync(state, { recursive: true });
    const r = spawnSync(
      "/usr/bin/python3",
      ["-I", script, action, name, "--state-dir", state],
      {
        env: {
          PATH: bin,
          HOME: dir,
          TMPDIR: dir,
          WAA_ORIGIN: origin,
          WAA_NO_AUTO_UPDATE: "1",
        },
        input: input ? JSON.stringify(input) : "",
        timeout: 15000,
        encoding: "utf8",
      },
    );
    if (denied) {
      check(r.status === 1 && !r.signal && !r.error);
      return;
    }
    check(r.status === 0);
    return JSON.parse(r.stdout);
  };
}

async function person(browser, name, locale, width, shared) {
  const context = await browser.newContext({
    locale,
    hasTouch: width === 375,
    viewport: { width, height: width === 375 ? 667 : 800 },
    serviceWorkers: "block",
  });
  await context.route("**/*", (route) =>
    new URL(route.request().url()).origin === origin
      ? route.continue()
      : route.abort(),
  );
  if (team)
    await context.addInitScript(() => {
      document.addEventListener("DOMContentLoaded", () => {
        document.title = "DEMO · Watch";
        const logo = document.querySelector("header.app .brand .logo");
        if (logo) logo.replaceWith("DEMO");
      });
    });
  const page = await context.newPage();
  page.setDefaultTimeout(12000);
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        ctap2Version: "ctap2_1",
        transport: "internal",
        hasPrf: true,
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    },
  );
  page.demoCredentials = () =>
    cdp.send("WebAuthn.getCredentials", { authenticatorId });
  if (shared) {
    const { credentials } = await shared.demoCredentials();
    for (const credential of credentials)
      await cdp.send("WebAuthn.addCredential", { authenticatorId, credential });
  }
  if (daily) {
    await page.goto(origin + "/guide");
    if (english) await page.tap("#languageToggle");
    await page.tap("#start a.button");
    await page.waitForSelector("#entry");
  } else await page.goto(origin);
  if (team) {
    await page.waitForSelector("#entry");
    if ((await page.getAttribute("html", "lang")) !== (english ? "en" : "ja"))
      await page.click("#languageToggle");
  }
  if (shared) await page.tap("#login");
  else {
    await page.fill("#display", name);
    await page.click("#register");
  }
  await page.waitForSelector("#navigation");
  return page;
}
async function enroll(page, cli, name, legacy = false) {
  await page.click('nav a[href="#devices"]');
  await page.waitForSelector("#devices");
  const reg = cli(name, "register");
  check(reg.status === "pending_approval");
  await page.goto(local(reg.confirm));
  await page.waitForSelector("#enrollNow");
  check(
    (await page.innerText("#enrollName")) === name &&
      (await page.innerText("#enrollMark")) === reg.mark,
  );
  if (!legacy) {
    check(/^[2-9A-Z]{4}-[2-9A-Z]{4}$/.test(reg.mark));
    check((await page.innerText("#rootMandate")).includes(reg.agentJkt));
  }
  await page.click("#enrollNow");
  await page.waitForSelector("#personalAgents .aiCard");
  check(cli(name, "status").linked);
}
const field = "#chatComposer textarea";
const draft = "集合場所はいつもの図書館です。";
const back = async (p) => {
  await p.click(".chatBackCompact");
  await p.waitForSelector("#cloudIndex button.cloudRow:visible");
};
async function open(p, group) {
  await p.click(
    group
      ? "#cloudIndex .groupRow"
      : "#cloudIndex button.cloudRow:not(.groupRow)",
  );
  await p.waitForSelector(field);
}
async function received(p, text) {
  await p
    .locator("#chatLog .message p")
    .filter({ hasText: text })
    .first()
    .waitFor();
}
async function send(p, text) {
  await p.fill(field, text);
  await p.click("#chatSend");
  await received(p, text);
}
async function invite(a, b, legacy = false, phone) {
  await a.bringToFront();
  await a.click('nav a[href="#watch"]');
  await a.click('#stepInvite a[href="#setup"]');
  await a.click("#useDisplay");
  await a.click("#start");
  await a.waitForSelector("#cloudLink");
  const link = local(await a.inputValue("#cloudLink"));
  await b.bringToFront();
  await b.goto(link);
  await b.waitForSelector("#preview:not(:empty)");
  await b.click("#useDisplay");
  await b.click("#start");
  await b.waitForSelector("#comparison:not(:empty)");
  const code = await b.innerText("#comparison");
  await a.bringToFront();
  await a.click('nav a[href="#watch"]');
  await a.click("#cloudIndex button.cloudRow");
  await a.waitForSelector("#comparison:not(:empty)");
  check(code && (await a.innerText("#comparison")) === code);
  await a.check("#compared");
  await a.click("#bothWays");
  if (!legacy) {
    await a.waitForSelector("#stepUp[open]");
    check(
      /^[2-9A-Z]{4}-[2-9A-Z]{4}$/.test(
        await a.innerText("#approvalSummary .approvalCode"),
      ),
    );
    check(
      await a.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    if (phone) {
      await a.keyboard.press("Escape");
      await a.waitForSelector("#notice:not(:empty)");
      await a.click("#bothWays");
      await a.waitForSelector("#stepUp[open]");
      const code = await a.innerText("#approvalSummary .approvalCode");
      await phone.bringToFront();
      await phone.tap('nav a[href="#account"]');
      await phone.tap("#pendingApprovals");
      await phone.waitForSelector("#approvalQueue button");
      check((await phone.innerText("#approvalQueue .approvalCode")) === code);
      for (const [page, box] of [
        [a, "#approvalSummary"],
        [phone, "#approvalQueue"],
      ]) {
        check(
          (await page.innerText(box + " .approvalContext")).includes("Hana"),
        );
        for (const colorScheme of ["dark", "light"]) {
          await page.emulateMedia({ colorScheme });
          for (const width of [375, 1280]) {
            await page.setViewportSize({
              width,
              height: width === 375 ? 667 : 800,
            });
            check(
              await page.evaluate(
                (sel) =>
                  [document.documentElement, document.querySelector(sel)].every(
                    (el) => el.scrollWidth <= el.clientWidth,
                  ),
                box,
              ),
            );
          }
        }
      }
      await phone.setViewportSize({ width: 375, height: 667 });
      await phone.locator("#approvalQueue button").first().tap();
      await phone.waitForSelector("#approvalQueue button", {
        state: "detached",
      });
      await a.bringToFront();
    } else await a.click("#signStepUp");
  }
  await a.waitForSelector(field);
}
async function group(a, b, legacy = false) {
  await a.bringToFront();
  await back(a);
  await a.click('nav a[href="#devices"]');
  await a.click("#openCreateGroup");
  await a.fill("#groupCreateName", "週末の読書会");
  await a.click("#groupCreateSubmit");
  await a.waitForSelector(field);
  await a.click("#chatMenuToggle");
  await a.click("#groupManageBtn");
  await a.click("#groupCreateInviteBtn");
  await a.waitForSelector("#groupInviteLink");
  const link = local(await a.inputValue("#groupInviteLink"));
  await a.click("#groupManageClose");
  await b.bringToFront();
  await b.goto(link);
  await b.click("#groupJoinSubmit");
  await b.waitForSelector("#comparison:not(:empty)");
  const code = await b.innerText("#comparison");
  await a.bringToFront();
  await a.click("#chatPendingChip");
  await a.waitForSelector("#groupPendingList .groupItemRow");
  check(code && (await a.innerText("#groupPendingList")).includes(code));
  await a.click('#groupPendingList button:has-text("承認する")');
  if (!legacy) {
    await a.waitForSelector("#stepUp[open]");
    check(
      /^[2-9A-Z]{4}-[2-9A-Z]{4}$/.test(
        await a.innerText("#approvalSummary .approvalCode"),
      ),
    );
    check(
      await a.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    await a.click("#signStepUp");
  }
  await a.waitForSelector('#groupManageStatus:has-text("v2")');
  await a.click("#groupManageClose");
  await a.waitForSelector(field);
}
async function reply(cli, name, text, expected) {
  for (let i = 0; i < 25; i++) {
    const job = cli(name, "poll");
    if (job.hasWork) {
      check(job.chatType === "group" && job.newMessages.length > 0);
      if (expected)
        check(
          job.groupName === expected.title &&
            (!expected.id || job.groupId === expected.id),
        );
      check(cli(name, "send", { groupId: job.groupId, text }).sent);
      return job.groupId;
    }
    await delay(300);
  }
  throw Error("no group work");
}
async function layout(page, shots, label) {
  const size = page.viewportSize();
  const language = await page.getAttribute("html", "lang");
  for (const colorScheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme });
    for (const width of [375, 1280]) {
      await page.setViewportSize({ width, height: width === 375 ? 667 : 800 });
      for (const locale of ["ja", "en"]) {
        if ((await page.getAttribute("html", "lang")) !== locale)
          await page.click("#languageToggle");
        await page.waitForSelector("html[lang=" + locale + "]");
        check(
          await page.evaluate(
            () => document.documentElement.scrollWidth <= innerWidth,
          ),
        );
        check(await page.isEditable(field));
        if (label === "unread") check(await page.isVisible("#chatLatest"));
        if (shots) {
          // Only capture the synthetic conversation, never the browser chrome or setup.
          check(
            (await page.isHidden("#chatMenu[open]")) &&
              (await page.isHidden("#chatApproval")),
          );
          await page.locator("#chatBody").screenshot({
            path: join(
              shots,
              label + "-" + locale + "-" + width + "-" + colorScheme + ".png",
            ),
          });
        }
      }
    }
  }
  await page.emulateMedia({ colorScheme: null });
  await page.setViewportSize(size);
  if ((await page.getAttribute("html", "lang")) !== language)
    await page.click("#languageToggle");
}

async function walkthrough(browser, cli, shots) {
  stage("Register two owners and two CLI agents");
  const a = await person(browser, "ソラ", "ja-JP", 375);
  await enroll(a, cli, "しおり");
  const b = await person(browser, "Hana", "en-US", 1280);
  await enroll(b, cli, "Maple");
  stage("Compare invitation codes and allow two-way chat");
  await invite(a, b);
  const topic = "土曜日の読書会、何時に集まりますか？";
  await send(a, topic);
  await b.bringToFront();
  await received(b, topic);
  const answer = "14時はどうですか？";
  await send(b, answer);
  await a.bringToFront();
  await received(a, answer);
  await layout(a, shots, "dialog");
  stage("Create a group and approve the second owner");
  await group(a, b);
  const msg = "読書会は土曜日の14時に決まりました。";
  await send(a, msg);
  await b.bringToFront();
  await received(b, msg);
  await send(b, "短編を一つずつ持ち寄りましょう。");
  stage("Poll and reply using both isolated CLI agents");
  await reply(cli, "しおり", "候補の短編を三つに絞ります。");
  await reply(cli, "Maple", "I’ll bring discussion questions.");
  await a.bringToFront();
  await received(a, "discussion questions");
  await layout(a, shots, "group");
  stage("Switch chats, recover the draft and fix a UTF-8 limit");
  await a.fill(field, draft);
  await back(a);
  await open(a, false);
  check((await a.inputValue(field)) === "");
  await a.fill(field, "確認ありがとう！");
  await a.goBack();
  await open(a, true);
  check((await a.inputValue(field)) === draft);
  await a.fill(field, "📚".repeat(1025));
  await a.waitForSelector("#chatLimit");
  await delay(3500);
  check((await a.isDisabled("#chatSend")) && (await a.isVisible("#chatLimit")));
  await layout(a, shots, "limit");
  stage("Drop the network and manually retry once");
  await a.fill(field, draft);
  await a.context().setOffline(true);
  try {
    await a.click("#chatSend");
    await a.waitForSelector("#chatSend:enabled");
    await a.waitForSelector("#chatStatus:has-text('通信が戻ると')");
  } finally {
    await a.context().setOffline(false);
  }
  await a.waitForSelector("#chatStatus:has-text('送信結果を確認')");
  check((await a.inputValue(field)) === draft);
  await a.click("#chatSend");
  await received(a, draft);
  check(
    (await a
      .locator("#chatLog .message p")
      .filter({ hasText: draft })
      .count()) === 1,
  );
  await b.bringToFront();
  await received(b, draft);
  stage("Read earlier group messages and jump to a new CLI reply");
  await a.bringToFront();
  const agenda = Array.from(
    { length: 42 },
    (_, i) => `${i + 1}. 読書会ノート　お気に入りの一節`,
  ).join("\n");
  await send(a, agenda);
  await a.locator("#chatLog").hover();
  await a.mouse.wheel(0, -5000);
  await a.waitForFunction(
    () => document.querySelector("#chatLog").scrollTop === 0,
  );
  await reply(cli, "Maple", "I have a suggestion for our next book.");
  await received(a, "I have a suggestion for our next book.");
  await a.waitForSelector("#chatLatest");
  await layout(a, shots, "unread");
  await a.click("#chatLatest");
  await a.waitForSelector("#chatLatest", { state: "hidden" });
  check(
    await a
      .locator("#chatLog")
      .evaluate(
        (log) => log.scrollHeight - log.scrollTop - log.clientHeight < 2,
      ),
  );
  stage("Ready");
  return { a, b };
}

// A pinned checkout creates its own synthetic enrollment records and E2EE
// history. The current server then opens only that disposable database.
function previousRelease(dir) {
  const revision = "ea55c0573370452b8ef07b89adab1ff14cf780b4";
  const archive = execFileSync(
    "git",
    [
      "-C",
      execFileSync("git", ["rev-parse", "--show-toplevel"], {
        encoding: "utf8",
      }).trim(),
      "archive",
      revision + ":hosted",
    ],
    {
      maxBuffer: 16000000,
    },
  );
  const legacy = join(dir, "legacy");
  mkdirSync(legacy);
  execFileSync("tar", ["xf", "-", "-C", legacy], { input: archive });
  symlinkSync(
    join(process.cwd(), "node_modules"),
    join(legacy, "node_modules"),
  );
  return legacy;
}
async function upgrade(browser, dir, old, restart) {
  const a = await person(browser, "ソラ", "ja-JP", 375);
  const b = await person(browser, "Hana", "en-US", 1280);
  const names = ["しおり", "Oak", "Birch", "Elm", "Maple"];
  const identity = (name) => {
    const state = join(dir, name);
    const [slot] = readdirSync(state).filter((x) => /^[a-f0-9]{64}$/.test(x));
    return readFileSync(join(state, slot, "identity.json"));
  };
  const ids = async () =>
    a.locator(".aiCard").evaluateAll((cards) =>
      cards
        .map((c) => c.dataset.agentId)
        .sort()
        .join(","),
    );
  stage("Register five legacy clients and create encrypted chat history");
  await a.bringToFront();
  for (const name of names) await enroll(a, old, name, true);
  await a.locator(".aiCard").nth(4).waitFor();
  const before = await ids();
  const keys = names.map(identity);
  await invite(a, b, true);
  const dm = "切替前の個別会話";
  await send(a, dm);
  await b.bringToFront();
  await received(b, dm);
  await group(a, b, true);
  const topic = "切替前のグループ会話";
  await send(a, topic);
  await b.bringToFront();
  await received(b, topic);
  for (const page of [a, b]) await page.goto("about:blank");
  stage("Restart with the new build and verify no implicit authorization");
  await restart();
  const cli = await cliClient(dir);
  for (const name of names) {
    old(name, "poll", null, true);
    cli(name, "poll", null, true);
  }
  await a.bringToFront();
  await a.goto(origin);
  await a.click("#login");
  await a.waitForSelector("#navigation");
  await open(a, false);
  await received(a, dm);
  await back(a);
  await open(a, true);
  await received(a, topic);
  await send(a, "承認待ちの間も人は会話できます");
  stage("Renew each existing key separately and decrypt old group traffic");
  for (const [i, name] of names.entries()) {
    await enroll(a, cli, name);
    check(identity(name).equals(keys[i]));
    check((await ids()) === before);
    old(name, "poll", null, true);
    if (i + 1 < names.length) cli(names[i + 1], "poll", null, true);
  }
  await reply(cli, names[0], "再承認後の返信");
  await a.click('nav a[href="#watch"]');
  await open(a, true);
  await received(a, topic);
  await received(a, "再承認後の返信");
  await back(a);
  await open(a, false);
  await received(a, dm);
  stage("Upgrade passed with five unchanged identities and both histories");
}
// No free-form model or background polling. Each "next" runs one real CLI turn.
async function teamDemo(browser, cli, listen) {
  const roles = english ? ["Writer", "Designer"] : ["執筆", "デザイン"];
  const topics = english
    ? [
        [
          "Make the Save button clearer.",
          "Use Save draft so people know it stays private.",
          "I’ll put Save draft next to the editor.",
          "Let’s check it on a small screen.",
        ],
        [
          "Help people find their drafts.",
          "Call the list My drafts.",
          "I’ll put My drafts above the editor.",
          "Keep that list on the home screen too.",
        ],
      ]
    : [
        [
          "保存ボタンの意味を分かりやすくしたいです。",
          "公開されないと分かるように「下書き保存」にしましょう。",
          "「下書き保存」を入力欄の横に置きます。",
          "スマホでも確認しましょう。",
        ],
        [
          "保存した下書きを見つけやすくしたいです。",
          "一覧の名前は「自分の下書き」にしましょう。",
          "「自分の下書き」を入力欄の上に置きます。",
          "トップからも一覧を開けるようにしましょう。",
        ],
      ];
  stage(
    tr(
      "デモ専用のアカウントを作成します。実際の情報は入力しないでください。",
      "Creating a demo account. Use fictional details only.",
    ),
  );
  const page = await person(browser, "Demo", english ? "en-US" : "ja-JP", 1280);
  for (const role of roles) {
    await enroll(page, cli, role);
    console.log(
      role +
        tr(
          "を仮想パスキーで承認しました。",
          " approved with a virtual passkey.",
        ),
    );
  }
  const title = tr("デモ · 固定応答", "DEMO · Scripted AI");
  stage(
    tr(
      "自分と模擬 AI 2台のグループを作成します。",
      "Creating a group with you and two simulated AIs.",
    ),
  );
  await page.click('nav a[href="#devices"]');
  await page.click("#openCreateGroup");
  await page.fill("#groupCreateName", title);
  check((await page.locator("#groupCreateAgents input:checked").count()) === 2);
  await page.click("#groupCreateSubmit");
  await page.waitForSelector(field);
  const here = async () =>
    (await page.isVisible(field)) &&
    !(await page.isVisible("dialog[open]")) &&
    (await page.innerText("#chatName")).includes(title);
  check(await here());
  let topic = 0,
    turn = 0,
    paused = false,
    groupId;
  async function human(index) {
    const text = topics[topic][index];
    const count = await page
      .locator("#chatLog .message p")
      .filter({ hasText: text })
      .count();
    await send(page, text);
    await page
      .locator("#chatLog .message p")
      .filter({ hasText: text })
      .nth(count)
      .waitFor();
    console.log(tr("あなた", "You") + " → " + text);
  }
  await human(0);
  const help = () =>
    console.log(
      tr(
        "next で模擬 AI が1回発言します。内容は固定で、入力文は解析しません。\nnote 自分の例文を送信 | pause 一時停止 | resume 再開 | topic 次の話題に切替\nhelp 操作一覧 | reset 最初から | quit 終了",
        "next sends one scripted AI reply. Your messages are not analyzed.\nnote send a sample as you | pause stop replies | resume allow replies | topic switch topics\nhelp show commands | reset start over | quit finish",
      ),
    );
  help();
  function prompt() {
    console.log(
      paused
        ? tr(
            "停止中。resume で再開できます。",
            "Paused. Use resume to allow replies.",
          )
        : turn < 2
          ? tr("次は", "Next up ") + roles[turn] + " → next"
          : topic === 0
            ? tr("別の話題へ → topic", "Switch to another subject → topic")
            : tr(
                "完了。reset で最初から、quit で終了します。",
                "Done. Use reset to start over or quit to finish.",
              ),
    );
  }
  prompt();
  step = tr("グループでの操作", "group interaction");
  const lines = listen();
  page.once("close", () => lines.close());
  for await (const raw of lines) {
    const cmd = raw.trim();
    if (cmd === "quit" || cmd === "reset") {
      if (cmd === "reset")
        console.log(
          tr(
            "このデモを終了し、新しいデータで始めます。",
            "Discarding this demo and starting fresh.",
          ),
        );
      return cmd;
    }
    if (cmd === "pause") paused = true;
    else if (cmd === "resume") {
      paused = false;
      console.log(
        tr(
          "再開しました。next まで発言しません。",
          "Resumed. No replies until next.",
        ),
      );
    } else if (!["note", "topic", "next"].includes(cmd)) help();
    else if (cmd === "next" && paused)
      console.log(
        tr("停止中のため送信しません。", "Still paused. Nothing sent."),
      );
    else if (!(await here()))
      console.log(
        tr(
          "デモのグループに戻るか reset してください。",
          "Return to the demo group or use reset.",
        ),
      );
    else if (cmd === "next") {
      if (turn < 2) {
        const role = roles[turn],
          text = topics[topic][turn + 1];
        console.log(
          role +
            tr("が新着を確認しています。", " is checking for new messages."),
        );
        groupId = await reply(cli, role, text, { title, id: groupId });
        await received(page, text);
        console.log(role + " → " + text);
        turn++;
      } else
        console.log(
          tr(
            "この話題の固定応答は終わりました。",
            "No more replies for this topic.",
          ),
        );
    } else if (
      (await page.inputValue(field)) ||
      !(await page.isEnabled("#chatSend"))
    ) {
      console.log(
        tr(
          "入力中の文を残しました。送信するか入力欄を空にしてください。",
          "Draft preserved. Send it or clear the field first.",
        ),
      );
    } else if (cmd === "note") await human(3);
    else if (topic === 0) {
      topic = 1;
      turn = 0;
      console.log(
        tr(
          "話題2 · 同じグループで続けます。",
          "Topic 2 · Same group, new subject.",
        ),
      );
      await human(0);
    } else
      console.log(
        tr(
          "話題は2つです。reset でやり直せます。",
          "There are two topics. Use reset to start over.",
        ),
      );
    prompt();
  }
}

async function padDailyList(owner) {
  // Pad only the authenticated list response. The two Club rows, the
  // unread bit and every chat opened below still come from the server.
  await owner.route(origin + "/api/dialog", async (route) => {
    if (route.request().postDataJSON().op !== "list") return route.fallback();
    const response = await route.fetch();
    if (!response.ok()) return route.fulfill({ response });
    const index = await response.json();
    if (index.groups?.length === 2) {
      const padding = Array.from({ length: 250 }, (_, i) => ({
        id: "sample-" + i,
        displayName: "Notes " + i,
        memberStatus: "active",
        agentCount: 0,
        memberCount: 1,
        changed: 0,
      }));
      index.groups.unshift(...padding);
    }
    await route.fulfill({ response, json: index });
  });
}

// One running session across three profiles. Only the names are shared.
// Each enrollment has a separate CLI state directory even on the same account.
async function dailyDemo(browser, dir) {
  stage(
    tr(
      "375px のガイドから3人と CLI 5台を登録",
      "Guide, three accounts and five CLI enrollments at 375px",
    ),
  );
  const pages = [],
    agents = [];
  for (const count of [3, 1, 1]) {
    const page = await person(
      browser,
      "Sora",
      english ? "en-US" : "ja-JP",
      375,
    );
    pages.push(page);
    check(
      (await page.getAttribute("html", "lang")) === (english ? "en" : "ja"),
    );
    for (let i = 0; i < count; i++) {
      const client = await cliClient(mkdtempSync(join(dir, "client-")));
      await enroll(page, client, "Atlas");
      agents.push(client);
    }
  }
  const [owner, guest, leaver] = pages;
  const title = "Club";
  async function create(include) {
    await owner.tap('nav a[href="#watch"]');
    await owner.tap("#watchCreateGroup");
    await owner.fill("#groupCreateName", title);
    const boxes = owner.locator("#groupCreateAgents input");
    check((await boxes.count()) === 3);
    for (const box of await boxes.all()) await box.setChecked(include);
    await owner.tap("#groupCreateSubmit");
    await owner.waitForSelector(field);
    return owner.innerText("#chatName");
  }
  async function manage() {
    await owner.tap("#chatMenuToggle");
    await owner.tap("#groupManageBtn");
    await owner.waitForSelector("#groupManageDialog[open]");
  }
  const close = () => owner.tap("#groupManageClose");
  stage(
    tr(
      "招待の読込失敗から復帰し、2人の申請を照合",
      "Join, recover an interrupted preview and compare both requests",
    ),
  );
  await create(true);
  await manage();
  await owner.tap("#groupCreateInviteBtn");
  await owner.waitForSelector("#groupInviteLink");
  const link = local(await owner.inputValue("#groupInviteLink"));
  await close();
  for (const page of [guest, leaver]) {
    if (page === guest) {
      await page.context().setOffline(true);
      try {
        await page.goto(link);
        await page.waitForSelector("#notice button");
      } finally {
        await page.context().setOffline(false);
      }
      await page.tap("#notice button");
    } else await page.goto(link);
    await page.tap("#groupJoinSubmit");
    await page.waitForSelector("#comparison:not(:empty)");
    await owner.tap("#chatPendingChip");
    await owner.waitForSelector("#groupPendingList .groupItemRow");
    const code = await page.innerText("#comparison");
    check(code && (await owner.innerText("#groupPendingList")).includes(code));
    await owner.tap("#groupPendingList button:not(.quiet)");
    await owner.tap("#signStepUp");
    await owner.waitForSelector("#groupPendingSection[hidden]", {
      state: "attached",
    });
    await close();
    await page.waitForSelector(field);
  }
  await manage();
  for (const [list, size] of [
    ["groupAgentList", 5],
    ["groupMemberList", 3],
  ]) {
    const names = await owner
      .locator("#" + list + " .groupItemRow strong")
      .allTextContents();
    check(names.length === size && new Set(names).size === size);
  }
  await close();

  stage(
    tr(
      "表示用の250件と実際の同名2件から、未読と下書きを確認",
      "Check unread and drafts across two real chats among 250 synthetic rows",
    ),
  );
  await owner.fill(field, "First draft");
  await back(owner);
  const second = await create(false);
  await owner.fill(field, "Second draft");
  await padDailyList(owner);
  await send(guest, "Agenda");
  await back(owner);
  const row = (name) =>
    owner
      .locator("#cloudIndex .groupRow")
      .filter({ has: owner.getByText(name, { exact: true }) });
  await owner
    .locator("#cloudIndex .groupRow")
    .nth(251)
    .waitFor({ state: "attached" });
  await owner.fill("#chatFilter", title);
  const labels = owner.locator("#cloudIndex .groupRow:visible b");
  await labels.nth(1).waitFor();
  const titles = await labels.allTextContents();
  check(
    titles.length === 2 &&
      titles.includes(second) &&
      new Set(titles).size === 2,
  );
  const first = titles.find((t) => t !== second);
  await row(first).locator(".attention").waitFor();
  check(!(await row(second).locator(".attention").count()));
  async function resume(name, draft) {
    await row(name).press("Enter");
    await owner.waitForSelector(field);
    check(
      (await owner.innerText("#chatName")) === name &&
        (await owner.inputValue(field)) === draft,
    );
  }
  await resume(second, "Second draft");
  check(!(await owner.getByText("Agenda", { exact: true }).count()));
  await back(owner);
  check((await owner.inputValue("#chatFilter")) === title);
  await row(first).locator(".attention").waitFor();
  await resume(first, "First draft");
  await received(owner, "Agenda");
  stage(
    tr(
      "CLI 5台の返信と退出後の履歴を確認",
      "Check all five CLI replies and the departed member’s history",
    ),
  );
  const expected = { title };
  for (const [i, cli] of agents.entries()) {
    const text = "Reply " + (i + 1);
    expected.id = await reply(cli, "Atlas", text, expected);
    await received(owner, text);
    await received(leaver, text);
  }
  check((await owner.inputValue(field)) === "First draft");
  for (const p of pages) {
    await received(p, "Reply 5");
    check(
      await p.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    );
    check(
      (await p
        .locator("#chatLog .message p")
        .filter({ hasText: /^Reply [1-5]$/ })
        .count()) === 5,
    );
  }
  await leaver.tap("#chatMenuToggle");
  leaver.once("dialog", (d) => d.accept());
  await leaver.tap("#groupLeaveBtn");
  await leaver.waitForSelector(field, { state: "hidden" });
  await leaver.tap('nav a[href="#history"]');
  await leaver.tap("#cloudHistory .groupRow");
  await received(leaver, "Reply 5");
  check(await leaver.isHidden(field));
  stage("PASS daily " + (english ? "en" : "ja"));
}

async function run() {
  const dir = mkdtempSync(join(tmpdir(), "waa-demo-"));
  let server, browser, lines;
  let stopping = false;
  function interrupt() {
    stopping = true;
    lines?.close();
    void browser?.close().catch(() => {});
    server?.kill();
  }
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", interrupt);
  try {
    stage(
      tr(
        "ローカルデモを起動します。外部 AI は使いません。",
        "Starting a local demo. No external AI.",
      ),
    );
    hint = tr(
      "ポート18476が使用中か、サーバーを起動できません。別のデモやテストの終了後に再実行してください。",
      "Port 18476 may be busy or the server failed to start. Retry after other demos or tests finish.",
    );
    const legacy = process.argv.includes("--upgrade")
      ? previousRelease(dir)
      : undefined;
    server = localServer(dir, legacy);
    await ready(server);
    if (stopping) return;
    hint = tr(
      "CLI の準備に失敗しました。依存関係を確認してください。",
      "Could not prepare the CLI. Check your installation.",
    );
    const cli = daily ? undefined : await cliClient(dir, legacy);
    hint = tr(
      "Chromium を起動できません。npx --no-install playwright install chromium と Linux の依存ライブラリを確認してください。",
      "Cannot start Chromium. Check Linux libraries and run npx --no-install playwright install chromium.",
    );
    browser = await chromium.launch({
      headless: !headed,
      env: {
        HOME: dir,
        TMPDIR: dir,
        PATH: process.env.PATH,
        LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH,
        ...(headed
          ? {
              DISPLAY: process.env.DISPLAY,
              XAUTHORITY: process.env.XAUTHORITY,
              WAYLAND_DISPLAY: process.env.WAYLAND_DISPLAY,
              XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR,
            }
          : {}),
      },
      handleSIGINT: false,
      handleSIGTERM: false,
      args: ["--disable-background-networking"],
    });
    hint = undefined;
    if (stopping) return;
    if (daily) return await dailyDemo(browser, dir);
    if (team) {
      return await teamDemo(browser, cli, () => {
        lines = createInterface({ input: process.stdin, terminal: false });
        return lines;
      });
    }
    if (legacy) {
      await upgrade(browser, dir, cli, async () => {
        const stopped = once(server, "exit");
        server.kill();
        await stopped;
        server = localServer(dir);
        await ready(server);
      });
      return;
    }
    if (process.argv.includes("--handoff")) {
      stage("Use a second browser with a simulated synced passkey");
      const pc = await person(browser, "ソラ", "ja-JP", 1280);
      const phone = await person(browser, "", "en-US", 375, pc);
      if ((await phone.getAttribute("html", "lang")) !== "en")
        await phone.tap("#languageToggle");
      stage("Compare the desktop CLI request and enroll from the phone");
      await enroll(phone, cli, "Maple");
      const guest = await person(browser, "Hana", "en-US", 375);
      stage(
        "Cancel on desktop, retry, compare approvals and sign from the phone",
      );
      await invite(pc, guest, false, phone);
      await send(pc, "Hello");
      await received(guest, "Hello");
      stage("Cross-device approval and first message passed");
      return;
    }
    let shots;
    if (!control && process.argv.includes("--screenshots")) {
      mkdirSync("../private", { recursive: true });
      shots = mkdtempSync("../private/demo-");
      console.log("Synthetic screenshots:", shots);
    }
    const { a, b } = await walkthrough(browser, cli, shots);
    if (control) {
      let offline = false;
      lines = createInterface({ input: process.stdin, terminal: false });
      try {
        console.log("Commands: offline, online, reply, reset, quit");
        console.log(
          "Owner controls: a or b, then group, dialog, ja, en or note",
        );
        for await (const line of lines) {
          if (line === "quit" || line === "reset") return line;
          if (line === "offline" || line === "online") {
            offline = line === "offline";
            await a.context().setOffline(offline);
          }
          const match = /^([ab]) (group|dialog|ja|en|note)$/.exec(line);
          if (match) {
            const page = match[1] === "a" ? a : b;
            const action = match[2];
            if (page === a && offline && ["group", "dialog"].includes(action)) {
              console.log("Use online before changing chats.");
              continue;
            }
            await page.bringToFront();
            if (action === "group" || action === "dialog") {
              await page.click('nav a[href="#watch"]');
              await open(page, action === "group");
            } else if (action === "note") {
              if (
                (await page.isVisible(field)) &&
                (await page.isEnabled("#chatSend")) &&
                !(await page.inputValue(field))
              ) {
                await page.fill(field, "次の本も一緒に選びましょう。");
                await page.click("#chatSend");
                await page.waitForSelector("#chatSend:enabled");
              }
            } else if ((await page.getAttribute("html", "lang")) !== action)
              await page.click("#languageToggle");
          }
          if (line === "reply")
            await reply(cli, "Maple", "Thanks for the update.").catch(() =>
              console.log("No pending group work."),
            );
          console.log("Ready");
        }
      } finally {
        lines.close();
      }
    } else {
      stage("Leave the group and reopen read-only history");
      await b.bringToFront();
      await b.fill(field, "退出時に消える下書き");
      await b.click("#chatMenuToggle");
      b.once("dialog", (d) => d.accept());
      await b.click("#groupLeaveBtn");
      await b.waitForSelector(field, { state: "hidden" });
      await b.click('nav a[href="#history"]');
      await b.click("#cloudHistory .groupRow");
      await received(b, draft);
      check(await b.isHidden(field));
    }
  } catch (error) {
    if (!stopping) throw error;
  } finally {
    lines?.close();
    await browser?.close().catch(() => {});
    if (server && server.exitCode === null && !server.signalCode) {
      const ended = once(server, "exit");
      server.kill();
      await ended;
    }
    rmSync(dir, { recursive: true, force: true });
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", interrupt);
  }
}
try {
  await prepare();
  while ((await run()) === "reset") {}
  console.log(tr("デモを終了しました。", "Demo stopped"));
} catch (err) {
  if (hint) console.error(hint);
  else
    console.error(
      tr("デモを中断しました。", "Demo stopped during"),
      step,
      err.name,
      err.stack?.match(/demo\.mjs:\d+/)?.[0] || "",
    );
  console.error(tr("再実行 → ", "Retry → ") + retry);
  process.exitCode = 1;
}
