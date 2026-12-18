import { register } from "./account-test.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  writeFileSync,
  renameSync,
  linkSync,
  symlinkSync,
  rmSync,
  chmodSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { spawn } from "node:child_process";

import { setTimeout as wait } from "node:timers/promises";
import { randomBytes, createHash } from "node:crypto";
import { chromium } from "playwright";
const origin = "http://localhost:18476",
  resource = origin + "/mcp";
const metadata = "/.well-known/oauth-protected-resource/mcp";
const token = () => randomBytes(32).toString("base64url");
const clients = [
  [
    "Claude",
    "https://claude.ai/oauth/mcp-oauth-client-metadata",
    "https://claude.ai/api/mcp/auth_callback",
  ],
  [
    "ChatGPT",
    "https://chatgpt.com/oauth/client.json",
    "https://chatgpt.com/connector_platform_oauth_redirect",
  ],
];
for (const cache of [false, true])
  test(
    (cache ? "Cached clients" : "Fixed registrations") +
      " cannot acquire send or account permissions",
    { timeout: 120000 },
    async (t) => {
      const dir = mkdtempSync(tmpdir() + "/waa-cimd-"),
        file = dir + "/clients.json";
      const issued = Math.floor(Date.now() / 1000);
      const value = {
        generation: randomBytes(32).toString("hex"),
        issued,
        expires: issued + 300,
        clients: [...clients]
          .reverse()
          .map(([client_name, client_id, redirect]) => ({
            client_id,
            client_name,
            redirect_uris: [redirect],
            grant_types: ["authorization_code"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
          })),
      };
      const store = (v) => {
        writeFileSync(file + ".new", JSON.stringify(v));
        chmodSync(file + ".new", 0o444);
        renameSync(file + ".new", file);
      };
      // No elevated privileges in the browser test. Simulate only the UID boundary
      // and root ancestors of the temp directory. Real file reads, modes and renames.
      const permissions = cache
        ? `
        import fs from "node:fs";
        import {syncBuiltinESMExports} from "node:module";
        const file = process.env.WAA_CIMD_FILE, dir = file.slice(0,-"/clients.json".length);
        let wrong = "";
        process.on("message", x=>{if(typeof x==="string") wrong=x});
        const lstat=fs.lstatSync, fstat=fs.fstatSync;
        fs.lstatSync=(p,...args)=>{
          const f=lstat(p,...args);
          if(args[0]?.bigint) {
            if(p===dir || p===file) f.uid = wrong===(p===dir?"dir":"file") ? 99n : 77777n;
            else { f.uid=0n; f.mode &= ~0o022n; if(wrong==="ancestor") f.mode |= 0o020n }
          }
          return f;
        };
        fs.fstatSync=(fd,...args)=>{
          const f=fstat(fd,...args);
          if(args[0]?.bigint) f.uid=77777n;
          return f;
        };
        syncBuiltinESMExports();
      `
        : "";
      const clock =
        "const now=Date.now;let shift=0;process.on('message',ms=>{if(typeof ms==='number')shift+=ms;process.send(true)});Date.now=()=>now()+shift";
      const child = spawn(
        process.execPath,
        [
          "--import",
          "data:text/javascript," + encodeURIComponent(permissions + clock),
          "server.mjs",
        ],
        {
          env: {
            WAA_TEST: "1",
            WAA_REMOTE_MCP: "1",
            ...(cache ? { WAA_CIMD_FILE: file, WAA_CIMD_UID: "77777" } : {}),
          },
          stdio: ["ignore", "pipe", "pipe", "ipc"],
        },
      );
      const browser = await chromium.launch({
        executablePath: process.env.CHROME,
      });
      t.after(async () => {
        child.kill();
        rmSync(dir, { recursive: true, force: true });
        await browser.close();
      });
      let output = "";
      for (const stream of [child.stdout, child.stderr])
        stream.on("data", (b) => (output += b));
      for (let i = 0; i < 100; i++) {
        if (child.exitCode !== null) throw Error();
        if (await fetch(origin).catch(() => null)) break;
        await wait(80);
      }
      const get = (path) => fetch(origin + path);
      assert.equal(
        (await get("/.well-known/oauth-protected-resource")).status,
        404,
      );
      assert.equal((await (await get(metadata)).json()).resource, resource);
      assert.equal(
        (await (await get("/.well-known/poppy.json")).json()).auth.disabled,
        true,
      );
      assert.equal(
        (await (await get("/.well-known/oauth-authorization-server")).json())
          .registration_endpoint,
        undefined,
      );
      assert.equal(
        (await (await get("/.well-known/oauth-authorization-server")).json())
          .client_id_metadata_document_supported,
        undefined,
      );
      const declared = async () =>
        (await (await get("/.well-known/oauth-authorization-server")).json())
          .client_id_metadata_document_supported;
      if (cache) {
        for (const bad of [
          { ...value, generation: undefined },
          { ...value, generation: "old" },
          { ...value, expires: issued },
          { ...value, expires: issued + 301 },
          { ...value, clients: value.clients.slice(1) },
          ...[
            "client_id",
            "client_name",
            "redirect_uris",
            "grant_types",
            "token_endpoint_auth_method",
          ].map((field) => ({
            ...value,
            clients: [
              { ...value.clients[0], [field]: "invalid" },
              value.clients[1],
            ],
          })),
        ]) {
          store(bad);
          assert.equal(await declared(), undefined);
        }
        store(value);
        const fault = (what) =>
          new Promise((resolve) => {
            child.once("message", resolve);
            child.send(what);
          });
        for (const wrong of ["dir", "file", "ancestor"]) {
          await fault(wrong);
          assert.equal(await declared(), undefined);
        }
        await fault("");
        for (const path of [file, dir]) {
          chmodSync(path, 0o775);
          assert.equal(await declared(), undefined);
          chmodSync(path, path === dir ? 0o700 : 0o444);
        }
        linkSync(file, file + ".other");
        assert.equal(await declared(), undefined);
        rmSync(file);
        symlinkSync(file + ".other", file);
        assert.equal(await declared(), undefined);
        store(value);
        assert.equal(await declared(), true);
      }
      const a = await browser.newPage(),
        b = await (await browser.newContext()).newPage();
      for (const page of [a, b]) page.setDefaultTimeout(8000);
      await a.goto(origin);
      await register(a, true);
      await a.click("#openLive");
      await a.fill("#nickname", "A");
      await a.click("#start");
      await a.waitForSelector("#qr");
      await b.goto(await a.inputValue("#link"));
      await register(b);
      await b.fill("#nickname", "B");
      await b.click("#start");
      await a.getByRole("button", { name: "承認する", exact: true }).click();
      const message = "合成の質問",
        draft = "合成の下書き";
      await a.fill("textarea", message);
      await a.getByText("送信", { exact: true }).click();
      await b.getByText(message, { exact: true }).waitFor();
      const request = (path, body, headers) =>
        fetch(origin + path, { method: "POST", body, headers });
      const exchange = (q) =>
        request("/oauth/token", new URLSearchParams(q), {});
      const modern = "2026-07-28",
        legacy = "2025-11-25";
      async function grant([name, client_id, redirect_uri], mode) {
        await b.getByText("この1件を別アプリへ").click();
        const started = b.waitForResponse(
          (r) =>
            r.url().endsWith("/api/remote") &&
            r.request().postDataJSON().op === "begin",
        );
        await b.getByText(name + " と連携を始める").click();
        const { control } = await (await started).json();
        await b.getByText(/まだ本文は共有されていません/).waitFor();
        const verifier = token(),
          state = token(),
          challenge = createHash("sha256").update(verifier).digest("base64url");
        const q = {
          client_id,
          redirect_uri,
          response_type: "code",
          state,
          resource,
          code_challenge: challenge,
          code_challenge_method: "S256",
        };
        const path = (args) =>
          "/oauth/authorize?" + new URLSearchParams({ ...q, ...args });
        if (mode === "deny")
          for (const bad of [
            { redirect_uri: redirect_uri + "/" },
            { resource: origin },
            { code_challenge_method: "plain" },
            { client_id: "https://invalid.example/" },
          ])
            assert.equal((await get(path(bad))).status, 400);
        const unrelated = await browser.newPage();
        await unrelated.goto(origin + path({}));
        await unrelated.getByText(/最初から/).waitFor({ timeout: 5000 });
        await unrelated.close();
        const popup = await b.context().newPage();
        popup.setDefaultTimeout(6000);
        let result;
        await popup.route("**/*", async (route) => {
          const url = new URL(route.request().url());
          if (url.origin === origin) return route.continue();
          if (url.origin + url.pathname === redirect_uri)
            result = url.searchParams;
          return route.fulfill({ status: 200, body: "isolated callback" });
        });
        const matched = popup.waitForResponse(
          (r) =>
            r.url().endsWith("/api/remote") &&
            r.request().postDataJSON().op === "match",
        );
        await popup.goto(origin + path({}));
        const { nonce, tag } = await (await matched).json();
        const browserPost = (page, body) =>
          page.evaluate(
            async (body) =>
              (
                await fetch("/api/remote", {
                  method: "POST",
                  headers: { "content-type": "application/json" },
                  body: JSON.stringify(body),
                })
              ).status,
            body,
          );
        await popup.waitForSelector("#requestTag");
        if (mode === "deny") {
          await popup.click("#languageToggle");
          await b.waitForSelector('html[lang="en"] #languageToggle');
          assert.ok(
            await popup.getByText("Allow this connection").isDisabled(),
          );
          assert.ok((await popup.textContent("#requestTag")) === tag);
          assert.match(await popup.innerText("h1"), /^Connect to /);
          await popup.click("#languageToggle");
          await b.waitForSelector('html[lang="ja"] #languageToggle');
        }
        assert.ok(await popup.getByText("この連携を許可").isDisabled());
        assert.equal(await browserPost(popup, { op: "approve", nonce }), 400);
        if (mode === "deny") {
          const rival = await b.context().newPage();
          await rival.goto(
            origin + path({ state: token(), code_challenge: token() }),
          );
          await rival.getByText(/最初から/).waitFor({ timeout: 4000 });
          assert.equal(
            await browserPost(rival, { op: "confirm", tag, control: token() }),
            400,
          );
          await rival.close();
        } else {
          await b.waitForSelector(".requestTag");
          assert.ok(
            (await b.textContent(".requestTag")) === tag &&
              (await popup.textContent("#requestTag")) === tag,
          );
          assert.equal(
            await browserPost(b, { op: "confirm", control, tag: token() }),
            400,
          );
          await b.getByText("認可画面との一致を確認").click();
          await b.getByText(/自分で開いた認可画面で許可/).waitFor();
          assert.equal(
            await browserPost(b, { op: "confirm", control, tag }),
            400,
          );
          assert.equal(
            await browserPost(popup, { op: "approve", nonce: token() }),
            400,
          );
        }
        if (mode === "rotate-request") {
          store(value); // exact bytes, new inode without any observable gap
          assert.equal(await declared(), true);
          assert.equal(await browserPost(popup, { op: "approve", nonce }), 400);
          await popup.close();
          await b.getByText(/連携終了/).waitFor();
          await b.getByText("手渡しを終了").click();
          return;
        }
        await popup
          .getByText(mode === "deny" ? "取り消す" : "この連携を許可", {
            exact: true,
          })
          .click();
        for (let i = 0; i < 80 && !result; i++) await wait(50);
        assert.ok(
          result?.get("state") === state && result.get("iss") === origin,
        );
        await popup.close();
        if (mode === "deny") {
          assert.equal(result.get("error"), "access_denied");
          await b.getByText(/連携終了/).waitFor();
          await b.getByText("手渡しを終了").click();
          return;
        }
        const data = {
          client_id,
          redirect_uri,
          resource,
          code: result.get("code"),
          grant_type: "authorization_code",
          code_verifier: verifier,
        };
        if (mode === "rotate-code") {
          value.generation = randomBytes(32).toString("hex");
          store(value);
          assert.equal(await declared(), true);
          assert.equal((await exchange(data)).status, 400);
          await b.getByText(/連携終了/).waitFor();
          await b.getByText("手渡しを終了").click();
          return;
        }
        if (mode === "expire") {
          await new Promise((resolve) => {
            child.once("message", resolve);
            child.send(61000); // Also start a fresh rate-limit window.
          });
          assert.equal((await exchange(data)).status, 400);
          await b.getByText("連携を取り消す").click();
          await b.getByText("手渡しを終了").click();
          await wait(100);
          return;
        }
        for (const bad of [
          { code_verifier: token() },
          { client_id: clients[1][1] + "bad" },
          { resource: origin },
          { redirect_uri: redirect_uri + "/" },
        ])
          assert.equal((await exchange({ ...data, ...bad })).status, 400);
        const r = await exchange(data);
        assert.equal(r.status, 200);
        const bearer = await r.json();
        assert.ok(!bearer.refresh_token && bearer.expires_in <= 180);
        const rpc = async (
          method,
          params = {},
          headers = {},
          version = modern,
        ) => {
          const modernRequest = version !== legacy;
          const p = modernRequest
            ? {
                ...params,
                _meta: {
                  "io.modelcontextprotocol/protocolVersion": version,
                  "io.modelcontextprotocol/clientCapabilities": {},
                },
              }
            : params;
          const h = {
            "Content-Type": "application/json",
            accept: "application/json, text/event-stream",
            authorization: "Bearer " + bearer.access_token,
            "MCP-Protocol-Version": version,
            ...(modernRequest
              ? {
                  "Mcp-Method": method,
                  ...(params.name ? { "Mcp-Name": params.name } : {}),
                }
              : {}),
            ...headers,
          };
          return request(
            "/mcp",
            JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: p }),
            h,
          );
        };
        const read = { name: "excerpt_read" },
          write = { name: "reply_draft", arguments: { text: draft } };
        if (mode === "rotate-token") {
          assert.equal((await rpc("tools/list")).status, 200);
          value.generation = randomBytes(32).toString("hex");
          store(value);
          assert.equal(await declared(), true);
          assert.equal(
            await browserPost(b, { op: "share", control, value: message }),
            400,
          );
          assert.equal((await rpc("tools/call", read)).status, 401);
          await b.getByText(/連携終了/).waitFor();
          await b.getByText("手渡しを終了").click();
          return;
        }
        if (mode === "replay" || mode === "revoke") {
          const revoke = (id) =>
            request(
              "/oauth/revoke",
              new URLSearchParams({
                client_id: id,
                token: bearer.access_token,
              }),
              {},
            );
          assert.equal((await revoke("https://invalid.example")).status, 200);
          assert.equal((await rpc("tools/list")).status, 200);
          if (mode === "replay")
            assert.equal((await exchange(data)).status, 400);
          else {
            assert.equal((await revoke(client_id)).status, 200);
            assert.equal((await revoke(client_id)).status, 200);
          }
          assert.equal((await rpc("tools/list")).status, 401);
          await b.getByText(/連携終了/).waitFor();
          await b.getByText("手渡しを終了").click();
          return;
        }
        const unauth = await rpc("tools/list", {}, { authorization: "" });
        assert.ok(
          unauth.status === 401 &&
            unauth.headers.get("www-authenticate").includes(origin + metadata),
        );
        assert.equal(
          (await rpc("tools/list", {}, { Origin: "https://invalid.example" }))
            .status,
          403,
        );
        for (const headers of [
          { "Mcp-Method": "ping" },
          { "Mcp-Name": "reply_draft" },
          { "MCP-Protocol-Version": legacy },
        ])
          assert.equal(
            (await (await rpc("tools/call", read, headers)).json()).error.code,
            -32020,
          );
        assert.equal(
          (await (await rpc("tools/list", {}, {}, "1900-01-01")).json()).error
            .code,
          -32022,
        );
        assert.equal(
          (await (await rpc("server/discover")).json()).result.ttlMs,
          0,
        );
        const list = (await (await rpc("tools/list")).json()).result;
        assert.deepEqual(
          list.tools.map((x) => x.name),
          ["excerpt_read", "reply_draft"],
        );
        assert.equal(list.cacheScope, "private");
        assert.equal((await rpc("tools/call", read)).status, 400);
        assert.equal((await rpc("tools/call", write)).status, 400);
        await b.getByText(/平文で扱うことに同意/).click();
        await b.getByText("外部 AI の読み取り待ち").waitFor();
        if (mode === "cancel") {
          let block = true;
          await b.route("**/api/remote", async (r) => {
            if (block && r.request().postDataJSON().op === "cancel") {
              block = false;
              return r.abort();
            }
            return r.continue();
          });
          await b.getByText("連携を取り消す").click();
          await b.getByText(/取消を確認できません/).waitFor();
          assert.equal(await b.getByText(/連携終了/).count(), 0);
          await b.getByText("取消を再試行").click();
          await b.getByText(/連携終了/).waitFor();
          await b.getByText("手渡しを終了").click();
          await wait(100);
          assert.equal((await rpc("tools/call", read)).status, 401);
          return;
        }
        if (mode === "end") {
          if (cache) {
            // Even an already shared excerpt must be inaccessible to the old bearer.
            store(value);
            assert.equal(await declared(), true);
            assert.equal((await rpc("tools/call", read)).status, 401);
            store({ ...value, expires: issued + 1 });
            assert.equal(await declared(), undefined);
            assert.equal((await rpc("tools/call", read)).status, 401);
          }
          await a.click("#end");
          await b.locator(".handoff").waitFor({ state: "detached" });
          assert.equal((await rpc("tools/call", read)).status, 401);
          return;
        }
        assert.equal(
          (await rpc("initialize", { protocolVersion: legacy }, {}, legacy))
            .status,
          200,
        );
        const calls = await Promise.all([
          rpc("tools/call", read),
          rpc("tools/call", read, {}, legacy),
        ]);
        assert.deepEqual(calls.map((x) => x.status).sort(), [200, 400]);
        assert.ok((await calls.find((x) => x.ok).text()).includes(message));
        assert.equal(
          (await rpc("tools/call", { name: "session_send" })).status,
          400,
        );
        assert.equal((await rpc("tools/call", write)).status, 200);
        assert.equal((await rpc("tools/call", write)).status, 401);
        await b.waitForFunction(() =>
          [...document.querySelectorAll("textarea")].some(
            (x) => x.value === "合成の下書き",
          ),
        );
        await b.getByText("返信を確認").click();
        assert.equal(await a.getByText(draft, { exact: true }).count(), 0);
        await b.getByText("この内容を送信").click();
        await a.getByText(draft, { exact: true }).waitFor();
        for (const secret of [
          data.code,
          bearer.access_token,
          verifier,
          state,
          message,
          draft,
        ])
          assert.ok(!output.includes(secret));
      }
      try {
        await grant(clients[0], "deny");
        await grant(clients[1], "expire");
        if (cache) {
          await grant(clients[0], "rotate-request");
          await grant(clients[1], "rotate-code");
          await grant(clients[0], "rotate-token");
        }
        await grant(clients[0], "replay");
        await grant(clients[1], "revoke");
        await grant(clients[1], "cancel");
        await grant(clients[0], "ok");
        await grant(clients[1], "end");
      } catch (error) {
        // Do not include authorization request URLs in Playwright diagnostics.
        const line = error.stack?.match(/remote-test[.]mjs:(\d+):/)?.[1];
        throw Error("Isolated authorization test failed at line " + line);
      }
    },
  );
