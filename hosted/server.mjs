import { publicFiles, attachManifest, metadata } from "./public-build.mjs";
import { existsSync } from "node:fs";
import { rooms } from "./rooms.mjs";
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { randomBytes, createHash, createCipheriv } from "node:crypto";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";

process.umask(0o077);
const test = process.env.WAA_TEST === "1";
const origin = test ? "http://localhost:18476" : process.env.WAA_ORIGIN;
const { hostname: rpID, host } = new URL(origin);
function check(ok) {
  if (!ok) throw Error("invalid");
}
check(
  test || (new URL(origin).origin === origin && origin.startsWith("https://")),
);
const auditKey = test
  ? randomBytes(32)
  : readFileSync(process.env.WAA_AUDIT_KEY);
check(auditKey.length === 32);
const db = new DatabaseSync(test ? ":memory:" : process.env.WAA_DB);
db.exec(`pragma journal_mode=WAL; pragma max_page_count=131072;
create table if not exists users(id text primary key,name text);
create table if not exists keys(id text primary key,owner text references users, pub blob,counter integer,created integer);create index if not exists keyowner on keys(owner);
create table if not exists audit(time integer, data blob);create index if not exists audit_time on audit(time);`);
const sql = (q) => db.prepare(q);
const token = () => randomBytes(32).toString("base64url");
const hash = (s) => createHash("sha256").update(s).digest("base64url");
const now = () => Date.now();
const minute = 60000;
function audit(event, user) {
  const iv = randomBytes(12),
    cipher = createCipheriv("aes-256-gcm", auditKey, iv);
  const time = now();
  cipher.setAAD(Buffer.from(String(time)));
  sql("insert into audit values(?,?)").run(
    time,
    Buffer.concat([
      iv,
      cipher.update(JSON.stringify([event, user])),
      cipher.final(),
      cipher.getAuthTag(),
    ]),
  );
}
const pending = new Map(),
  sessions = new Map(),
  limits = new Map();
function cleanup() {
  for (const map of [pending, sessions, limits])
    for (const [id, item] of map) if (item.end <= now()) map.delete(id);
  sql("delete from audit where time<?").run(now() - 180 * 86400000);
}
setInterval(cleanup, minute).unref();
function limit(id, max) {
  let entry = limits.get(id);
  if (!entry || entry.end <= now()) {
    check(limits.size < 10000);
    limits.set(id, (entry = { count: 0, end: now() + minute }));
  }
  check(++entry.count <= max);
}
function name(s) {
  check(
    typeof s === "string" &&
      s.trim() &&
      s.length <= 40 &&
      !/[\p{Cc}\p{Cf}]/u.test(s),
  );
  return s.trim();
}
const cookie = test ? "waa" : "__Host-waa";
function logoutAll(owner) {
  for (const [key, s] of sessions) if (s.owner === owner) sessions.delete(key);
  dispatch.invalidate();
}
function login(res, owner) {
  check(sessions.size < 5000);
  const secret = token();
  sessions.set(hash(secret), {
    id: hash(secret),
    owner,
    end: now() + 8 * 3600000,
    auth: now(),
  });
  res.setHeader(
    "Set-Cookie",
    cookie +
      "=" +
      secret +
      "; HttpOnly; SameSite=Strict; Path=/" +
      (test ? "" : "; Secure"),
  );
}
function fresh(s) {
  check(s && s.auth + 5 * minute > now());
}
const list = (owner) =>
  sql("select id,created from keys where owner=? order by created").all(owner);
async function api(action, b, req, res, ip) {
  if (
    process.env.WAA_DRAIN_FILE &&
    action !== "me" &&
    existsSync(process.env.WAA_DRAIN_FILE + ".checking")
  )
    throw Error("checking release");
  const sid = hash(
    (req.headers.cookie || "")
      .split("; ")
      .find((c) => c.startsWith(cookie + "="))
      ?.slice(cookie.length + 1) || "",
  );
  const current = sessions.get(sid);
  const s = current?.end > now() ? current : null;
  const owner = s?.owner;
  if (action === "me")
    return s
      ? {
          name: sql("select name from users where id=?").get(owner).name,
          keys: list(owner),
          archiveScope: hash("archive:" + owner),
        }
      : {};
  if (action === "logout") {
    if (sessions.delete(sid)) dispatch.invalidate();
    return {};
  }
  if (action === "remove") {
    fresh(s);
    check(
      list(owner).length > 1 &&
        sql("delete from keys where id=? and owner=?").run(b.id, owner).changes,
    );
    logoutAll(owner);
    audit(action, owner);
    return {};
  }
  if (action === "begin") {
    limit("auth" + ip, 20);
    const mode = b.mode;
    check(
      ["add", "register", "login", "delete"].includes(mode) &&
        pending.size < 2000,
    );
    if (mode === "add") fresh(s);
    const deleting = mode === "delete";
    if (deleting) check(s);
    const user = mode === "add" || deleting ? owner : token();
    const display =
      mode === "login" || deleting
        ? null
        : mode === "add"
          ? sql("select name from users where id=?").get(owner).name
          : name(b.name);
    const options =
      mode === "login" || deleting
        ? await generateAuthenticationOptions({
            allowCredentials: deleting
              ? list(owner).map(({ id }) => ({ id }))
              : undefined,
            rpID,
            userVerification: "required",
          })
        : await generateRegistrationOptions({
            rpID,
            rpName: "We Are Agents",
            userID: Buffer.from(user),
            userName: display + " · " + user.slice(0, 8),
            userDisplayName: display,
            authenticatorSelection: {
              residentKey: "required",
              userVerification: "required",
            },
            excludeCredentials: list(user),
          });
    const id = token();
    pending.set(id, {
      mode,
      user,
      display,
      sid,
      challenge: options.challenge,
      end: now() + 2 * minute,
    });
    return { id, options };
  }
  if (action === "finish") {
    const p = pending.get(b.id);
    pending.delete(b.id);
    check(p && p.sid === sid && p.end > now());
    const args = {
      response: b.response,
      expectedChallenge: p.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
    };
    let user = p.user;
    if (p.mode === "login" || p.mode === "delete") {
      const k = sql("select * from keys where id=?").get(b.response.id);
      check(
        k &&
          (b.response.response.userHandle ===
            Buffer.from(k.owner).toString("base64url") ||
            (p.mode === "delete" && !b.response.response.userHandle)),
      );
      const v = await verifyAuthenticationResponse({
        ...args,
        credential: { id: k.id, publicKey: k.pub, counter: k.counter },
      });
      check(
        v.verified &&
          sql("update keys set counter=? where id=? and counter=?").run(
            v.authenticationInfo.newCounter,
            k.id,
            k.counter,
          ).changes,
      );
      user = k.owner;
      if (p.mode === "delete") {
        check(
          s &&
            sessions.get(sid) === s &&
            s.end > now() &&
            owner === p.user &&
            owner === user,
        );
        db.exec("begin");
        try {
          sql("delete from bots where owner=?").run(owner);
          sql("delete from keys where owner=?").run(owner);
          check(sql("delete from users where id=?").run(owner).changes === 1);
          audit("delete", owner);
          db.exec("commit");
        } catch (e) {
          db.exec("rollback");
          throw e;
        }
        logoutAll(owner);
        return {};
      }
    } else {
      const v = await verifyRegistrationResponse(args);
      check(v.verified);
      const c = v.registrationInfo.credential;
      if (p.mode === "add") {
        fresh(s);
        check(
          s.owner === user && sessions.get(sid) === s && list(user).length < 8,
        );
      } else check(sql("select count(*) n from users").get().n < 20000);
      db.exec("begin");
      try {
        if (p.mode === "register")
          sql("insert into users values(?,?)").run(user, p.display);
        sql("insert into keys values(?,?,?, ?,?)").run(
          c.id,
          user,
          c.publicKey,
          c.counter,
          now(),
        );
        db.exec("commit");
      } catch (e) {
        db.exec("rollback");
        throw e;
      }
    }
    if (sessions.delete(sid)) dispatch.invalidate();
    login(res, user);
    audit(p.mode, user);
    return {};
  }
  if (
    (action === "create" || (action === "agent" && b.op === "start")) &&
    process.env.WAA_DRAIN_FILE &&
    existsSync(process.env.WAA_DRAIN_FILE)
  )
    throw Error("draining");
  return dispatch(action, b, s, ip, res);
}
const dispatch = rooms({
  live: (s) => s.end > now() && sessions.get(s.id) === s,
  db,
  sql,
  check,
  token,
  hash,
  name,
  limit,
  now,
  minute,
  audit,
  fresh,
});
// Optional local signal. No route, participant data or room identifier.
if (process.env.WAA_STATUS_FILE)
  process.on("SIGUSR2", () => {
    const path = process.env.WAA_STATUS_FILE;
    try {
      writeFileSync(
        path + ".new",
        JSON.stringify({ timestamp: now(), rooms: dispatch.count() }),
        { mode: 0o600 },
      );
      renameSync(path + ".new", path);
    } catch {
      console.error("Unable to update local room count");
    }
  });
const assets = publicFiles(origin);
let manifestInfo = metadata();
attachManifest(assets, manifestInfo);
function refreshManifest() {
  const info = metadata();
  if (JSON.stringify(info) === JSON.stringify(manifestInfo)) return;
  check(info.sha256 === manifestInfo.sha256);
  assets.delete("/.well-known/waa-build.json");
  attachManifest(assets, info);
  manifestInfo = info;
}
const server = http.createServer(
  { requestTimeout: 10000, headersTimeout: 5000 },
  async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; img-src 'self' data:",
    );
    try {
      check(req.headers.host === host);
      const ip = req.headers["cf-connecting-ip"] || "local";
      check(typeof ip === "string" && ip.length <= 64);
      limit("all", 12000);
      limit("ip" + ip, 600);
      if (req.url === "/verify" || req.url === "/.well-known/waa-build.json")
        refreshManifest();
      // Poppy 1.0 §3.2 requires an explicit absence of a site-level issuer.
      if (
        req.url === "/.well-known/oauth-protected-resource" &&
        ["GET", "HEAD"].includes(req.method)
      ) {
        res.writeHead(404);
        return res.end();
      }
      const asset = assets.get(req.url);
      if ((req.method === "GET" || req.method === "HEAD") && asset) {
        if (req.url === "/waa-session.mjs")
          res.setHeader(
            "Content-Disposition",
            'attachment; filename="waa-session.mjs"',
          );
        res.setHeader("Content-Type", asset.type + "; charset=utf-8");
        res.setHeader("Content-Length", Buffer.byteLength(asset.body));
        return res.end(req.method === "HEAD" ? undefined : asset.body);
      }
      check(
        req.method === "POST" &&
          req.headers.origin === origin &&
          req.headers["content-type"] === "application/json" &&
          /^\/api\/[a-z]+$/.test(req.url),
      );
      const parts = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        check(size <= 32768);
        parts.push(chunk);
      }
      const data = await api(
        req.url.slice(5),
        JSON.parse(Buffer.concat(parts)),
        req,
        res,
        ip,
      );
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(data));
    } catch {
      res.writeHead(400);
      res.end("{}");
    }
  },
);
server.maxConnections = 256;
server.listen(18476, "127.0.0.1");
