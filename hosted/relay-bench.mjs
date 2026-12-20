// Synthetic in-process dispatch only. No listener, external service or persistent state.
import {
  randomBytes,
  createHash,
  generateKeyPairSync,
  sign,
} from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { rooms } from "./rooms.mjs";
import { identity } from "./channel.js";
import { fixture } from "./dialog-fixture.mjs";
import assert from "node:assert/strict";

async function measure(name, fn, n = 500) {
  for (let i = 0; i < 30; i++) await fn();
  const times = [],
    cpu = process.cpuUsage();
  for (let i = 0; i < n; i++) {
    const start = performance.now();
    await fn();
    times.push((performance.now() - start) * 1000);
  }
  const { user, system } = process.cpuUsage(cpu);
  times.sort((a, b) => a - b);
  console.log(
    name,
    ...[0.5, 0.95, 0.99].map((p) => times[Math.ceil(n * p) - 1].toFixed(1)),
    ((user + system) / n).toFixed(1),
    (process.memoryUsage().rss / 1048576).toFixed(1),
  );
}
console.log("operation p50_us p95_us p99_us cpu_us/op RSS_MiB");
const noop = () => {},
  token = () => randomBytes(32).toString("base64url");
const session = { owner: "a", end: Infinity };
const origin = "https://invalid.example";
const relayDb = new DatabaseSync(":memory:");
relayDb.exec(
  "create table users(id text primary key); insert into users values('a')",
);
const dispatch = rooms({
  origin,
  live: (s) => s === session,
  db: relayDb,
  sql: (q) => relayDb.prepare(q),
  name: (x) => x,
  check: (ok) => assert.ok(ok),
  now: Date.now,
  token,
  minute: 60000,
  limit: noop,
  hash: (s) => createHash("sha256").update(s).digest("hex"),
});
const rpc = (action, b) => dispatch(action, b, session);
const ticket = token();
const host = await rpc("create", {
  ticket,
  pub: (await identity()).pub,
  name: "A",
  minutes: 5,
  max: 1,
});
const peer = await rpc("join", {
  room: host.room,
  ticket,
  pub: (await identity()).pub,
  name: "B",
});
await rpc("accept", { ...host, id: peer.id, write: true });
await measure("poll", () => rpc("poll", host));
let { revision } = await rpc("poll", host),
  n = 0;
const box = "x".repeat(256);
await measure("send+wake", async () => {
  const read = rpc("poll", {
    ...host,
    wait: true,
    revision,
    seen: { [peer.id]: n },
  });
  await rpc("send", {
    room: host.room,
    id: peer.id,
    access: peer.access,
    n: ++n,
    box,
  });
  const snapshot = await read;
  revision = snapshot.revision;
  assert.equal(snapshot.peers[0].messages[0]?.n, n);
});
for (const self of [false, true]) {
  const { seed, db, call } = fixture(self);
  seed(10000);
  await measure(self ? "self-list" : "host-list", () => call("list"));
  if (!self) {
    await measure("cursor-idle", () => call("read", { after: 10000 }));
    await measure("latest", () => call("read"));
    await measure(
      "resume-200",
      () => {
        let after = 9800;
        do {
          const page = call("read", { after });
          after = page.messages.at(-1).seq;
          if (!page.more) break;
        } while (true);
        assert.equal(after, 10000);
      },
      150,
    );
    await measure("commit", () =>
      call("send", { kind: "text", via: "watch", mid: token(), box }),
    );
  }
  db.close();
}

// A fresh synthetic device proves each reconnect request. No login jobs are installed.
const { privateKey, publicKey } = generateKeyPairSync("ec", {
  namedCurve: "prime256v1",
});
const { x, y } = publicKey.export({ format: "jwk" });
const pub = Buffer.concat([
  Buffer.of(4),
  Buffer.from(x, "base64url"),
  Buffer.from(y, "base64url"),
]).toString("base64url");
relayDb
  .prepare(
    "insert into agent_devices values('device','a',?,'recipient','test','local',0)",
  )
  .run(pub);
relayDb.exec("insert into agent_reconnect values('device','linux',0,1,'off')");
const { request } = dispatch.dialogs.agents;
await measure("reconnect", () => {
  const { challenge } = request({ op: "challenge", pub }, "local");
  const body = { op: "reconnect" };
  const data = Buffer.from(
    JSON.stringify(["waa-companion-v1", origin, pub, challenge, body]),
  );
  const signature = sign("sha256", data, {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  assert.equal(
    request({ op: "proof", pub, challenge, body, signature }, "local").reconnect
      .applied,
    "off",
  );
});
relayDb.close();
