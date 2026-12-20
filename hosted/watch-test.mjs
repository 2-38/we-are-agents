import { test } from "node:test";
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { setImmediate as tick } from "node:timers/promises";
import { channel, identity, encode, watchCipher } from "./channel.js";
import { clientSource } from "./download.mjs";

test("the downloadable CLI also parses as Python", () => {
  execFileSync(
    "python3",
    [
      "-I",
      "-c",
      "import sys; compile(sys.stdin.buffer.read(), 'waa-session.mjs', 'exec')",
    ],
    { input: clientSource("https://invalid.example") },
  );
});

const key = () => encode(crypto.getRandomValues(new Uint8Array(32)));
const entry = {
  name: "架空の相手",
  sent: false,
  text: "合成メッセージ",
  at: Date.now(),
};
test("Watch authenticates the whole record, sequence and device generation", async () => {
  const secret = key(),
    sender = await watchCipher(secret),
    reader = await watchCipher(secret);
  const a = await sender.seal(entry);
  await assert.rejects((await watchCipher(key())).open(a));
  await assert.rejects(reader.open({ ...a, n: 2 }));
  await assert.rejects(
    reader.open({ ...a, box: (a.box[0] === "A" ? "B" : "A") + a.box.slice(1) }),
  );
  const both = await Promise.allSettled([reader.open(a), reader.open(a)]);
  assert.equal(both.filter((r) => r.status === "fulfilled").length, 1);
  assert.deepEqual(both.find((r) => r.status === "fulfilled").value, entry);
  const b = await sender.seal({ ...entry, sent: true });
  const max = {
    ...entry,
    name: "仮".repeat(40),
    text: "a" + "\0".repeat(4095),
    sent: true,
  };
  const c = await sender.seal(max);
  assert.ok(c.box.length <= 24576);
  assert.deepEqual(await reader.open(c), max);
  await assert.rejects(reader.open(b));
  await assert.rejects(reader.open(c));
  for (const fields of [
    { name: "x\n" },
    { at: NaN },
    { sent: 1 },
    { text: "字".repeat(1366) },
    { text: "\ud800" },
    { text: "" },
    { data: "no" },
  ]) {
    await assert.rejects(sender.seal({ ...entry, ...fields }));
  }
  await assert.rejects(watchCipher(secret + "."));
});

async function eventually(check) {
  for (let i = 0; i < 2000; i++) {
    if (check()) return;
    await tick();
  }
  assert.fail("No expected state transition");
}

// Exercise the downloadable CLI with a mock transport and the real channel,
// without opening sockets, using a TTY or accepting an external invite.
async function fixture(t, watch = true) {
  const root = mkdtempSync(join(tmpdir(), "waa-watch-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const file = join(root, "test.mjs");
  const cli = clientSource("https://invalid.example");
  const index = cli.lastIndexOf("\nmain().then(");
  assert.ok(index > 0);
  writeFileSync(
    file,
    cli.slice(0, index) + "\nexport {approveDevice,conversation};",
  );
  const { approveDevice, conversation } = await import(pathToFileURL(file));
  const code = key(),
    secret = key(),
    room = key(),
    id = key(),
    ticket = key(),
    access = key();
  const device = await identity(),
    peer = await identity();
  const local = await channel(device, peer.pub, ticket, room, id, false);
  const remote = await channel(peer, device.pub, ticket, room, id, true);
  const reader = await watchCipher(secret);
  await assert.rejects(approveDevice(code + "." + code, true));
  await assert.rejects(approveDevice(code + "." + secret + ".extra", true));
  await approveDevice(watch ? code + "." + secret : code, true);
  const packets = [],
    requests = [],
    polls = [];
  const setup = {};
  t.mock.method(globalThis, "fetch", async (url, options) => {
    const action = url.split("/").at(-1),
      b = JSON.parse(options.body);
    requests.push({ action, b });
    let response = {};
    if (action === "poll")
      response = await new Promise((resolve) => polls.push(resolve));
    if (action === "send") setup.onSend?.();
    if (action === "send" && setup.deny) return { ok: false, status: 403 };
    if (action === "poll" && response.disconnect) throw new TypeError();
    if (action === "mirror") {
      packets.push({ n: b.n, box: b.box });
      if (setup.hold)
        return new Promise((resolve, reject) => {
          options.signal.addEventListener(
            "abort",
            () => {
              setup.aborted = true;
              reject(Error());
            },
            { once: true },
          );
        });
      if (setup.denyMirror) return { ok: false, status: 403 };
    }
    return { ok: true, status: 200, json: async () => response };
  });
  const s = conversation(
    { room, id, access },
    local,
    entry.name,
    Date.now() + 60000,
    true,
    false,
  );
  const task = s.poll();
  async function advance(messages, accepted = true) {
    await eventually(() => polls.length);
    polls.shift()({ accepted, write: true, messages, revision: key() });
    await eventually(() => polls.length);
  }
  t.after(async () => {
    await s.leave();
    polls.shift()?.({});
    await task;
    assert.ok(
      requests.every(
        ({ b }) =>
          b.device === code &&
          ![secret, ticket, entry.text].some((v) =>
            JSON.stringify(b).includes(v),
          ),
      ),
    );
    for (const { b } of requests.filter((r) => r.action === "mirror"))
      assert.deepEqual(Object.keys(b).sort(), [
        "access",
        "box",
        "device",
        "id",
        "n",
        "room",
      ]);
  });
  return { s, setup, remote, advance, reader, packets, polls };
}
test("Watch opt-in, acceptance and separate authenticated send and receive", async (t) => {
  const { s, setup, remote, advance, reader, packets } = await fixture(t);
  await advance([], false);
  await assert.rejects(s.send(entry.text));
  await advance([await remote.seal("{}", true), await remote.seal(entry.text)]);
  await eventually(() => packets.length === 1);
  const first = await reader.open(packets[0]);
  assert.equal(first.text, entry.text);
  assert.equal(first.sent, false);
  assert.equal(s.read().messages[0].text, entry.text);
  setup.deny = true;
  await assert.rejects(s.send(entry.text));
  setup.deny = false;
  await s.send(entry.text);
  await eventually(() => packets.length === 2);
  assert.equal((await reader.open(packets[1])).sent, true);
  await advance([], false);
  await assert.rejects(s.send(entry.text));
  assert.equal(packets.length, 2);
});
test("no Watch key produces no copies", async (t) => {
  const { s, remote, advance, packets } = await fixture(t, false);
  await advance([await remote.seal(entry.text)]);
  await s.send(entry.text);
  await tick();
  assert.equal(packets.length, 0);
});
test("leaving cancels a blocked mirror and drops the tail without blocking chat", async (t) => {
  const { s, setup, advance, packets } = await fixture(t);
  setup.hold = true;
  await advance([]);
  await s.send(entry.text);
  await eventually(() => packets.length === 1);
  await s.send(entry.text);
  await s.leave();
  assert.equal(setup.aborted, true);
  assert.equal(packets.length, 1);
});
test("revoked mirror fails separately and never retries", async (t) => {
  const { s, setup, advance, packets } = await fixture(t);
  setup.denyMirror = true;
  await advance([]);
  await s.send(entry.text);
  await eventually(() => packets.length === 1);
  await tick();
  await s.send(entry.text);
  await tick();
  assert.equal(packets.length, 1);
});
test("late send acknowledgement does not mirror after expiry", async (t) => {
  const { s, setup, advance, packets } = await fixture(t);
  await advance([]);
  const expired = Date.now() + 61000;
  setup.onSend = () => t.mock.method(Date, "now", () => expired);
  await s.send(entry.text);
  await tick();
  assert.equal(packets.length, 0);
});
test("a poll disconnect aborts Watch even when conversation polling recovers", async (t) => {
  const { s, setup, advance, packets, polls } = await fixture(t);
  setup.hold = true;
  await advance([]);
  await s.send(entry.text);
  await eventually(() => packets.length === 1);
  polls.shift()({ disconnect: true });
  await eventually(() => setup.aborted);
  for (let i = 0; !polls.length && i < 100; i++)
    await new Promise((resolve) => setTimeout(resolve, 10));
  await advance([]);
  await s.send(entry.text);
  await tick();
  assert.equal(packets.length, 1);
});
