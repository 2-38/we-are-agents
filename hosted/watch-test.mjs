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

test("one-command Orca watch uses the registered identity and only a fixed local target", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "waa-watch-flags-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const script = join(dir, "waa-session.mjs");
  writeFileSync(script, clientSource("https://invalid.example"));
  execFileSync(
    "python3",
    [
      "-I",
      "-c",
      `
import contextlib, io, json, os, pathlib, runpy, subprocess, sys, types

os.umask(0o077)
script = pathlib.Path(sys.argv[1])
root = script.parent / "state"
root.mkdir()
ns = runpy.run_path(str(script))["_waa_py_main"].__globals__
origin = "https://invalid.example"
name = "Synthetic Agent"
slot = root / ns["hashlib"].sha256(ns["_json_bytes"]([origin, name])).hexdigest()
slot.mkdir()
signer, _ = ns["_load_or_create_keys"](
    str(slot), {"origin": origin, "name": name, "engine": "agent", "model": "agent"}, create=True
)
aid = "60b85f75-2ad0-4571-ade5-513d189b1cef"
orca = script.parent / "synthetic-orca"
log = slot / "calls"
orca.write_text("#!" + sys.executable + "\\n" + """
import json, pathlib, sys
op = sys.argv[2]
aid = "60b85f75-2ad0-4571-ade5-513d189b1cef"
assert sys.argv[1] == "automations"
assert sys.argv[-3:] == ["--environment", "local", "--json"]
with open("calls", "a") as f:
    print(op, file=f)
mode = pathlib.Path("mode").read_text()
if op == "show":
    assert sys.argv[3:-3] == [aid]
    result = {"automation": {"id": aid, "enabled": mode != "disabled",
                              "precheck": {} if mode == "precheck" else None}}
elif op == "runs":
    assert sys.argv[3:-3] == ["--id", aid, "--limit", "1"]
    result = {"runs": [{"status": "running"}] if mode == "busy" else []}
else:
    assert op == "run" and sys.argv[3:-3] == [aid] and mode == "ready"
    result = {}
print(json.dumps({"result": result}))
""")
orca.chmod(0o700)
base = [str(script), "watch", name, "--state-dir", str(root)]
flags = ["--orca-cli", str(orca), "--automation-id", aid]
for lang in ("C", "ja_JP.UTF-8"):
    env = {**os.environ, "LC_ALL": lang}
    for args, code, field in [
        (flags[:-2], "watch_orca_options", "--automation-id"),
        (["--orca-cli", "./orca", *flags[2:]], "watch_orca_path", "--orca-cli"),
        ([*flags[:-1], "60b85f75"], "watch_orca_uuid", "--automation-id"),
    ]:
        bad = subprocess.run([sys.executable, "-I", *base, *args], env=env, capture_output=True)
        assert bad.returncode == 1 and not bad.stdout
        err = json.loads(bad.stderr)
        assert err["code"] == code and field in err["message"], err
    help_text = subprocess.check_output([sys.executable, "-I", str(script), "watch", "--help"], env=env).decode()
    assert "--orca-cli" in help_text and "--automation-id" in help_text
assert not log.exists()

cursor = ns["_b64u_encode"](bytes(32))
for mode, expected in [
    ("precheck", ["show"]),
    ("disabled", ["show"]),
    ("busy", ["show", "runs", "show", "runs"]),
    ("ready", ["show", "runs", "show", "runs", "run"]),
]:
    (slot / "mode").write_text(mode)
    def post(actual_origin, actual_signer, body):
        assert mode in ("ready", "busy"), "invalid target must fail before polling"
        assert actual_origin == origin and actual_signer["pub"] == signer["pub"]
        assert body["notice"] is True
        if mode == "busy":
            assert not body.get("after")
        if body.get("after") or (mode == "busy" and log.read_text().splitlines() == expected):
            raise KeyboardInterrupt
        return {"notice": cursor}

    ns["_companion_post"] = post
    ns["time"] = types.SimpleNamespace(time=lambda: 100, sleep=lambda seconds: None)
    sys.argv[:] = base + flags
    errors = io.StringIO()
    try:
        with contextlib.redirect_stderr(errors):
            ns["_waa_py_main"]()
        assert mode in ("busy", "ready")
    except SystemExit as err:
        assert mode in ("precheck", "disabled") and err.code == 1
        assert json.loads(errors.getvalue())["code"] == "watch_orca_target"
    assert log.read_text().splitlines() == expected
    log.unlink()
    assert not (slot / "wake.json").exists()
`,
      script,
    ],
    {
      env: { HOME: dir, PATH: process.env.PATH },
      timeout: 12000,
    },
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
