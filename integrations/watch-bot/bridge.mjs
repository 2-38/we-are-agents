// Run on the Bot's own machine. The hosted service can request proofs of
// availability, never a prompt, a command, a delivery or an approval.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  constants,
  closeSync,
  openSync,
  fstatSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { isAbsolute, dirname, join } from "node:path";
import {
  createHash,
  randomBytes,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
} from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const exec = promisify(execFile);
function check(ok) {
  if (!ok) throw Error("Unavailable");
}
function trusted(path) {
  const file = statSync(path);
  check(
    file.isFile() &&
      [0, process.getuid()].includes(file.uid) &&
      !(file.mode & 0o022),
  );
  return [file.dev, file.ino, file.ctimeMs].join("/");
}

// The only subprocess is a pinned, local read-only identity check. Its
// arguments and environment never contain any bytes from the network.
export function localBot({ cli, id, name }) {
  check(
    isAbsolute(cli) && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id),
  );
  const file = realpathSync(cli),
    pin = trusted(file);
  const env = { PATH: "/usr/bin:/bin" };
  for (const k of ["HOME", "USER", "XDG_RUNTIME_DIR"])
    if (process.env[k]) env[k] = process.env[k];
  return async () => {
    check(trusted(file) === pin);
    const { stdout } = await exec(
      file,
      ["bot", "list", "--environment", "local", "--json"],
      {
        env,
        cwd: "/",
        timeout: 4500,
        killSignal: "SIGKILL",
        maxBuffer: 1024 * 1024,
      },
    );
    const result = JSON.parse(stdout);
    check(result.ok === true && Array.isArray(result.result.bots));
    const matches = result.result.bots.filter((b) => b.id === id);
    check(
      matches.length === 1 &&
        matches[0].name === name &&
        matches[0].paused === false,
    );
  };
}
function publicPoint(privateKey) {
  const { x, y, crv } = createPublicKey(privateKey).export({ format: "jwk" });
  check(crv === "P-256");
  return Buffer.concat([
    Buffer.from([4]),
    Buffer.from(x, "base64url"),
    Buffer.from(y, "base64url"),
  ]).toString("base64url");
}
const word = (s) => typeof s === "string" && /^[\w-]{43}$/.test(s);

function transport(origin, pub, signal, request) {
  return async (op, data = {}) => {
    signal.throwIfAborted();
    if (request) return request({ pub, op, ...data });
    const r = await fetch(origin + "/api/botlink", {
      method: "POST",
      headers: { Origin: origin, "Content-Type": "application/json" },
      body: JSON.stringify({ pub, op, ...data }),
      redirect: "error",
      credentials: "omit",
      signal: AbortSignal.any([signal, AbortSignal.timeout(16000)]),
    });
    check(
      r.ok && r.headers.get("content-type")?.startsWith("application/json"),
    );
    const chunks = [];
    let n = 0;
    for await (const bytes of r.body) {
      n += bytes.length;
      check(n <= 2048);
      chunks.push(bytes);
    }
    return JSON.parse(Buffer.concat(chunks));
  };
}

// No running job or remote proof handler can invoke this path. It issues
// a single-use request link, not a session, identity key or permission.
export async function invitation({
  origin,
  owner,
  privateKey,
  current,
  request,
}) {
  check(
    word(owner) &&
      new URL(origin).origin === origin &&
      (origin.startsWith("https://") ||
        (request && origin.startsWith("http://localhost:"))),
  );
  const call = transport(
    origin,
    publicPoint(privateKey),
    AbortSignal.timeout(25000),
    request,
  );
  await current();
  const { nonce } = await call("hello");
  check(word(nonce));
  const secret = randomBytes(32);
  const sha = (v) => createHash("sha256").update(v).digest("base64url");
  const commitment = sha("waa-offer:" + sha(secret));
  const input = JSON.stringify([
    "waa-phone-offer-v1",
    origin,
    owner,
    nonce,
    commitment,
  ]);
  await current();
  const signature = sign("sha256", Buffer.from(input), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  const { room, until } = await call("offer", { nonce, commitment, signature });
  check(
    word(room) &&
      Number.isSafeInteger(until) &&
      until > Date.now() &&
      until < Date.now() + 25 * 60 * 60000,
  );
  return {
    link: origin + "/#ask1." + room + "." + secret.toString("base64url"),
    until,
  };
}
// A random challenge and a domain-separated request digest are the only
// payload. In particular this is not a general signing oracle for CLI keys.
export async function serve({
  origin,
  privateKey,
  current,
  signal,
  request,
  ready,
}) {
  const pub = publicPoint(privateKey);
  function proof(op, nonce, digest) {
    check(
      word(nonce) &&
        (op === "listen"
          ? digest === null
          : ["connect", "check", "create", "join"].includes(op) &&
            word(digest)),
    );
    const input = JSON.stringify(["waa-phone-v1", origin, op, nonce, digest]);
    return sign("sha256", Buffer.from(input), {
      key: privateKey,
      dsaEncoding: "ieee-p1363",
    }).toString("base64url");
  }
  const call = transport(origin, pub, signal, request);
  let backoff = 1000;
  while (!signal.aborted) {
    try {
      await current();
      let checked = Date.now();
      let { nonce } = await call("hello");
      while (!signal.aborted) {
        const start = Date.now();
        const next = await call("listen", {
          nonce,
          signature: proof("listen", nonce, null),
        });
        nonce = next.nonce;
        check(word(nonce));
        backoff = 1000;
        if (next.job || Date.now() - checked >= 20000) {
          await current();
          checked = Date.now();
        }
        if (ready) {
          ready();
          ready = undefined;
        }
        if (next.job) {
          const j = next.job;
          check(j.op !== "listen");
          await call("reply", {
            nonce: j.nonce,
            signature: proof(j.op, j.nonce, j.digest),
          });
        }
        const cooldown = 500 - (Date.now() - start);
        if (cooldown > 0) await delay(cooldown, undefined, { signal });
      }
    } catch {
      if (signal.aborted) return;
      await delay(backoff, undefined, { signal }).catch(() => {});
      backoff = Math.min(20000, backoff * 2);
    }
  }
}

function readPrivate(path) {
  const fd = openSync(
    path,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const st = fstatSync(fd);
    check(
      st.isFile() &&
        st.uid === process.getuid() &&
        !(st.mode & 0o077) &&
        st.size < 8192,
    );
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}
async function main() {
  process.umask(0o077);
  const [mode, path, output, applicationFile] = process.argv.slice(2);
  const witness = mode === "witness-owner-decision";
  check(process.argv.length === (witness ? 6 : mode === "invite" ? 5 : 4));
  check(isAbsolute(path));
  const root = dirname(path),
    dir = statSync(root);
  check(
    dir.isDirectory() && dir.uid === process.getuid() && !(dir.mode & 0o077),
  );
  const config = JSON.parse(readPrivate(path));
  const { origin, name, owner } = config;
  check(
    new URL(origin).origin === origin &&
      origin.startsWith("https://") &&
      word(owner) &&
      typeof name === "string" &&
      name === name.trim() &&
      name.length > 0 &&
      name.length <= 40 &&
      !/[\p{Cc}\p{Cf}]/u.test(name),
  );
  const current = localBot(config);
  await current();
  const keyPath = join(root, "bot.pem");
  if (mode === "init") {
    const { privateKey } = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    writeFileSync(
      keyPath,
      privateKey.export({ format: "pem", type: "pkcs8" }),
      { flag: "wx", mode: 0o600 },
    );
    writeFileSync(
      join(root, "provision.json"),
      JSON.stringify([{ owner, name, pub: publicPoint(privateKey) }]) + "\n",
      { flag: "wx", mode: 0o600 },
    );
    return;
  }
  const privateKey = createPrivateKey(readPrivate(keyPath));
  const [pin] = JSON.parse(readPrivate(join(root, "provision.json")));
  check(
    pin.name === name &&
      pin.owner === owner &&
      pin.pub === publicPoint(privateKey),
  );
  if (mode === "check") return;
  if (mode === "invite" || witness) {
    check(isAbsolute(output));
    const dir = statSync(dirname(output));
    check(
      dir.isDirectory() && dir.uid === process.getuid() && !(dir.mode & 0o077),
    );
    const fd = openSync(
      output,
      constants.O_EXCL |
        constants.O_CREAT |
        constants.O_WRONLY |
        constants.O_NOFOLLOW,
      0o600,
    );
    try {
      let result;
      if (witness) {
        // Only a local operator can request this offline signature. It is
        // useless to an HTTP client or to the signer without console access.
        check(isAbsolute(applicationFile));
        const { decisionPayload } = await import("../../hosted/contacts.mjs");
        const data = JSON.parse(readPrivate(applicationFile));
        const { pins, rooms, at } = data;
        check(
          data.origin === origin &&
            data.owner === owner &&
            data.pub === pin.pub &&
            data.mode === "two-way" &&
            Array.isArray(pins) &&
            Array.isArray(rooms) &&
            rooms.length === pins.length &&
            pins.length > 0 &&
            pins.length <= 16 &&
            new Set(pins).size === pins.length &&
            new Set(rooms).size === rooms.length &&
            pins.every(word) &&
            rooms.every(
              (x) => typeof x === "string" && /^[a-f0-9]{64}$/.test(x),
            ) &&
            Number.isSafeInteger(at) &&
            at <= Date.now() &&
            Date.now() - at < 86400000,
        );
        await current();
        result = {
          origin,
          owner,
          pub: pin.pub,
          mode: "two-way",
          pins,
          rooms,
          at,
          seals: pins.map((p) =>
            sign("sha256", decisionPayload(origin, owner, p, at), {
              key: privateKey,
              dsaEncoding: "ieee-p1363",
            }).toString("base64url"),
          ),
        };
      } else result = await invitation({ origin, owner, privateKey, current });
      writeFileSync(fd, JSON.stringify(result) + "\n");
    } finally {
      closeSync(fd);
    }
    return;
  }
  check(mode === "serve");
  const stop = new AbortController();
  for (const event of ["SIGINT", "SIGTERM"])
    process.once(event, () => stop.abort());
  await serve({
    origin,
    privateKey,
    current,
    signal: stop.signal,
    ready: () => console.error("Watch accepted the Bot proof."),
  });
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  main().catch(() => {
    console.error(
      "Check the local Bot, Watch origin and private configuration.",
    );
    process.exitCode = 1;
  });
}
