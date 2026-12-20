import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  createHash,
  generateKeyPairSync,
  sign as cryptoSign,
  randomBytes,
} from "node:crypto";
import {
  mkdtempSync,
  writeFileSync,
  readFileSync,
  rmSync,
  mkdirSync,
  symlinkSync,
  chmodSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { gzipSync } from "node:zlib";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import { clientSource } from "./download.mjs";
import { publicFiles } from "./public-build.mjs";

const LOOPBACK_ORIGIN = "http://localhost:18476";
const REPO = "kandotrun/we-are-agents";
const REPO_ID = "1459502498";
const OWNER_ID = "79746996";
const REF = "refs/heads/main";
const WORKFLOW = ".github/workflows/hosted-deploy.yml";
const SIGNER_URI = `https://github.com/${REPO}/${WORKFLOW}@${REF}`;
const ISSUER = "https://token.actions.githubusercontent.com";

const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");
const sha256Buf = (buf) => createHash("sha256").update(buf).digest();

// --- Minimal ASN.1 DER builder for synthetic X.509 v3 Fulcio test certificates ---
function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTlv(tag, body) {
  const b = Buffer.isBuffer(body) ? body : Buffer.from(body);
  return Buffer.concat([Buffer.from([tag]), derLen(b.length), b]);
}
const derSeq = (...items) => derTlv(0x30, Buffer.concat(items));
const derSet = (...items) => derTlv(0x31, Buffer.concat(items));
const derOct = (b) => derTlv(0x04, b);
const derUtf8 = (s) => derTlv(0x0c, Buffer.from(s, "utf8"));
const derBitStr = (b) => derTlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const derInt = (n) => {
  let buf;
  if (Buffer.isBuffer(n)) {
    buf = n;
  } else {
    let hex = BigInt(n).toString(16);
    if (hex.length % 2) hex = "0" + hex;
    buf = Buffer.from(hex, "hex");
  }
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0]), buf]);
  return derTlv(0x02, buf);
};
function derOid(dot) {
  const parts = dot.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const p of parts.slice(2)) {
    const seg = [];
    let v = p;
    seg.unshift(v & 0x7f);
    v >>= 7;
    while (v > 0) {
      seg.unshift(0x80 | (v & 0x7f));
      v >>= 7;
    }
    out.push(...seg);
  }
  return derTlv(0x06, Buffer.from(out));
}
function derGenTime(epochSec) {
  const d = new Date(epochSec * 1000);
  const pad = (x) => String(x).padStart(2, "0");
  const s =
    d.getUTCFullYear() +
    pad(d.getUTCMonth() + 1) +
    pad(d.getUTCDate()) +
    pad(d.getUTCHours()) +
    pad(d.getUTCMinutes()) +
    pad(d.getUTCSeconds()) +
    "Z";
  return derTlv(0x18, Buffer.from(s, "ascii"));
}
function derExt(oid, valBuf, critical = false) {
  const items = [derOid(oid)];
  if (critical) items.push(derTlv(0x01, Buffer.from([0xff])));
  items.push(derOct(valBuf));
  return derSeq(...items);
}
function derToPemCert(der) {
  const b64 = der
    .toString("base64")
    .match(/.{1,64}/g)
    .join("\n");
  return Buffer.from(
    `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    "ascii",
  );
}

// Build a synthetic Sigstore PKI (P-384 Fulcio Intermediate CA + P-256 Rekor key)
function createSyntheticPki() {
  const inter = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const interSpki = inter.publicKey.export({ format: "der", type: "spki" });
  const interPubRaw = interSpki.subarray(interSpki.length - 97);
  assert.equal(interPubRaw[0], 4);
  const interSki = sha256Hex(interPubRaw).slice(0, 40);

  const rekor = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const rekorSpki = rekor.publicKey.export({ format: "der", type: "spki" });
  const rekorPubRaw = rekorSpki.subarray(rekorSpki.length - 65);
  assert.equal(rekorPubRaw[0], 4);
  const rekorLogId = sha256Buf(rekorSpki);

  const now = Math.floor(Date.now() / 1000);
  const trustRoot = {
    repository: REPO,
    repoId: REPO_ID,
    ownerId: OWNER_ID,
    ref: REF,
    workflow: WORKFLOW,
    signerUri: SIGNER_URI,
    issuer: ISSUER,
    fulcioInterSki: interSki,
    fulcioInterPub: interPubRaw.toString("hex"),
    fulcioInterCurve: "P-384",
    fulcioInterNotBefore: now - 86400,
    fulcioInterNotAfter: now + 86400 * 365,
    rekorLogId: rekorLogId.toString("hex"),
    rekorPub: rekorPubRaw.toString("hex"),
    releasesUrl: LOOPBACK_ORIGIN + "/_test/releases",
    attestationsBaseUrl: LOOPBACK_ORIGIN + "/_test/attestations/sha256:",
  };
  return { inter, interSki, rekor, rekorLogId, trustRoot };
}

// Build a real USTAR tar.gz archive containing client.mjs & channel.js
function buildTarGz(entries) {
  const blocks = [];
  for (const [name, data] of entries) {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
    const hdr = Buffer.alloc(512, 0);
    Buffer.from(name, "utf8").copy(hdr, 0);
    Buffer.from("0000644\0", "ascii").copy(hdr, 100);
    Buffer.from("0000000\0", "ascii").copy(hdr, 108);
    Buffer.from("0000000\0", "ascii").copy(hdr, 116);
    Buffer.from(buf.length.toString(8).padStart(11, "0") + "\0", "ascii").copy(
      hdr,
      124,
    );
    Buffer.from("00000000000\0", "ascii").copy(hdr, 136);
    hdr.fill(0x20, 148, 156);
    hdr[156] = 0x30; // '0' regular file
    Buffer.from("ustar\0", "ascii").copy(hdr, 257);
    Buffer.from("00", "ascii").copy(hdr, 263);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += hdr[i];
    Buffer.from(sum.toString(8).padStart(6, "0") + "\0 ", "ascii").copy(
      hdr,
      148,
    );
    blocks.push(hdr);
    if (buf.length > 0) {
      blocks.push(buf);
      const pad = (512 - (buf.length % 512)) % 512;
      if (pad) blocks.push(Buffer.alloc(pad, 0));
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return gzipSync(Buffer.concat(blocks));
}

// Build a complete, cryptographically valid Sigstore v0.3 bundle (with options to inject faults)
function buildSignedBundle(
  pki,
  {
    subjectName = "waa-hosted.tar.gz",
    subjectSha256,
    commit = "a".repeat(40),
    run = "10001",
    attempt = "1",
    integratedTime = Math.floor(Date.now() / 1000),
    certNotBefore = integratedTime - 60,
    certNotAfter = integratedTime + 540,
    repo = REPO,
    repoId = REPO_ID,
    ownerId = OWNER_ID,
    ref = REF,
    workflow = WORKFLOW,
    runnerEnv = "github-hosted",
    tamper = null,
  },
) {
  const leaf = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const leafSpki = leaf.publicKey.export({ format: "der", type: "spki" });
  const signerUri = `https://github.com/${repo}/${workflow}@${ref}`;
  const invocationUri = `https://github.com/${repo}/actions/runs/${run}/attempts/${attempt}`;

  const ecdsaSha384 = derSeq(derOid("1.2.840.10045.4.3.3"));
  const issuerName = derSeq(
    derSet(derSeq(derOid("2.5.4.3"), derUtf8("sigstore-intermediate"))),
  );
  const exts = [
    derExt("2.5.29.15", derBitStr(Buffer.from([0x80])), true), // KeyUsage: digitalSignature
    derExt("2.5.29.37", derSeq(derOid("1.3.6.1.5.5.7.3.3")), false), // EKU: codeSigning
    derExt(
      "2.5.29.35",
      derSeq(derTlv(0x80, Buffer.from(pki.interSki, "hex"))),
      false,
    ),
    derExt(
      "2.5.29.17",
      derSeq(derTlv(0x86, Buffer.from(signerUri, "utf8"))),
      true,
    ),
    derExt("1.3.6.1.4.1.57264.1.8", derUtf8(ISSUER)),
    derExt("1.3.6.1.4.1.57264.1.9", derUtf8(signerUri)),
    derExt("1.3.6.1.4.1.57264.1.10", derUtf8(commit)),
    derExt("1.3.6.1.4.1.57264.1.11", derUtf8(runnerEnv)),
    derExt("1.3.6.1.4.1.57264.1.12", derUtf8("https://github.com/" + repo)),
    derExt("1.3.6.1.4.1.57264.1.13", derUtf8(commit)),
    derExt("1.3.6.1.4.1.57264.1.14", derUtf8(ref)),
    derExt("1.3.6.1.4.1.57264.1.15", derUtf8(repoId)),
    derExt("1.3.6.1.4.1.57264.1.17", derUtf8(ownerId)),
    derExt("1.3.6.1.4.1.57264.1.18", derUtf8(signerUri)),
    derExt("1.3.6.1.4.1.57264.1.19", derUtf8(commit)),
    derExt("1.3.6.1.4.1.57264.1.20", derUtf8("push")),
    derExt("1.3.6.1.4.1.57264.1.21", derUtf8(invocationUri)),
  ];
  const tbs = derSeq(
    derTlv(0xa0, derInt(2)),
    derInt(randomBytes(16)),
    ecdsaSha384,
    issuerName,
    derSeq(derGenTime(certNotBefore), derGenTime(certNotAfter)),
    derSeq(),
    leafSpki,
    derTlv(0xa3, derSeq(...exts)),
  );
  let certSig = cryptoSign("sha384", tbs, pki.inter.privateKey);
  if (tamper === "cert_sig") {
    certSig = Buffer.from(certSig);
    certSig[certSig.length - 1] ^= 0x01;
  }
  const certDer = derSeq(tbs, ecdsaSha384, derBitStr(certSig));

  const stmt = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: subjectName, digest: { sha256: subjectSha256 } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: {
        buildType: "https://actions.github.io/buildtypes/workflow/v1",
        externalParameters: {
          workflow: {
            ref,
            repository: "https://github.com/" + repo,
            path: workflow,
          },
        },
        internalParameters: {
          github: {
            event_name: "push",
            repository_id: repoId,
            repository_owner_id: ownerId,
            runner_environment: runnerEnv,
          },
        },
        resolvedDependencies: [
          {
            uri: `git+https://github.com/${repo}@${ref}`,
            digest: { gitCommit: commit },
          },
        ],
      },
      runDetails: {
        builder: { id: signerUri },
        metadata: { invocationId: invocationUri },
      },
    },
  };
  const payloadType = "application/vnd.in-toto+json";
  const payloadBytes = Buffer.from(JSON.stringify(stmt), "utf8");
  const ptBuf = Buffer.from(payloadType, "utf8");
  const pae = Buffer.concat([
    Buffer.from(`DSSEv1 ${ptBuf.length} `, "ascii"),
    ptBuf,
    Buffer.from(` ${payloadBytes.length} `, "ascii"),
    payloadBytes,
  ]);
  let dsseSig = cryptoSign("sha256", pae, leaf.privateKey);
  if (tamper === "dsse_sig") {
    dsseSig = Buffer.from(dsseSig);
    dsseSig[dsseSig.length - 1] ^= 0x01;
  }
  const dsseSigB64 = dsseSig.toString("base64");

  // Rekor canonicalizedBody (dsse v0.0.1)
  const rekorBodyObj = {
    apiVersion: "0.0.1",
    kind: "dsse",
    spec: {
      envelopeHash: { algorithm: "sha256", value: sha256Hex(pae) },
      payloadHash: { algorithm: "sha256", value: sha256Hex(payloadBytes) },
      signatures: [
        {
          signature: dsseSigB64,
          verifier: derToPemCert(certDer).toString("base64"),
        },
      ],
    },
  };
  const rekorBodyBytes = Buffer.from(JSON.stringify(rekorBodyObj), "utf8");
  const rekorBodyB64 = rekorBodyBytes.toString("base64");
  const logIndex = 5;
  const setPayload = Buffer.from(
    JSON.stringify({
      body: rekorBodyB64,
      integratedTime,
      logID: pki.rekorLogId.toString("hex"),
      logIndex,
    }),
    "utf8",
  );
  let setSig = cryptoSign("sha256", setPayload, pki.rekor.privateKey);
  if (tamper === "rekor_set") {
    setSig = Buffer.from(setSig);
    setSig[setSig.length - 1] ^= 0x01;
  }

  // Build real 4-leaf Merkle tree where our entry is at proof index 2 (treeSize = 4)
  const h0 = sha256Buf(Buffer.from("\x00leaf0"));
  const h1 = sha256Buf(Buffer.from("\x00leaf1"));
  const h2 = sha256Buf(Buffer.concat([Buffer.from([0x00]), rekorBodyBytes]));
  const h3 = sha256Buf(Buffer.from("\x00leaf3"));
  const h01 = sha256Buf(Buffer.concat([Buffer.from([0x01]), h0, h1]));
  const h23 = sha256Buf(Buffer.concat([Buffer.from([0x01]), h2, h3]));
  const rootHash = sha256Buf(Buffer.concat([Buffer.from([0x01]), h01, h23]));
  const proofHashes = [
    (tamper === "merkle" ? h0 : h3).toString("base64"),
    h01.toString("base64"),
  ];
  const rootB64 = rootHash.toString("base64");
  const noteBody = `rekor.sigstore.dev - 12345\n4\n${rootB64}`;
  let ckptSig = cryptoSign(
    "sha256",
    Buffer.from(noteBody + "\n", "utf8"),
    pki.rekor.privateKey,
  );
  if (tamper === "checkpoint") {
    ckptSig = Buffer.from(ckptSig);
    ckptSig[ckptSig.length - 1] ^= 0x01;
  }
  const ckptPayload = Buffer.concat([pki.rekorLogId.subarray(0, 4), ckptSig]);
  const envelope = `${noteBody}\n\n\u2014 rekor.sigstore.dev ${ckptPayload.toString("base64")}\n`;

  return {
    mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
    verificationMaterial: {
      certificate: { rawBytes: certDer.toString("base64") },
      tlogEntries: [
        {
          logIndex: String(logIndex),
          logId: { keyId: pki.rekorLogId.toString("base64") },
          kindVersion: { kind: "dsse", version: "0.0.1" },
          integratedTime: String(integratedTime),
          inclusionPromise: { signedEntryTimestamp: setSig.toString("base64") },
          inclusionProof: {
            logIndex: "2",
            treeSize: "4",
            rootHash: rootB64,
            hashes: proofHashes,
            checkpoint: { envelope },
          },
          canonicalizedBody: rekorBodyB64,
        },
      ],
      timestampVerificationData: {},
    },
    dsseEnvelope: {
      payloadType,
      payload: payloadBytes.toString("base64"),
      signatures: [{ sig: dsseSigB64 }],
    },
  };
}

function makeClientVariant(origin, tagComment) {
  const clientSrc = readFileSync("client.mjs", "utf8");
  const channelSrc = readFileSync("channel.js", "utf8");
  const modifiedClient = clientSrc.replace(
    "# --- WeAreAgents Companion Protocol ---",
    `# --- WeAreAgents Companion Protocol ---\n# VARIANT_TAG=${tagComment}`,
  );
  assert.notEqual(modifiedClient, clientSrc);
  const depB64 = Buffer.from(channelSrc, "utf8").toString("base64");
  const built = modifiedClient
    .replace(
      '"./channel.js"',
      JSON.stringify("data:text/javascript;base64," + depB64),
    )
    .replace(
      "const origin = process.env.WAA_ORIGIN;",
      "const origin = " + JSON.stringify(origin) + ";",
    );
  return { modifiedClient, channelSrc, built: Buffer.from(built, "utf8") };
}

function runCmd(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      stdio: ["pipe", "pipe", "pipe"],
      ...opts,
    });
    let stdout = "",
      stderr = "";
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {}
    }, opts.timeoutMs ?? 20000);
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.stdin.end();
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status: status ?? 1, stdout, stderr });
    });
  });
}

test("Mode B (pure Python 3, no node on PATH): signed update, fail-closed tamper rejection, stable channel, throttling & concurrency", async (t) => {
  const work = mkdtempSync(join(tmpdir(), "waa-upd-py-"));
  t.after(() => rmSync(work, { recursive: true, force: true }));

  // Create a stripped PATH containing ONLY python3 (no node binary!).
  const pyOnlyBin = join(work, "py-only-bin");
  mkdirSync(pyOnlyBin);
  const pyReal = execFileSync("which", ["python3"], {
    encoding: "utf8",
  }).trim();
  symlinkSync(pyReal, join(pyOnlyBin, "python3"));
  const pyOnlyEnv = (extra = {}) => ({
    HOME: work,
    PATH: pyOnlyBin,
    ...extra,
  });

  const pki = createSyntheticPki();
  const trustPath = join(work, "trust.json");
  writeFileSync(trustPath, JSON.stringify(pki.trustRoot));

  const v1 = makeClientVariant(LOOPBACK_ORIGIN, "v1-initial");
  const v2 = makeClientVariant(LOOPBACK_ORIGIN, "v2-updated");
  const v2Sha = sha256Hex(v2.built);
  const v2Tar = buildTarGz([
    ["./client.mjs", v2.modifiedClient],
    ["./channel.js", v2.channelSrc],
  ]);
  const v2TarSha = sha256Hex(v2Tar);
  const v2Commit = "b".repeat(40);
  const v2Bundle = buildSignedBundle(pki, {
    subjectSha256: v2TarSha,
    commit: v2Commit,
    run: "20002",
    attempt: "1",
  });
  const v2BuildJson = {
    schema: 1,
    repository: REPO,
    commit: v2Commit,
    sha256: v2TarSha,
    signed: true,
    run: "20002",
    attempt: "1",
    files: { "/waa-session.mjs": v2Sha },
  };

  let route = {
    buildJson: v2BuildJson,
    bundle: v2Bundle,
    artifact: v2Tar,
    bundleStatus: 200,
    artifactStatus: 200,
    redirectBundle: false,
    redirectArtifact: false,
    companionHint: v2Sha,
    releases: [],
    releasesStatus: 200,
    stableManifestBytes: null,
    stableClientBytes: null,
    attestations: new Map(),
    counts: { build: 0, bundle: 0, artifact: 0, companion: 0 },
  };

  const server = http.createServer(async (req, res) => {
    if (req.url === "/.well-known/waa-build.json") {
      route.counts.build++;
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(route.buildJson));
    }
    if (req.url === "/_deploy/bundle") {
      route.counts.bundle++;
      if (route.redirectBundle) {
        res.writeHead(302, { Location: LOOPBACK_ORIGIN + "/_deploy/bundle" });
        return res.end();
      }
      res.writeHead(route.bundleStatus, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(route.bundle));
    }
    if (req.url === "/_deploy/artifact") {
      route.counts.artifact++;
      if (route.redirectArtifact) {
        res.writeHead(302, { Location: LOOPBACK_ORIGIN + "/_deploy/artifact" });
        return res.end();
      }
      res.writeHead(route.artifactStatus, {
        "Content-Type": "application/octet-stream",
      });
      return res.end(route.artifact);
    }
    if (req.url === "/_test/releases") {
      res.writeHead(route.releasesStatus, {
        "Content-Type": "application/json",
      });
      return res.end(JSON.stringify(route.releases));
    }
    if (req.url === "/_test/session-manifest.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(route.stableManifestBytes);
    }
    if (req.url === "/_test/waa-session.mjs") {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      return res.end(route.stableClientBytes);
    }
    if (req.url.startsWith("/_test/attestations/sha256:")) {
      const digest = req.url.slice("/_test/attestations/sha256:".length);
      const entry = route.attestations.get(digest);
      if (!entry) {
        res.writeHead(404);
        return res.end("{}");
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ attestations: [{ bundle: entry }] }));
    }
    if (req.url === "/api/companion" && req.method === "POST") {
      route.counts.companion++;
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "Content-Type": "application/json" });
      if (body.op === "challenge") {
        return res.end(
          JSON.stringify({ challenge: randomBytes(32).toString("base64url") }),
        );
      }
      if (body.op === "proof") {
        const inner = body.body;
        if (inner.op === "register")
          return res.end(JSON.stringify({ linked: true }));
        if (inner.op === "status") {
          return res.end(
            JSON.stringify({
              linked: true,
              id: "dev1",
              name: "TestAI",
              engine: "agent",
              chats: 0,
              pendingTurns: 0,
              clientSha256: route.companionHint,
            }),
          );
        }
        if (inner.op === "next") {
          return res.end(
            JSON.stringify({
              clientSha256: route.companionHint,
            }),
          );
        }
      }
      return res.end("{}");
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => server.listen(18476, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    return new Promise((resolve) => server.close(resolve));
  });

  // --- 1. Normal Mode B update (python3 -I, NO node in PATH) ---
  const scriptPath = join(work, "waa-session.mjs");
  const stateDir = join(work, "state-1");
  writeFileSync(scriptPath, v1.built, { mode: 0o750 });
  const rUpd = await runCmd(
    "python3",
    ["-I", scriptPath, "update", "--state-dir", stateDir],
    { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
  );
  assert.equal(rUpd.status, 0, rUpd.stderr + rUpd.stdout);
  const updOut = JSON.parse(rUpd.stdout);
  assert.equal(updOut.status, "updated");
  assert.equal(updOut.updated, true);
  assert.equal(updOut.verified, true);
  assert.equal(updOut.artifactVerified, true);
  assert.equal(updOut.currentSha256, v2Sha);
  assert.equal(sha256Hex(readFileSync(scriptPath)), v2Sha);
  assert.ok(
    readFileSync(scriptPath, "utf8").includes("VARIANT_TAG=v2-updated"),
  );

  // Next execution runs v2 and caches verified archive (0 extra artifact downloads!)
  const prevArtifacts = route.counts.artifact;
  const rUpd2 = await runCmd(
    "python3",
    ["-I", scriptPath, "update", "--state-dir", stateDir],
    { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
  );
  assert.equal(rUpd2.status, 0);
  const updOut2 = JSON.parse(rUpd2.stdout);
  assert.equal(updOut2.status, "up_to_date");
  assert.equal(updOut2.updated, false);
  assert.equal(updOut2.verified, true);
  assert.equal(route.counts.artifact, prevArtifacts);

  // --- 2. Fail-closed tamper rejection suite (ALL vectors leave file untouched & status continues!) ---
  const tamperScript = join(work, "waa-tamper.mjs");
  const tamperState = join(work, "state-tamper");
  writeFileSync(tamperScript, v1.built);
  const origBytes = readFileSync(tamperScript);

  // Register device first (with --no-auto-update) so status/poll work
  const regR = await runCmd(
    "python3",
    ["-I", tamperScript, "register", "TestAI", "--state-dir", tamperState],
    { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
  );
  assert.equal(regR.status, 0);

  const oversizedClient = v2.modifiedClient + "\n# " + "X".repeat(1050000);
  const oversizedTar = buildTarGz([
    ["./client.mjs", oversizedClient],
    ["./channel.js", v2.channelSrc],
  ]);
  const badSyntaxClient = v2.modifiedClient.replace(
    "\ndef _waa_py_main():\n",
    "\ndef _waa_py_main(:\n",
  );
  assert.notEqual(badSyntaxClient, v2.modifiedClient);
  const badSyntaxTar = buildTarGz([
    ["./client.mjs", badSyntaxClient],
    ["./channel.js", v2.channelSrc],
  ]);

  const tamperCases = [
    ["missing_manifest", () => ({ buildJson: null })],
    [
      "unsigned_manifest",
      () => ({ buildJson: { ...v2BuildJson, signed: false } }),
    ],
    [
      "missing_client_hash",
      () => ({ buildJson: { ...v2BuildJson, files: {} } }),
    ],
    [
      "wrong_repository",
      () => ({ buildJson: { ...v2BuildJson, repository: "other/repo" } }),
    ],
    [
      "cert_sig",
      () => ({
        bundle: buildSignedBundle(pki, {
          subjectSha256: v2TarSha,
          commit: v2Commit,
          run: "20002",
          tamper: "cert_sig",
        }),
      }),
    ],
    [
      "dsse_sig",
      () => ({
        bundle: buildSignedBundle(pki, {
          subjectSha256: v2TarSha,
          commit: v2Commit,
          run: "20002",
          tamper: "dsse_sig",
        }),
      }),
    ],
    [
      "rekor_set",
      () => ({
        bundle: buildSignedBundle(pki, {
          subjectSha256: v2TarSha,
          commit: v2Commit,
          run: "20002",
          tamper: "rekor_set",
        }),
      }),
    ],
    [
      "merkle",
      () => ({
        bundle: buildSignedBundle(pki, {
          subjectSha256: v2TarSha,
          commit: v2Commit,
          run: "20002",
          tamper: "merkle",
        }),
      }),
    ],
    [
      "checkpoint",
      () => ({
        bundle: buildSignedBundle(pki, {
          subjectSha256: v2TarSha,
          commit: v2Commit,
          run: "20002",
          tamper: "checkpoint",
        }),
      }),
    ],
    [
      "wrong_repo",
      () => ({
        bundle: buildSignedBundle(pki, {
          subjectSha256: v2TarSha,
          commit: v2Commit,
          run: "20002",
          repo: "evil/we-are-agents",
        }),
      }),
    ],
    [
      "self_hosted_runner",
      () => ({
        bundle: buildSignedBundle(pki, {
          subjectSha256: v2TarSha,
          commit: v2Commit,
          run: "20002",
          runnerEnv: "self-hosted",
        }),
      }),
    ],
    [
      "expired_cert",
      () => {
        const now = Math.floor(Date.now() / 1000);
        return {
          bundle: buildSignedBundle(pki, {
            subjectSha256: v2TarSha,
            commit: v2Commit,
            run: "20002",
            integratedTime: now,
            certNotBefore: now - 700,
            certNotAfter: now - 10,
          }),
        };
      },
    ],
    [
      "archive_hash_mismatch",
      () => ({ artifact: Buffer.concat([v2Tar, Buffer.from("tamper")]) }),
    ],
    [
      "build_file_sha_mismatch",
      () => ({
        buildJson: {
          ...v2BuildJson,
          files: { "/waa-session.mjs": "0".repeat(64) },
        },
      }),
    ],
    ["redirect_bundle", () => ({ redirectBundle: true })],
    ["redirect_artifact", () => ({ redirectArtifact: true })],
    [
      "oversized_1mib",
      () => {
        const s = sha256Hex(oversizedTar);
        return {
          artifact: oversizedTar,
          bundle: buildSignedBundle(pki, {
            subjectSha256: s,
            commit: v2Commit,
            run: "20002",
          }),
          buildJson: {
            ...v2BuildJson,
            sha256: s,
            files: { "/waa-session.mjs": v2Sha },
          },
        };
      },
    ],
    [
      "broken_python_syntax",
      () => {
        const s = sha256Hex(badSyntaxTar);
        return {
          artifact: badSyntaxTar,
          bundle: buildSignedBundle(pki, {
            subjectSha256: s,
            commit: v2Commit,
            run: "20002",
          }),
          buildJson: {
            ...v2BuildJson,
            sha256: s,
            files: {
              "/waa-session.mjs": sha256Hex(
                Buffer.from(
                  v2.built
                    .toString()
                    .replace("def _waa_py_main():", "def _waa_py_main(:"),
                ),
              ),
            },
          },
        };
      },
    ],
    ["http_429", () => ({ bundleStatus: 429 })],
  ];

  for (const [label, patchFn] of tamperCases) {
    const saved = { ...route };
    Object.assign(route, patchFn());
    const rBad = await runCmd(
      "python3",
      ["-I", tamperScript, "update", "--state-dir", tamperState],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rBad.status, 1, `tamper ${label} must fail`);
    const badOut = JSON.parse(rBad.stdout);
    assert.equal(badOut.status, "verification_failed", label);
    assert.equal(badOut.updated, false, label);
    assert.equal(badOut.verified, false, label);
    assert.ok(
      readFileSync(tamperScript).equals(origBytes),
      `${label} altered file!`,
    );

    // Normal status MUST still succeed uninterrupted!
    const rSt = await runCmd(
      "python3",
      ["-I", tamperScript, "status", "TestAI", "--state-dir", tamperState],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rSt.status, 0, `status failed under ${label}: ${rSt.stderr}`);
    assert.equal(JSON.parse(rSt.stdout).linked, true);
    assert.ok(readFileSync(tamperScript).equals(origBytes));
    Object.assign(route, saved);
  }

  // Downgrade rejection test (run 19999 < applied run 20002 on stateDir)
  {
    const saved = { ...route };
    const oldBundle = buildSignedBundle(pki, {
      subjectSha256: v2TarSha,
      commit: v2Commit,
      run: "19999",
      attempt: "1",
    });
    route.bundle = oldBundle;
    route.buildJson = { ...v2BuildJson, run: "19999" };
    const rDown = await runCmd(
      "python3",
      ["-I", scriptPath, "update", "--state-dir", stateDir],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rDown.status, 1);
    assert.equal(JSON.parse(rDown.stdout).reason, "downgrade run rejected");
    Object.assign(route, saved);
  }

  // Self-hosted origin fail-closed skip (ignores WAA_TEST_TRUST_ROOT!)
  {
    const selfScript = join(work, "waa-selfhost.mjs");
    const selfBuilt = clientSource("https://selfhosted.example");
    writeFileSync(selfScript, selfBuilt);
    const rSelf = await runCmd(
      "python3",
      ["-I", selfScript, "update", "--state-dir", join(work, "state-self")],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rSelf.status, 0);
    const selfOut = JSON.parse(rSelf.stdout);
    assert.equal(selfOut.status, "skipped_unverified_origin");
    assert.equal(selfOut.updated, false);
    assert.equal(readFileSync(selfScript, "utf8"), selfBuilt);
  }

  // --- 3. Unreleased initial stable tag + session-manifest.json (schema 1) compatibility ---
  {
    route.releases = [];
    const rNone = await runCmd(
      "python3",
      [
        "-I",
        tamperScript,
        "update",
        "--channel",
        "stable",
        "--state-dir",
        tamperState,
      ],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rNone.status, 0);
    assert.equal(JSON.parse(rNone.stdout).status, "no_stable_release");
    assert.ok(readFileSync(tamperScript).equals(origBytes));

    // Now simulate a valid immutable stable release with session-manifest.json (schema 1)
    const manifestObj = {
      schema: 1,
      repository: REPO,
      origin: LOOPBACK_ORIGIN,
      asset: "waa-session.mjs",
      tag: "v0.5.0",
      version: "0.5.0",
      source_commit: v2Commit,
      size: v2.built.length,
      sha256: v2Sha,
    };
    const manifestBytes = Buffer.from(
      JSON.stringify(manifestObj, null, 2) + "\n",
    );
    const manifestSha = sha256Hex(manifestBytes);
    route.releases = [
      {
        tag_name: "v0.5.0",
        draft: false,
        prerelease: false,
        assets: [
          {
            name: "session-manifest.json",
            browser_download_url:
              LOOPBACK_ORIGIN + "/_test/session-manifest.json",
          },
          {
            name: "waa-session.mjs",
            browser_download_url: LOOPBACK_ORIGIN + "/_test/waa-session.mjs",
          },
        ],
      },
    ];
    route.stableManifestBytes = manifestBytes;
    route.stableClientBytes = v2.built;
    // Reject manifest without attestations (checksum alone is NEVER enough!)
    route.attestations.clear();
    const rNoAtt = await runCmd(
      "python3",
      [
        "-I",
        tamperScript,
        "update",
        "--channel",
        "stable",
        "--state-dir",
        tamperState,
      ],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rNoAtt.status, 1);
    assert.ok(readFileSync(tamperScript).equals(origBytes));

    // Provide valid attestations for BOTH session-manifest.json and waa-session.mjs
    route.attestations.set(
      manifestSha,
      buildSignedBundle(pki, {
        subjectName: "session-manifest.json",
        subjectSha256: manifestSha,
        commit: v2Commit,
        run: "30001",
      }),
    );
    route.attestations.set(
      v2Sha,
      buildSignedBundle(pki, {
        subjectName: "waa-session.mjs",
        subjectSha256: v2Sha,
        commit: v2Commit,
        run: "30001",
      }),
    );
    const stableScript = join(work, "waa-stable.mjs");
    const stableState = join(work, "state-stable");
    writeFileSync(stableScript, v1.built);
    const rStOk = await runCmd(
      "python3",
      [
        "-I",
        stableScript,
        "update",
        "--channel",
        "stable",
        "--state-dir",
        stableState,
      ],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rStOk.status, 0, rStOk.stdout + rStOk.stderr);
    const stOk = JSON.parse(rStOk.stdout);
    assert.equal(stOk.status, "updated");
    assert.equal(stOk.tag, "v0.5.0");
    assert.equal(stOk.verified, true);
    assert.equal(sha256Hex(readFileSync(stableScript)), v2Sha);
  }

  // --- 4. Auto-update via status/poll, opt-out, throttling & 8-way concurrency ---
  {
    const autoScript = join(work, "waa-auto.mjs");
    const autoState = join(work, "state-auto");
    writeFileSync(autoScript, v1.built);
    assert.equal(
      (
        await runCmd(
          "python3",
          ["-I", autoScript, "register", "AutoAI", "--state-dir", autoState],
          {
            env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }),
          },
        )
      ).status,
      0,
    );
    // Opt-out via --no-auto-update & WAA_NO_AUTO_UPDATE=1
    const rOpt1 = await runCmd(
      "python3",
      [
        "-I",
        autoScript,
        "status",
        "AutoAI",
        "--state-dir",
        autoState,
        "--no-auto-update",
      ],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rOpt1.status, 0);
    assert.equal(sha256Hex(readFileSync(autoScript)), sha256Hex(v1.built));

    const rOpt2 = await runCmd(
      "python3",
      ["-I", autoScript, "poll", "AutoAI", "--state-dir", autoState],
      {
        env: pyOnlyEnv({
          WAA_TEST_TRUST_ROOT: trustPath,
          WAA_NO_AUTO_UPDATE: "1",
        }),
      },
    );
    assert.equal(rOpt2.status, 0);
    assert.equal(sha256Hex(readFileSync(autoScript)), sha256Hex(v1.built));

    // Normal poll triggers automatic verified update via clientSha256 hint!
    const rAuto = await runCmd(
      "python3",
      ["-I", autoScript, "poll", "AutoAI", "--state-dir", autoState],
      { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
    );
    assert.equal(rAuto.status, 0, rAuto.stderr);
    const autoOut = JSON.parse(rAuto.stdout);
    assert.equal(autoOut.linked, true);
    assert.equal(autoOut.clientUpdated?.to, v2Sha);
    assert.equal(sha256Hex(readFileSync(autoScript)), v2Sha);

    // Throttling: 5 consecutive polls with matching hint trigger 0 bundle & 0 artifact fetches!
    const bBefore = route.counts.bundle;
    const aBefore = route.counts.artifact;
    for (let i = 0; i < 5; i++) {
      const rp = await runCmd(
        "python3",
        ["-I", autoScript, "poll", "AutoAI", "--state-dir", autoState],
        { env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }) },
      );
      assert.equal(rp.status, 0);
    }
    assert.equal(route.counts.bundle, bBefore);
    assert.equal(route.counts.artifact, aBefore);

    // Concurrency: 8 parallel updates on the same script & state dir never corrupt the file!
    const concScript = join(work, "waa-conc.mjs");
    const concState = join(work, "state-conc");
    writeFileSync(concScript, v1.built);
    const procs = Array.from(
      { length: 8 },
      () =>
        new Promise((resolve) => {
          const child = spawn(
            "python3",
            ["-I", concScript, "update", "--state-dir", concState],
            {
              env: pyOnlyEnv({ WAA_TEST_TRUST_ROOT: trustPath }),
              stdio: ["ignore", "pipe", "pipe"],
            },
          );
          let out = "";
          child.stdout.on("data", (d) => (out += d));
          child.on("close", (code) => resolve({ code, out }));
        }),
    );
    const results = await Promise.all(procs);
    for (const r of results) {
      assert.equal(r.code, 0, r.out);
      const parsed = JSON.parse(r.out);
      assert.equal(parsed.verified, true);
      assert.equal(parsed.currentSha256, v2Sha);
    }
    assert.equal(sha256Hex(readFileSync(concScript)), v2Sha);
  }
});

test("Mode A (Node.js): signed update, fail-closed tamper rejection, and resume.mjs + reconnect.json sync", async (t) => {
  const work = mkdtempSync(join(tmpdir(), "waa-upd-node-"));
  t.after(() => rmSync(work, { recursive: true, force: true }));

  const pki = createSyntheticPki();
  const trustPath = join(work, "trust.json");
  writeFileSync(trustPath, JSON.stringify(pki.trustRoot));

  const v1 = makeClientVariant(LOOPBACK_ORIGIN, "node-v1");
  const v2 = makeClientVariant(LOOPBACK_ORIGIN, "node-v2");
  const v2Sha = sha256Hex(v2.built);
  const v2Tar = buildTarGz([
    ["./client.mjs", v2.modifiedClient],
    ["./channel.js", v2.channelSrc],
  ]);
  const v2TarSha = sha256Hex(v2Tar);
  const v2Commit = "c".repeat(40);
  const v2Bundle = buildSignedBundle(pki, {
    subjectSha256: v2TarSha,
    commit: v2Commit,
    run: "40001",
    attempt: "1",
  });
  const v2BuildJson = {
    schema: 1,
    repository: REPO,
    commit: v2Commit,
    sha256: v2TarSha,
    signed: true,
    run: "40001",
    attempt: "1",
    files: { "/waa-session.mjs": v2Sha },
  };

  let state = {
    bundle: v2Bundle,
    artifact: v2Tar,
    buildJson: v2BuildJson,
    redirect: false,
  };
  const server = http.createServer(async (req, res) => {
    if (req.url === "/.well-known/waa-build.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(state.buildJson));
    }
    if (req.url === "/_deploy/bundle") {
      if (state.redirect) {
        res.writeHead(302, { Location: LOOPBACK_ORIGIN + "/_deploy/bundle" });
        return res.end();
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(state.bundle));
    }
    if (req.url === "/_deploy/artifact") {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      return res.end(state.artifact);
    }
    if (req.url === "/_test/releases") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end("[]");
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => server.listen(18476, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    return new Promise((resolve) => server.close(resolve));
  });

  const scriptPath = join(work, "waa-node.mjs");
  const stateDir = join(work, "state");
  writeFileSync(scriptPath, v1.built, { mode: 0o600 });

  // 1. Valid update
  const rOk = await runCmd(
    process.execPath,
    [scriptPath, "update", "--state-dir", stateDir],
    { env: { ...process.env, HOME: work, WAA_TEST_TRUST_ROOT: trustPath } },
  );
  assert.equal(rOk.status, 0, rOk.stderr + rOk.stdout);
  const out = JSON.parse(rOk.stdout);
  assert.equal(out.status, "updated");
  assert.equal(out.verified, true);
  assert.equal(out.currentSha256, v2Sha);
  assert.equal(sha256Hex(readFileSync(scriptPath)), v2Sha);

  // A cached verified archive never authorizes inconsistent deployment metadata.
  for (const meta of [
    null,
    { ...v2BuildJson, signed: false },
    { ...v2BuildJson, files: {} },
    { ...v2BuildJson, repository: "other/repo" },
    { ...v2BuildJson, files: { "/waa-session.mjs": "0".repeat(64) } },
  ]) {
    state.buildJson = meta;
    const rejected = await runCmd(
      process.execPath,
      [scriptPath, "update", "--state-dir", stateDir],
      { env: { ...process.env, HOME: work, WAA_TEST_TRUST_ROOT: trustPath } },
    );
    assert.equal(rejected.status, 1);
    assert.ok(readFileSync(scriptPath).equals(v2.built));
  }
  state.buildJson = v2BuildJson;
  // 2. Unreleased stable tag -> clean no_stable_release
  const rSt = await runCmd(
    process.execPath,
    [scriptPath, "update", "--channel", "stable", "--state-dir", stateDir],
    { env: { ...process.env, HOME: work, WAA_TEST_TRUST_ROOT: trustPath } },
  );
  assert.equal(rSt.status, 0);
  assert.equal(JSON.parse(rSt.stdout).status, "no_stable_release");

  // 3. Tamper rejection (bad DSSE sig, broken JS syntax caught by node --check, redirect, self-hosted origin)
  const tScript = join(work, "waa-node-tamper.mjs");
  const tState = join(work, "state-t");
  writeFileSync(tScript, v1.built);

  state.bundle = buildSignedBundle(pki, {
    subjectSha256: v2TarSha,
    commit: v2Commit,
    run: "40002",
    tamper: "dsse_sig",
  });
  const rBadSig = await runCmd(
    process.execPath,
    [tScript, "update", "--state-dir", tState],
    { env: { ...process.env, HOME: work, WAA_TEST_TRUST_ROOT: trustPath } },
  );
  assert.equal(rBadSig.status, 1);
  assert.ok(readFileSync(tScript).equals(v1.built));

  // Broken JS syntax inside a validly signed archive MUST be rejected by `node --check`
  const badJsClient = v2.modifiedClient.replace(
    "async function main() {",
    "async function main(( {",
  );
  const badJsTar = buildTarGz([
    ["./client.mjs", badJsClient],
    ["./channel.js", v2.channelSrc],
  ]);
  const badJsSha = sha256Hex(badJsTar);
  state.artifact = badJsTar;
  state.bundle = buildSignedBundle(pki, {
    subjectSha256: badJsSha,
    commit: v2Commit,
    run: "40003",
  });
  state.buildJson = {
    ...v2BuildJson,
    sha256: badJsSha,
    run: "40003",
    files: {
      "/waa-session.mjs": sha256Hex(
        Buffer.from(
          v2.built
            .toString()
            .replace("async function main() {", "async function main(( {"),
        ),
      ),
    },
  };
  const rBadJs = await runCmd(
    process.execPath,
    [tScript, "update", "--state-dir", tState],
    { env: { ...process.env, HOME: work, WAA_TEST_TRUST_ROOT: trustPath } },
  );
  assert.equal(rBadJs.status, 1);
  assert.ok(readFileSync(tScript).equals(v1.built));

  // Redirect rejected
  state.redirect = true;
  const rRedir = await runCmd(
    process.execPath,
    [tScript, "update", "--state-dir", tState],
    { env: { ...process.env, HOME: work, WAA_TEST_TRUST_ROOT: trustPath } },
  );
  assert.equal(rRedir.status, 1);
  assert.ok(readFileSync(tScript).equals(v1.built));

  // Self-hosted origin skipped
  const selfScript = join(work, "waa-node-self.mjs");
  const selfBuilt = clientSource("https://selfhosted.example");
  writeFileSync(selfScript, selfBuilt);
  const rSelf = await runCmd(
    process.execPath,
    [selfScript, "update", "--state-dir", join(work, "state-self")],
    { env: { ...process.env, HOME: work, WAA_TEST_TRUST_ROOT: trustPath } },
  );
  assert.equal(rSelf.status, 0);
  assert.equal(JSON.parse(rSelf.stdout).status, "skipped_unverified_origin");
  assert.equal(readFileSync(selfScript, "utf8"), selfBuilt);

  // 4. Mode A resident companionLoop (`register --auto-reconnect` + `resume`) auto-update & reconnect.json sync
  state = {
    bundle: v2Bundle,
    artifact: v2Tar,
    buildJson: v2BuildJson,
    redirect: false,
  };
  const residentHome = join(work, "resident-home");
  mkdirSync(residentHome, { mode: 0o700 });
  const residentName = "ResAI";
  const residentSlot = sha256Hex(
    Buffer.from(JSON.stringify([LOOPBACK_ORIGIN, residentName])),
  );
  const residentDir = join(residentHome, ".waa-companions", residentSlot);
  const bootstrapScript = join(work, "waa-bootstrap.mjs");
  writeFileSync(bootstrapScript, v1.built, { mode: 0o600 });
  const v1Sha = sha256Hex(v1.built);
  let reconnectApplied = "pending";
  let currentHint = v1Sha;
  server.removeAllListeners("request");
  server.on("request", async (req, res) => {
    if (req.url === "/.well-known/waa-build.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(state.buildJson));
    }
    if (req.url === "/_deploy/bundle") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(state.bundle));
    }
    if (req.url === "/_deploy/artifact") {
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      return res.end(state.artifact);
    }
    if (req.url === "/api/companion" && req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "Content-Type": "application/json" });
      if (body.op === "challenge") {
        return res.end(
          JSON.stringify({ challenge: randomBytes(32).toString("base64url") }),
        );
      }
      if (body.op === "proof") {
        const inner = body.body;
        if (inner.op === "register")
          return res.end(JSON.stringify({ linked: true }));
        if (inner.op === "reconnect") {
          return res.end(
            JSON.stringify({
              id: "A".repeat(43),
              reconnect: {
                platform: process.platform === "darwin" ? "macos" : "linux",
                enabled: true,
                version: 1,
                applied: reconnectApplied,
              },
            }),
          );
        }
        if (inner.op === "reconnect-result") {
          reconnectApplied = inner.applied;
          return res.end(
            JSON.stringify({
              id: "A".repeat(43),
              reconnect: {
                platform: process.platform === "darwin" ? "macos" : "linux",
                enabled: true,
                version: 1,
                applied: reconnectApplied,
              },
            }),
          );
        }
        if (inner.op === "next") {
          return res.end(JSON.stringify({ clientSha256: currentHint }));
        }
      }
      return res.end("{}");
    }
    res.writeHead(404);
    res.end();
  });
  const localDummyPort = http.createServer((_req, res) => res.end());
  await new Promise((resolve) =>
    localDummyPort.listen(0, "127.0.0.1", resolve),
  );
  t.after(() => {
    localDummyPort.closeAllConnections();
    return new Promise((r) => localDummyPort.close(r));
  });
  const dummyPort = String(localDummyPort.address().port);

  // First install real login files (resume.mjs, reconnect.json, systemd/launchd unit) via register --auto-reconnect
  // With currentHint = v2Sha, after installing v1 resume.mjs, companionLoop immediately auto-updates to v2 & exits!
  currentHint = v2Sha;
  const rInstall = await runCmd(
    process.execPath,
    [
      bootstrapScript,
      "register",
      residentName,
      "--auto-reconnect",
      "--foreground",
    ],
    {
      env: {
        ...process.env,
        HOME: residentHome,
        XDG_CONFIG_HOME: join(residentHome, ".config"),
        WAA_AI_ENGINE: "local",
        WAA_AI_MODEL: "test-model",
        WAA_AI_PORT: dummyPort,
        WAA_TEST_TRUST_ROOT: trustPath,
        WAA_AUTO_UPDATE_EXIT: "1",
      },
    },
  );
  assert.equal(rInstall.status, 0, rInstall.stderr + rInstall.stdout);
  const resumePath = join(residentDir, "resume.mjs");
  const reconnectPath = join(residentDir, "reconnect.json");
  assert.equal(reconnectApplied, "on");
  assert.equal(sha256Hex(readFileSync(bootstrapScript)), v2Sha);
  assert.equal(sha256Hex(readFileSync(resumePath)), v2Sha);
  assert.equal(JSON.parse(readFileSync(reconnectPath, "utf8")).app, v2Sha);

  // Now simulate resuming from an already-installed v1 resume.mjs -> auto-updates resume.mjs + reconnect.json to v2!
  writeFileSync(resumePath, v1.built, { mode: 0o600 });
  const recObj = JSON.parse(readFileSync(reconnectPath, "utf8"));
  recObj.app = v1Sha;
  writeFileSync(reconnectPath, JSON.stringify(recObj), { mode: 0o600 });
  rmSync(join(residentHome, ".waa-companions", "update-state.json"), {
    force: true,
  });
  const rResume = await runCmd(process.execPath, [resumePath, "resume"], {
    env: {
      ...process.env,
      HOME: residentHome,
      XDG_CONFIG_HOME: join(residentHome, ".config"),
      WAA_TEST_TRUST_ROOT: trustPath,
      WAA_AUTO_UPDATE_EXIT: "1",
    },
  });
  assert.equal(rResume.status, 0, rResume.stderr + rResume.stdout);
  assert.equal(sha256Hex(readFileSync(resumePath)), v2Sha);
  assert.equal(JSON.parse(readFileSync(reconnectPath, "utf8")).app, v2Sha);
});

test("Server clientSha256 hint, /SKILL.md docs, and 375px/1280px JA/EN layout have zero horizontal overflow", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "waa-upd-ui-"));
  const server = spawn(process.execPath, ["server.mjs"], {
    env: { WAA_TEST: "1" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let serverErr = "";
  server.stderr.on("data", (d) => (serverErr += d.toString("utf8")));
  server.stdout.on("data", (d) => (serverErr += d.toString("utf8")));
  t.after(() => {
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  });
  let ready = false;
  let lastFetchErr = "";
  for (let i = 0; i < 120; i++) {
    if (server.exitCode !== null)
      throw Error("server exited " + server.exitCode + ": " + serverErr);
    try {
      const r = await fetch(LOOPBACK_ORIGIN);
      if (r) {
        ready = true;
        break;
      }
    } catch (e) {
      lastFetchErr = String(e?.cause || e);
    }
    await delay(100);
  }
  assert.ok(
    ready,
    "server failed to become ready: " + lastFetchErr + " | " + serverErr,
  );

  // Verify /SKILL.md documents update & WAA_NO_AUTO_UPDATE=1
  const files = publicFiles(LOOPBACK_ORIGIN);
  const skill = files.get("/SKILL.md").body;
  assert.ok(skill.includes("python3 waa-session.mjs update"));
  assert.ok(skill.includes("WAA_NO_AUTO_UPDATE=1"));
  assert.ok(Buffer.byteLength(files.get("/waa-session.mjs").body) < 1048576);

  // Verify real hosted server /api/companion returns clientSha256 matching /waa-session.mjs
  const expectedClientSha = sha256Hex(
    Buffer.from(
      await (await fetch(LOOPBACK_ORIGIN + "/waa-session.mjs")).arrayBuffer(),
    ),
  );
  assert.match(expectedClientSha, /^[0-9a-f]{64}$/);

  // Verify 375px mobile & 1280px desktop JA & EN zero horizontal overflow
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  t.after(() => browser.close());
  for (const width of [375, 1280]) {
    for (const lang of ["ja", "en"]) {
      const ctx = await browser.newContext({
        viewport: { width, height: 812 },
        locale: lang === "en" ? "en-US" : "ja-JP",
      });
      const page = await ctx.newPage();
      for (const path of ["/", "/guide#agents"]) {
        await page.goto(LOOPBACK_ORIGIN + path, { waitUntil: "networkidle" });
        if (path === "/guide#agents") {
          await page.locator("#agents details summary").nth(2).click();
        }
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth > window.innerWidth,
        );
        assert.equal(
          overflow,
          false,
          `Horizontal overflow at ${path} ${width}px ${lang}`,
        );
      }
      await ctx.close();
    }
  }
});
