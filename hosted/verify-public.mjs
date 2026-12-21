import {
  generateReleaseManifest,
  verifyLiveDeploymentProvenance,
} from "./vault.js";
// Run only from a reviewed checkout. Never execute source downloaded from the target.
import {
  publicFiles,
  attachManifest,
  digest,
  repository,
  shareCardPath,
} from "./public-build.mjs";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const [origin, archive] = process.argv.slice(2);
assert.ok(new URL(origin).origin === origin && origin.startsWith("https://"));
const commit = execFileSync("git", ["rev-parse", "HEAD"], {
  encoding: "utf8",
}).trim();
const sha256 = digest(readFileSync(archive));
async function get(path, type) {
  const res = await fetch(origin + path, {
    redirect: "error",
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw Error("HTTP " + res.status + " " + path);
  if (type) {
    assert.equal(res.status, 200, path);
    assert.equal(res.headers.get("content-type"), type, path);
  }
  return Buffer.from(await res.arrayBuffer());
}
const data = JSON.parse(await get("/.well-known/waa-build.json"));
assert.ok(
  data.signed === true &&
    data.schema === 1 &&
    data.repository === repository &&
    data.commit === commit &&
    data.sha256 === sha256,
);
// The signed flag alone is insufficient evidence of build provenance.
execFileSync(
  "gh",
  [
    "attestation",
    "verify",
    archive,
    "-R",
    repository,
    "--source-ref",
    "refs/heads/main",
    "--source-digest",
    commit,
    "--signer-digest",
    commit,
    "--deny-self-hosted-runners",
    "--signer-workflow",
    repository + "/.github/workflows/hosted-deploy.yml",
  ],
  { stdio: "ignore", timeout: 60000 },
);
const info = { commit, sha256, signed: data.signed === true };
if (info.signed) {
  assert.ok(
    [data.run, data.attempt].every(
      (s) => typeof s === "string" && /^[1-9][0-9]{0,19}$/.test(s),
    ),
  );
  Object.assign(info, { run: data.run, attempt: data.attempt });
}
const assets = publicFiles(origin);
attachManifest(assets, info);
// The reviewed checkout and locally rebuilt archive determine the allowlist.
// Never follow paths supplied by a live manifest.
const expected = JSON.parse(assets.get("/.well-known/waa-build.json").body);
assert.deepEqual(data, expected);
const manifest = await generateReleaseManifest({
  repository,
  commitSha: commit,
  tag: commit,
  files: [...assets].map(([path, { body, type }]) => ({
    path,
    content: body,
    contentType: type,
  })),
});
const { checkedCount } = await verifyLiveDeploymentProvenance({
  liveOrigin: origin,
  manifest,
  fetch: (url, options) =>
    fetch(url, { ...options, signal: AbortSignal.timeout(20000) }),
});
// The PNG is covered by the archive attestation without extending schema 1.
const shareCard = execFileSync("tar", ["-xOzf", archive, "." + shareCardPath]);
assert.equal(
  digest(await get(shareCardPath, "image/png")),
  digest(shareCard),
  shareCardPath,
);
console.log(
  "Matched",
  checkedCount + 1,
  "public assets to the reviewed build and verified its GitHub attestation.",
);
