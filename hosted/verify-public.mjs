// Run only from a reviewed checkout. Never execute source downloaded from the target.
import {
  publicFiles,
  attachManifest,
  digest,
  repository,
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
async function get(path) {
  const res = await fetch(origin + path, {
    redirect: "error",
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw Error("HTTP " + res.status + " " + path);
  return Buffer.from(await res.arrayBuffer());
}
const data = JSON.parse(await get("/.well-known/waa-build.json"));
assert.ok(
  data.repository === repository &&
    data.commit === commit &&
    data.sha256 === sha256,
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
for (const [path, { body }] of assets) {
  if (digest(await get(path)) !== digest(body))
    throw Error("public file mismatch " + path);
}
console.log(
  "Public bytes match the local checkout and archive digest. Verify provenance separately.",
);
