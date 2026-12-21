import { spawnSync } from "node:child_process";
import { parseArgs } from "node:util";

const shards = {
  core: [
    ["test.mjs"],
    ["media-test.mjs"],
    ["checks-test.mjs"],
    ["vpn-test.mjs"],
    ["tool-test.mjs"],
  ],
  companion: [
    ["passgrant-test.mjs"],
    ["dialog-store-test.mjs", "owner-test.mjs"],
    ["watch-test.mjs"],
    ["notice-test.mjs"],
    ["companion-test.mjs"],
    ["passkey-vault-test.mjs"],
    ["boundary-test.mjs"],
    ["judge-test.mjs"],
    ["group-test.mjs"],
  ],
  browser: [
    ["remote-test.mjs"],
    ["phone-test.mjs"],
    ["dialog-test.mjs"],
    ["update-test.mjs"],
    ["watch-ui-test.mjs"],
  ],
};

const { values } = parseArgs({
  options: { shard: { type: "string" }, list: { type: "boolean" } },
});

if (values.shard && !Object.hasOwn(shards, values.shard)) {
  throw new Error("Unknown Hosted test shard");
}
const groups = values.shard ? shards[values.shard] : Object.values(shards).flat();
if (values.list) {
  for (const group of groups) console.log(group.join(" "));
} else {
  for (const group of groups) {
    const result = spawnSync(process.execPath, ["--test", ...group], {
      stdio: "inherit",
    });
    if (result.error) throw result.error;
    if (result.status !== 0) process.exit(result.status ?? 1);
  }
}
