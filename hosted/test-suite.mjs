import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const cwd = fileURLToPath(new URL(".", import.meta.url));
const shards = JSON.parse(readFileSync(new URL("test-shards.json", import.meta.url)));
const filesOutsideMatrix = new Set([
  // Imported fixtures, including Python programs spawned by the Node tests.
  "account-test.mjs", "bridge-test.mjs", "child-test.mjs", "history-test.mjs", "offline-test.mjs",
  "bridge_test.py", "pair_test.py", "profile_test.py",
  // Optional Firefox/WebKit check, run separately as documented in DEMO.md.
  "browser-ui-test.mjs",
]);

function run(args, options = {}) {
  const result = spawnSync(process.execPath, args, {
    cwd,
    stdio: "inherit",
    ...options,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`Hosted subprocess failed (${result.status ?? result.signal}): ${args.at(-1)}`);
  }
  return result.stdout;
}

function validate() {
  const discovered = new Set(readdirSync(cwd).filter(
    (file) => file === "test.mjs" || /(?:-test\.mjs|_test\.py)$/.test(file),
  ));
  for (const file of filesOutsideMatrix) {
    if (!discovered.delete(file)) throw new Error(`Missing Hosted fixture or optional suite: ${file}`);
  }
  const matrix = [];
  const assigned = new Map();
  for (const [shard, { browser, groups }] of Object.entries(shards)) {
    if (!/^[a-z0-9-]+$/.test(shard) || typeof browser !== "boolean" || !groups.length) {
      throw new Error(`Invalid or empty Hosted shard: ${shard}`);
    }
    matrix.push({ shard, browser });
    for (const [file, names] of groups) {
      if (!discovered.has(file)) throw new Error(`Unknown Hosted suite: ${file}`);
      if (names === undefined) {
        if (assigned.has(file)) throw new Error(`Duplicate Hosted suite: ${file}`);
        assigned.set(file, null);
        continue;
      }
      if (!Array.isArray(names) || !names.length || assigned.get(file) === null) {
        throw new Error(`Empty or overlapping Hosted selection: ${file} in ${shard}`);
      }
      const selected = assigned.get(file) ?? new Set();
      for (const name of names) {
        if (typeof name !== "string" || !name || selected.has(name)) {
          throw new Error(`Invalid or duplicate Hosted test: ${file}: ${name}`);
        }
        selected.add(name);
      }
      assigned.set(file, selected);
    }
  }
  for (const file of discovered) {
    if (!assigned.has(file)) throw new Error(`Unassigned Hosted suite: ${file}`);
    const selected = assigned.get(file);
    if (selected === null) continue;
    const output = run([file], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
      env: { ...process.env, WAA_COLLECT_TESTS: "1", WAA_TEST_MODEL_DIR: "" },
    });
    const collected = output.trim().split("\n").filter(Boolean).map((line) => JSON.parse(line));
    const actual = new Set(collected);
    if (actual.size !== collected.length) throw new Error(`Duplicate registered tests: ${file}`);
    for (const name of selected) {
      if (!actual.has(name)) throw new Error(`Unknown Hosted test: ${file}: ${name}`);
    }
    for (const name of actual) {
      if (!selected.has(name)) throw new Error(`Unassigned Hosted test: ${file}: ${name}`);
    }
  }
  if (!matrix.length) throw new Error("Hosted matrix is empty");
  return { include: matrix };
}

const { values } = parseArgs({
  options: {
    shard: { type: "string" },
    list: { type: "boolean" },
    matrix: { type: "boolean" },
  },
});

if (values.shard !== undefined && !Object.hasOwn(shards, values.shard)) {
  throw new Error("Unknown Hosted test shard");
}
if (values.matrix) {
  console.log(JSON.stringify(validate()));
} else {
  const groups = values.shard
    ? shards[values.shard].groups
    : [...new Set(Object.values(shards).flatMap(({ groups }) => groups.map(([file]) => file)))]
        .map((file) => [file]);
  for (const [file, names] of groups) {
    if (values.list) {
      console.log(file + (names ? ": " + JSON.stringify(names) : ""));
      continue;
    }
    const filter = names?.map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const args = filter ? [`--test-name-pattern=^(?:${filter.join("|")})$`] : [];
    console.log(`Running ${file}${names ? ` (${names.length} selected cases)` : ""}`);
    run(["--test", ...args, file], {
      env: { ...process.env, WAA_COLLECT_TESTS: "", ...(names && { WAA_TEST_MODEL_DIR: "" }) },
    });
  }
}
