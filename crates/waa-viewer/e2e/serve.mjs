// Playwright webServer entry: builds a private synthetic WAA state directory, then runs the real
// `waa viewer serve` against it. Tests read .state.json to issue one-time codes with `waa viewer code`.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { config, groupRows, writeDirect, writeGroups, writeSent } from "./data.mjs";

const here = import.meta.dirname;
const bin = resolve(here, process.env.WAA_BIN || "../../../target/debug/waa");
const port = Number(process.env.WAA_E2E_PORT || 18573);

const dir = realpathSync(mkdtempSync(join(tmpdir(), "waa-viewer-e2e-")));
chmodSync(dir, 0o700);
const cfg = config(dir, port);
const path = join(dir, "config.json");
writeFileSync(path, JSON.stringify(cfg, null, 2), { mode: 0o600 });
writeGroups(cfg.groups, groupRows());
writeDirect(cfg);
execFileSync(bin, ["viewer", "archive", path], { stdio: "inherit" });
writeSent(cfg);
writeFileSync(join(here, ".state.json"), JSON.stringify({ bin, config: path, cfg }));

const server = spawn(bin, ["viewer", "serve", path], { stdio: "inherit" });
const stop = () => {
  server.kill("SIGTERM");
  rmSync(dir, { recursive: true, force: true });
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
server.on("exit", (code) => {
  rmSync(dir, { recursive: true, force: true });
  process.exit(code ?? 0);
});
