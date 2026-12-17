import assert from "node:assert/strict";
import { once } from "node:events";
import { promisify } from "node:util";

async function bounded(operation, stage, ms = 30000) {
  let timer;
  try {
    return await Promise.race([
      operation,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(Error(stage + " timed out")), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

// Subscribe before the first await. A fast success still requires all browser checks.
export function monitorChild(child) {
  const exited = once(child, "exit");
  const result = Promise.race([
    exited.then(([code]) => assert.equal(code, 0)),
    new Promise((_, reject) => child.stdin.once("error", reject)),
  ]);
  // A launch failure can arrive before the caller starts waiting.
  result.catch(() => {});
  return {
    // Even after exit 0 a required write can fail solely via its callback.
    write: promisify(child.stdin.write.bind(child.stdin)),
    wait(operation, stage) {
      return bounded(
        Promise.race([operation, result.then(() => operation)]),
        stage,
      );
    },
    finish() {
      return bounded(result, "helper exit", 60000);
    },
    async stop() {
      child.stdin.destroy();
      if (child.pid && child.exitCode === null && child.signalCode === null)
        child.kill("SIGKILL");
      await exited.catch(() => {});
    },
  };
}
