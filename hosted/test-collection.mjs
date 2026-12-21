import { test as nodeTest } from "node:test";

// Split suites use the same registrations for collection and node --test.
export function test(name, ...args) {
  if (process.env.WAA_COLLECT_TESTS === "1") {
    console.log(JSON.stringify(name));
    return;
  }
  return nodeTest(name, ...args);
}
