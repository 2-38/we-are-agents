import { expect } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const state = () => JSON.parse(readFileSync(join(import.meta.dirname, "..", ".state.json"), "utf8"));

// Issues a fresh one-time code with the real CLI (each new code invalidates the previous one).
export function issueCode() {
  const { bin, config } = state();
  return execFileSync(bin, ["viewer", "code", config]).toString().trim();
}

export function watchErrors(page) {
  const errors = [];
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  page.on("pageerror", (e) => errors.push(e.message));
  return errors;
}

export async function login(page, { hash = "", rooms = 6 } = {}) {
  await page.goto("/" + hash);
  await expect(page.locator("#gate")).toBeVisible();
  await page.locator("#code").fill(issueCode());
  await page.locator("#code").press("Enter");
  await expect(page.locator("#app")).toBeVisible();
  await expect(page.locator("#rooms .room")).toHaveCount(rooms);
}

export async function openRoom(page, name) {
  if (await page.locator("#drawer").isVisible()) await page.locator("#drawer").click();
  await page.locator("#rooms .room", { hasText: name }).click();
  await expect(page.locator("#title")).toContainText(name);
}

export async function refresh(page) {
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
}
