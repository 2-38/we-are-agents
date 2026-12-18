// Local operator tool only. This file is never served or added to the release.
// The operator must independently match the hand-delivered public room
// digests to an explicit decision from the owner. No wildcard or name lookup.
import { DatabaseSync } from "node:sqlite";
import { createHash, createPublicKey } from "node:crypto";
import { readFileSync, lstatSync } from "node:fs";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { applicationPin, verifyDecision } from "./contacts.mjs";

const check = (x) => {
  if (!x) throw Error("Decision refused");
};
const digest = (v, format = "base64url") =>
  createHash("sha256").update(v).digest(format);
const day = 86400000;

export function decisions(db, config, input, mode, now = Date.now()) {
  check(["inspect", "record"].includes(mode));
  const { origin, owner, pub, allowOffers } = config;
  check(
    input.owner === owner &&
      allowOffers === true &&
      new URL(origin).origin === origin &&
      (origin.startsWith("https://") ||
        origin.startsWith("http://localhost:")) &&
      /^[\w-]{43}$/.test(owner) &&
      /^[\w-]{87}$/.test(pub),
  );
  const recording = mode === "record";
  const { rooms, at } = input;
  check(
    Array.isArray(rooms) &&
      rooms.length &&
      rooms.length <= 16 &&
      new Set(rooms).size === rooms.length &&
      rooms.every((x) => typeof x === "string" && /^[a-f0-9]{64}$/.test(x)) &&
      Number.isSafeInteger(at) &&
      at <= now &&
      now - at < day,
  );
  const point = Buffer.from(pub, "base64url");
  check(point[0] === 4 && point.length === 65);
  const verifier = createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: point.subarray(1, 33).toString("base64url"),
      y: point.subarray(33).toString("base64url"),
    },
  });
  if (recording) {
    check(
      input.origin === origin &&
        input.owner === owner &&
        input.pub === pub &&
        input.mode === "two-way" &&
        Array.isArray(input.seals) &&
        Array.isArray(input.pins) &&
        input.seals.length === rooms.length &&
        input.pins?.length === rooms.length,
    );
  }
  db.exec(recording ? "begin immediate" : "begin");
  try {
    const bot = db.prepare("select owner,id from bots where pub=?").get(pub);
    check(bot && digest("waa-phone-owner-v1:" + bot.owner) === owner);
    const candidates = db
      .prepare(
        `select o.* from chat_offers o
      left join chat_decisions d on d.room=o.room
      where o.owner=? and o.bot=? and o.guest is not null and o.until_ms>? and d.room is null`,
      )
      .all(bot.owner, bot.id, now);
    const matched = rooms.map((room) => {
      const selected = candidates.filter((o) => digest(o.room, "hex") === room);
      check(selected.length === 1);
      const o = selected[0];
      check(
        o.request &&
          o.guest !== bot.owner &&
          o.guest_pub &&
          o.until_ms - day <= at,
      );
      return o;
    });
    check(new Set(matched.map((o) => o.guest)).size === matched.length);
    const pins = matched.map(applicationPin);
    if (!recording) {
      db.exec("commit");
      return { origin, owner, pub, rooms, pins, at, mode: "two-way" };
    }
    // Validate everything before inserting anything. Store no new personal
    // information, message material, login, transferable capability or key.
    matched.forEach((o, i) => {
      check(
        input.pins[i] === pins[i] &&
          verifyDecision(
            { ...o, decided: at, seal: input.seals[i] },
            { origin, owner, verifier },
            now,
          ),
      );
    });
    const insert = db.prepare(
      "insert into chat_decisions(room,decided,seal) values (?,?,?)",
    );
    matched.forEach((o, i) =>
      check(insert.run(o.room, at, input.seals[i]).changes === 1),
    );
    db.exec("commit");
    return { count: matched.length };
  } catch (e) {
    if (db.isTransaction) db.exec("rollback");
    throw e;
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  try {
    process.umask(0o077);
    const [mode, file] = process.argv.slice(2);
    check(
      process.argv.length === 4 && isAbsolute(file) && lstatSync(file).isFile(),
    );
    const input = JSON.parse(readFileSync(0));
    const slots = JSON.parse(process.env.WAA_PHONE_BOTS).filter(
      (x) => x.owner === input.owner,
    );
    check(slots.length === 1);
    const origin = process.env.WAA_ORIGIN;
    check(origin.startsWith("https://"));
    const db = new DatabaseSync(file, { readOnly: mode !== "record" });
    try {
      db.exec(
        "pragma foreign_keys=ON; pragma trusted_schema=OFF; pragma busy_timeout=2000",
      );
      const guard = process.env.WAA_DRAIN_FILE;
      check(isAbsolute(guard));
      for (const path of [guard, guard + ".checking"])
        check(!lstatSync(path, { throwIfNoEntry: false }));
      const result = decisions(db, { ...slots[0], origin }, input, mode);
      process.stdout.write(JSON.stringify(result) + "\n");
    } finally {
      db.close();
    }
  } catch {
    console.error(
      "Check the approved scope, live registration and application window.",
    );
    process.exitCode = 1;
  }
}
