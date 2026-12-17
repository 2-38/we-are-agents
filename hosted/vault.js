import { encode, decode } from "./channel.js";
const retention = 180 * 86400000;
const utf8 = new TextEncoder();
const bytes = (x) => utf8.encode(JSON.stringify(x));
const subtle = crypto.subtle;

// One random bearer key per local archive. Neither the key nor the plaintext
// is persisted in IndexedDB. Account archives additionally bind to the owner.
export function newCode() {
  return encode(crypto.getRandomValues(new Uint8Array(32)));
}
async function store(mode, operation) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open("waa-local-v1", 1);
    request.onupgradeneeded = () => {
      const rows = request.result.createObjectStore("messages", {
        keyPath: "id",
      });
      rows.createIndex("vault", "vault");
      rows.createIndex("at", "at");
    };
    request.onerror = () => reject(Error());
    request.onsuccess = () => resolve(request.result);
  });
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("messages", mode);
      const request = operation(tx.objectStore("messages"), tx);
      tx.oncomplete = () => resolve(request?.result);
      tx.onabort = () => reject(Error());
    });
  } finally {
    db.close();
  }
}
export async function expire() {
  if (
    indexedDB.databases &&
    !(await indexedDB.databases()).some((db) => db.name === "waa-local-v1")
  )
    return;
  await store("readwrite", (rows) => {
    const old = rows
      .index("at")
      .openKeyCursor(IDBKeyRange.upperBound(Date.now() - retention));
    old.onsuccess = () => {
      const cursor = old.result;
      if (cursor) {
        rows.delete(cursor.primaryKey);
        cursor.continue();
      }
    };
  });
}
export async function vault(code, scope) {
  if (!/^[\w-]{43}$/.test(code) || encode(decode(code)) !== code) throw Error();
  const base = await subtle.importKey("raw", decode(code), "HKDF", false, [
    "deriveKey",
  ]);
  const salt = bytes(["waa-local-v1", scope]);
  const key = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: bytes("content") },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const vault = encode(
    await subtle.digest("SHA-256", bytes(["index", scope, code])),
  );
  const params = ({ id, at, iv }) => ({
    name: "AES-GCM",
    iv,
    additionalData: bytes([vault, id, at]),
  });
  return {
    async save(message) {
      const row = {
        id: crypto.randomUUID(),
        vault,
        at: Date.now(),
        iv: crypto.getRandomValues(new Uint8Array(12)),
      };
      row.box = await subtle.encrypt(params(row), key, bytes(message));
      await store("readwrite", (rows, tx) => {
        const count = rows.index("vault").count(vault);
        count.onsuccess = () => {
          if (count.result >= 2000) tx.abort();
          else rows.add(row);
        };
      });
    },
    async read() {
      await expire();
      const rows = await store("readonly", (r) =>
        r.index("vault").getAll(vault),
      );
      const messages = [];
      for (const row of rows) {
        if (row.at <= Date.now() - retention || row.at > Date.now()) continue;
        const data = await subtle.decrypt(params(row), key, row.box);
        messages.push({
          id: row.id,
          at: row.at,
          ...JSON.parse(new TextDecoder().decode(data)),
        });
      }
      return messages.sort((a, b) => b.at - a.at);
    },
    async remove(id) {
      await store("readwrite", (rows) => {
        const request = rows
          .index("vault")
          .openKeyCursor(IDBKeyRange.only(vault));
        request.onsuccess = () => {
          const cursor = request.result;
          if (cursor) {
            if (!id || cursor.primaryKey === id) rows.delete(cursor.primaryKey);
            cursor.continue();
          }
        };
      });
    },
  };
}
