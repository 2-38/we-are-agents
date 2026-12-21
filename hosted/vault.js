import { encode, decode } from "./channel.js";
export const retention = 180 * 86400000;
const utf8 = new TextEncoder();
const bytes = (x) => utf8.encode(JSON.stringify(x));
const subtle = crypto.subtle;

// One random bearer key per local archive. Neither the key nor the plaintext
// is persisted in IndexedDB. Account archives additionally bind to the owner.
export function newCode() {
  return encode(crypto.getRandomValues(new Uint8Array(32)));
}
async function store(mode, operation, signal, existingOnly = false) {
  signal?.throwIfAborted();
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open("waa-local-v1", 1);
    request.onupgradeneeded = () => {
      if (existingOnly) {
        request.transaction.abort();
        resolve(null);
        return;
      }
      const rows = request.result.createObjectStore("messages", {
        keyPath: "id",
      });
      rows.createIndex("vault", "vault");
      rows.createIndex("at", "at");
    };
    request.onerror = () => reject(Error());
    request.onsuccess = () => resolve(request.result);
  });
  if (!db) return [];
  try {
    signal?.throwIfAborted();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("messages", mode);
      const abort = () => {
        try {
          tx.abort();
        } catch {
          /* already complete */
        }
      };
      signal?.addEventListener("abort", abort, { once: true });
      const done = () => signal?.removeEventListener("abort", abort);
      tx.oncomplete = () => {
        done();
        resolve(request?.result);
      };
      tx.onabort = () => {
        done();
        reject(Error());
      };
      const request = operation(tx.objectStore("messages"), tx);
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
  const derive = (purpose) =>
    subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: bytes(purpose) },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  const key = await derive("content");
  const vault = encode(
    await subtle.digest("SHA-256", bytes(["index", scope, code])),
  );
  const params = ({ id, at, iv }) => ({
    name: "AES-GCM",
    iv,
    additionalData: bytes([vault, id, at]),
  });
  const snapshot = (signal) =>
    store("readonly", (r) => r.index("vault").getAll(vault), signal, true);
  async function verifyRows(rows, signal) {
    for (const row of rows) {
      signal.throwIfAborted();
      const clear = await subtle.decrypt(params(row), key, row.box);
      const m = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(clear),
      );
      ensure(
        typeof m.name === "string" &&
          m.name.length <= 40 &&
          typeof m.text === "string" &&
          utf8.encode(m.text).length <= 4096 &&
          typeof m.sent === "boolean" &&
          equal(clear, bytes({ name: m.name, text: m.text, sent: m.sent })),
      );
    }
  }
  return {
    async exportHistory(signal) {
      const rows = (await snapshot(signal)).filter(
        (r) => r.at > Date.now() - retention,
      );
      const data = pack(rows);
      await verifyRows(rows, signal);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const box = await subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: header },
        await derive("transfer-v1"),
        data,
      );
      signal.throwIfAborted();
      return {
        file: new Blob([header, iv, box], { type: "application/octet-stream" }),
        count: rows.length,
        expires: deadline(rows),
      };
    },
    async previewHistory(file, signal) {
      ensure(file.size <= maxFile && file.size > header.length + 12 + 16);
      const data = new Uint8Array(await file.arrayBuffer());
      signal.throwIfAborted();
      ensure(equal(header, data.subarray(0, header.length)));
      const iv = data.subarray(header.length, header.length + 12);
      const clear = await subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: header },
        await derive("transfer-v1"),
        data.subarray(header.length + 12),
      );
      const incoming = unpack(clear, vault);
      await verifyRows(incoming, signal);
      const live = incoming.filter((r) => r.at > Date.now() - retention);
      const before = await snapshot(signal);
      const existing = new Map(before.map((row) => [row.id, row]));
      const additions = live.filter((row) => {
        const prior = existing.get(row.id);
        if (!prior) return true;
        ensure(same(row, prior));
        return false;
      });
      ensure(before.length + additions.length <= maxRows);
      const expires = deadline(live);
      let used = false;
      return {
        count: additions.length,
        duplicates: live.length - additions.length,
        expired: incoming.length - live.length,
        expires,
        async commit(valid) {
          ensure(!used && additions.length && valid());
          used = true;
          // All authentication and decryption precede this single IndexedDB transaction.
          await store(
            "readwrite",
            (rows, tx) => {
              const current = rows.index("vault").getAll(vault);
              current.onsuccess = () => {
                const found = current.result;
                if (
                  found.length !== before.length ||
                  !found.every((row, i) => same(row, before[i])) ||
                  !valid() ||
                  Date.now() >= expires
                )
                  return tx.abort();
                for (const row of additions) rows.add(row);
                const last = rows.index("vault").count(vault);
                last.onsuccess = () => {
                  if (
                    last.result !== before.length + additions.length ||
                    !valid() ||
                    Date.now() >= expires
                  )
                    tx.abort();
                };
              };
            },
            signal,
          );
        },
      };
    },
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
          if (count.result >= maxRows) tx.abort();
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

// Fixed-width versioned envelope. Version is authenticated as AAD. Count,
// original timestamps, random IDs, IVs and ciphertext are all inside one tag.
const header = utf8.encode("WAAH1");
const maxRows = 2000,
  maxBox = 25000,
  fixed = 36 + 8 + 12 + 2;
const maxFile = header.length + 12 + 16 + 2 + maxRows * (fixed + maxBox);
const ensure = (ok) => {
  if (!ok) throw Error();
};
const deadline = (rows) => Math.min(...rows.map((row) => row.at + retention));
function equal(a, b) {
  const left = new Uint8Array(a),
    right = new Uint8Array(b);
  return left.length === right.length && left.every((v, i) => v === right[i]);
}
function same(a, b) {
  return (
    a.id === b.id && a.at === b.at && equal(a.iv, b.iv) && equal(a.box, b.box)
  );
}
function validate(row, prior) {
  ensure(
    /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
      row.id,
    ) &&
      row.id > prior &&
      Number.isSafeInteger(row.at) &&
      row.at > 0 &&
      row.at <= Date.now() &&
      row.iv.byteLength === 12 &&
      row.box.byteLength >= 16 &&
      row.box.byteLength <= maxBox,
  );
}
function pack(rows) {
  ensure(rows.length > 0 && rows.length <= maxRows);
  const size = rows.reduce((n, r, i) => {
    validate(r, rows[i - 1]?.id ?? "");
    return n + fixed + r.box.byteLength;
  }, 2);
  const data = new Uint8Array(size),
    view = new DataView(data.buffer);
  view.setUint16(0, rows.length);
  let offset = 2;
  for (const row of rows) {
    data.set(utf8.encode(row.id), offset);
    view.setBigUint64(offset + 36, BigInt(row.at));
    data.set(row.iv, offset + 44);
    view.setUint16(offset + 56, row.box.byteLength);
    data.set(new Uint8Array(row.box), offset + fixed);
    offset += fixed + row.box.byteLength;
  }
  return data;
}
function unpack(buffer, vault) {
  const view = new DataView(buffer),
    count = view.getUint16(0),
    rows = [];
  ensure(count > 0 && count <= maxRows);
  let offset = 2;
  for (let i = 0; i < count; i++) {
    const size = view.getUint16(offset + 56);
    const row = {
      vault,
      id: new TextDecoder("utf-8", { fatal: true }).decode(
        new Uint8Array(buffer, offset, 36),
      ),
      at: Number(view.getBigUint64(offset + 36)),
      iv: new Uint8Array(buffer.slice(offset + 44, offset + 56)),
      box: buffer.slice(offset + fixed, offset + fixed + size),
    };
    ensure(row.box.byteLength === size);
    validate(row, rows.at(-1)?.id ?? "");
    rows.push(row);
    offset += fixed + size;
  }
  ensure(offset === buffer.byteLength);
  return rows;
}

// Persistent chat keys live in a different database from the optional, expiring
// local history. Store neither chat text nor the bearer part of an invitation.
import {
  identity,
  deviceWrapper,
  unwrapIdentity,
  dialogChannel,
  grantAgent,
  chatToken,
  createVaultMasterKey,
  unwrapMasterKey,
  wrapVaultKey,
  unwrapVaultKey,
  sealBoundaryForOwner,
  openBoundaryForOwner,
  generateGroupKey,
  sealGroupMemberKey,
  openGroupMemberKey,
  sealGroupAgentKey,
  groupChannel,
} from "./channel.js";
const ecdhCurve = { name: "ECDH", namedCurve: "P-256" };
let activeVault = { scope: null, masterKey: null };
export function setActiveMaster(scope, masterKey) {
  index(scope, "mk");
  if (!(masterKey instanceof CryptoKey) || masterKey.extractable) throw Error();
  activeVault = { scope, masterKey };
}
export function getActiveMaster(scope) {
  return activeVault.scope === scope ? activeVault.masterKey : null;
}
export function clearActiveMaster() {
  activeVault = { scope: null, masterKey: null };
}
async function keyStore(mode, fn) {
  const db = await new Promise((resolve, reject) => {
    const r = indexedDB.open("waa-dialog-v1", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("keys", mode);
      tx.onabort = () => reject(tx.error ?? Error());
      const r = fn(tx.objectStore("keys"));
      tx.oncomplete = () => resolve(r.result);
    });
  } finally {
    db.close();
  }
}
function index(scope, k) {
  if (!/^[\w-]{43}$/.test(scope) || typeof k !== "string" || !k) throw Error();
  return [scope, k];
}
async function remember(scope, id, key, replace = false) {
  const at = index(scope, id);
  await keyStore("readwrite", (s) =>
    replace ? s.put(key, at) : s.add(key, at),
  );
  // Some mobile browsers allow opening the database but not cloning keys.
  const found = await keyStore("readonly", (s) => s.get(at));
  if (!found || !(found instanceof CryptoKey) || found.extractable)
    throw Error();
  return found;
}
export async function cacheVaultKek(scope, credentialId, kek) {
  if (!(kek instanceof CryptoKey) || kek.extractable) throw Error();
  try {
    await remember(scope, "kek:" + credentialId, kek, true);
    return true;
  } catch {
    return false;
  }
}
export async function loadVaultKek(scope, credentialId) {
  try {
    const found = await keyStore("readonly", (s) =>
      s.get(index(scope, "kek:" + credentialId)),
    );
    return found instanceof CryptoKey && !found.extractable ? found : null;
  } catch {
    return null;
  }
}
export async function clearVaultKeks(scope) {
  if (!scope) return;
  try {
    const prefix = index(scope, "kek:")[0];
    const range = IDBKeyRange.bound(
      [prefix, "kek:"],
      [prefix, "kek;"],
      false,
      true,
    );
    await keyStore("readwrite", (s) => s.delete(range));
  } catch {
    /* best effort */
  }
}
export async function tryUnlockCachedVault(scope, vaultInfo, current) {
  if (!scope || !vaultInfo?.salt || !vaultInfo?.wrappedMasters) return false;
  if (getActiveMaster(scope)) return true;
  const order = [];
  if (vaultInfo.credentialId) order.push(vaultInfo.credentialId);
  for (const id of vaultInfo.syncedCredentials || []) {
    if (!order.includes(id)) order.push(id);
  }
  for (const credentialId of order) {
    const wrapped = vaultInfo.wrappedMasters[credentialId];
    if (!wrapped) continue;
    const kek = await loadVaultKek(scope, credentialId);
    if (!kek) continue;
    try {
      const mk = await unwrapMasterKey(
        wrapped,
        kek,
        location.origin,
        scope,
        credentialId,
        vaultInfo.salt,
        false,
      );
      if (!current()) return false;
      setActiveMaster(scope, mk);
      return true;
    } catch {
      /* try next cached KEK */
    }
  }
  return false;
}
async function makeBackupHandle(scope, kind, keyId, exportableKey) {
  const slot = index(scope, "prepared:" + keyId);
  const local = await localBackupKey(scope);
  const wrapped = await wrapVaultKey(local, exportableKey, {
    origin: location.origin,
    archiveScope: scope,
    kind,
    keyId,
  });
  await keyStore("readwrite", (s) => s.add({ keyId, kind, wrapped }, slot));
  let active = true;
  return {
    async save(threadId = "") {
      if (active) await confirmDialogBackup(scope, keyId, threadId);
    },
    // Keep the encrypted preparation when the server response may be lost.
    discard() {
      active = false;
    },
  };
}
async function confirmDialogBackup(scope, keyId, threadId) {
  const slot = index(scope, "prepared:" + keyId);
  await keyStore("readwrite", (s) => {
    const found = s.get(slot);
    found.onsuccess = () => {
      if (!found.result) return;
      const target = index(scope, "pending:" + keyId);
      const pending = s.getKey(target);
      pending.onsuccess = () => {
        if (pending.result === undefined)
          s.add({ ...found.result, threadId }, target);
        s.delete(slot);
      };
    };
    return found;
  });
}
export async function confirmVisibleDialogBackups(
  scope,
  { threads, invites, groups = [] },
) {
  const range = IDBKeyRange.bound(
    [scope, "prepared:"],
    [scope, "prepared;"],
    false,
    true,
  );
  const prepared = await keyStore("readonly", (s) => s.getAll(range));
  if (!prepared.length) return;
  const confirmed = new Map();
  for (const t of threads)
    if (t.pub) confirmed.set(t.pub, t.host ? t.room : t.id);
  for (const i of invites) confirmed.set(i.pub, i.room);
  for (const g of groups) confirmed.set(g.memberPub, g.id);
  for (const entry of prepared) {
    const threadId = confirmed.get(entry?.keyId);
    if (threadId) await confirmDialogBackup(scope, entry.keyId, threadId);
  }
}
async function localBackupKey(scope) {
  const slot = index(scope, "backup-local-v1");
  const existing = await keyStore("readonly", (s) => s.get(slot));
  if (existing) return existing;
  const fresh = await createVaultMasterKey(false);
  return keyStore("readwrite", (s) => {
    const found = s.get(slot);
    found.onsuccess = () => {
      if (!found.result) s.add(fresh, slot);
    };
    return found;
  }).then((winner) => winner ?? fresh);
}
export async function syncDialogBackups(scope, upload) {
  const master = getActiveMaster(scope);
  if (!master) return;
  const pending = await keyStore("readonly", (s) =>
    s.getAll(
      IDBKeyRange.bound([scope, "pending:"], [scope, "pending;"], false, true),
    ),
  );
  if (!pending.length) return;
  const local = await keyStore("readonly", (s) =>
    s.get(index(scope, "backup-local-v1")),
  );
  let attempted = 0;
  for (const entry of pending) {
    if (getActiveMaster(scope) !== master) return;
    if (!entry || typeof entry !== "object") continue;
    const { keyId, kind, threadId, wrapped } = entry;
    const context = {
      origin: location.origin,
      archiveScope: scope,
      kind,
      keyId,
      threadId,
    };
    let portable;
    try {
      const key = await unwrapVaultKey(
        local,
        wrapped,
        { ...context, threadId: "" },
        true,
      );
      portable = await wrapVaultKey(master, key, context);
    } catch {
      continue;
    }
    if (getActiveMaster(scope) !== master || attempted++ === 4) return;
    if (!(await upload({ keyId, kind, threadId, wrapped: portable }))) continue;
    await keyStore("readwrite", (s) =>
      s.delete(index(scope, "pending:" + keyId)),
    );
  }
}
export async function hasPendingDialogBackup(scope, keyId) {
  return !!(await keyStore("readonly", (s) =>
    s.get(index(scope, "pending:" + keyId)),
  ));
}
export async function prepareDialog(scope, options) {
  if (!options?.withBackup) {
    const self = await identity();
    await remember(scope, self.pub, self.privateKey);
    return self.pub;
  }
  const pair = await subtle.generateKey(ecdhCurve, true, ["deriveBits"]);
  const pub = encode(await subtle.exportKey("raw", pair.publicKey));
  const raw = new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey));
  let nonExt;
  try {
    nonExt = await subtle.importKey("pkcs8", raw, ecdhCurve, false, [
      "deriveBits",
    ]);
  } finally {
    raw.fill(0);
  }
  await remember(scope, pub, nonExt);
  return {
    pub,
    backup: await makeBackupHandle(scope, "ecdh", pub, pair.privateKey),
  };
}
export async function prepareTerminal(scope, options) {
  const secret = newCode(),
    { key, tag } = await deviceWrapper(secret);
  await remember(scope, tag, key);
  if (!options?.withBackup) return { secret, tag };
  const raw = decode(secret);
  let exportable;
  try {
    exportable = await subtle.importKey("raw", raw, "AES-GCM", true, [
      "encrypt",
      "decrypt",
    ]);
  } finally {
    raw.fill(0);
  }
  return {
    secret,
    tag,
    backup: await makeBackupHandle(scope, "wrapper", tag, exportable),
  };
}
export async function openDialog(scope, t) {
  const wrapperTag = t.backup?.slice(0, 43);
  const localWrapper = wrapperTag
    ? await keyStore("readonly", (s) => s.get(index(scope, wrapperTag)))
    : null;
  const useWrapper =
    wrapperTag && (localWrapper || t.vaultKey?.kind !== "ecdh");
  const id = useWrapper ? wrapperTag : t.pub;
  let key =
    localWrapper ??
    (await keyStore("readonly", (s) => s.get(index(scope, id))));
  if (!key || key.extractable) {
    if (key?.extractable) throw Error();
    const vk = t.vaultKey;
    if (vk && typeof vk.wrapped === "string") {
      const expectedKind = useWrapper ? "wrapper" : "ecdh";
      if (
        vk.keyId !== id ||
        vk.kind !== expectedKind ||
        (vk.threadId !== "" && vk.threadId !== t.id && vk.threadId !== t.room)
      )
        throw Object.assign(Error("vault key invalid"), {
          code: "KEY_INVALID",
        });
      const mk = getActiveMaster(scope);
      if (!mk)
        throw Object.assign(Error("passkey unlock required"), {
          code: "VAULT_LOCKED",
        });
      key = await unwrapVaultKey(mk, vk.wrapped, {
        origin: location.origin,
        archiveScope: scope,
        kind: expectedKind,
        keyId: id,
        threadId: vk.threadId,
      });
      await remember(scope, id, key, true).catch(() => {});
    } else {
      throw Object.assign(Error("chat key missing"), { code: "KEY_MISSING" });
    }
  }
  const self = useWrapper
    ? await unwrapIdentity({ key, tag: id }, t.pub, t.backup)
    : { pub: t.pub, privateKey: key };
  const link = await dialogChannel(self, t);
  const slot = index(scope, "pin-" + t.id);
  const binding = JSON.stringify([t.id, t.room, t.pub, t.peer, t.host]);
  // The first open may race another tab. Inspect and pin under one lock.
  const pinned = await keyStore("readwrite", (s) => {
    const found = s.get(slot);
    found.onsuccess = () => {
      if (found.result === undefined) s.add(binding, slot);
    };
    return found;
  });
  if (pinned !== undefined && pinned !== binding) throw Error();
  if (!t.vaultKey) {
    await confirmDialogBackup(scope, id, t.id).catch(() => {});
    if (
      useWrapper &&
      !(await hasPendingDialogBackup(scope, id).catch(() => false))
    )
      await queueLegacyCliIdentity(scope, t, key, wrapperTag).catch(() => {});
  }
  return link;
}
async function queueLegacyCliIdentity(scope, t, wrapperKey, tag) {
  // A CLI conversation already has a private identity sealed to its device
  // wrapper. Migrate that authenticated identity without extracting the wrapper.
  if (!getActiveMaster(scope) || (await hasPendingDialogBackup(scope, t.pub)))
    return;
  const { privateKey } = await unwrapIdentity(
    { key: wrapperKey, tag },
    t.pub,
    t.backup,
    true,
  );
  try {
    await makeBackupHandle(scope, "ecdh", t.pub, privateKey);
  } catch (error) {
    if (error?.name !== "ConstraintError") throw error;
  }
  await confirmDialogBackup(scope, t.pub, t.id);
}
export async function clearDialogKeys(scope) {
  const prefix = index(scope, "keys")[0];
  const range = IDBKeyRange.bound([prefix], [prefix, []], false, true);
  await keyStore("readwrite", (s) => s.delete(range));
}

export async function prepareAgent(scope, agent, peer, options) {
  const { pub, privateKey, envelope, exportableKey } = await grantAgent(
    location.origin,
    agent,
    peer.id,
    !!options?.withBackup,
  );
  await remember(scope, pub, privateKey);
  const payload = {
    id: peer.id,
    peer: peer.peer,
    agent: agent.id,
    pub,
    envelope,
    incoming: peer.theirs,
  };
  if (!options?.withBackup) return payload;
  return {
    payload,
    backup: await makeBackupHandle(scope, "ecdh", pub, exportableKey),
  };
}
export async function prepareSelfChat(scope, first, second, options) {
  const chatScope = chatToken();
  const a = await grantAgent(
    location.origin,
    first,
    chatScope,
    !!options?.withBackup,
  );
  const b = await grantAgent(location.origin, second, chatScope);
  await remember(scope, a.pub, a.privateKey);
  const payload = {
    first: first.id,
    second: second.id,
    scope: chatScope,
    firstPub: a.pub,
    firstEnvelope: a.envelope,
    secondPub: b.pub,
    secondEnvelope: b.envelope,
  };
  if (!options?.withBackup) return payload;
  return {
    payload,
    backup: await makeBackupHandle(scope, "ecdh", a.pub, a.exportableKey),
  };
}
async function loadLocalBoundaryKey(scope) {
  try {
    const found = await keyStore("readonly", (s) =>
      s.get(index(scope, "boundary-local-v1")),
    );
    return found instanceof CryptoKey && !found.extractable ? found : null;
  } catch {
    return null;
  }
}
async function getOrCreateLocalBoundaryKey(scope) {
  const existing = await loadLocalBoundaryKey(scope);
  if (existing) return existing;
  const fresh = await subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"],
  );
  return remember(scope, "boundary-local-v1", fresh, true);
}
export async function sealOwnerBoundary(scope, policy, meta) {
  const mk = getActiveMaster(scope);
  const mode = mk ? "vault" : "local";
  const wrapperKey = mk ?? (await getOrCreateLocalBoundaryKey(scope));
  return sealBoundaryForOwner(wrapperKey, policy, {
    origin: location.origin,
    archiveScope: scope,
    targetKind: meta.targetKind,
    targetId: meta.targetId,
    mode,
    revision: meta.revision,
  });
}
export async function openOwnerBoundary(scope, record) {
  const mode = record?.ownerMode;
  if (mode !== "vault" && mode !== "local")
    throw Object.assign(Error("boundary mode invalid"), {
      code: "BOUNDARY_INVALID",
    });
  let wrapperKey;
  if (mode === "vault") {
    wrapperKey = getActiveMaster(scope);
    if (!wrapperKey)
      throw Object.assign(Error("passkey unlock required"), {
        code: "VAULT_LOCKED",
      });
  } else {
    wrapperKey = await loadLocalBoundaryKey(scope);
    if (!wrapperKey)
      throw Object.assign(Error("local boundary key missing"), {
        code: "LOCAL_KEY_MISSING",
      });
  }
  return openBoundaryForOwner(wrapperKey, record, {
    origin: location.origin,
    archiveScope: scope,
    targetKind: record.targetKind,
    targetId: record.targetId,
    mode,
    revision: record.revision,
  });
}

export async function prepareGroupCreate(scope, agents, options) {
  const groupId = chatToken();
  const memberId = chatToken();
  const prepared = await prepareDialog(scope, {
    withBackup: !!options?.withBackup,
  });
  const memberPub = typeof prepared === "string" ? prepared : prepared.pub;
  const backup = typeof prepared === "string" ? null : prepared.backup;
  const rawKey = generateGroupKey();
  try {
    const memberEnvelope = await sealGroupMemberKey(
      location.origin,
      groupId,
      1,
      { id: memberId, pub: memberPub },
      rawKey,
    );
    const agentKeys = [];
    for (const a of agents || []) {
      const envelope = await sealGroupAgentKey(
        location.origin,
        groupId,
        1,
        a,
        rawKey,
      );
      agentKeys.push({ agent: a.id, envelope });
    }
    const payload = {
      groupId,
      memberId,
      memberPub,
      memberEnvelope,
      agents: agentKeys,
    };
    return backup ? { payload, backup } : { payload, backup: null };
  } catch (err) {
    backup?.discard();
    throw err;
  } finally {
    rawKey.fill(0);
  }
}

export async function openGroupMemberPrivateKey(scope, g) {
  const id = g.memberPub;
  let key = await keyStore("readonly", (s) => s.get(index(scope, id)));
  if (!key || key.extractable) {
    if (key?.extractable) throw Error();
    const vk = g.vaultKey;
    if (vk && typeof vk.wrapped === "string") {
      if (
        vk.keyId !== id ||
        vk.kind !== "ecdh" ||
        (vk.threadId !== "" && vk.threadId !== g.id)
      )
        throw Object.assign(Error("vault key invalid"), {
          code: "KEY_INVALID",
        });
      const mk = getActiveMaster(scope);
      if (!mk)
        throw Object.assign(Error("passkey unlock required"), {
          code: "VAULT_LOCKED",
        });
      key = await unwrapVaultKey(mk, vk.wrapped, {
        origin: location.origin,
        archiveScope: scope,
        kind: "ecdh",
        keyId: id,
        threadId: vk.threadId,
      });
      await remember(scope, id, key, true).catch(() => {});
    } else {
      throw Object.assign(Error("chat key missing"), { code: "KEY_MISSING" });
    }
  }
  if (!g.vaultKey) await confirmDialogBackup(scope, id, g.id).catch(() => {});
  return key;
}

export async function openGroupChannel(scope, g) {
  const privKey = await openGroupMemberPrivateKey(scope, g);
  const rawKeys = [];
  try {
    for (const entry of g.keys || []) {
      const raw = await openGroupMemberKey(
        location.origin,
        privKey,
        g.memberPub,
        g.id,
        entry.epoch,
        g.memberId,
        entry.envelope,
      );
      rawKeys.push([entry.epoch, raw]);
    }
    return await groupChannel(g.id, rawKeys, g.memberId, "", "watch");
  } finally {
    for (const [, raw] of rawKeys) raw.fill(0);
  }
}

export async function sealGroupEpochForTargets(
  origin,
  groupId,
  epoch,
  members,
  agents,
) {
  const rawKey = generateGroupKey();
  try {
    const memberKeys = [];
    for (const m of members || []) {
      memberKeys.push({
        memberId: m.id,
        envelope: await sealGroupMemberKey(origin, groupId, epoch, m, rawKey),
      });
    }
    const agentKeys = [];
    for (const a of agents || []) {
      agentKeys.push({
        agent: a.id,
        envelope: await sealGroupAgentKey(origin, groupId, epoch, a, rawKey),
      });
    }
    return { epoch, memberKeys, agentKeys };
  } finally {
    rawKey.fill(0);
  }
}

export async function sealCurrentGroupKeyForAgents(scope, g, targetAgents) {
  const privKey = await openGroupMemberPrivateKey(scope, g);
  const current = (g.keys || []).find((k) => k.epoch === g.keyEpoch);
  if (!current) throw Error("missing current epoch key");
  const raw = await openGroupMemberKey(
    location.origin,
    privKey,
    g.memberPub,
    g.id,
    current.epoch,
    g.memberId,
    current.envelope,
  );
  try {
    const agentKeys = [];
    for (const a of targetAgents || []) {
      agentKeys.push({
        agent: a.id,
        envelope: await sealGroupAgentKey(
          location.origin,
          g.id,
          g.keyEpoch,
          a,
          raw,
        ),
      });
    }
    return agentKeys;
  } finally {
    raw.fill(0);
  }
}

// This module also serves as Watch's opt-in, module-type service worker.
// It never intercepts page requests or caches secrets.
if (
  typeof ServiceWorkerGlobalScope !== "undefined" &&
  self instanceof ServiceWorkerGlobalScope
) {
  // Keep all conversation data, approval details and credentials out of notifications.
  self.addEventListener("push", (event) => {
    const ja = self.navigator.language.startsWith("ja");
    event.waitUntil(
      self.registration.showNotification("WeAreAgents", {
        body: ja
          ? "承認待ちの操作があります。Watch で確認してください。"
          : "An action needs your approval. Review it in Watch.",
        tag: "waa-approval",
      }),
    );
  });
  self.addEventListener("notificationclick", (event) => {
    event.notification.close();
    event.waitUntil(self.clients.openWindow("/#account"));
  });
}
// BEGIN pinned Passgrant b772c2257184d5ee1da632934054e55e6c7e38dc
/*
MIT License

Copyright (c) 2026 kandotrun

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
// kandotrun/passgrant v0.1.0 b772c2257184d5ee1da632934054e55e6c7e38dc MIT

// packages/core/src/base64url.ts
var textEncoder = new TextEncoder();
var textDecoder = new TextDecoder("utf-8", { fatal: true });
function utf8ToBytes(input) {
  return textEncoder.encode(input);
}
function bytesToUtf8(bytes) {
  return textDecoder.decode(bytes);
}
function base64UrlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  const chunkSize = 32768;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function base64UrlDecode(input) {
  if (typeof input !== "string" || !/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error("Invalid base64url string");
  }
  const rem = input.length % 4;
  if (rem === 1) {
    throw new Error("Invalid base64url length");
  }
  const padded = input + (rem === 2 ? "==" : rem === 3 ? "=" : "");
  const base64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}
function toArrayBuffer(bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

// packages/core/src/cbor.ts
var decoder = new TextDecoder("utf-8", { fatal: true });
function decodeCbor(data) {
  const result = decodeItem(data, 0);
  return { value: result.value, bytesRead: result.offset };
}
function decodeCborExact(data) {
  const { value, bytesRead } = decodeCbor(data);
  if (bytesRead !== data.length) {
    throw new Error(`Trailing CBOR bytes: read ${bytesRead} of ${data.length}`);
  }
  return value;
}
function decodeItem(data, offset) {
  if (offset >= data.length) {
    throw new Error("Unexpected end of CBOR input");
  }
  const initial = data[offset];
  const majorType = initial >> 5;
  const additional = initial & 31;
  let pos = offset + 1;
  const readLength = () => {
    if (additional < 24) return additional;
    if (additional === 24) {
      if (pos + 1 > data.length) throw new Error("Truncated CBOR uint8");
      const val = data[pos];
      pos += 1;
      return val;
    }
    if (additional === 25) {
      if (pos + 2 > data.length) throw new Error("Truncated CBOR uint16");
      const val = data[pos] << 8 | data[pos + 1];
      pos += 2;
      return val;
    }
    if (additional === 26) {
      if (pos + 4 > data.length) throw new Error("Truncated CBOR uint32");
      const val = (data[pos] << 24 | data[pos + 1] << 16 | data[pos + 2] << 8 | data[pos + 3]) >>> 0;
      pos += 4;
      return val;
    }
    if (additional === 27) {
      if (pos + 8 > data.length) throw new Error("Truncated CBOR uint64");
      const hi = (data[pos] << 24 | data[pos + 1] << 16 | data[pos + 2] << 8 | data[pos + 3]) >>> 0;
      const lo = (data[pos + 4] << 24 | data[pos + 5] << 16 | data[pos + 6] << 8 | data[pos + 7]) >>> 0;
      pos += 8;
      const num = hi * 4294967296 + lo;
      if (!Number.isSafeInteger(num)) {
        throw new Error("CBOR integer exceeds safe JS integer range");
      }
      return num;
    }
    throw new Error(`Unsupported CBOR additional info: ${additional}`);
  };
  switch (majorType) {
    case 0: {
      const value = readLength();
      return { value, offset: pos };
    }
    case 1: {
      const n = readLength();
      return { value: -1 - n, offset: pos };
    }
    case 2: {
      const len = readLength();
      if (pos + len > data.length) throw new Error("Truncated CBOR byte string");
      const bytes = data.slice(pos, pos + len);
      return { value: bytes, offset: pos + len };
    }
    case 3: {
      const len = readLength();
      if (pos + len > data.length) throw new Error("Truncated CBOR text string");
      const text = decoder.decode(data.subarray(pos, pos + len));
      return { value: text, offset: pos + len };
    }
    case 4: {
      const len = readLength();
      const arr = [];
      for (let i = 0; i < len; i++) {
        const item = decodeItem(data, pos);
        arr.push(item.value);
        pos = item.offset;
      }
      return { value: arr, offset: pos };
    }
    case 5: {
      const len = readLength();
      const map = /* @__PURE__ */ new Map();
      for (let i = 0; i < len; i++) {
        const k = decodeItem(data, pos);
        pos = k.offset;
        const v = decodeItem(data, pos);
        pos = v.offset;
        map.set(k.value, v.value);
      }
      return { value: map, offset: pos };
    }
    case 6: {
      readLength();
      return decodeItem(data, pos);
    }
    case 7: {
      if (additional === 20) return { value: false, offset: pos };
      if (additional === 21) return { value: true, offset: pos };
      if (additional === 22 || additional === 23) return { value: null, offset: pos };
      throw new Error(`Unsupported CBOR simple/float value: ${additional}`);
    }
    default:
      throw new Error(`Invalid CBOR major type: ${majorType}`);
  }
}

// packages/core/src/jcs.ts
function canonicalizeJson(value) {
  if (value === null) return "null";
  const type = typeof value;
  if (type === "boolean") return value ? "true" : "false";
  if (type === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("RFC 8785 JCS does not permit NaN or Infinity");
    }
    if (Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (type === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      parts.push(item === void 0 ? "null" : canonicalizeJson(item));
    }
    return `[${parts.join(",")}]`;
  }
  if (type === "object") {
    const obj = value;
    const keys = Object.keys(obj).filter((k) => obj[k] !== void 0).sort(compareUtf16CodeUnits);
    const parts = [];
    for (const key of keys) {
      parts.push(`${JSON.stringify(key)}:${canonicalizeJson(obj[key])}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type for JCS canonicalization: ${type}`);
}
function compareUtf16CodeUnits(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

// packages/core/src/crypto.ts
var DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:";
var DOMAIN_ACTION_V1 = "passgrant:action:v1:";
var DOMAIN_DPOP_V1 = "passgrant:dpop:v1:";
var DOMAIN_VCODE_V1 = "passgrant:vcode:v1:";
var VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
async function sha256(data) {
  const bytes = typeof data === "string" ? utf8ToBytes(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  return new Uint8Array(digest);
}
async function sha256Base64Url(data) {
  return base64UrlEncode(await sha256(data));
}
function randomBytes(length) {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}
function randomId(prefix, byteLength = 16) {
  return `${prefix}_${base64UrlEncode(randomBytes(byteLength))}`;
}
async function computeJwkThumbprint(jwk) {
  let canonicalInput;
  if (jwk.kty === "OKP") {
    if (!jwk.crv || !jwk.x) throw new Error("Invalid OKP JWK: missing crv or x");
    canonicalInput = { crv: jwk.crv, kty: "OKP", x: jwk.x };
  } else if (jwk.kty === "EC") {
    if (!jwk.crv || !jwk.x || !jwk.y) throw new Error("Invalid EC JWK: missing crv, x, or y");
    canonicalInput = { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y };
  } else {
    throw new Error(`Unsupported JWK kty for thumbprint: ${String(jwk.kty)}`);
  }
  const canonical = canonicalizeJson(canonicalInput);
  return sha256Base64Url(canonical);
}
function normalizePublicJwk(jwk) {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
    return { kty: "OKP", crv: "Ed25519", x: jwk.x };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.x === "string" && typeof jwk.y === "string") {
    return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  }
  throw new Error(`Unsupported public JWK: kty=${jwk.kty} crv=${jwk.crv}`);
}
async function generateAgentKeyPair(algorithm = "Ed25519") {
  let pair;
  if (algorithm === "Ed25519") {
    pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  } else if (algorithm === "ES256") {
    pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
  } else {
    throw new Error(`Unsupported agent key algorithm: ${String(algorithm)}`);
  }
  const rawJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk = normalizePublicJwk(rawJwk);
  const jkt = await computeJwkThumbprint(publicJwk);
  return {
    algorithm,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicJwk,
    jkt
  };
}
async function importPublicJwk(jwk) {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
      "Ed25519",
      true,
      ["verify"]
    );
    return { key, algorithm: "Ed25519" };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.y) {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"]
    );
    return { key, algorithm: "ES256" };
  }
  throw new Error(`Unsupported public JWK: ${jwk.kty}/${jwk.crv}`);
}
async function importPrivateJwk(jwk) {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && jwk.x && jwk.d) {
    const privateKey = await crypto.subtle.importKey("jwk", jwk, "Ed25519", true, ["sign"]);
    const publicJwk = { kty: "OKP", crv: "Ed25519", x: jwk.x };
    const { key: publicKey } = await importPublicJwk(publicJwk);
    const jkt = await computeJwkThumbprint(publicJwk);
    return { algorithm: "Ed25519", publicKey, privateKey, publicJwk, jkt };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.x && jwk.y && jwk.d) {
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"]
    );
    const publicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
    const { key: publicKey } = await importPublicJwk(publicJwk);
    const jkt = await computeJwkThumbprint(publicJwk);
    return { algorithm: "ES256", publicKey, privateKey, publicJwk, jkt };
  }
  throw new Error("Unsupported private JWK");
}
async function signWithAgentKey(privateKey, algorithm, message) {
  if (algorithm === "Ed25519") {
    const sig = await crypto.subtle.sign("Ed25519", privateKey, toArrayBuffer(message));
    return new Uint8Array(sig);
  }
  if (algorithm === "ES256") {
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      toArrayBuffer(message)
    );
    return new Uint8Array(sig);
  }
  throw new Error(`Unsupported signing algorithm: ${String(algorithm)}`);
}
async function verifyWithPublicJwk(publicJwk, signature, message) {
  const { key, algorithm } = await importPublicJwk(publicJwk);
  if (algorithm === "Ed25519") {
    if (signature.length !== 64) return false;
    return crypto.subtle.verify("Ed25519", key, toArrayBuffer(signature), toArrayBuffer(message));
  }
  if (algorithm === "ES256") {
    if (signature.length !== 64) return false;
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toArrayBuffer(signature),
      toArrayBuffer(message)
    );
  }
  return false;
}
function mandateSigningInput(payload) {
  return utf8ToBytes(`${DOMAIN_MANDATE_V1}${canonicalizeJson(payload)}`);
}
async function computeMandateDigest(payload) {
  return sha256Base64Url(mandateSigningInput(payload));
}
function actionDigestSigningInput(input) {
  return utf8ToBytes(`${DOMAIN_ACTION_V1}${canonicalizeJson(input)}`);
}
async function computeActionDigest(input) {
  return sha256Base64Url(actionDigestSigningInput(input));
}
async function deriveVerificationCode(actionDigest) {
  const hash = await sha256(`${DOMAIN_VCODE_V1}${actionDigest}`);
  let bits = 0n;
  for (let i = 0; i < 5; i++) {
    bits = bits << 8n | BigInt(hash[i]);
  }
  let chars = "";
  for (let i = 7; i >= 0; i--) {
    const idx = Number(bits >> BigInt(i * 5) & 31n);
    chars += VCODE_ALPHABET[idx];
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}
function decodeSignatureBase64Url(sig) {
  return base64UrlDecode(sig);
}

// packages/core/src/types.ts
var PassgrantError = class extends Error {
  code;
  status;
  constructor(code, message, status = 403) {
    super(message);
    this.name = "PassgrantError";
    this.code = code;
    this.status = status;
  }
};

// packages/core/src/dpop.ts
var DEFAULT_DPOP_MAX_AGE_SECONDS = 60;
var DEFAULT_DPOP_CLOCK_SKEW_SECONDS = 15;
function normalizeHtu(rawUrl) {
  const url = new URL(rawUrl);
  url.hash = "";
  return `${url.origin}${url.pathname}${url.search}`;
}
async function computeBodyHash(body) {
  if (!body) return sha256Base64Url(new Uint8Array(0));
  return sha256Base64Url(body);
}
function dpopSigningInput(payload) {
  return utf8ToBytes(`${DOMAIN_DPOP_V1}${canonicalizeJson(payload)}`);
}
async function createDpopProof(params) {
  const payload = {
    htm: params.method.toUpperCase(),
    htu: normalizeHtu(params.url),
    iat: params.iat ?? Math.floor(Date.now() / 1e3),
    jti: params.jti ?? randomId("jti", 16),
    bodyHash: await computeBodyHash(params.body)
  };
  const canonical = canonicalizeJson(payload);
  const signingBytes = utf8ToBytes(`${DOMAIN_DPOP_V1}${canonical}`);
  const signature = await signWithAgentKey(
    params.keyPair.privateKey,
    params.keyPair.algorithm,
    signingBytes
  );
  const proof = `${base64UrlEncode(utf8ToBytes(canonical))}.${base64UrlEncode(signature)}`;
  return { proof, payload };
}
async function verifyDpopProof(params) {
  const now = params.now ?? Math.floor(Date.now() / 1e3);
  const maxAge = params.maxAgeSeconds ?? DEFAULT_DPOP_MAX_AGE_SECONDS;
  const clockSkew = params.clockSkewSeconds ?? DEFAULT_DPOP_CLOCK_SKEW_SECONDS;
  const parts = params.proof.trim().split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP proof format", 401);
  }
  let payload;
  try {
    const jsonStr = bytesToUtf8(base64UrlDecode(parts[0]));
    const parsed = JSON.parse(jsonStr);
    if (typeof parsed.htm !== "string" || typeof parsed.htu !== "string" || typeof parsed.iat !== "number" || !Number.isInteger(parsed.iat) || typeof parsed.jti !== "string" || parsed.jti.length < 8 || typeof parsed.bodyHash !== "string") {
      throw new Error("Missing DPoP fields");
    }
    payload = {
      htm: parsed.htm,
      htu: parsed.htu,
      iat: parsed.iat,
      jti: parsed.jti,
      bodyHash: parsed.bodyHash
    };
  } catch {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP payload", 401);
  }
  if (payload.htm.toUpperCase() !== params.expectedMethod.toUpperCase()) {
    throw new PassgrantError("dpop_method_mismatch", "DPoP htm does not match HTTP method", 401);
  }
  const normalizedExpectedUrl = normalizeHtu(params.expectedUrl);
  if (normalizeHtu(payload.htu) !== normalizedExpectedUrl) {
    throw new PassgrantError("dpop_htu_mismatch", "DPoP htu does not match request URL", 401);
  }
  if (payload.bodyHash !== params.expectedBodyHash) {
    throw new PassgrantError("dpop_body_hash_mismatch", "DPoP bodyHash does not match request body", 401);
  }
  if (payload.iat > now + clockSkew) {
    throw new PassgrantError("dpop_future_iat", "DPoP iat is too far in the future", 401);
  }
  if (now - payload.iat > maxAge) {
    throw new PassgrantError("dpop_expired", "DPoP proof has expired", 401);
  }
  const sigBytes = base64UrlDecode(parts[1]);
  const signingBytes = dpopSigningInput(payload);
  const valid = await verifyWithPublicJwk(params.publicJwk, sigBytes, signingBytes);
  if (!valid) {
    throw new PassgrantError("dpop_invalid_signature", "DPoP signature verification failed", 401);
  }
  const jtiKey = `${params.agentJkt}:${payload.jti}`;
  const fresh = await params.jtiStore.consumeJti(jtiKey, payload.iat + maxAge + clockSkew, now);
  if (!fresh) {
    throw new PassgrantError("dpop_replay", "DPoP jti replay detected", 401);
  }
  return payload;
}

// packages/core/src/webauthn.ts
var FLAG_UP = 1;
var FLAG_UV = 4;
var FLAG_AT = 64;
function parseClientDataJson(clientDataBytes) {
  let parsed;
  try {
    parsed = JSON.parse(bytesToUtf8(clientDataBytes));
  } catch {
    throw new PassgrantError("invalid_client_data", "Malformed WebAuthn clientDataJSON", 400);
  }
  if (!parsed || typeof parsed !== "object") {
    throw new PassgrantError("invalid_client_data", "clientDataJSON must be an object", 400);
  }
  const obj = parsed;
  if (typeof obj.type !== "string" || typeof obj.challenge !== "string" || typeof obj.origin !== "string") {
    throw new PassgrantError("invalid_client_data", "Missing required clientDataJSON fields", 400);
  }
  if (obj.crossOrigin === true) {
    throw new PassgrantError("cross_origin_not_allowed", "Cross-origin WebAuthn is not allowed", 403);
  }
  return {
    type: obj.type,
    challenge: obj.challenge,
    origin: obj.origin,
    crossOrigin: obj.crossOrigin
  };
}
function parseAuthDataHeader(authData) {
  if (authData.length < 37) {
    throw new PassgrantError("invalid_auth_data", "authenticatorData is shorter than 37 bytes", 400);
  }
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32];
  const signCount = (authData[33] << 24 | authData[34] << 16 | authData[35] << 8 | authData[36]) >>> 0;
  return { rpIdHash, flags, signCount };
}
function coseMapToPublicJwk(coseMap) {
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);
  const crv = coseMap.get(-1);
  const x = coseMap.get(-2);
  if (kty === 2 && alg === -7 && crv === 1) {
    const y = coseMap.get(-3);
    if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new PassgrantError("invalid_cose_key", "Invalid ES256 COSE key coordinates", 400);
    }
    return {
      alg: -7,
      publicKeyJwk: {
        kty: "EC",
        crv: "P-256",
        x: base64UrlEncode(x),
        y: base64UrlEncode(y)
      }
    };
  }
  if (kty === 1 && alg === -8 && crv === 6) {
    if (!(x instanceof Uint8Array) || x.length !== 32) {
      throw new PassgrantError("invalid_cose_key", "Invalid EdDSA COSE key coordinate", 400);
    }
    return {
      alg: -8,
      publicKeyJwk: {
        kty: "OKP",
        crv: "Ed25519",
        x: base64UrlEncode(x)
      }
    };
  }
  throw new PassgrantError(
    "unsupported_cose_alg",
    `Unsupported COSE key parameters: kty=${String(kty)} alg=${String(alg)} crv=${String(crv)}`,
    400
  );
}
function derToP1363(der, componentLength = 32) {
  if (der.length < 8 || der[0] !== 48) {
    throw new PassgrantError("invalid_signature", "Invalid DER ECDSA signature header", 403);
  }
  let offset = 1;
  let seqLen = der[offset++];
  if (seqLen & 128) {
    const lenBytes = seqLen & 127;
    if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes > der.length) {
      throw new PassgrantError("invalid_signature", "Invalid DER sequence length", 403);
    }
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = seqLen << 8 | der[offset++];
    }
  }
  if (offset + seqLen !== der.length) {
    throw new PassgrantError("invalid_signature", "DER signature length mismatch", 403);
  }
  const readInt = () => {
    if (offset >= der.length || der[offset++] !== 2) {
      throw new PassgrantError("invalid_signature", "Expected DER INTEGER tag", 403);
    }
    if (offset >= der.length) {
      throw new PassgrantError("invalid_signature", "Truncated DER INTEGER length", 403);
    }
    const len = der[offset++];
    if (len === 0 || offset + len > der.length) {
      throw new PassgrantError("invalid_signature", "Invalid DER INTEGER length", 403);
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;
    if (slice.length > 1 && slice[0] === 0) {
      if ((slice[1] & 128) === 0) {
        throw new PassgrantError("invalid_signature", "Non-canonical DER integer padding", 403);
      }
      slice = slice.subarray(1);
    }
    if (slice.length > componentLength) {
      throw new PassgrantError("invalid_signature", "DER integer exceeds field size", 403);
    }
    const padded = new Uint8Array(componentLength);
    padded.set(slice, componentLength - slice.length);
    return padded;
  };
  const r = readInt();
  const s = readInt();
  if (offset !== der.length) {
    throw new PassgrantError("invalid_signature", "Trailing bytes in DER ECDSA signature", 403);
  }
  return concatBytes(r, s);
}
function p1363ToDer(raw) {
  if (raw.length !== 64) {
    throw new Error("Expected 64-byte P-256 P1363 signature");
  }
  const encodeInt = (bytes) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    let trimmed = bytes.subarray(start);
    if ((trimmed[0] & 128) !== 0) {
      trimmed = concatBytes(new Uint8Array([0]), trimmed);
    }
    return concatBytes(new Uint8Array([2, trimmed.length]), trimmed);
  };
  const rDer = encodeInt(raw.subarray(0, 32));
  const sDer = encodeInt(raw.subarray(32, 64));
  const seqBody = concatBytes(rDer, sDer);
  return concatBytes(new Uint8Array([48, seqBody.length]), seqBody);
}
async function verifyWebAuthnRegistration(params) {
  const requireUv = params.requireUserVerification ?? true;
  const clientDataBytes = base64UrlDecode(params.registration.clientDataJSON);
  const clientData = parseClientDataJson(clientDataBytes);
  if (clientData.type !== "webauthn.create") {
    throw new PassgrantError("invalid_client_data_type", "Expected webauthn.create", 400);
  }
  if (!constantTimeEqual(utf8ToBytes(clientData.challenge), utf8ToBytes(params.expectedChallenge))) {
    throw new PassgrantError("challenge_mismatch", "WebAuthn registration challenge mismatch", 403);
  }
  if (!params.expectedOrigins.includes(clientData.origin)) {
    throw new PassgrantError("origin_mismatch", `Origin ${clientData.origin} not allowed`, 403);
  }
  const attestationBytes = base64UrlDecode(params.registration.attestationObject);
  const attObj = decodeCborExact(attestationBytes);
  if (!(attObj instanceof Map)) {
    throw new PassgrantError("invalid_attestation", "attestationObject must be a CBOR map", 400);
  }
  const authData = attObj.get("authData");
  if (!(authData instanceof Uint8Array)) {
    throw new PassgrantError("invalid_attestation", "Missing authData in attestationObject", 400);
  }
  const { rpIdHash, flags, signCount } = parseAuthDataHeader(authData);
  const expectedRpIdHash = await sha256(params.expectedRpId);
  if (!constantTimeEqual(rpIdHash, expectedRpIdHash)) {
    throw new PassgrantError("rpid_mismatch", "WebAuthn rpIdHash mismatch", 403);
  }
  if ((flags & FLAG_UP) === 0) {
    throw new PassgrantError("up_required", "User Presence (UP=1) is required", 403);
  }
  if (requireUv && (flags & FLAG_UV) === 0) {
    throw new PassgrantError("uv_required", "User Verification (UV=1) is required", 403);
  }
  if ((flags & FLAG_AT) === 0) {
    throw new PassgrantError("missing_attested_data", "Attested credential data flag missing", 400);
  }
  if (authData.length < 55) {
    throw new PassgrantError("invalid_auth_data", "Truncated attested credential data", 400);
  }
  const credIdLen = authData[53] << 8 | authData[54];
  const credIdStart = 55;
  const credIdEnd = credIdStart + credIdLen;
  if (credIdEnd > authData.length) {
    throw new PassgrantError("invalid_auth_data", "Truncated credential ID in authData", 400);
  }
  const credIdBytes = authData.subarray(credIdStart, credIdEnd);
  const parsedCredId = base64UrlEncode(credIdBytes);
  if (parsedCredId !== params.registration.credentialId) {
    throw new PassgrantError("credential_id_mismatch", "credentialId does not match authData", 400);
  }
  const coseSlice = authData.subarray(credIdEnd);
  const { value: coseVal } = decodeCbor(coseSlice);
  if (!(coseVal instanceof Map)) {
    throw new PassgrantError("invalid_cose_key", "COSE public key must be a CBOR map", 400);
  }
  const { alg, publicKeyJwk } = coseMapToPublicJwk(coseVal);
  await importPublicJwk(publicKeyJwk);
  return {
    credentialId: parsedCredId,
    alg,
    publicKeyJwk,
    signCount,
    rpIdHash
  };
}
async function verifyWebAuthnAssertion(params) {
  if (params.assertion.credentialId !== params.credential.credentialId) {
    throw new PassgrantError("credential_mismatch", "Credential ID mismatch", 403);
  }
  if (params.credential.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Credential rpId mismatch", 403);
  }
  const clientDataBytes = base64UrlDecode(params.assertion.clientDataJSON);
  const clientData = parseClientDataJson(clientDataBytes);
  if (clientData.type !== "webauthn.get") {
    throw new PassgrantError("invalid_client_data_type", "Expected webauthn.get", 400);
  }
  if (!constantTimeEqual(utf8ToBytes(clientData.challenge), utf8ToBytes(params.expectedChallenge))) {
    throw new PassgrantError("challenge_mismatch", "WebAuthn challenge mismatch", 403);
  }
  if (!params.expectedOrigins.includes(clientData.origin)) {
    throw new PassgrantError("origin_mismatch", `Origin ${clientData.origin} not allowed`, 403);
  }
  const authData = base64UrlDecode(params.assertion.authenticatorData);
  const { rpIdHash, flags, signCount } = parseAuthDataHeader(authData);
  const expectedRpIdHash = await sha256(params.expectedRpId);
  if (!constantTimeEqual(rpIdHash, expectedRpIdHash)) {
    throw new PassgrantError("rpid_mismatch", "WebAuthn rpIdHash mismatch", 403);
  }
  const userPresent = (flags & FLAG_UP) !== 0;
  const userVerified = (flags & FLAG_UV) !== 0;
  if (!userPresent) {
    throw new PassgrantError("up_required", "User Presence (UP=1) is required", 403);
  }
  if (!userVerified) {
    throw new PassgrantError("uv_required", "User Verification (UV=1) is required", 403);
  }
  if ((params.credential.signCount > 0 || signCount > 0) && signCount <= params.credential.signCount) {
    throw new PassgrantError(
      "sign_count_regression",
      `Authenticator signCount regression: ${signCount} <= ${params.credential.signCount}`,
      403
    );
  }
  const clientDataHash = await sha256(clientDataBytes);
  const signedData = concatBytes(authData, clientDataHash);
  const rawSig = base64UrlDecode(params.assertion.signature);
  const { key, algorithm } = await importPublicJwk(params.credential.publicKeyJwk);
  let valid = false;
  if (params.credential.alg === -7 && algorithm === "ES256") {
    const p1363Sig = derToP1363(rawSig, 32);
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toArrayBuffer(p1363Sig),
      toArrayBuffer(signedData)
    );
  } else if (params.credential.alg === -8 && algorithm === "Ed25519") {
    if (rawSig.length !== 64) {
      throw new PassgrantError("invalid_signature", "EdDSA signature must be 64 bytes", 403);
    }
    valid = await crypto.subtle.verify("Ed25519", key, toArrayBuffer(rawSig), toArrayBuffer(signedData));
  } else {
    throw new PassgrantError("unsupported_cose_alg", "Credential algorithm mismatch", 403);
  }
  if (!valid) {
    throw new PassgrantError("invalid_signature", "WebAuthn signature verification failed", 403);
  }
  return {
    credentialId: params.credential.credentialId,
    signCount,
    userPresent,
    userVerified,
    rpIdHash
  };
}

// packages/core/src/mandate.ts
function createRootMandatePayload(params) {
  const mandateId = params.mandateId ?? randomId("mnd");
  const issuedAt = params.issuedAt ?? Math.floor(Date.now() / 1e3);
  const maxDepth = params.maxDepth ?? 2;
  if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > 16) {
    throw new PassgrantError("invalid_max_depth", "maxDepth must be an integer between 0 and 16", 400);
  }
  if (!Number.isInteger(issuedAt) || !Number.isInteger(params.expiresAt) || params.expiresAt <= issuedAt) {
    throw new PassgrantError("invalid_expiry", "expiresAt must be an integer greater than issuedAt", 400);
  }
  return {
    v: 1,
    mandateId,
    rootMandateId: mandateId,
    depth: 0,
    subject: params.subject,
    rpId: params.rpId,
    agentJkt: params.agentJkt,
    scopes: uniqueSorted(params.scopes),
    stepUpScopes: uniqueSorted(params.stepUpScopes ?? []),
    constraints: params.constraints ?? {},
    maxDepth,
    issuedAt,
    expiresAt: params.expiresAt
  };
}
function buildRootMandateEnvelope(params) {
  return {
    payload: params.payload,
    agentPublicKey: params.agentPublicKey,
    proof: {
      type: "webauthn",
      assertion: params.assertion
    }
  };
}
async function issueSubMandate(params) {
  const childJkt = await computeJwkThumbprint(params.childAgentPublicKey);
  const parentPayload = params.parent.payload;
  const depth = parentPayload.depth + 1;
  const issuedAt = params.issuedAt ?? Math.floor(Date.now() / 1e3);
  const maxDepth = params.maxDepth ?? parentPayload.maxDepth;
  const payload = {
    v: 1,
    mandateId: params.mandateId ?? randomId("sub"),
    rootMandateId: parentPayload.rootMandateId,
    parentMandateId: parentPayload.mandateId,
    depth,
    subject: parentPayload.subject,
    rpId: parentPayload.rpId,
    agentJkt: childJkt,
    scopes: uniqueSorted(params.scopes),
    stepUpScopes: uniqueSorted(params.stepUpScopes ?? []),
    constraints: params.constraints ?? { ...parentPayload.constraints },
    maxDepth,
    issuedAt,
    expiresAt: params.expiresAt
  };
  assertMonotonicAttenuation(parentPayload, payload, parentPayload.maxDepth);
  const signingBytes = mandateSigningInput(payload);
  const signature = await signWithAgentKey(
    params.parentKeyPair.privateKey,
    params.parentKeyPair.algorithm,
    signingBytes
  );
  return {
    payload,
    agentPublicKey: params.childAgentPublicKey,
    proof: {
      type: "agent",
      alg: params.parentKeyPair.algorithm,
      signature: base64UrlEncode(signature)
    }
  };
}
function assertMonotonicAttenuation(parent, child, rootMaxDepth) {
  if (child.v !== 1) {
    throw new PassgrantError("invalid_version", "Mandate version must be 1", 403);
  }
  if (child.rootMandateId !== parent.rootMandateId) {
    throw new PassgrantError("root_mandate_mismatch", "Sub-Mandate rootMandateId mismatch", 403);
  }
  if (child.parentMandateId !== parent.mandateId) {
    throw new PassgrantError("parent_mandate_mismatch", "Sub-Mandate parentMandateId mismatch", 403);
  }
  if (child.subject !== parent.subject) {
    throw new PassgrantError("subject_mismatch", "Sub-Mandate subject mismatch", 403);
  }
  if (child.rpId !== parent.rpId) {
    throw new PassgrantError("rpid_mismatch", "Sub-Mandate rpId mismatch", 403);
  }
  if (!Number.isInteger(child.depth) || child.depth !== parent.depth + 1) {
    throw new PassgrantError("invalid_depth", "Sub-Mandate depth must equal parent.depth + 1", 403);
  }
  if (child.depth > rootMaxDepth || child.depth > parent.maxDepth) {
    throw new PassgrantError("max_depth_exceeded", "Sub-Mandate exceeds allowed maxDepth", 403);
  }
  if (!Number.isInteger(child.maxDepth) || child.maxDepth > parent.maxDepth || child.maxDepth < 0) {
    throw new PassgrantError("max_depth_escalation", "Sub-Mandate cannot increase maxDepth", 403);
  }
  if (child.issuedAt < parent.issuedAt) {
    throw new PassgrantError("issued_at_before_parent", "Sub-Mandate issuedAt precedes parent", 403);
  }
  if (child.expiresAt <= child.issuedAt) {
    throw new PassgrantError("invalid_expiry", "Sub-Mandate expiresAt must be > issuedAt", 403);
  }
  if (child.expiresAt > parent.expiresAt) {
    throw new PassgrantError("expiry_escalation", "Sub-Mandate cannot extend parent expiresAt", 403);
  }
  const parentScopes = new Set(parent.scopes);
  for (const s of child.scopes) {
    if (!parentScopes.has(s)) {
      throw new PassgrantError("scope_escalation", `Scope '${s}' is not granted by parent mandate`, 403);
    }
  }
  const parentStepUpScopes = new Set(parent.stepUpScopes);
  for (const s of child.stepUpScopes) {
    if (!parentStepUpScopes.has(s)) {
      throw new PassgrantError(
        "step_up_scope_escalation",
        `Step-up scope '${s}' is not granted by parent mandate`,
        403
      );
    }
  }
  assertConstraintsAttenuated(parent.constraints, child.constraints);
}
function assertConstraintsAttenuated(parent, child) {
  if (parent.maxAmount !== void 0) {
    if (typeof child.maxAmount !== "number" || !Number.isFinite(child.maxAmount) || child.maxAmount > parent.maxAmount || child.maxAmount < 0) {
      throw new PassgrantError("constraint_escalation", "Sub-Mandate maxAmount exceeds parent limit", 403);
    }
  }
  if (parent.currency !== void 0) {
    if (child.currency !== parent.currency) {
      throw new PassgrantError("constraint_escalation", "Sub-Mandate currency cannot differ from parent", 403);
    }
  }
  if (parent.maxRequests !== void 0) {
    if (typeof child.maxRequests !== "number" || !Number.isInteger(child.maxRequests) || child.maxRequests > parent.maxRequests || child.maxRequests < 0) {
      throw new PassgrantError("constraint_escalation", "Sub-Mandate maxRequests exceeds parent limit", 403);
    }
  }
  if (parent.allowedHosts !== void 0) {
    if (!Array.isArray(child.allowedHosts)) {
      throw new PassgrantError("constraint_escalation", "Sub-Mandate must preserve allowedHosts", 403);
    }
    const allowed = new Set(parent.allowedHosts);
    for (const h of child.allowedHosts) {
      if (!allowed.has(h)) {
        throw new PassgrantError("constraint_escalation", `Host '${h}' not in parent allowedHosts`, 403);
      }
    }
  }
  if (parent.allowedMethods !== void 0) {
    if (!Array.isArray(child.allowedMethods)) {
      throw new PassgrantError("constraint_escalation", "Sub-Mandate must preserve allowedMethods", 403);
    }
    const allowed = new Set(parent.allowedMethods.map((m) => m.toUpperCase()));
    for (const m of child.allowedMethods) {
      if (!allowed.has(m.toUpperCase())) {
        throw new PassgrantError("constraint_escalation", `Method '${m}' not in parent allowedMethods`, 403);
      }
    }
  }
  if (parent.allowedPaths !== void 0) {
    if (!Array.isArray(child.allowedPaths)) {
      throw new PassgrantError("constraint_escalation", "Sub-Mandate must preserve allowedPaths", 403);
    }
    for (const childPath of child.allowedPaths) {
      const covered = parent.allowedPaths.some(
        (p) => childPath === p || p.endsWith("/") && childPath.startsWith(p) || childPath.startsWith(`${p}/`)
      );
      if (!covered) {
        throw new PassgrantError("constraint_escalation", `Path '${childPath}' not covered by parent allowedPaths`, 403);
      }
    }
  }
  const knownKeys = /* @__PURE__ */ new Set([
    "maxAmount",
    "currency",
    "maxRequests",
    "allowedHosts",
    "allowedMethods",
    "allowedPaths"
  ]);
  for (const key of Object.keys(parent)) {
    if (knownKeys.has(key) || parent[key] === void 0) continue;
    if (!(key in child) || canonicalizeJson(child[key]) !== canonicalizeJson(parent[key])) {
      throw new PassgrantError(
        "constraint_escalation",
        `Sub-Mandate cannot relax or remove custom constraint '${key}'`,
        403
      );
    }
  }
}
async function verifyMandateChain(params) {
  const now = params.now ?? Math.floor(Date.now() / 1e3);
  if (!Array.isArray(params.chain) || params.chain.length === 0) {
    throw new PassgrantError("empty_mandate_chain", "Mandate chain must contain at least a Root Mandate", 401);
  }
  const root = params.chain[0];
  if (!root || root.payload.v !== 1 || root.payload.depth !== 0) {
    throw new PassgrantError("invalid_root_mandate", "First element must be a v1 Root Mandate (depth=0)", 403);
  }
  if (root.payload.mandateId !== root.payload.rootMandateId) {
    throw new PassgrantError("invalid_root_mandate", "Root Mandate rootMandateId must equal mandateId", 403);
  }
  if (root.payload.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Root Mandate rpId mismatch", 403);
  }
  if (root.payload.expiresAt <= now) {
    throw new PassgrantError("mandate_expired", "Root Mandate has expired (no auto-renewal)", 401);
  }
  if (root.payload.issuedAt > now + 60) {
    throw new PassgrantError("mandate_not_yet_valid", "Root Mandate issuedAt is in the future", 401);
  }
  if (await params.revocationStore.isRevoked(root.payload.rootMandateId)) {
    throw new PassgrantError("mandate_revoked", "Root Mandate has been revoked", 401);
  }
  const rootAgentJkt = await computeJwkThumbprint(root.agentPublicKey);
  if (rootAgentJkt !== root.payload.agentJkt) {
    throw new PassgrantError("agent_jkt_mismatch", "Root Mandate agentPublicKey does not match agentJkt", 403);
  }
  if (root.proof.type !== "webauthn") {
    throw new PassgrantError("invalid_root_proof", "Root Mandate must carry a WebAuthn proof", 403);
  }
  const credential = await params.credentialStore.getCredential(root.proof.assertion.credentialId);
  if (!credential) {
    throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
  }
  if (credential.subject !== root.payload.subject || credential.rpId !== params.expectedRpId) {
    throw new PassgrantError("credential_subject_mismatch", "Credential does not belong to mandate subject/rpId", 403);
  }
  const expectedChallenge = await computeMandateDigest(root.payload);
  const verificationCredential = params.updateSignCount ? credential : { ...credential, signCount: 0 };
  const verifiedAssertion = await verifyWebAuthnAssertion({
    assertion: root.proof.assertion,
    credential: verificationCredential,
    expectedChallenge,
    expectedRpId: params.expectedRpId,
    expectedOrigins: params.expectedOrigins
  });
  if (params.updateSignCount) {
    await params.credentialStore.updateCredentialSignCount(
      credential.credentialId,
      verifiedAssertion.signCount,
      now
    );
  }
  let parent = root;
  for (let i = 1; i < params.chain.length; i++) {
    const child = params.chain[i];
    if (!child || child.proof.type !== "agent") {
      throw new PassgrantError("invalid_sub_mandate", `Invalid Sub-Mandate at index ${i}`, 403);
    }
    if (await params.revocationStore.isRevoked(child.payload.mandateId)) {
      throw new PassgrantError("mandate_revoked", `Sub-Mandate '${child.payload.mandateId}' has been revoked`, 401);
    }
    if (child.payload.expiresAt <= now) {
      throw new PassgrantError("mandate_expired", `Sub-Mandate '${child.payload.mandateId}' has expired`, 401);
    }
    if (child.payload.issuedAt > now + 60) {
      throw new PassgrantError("mandate_not_yet_valid", `Sub-Mandate '${child.payload.mandateId}' not yet valid`, 401);
    }
    assertMonotonicAttenuation(parent.payload, child.payload, root.payload.maxDepth);
    const childJkt = await computeJwkThumbprint(child.agentPublicKey);
    if (childJkt !== child.payload.agentJkt) {
      throw new PassgrantError("agent_jkt_mismatch", "Sub-Mandate agentPublicKey does not match agentJkt", 403);
    }
    const signingBytes = mandateSigningInput(child.payload);
    const sigBytes = base64UrlDecode(child.proof.signature);
    const ok = await verifyWithPublicJwk(parent.agentPublicKey, sigBytes, signingBytes);
    if (!ok) {
      throw new PassgrantError("invalid_sub_mandate_signature", `Sub-Mandate signature invalid at depth ${i}`, 403);
    }
    parent = child;
  }
  const leaf = parent;
  return {
    root,
    leaf,
    chain: params.chain,
    depth: leaf.payload.depth,
    subject: root.payload.subject,
    rpId: root.payload.rpId,
    rootMandateId: root.payload.rootMandateId,
    leafMandateId: leaf.payload.mandateId,
    leafAgentJkt: leaf.payload.agentJkt,
    leafAgentPublicKey: leaf.agentPublicKey,
    scopes: leaf.payload.scopes,
    stepUpScopes: leaf.payload.stepUpScopes,
    constraints: leaf.payload.constraints,
    expiresAt: leaf.payload.expiresAt
  };
}
function encodeMandateChainHeader(chain) {
  return base64UrlEncode(new TextEncoder().encode(JSON.stringify(chain)));
}
function decodeMandateChainHeader(headerValue) {
  try {
    const json = new TextDecoder("utf-8", { fatal: true }).decode(base64UrlDecode(headerValue.trim()));
    const parsed = JSON.parse(json);
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error("Chain must be a non-empty array");
    }
    return parsed;
  } catch {
    throw new PassgrantError("invalid_mandate_header", "Malformed X-Passgrant-Mandate header", 401);
  }
}
function uniqueSorted(values) {
  return Array.from(new Set(values)).sort();
}

// packages/core/src/client.ts
var PassgrantAgentClient = class {
  keyPair;
  chain;
  fetchImpl;
  constructor(params) {
    this.keyPair = params.keyPair;
    this.chain = params.chain;
    this.fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  }
  static async createKeyPair(algorithm = "Ed25519") {
    return generateAgentKeyPair(algorithm);
  }
  /**
   * Offline Sub-Mandate delegation to a child agent with narrower authority.
   */
  async delegateSubMandate(params) {
    const leaf = this.chain[this.chain.length - 1];
    const subMandate = await issueSubMandate({
      parent: leaf,
      parentKeyPair: this.keyPair,
      childAgentPublicKey: params.childPublicKey,
      mandateId: params.mandateId,
      scopes: params.scopes,
      stepUpScopes: params.stepUpScopes,
      constraints: params.constraints,
      maxDepth: params.maxDepth,
      issuedAt: params.issuedAt,
      expiresAt: params.expiresAt
    });
    const childChain = [...this.chain, subMandate];
    return { subMandate, childChain };
  }
  /**
   * Sends a Mandate + DPoP authenticated request.
   * When HTTP 428 Precondition Required is returned and `autoWaitForApproval` is true,
   * waits via polling or SSE and automatically replays the exact request with
   * `Approval-Proof` + `Idempotency-Key`.
   */
  async fetch(url, options = {}) {
    const method = (options.method ?? "GET").toUpperCase();
    const bodyBytes = options.body === void 0 ? void 0 : typeof options.body === "string" ? utf8ToBytes(options.body) : options.body;
    const idempotencyKey = options.idempotencyKey ?? randomId("idk", 16);
    const firstResponse = await this.sendSignedRequest(url, method, bodyBytes, {
      ...options.headers ?? {},
      "Idempotency-Key": idempotencyKey
    });
    if (firstResponse.status !== 428 || options.autoWaitForApproval === false) {
      return firstResponse;
    }
    const approvalInfo = await firstResponse.json();
    if (approvalInfo.error !== "approval_required") {
      throw new PassgrantError("unexpected_428", "Unexpected HTTP 428 response body", 428);
    }
    const effectiveIdempotencyKey = firstResponse.headers.get("Idempotency-Key") ?? idempotencyKey;
    if (options.onApprovalRequired) {
      await options.onApprovalRequired(approvalInfo);
    }
    const approvalProof = options.waitMode === "sse" && approvalInfo.eventsUrl ? await this.waitViaSse(approvalInfo.eventsUrl, options.approvalTimeoutMs) : await this.waitViaPolling(
      approvalInfo.pollUrl,
      approvalInfo.retryAfterMs,
      options.approvalTimeoutMs
    );
    return this.sendSignedRequest(url, method, bodyBytes, {
      ...options.headers ?? {},
      "Idempotency-Key": effectiveIdempotencyKey,
      "Approval-Proof": approvalProof
    });
  }
  async sendSignedRequest(url, method, bodyBytes, extraHeaders = {}) {
    const { proof } = await createDpopProof({
      keyPair: this.keyPair,
      method,
      url,
      body: bodyBytes
    });
    const headers = new Headers(extraHeaders);
    headers.set("X-Passgrant-Mandate", encodeMandateChainHeader(this.chain));
    headers.set("DPoP", proof);
    const init = {
      method,
      headers
    };
    if (bodyBytes && method !== "GET" && method !== "HEAD") {
      init.body = new Uint8Array(bodyBytes);
    }
    return this.fetchImpl(url, init);
  }
  async waitViaPolling(pollUrl, retryAfterMs, timeoutMs = 3e5) {
    const deadline = Date.now() + timeoutMs;
    const interval = Math.max(50, retryAfterMs);
    while (Date.now() < deadline) {
      const resp = await this.sendSignedRequest(pollUrl, "GET");
      if (!resp.ok) {
        const text = await resp.text();
        throw new PassgrantError("approval_poll_failed", `Approval poll failed (${resp.status}): ${text}`, resp.status);
      }
      const data = await resp.json();
      if (data.status === "approved" && data.approvalProof) {
        return data.approvalProof;
      }
      if (data.status === "rejected") {
        throw new PassgrantError("approval_rejected", "Human approver rejected the action", 403);
      }
      if (data.status === "expired") {
        throw new PassgrantError("approval_expired", "Approval request expired", 410);
      }
      await sleep(Math.min(interval, Math.max(10, deadline - Date.now())));
    }
    throw new PassgrantError("approval_timeout", "Timed out waiting for human approval", 408);
  }
  async waitViaSse(eventsUrl, timeoutMs = 3e5) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const { proof } = await createDpopProof({
        keyPair: this.keyPair,
        method: "GET",
        url: eventsUrl
      });
      const resp = await this.fetchImpl(eventsUrl, {
        method: "GET",
        headers: {
          "X-Passgrant-Mandate": encodeMandateChainHeader(this.chain),
          DPoP: proof,
          Accept: "text/event-stream"
        },
        signal: controller.signal
      });
      if (!resp.ok || !resp.body) {
        throw new PassgrantError("approval_sse_failed", `Approval SSE failed (${resp.status})`, resp.status);
      }
      const reader = resp.body.getReader();
      const decoder2 = new TextDecoder();
      let buffer = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder2.decode(value, { stream: true });
        const events = buffer.split("\n\n");
        buffer = events.pop() ?? "";
        for (const rawEvent of events) {
          const dataLine = rawEvent.split("\n").find((line) => line.startsWith("data:"));
          if (!dataLine) continue;
          const payload = JSON.parse(dataLine.slice(5).trim());
          if (payload.status === "approved" && payload.approvalProof) {
            return payload.approvalProof;
          }
          if (payload.status === "rejected") {
            throw new PassgrantError("approval_rejected", "Human approver rejected the action", 403);
          }
          if (payload.status === "expired") {
            throw new PassgrantError("approval_expired", "Approval request expired", 410);
          }
        }
      }
      throw new PassgrantError("approval_stream_closed", "SSE stream closed before decision", 410);
    } finally {
      clearTimeout(timer);
    }
  }
};
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// packages/core/src/stepup.ts
var DEFAULT_APPROVAL_TTL_SECONDS = 300;
var DEFAULT_APPROVAL_PROOF_TTL_SECONDS = 120;
var DEFAULT_RETRY_AFTER_MS = 2e3;
async function createStepUpApproval(params) {
  const now = params.now ?? Math.floor(Date.now() / 1e3);
  const ttl = params.ttlSeconds ?? DEFAULT_APPROVAL_TTL_SECONDS;
  const retryAfterMs = params.retryAfterMs ?? DEFAULT_RETRY_AFTER_MS;
  const actionDigest = await computeActionDigest({
    rpId: params.rpId,
    method: params.method.toUpperCase(),
    path: params.path,
    bodyHash: params.bodyHash,
    summary: params.summary,
    agentJkt: params.agentJkt,
    rootMandateId: params.rootMandateId,
    idempotencyKey: params.idempotencyKey
  });
  const verificationCode = await deriveVerificationCode(actionDigest);
  const approvalId = randomId("apr");
  const expiresAt = now + ttl;
  const record = {
    approvalId,
    rootMandateId: params.rootMandateId,
    mandateId: params.mandateId,
    subject: params.subject,
    rpId: params.rpId,
    agentJkt: params.agentJkt,
    agentName: params.agentName ?? params.summary.agentName,
    idempotencyKey: params.idempotencyKey,
    actionDigest,
    verificationCode,
    method: params.method.toUpperCase(),
    path: params.path,
    bodyHash: params.bodyHash,
    scope: params.scope,
    summary: params.summary,
    status: "pending",
    createdAt: now,
    expiresAt
  };
  await params.approvalStore.createApproval(record);
  const cleanBase = params.baseUrl.replace(/\/$/, "");
  const cleanApproverBase = (params.approverBaseUrl ?? cleanBase).replace(/\/$/, "");
  const responsePayload = {
    error: "approval_required",
    approvalId,
    approvalUrl: `${cleanApproverBase}/approve/${approvalId}`,
    verificationCode,
    actionDigest,
    summary: params.summary,
    expiresAt,
    pollUrl: `${cleanBase}/approvals/${approvalId}/status`,
    eventsUrl: `${cleanBase}/approvals/${approvalId}/events`,
    retryAfterMs
  };
  return { record, responsePayload };
}
function buildApprovalRequiredResponse(payload) {
  return new Response(JSON.stringify(payload), {
    status: 428,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Retry-After": String(Math.max(1, Math.ceil(payload.retryAfterMs / 1e3)))
    }
  });
}
async function decideStepUpApproval(params) {
  const now = params.now ?? Math.floor(Date.now() / 1e3);
  const record = await params.approvalStore.getApproval(params.approvalId);
  if (!record) {
    throw new PassgrantError("approval_not_found", "Approval request not found", 404);
  }
  if (record.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Approval rpId mismatch", 403);
  }
  if (record.status !== "pending") {
    throw new PassgrantError("approval_already_decided", `Approval is already ${record.status}`, 409);
  }
  if (record.expiresAt <= now) {
    record.status = "expired";
    await params.approvalStore.updateApproval(record);
    throw new PassgrantError("approval_expired", "Approval request has expired", 410);
  }
  const credential = await params.credentialStore.getCredential(params.assertion.credentialId);
  if (!credential) {
    throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
  }
  if (credential.subject !== record.subject || credential.rpId !== params.expectedRpId) {
    throw new PassgrantError("credential_subject_mismatch", "Credential does not belong to approval subject", 403);
  }
  const verified = await verifyWebAuthnAssertion({
    assertion: params.assertion,
    credential,
    expectedChallenge: record.actionDigest,
    expectedRpId: params.expectedRpId,
    expectedOrigins: params.expectedOrigins
  });
  await params.credentialStore.updateCredentialSignCount(
    credential.credentialId,
    verified.signCount,
    now
  );
  record.decidedAt = now;
  record.decidedCredentialId = credential.credentialId;
  if (params.decision === "reject") {
    record.status = "rejected";
    record.approvalProof = void 0;
    await params.approvalStore.updateApproval(record);
    return { record };
  }
  const approvalProof = randomId("apf", 32);
  const proofHash = await sha256Base64Url(approvalProof);
  const proofTtl = params.proofTtlSeconds ?? DEFAULT_APPROVAL_PROOF_TTL_SECONDS;
  const proofExpiresAt = now + proofTtl;
  record.status = "approved";
  record.approvalProof = approvalProof;
  await params.approvalStore.updateApproval(record);
  await params.approvalStore.saveApprovalProof({
    proofHash,
    approvalId: record.approvalId,
    actionDigest: record.actionDigest,
    agentJkt: record.agentJkt,
    idempotencyKey: record.idempotencyKey,
    expiresAt: proofExpiresAt
  });
  return { record, approvalProof };
}
async function verifyAndConsumeApprovalProof(params) {
  const now = params.now ?? Math.floor(Date.now() / 1e3);
  if (!params.approvalProof || !params.idempotencyKey) {
    throw new PassgrantError(
      "missing_approval_proof",
      "Both Approval-Proof and Idempotency-Key headers are required",
      403
    );
  }
  const actionDigest = await computeActionDigest({
    rpId: params.rpId,
    method: params.method.toUpperCase(),
    path: params.path,
    bodyHash: params.bodyHash,
    summary: params.summary,
    agentJkt: params.agentJkt,
    rootMandateId: params.rootMandateId,
    idempotencyKey: params.idempotencyKey
  });
  const proofHash = await sha256Base64Url(params.approvalProof.trim());
  const consumed = await params.approvalStore.consumeApprovalProof({
    proofHash,
    actionDigest,
    agentJkt: params.agentJkt,
    idempotencyKey: params.idempotencyKey,
    now
  });
  if (!consumed) {
    throw new PassgrantError(
      "invalid_or_consumed_approval_proof",
      "Approval-Proof is invalid, expired, mismatched, or already consumed",
      403
    );
  }
  return { approvalId: consumed.approvalId, actionDigest };
}

// packages/core/src/server.ts
var DOMAIN_REVOKE_V1 = "passgrant:revoke:v1:";
async function computeRevokeChallenge(mandateId) {
  return sha256Base64Url(`${DOMAIN_REVOKE_V1}${mandateId}`);
}
var PassgrantServer = class {
  opts;
  sseListeners = /* @__PURE__ */ new Map();
  constructor(options) {
    this.opts = options;
  }
  get store() {
    return this.opts.store;
  }
  now() {
    return this.opts.now ? this.opts.now() : Math.floor(Date.now() / 1e3);
  }
  async authenticateRequest(request, preReadBody, enforceResourceConstraints = true) {
    const mandateHeader = request.headers.get("X-Passgrant-Mandate");
    if (!mandateHeader) {
      throw new PassgrantError("missing_mandate", "Missing X-Passgrant-Mandate header", 401);
    }
    const dpopHeader = request.headers.get("DPoP");
    if (!dpopHeader) {
      throw new PassgrantError("missing_dpop", "Missing DPoP header", 401);
    }
    const chain = decodeMandateChainHeader(mandateHeader);
    const now = this.now();
    const verifiedMandate = await verifyMandateChain({
      chain,
      expectedRpId: this.opts.rpId,
      expectedOrigins: this.opts.expectedOrigins,
      credentialStore: this.opts.store,
      revocationStore: this.opts.store,
      now
    });
    const bodyBytes = preReadBody ?? new Uint8Array(await request.clone().arrayBuffer());
    const bodyHash = await computeBodyHash(bodyBytes);
    const dpop = await verifyDpopProof({
      proof: dpopHeader,
      expectedMethod: request.method,
      expectedUrl: request.url,
      expectedBodyHash: bodyHash,
      publicJwk: verifiedMandate.leafAgentPublicKey,
      agentJkt: verifiedMandate.leafAgentJkt,
      jtiStore: this.opts.store,
      now
    });
    const parsedUrl = new URL(request.url);
    const path = `${parsedUrl.pathname}${parsedUrl.search}`;
    if (enforceResourceConstraints) {
      this.enforceTransportConstraints(verifiedMandate, request.method, parsedUrl.host, parsedUrl.pathname);
    }
    return {
      mandate: verifiedMandate,
      method: request.method.toUpperCase(),
      url: request.url,
      path,
      bodyBytes,
      bodyHash,
      dpopJti: dpop.jti
    };
  }
  enforceTransportConstraints(mandate, method, host, pathname) {
    const c = mandate.constraints;
    if (c.allowedMethods && !c.allowedMethods.map((m) => m.toUpperCase()).includes(method.toUpperCase())) {
      throw new PassgrantError("method_not_allowed_by_mandate", `Method ${method} not permitted`, 403);
    }
    if (c.allowedHosts && !c.allowedHosts.includes(host)) {
      throw new PassgrantError("host_not_allowed_by_mandate", `Host ${host} not permitted`, 403);
    }
    if (c.allowedPaths) {
      const ok = c.allowedPaths.some(
        (p) => pathname === p || p.endsWith("/") && pathname.startsWith(p) || pathname.startsWith(`${p}/`)
      );
      if (!ok) {
        throw new PassgrantError("path_not_allowed_by_mandate", `Path ${pathname} not permitted`, 403);
      }
    }
  }
  /**
   * Wraps an existing Web Standard handler with Passgrant Mandate + DPoP + Scope + Step-Up verification.
   */
  protect(options, handler) {
    return async (request) => {
      try {
        const ctx = await this.authenticateRequest(request);
        if (options.extractAmount) {
          const extracted = options.extractAmount(ctx);
          if (extracted) {
            if (ctx.mandate.constraints.maxAmount !== void 0 && extracted.amount > ctx.mandate.constraints.maxAmount) {
              throw new PassgrantError(
                "amount_exceeds_mandate",
                `Amount ${extracted.amount} exceeds mandate maxAmount ${ctx.mandate.constraints.maxAmount}`,
                403
              );
            }
            if (ctx.mandate.constraints.currency !== void 0 && extracted.currency !== void 0 && extracted.currency !== ctx.mandate.constraints.currency) {
              throw new PassgrantError(
                "currency_mismatch",
                `Currency ${extracted.currency} does not match mandate currency ${ctx.mandate.constraints.currency}`,
                403
              );
            }
          }
        }
        const hasDirectScope = ctx.mandate.scopes.includes(options.scope);
        const hasStepUpScope = ctx.mandate.stepUpScopes.includes(options.scope);
        if (!hasDirectScope && !hasStepUpScope) {
          throw new PassgrantError(
            "insufficient_scope",
            `Mandate does not grant scope '${options.scope}'`,
            403
          );
        }
        const needsStepUp = options.alwaysStepUp || !hasDirectScope && hasStepUpScope;
        if (!needsStepUp) {
          return await handler(request, ctx);
        }
        const summary = options.buildSummary ? await options.buildSummary(ctx) : {
          title: `${ctx.method} ${ctx.path}`,
          resource: ctx.path
        };
        const approvalProofHeader = request.headers.get("Approval-Proof");
        const idempotencyKey = request.headers.get("Idempotency-Key");
        if (approvalProofHeader) {
          if (!idempotencyKey) {
            throw new PassgrantError(
              "missing_idempotency_key",
              "Idempotency-Key header is required when sending Approval-Proof",
              400
            );
          }
          const consumed = await verifyAndConsumeApprovalProof({
            approvalStore: this.opts.store,
            approvalProof: approvalProofHeader,
            rpId: this.opts.rpId,
            method: ctx.method,
            path: ctx.path,
            bodyHash: ctx.bodyHash,
            summary,
            agentJkt: ctx.mandate.leafAgentJkt,
            rootMandateId: ctx.mandate.rootMandateId,
            idempotencyKey,
            now: this.now()
          });
          return await handler(request, { ...ctx, approvalId: consumed.approvalId });
        }
        const effectiveIdempotencyKey = idempotencyKey || `idk_${ctx.dpopJti}`;
        const { record, responsePayload } = await createStepUpApproval({
          approvalStore: this.opts.store,
          rpId: this.opts.rpId,
          baseUrl: this.opts.baseUrl,
          approverBaseUrl: this.opts.approverBaseUrl,
          rootMandateId: ctx.mandate.rootMandateId,
          mandateId: ctx.mandate.leafMandateId,
          subject: ctx.mandate.subject,
          agentJkt: ctx.mandate.leafAgentJkt,
          agentName: summary.agentName,
          idempotencyKey: effectiveIdempotencyKey,
          method: ctx.method,
          path: ctx.path,
          bodyHash: ctx.bodyHash,
          scope: options.scope,
          summary,
          ttlSeconds: this.opts.approvalTtlSeconds,
          retryAfterMs: this.opts.retryAfterMs,
          now: this.now()
        });
        if (this.opts.onApprovalRequested) {
          await this.opts.onApprovalRequested(record);
        }
        const resp = buildApprovalRequiredResponse(responsePayload);
        resp.headers.set("Idempotency-Key", effectiveIdempotencyKey);
        return resp;
      } catch (err) {
        return errorToResponse(err);
      }
    };
  }
  /**
   * Handles the standard Passgrant protocol endpoints:
   * - GET  /approvals/:id
   * - POST /approvals/:id/decide
   * - GET  /approvals/:id/status  (DPoP + Mandate authenticated)
   * - GET  /approvals/:id/events  (DPoP + Mandate authenticated SSE)
   * - POST /mandates/:id/revoke   (O(1) Kill Switch)
   * - GET  /mandates/:id          (Mandate status)
   *
   * Returns `null` if the request path does not match a protocol endpoint.
   */
  async handleProtocolRequest(request) {
    const url = new URL(request.url);
    const pathname = url.pathname;
    try {
      const statusMatch = /^\/approvals\/([^/]+)\/status$/.exec(pathname);
      if (statusMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(statusMatch[1]);
        return await this.handleApprovalStatus(request, approvalId);
      }
      const eventsMatch = /^\/approvals\/([^/]+)\/events$/.exec(pathname);
      if (eventsMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(eventsMatch[1]);
        return await this.handleApprovalEvents(request, approvalId);
      }
      const decideMatch = /^\/approvals\/([^/]+)\/decide$/.exec(pathname);
      if (decideMatch && request.method === "POST") {
        const approvalId = decodeURIComponent(decideMatch[1]);
        return await this.handleApprovalDecide(request, approvalId);
      }
      const getMatch = /^\/approvals\/([^/]+)$/.exec(pathname);
      if (getMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(getMatch[1]);
        return await this.handleGetApproval(approvalId);
      }
      const revokeMatch = /^\/mandates\/([^/]+)\/revoke$/.exec(pathname);
      if (revokeMatch && request.method === "POST") {
        const mandateId = decodeURIComponent(revokeMatch[1]);
        return await this.handleRevokeMandate(request, mandateId);
      }
      const mandateGetMatch = /^\/mandates\/([^/]+)$/.exec(pathname);
      if (mandateGetMatch && request.method === "GET") {
        const mandateId = decodeURIComponent(mandateGetMatch[1]);
        return await this.handleGetMandate(mandateId);
      }
      return null;
    } catch (err) {
      return errorToResponse(err);
    }
  }
  async handleGetApproval(approvalId) {
    const record = await this.opts.store.getApproval(approvalId);
    if (!record) {
      throw new PassgrantError("approval_not_found", "Approval request not found", 404);
    }
    const now = this.now();
    if (record.status === "pending" && record.expiresAt <= now) {
      record.status = "expired";
      await this.opts.store.updateApproval(record);
    }
    const creds = await this.opts.store.listCredentialsBySubject(record.subject, record.rpId);
    const revoked = await this.opts.store.isRevoked(record.rootMandateId);
    const revokeChallenge = await computeRevokeChallenge(record.rootMandateId);
    return jsonResponse({
      approvalId: record.approvalId,
      rootMandateId: record.rootMandateId,
      mandateId: record.mandateId,
      rootMandateRevoked: revoked,
      revokeChallenge,
      agentName: record.agentName ?? record.summary.agentName ?? "AI Agent",
      agentJkt: record.agentJkt,
      verificationCode: record.verificationCode,
      actionDigest: record.actionDigest,
      method: record.method,
      path: record.path,
      scope: record.scope,
      summary: record.summary,
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      decidedAt: record.decidedAt,
      webauthn: {
        rpId: record.rpId,
        challenge: record.actionDigest,
        userVerification: "required",
        timeout: Math.max(1e4, (record.expiresAt - now) * 1e3),
        allowCredentials: creds.map((c) => ({
          type: "public-key",
          id: c.credentialId
        }))
      }
    });
  }
  async handleApprovalDecide(request, approvalId) {
    let body;
    try {
      body = await request.json();
    } catch {
      throw new PassgrantError("invalid_json", "Invalid JSON body", 400);
    }
    const obj = body;
    const decision = obj?.decision;
    const assertion = obj?.assertion;
    if (decision !== "approve" && decision !== "reject") {
      throw new PassgrantError("invalid_decision", "decision must be 'approve' or 'reject'", 400);
    }
    if (!assertion || typeof assertion.credentialId !== "string") {
      throw new PassgrantError("missing_assertion", "WebAuthn assertion is required", 400);
    }
    const { record } = await decideStepUpApproval({
      approvalStore: this.opts.store,
      credentialStore: this.opts.store,
      approvalId,
      decision,
      assertion,
      expectedRpId: this.opts.rpId,
      expectedOrigins: this.opts.expectedOrigins,
      proofTtlSeconds: this.opts.approvalProofTtlSeconds,
      now: this.now()
    });
    this.notifySse(record);
    if (this.opts.onApprovalDecided) {
      await this.opts.onApprovalDecided(record);
    }
    return jsonResponse({
      approvalId: record.approvalId,
      status: record.status,
      decidedAt: record.decidedAt
    });
  }
  async handleApprovalStatus(request, approvalId) {
    const ctx = await this.authenticateRequest(request, void 0, false);
    const record = await this.opts.store.getApproval(approvalId);
    if (!record) {
      throw new PassgrantError("approval_not_found", "Approval request not found", 404);
    }
    if (record.agentJkt !== ctx.mandate.leafAgentJkt || record.rootMandateId !== ctx.mandate.rootMandateId) {
      throw new PassgrantError("forbidden_approval_poll", "Agent is not the requester of this approval", 403);
    }
    const now = this.now();
    if (record.status === "pending" && record.expiresAt <= now) {
      record.status = "expired";
      await this.opts.store.updateApproval(record);
    }
    return jsonResponse({
      approvalId: record.approvalId,
      status: record.status,
      expiresAt: record.expiresAt,
      decidedAt: record.decidedAt,
      approvalProof: record.status === "approved" ? record.approvalProof : void 0,
      idempotencyKey: record.idempotencyKey
    });
  }
  async handleApprovalEvents(request, approvalId) {
    const ctx = await this.authenticateRequest(request, void 0, false);
    const record = await this.opts.store.getApproval(approvalId);
    if (!record) {
      throw new PassgrantError("approval_not_found", "Approval request not found", 404);
    }
    if (record.agentJkt !== ctx.mandate.leafAgentJkt || record.rootMandateId !== ctx.mandate.rootMandateId) {
      throw new PassgrantError("forbidden_approval_poll", "Agent is not the requester of this approval", 403);
    }
    const encoder2 = new TextEncoder();
    const formatEvent = (rec) => encoder2.encode(
      `event: status
data: ${JSON.stringify({
        approvalId: rec.approvalId,
        status: rec.status,
        expiresAt: rec.expiresAt,
        decidedAt: rec.decidedAt,
        approvalProof: rec.status === "approved" ? rec.approvalProof : void 0,
        idempotencyKey: rec.idempotencyKey
      })}

`
    );
    const stream = new ReadableStream({
      start: (controller) => {
        if (record.status !== "pending") {
          controller.enqueue(formatEvent(record));
          controller.close();
          return;
        }
        controller.enqueue(formatEvent(record));
        let listener = null;
        const cleanup = () => {
          if (listener) {
            const set2 = this.sseListeners.get(approvalId);
            set2?.delete(listener);
            if (set2 && set2.size === 0) this.sseListeners.delete(approvalId);
            listener = null;
          }
        };
        listener = (updated) => {
          try {
            controller.enqueue(formatEvent(updated));
            if (updated.status !== "pending") {
              cleanup();
              controller.close();
            }
          } catch {
            cleanup();
          }
        };
        let set = this.sseListeners.get(approvalId);
        if (!set) {
          set = /* @__PURE__ */ new Set();
          this.sseListeners.set(approvalId, set);
        }
        set.add(listener);
        request.signal.addEventListener("abort", () => {
          cleanup();
          try {
            controller.close();
          } catch {
          }
        });
      }
    });
    return new Response(stream, {
      status: 200,
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        Connection: "keep-alive"
      }
    });
  }
  async handleRevokeMandate(request, mandateId) {
    let body = {};
    const contentType = request.headers.get("content-type") ?? "";
    if (contentType.includes("application/json")) {
      try {
        body = await request.json();
      } catch {
        throw new PassgrantError("invalid_json", "Invalid JSON body", 400);
      }
    }
    const assertion = body.assertion;
    const reason = typeof body.reason === "string" ? body.reason : "revoked_by_user";
    let authorized = false;
    if (assertion && typeof assertion.credentialId === "string") {
      const credential = await this.opts.store.getCredential(assertion.credentialId);
      if (!credential) {
        throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
      }
      const mandate = await this.opts.store.getMandate(mandateId);
      if (mandate && mandate.payload.subject !== credential.subject) {
        throw new PassgrantError("credential_subject_mismatch", "Credential does not own this mandate", 403);
      }
      const expectedChallenge = await computeRevokeChallenge(mandateId);
      const verified = await verifyWebAuthnAssertion({
        assertion,
        credential,
        expectedChallenge,
        expectedRpId: this.opts.rpId,
        expectedOrigins: this.opts.expectedOrigins
      });
      await this.opts.store.updateCredentialSignCount(credential.credentialId, verified.signCount, this.now());
      authorized = true;
    } else if (this.opts.authorizeRevoke) {
      authorized = await this.opts.authorizeRevoke(request, mandateId);
    }
    if (!authorized) {
      throw new PassgrantError(
        "revoke_unauthorized",
        "Passkey assertion or authorized session is required to revoke a mandate",
        401
      );
    }
    const revokedAt = this.now();
    await this.opts.store.revoke(mandateId, revokedAt, reason);
    if (this.opts.onMandateRevoked) {
      await this.opts.onMandateRevoked({ mandateId, revokedAt, reason });
    }
    return jsonResponse({
      mandateId,
      revoked: true,
      revokedAt,
      reason
    });
  }
  async handleGetMandate(mandateId) {
    const mandate = await this.opts.store.getMandate(mandateId);
    const revocation = await this.opts.store.getRevocation(mandateId);
    if (!mandate && !revocation) {
      throw new PassgrantError("mandate_not_found", "Mandate not found", 404);
    }
    return jsonResponse({
      mandateId,
      revoked: Boolean(revocation),
      revocation,
      payload: mandate?.payload
    });
  }
  notifySse(record) {
    const set = this.sseListeners.get(record.approvalId);
    if (!set) return;
    for (const fn of set) fn(record);
  }
};
function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}
function errorToResponse(err) {
  if (err instanceof PassgrantError) {
    return jsonResponse({ error: err.code, message: err.message }, err.status);
  }
  const message = err instanceof Error ? err.message : "Internal server error";
  return jsonResponse({ error: "internal_error", message }, 500);
}

// packages/core/src/store.ts
var MemoryStore = class {
  credentials = /* @__PURE__ */ new Map();
  mandates = /* @__PURE__ */ new Map();
  revocations = /* @__PURE__ */ new Map();
  approvals = /* @__PURE__ */ new Map();
  proofs = /* @__PURE__ */ new Map();
  jtis = /* @__PURE__ */ new Map();
  pushSubs = /* @__PURE__ */ new Map();
  async getCredential(credentialId) {
    const c = this.credentials.get(credentialId);
    return c ? { ...c, publicKeyJwk: { ...c.publicKeyJwk } } : null;
  }
  async listCredentialsBySubject(subject, rpId) {
    const out = [];
    for (const c of this.credentials.values()) {
      if (c.subject === subject && c.rpId === rpId) {
        out.push({ ...c, publicKeyJwk: { ...c.publicKeyJwk } });
      }
    }
    return out;
  }
  async saveCredential(credential) {
    this.credentials.set(credential.credentialId, {
      ...credential,
      publicKeyJwk: { ...credential.publicKeyJwk }
    });
  }
  async updateCredentialSignCount(credentialId, signCount, lastUsedAt) {
    const existing = this.credentials.get(credentialId);
    if (existing) {
      existing.signCount = signCount;
      existing.lastUsedAt = lastUsedAt;
    }
  }
  async saveMandate(envelope) {
    this.mandates.set(envelope.payload.mandateId, structuredClone(envelope));
  }
  async getMandate(mandateId) {
    const found = this.mandates.get(mandateId);
    return found ? structuredClone(found) : null;
  }
  async listRootMandatesBySubject(subject, rpId) {
    const out = [];
    for (const m of this.mandates.values()) {
      if (m.payload.depth === 0 && m.payload.subject === subject && m.payload.rpId === rpId) {
        out.push(structuredClone(m));
      }
    }
    return out;
  }
  async revoke(mandateId, revokedAt, reason) {
    this.revocations.set(mandateId, { mandateId, revokedAt, reason });
  }
  async isRevoked(mandateId) {
    return this.revocations.has(mandateId);
  }
  async getRevocation(mandateId) {
    const r = this.revocations.get(mandateId);
    return r ? { ...r } : null;
  }
  async createApproval(record) {
    this.approvals.set(record.approvalId, structuredClone(record));
  }
  async getApproval(approvalId) {
    const found = this.approvals.get(approvalId);
    return found ? structuredClone(found) : null;
  }
  async listApprovalsBySubject(subject, rpId) {
    const out = [];
    for (const a of this.approvals.values()) {
      if (a.subject === subject && a.rpId === rpId) {
        out.push(structuredClone(a));
      }
    }
    return out.sort((a, b) => b.createdAt - a.createdAt);
  }
  async updateApproval(record) {
    this.approvals.set(record.approvalId, structuredClone(record));
  }
  async saveApprovalProof(record) {
    this.proofs.set(record.proofHash, { ...record });
  }
  async consumeApprovalProof(params) {
    const record = this.proofs.get(params.proofHash);
    if (!record) return null;
    if (record.consumedAt !== void 0) return null;
    if (record.expiresAt <= params.now) return null;
    if (record.actionDigest !== params.actionDigest) return null;
    if (record.agentJkt !== params.agentJkt) return null;
    if (record.idempotencyKey !== params.idempotencyKey) return null;
    record.consumedAt = params.now;
    return { ...record };
  }
  async consumeJti(jtiKey, expiresAt, now) {
    if (this.jtis.size > 1e3) {
      for (const [k, exp] of this.jtis.entries()) {
        if (exp <= now) this.jtis.delete(k);
      }
    }
    const existingExp = this.jtis.get(jtiKey);
    if (existingExp !== void 0 && existingExp > now) {
      return false;
    }
    this.jtis.set(jtiKey, expiresAt);
    return true;
  }
  async savePushSubscription(sub) {
    this.pushSubs.set(sub.endpoint, structuredClone(sub));
  }
  async listPushSubscriptions(subject, rpId) {
    const out = [];
    for (const s of this.pushSubs.values()) {
      if (s.subject === subject && s.rpId === rpId) {
        out.push(structuredClone(s));
      }
    }
    return out;
  }
  async deletePushSubscription(endpoint) {
    this.pushSubs.delete(endpoint);
  }
};

// packages/core/src/web-push/index.ts
async function generateVapidKeyPair() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateKeyJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    publicKey: base64UrlEncode(rawPub),
    privateKeyJwk,
    publicKeyJwk
  };
}
async function createVapidAuthorizationHeader(params) {
  const now = params.now ?? Math.floor(Date.now() / 1e3);
  const ttl = Math.min(params.ttlSeconds ?? 12 * 3600, 24 * 3600);
  const aud = new URL(params.endpoint).origin;
  const headerB64 = base64UrlEncode(utf8ToBytes(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payloadB64 = base64UrlEncode(
    utf8ToBytes(
      JSON.stringify({
        aud,
        exp: now + ttl,
        sub: params.subject
      })
    )
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    params.vapidPrivateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      toArrayBuffer(utf8ToBytes(signingInput))
    )
  );
  const jwt = `${signingInput}.${base64UrlEncode(sig)}`;
  return {
    jwt,
    authorization: `vapid t=${jwt}, k=${params.vapidPublicKey}`
  };
}
async function verifyVapidJwt(params) {
  const parts = params.jwt.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return { valid: false };
  const pubBytes = base64UrlDecode(params.vapidPublicKey);
  const pubKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(pubBytes),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const signingInput = utf8ToBytes(`${parts[0]}.${parts[1]}`);
  const sig = base64UrlDecode(parts[2]);
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    pubKey,
    toArrayBuffer(sig),
    toArrayBuffer(signingInput)
  );
  if (!ok) return { valid: false };
  const payload = JSON.parse(bytesToUtf8(base64UrlDecode(parts[1])));
  const now = params.now ?? Math.floor(Date.now() / 1e3);
  if (typeof payload.exp !== "number" || payload.exp <= now) return { valid: false };
  if (params.expectedAudience && payload.aud !== params.expectedAudience) return { valid: false };
  return { valid: true, payload };
}
async function hmacSha256(key, data) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const out = await crypto.subtle.sign("HMAC", cryptoKey, toArrayBuffer(data));
  return new Uint8Array(out);
}
async function hkdfExtract(salt, ikm) {
  return hmacSha256(salt, ikm);
}
async function hkdfExpandSingle(prk, info, length) {
  if (length > 32) throw new Error("hkdfExpandSingle supports up to 32 bytes");
  const t1 = await hmacSha256(prk, concatBytes(info, new Uint8Array([1])));
  return t1.subarray(0, length);
}
async function deriveAes128GcmKeyAndNonce(params) {
  const prkKey = await hkdfExtract(params.authSecret, params.ecdhSecret);
  const keyInfo = concatBytes(utf8ToBytes("WebPush: info\0"), params.uaPublic, params.asPublic);
  const ikm = await hkdfExpandSingle(prkKey, keyInfo, 32);
  const prk = await hkdfExtract(params.salt, ikm);
  const cek = await hkdfExpandSingle(prk, utf8ToBytes("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdfExpandSingle(prk, utf8ToBytes("Content-Encoding: nonce\0"), 12);
  return { cek, nonce };
}
async function encryptWebPushPayload(params) {
  const plaintext = typeof params.payload === "string" ? utf8ToBytes(params.payload) : params.payload;
  const uaPublic = base64UrlDecode(params.subscription.keys.p256dh);
  const authSecret = base64UrlDecode(params.subscription.keys.auth);
  if (uaPublic.length !== 65 || uaPublic[0] !== 4) {
    throw new Error("Invalid p256dh public key (expected 65-byte uncompressed P-256 point)");
  }
  if (authSecret.length !== 16) {
    throw new Error("Invalid auth secret (expected 16 bytes)");
  }
  const uaCryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(uaPublic),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const asKeyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", asKeyPair.publicKey));
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: uaCryptoKey }, asKeyPair.privateKey, 256)
  );
  const salt = params.salt ?? randomBytes(16);
  if (salt.length !== 16) throw new Error("Salt must be 16 bytes");
  const { cek, nonce } = await deriveAes128GcmKeyAndNonce({
    ecdhSecret,
    authSecret,
    uaPublic,
    asPublic,
    salt
  });
  const padded = concatBytes(plaintext, new Uint8Array([2]));
  const aesKey = await crypto.subtle.importKey("raw", toArrayBuffer(cek), "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: toArrayBuffer(nonce) }, aesKey, toArrayBuffer(padded))
  );
  const rs = params.recordSize ?? 4096;
  const header = new Uint8Array(16 + 4 + 1 + asPublic.length);
  header.set(salt, 0);
  header[16] = rs >>> 24 & 255;
  header[17] = rs >>> 16 & 255;
  header[18] = rs >>> 8 & 255;
  header[19] = rs & 255;
  header[20] = asPublic.length;
  header.set(asPublic, 21);
  const body = concatBytes(header, ciphertext);
  return {
    body,
    salt,
    asPublicKey: asPublic,
    headers: {
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      "Content-Length": String(body.length)
    }
  };
}
async function decryptWebPushPayload(params) {
  if (params.body.length < 21) {
    throw new Error("Encrypted Web Push body too short");
  }
  const salt = params.body.subarray(0, 16);
  const idlen = params.body[20];
  const headerEnd = 21 + idlen;
  if (idlen !== 65 || headerEnd >= params.body.length) {
    throw new Error("Invalid RFC 8188 keyid length in aes128gcm header");
  }
  const asPublic = params.body.subarray(21, headerEnd);
  const ciphertext = params.body.subarray(headerEnd);
  const asCryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(asPublic),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: asCryptoKey }, params.uaPrivateKey, 256)
  );
  const { cek, nonce } = await deriveAes128GcmKeyAndNonce({
    ecdhSecret,
    authSecret: params.authSecret,
    uaPublic: params.uaPublicKey,
    asPublic,
    salt
  });
  const aesKey = await crypto.subtle.importKey("raw", toArrayBuffer(cek), "AES-GCM", false, ["decrypt"]);
  const decrypted = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(nonce) },
      aesKey,
      toArrayBuffer(ciphertext)
    )
  );
  let end = decrypted.length;
  while (end > 0 && decrypted[end - 1] === 0) end--;
  if (end === 0 || decrypted[end - 1] !== 2) {
    throw new Error("Invalid RFC 8188 record delimiter");
  }
  return decrypted.subarray(0, end - 1);
}
async function sendWebPushNotification(params) {
  const payloadStr = typeof params.payload === "string" ? params.payload : JSON.stringify(params.payload);
  const encrypted = await encryptWebPushPayload({
    payload: payloadStr,
    subscription: params.subscription
  });
  const { authorization } = await createVapidAuthorizationHeader({
    endpoint: params.subscription.endpoint,
    subject: params.vapidSubject,
    vapidPrivateKeyJwk: params.vapidPrivateKeyJwk,
    vapidPublicKey: params.vapidPublicKey
  });
  const fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  return fetchImpl(params.subscription.endpoint, {
    method: "POST",
    headers: {
      ...encrypted.headers,
      Authorization: authorization,
      TTL: String(params.ttlSeconds ?? 300),
      Urgency: params.urgency ?? "high"
    },
    body: new Uint8Array(encrypted.body)
  });
}

// packages/prf-vault/src/index.ts
var textEncoder2 = new TextEncoder();
var textDecoder2 = new TextDecoder("utf-8", { fatal: true });
var PRF_VAULT_INFO_PREFIX = "passgrant:prf-vault:v1:";
var ECDH_PAIRING_INFO_PREFIX = "passgrant:ecdh-pair:v1:";
function b64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64UrlDecode(str) {
  const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}
function toArrayBuffer2(bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
function randomBytes2(len) {
  const out = new Uint8Array(len);
  crypto.getRandomValues(out);
  return out;
}
async function deriveVaultKeyFromPrf(params) {
  if (params.prfOutput.length < 32) {
    throw new Error("WebAuthn PRF output must be at least 32 bytes");
  }
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer2(params.prfOutput),
    "HKDF",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer2(params.salt),
      info: toArrayBuffer2(textEncoder2.encode(`${PRF_VAULT_INFO_PREFIX}${params.context}`))
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
async function wrapSecretWithPrf(params) {
  const salt = params.salt ?? randomBytes2(32);
  const iv = params.iv ?? randomBytes2(12);
  const ptBytes = typeof params.plaintext === "string" ? textEncoder2.encode(params.plaintext) : params.plaintext;
  const aesKey = await deriveVaultKeyFromPrf({
    prfOutput: params.prfOutput,
    salt,
    context: params.context
  });
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer2(iv),
        additionalData: toArrayBuffer2(textEncoder2.encode(params.context))
      },
      aesKey,
      toArrayBuffer2(ptBytes)
    )
  );
  return {
    v: 1,
    alg: "HKDF-SHA256+AES-256-GCM",
    salt: b64UrlEncode(salt),
    iv: b64UrlEncode(iv),
    aad: params.context,
    ciphertext: b64UrlEncode(ct)
  };
}
async function unwrapSecretWithPrf(params) {
  if (params.blob.v !== 1 || params.blob.alg !== "HKDF-SHA256+AES-256-GCM") {
    throw new Error("Unsupported PRF vault blob version/algorithm");
  }
  if (params.expectedContext !== void 0 && params.blob.aad !== params.expectedContext) {
    throw new Error("PRF vault context (AAD) mismatch");
  }
  const salt = b64UrlDecode(params.blob.salt);
  const iv = b64UrlDecode(params.blob.iv);
  const ct = b64UrlDecode(params.blob.ciphertext);
  const aesKey = await deriveVaultKeyFromPrf({
    prfOutput: params.prfOutput,
    salt,
    context: params.blob.aad
  });
  const pt = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer2(iv),
      additionalData: toArrayBuffer2(textEncoder2.encode(params.blob.aad))
    },
    aesKey,
    toArrayBuffer2(ct)
  );
  return new Uint8Array(pt);
}
async function generateEcdhPairingKeyPair() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    publicKeyRaw: b64UrlEncode(rawPub),
    privateKey: pair.privateKey,
    publicKey: pair.publicKey
  };
}
async function wrapSecretForEcdhRecipient(params) {
  const recipientPubBytes = b64UrlDecode(params.recipientPublicKeyRaw);
  const recipientPub = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer2(recipientPubBytes),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const eph = await generateEcdhPairingKeyPair();
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: recipientPub }, eph.privateKey, 256)
  );
  const salt = randomBytes2(32);
  const iv = randomBytes2(12);
  const hkdfBase = await crypto.subtle.importKey("raw", toArrayBuffer2(sharedBits), "HKDF", false, [
    "deriveKey"
  ]);
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer2(salt),
      info: toArrayBuffer2(textEncoder2.encode(`${ECDH_PAIRING_INFO_PREFIX}${params.context}`))
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const ptBytes = typeof params.plaintext === "string" ? textEncoder2.encode(params.plaintext) : params.plaintext;
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer2(iv),
        additionalData: toArrayBuffer2(textEncoder2.encode(params.context))
      },
      aesKey,
      toArrayBuffer2(ptBytes)
    )
  );
  return {
    v: 1,
    alg: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
    ephemeralPublicKey: eph.publicKeyRaw,
    salt: b64UrlEncode(salt),
    iv: b64UrlEncode(iv),
    aad: params.context,
    ciphertext: b64UrlEncode(ct)
  };
}
async function unwrapSecretFromEcdhEnvelope(params) {
  if (params.envelope.v !== 1 || params.envelope.alg !== "ECDH-P256+HKDF-SHA256+AES-256-GCM") {
    throw new Error("Unsupported ECDH envelope version/algorithm");
  }
  if (params.expectedContext !== void 0 && params.envelope.aad !== params.expectedContext) {
    throw new Error("ECDH envelope context (AAD) mismatch");
  }
  const ephPubBytes = b64UrlDecode(params.envelope.ephemeralPublicKey);
  const ephPub = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer2(ephPubBytes),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: ephPub }, params.recipientPrivateKey, 256)
  );
  const salt = b64UrlDecode(params.envelope.salt);
  const iv = b64UrlDecode(params.envelope.iv);
  const ct = b64UrlDecode(params.envelope.ciphertext);
  const hkdfBase = await crypto.subtle.importKey("raw", toArrayBuffer2(sharedBits), "HKDF", false, [
    "deriveKey"
  ]);
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer2(salt),
      info: toArrayBuffer2(textEncoder2.encode(`${ECDH_PAIRING_INFO_PREFIX}${params.envelope.aad}`))
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const pt = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer2(iv),
      additionalData: toArrayBuffer2(textEncoder2.encode(params.envelope.aad))
    },
    aesKey,
    toArrayBuffer2(ct)
  );
  return new Uint8Array(pt);
}
function decodeUtf8Secret(bytes) {
  return textDecoder2.decode(bytes);
}

// packages/provenance/src/index.ts
var ProvenanceMismatchError = class extends Error {
  code;
  assetPath;
  constructor(code, message, assetPath) {
    super(message);
    this.name = "ProvenanceMismatchError";
    this.code = code;
    this.assetPath = assetPath;
  }
};
var encoder = new TextEncoder();
function toArrayBuffer3(bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
async function sha256Hex(data) {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer3(bytes)));
  let hex = "";
  for (let i = 0; i < digest.length; i++) {
    hex += digest[i].toString(16).padStart(2, "0");
  }
  return hex;
}
async function generateReleaseManifest(params) {
  if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(params.repository)) {
    throw new ProvenanceMismatchError("invalid_repository", "Repository must be in 'owner/repo' format");
  }
  if (!/^[0-9a-f]{40}$/i.test(params.commitSha)) {
    throw new ProvenanceMismatchError("invalid_commit_sha", "commitSha must be a 40-char hex SHA-1");
  }
  if (params.files.length === 0) {
    throw new ProvenanceMismatchError("empty_manifest", "Manifest must contain at least one asset");
  }
  const sorted = [...params.files].sort((a, b) => a.path.localeCompare(b.path));
  const seen = /* @__PURE__ */ new Set();
  const assets = [];
  for (const file of sorted) {
    if (!file.path.startsWith("/")) {
      throw new ProvenanceMismatchError("invalid_asset_path", `Asset path must start with '/': ${file.path}`, file.path);
    }
    if (seen.has(file.path)) {
      throw new ProvenanceMismatchError("duplicate_asset_path", `Duplicate asset path: ${file.path}`, file.path);
    }
    seen.add(file.path);
    const bytes = typeof file.content === "string" ? encoder.encode(file.content) : file.content;
    assets.push({
      path: file.path,
      sha256: await sha256Hex(bytes),
      bytes: bytes.byteLength,
      contentType: file.contentType
    });
  }
  return {
    v: 1,
    repository: params.repository,
    commitSha: params.commitSha.toLowerCase(),
    tag: params.tag,
    builtAt: params.builtAt ?? (/* @__PURE__ */ new Date()).toISOString(),
    assets
  };
}
async function fetchGitHubReleaseManifest(params) {
  const filename = params.assetFilename ?? "passgrant-manifest.json";
  const url = `https://github.com/${params.repository}/releases/download/${encodeURIComponent(params.tag)}/${encodeURIComponent(filename)}`;
  const fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  const resp = await fetchImpl(url, { redirect: "follow" });
  if (!resp.ok) {
    throw new ProvenanceMismatchError(
      "manifest_fetch_failed",
      `Failed to fetch release manifest (${resp.status}) from ${url}`
    );
  }
  const manifest = await resp.json();
  validateManifestStructure(manifest);
  return manifest;
}
function validateManifestStructure(manifest) {
  if (!manifest || manifest.v !== 1 || !Array.isArray(manifest.assets) || manifest.assets.length === 0) {
    throw new ProvenanceMismatchError("invalid_manifest", "Malformed or empty ReleaseBuildManifest");
  }
  for (const entry of manifest.assets) {
    if (typeof entry.path !== "string" || !entry.path.startsWith("/") || typeof entry.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(entry.sha256) || typeof entry.bytes !== "number" || entry.bytes < 0) {
      throw new ProvenanceMismatchError("invalid_manifest_entry", `Invalid manifest entry for ${String(entry?.path)}`);
    }
  }
}
async function verifyLiveDeploymentProvenance(params) {
  validateManifestStructure(params.manifest);
  const originUrl = new URL(params.liveOrigin);
  const isLocalhost = originUrl.hostname === "localhost" || originUrl.hostname === "127.0.0.1" || originUrl.hostname === "[::1]";
  if (originUrl.protocol !== "https:" && !(params.allowHttpLocalhost && isLocalhost && originUrl.protocol === "http:")) {
    throw new ProvenanceMismatchError(
      "insecure_origin",
      `Live deployment verification requires HTTPS (got ${originUrl.protocol})`
    );
  }
  const fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  const cleanOrigin = originUrl.origin;
  for (const entry of params.manifest.assets) {
    const assetUrl = `${cleanOrigin}${entry.path}`;
    const resp = await fetchImpl(assetUrl, {
      method: "GET",
      redirect: "error",
      headers: { "Cache-Control": "no-cache" }
    });
    if (resp.status !== 200) {
      throw new ProvenanceMismatchError(
        "unexpected_http_status",
        `Expected HTTP 200 for ${entry.path}, got ${resp.status}`,
        entry.path
      );
    }
    const rawBytes = new Uint8Array(await resp.arrayBuffer());
    if (rawBytes.byteLength !== entry.bytes) {
      throw new ProvenanceMismatchError(
        "byte_length_mismatch",
        `Byte length mismatch for ${entry.path}: expected ${entry.bytes}, got ${rawBytes.byteLength}`,
        entry.path
      );
    }
    const actualSha = await sha256Hex(rawBytes);
    if (actualSha !== entry.sha256) {
      throw new ProvenanceMismatchError(
        "sha256_mismatch",
        `SHA-256 mismatch for ${entry.path}: expected ${entry.sha256}, got ${actualSha}`,
        entry.path
      );
    }
    if (entry.contentType) {
      const actualCt = (resp.headers.get("content-type") ?? "").toLowerCase();
      if (!actualCt.startsWith(entry.contentType.toLowerCase())) {
        throw new ProvenanceMismatchError(
          "content_type_mismatch",
          `Content-Type mismatch for ${entry.path}: expected ${entry.contentType}, got ${actualCt}`,
          entry.path
        );
      }
    }
  }
  return {
    ok: true,
    repository: params.manifest.repository,
    commitSha: params.manifest.commitSha,
    tag: params.manifest.tag,
    checkedCount: params.manifest.assets.length,
    origin: cleanOrigin
  };
}
export {
  DEFAULT_APPROVAL_PROOF_TTL_SECONDS,
  DEFAULT_APPROVAL_TTL_SECONDS,
  DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
  DEFAULT_DPOP_MAX_AGE_SECONDS,
  DEFAULT_RETRY_AFTER_MS,
  DOMAIN_ACTION_V1,
  DOMAIN_DPOP_V1,
  DOMAIN_MANDATE_V1,
  DOMAIN_REVOKE_V1,
  DOMAIN_VCODE_V1,
  ECDH_PAIRING_INFO_PREFIX,
  MemoryStore,
  PRF_VAULT_INFO_PREFIX,
  PassgrantAgentClient,
  PassgrantError,
  PassgrantServer,
  ProvenanceMismatchError,
  actionDigestSigningInput,
  assertConstraintsAttenuated,
  assertMonotonicAttenuation,
  base64UrlDecode,
  base64UrlEncode,
  buildApprovalRequiredResponse,
  buildRootMandateEnvelope,
  bytesToUtf8,
  canonicalizeJson,
  computeActionDigest,
  computeBodyHash,
  computeJwkThumbprint,
  computeMandateDigest,
  computeRevokeChallenge,
  concatBytes,
  constantTimeEqual,
  createDpopProof,
  createRootMandatePayload,
  createStepUpApproval,
  createVapidAuthorizationHeader,
  decideStepUpApproval,
  decodeCbor,
  decodeCborExact,
  decodeMandateChainHeader,
  decodeSignatureBase64Url,
  decodeUtf8Secret,
  decryptWebPushPayload,
  derToP1363,
  deriveVaultKeyFromPrf,
  deriveVerificationCode,
  dpopSigningInput,
  encodeMandateChainHeader,
  encryptWebPushPayload,
  errorToResponse,
  fetchGitHubReleaseManifest,
  generateAgentKeyPair,
  generateEcdhPairingKeyPair,
  generateReleaseManifest,
  generateVapidKeyPair,
  importPrivateJwk,
  importPublicJwk,
  issueSubMandate,
  jsonResponse,
  mandateSigningInput,
  normalizeHtu,
  normalizePublicJwk,
  p1363ToDer,
  randomBytes,
  randomId,
  sendWebPushNotification,
  sha256,
  sha256Base64Url,
  sha256Hex,
  signWithAgentKey,
  toArrayBuffer,
  unwrapSecretFromEcdhEnvelope,
  unwrapSecretWithPrf,
  utf8ToBytes,
  validateManifestStructure,
  verifyAndConsumeApprovalProof,
  verifyDpopProof,
  verifyLiveDeploymentProvenance,
  verifyMandateChain,
  verifyVapidJwt,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
  verifyWithPublicJwk,
  wrapSecretForEcdhRecipient,
  wrapSecretWithPrf
};
