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
export async function tryUnlockCachedVault(scope, vaultInfo) {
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
      setActiveMaster(scope, mk);
      return true;
    } catch {
      /* try next cached KEK */
    }
  }
  return false;
}
function makeBackupHandle(scope, kind, keyId, exportableKey) {
  let key = exportableKey;
  return {
    keyId,
    kind,
    async wrap(threadId = "") {
      const mk = getActiveMaster(scope);
      if (!mk || !key) return null;
      const wrapped = await wrapVaultKey(mk, key, {
        origin: location.origin,
        archiveScope: scope,
        kind,
        keyId,
        threadId,
      });
      const verified = await unwrapVaultKey(mk, wrapped, {
        origin: location.origin,
        archiveScope: scope,
        kind,
        keyId,
        threadId,
      });
      if (!verified || verified.extractable) throw Error();
      return { keyId, kind, threadId, wrapped };
    },
    discard() {
      key = null;
    },
  };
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
    backup: makeBackupHandle(scope, "ecdh", pub, pair.privateKey),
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
    backup: makeBackupHandle(scope, "wrapper", tag, exportable),
  };
}
export async function openDialog(scope, t) {
  const id = t.backup ? t.backup.slice(0, 43) : t.pub;
  let key = await keyStore("readonly", (s) => s.get(index(scope, id)));
  if (!key || key.extractable) {
    if (key?.extractable) throw Error();
    const vk = t.vaultKey;
    if (vk && typeof vk.wrapped === "string") {
      const expectedKind = t.backup ? "wrapper" : "ecdh";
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
  const self = t.backup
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
  return link;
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
    backup: makeBackupHandle(scope, "ecdh", pub, exportableKey),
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
    backup: makeBackupHandle(scope, "ecdh", a.pub, a.exportableKey),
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
