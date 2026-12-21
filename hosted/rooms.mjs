import { contacts, dialogStore } from "./contacts.mjs";
import { ECDH, randomInt, createPublicKey, verify } from "node:crypto";
import { encode, decode } from "./channel.js";
export function rooms({
  origin,
  clientSha256,
  phoneConfig = [],
  writable,
  openConnection = writable,
  live,
  db,
  sql,
  check,
  token,
  hash,
  name,
  limit,
  now,
  minute,
  audit,
  fresh,
  vaultKeyLookup,
}) {
  db.exec(
    "create table if not exists bots(id text primary key,owner text references users,name text,pub text unique);create index if not exists botowner on bots(owner)",
  );
  // A separate row keeps legacy Bot IDs and operator configuration unchanged.
  // Unpairing or deleting an account also removes the assisted binding.
  db.exec(`CREATE TABLE IF NOT EXISTS assisted(
    bot TEXT PRIMARY KEY REFERENCES bots(id) ON DELETE CASCADE,
    owner TEXT UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('browser','cli')),
    resume TEXT UNIQUE NOT NULL
  )`);
  const saved = contacts(db, sql, check, token);
  // Hints are short lived and scoped to a signed-in owner. No message data,
  // participant IDs or database cursors travel on the wake-up channel.
  const activity = new Map();
  // Share post-commit change hints with Watch while reserving sockets for writes.
  const companionListeners = new Map();
  let companionWaiting = 0;
  function notifyCompanions(owner) {
    for (const wake of companionListeners.get(owner)?.values() || []) wake();
  }
  function changed(owner, id) {
    if (id) notifyCompanions(owner);
    const state = activity.get(owner);
    if (!state) return;
    // A read in another tab only matters to a visible unread indicator.
    if (!id) {
      state.receipt = token();
      for (const wake of state.listeners) if (wake.receipts) wake();
      return;
    }
    // On a slow connection several writes can land before the next wait.
    // Keep a bounded run for just the latest conversation. A change of
    // conversation (or an older cursor) requires resyncing both surfaces.
    if (id !== state.id) state.recent.length = 0;
    state.recent.push(state.revision);
    if (state.recent.length > 8) state.recent.shift();
    state.revision = token();
    state.id = id;
    for (const wake of state.listeners) wake();
  }
  async function changes(s, b, response) {
    check(authorized(s) && !s.parent && s.id === b.login && !b.device);
    let state = activity.get(s.owner);
    if (!state) {
      if (activity.size >= 5000) return { retry: true };
      state = {
        revision: token(),
        receipt: token(),
        recent: [],
        listeners: new Set(),
      };
      activity.set(s.owner, state);
    }
    state.last = now();
    const read = b.receipt && b.receipt !== state.receipt;
    if (b.revision === state.revision && !read && !response?.destroyed) {
      if (waiting >= 160) return { retry: true };
      await new Promise((resolve) => {
        const wake = () => {
          clearTimeout(timer);
          response?.off("close", wake);
          state.listeners.delete(wake);
          waiting--;
          resolve();
        };
        const timer = setTimeout(wake, Math.min(10000, s.end - now()));
        waiting++;
        wake.receipts = !!b.receipt;
        state.listeners.add(wake);
        response?.once("close", wake);
      });
      check(authorized(s));
    }
    // After a gap (including server restarts), resync both surfaces.
    const singleChat = state.recent.includes(b.revision);
    return {
      revision: state.revision,
      receipt: state.receipt,
      current: !singleChat || b.id === state.id,
      list: !singleChat || b.id !== state.id,
    };
  }
  async function waitCompanion(
    owner,
    signer,
    res,
    waitMs,
    authorizationMs,
    read,
    nextDue,
  ) {
    const deadline = performance.now() + waitMs;
    const listeners = companionListeners.get(owner) || new Map();
    if (listeners.has(signer) || companionWaiting >= 48) return { retry: true };
    companionWaiting++;
    companionListeners.set(owner, listeners);
    try {
      while (!res.destroyed) {
        const authorizedFor = authorizationMs();
        if (authorizedFor <= 0) return { approvalRequired: true };
        writable();
        const ms = now();
        const result = read(ms);
        const remaining = deadline - performance.now();
        if (result.job || result.notice || result.removed || remaining <= 0)
          return result;
        await new Promise((resolve) => {
          const wake = () => {
            clearTimeout(timer);
            res.off("close", wake);
            resolve();
          };
          const timer = setTimeout(
            wake,
            Math.min(remaining, authorizedFor, nextDue(ms)),
          );
          listeners.set(signer, wake);
          res.once("close", wake);
        });
      }
      return {};
    } finally {
      listeners.delete(signer);
      if (!listeners.size) companionListeners.delete(owner);
      companionWaiting--;
    }
  }
  const dialogs = dialogStore({
    changed,
    waitCompanion,
    origin,
    clientSha256,
    audit,
    hash,
    registered: (owner, bot) => phone.canOffer({ owner }, bot),
    decisionKey: (owner, bot) => phone.decisionKey({ owner }, bot),
    db,
    sql,
    token,
    now,
    check,
    key,
    name,
    limit,
    minute,
    vaultKeyLookup,
  });
  const direct = directNegotiation({
    dialogs,
    check,
    authorized,
    now,
    minute,
    writable: openConnection,
    limit,
  });
  const rooms = new Map(),
    pairings = new Map(),
    proofs = new Map();
  // Public lookup numbers grant no access. Each browser keeps a distinct capability.
  const agents = new Map(),
    devices = new Map();
  const phone = phoneLinks({
    offer: dialogs.offer,
    origin,
    phoneConfig,
    writable,
    openConnection,
    sql,
    key,
    hash,
    name,
    live,
    now,
    check,
    token,
    limit,
    audit,
    invalidate,
    bots,
  });
  function dropDevice(id) {
    const d = devices.get(id);
    if (!d) return;
    devices.delete(id);
    d.packets.length = 0;
    d.wake?.();
  }
  function authorized(s) {
    return (
      !!s &&
      (s.parent
        ? devices.get(s.id) === s &&
          live(s.parent) &&
          s.end > now() &&
          active(s.chatBot) &&
          (!s.chatRoom || dialogs.liveGrant(s))
        : live(s))
    );
  }
  function device(b, role) {
    const d = devices.get(hash(b.device));
    check(d?.role === role && authorized(d));
    return d;
  }
  function consume(d) {
    check(!d.used);
    d.used = true;
    if (d.role !== "local")
      d.end = Math.min(
        d.parent.end,
        now() + (d.role === "agent" ? 3 : 120) * minute,
      );
  }

  function attached(b, s) {
    const r = rooms.get(b.room),
      p = r?.peers.get(b.id);
    check(r && p?.accepted && valid(r) && valid(p) && r.end > now());
    const access = hash(b.access);
    check(
      access === r.host
        ? r.session === s
        : access === p.access && p.session === s,
    );
    return { r, p };
  }
  // A standalone exchange never belongs to a room. Both tabs must remain live.
  const personalLive = (x) =>
    x.end > now() && Math.min(x.ownerSeen, x.guestSeen) + 30000 > now();
  function agent(b, ip, s) {
    const { op, number } = b;
    if (op === "start") {
      check(!s);
      const d = device(b, "agent");
      consume(d);
      limit("agent" + ip, 12);
      check(agents.size < 256);
      const number = String(randomInt(1000000000, 10000000000)),
        control = token();
      check(!agents.has(number));
      d.number = number;
      agents.set(number, {
        agent: key(b.pub),
        device: d,
        guest: hash(control),
        salt: token(),
        end: now() + 3 * minute,
      });
      return { number, control };
    }
    if (op === "claim" || op === "personal") limit("claim" + ip, 20);
    const x = agents.get(number);
    check(x && x.end > now() && authorized(x.device));
    if (s) check(s === x.device.parent);
    else check(device(b, "agent") === x.device);
    if (op === "personal" || op === "claim") check(s);
    if (op === "personal") {
      check(
        !x.owner &&
          x.agent !== b.pub &&
          Object.keys(b).every((k) => ["op", "pub", "number"].includes(k)),
      );
      const control = token();
      Object.assign(x, {
        personal: true,
        owner: hash(control),
        pub: key(b.pub),
        ownerSeen: now(),
        guestSeen: now(),
      });
      return { control };
    }
    if (op === "claim") {
      const { r, p } = attached(b, s);
      check(!x.owner && x.agent !== b.pub);
      const control = token();
      Object.assign(x, {
        owner: hash(control),
        pub: key(b.pub),
        room: b.room,
        id: b.id,
        end: Math.min(r.end, x.end),
      });
      return { control };
    }
    const cap = hash(b.control),
      owner = cap === x.owner;
    check(owner ? s : !s && cap === x.guest);
    if (op === "cancel") {
      agents.delete(number);
      dropDevice(x.device.id);
      return {};
    }
    if (!x.owner) {
      check(op === "status");
      return {};
    }
    if (x.personal) {
      check(personalLive(x));
      x[owner ? "ownerSeen" : "guestSeen"] = now();
    } else {
      const r = rooms.get(x.room),
        p = r?.peers.get(x.id);
      check(r && p?.accepted && valid(r) && valid(p) && r.end > now());
    }
    const flag = owner ? "a" : "b";
    if (op === "confirm") {
      check(!x[flag] && b.peer === (owner ? x.agent : x.pub));
      x[flag] = true;
      return {};
    }
    if (op === "put") {
      check(
        x.a &&
          x.b &&
          (owner ? !x.message : x.message && !x.reply) &&
          b.n === 1 &&
          typeof b.box === "string" &&
          /^[\w-]{23,5483}$/.test(b.box),
      );
      x[owner ? "message" : "reply"] = { n: 1, box: b.box };
      return {};
    }
    check(op === "status");
    return {
      peer: owner ? x.agent : x.pub,
      salt: x.salt,
      personal: !!x.personal,
      ready: !!(x.a && x.b),
      packet: owner ? x.reply : x.message,
    };
  }
  function active(id) {
    return !id || sql("select 1 from bots where id=?").get(id);
  }
  let waiting = 0;
  function notify(person) {
    person.revision++;
    person.wake?.();
  }
  function close(room, r) {
    rooms.delete(room);
    if (r.session.parent) dropDevice(r.session.id);
    for (const p of r.peers.values())
      if (p.session.parent) dropDevice(p.session.id);
    for (const [number, x] of agents)
      if (x.room === room) agents.delete(number);
    notify(r);
    for (const p of r.peers.values()) notify(p);
  }
  function detach(r, p) {
    r.peers.delete(p.id);
    if (p.session.parent) dropDevice(p.session.id);
    if (r.session.parent && r.session.peer === p.id) dropDevice(r.session.id);
    for (const [number, x] of agents) if (x.id === p.id) agents.delete(number);
    notify(p);
    notify(r);
  }
  function wait(r, person, b, response, unread) {
    if (
      !b.wait ||
      b.revision !== person.revision ||
      unread ||
      response?.destroyed
    )
      return;
    if (waiting >= 160 || person.wake) return false;
    return new Promise((resolve) => {
      const wake = () => {
        clearTimeout(timer);
        response?.off("close", wake);
        delete person.wake;
        waiting--;
        resolve();
      };
      const timer = setTimeout(
        wake,
        Math.min(
          10000,
          r.end - now(),
          r.last + 90000 - now(),
          (person.session?.end ?? Infinity) - now(),
          (r.session?.end ?? Infinity) - now(),
        ),
      );
      waiting++;
      person.wake = wake;
      response?.once("close", wake);
    });
  }
  function invalidate() {
    phone.prune();
    direct.prune();
    for (const [id, d] of devices) if (!authorized(d)) dropDevice(id);
    for (const [id, x] of agents) if (!authorized(x.device)) agents.delete(id);
    for (const [room, r] of rooms) {
      if (!valid(r) || r.end <= now()) close(room, r);
      else for (const p of r.peers.values()) if (!valid(p)) detach(r, p);
    }
  }
  function cleanup() {
    invalidate();
    for (const [owner, state] of activity)
      if (!state.listeners.size && state.last + minute < now())
        activity.delete(owner);
    for (const map of [pairings, proofs, agents])
      for (const [id, x] of map)
        if (
          x.end <= now() ||
          (map === agents && x.personal && !personalLive(x))
        )
          map.delete(id);
  }
  setInterval(cleanup, minute).unref();
  function key(pub) {
    check(
      typeof pub === "string" &&
        pub.length === 87 &&
        pub.startsWith("B") &&
        decode(pub)[0] === 4 &&
        encode(ECDH.convertKey(decode(pub), "prime256v1")) === pub,
    );
    return pub;
  }
  function bots(owner) {
    return sql("select id,name from bots where owner=?").all(owner);
  }
  function valid(person) {
    return (
      person.last + 90000 > now() &&
      (!person.phone || phone.valid(person.phone)) &&
      active(person.bot) &&
      authorized(person.session)
    );
  }
  async function principal(b, s, durable = false) {
    if (b.human) {
      check(s && !b.bot);
      return {
        name: sql("select name from users where id=?").get(s.owner).name,
        human: s.owner,
        session: s,
      };
    }
    if (!b.bot) return { name: name(b.name), session: s };
    const p = proofs.get(b.challenge);
    proofs.delete(b.challenge);
    const bot = sql("select * from bots where id=?").get(b.bot);
    check(
      bot &&
        !phone.assisted(bot.id) &&
        bot.owner === s.owner &&
        p &&
        p.session === s &&
        p.end > now() &&
        p.bot === b.bot,
    );
    const pub = await crypto.subtle.importKey(
      "raw",
      decode(bot.pub),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const data = JSON.stringify([
      durable
        ? b.op === "create"
          ? "waa-bot-invite-v1"
          : "waa-bot-dialog-v1"
        : b.consent === true
          ? "waa-bot-contact-v1"
          : "waa-bot-v1",
      b.challenge,
      durable && b.op === "create" ? b.ticket : b.room,
      b.pub,
    ]);
    check(
      await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        pub,
        decode(b.signature),
        new TextEncoder().encode(data),
      ),
    );
    return { name: bot.name, bot: bot.id, session: s };
  }
  // A read never refreshes the room lease. Recheck each origin after waking.
  function watchState(s, d, seen) {
    if (!authorized(d) || d.parent !== s || !d.watch) return null;
    let end = d.end;
    if (d.used && d.role !== "local") {
      const r = rooms.get(d.room);
      if (!r || !valid(r) || r.end <= now()) return null;
      const p = r.peers.get(d.peer);
      if (d.peer && (!p || !valid(p))) return null;
      end = Math.min(end, r.end);
    }
    const packets = d.packets.filter((x) => x.n > seen);
    return { packets, remaining: end - now() };
  }
  async function watch(s, b, response) {
    check(authorized(s));
    const streams = b.streams ?? [b];
    check(Array.isArray(streams) && streams.length > 0 && streams.length <= 32);
    const byHandle = new Map();
    for (const d of devices.values())
      if (d.parent === s && d.watch) byHandle.set(d.handle, d);
    const rows = streams.map(({ handle, seen }) => {
      check(Number.isSafeInteger(seen) && seen >= 0);
      const d = byHandle.get(handle);
      byHandle.delete(handle);
      return { d, seen };
    });
    const read = () => rows.map(({ d, seen }) => watchState(s, d, seen));
    let states = read();
    if (
      b.streams &&
      b.wait &&
      !response?.destroyed &&
      waiting < 160 &&
      states.every((x, i) => x && !x.packets.length && !rows[i].d.wake)
    ) {
      await new Promise((resolve) => {
        const wake = () => {
          clearTimeout(timer);
          response?.off("close", wake);
          for (const { d } of rows) delete d.wake;
          waiting--;
          resolve();
        };
        const timer = setTimeout(
          wake,
          Math.min(2800, ...states.map((x) => x.remaining)),
        );
        waiting++;
        for (const { d } of rows) d.wake = wake;
        response?.once("close", wake);
      });
      check(authorized(s));
      states = read();
    }
    for (const { d } of rows) if (d?.role === "local") d.packets.length = 0;
    if (b.streams) return { states };
    check(states[0]);
    return states[0];
  }

  function issueDevice(b, s, ip) {
    check(s && ["create", "join", "agent", "local"].includes(b.role));
    limit("devices" + ip, 40);
    check(devices.size < 2048);
    const code = token(),
      id = hash(code);
    const handle = token();
    if (b.cloud !== undefined) {
      check(
        s.id === b.login &&
          !b.watch &&
          ["create", "join"].includes(b.role) &&
          typeof b.cloud === "string" &&
          /^[\w-]{43}$/.test(b.cloud),
      );
    }
    check(!b.watch || b.role !== "agent");
    if (b.role === "local") check(b.watch === true);
    if (b.watch)
      check(
        [...devices.values()].filter(
          (d) => d.parent === s && d.watch && authorized(d),
        ).length < 32,
      );
    devices.set(id, {
      handle,
      watch: b.watch === true,
      cloud: b.cloud,
      packets: [],
      id,
      parent: s,
      owner: s.owner,
      role: b.role,
      end: Math.min(s.end, now() + 3 * minute),
    });
    return { code, handle };
  }

  function stopWatching(b, s) {
    check(authorized(s));
    const d = [...devices.values()].find(
      (d) => d.parent === s && d.handle === b.handle && d.watch,
    );
    check(authorized(d));
    d.watch = false;
    d.packets.length = 0;
    d.wake?.();
    if (d.role === "local") dropDevice(d.id);
    return {};
  }

  function roomDevice(action, b, login) {
    check(
      !login &&
        [
          "create",
          "join",
          "proof",
          "mirror",
          "poll",
          "send",
          "close",
          "accept",
          "leave",
          "revoke",
        ].includes(action),
    );
    const s = devices.get(hash(b.device));
    check(authorized(s) && s.role !== "agent");
    check(!s.cloud || action === "proof");
    if (s.role === "local") return s;
    if (action === "proof")
      check(!s.used && (s.role === "join" || (s.cloud && s.role === "create")));
    else if (action === "create" || action === "join") {
      check(
        s.role === action &&
          !b.directory &&
          !b.human &&
          (action !== "create" || b.max === 1),
      );
      consume(s);
    } else check(s.used);
    return s;
  }

  function validMirrorBox(box) {
    return typeof box === "string" && /^[\w-]{54,5672}$/.test(box);
  }

  function mirrorLocal(action, b, s) {
    check(
      action === "mirror" &&
        s.watch &&
        b.n === 1 &&
        Object.keys(b).length === 3 &&
        validMirrorBox(b.box),
    );
    consume(s);
    s.packets.push({ n: 1, box: b.box });
    s.wake?.();
    return {};
  }

  function mirrorPeer(b, s, p, ip) {
    check(
      s.parent &&
        s.watch &&
        s.peer === p.id &&
        p.accepted &&
        Number.isInteger(b.n) &&
        b.n > (s.packets.at(-1)?.n ?? 0) &&
        b.n <= 20000 &&
        validMirrorBox(b.box),
    );
    limit("mirror" + ip, 120);
    s.packets.push({ n: b.n, box: b.box });
    s.wake?.();
    if (s.packets.length > 16) s.packets.shift();
    return {};
  }

  function createRoom(b, s, ip, person) {
    limit("create" + ip, 10);
    check(
      rooms.size < 128 &&
        [5, 15, 30, 60, 120].includes(b.minutes) &&
        Number.isInteger(b.max) &&
        b.max >= 1 &&
        b.max <= 8 &&
        typeof b.ticket === "string" &&
        /^[\w-]{43}$/.test(b.ticket),
    );
    const room = token(),
      access = token(),
      end = Math.min(now() + b.minutes * minute, person?.phone.end ?? Infinity);
    const directory = b.directory === true;
    if (directory) check(s);
    if (b.contact) check(directory && b.max === 1);
    const target = b.contact ? saved.get(s.owner, b.contact) : null;
    rooms.set(room, {
      ...person,
      ref: token(),
      session: s,
      directory,
      target,
      last: now(),
      revision: 0,
      media: b.media === true,
      end,
      name: person?.name ?? name(b.name),
      pub: key(b.pub),
      ticket: b.ticket,
      left: b.max,
      host: hash(access),
      peers: new Map(),
    });
    if (s.parent) s.room = room;
    return { room, access, end };
  }

  function openInvitation(b) {
    const r = rooms.get(b.room);
    check(
      r && valid(r) && r.end > now() && r.left > 0 && r.ticket === b.ticket,
    );
    return r;
  }

  function joinRoom(b, s, person) {
    // The invitation and the caller may have expired during proof verification.
    const r = openInvitation(b);
    check(authorized(s) && active(person.bot));
    check(r.directory === (b.consent === true));
    if (r.directory) {
      check(person.human || person.bot);
      if (r.target) check(saved.match(r.target, person));
      else
        check(!saved.list(r.session.owner).some((t) => saved.match(t, person)));
    }
    const id = token(),
      access = token();
    r.peers.set(id, {
      ...person,
      ref: token(),
      last: now(),
      revision: 0,
      media: b.media === true,
      id,
      pub: key(b.pub),
      access: hash(access),
      accepted: false,
      inbox: [],
      outbox: [],
      up: 0,
      down: 0,
    });
    if (s.parent) Object.assign(s, { room: b.room, peer: id });
    r.left--;
    notify(r);
    return {
      id,
      access,
      name: r.name,
      pub: r.pub,
      end: Math.min(r.end, person.phone?.end ?? Infinity),
      bot: r.bot,
      operator: r.phone ? true : undefined,
    };
  }

  function acceptPeer(b, s, r, p) {
    const write = b.write === true;
    if (r.directory) {
      check(s === r.session);
      if (r.target) {
        const grant = saved.get(s.owner, r.target.id);
        check(saved.match(grant, p) && (!write || grant.can_write));
      } else {
        saved.add(s.owner, p, write);
        audit("contact", s.owner);
      }
    }
    if (s.parent) s.peer = p.id;
    p.write = write;
    p.accepted = true;
    notify(r);
    notify(p);
    return {};
  }

  function sendMessage(b, ip, r, p, host) {
    check(p.accepted && (host || p.write));
    if (b.media === true) check(p.media && r.media && p.write);
    const field = host ? "down" : "up",
      queue = host ? p.outbox : p.inbox;
    check(
      Number.isInteger(b.n) &&
        b.n > p[field] &&
        b.n <= 10000 &&
        typeof b.box === "string" &&
        /^[\w-]{23,5483}$/.test(b.box),
    );
    limit("messages", 1200);
    limit("send" + ip, 60);
    p[field] = b.n;
    queue.push({
      n: b.n,
      box: b.box,
      ...(b.media === true ? { media: true } : {}),
    });
    notify(host ? p : r);
    if (queue.length > 8) queue.shift();
    return {};
  }

  function pollRevision(person, pending) {
    return {
      revision: person.revision,
      ...(pending === false ? { retry: true } : {}),
    };
  }

  function hostSnapshot(r, b, pending) {
    return {
      ...pollRevision(r, pending),
      left: r.left,
      directory: r.directory,
      canWrite: !r.target || !!r.target.can_write,
      peers: Array.from(r.peers.values())
        .filter(valid)
        .map(
          ({
            id,
            name,
            human,
            bot,
            phone,
            pub,
            write,
            accepted,
            inbox,
            media,
          }) => ({
            id,
            name,
            human,
            bot,
            operator: phone ? true : undefined,
            pub,
            write,
            accepted,
            media: r.media && media && write,
            messages: inbox.filter((m) => m.n > (b.seen?.[id] || 0)),
          }),
        ),
    };
  }

  function peerSnapshot(r, p, b, pending) {
    return {
      ...pollRevision(p, pending),
      write: p.write,
      accepted: p.accepted,
      media: r.media && p.media && p.write,
      messages: p.outbox.filter((m) => m.n > (b.seen?.[p.id] || 0)),
    };
  }

  function forgetContact(b, s) {
    check(s);
    const target = saved.get(s.owner, b.contact);
    sql("delete from contacts where owner=? and id=?").run(s.owner, target.id);
    for (const [room, r] of rooms) {
      if (!r.directory || r.session.owner !== s.owner) continue;
      if (r.target?.id === target.id) {
        close(room, r);
        continue;
      }
      for (const p of r.peers.values())
        if (saved.match(target, p)) {
          detach(r, p);
          r.left = 0;
        }
    }
    audit("forget", s.owner);
    return {};
  }

  function beginPairing(b, s, ip) {
    fresh(s);
    limit("pair" + ip, 12);
    check(pairings.size < 1000);
    const code = token();
    pairings.set(hash(code), {
      session: s,
      owner: s.owner,
      name: name(b.name),
      end: now() + 5 * minute,
    });
    return { code };
  }

  function bindBot(b, s) {
    const id = hash(b.code),
      p = pairings.get(id);
    pairings.delete(id);
    check(
      p &&
        (!s || s === p.session) &&
        p.end > now() &&
        live(p.session) &&
        !phone.reserved(b.pub) &&
        bots(p.owner).length < 16,
    );
    const bot = token();
    sql("insert into bots values(?,?,?,?)").run(
      bot,
      p.owner,
      p.name,
      key(b.pub),
    );
    audit("bind", p.owner);
    return { bot };
  }

  // Separate the two protocols at device issuance. A one-shot local DM,
  // draft, guest CLI or old temporary grant must never gain account access.
  async function dialog(b, login, ip) {
    let s;
    if (b.device !== undefined) {
      check(!login && b.login === undefined && typeof b.device === "string");
      s = devices.get(hash(b.device));
      check(authorized(s) && s.cloud);
      if (["create", "join"].includes(b.op)) {
        check(
          b.op === s.role &&
            (b.op !== "create" || b.max === 1) &&
            typeof b.backup === "string" &&
            b.backup.startsWith(s.cloud),
        );
        consume(s);
      } else {
        check(s.used && s.chatRoom);
        if (b.op === "detach") {
          dropDevice(s.id);
          return {};
        }
        check(
          ["requests", "read", "allow", "send", "revoke"].includes(b.op) &&
            (s.role === "create" || ["read", "send"].includes(b.op)),
        );
      }
    } else {
      s = login;
      check(authorized(s) && !s.parent && s.id === b.login);
    }
    const claiming = s.parent && (b.op === "create" || b.op === "join");
    try {
      return await dispatchDialog(b, s, ip);
    } catch (error) {
      // A failed first use must not leave a phantom connected device.
      if (claiming && !s.chatRoom) dropDevice(s.id);
      throw error;
    }
  }
  async function dispatchDialog(b, s, ip) {
    if (b.op === "preview") limit("preview" + ip, 80);
    let person;
    if (["create", "join"].includes(b.op)) {
      check(
        b.retain === true &&
          !b.human &&
          !b.directory &&
          !b.contact &&
          !b.consent,
      );
      if (b.op === "join") dialogs.liveInvite(s, b);
      if (b.phone !== undefined) {
        check(!s.parent && !b.bot);
        // Proof covers only who initiated this invitation/application, not
        // a right for the Bot to read, write or continue acting afterwards.
        person = await phone.sign(
          s,
          b.op,
          {
            phone: b.phone,
            room: b.op === "join" ? b.room : undefined,
            ticket: b.ticket,
            pub: b.pub,
            max: b.max,
            minutes: "dialog-v1",
          },
          ip,
        );
      } else if (b.bot !== undefined) {
        check(s.parent && b.bot && (b.op !== "create" || b.room === undefined));
        person = await principal(b, s, true);
        check(active(person.bot));
      }
      check(authorized(s));
      // Only a CLI claim allocates live state. Watch writes go straight to
      // SQLite and still have to pass the final cutover barrier.
      if (s.parent) openConnection();
      else writable();
    }
    if (b.op === "direct") return direct.exchange(s, b, ip);
    if (s.parent && person?.bot) s.chatBot = person.bot;
    const out = dialogs.handle(s, b, ip, person);
    if (b.op === "end" || b.op === "forget") direct.drop(b.id);
    if (s.parent && ["create", "join"].includes(b.op)) out.deviceEnd = s.end;
    return out;
  }

  async function execute(action, b, s, ip, response) {
    if (action === "changes") return changes(s, b, response);
    if (action === "dialog") return dialog(b, s, ip);
    if (action === "setup") return phone.setup(b, s, ip);
    if (action === "botlink") {
      check(!s && !b.device);
      return phone.listen(b, ip, response);
    }
    if (action === "botcheck") {
      check(s && !b.device && s.id === b.login);
      return phone.ping(s, b.ref, ip);
    }
    if (action === "device") return issueDevice(b, s, ip);
    if (action === "watch") return watch(s, b, response);
    if (action === "unwatch") return stopWatching(b, s);
    if (action === "disconnect") {
      check(s);
      phone.disconnect(s);
      if (b.login === s.id) dialogs.agents.stopAll(s.owner);
      for (const [id, d] of devices) if (d.owner === s.owner) dropDevice(id);
      invalidate();
      return {};
    }
    if (action === "agent") return agent(b, ip, s);
    if (b.device !== undefined) {
      s = roomDevice(action, b, s);
      if (s.role === "local") return mirrorLocal(action, b, s);
    }
    if (action !== "bind") check(authorized(s));
    if (action === "preview") {
      const r = openInvitation(b);
      check(r.pub === b.pinned && r.directory === b.consent);
      if (r.target) check(saved.match(r.target, { human: s.owner }));
      return { name: r.name, end: r.end, bot: r.bot };
    }
    if (action === "contacts") {
      check(s);
      return saved.list(s.owner);
    }
    if (action === "forget") return forgetContact(b, s);
    if (action === "bots") {
      check(s);
      return bots(s.owner);
    }
    if (action === "pair") return beginPairing(b, s, ip);
    if (action === "bind") return bindBot(b, s);
    if (action === "cancelpair") {
      fresh(s);
      for (const [id, x] of pairings)
        if (x.owner === s.owner) pairings.delete(id);
      return {};
    }
    if (action === "unpair") {
      fresh(s);
      check(!phone.registered(s, b.bot));
      check(
        sql("delete from bots where owner=? and id=?").run(s.owner, b.bot)
          .changes,
      );
      invalidate();
      audit(action, s.owner);
      return {};
    }
    if (action === "proof") {
      check(b.bot && active(b.bot) && proofs.size < 2000);
      const challenge = token();
      proofs.set(challenge, { session: s, bot: b.bot, end: now() + minute });
      return { challenge };
    }
    if (b.phone !== undefined) {
      check(
        !s.parent &&
          s.id === b.login &&
          !b.bot &&
          !b.human &&
          !b.directory &&
          !b.contact &&
          !b.consent &&
          (action === "create" || action === "join"),
      );
      if (action === "join") {
        limit("join" + ip, 30);
        check(!openInvitation(b).directory);
      }
      const person = await phone.sign(s, action, b, ip);
      openConnection();
      return action === "create"
        ? createRoom(b, s, ip, person)
        : joinRoom(b, s, person);
    }
    if (action === "create") return createRoom(b, s, ip);
    if (action === "join") {
      limit("join" + ip, 30);
      return joinRoom(b, s, await principal(b, s));
    }
    const r = rooms.get(b.room);
    check(r && valid(r) && r.end > now());
    const access = hash(b.access),
      host = access === r.host;
    if (host) {
      check(s === r.session);
      r.last = now();
    }
    if (host && action === "close") {
      close(b.room, r);
      return {};
    }
    if (host && action === "revoke") {
      r.left = 0;
      notify(r);
      return {};
    }
    // Host polls cover the whole room. All other operations need a live peer.
    let p;
    if (!host || action !== "poll") {
      p = r.peers.get(b.id);
      check(
        p && valid(p) && (host || (access === p.access && s === p.session)),
      );
      if (!host) p.last = now();
    }
    if (action === "poll") {
      const unread = host
        ? [...r.peers.values()].some(
            (peer) => valid(peer) && peer.up > (b.seen?.[peer.id] || 0),
          )
        : p.down > (b.seen?.[p.id] || 0);
      const pending = wait(r, host ? r : p, b, response, unread);
      if (pending) await pending;
      check(rooms.get(b.room) === r && valid(r) && r.end > now());
      if (host) return hostSnapshot(r, b, pending);
      check(r.peers.get(b.id) === p && valid(p));
      return peerSnapshot(r, p, b, pending);
    }
    if (action === "mirror") return mirrorPeer(b, s, p, ip);
    if (action === "leave") {
      detach(r, p);
      return {};
    }
    if (action === "accept") {
      check(host && !p.accepted);
      return acceptPeer(b, s, r, p);
    }
    check(action === "send");
    return sendMessage(b, ip, r, p, host);
  }
  execute.bindPeer = (b, s) => {
    const { r, p } = attached(b, s),
      room = b.room;
    return () =>
      rooms.get(room) === r &&
      r.peers.get(p.id) === p &&
      p.accepted &&
      valid(r) &&
      valid(p) &&
      r.end > now();
  };
  function* connections(s) {
    yield* phone.connections(s);
    for (const [room, r] of rooms) {
      if (!valid(r) || r.end <= now()) continue;
      for (const person of [r, ...r.peers.values()]) {
        const login = person.session;
        if (login.owner !== s.owner || !valid(person)) continue;
        const host = person === r;
        const peers = host ? [...r.peers.values()].filter(valid) : [person];
        const entry = {
          ref: person.ref,
          current: (login.parent ?? login) === s,
          role: host ? "create" : "join",
          device: !!login.parent,
          watch: !!login.watch,
          end: Math.min(r.end, login.end, person.phone?.end ?? Infinity),
          peers: peers.map((p) => ({
            name: host ? p.name : r.name,
            accepted: p.accepted,
            write: p.write,
            media: p.accepted && p.write && p.media && r.media,
          })),
        };
        yield [entry, () => (host ? close(room, r) : detach(r, person))];
      }
    }
    for (const d of devices.values()) {
      if (d.owner !== s.owner || !authorized(d) || d.room) continue;
      const x = agents.get(d.number);
      if (
        d.used &&
        !d.cloud &&
        d.role !== "local" &&
        (!x || x.end <= now() || (x.personal && !personalLive(x)))
      )
        continue;
      const entry = {
        ref: d.handle,
        current: d.parent === s,
        role: d.role,
        device: true,
        watch: d.watch,
        ...(d.cloud ? { cloud: true } : {}),
        end: d.end,
        pending: !d.used,
        ready: !!(x?.a && x.b),
      };
      yield [
        entry,
        () => {
          dropDevice(d.id);
          invalidate();
        },
      ];
    }
  }
  execute.connections = (s) => [...connections(s)].map(([entry]) => entry);
  execute.terminate = (s, ref) => {
    for (const [entry, end] of connections(s))
      if (entry.ref === ref) {
        end();
        return;
      }
    check(false);
  };
  execute.invalidate = invalidate;
  execute.approvalDevice = (b) => {
    const d = device(b, "create");
    check(d.cloud && d.used && d.chatRoom);
    if (b.op === "allow")
      check(
        sql("select 1 from chat_threads where id=? and room=?").get(
          b.id,
          d.chatRoom,
        ),
      );
    return d;
  };
  execute.dialogs = dialogs;
  execute.notifyCompanions = notifyCompanions;
  execute.phone = phone;
  execute.key = key;
  execute.count = () =>
    direct.count() +
    [...devices.values()].filter((d) => d.cloud && d.chatRoom && authorized(d))
      .length +
    [...rooms.values()].filter((r) => valid(r) && r.end > now()).length +
    [...agents.values()].filter((x) => x.personal && personalLive(x)).length;
  return execute;
}

// Operator-provisioned and self-service signers use the same narrow checks.
// Only operator configuration can grant offer rights. A self-service request
// can propose one public key, never grant a session or authorize any action.
// No message, cookie, ticket or passkey goes to the signing process.
function phoneLinks({
  offer,
  origin,
  phoneConfig,
  writable,
  openConnection,
  sql,
  key,
  hash,
  name,
  live,
  now,
  check,
  token,
  limit,
  audit,
  invalidate,
  bots,
}) {
  const byOwner = new Map(),
    byKey = new Map();
  const word = (s) => typeof s === "string" && /^[\w-]{43}$/.test(s);
  function slotFor(raw, label, kind) {
    const pub = key(raw),
      point = Buffer.from(pub, "base64url");
    const verifier = createPublicKey({
      format: "jwk",
      key: {
        kty: "EC",
        crv: "P-256",
        x: point.subarray(1, 33).toString("base64url"),
        y: point.subarray(33).toString("base64url"),
      },
    });
    return {
      pub,
      verifier,
      name: name(label),
      kind,
      ref: hash("phone-key:" + pub),
      nonces: new Map(),
      epoch: 0,
      until: 0,
    };
  }
  check(Array.isArray(phoneConfig) && phoneConfig.length <= 32);
  for (const c of phoneConfig) {
    const slot = slotFor(c.pub, c.name);
    check(word(c.owner) && !byOwner.has(c.owner) && !byKey.has(slot.pub));
    slot.allowOffers = c.allowOffers === true;
    byOwner.set(c.owner, slot);
    byKey.set(slot.pub, slot);
  }
  const configured = (owner) =>
    byOwner.size ? byOwner.get(hash("waa-phone-owner-v1:" + owner)) : undefined;
  const requests = new Map();
  const joined =
    "select b.id,b.pub,b.name,b.owner,a.kind,a.resume from assisted a join bots b on a.bot=b.id and a.owner=b.owner where ";
  const stored = (owner) => sql(joined + "a.owner=?").get(owner);
  function restore(row) {
    if (!row || configured(row.owner)) return;
    const cached = byKey.get(row.pub);
    if (cached) {
      if (cached.id !== row.id) return;
      cached.usedAt = now();
      return cached;
    }
    const x = slotFor(row.pub, row.name, row.kind);
    x.id = row.id;
    x.resume = row.resume;
    x.usedAt = now();
    byKey.set(x.pub, x);
    return x;
  }
  const available = (r) =>
    !!r &&
    r.end > now() &&
    live(r.s) &&
    requests.get(r.id) === r &&
    !configured(r.s.owner) &&
    !stored(r.s.owner);
  function remove(x) {
    reset(x);
    x.wake?.();
    if (byKey.get(x.pub) === x) byKey.delete(x.pub);
  }
  function discard(r) {
    requests.delete(r.id);
    delete r.s.setupRequest;
    if (r.slot) remove(r.slot);
  }
  function lookup(s) {
    if (!s || s.parent) return;
    const r = s.setupRequest;
    return (
      configured(s.owner) || (available(r) ? r.slot : restore(stored(s.owner)))
    );
  }
  // Issue the random reference before the share gesture, so iOS can open
  // the share sheet synchronously. Only the initiating login can activate it.
  function setupView(s) {
    if (configured(s.owner) || stored(s.owner)) return;
    const r = s.setupRequest;
    if (available(r))
      return { id: r.id, active: true, remaining: r.end - now() };
    if (r) discard(r);
    if (bots(s.owner).length >= 16) return { full: true };
    return { id: (s.setupSeed ??= token()) };
  }
  function setup(b, s, ip) {
    check(b.device === undefined && word(b.id));
    if (b.op === "propose") {
      check(
        !s &&
          Object.keys(b).every((k) =>
            ["op", "id", "kind", "pub", "signature"].includes(k),
          ),
      );
      limit("setup-propose" + ip, 30);
      const r = requests.get(b.id);
      check(available(r) && !r.slot && ["browser", "cli"].includes(b.kind));
      check(
        !byKey.has(b.pub) &&
          typeof b.signature === "string" &&
          /^[\w-]{86}$/.test(b.signature),
      );
      const x = slotFor(
        b.pub,
        b.kind === "browser"
          ? r.english
            ? "Browser AI"
            : "ブラウザの AI"
          : r.english
            ? "Terminal AI"
            : "端末の AI",
        b.kind,
      );
      check(!sql("select 1 from bots where pub=?").get(x.pub));
      check(
        verify(
          "sha256",
          Buffer.from(
            JSON.stringify(["waa-setup-v1", origin, r.id, x.kind, x.pub]),
          ),
          { key: x.verifier, dsaEncoding: "ieee-p1363" },
          Buffer.from(b.signature, "base64url"),
        ),
      );
      openConnection();
      x.request = r;
      r.slot = x;
      byKey.set(x.pub, x);
      return {};
    }
    check(s && !s.parent && s.id === b.login && live(s));
    if (b.op === "status") return { setup: setupView(s), phone: view(s) };
    if (b.op === "cancel") {
      check(s.setupRequest?.id === b.id);
      discard(s.setupRequest);
      return {};
    }
    check(b.op === "start" && b.id === s.setupSeed);
    limit("setup-start" + ip, 20);
    prune();
    check(
      !s.setupRequest &&
        !lookup(s) &&
        !requests.has(b.id) &&
        requests.size < 512 &&
        bots(s.owner).length < 16,
    );
    openConnection();
    // Use the requesting owner’s language for the initial display name.
    const r = {
      id: b.id,
      s,
      english: b.language === "en",
      end: Math.min(s.end, now() + 600000),
    };
    delete s.setupSeed;
    requests.set(r.id, r);
    s.setupRequest = r;
    return {};
  }
  const registration = (s, x) =>
    sql("select id from bots where pub=? and owner=?").get(x.pub, s.owner)?.id;
  const valid = (g) =>
    !!g &&
    g.slot.grant === g &&
    g.slot.until > now() &&
    live(g.session) &&
    g.end > now() &&
    registration(g.session, g.slot) === g.bot;
  function reset(x) {
    x.epoch++;
    x.grant = null;
    x.job?.finish(false);
  }
  function prune() {
    for (const r of requests.values()) if (!available(r)) discard(r);
    for (const x of byKey.values()) {
      if (x.grant && !valid(x.grant)) reset(x);
      if (x.id) {
        for (const [nonce, until] of x.nonces)
          if (until <= now()) x.nonces.delete(nonce);
        if (
          !sql("select 1 from assisted where bot=?").get(x.id) ||
          (!x.job &&
            !x.wake &&
            !x.nonces.size &&
            Math.max(x.usedAt, x.until) + 60000 <= now())
        )
          remove(x);
      }
    }
  }
  function view(s) {
    const x = lookup(s);
    if (!x) return;
    const g = valid(x.grant) ? x.grant : null;
    return {
      name: x.name,
      ...(x.allowOffers ? { allowOffers: true } : {}),
      ...(x.kind ? { kind: x.kind, pending: !!x.request } : {}),
      // A lookup hint for the existing local signer. It cannot authorize or
      // create a proposal. Never return the original setup reference here.
      ...(x.id && !g && x.until <= now() ? { resume: x.resume } : {}),
      ref: x.ref,
      bot: registration(s, x),
      online: x.until > now(),
      elsewhere: !!g && g.session !== s,
      link: g?.session === s ? g.ref : undefined,
      end: g?.session === s ? g.end : undefined,
    };
  }
  // Signatures for this protocol cannot serve as CLI proofs or as
  // authorizations in another installation. Challenges are consumed once.
  function verifyProof(x, op, nonce, digest, signature) {
    check(typeof signature === "string" && /^[\w-]{86}$/.test(signature));
    check(
      verify(
        "sha256",
        Buffer.from(
          JSON.stringify(["waa-phone-v1", origin, op, nonce, digest]),
        ),
        { key: x.verifier, dsaEncoding: "ieee-p1363" },
        Buffer.from(signature, "base64url"),
      ),
    );
  }
  function challenge(x) {
    for (const [nonce, end] of x.nonces)
      if (end <= now()) x.nonces.delete(nonce);
    check(x.nonces.size < 64);
    const nonce = token();
    x.nonces.set(nonce, now() + 30000);
    return { nonce };
  }
  async function listen(b, ip, response) {
    limit("botlink" + ip, 160);
    check(typeof b.pub === "string" && b.pub.length === 87);
    const x = byKey.get(b.pub) || restore(sql(joined + "b.pub=?").get(b.pub));
    check(x && (!x.request || available(x.request)));
    if (b.op === "hello") {
      limit("bothello" + ip, 24);
      return challenge(x);
    }
    if (b.op === "offer") {
      // Only the local, explicit invite command signs this domain. A poll
      // challenge, an owner browser session and a device grant cannot sign it.
      check(x.nonces.get(b.nonce) > now());
      x.nonces.delete(b.nonce);
      check(
        x.allowOffers &&
          x.until > now() &&
          word(b.commitment) &&
          typeof b.signature === "string" &&
          /^[\w-]{86}$/.test(b.signature) &&
          Object.keys(b).every((k) =>
            ["op", "nonce", "pub", "commitment", "signature"].includes(k),
          ),
      );
      const paired = sql("select owner,id from bots where pub=?").get(x.pub);
      check(paired && lookup(paired) === x);
      const owner = hash("waa-phone-owner-v1:" + paired.owner);
      check(
        verify(
          "sha256",
          Buffer.from(
            JSON.stringify([
              "waa-phone-offer-v1",
              origin,
              owner,
              b.nonce,
              b.commitment,
            ]),
          ),
          { key: x.verifier, dsaEncoding: "ieee-p1363" },
          Buffer.from(b.signature, "base64url"),
        ),
      );
      writable();
      const result = offer(paired.owner, paired.id, x.name, b.commitment, ip);
      audit("offer", paired.owner);
      return result;
    }
    if (b.op === "reply") {
      const j = x.job;
      check(j && j.nonce === b.nonce && j.end > now());
      verifyProof(x, j.op, j.nonce, j.digest, b.signature);
      j.finish(true);
      return {};
    }
    check(b.op === "listen" && x.nonces.get(b.nonce) > now());
    x.nonces.delete(b.nonce);
    verifyProof(x, "listen", b.nonce, null, b.signature);
    check(!x.wake);
    if (x.until <= now() && x.grant) {
      reset(x);
      invalidate();
    }
    x.until = now() + 35000;
    if (!x.job && !response.destroyed)
      await new Promise((resolve) => {
        const wake = () => {
          clearTimeout(timer);
          response.off("close", wake);
          x.wake = null;
          resolve();
        };
        const timer = setTimeout(wake, 10000);
        x.wake = wake;
        response.once("close", wake);
      });
    check(byKey.get(x.pub) === x && (!x.request || available(x.request)));
    const j = x.job;
    return {
      ...challenge(x),
      ...(x.kind ? { registered: !!x.id, connected: valid(x.grant) } : {}),
      job:
        j && j.end > now()
          ? { op: j.op, nonce: j.nonce, digest: j.digest }
          : undefined,
    };
  }
  async function ask(x, s, op, details) {
    check(x && !x.job && x.until > now() && live(s));
    const epoch = x.epoch,
      nonce = token(),
      end = now() + 10000;
    const digest = hash(JSON.stringify([s.ref, x.ref, details]));
    const ok = await new Promise((resolve) => {
      const timer = setTimeout(() => finish(false), 10000);
      function finish(result) {
        clearTimeout(timer);
        if (x.job?.nonce === nonce) x.job = null;
        resolve(result);
      }
      x.job = { op, nonce, end, digest, finish };
      x.wake?.();
    });
    check(ok && now() < end && x.epoch === epoch && x.until > now() && live(s));
    writable();
  }
  function prepare(s, mode, ref) {
    prune();
    const x = lookup(s);
    check(x && x.ref === ref);
    const bot = registration(s, x);
    if (mode === "unphone") check(bot);
    else
      check(x.until > now() && !x.grant && (bot || bots(s.owner).length < 16));
    return { x, bot, epoch: x.epoch };
  }
  async function finish(s, p, guard) {
    const { x, bot, epoch } = p.target;
    const current = () => {
      guard();
      check(lookup(s) === x && x.epoch === epoch && registration(s, x) === bot);
    };
    current();
    if (p.mode === "unphone") {
      check(
        bot &&
          sql("delete from bots where id=? and owner=? and pub=?").run(
            bot,
            s.owner,
            x.pub,
          ).changes === 1,
      );
      reset(x);
      invalidate();
      audit("unpair", s.owner);
      return;
    }
    check(!x.grant);
    await ask(x, s, "connect", [p.challenge, bot]);
    openConnection();
    current();
    const id = bot || token();
    const resume = x.request && hash(Buffer.from(x.request.id, "base64url"));
    if (!bot) {
      check(bots(s.owner).length < 16);
      sql("savepoint phone_bind").run();
      try {
        sql("insert into bots values(?,?,?,?)").run(id, s.owner, x.name, x.pub);
        if (x.request)
          sql(
            "insert into assisted(bot,owner,kind,resume) values(?,?,?,?)",
          ).run(id, s.owner, x.kind, resume);
        audit("bind", s.owner);
        sql("release phone_bind").run();
      } catch (error) {
        sql("rollback to phone_bind").run();
        sql("release phone_bind").run();
        throw error;
      }
      if (x.request) {
        x.resume = resume;
        requests.delete(x.request.id);
        delete s.setupRequest;
        delete x.request;
        x.id = id;
        x.usedAt = now();
        prune();
      }
    }
    x.epoch++;
    x.grant = {
      slot: x,
      session: s,
      bot: id,
      ref: token(),
      end: Math.min(s.end, now() + 7200000),
    };
    audit("phone", s.owner);
  }
  function grant(s, ref) {
    const g = lookup(s)?.grant;
    check(valid(g) && g.session === s && g.ref === ref);
    return g;
  }
  async function ping(s, ref, ip) {
    limit("botcheck" + ip, 20);
    const g = grant(s, ref);
    await ask(g.slot, s, "check", [ref]);
    check(valid(g));
    return view(s);
  }
  async function sign(s, op, b, ip) {
    limit("botsign" + ip, 24);
    const g = grant(s, b.phone);
    check(word(b.ticket) && (op === "create" || word(b.room)));
    await ask(g.slot, s, op, [
      g.ref,
      b.room,
      key(b.pub),
      b.ticket,
      b.max,
      b.minutes,
      b.media === true,
    ]);
    check(valid(g));
    return { session: s, bot: g.bot, name: g.slot.name, phone: g };
  }
  function disconnect(s) {
    for (const r of requests.values()) if (r.s.owner === s.owner) discard(r);
    const x = lookup(s);
    if (x) reset(x);
  }
  function* connections(s) {
    const x = lookup(s),
      g = x?.grant;
    if (valid(g))
      yield [
        {
          ref: g.ref,
          role: "phone",
          peer: x.name,
          current: g.session === s,
          end: g.end,
        },
        () => {
          reset(x);
          invalidate();
        },
      ];
  }
  return {
    view,
    setup,
    setupView,
    assisted: (id) => !!sql("select 1 from assisted where bot=?").get(id),
    listen,
    prepare,
    finish,
    sign,
    ping,
    valid,
    prune,
    connections,
    disconnect,
    reserved: (pub) => byKey.has(pub),
    decisionKey: (s, id) => {
      const slot = lookup(s);
      if (!id || !slot?.allowOffers || registration(s, slot) !== id) return;
      return {
        origin,
        owner: hash("waa-phone-owner-v1:" + s.owner),
        verifier: slot.verifier,
      };
    },
    canOffer: (s, id) => {
      const slot = lookup(s);
      return !!id && slot?.allowOffers === true && registration(s, slot) === id;
    },
    registered: (s, id) =>
      !!id && !!lookup(s) && registration(s, lookup(s)) === id,
  };
}

// Direct file negotiation is short lived and isolated from the durable store.
// Each side opts in on one page. Reopening creates fresh endpoint identifiers.
// No file bytes, names, thumbnails or transfer parameters enter the database.
function directNegotiation({
  dialogs,
  check,
  authorized,
  now,
  minute,
  writable,
  limit,
}) {
  const live = new Map();
  const valid = (ep) =>
    ep && ep.deadline > now() && ep.last + 45000 > now() && authorized(ep.s);
  const token = (v) => typeof v === "string" && /^[\w-]{43}$/.test(v);
  function prune() {
    for (const [id, pair] of live) {
      if (!pair.every((ep) => !ep || valid(ep))) live.delete(id);
    }
  }
  function exchange(s, b, ip) {
    check(!s.parent && token(b.client));
    const t = dialogs.pair(s, b.id);
    check(!t.closed && t.grant_mode === 1 && t.origin !== "agents");
    const side = Number(t.owner === s.owner);
    let pair = live.get(b.id);
    if (pair && !pair.every((ep) => !ep || valid(ep))) {
      live.delete(b.id);
      pair = undefined;
    }
    if (b.action === "start") {
      writable();
      limit("direct-start" + ip, 30);
      if (!pair) {
        check(live.size < 128);
        live.set(b.id, (pair = [null, null]));
      }
      check(!pair[side] && pair[1 - side]?.client !== b.client);
      pair[side] = {
        s,
        client: b.client,
        last: now(),
        deadline: Math.min(s.end, now() + 120 * minute),
        queue: [],
        n: 0,
        acked: 0,
      };
    }
    const self = pair?.[side],
      peer = pair?.[1 - side];
    check(self && self.s === s && self.client === b.client);
    self.last = now();
    if (b.action === "stop") {
      live.delete(b.id);
      return {};
    }
    if (b.action === "signal") {
      limit("direct-signal" + ip, 90);
      check(
        peer &&
          peer.client === b.to &&
          token(b.mid) &&
          b.kind === "signal" &&
          typeof b.box === "string" &&
          /^[\w-]{39,5499}$/.test(b.box) &&
          peer.queue.length < 12 &&
          b.n === peer.n + 1,
      );
      peer.queue.push({
        n: ++peer.n,
        mid: b.mid,
        box: b.box,
        kind: "signal",
        outgoing: side,
      });
      return {};
    }
    check(b.action === "start" || b.action === "poll");
    check(
      Number.isSafeInteger(b.seen) && b.seen >= self.acked && b.seen <= self.n,
    );
    self.acked = b.seen;
    self.queue = self.queue.filter((m) => m.n > self.acked);
    return {
      peer: peer?.client,
      remaining: Math.min(self.deadline, peer?.deadline ?? Infinity) - now(),
      packets: self.queue,
    };
  }
  return {
    exchange,
    prune,
    drop: (id) => live.delete(id),
    count: () => {
      prune();
      return live.size;
    },
  };
}
