import { contacts } from "./contacts.mjs";
import { ECDH, randomInt } from "node:crypto";
import { encode, decode } from "./channel.js";
export function rooms({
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
}) {
  db.exec(
    "create table if not exists bots(id text primary key,owner text references users,name text,pub text unique);create index if not exists botowner on bots(owner)",
  );
  const saved = contacts(db, sql, check, token);
  const rooms = new Map(),
    pairings = new Map(),
    proofs = new Map();
  // Public lookup numbers grant no access. Each browser keeps a distinct capability.
  const agents = new Map(),
    devices = new Map();
  function authorized(s) {
    return (
      !!s &&
      (s.parent
        ? devices.get(s.id) === s && live(s.parent) && s.end > now()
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
    d.end = Math.min(d.parent.end, now() + 120 * minute);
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
    if (r.session.parent) devices.delete(r.session.id);
    for (const p of r.peers.values())
      if (p.session.parent) devices.delete(p.session.id);
    for (const [number, x] of agents)
      if (x.room === room) agents.delete(number);
    notify(r);
    for (const p of r.peers.values()) notify(p);
  }
  function detach(r, p) {
    r.peers.delete(p.id);
    if (p.session.parent) devices.delete(p.session.id);
    if (r.session.parent && r.session.peer === p.id)
      devices.delete(r.session.id);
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
    for (const [id, d] of devices) if (!authorized(d)) devices.delete(id);
    for (const [id, x] of agents) if (!authorized(x.device)) agents.delete(id);
    for (const [room, r] of rooms) {
      if (!valid(r) || r.end <= now()) close(room, r);
      else for (const p of r.peers.values()) if (!valid(p)) detach(r, p);
    }
  }
  function cleanup() {
    invalidate();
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
      active(person.bot) &&
      authorized(person.session)
    );
  }
  async function principal(b, s) {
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
      b.consent === true ? "waa-bot-contact-v1" : "waa-bot-v1",
      b.challenge,
      b.room,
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
  async function execute(action, b, s, ip, response) {
    if (action === "device") {
      check(s && ["create", "join", "agent"].includes(b.role));
      limit("devices" + ip, 40);
      check(devices.size < 2048);
      const code = token(),
        id = hash(code);
      const handle = token();
      check(!b.watch || b.role !== "agent");
      devices.set(id, {
        handle,
        watch: b.watch === true,
        packets: [],
        id,
        parent: s,
        owner: s.owner,
        role: b.role,
        end: Math.min(s.end, now() + 3 * minute),
      });
      return { code, handle };
    }
    if (action === "watch" || action === "unwatch") {
      check(authorized(s));
      const d = [...devices.values()].find(
        (d) => d.handle === b.handle && d.parent === s && d.watch,
      );
      check(authorized(d));
      if (action === "unwatch") {
        d.watch = false;
        d.packets.length = 0;
        return {};
      }
      if (!d.used) return { packets: [], remaining: d.end - now() };
      const r = rooms.get(d.room);
      check(r && valid(r) && r.end > now());
      const p = r.peers.get(d.peer);
      if (d.peer) check(p && valid(p));
      return {
        packets: d.packets.filter((x) => x.n > b.seen),
        remaining: Math.min(r.end, d.end) - now(),
      };
    }
    if (action === "disconnect") {
      check(s);
      for (const [id, d] of devices)
        if (d.owner === s.owner) devices.delete(id);
      invalidate();
      return {};
    }
    if (action === "agent") return agent(b, ip, s);
    if (b.device !== undefined) {
      check(
        !s &&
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
      s = devices.get(hash(b.device));
      check(authorized(s) && s.role !== "agent");
      if (action === "proof") check(!s.used && s.role === "join");
      else if (action === "create" || action === "join") {
        check(
          s.role === action &&
            !b.directory &&
            !b.human &&
            (action !== "create" || b.max === 1),
        );
        consume(s);
      } else check(s.used);
    }
    if (action !== "bind") check(authorized(s));
    if (action === "preview") {
      const r = rooms.get(b.room);
      check(
        r &&
          valid(r) &&
          r.end > now() &&
          r.left > 0 &&
          r.ticket === b.ticket &&
          r.pub === b.pinned &&
          r.directory === b.consent,
      );
      if (r.target) check(saved.match(r.target, { human: s.owner }));
      return { name: r.name, end: r.end };
    }
    if (action === "contacts") {
      check(s);
      return saved.list(s.owner);
    }
    if (action === "forget") {
      check(s);
      const target = saved.get(s.owner, b.contact);
      sql("delete from contacts where owner=? and id=?").run(
        s.owner,
        target.id,
      );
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
    if (action === "bots") {
      check(s);
      return bots(s.owner);
    }
    if (action === "pair") {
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
    if (action === "bind") {
      const id = hash(b.code),
        p = pairings.get(id);
      pairings.delete(id);
      check(
        p &&
          (!s || s === p.session) &&
          p.end > now() &&
          live(p.session) &&
          bots(p.owner).length < 16,
      );
      const bot = token();
      sql("insert into bots values(?,?,?,?)").run(
        bot,
        p.owner,
        p.name,
        key(b.pub),
      );
      audit(action, p.owner);
      return { bot };
    }
    if (action === "cancelpair") {
      fresh(s);
      for (const [id, x] of pairings)
        if (x.owner === s.owner) pairings.delete(id);
      return {};
    }
    if (action === "unpair") {
      fresh(s);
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
    if (action === "create") {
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
        end = now() + b.minutes * minute;
      const directory = b.directory === true;
      if (directory) check(s);
      if (b.contact) check(directory && b.max === 1);
      const target = b.contact ? saved.get(s.owner, b.contact) : null;
      rooms.set(room, {
        session: s,
        directory,
        target,
        last: now(),
        revision: 0,
        media: b.media === true,
        end,
        name: name(b.name),
        pub: key(b.pub),
        ticket: b.ticket,
        left: b.max,
        host: hash(access),
        peers: new Map(),
      });
      if (s.parent) s.room = room;
      return { room, access, end };
    }
    if (action === "join") {
      limit("join" + ip, 30);
      const person = await principal(b, s);
      const r = rooms.get(b.room);
      check(
        r &&
          valid(r) &&
          r.end > now() &&
          r.left > 0 &&
          r.ticket === b.ticket &&
          authorized(s) &&
          active(person.bot),
      );
      check(r.directory === (b.consent === true));
      if (r.directory) {
        check(person.human || person.bot);
        if (r.target) check(saved.match(r.target, person));
        else
          check(
            !saved.list(r.session.owner).some((t) => saved.match(t, person)),
          );
      }
      const id = token(),
        access = token();
      r.peers.set(id, {
        ...person,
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
      return { id, access, name: r.name, pub: r.pub, end: r.end };
    }
    const r = rooms.get(b.room);
    check(r && valid(r) && r.end > now());
    const access = hash(b.access),
      host = access === r.host;
    if (host) check(s === r.session);
    if (host) r.last = now();
    if (host && action === "close") {
      close(b.room, r);
      return {};
    }
    if (host && action === "revoke") {
      r.left = 0;
      notify(r);
      return {};
    }
    if (host && action === "poll") {
      const pending = wait(
        r,
        r,
        b,
        response,
        [...r.peers.values()].some(
          (p) => valid(p) && p.up > (b.seen?.[p.id] || 0),
        ),
      );
      if (pending) await pending;
      check(rooms.get(b.room) === r && valid(r) && r.end > now());
      return {
        revision: r.revision,
        ...(pending === false ? { retry: true } : {}),
        left: r.left,
        directory: r.directory,
        canWrite: !r.target || !!r.target.can_write,
        peers: Array.from(r.peers.values())
          .filter(valid)
          .map(
            ({ id, name, human, bot, pub, write, accepted, inbox, media }) => ({
              id,
              name,
              human,
              bot,
              pub,
              write,
              accepted,
              media: r.media && media && write,
              messages: inbox.filter((m) => m.n > (b.seen?.[id] || 0)),
            }),
          ),
      };
    }
    const p = r.peers.get(b.id);
    check(p && valid(p) && (host || (access === p.access && s === p.session)));
    if (!host) p.last = now();
    if (action === "mirror") {
      check(
        s.parent &&
          s.watch &&
          s.peer === p.id &&
          p.accepted &&
          Number.isInteger(b.n) &&
          b.n > (s.packets.at(-1)?.n ?? 0) &&
          b.n <= 20000 &&
          typeof b.box === "string" &&
          /^[\w-]{54,5672}$/.test(b.box),
      );
      limit("mirror" + ip, 120);
      s.packets.push({ n: b.n, box: b.box });
      if (s.packets.length > 16) s.packets.shift();
      return {};
    }
    if (action === "leave") {
      detach(r, p);
      return {};
    }
    if (action === "accept") {
      check(host && !p.accepted);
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
    if (action === "poll") {
      const pending = wait(r, p, b, response, p.down > (b.seen?.[p.id] || 0));
      if (pending) await pending;
      check(
        rooms.get(b.room) === r &&
          valid(r) &&
          r.end > now() &&
          r.peers.get(b.id) === p &&
          valid(p),
      );
      return {
        revision: p.revision,
        ...(pending === false ? { retry: true } : {}),
        write: p.write,
        accepted: p.accepted,
        media: r.media && p.media && p.write,
        messages: p.outbox.filter((m) => m.n > (b.seen?.[p.id] || 0)),
      };
    }
    check(action === "send" && p.accepted && (host || p.write));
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
  execute.invalidate = invalidate;
  execute.count = () =>
    [...rooms.values()].filter((r) => valid(r) && r.end > now()).length +
    [...agents.values()].filter((x) => x.personal && personalLive(x)).length;
  return execute;
}
