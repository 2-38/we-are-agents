import { contacts } from "./contacts.mjs";
import { ECDH } from "node:crypto";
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
  function active(id) {
    return !id || sql("select 1 from bots where id=?").get(id);
  }
  function cleanup() {
    for (const map of [rooms, pairings, proofs])
      for (const [id, x] of map)
        if (x.end <= now() || (map === rooms && !valid(x))) map.delete(id);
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
      (!person.session || live(person.session))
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
    if (!b.bot) return { name: name(b.name) };
    const p = proofs.get(b.challenge);
    proofs.delete(b.challenge);
    const bot = sql("select * from bots where id=?").get(b.bot);
    check(bot && p && p.end > now() && p.bot === b.bot);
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
    return { name: bot.name, bot: bot.id };
  }
  async function execute(action, b, s, ip) {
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
        if (r.session?.owner !== s.owner) continue;
        if (r.target?.id === target.id) {
          rooms.delete(room);
          continue;
        }
        for (const [id, p] of r.peers)
          if (saved.match(target, p)) {
            r.peers.delete(id);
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
      check(p && p.end > now() && live(p.session) && bots(p.owner).length < 16);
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
      audit(action, s.owner);
      return {};
    }
    if (action === "proof") {
      check(b.bot && active(b.bot) && proofs.size < 2000);
      const challenge = token();
      proofs.set(challenge, { bot: b.bot, end: now() + minute });
      return { challenge };
    }
    if (action === "create") {
      limit("create" + ip, 10);
      check(
        rooms.size < 128 &&
          [5, 15, 30, 60].includes(b.minutes) &&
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
        session: directory ? s : null,
        target,
        last: now(),
        end,
        name: name(b.name),
        pub: key(b.pub),
        ticket: b.ticket,
        left: b.max,
        host: hash(access),
        peers: new Map(),
      });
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
          active(person.bot),
      );
      check(!!r.session === (b.consent === true));
      if (r.session) {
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
        id,
        pub: key(b.pub),
        access: hash(access),
        accepted: false,
        inbox: [],
        outbox: [],
        up: 0,
        down: 0,
      });
      r.left--;
      return { id, access, name: r.name, pub: r.pub, end: r.end };
    }
    const r = rooms.get(b.room);
    check(r && valid(r) && r.end > now());
    const access = hash(b.access),
      host = access === r.host;
    if (host) r.last = now();
    if (host && action === "close") {
      rooms.delete(b.room);
      return {};
    }
    if (host && action === "revoke") {
      r.left = 0;
      return {};
    }
    if (host && action === "poll") {
      return {
        left: r.left,
        directory: !!r.session,
        canWrite: !r.target || !!r.target.can_write,
        peers: Array.from(r.peers.values())
          .filter(valid)
          .map(({ id, name, human, bot, pub, write, accepted, inbox }) => ({
            id,
            name,
            human,
            bot,
            pub,
            write,
            accepted,
            messages: inbox.filter((m) => m.n > (b.seen?.[id] || 0)),
          })),
      };
    }
    const p = r.peers.get(b.id);
    check(p && valid(p) && (host || access === p.access));
    if (!host) p.last = now();
    if (action === "leave") {
      r.peers.delete(p.id);
      return {};
    }
    if (action === "accept") {
      check(host && !p.accepted);
      const write = b.write === true;
      if (r.session) {
        check(s === r.session);
        if (r.target) {
          const grant = saved.get(s.owner, r.target.id);
          check(saved.match(grant, p) && (!write || grant.can_write));
        } else {
          saved.add(s.owner, p, write);
          audit("contact", s.owner);
        }
      }
      p.write = write;
      p.accepted = true;
      return {};
    }
    if (action === "poll")
      return {
        write: p.write,
        accepted: p.accepted,
        messages: p.outbox.filter((m) => m.n > (b.seen?.[p.id] || 0)),
      };
    check(action === "send" && p.accepted && (host || p.write));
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
    queue.push({ n: b.n, box: b.box });
    if (queue.length > 8) queue.shift();
    return {};
  }
  execute.count = () =>
    [...rooms.values()].filter((r) => valid(r) && r.end > now()).length;
  return execute;
}
