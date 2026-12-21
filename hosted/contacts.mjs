import {
  PassgrantServer,
  buildRootMandateEnvelope,
  canonicalizeJson,
  computeBodyHash,
  computeJwkThumbprint,
  computeMandateDigest,
  createRootMandatePayload,
  createStepUpApproval,
  decideStepUpApproval,
  decodeCborExact,
  deriveVerificationCode,
  encodeMandateChainHeader,
  generateVapidKeyPair,
  randomId,
  sendWebPushNotification,
  verifyAndConsumeApprovalProof,
  verifyDpopProof,
} from "./vault.js";
import { createHash, createPublicKey, verify } from "node:crypto";

// Display only. Use public object IDs, never credentials, ticket material,
// keys or verification codes. A member ID belongs to one group only.
function displayTag(kind, id) {
  return createHash("sha256")
    .update("watch-display/" + kind + "/" + id)
    .digest("hex")
    .slice(0, 8)
    .toUpperCase();
}

function tagNamesakes(rows, kind, title) {
  const firstByName = new Map();
  for (const row of rows) {
    const key = title(row).normalize("NFKC").toLowerCase();
    const first = firstByName.get(key);
    if (!first) firstByName.set(key, row);
    else {
      first.displayTag ??= displayTag(kind, first.id);
      row.displayTag = displayTag(kind, row.id);
    }
  }
}

// A saved permission limits one named recipient. It never admits anyone.
export function contacts(db, sql, check, token) {
  db.exec(`pragma foreign_keys=ON;
 create table if not exists contacts(
 id text primary key,
 owner text not null references users(id) on delete cascade,
 human text references users(id) on delete cascade,
 bot text references bots(id) on delete cascade,
 can_write integer not null check(can_write in (0,1)),
 check ((human is null) <> (bot is null)),
 unique(owner,human),unique(owner,bot)
 );
 create index if not exists human_targets on contacts(human);
 create index if not exists bot_targets on contacts(bot);`);
  function list(owner) {
    return sql(`select c.id,c.human,c.bot,c.can_write as canWrite,coalesce(u.name,b.name) as name
 from contacts c left join users u on u.id=c.human left join bots b on b.id=c.bot
 where c.owner=? order by c.rowid`).all(owner);
  }
  function match(target, peer) {
    return target.bot ? target.bot === peer.bot : target.human === peer.human;
  }
  function get(owner, id) {
    const row = sql("select * from contacts where owner=? and id=?").get(
      owner,
      id,
    );
    check(row);
    return row;
  }
  function add(owner, peer, write) {
    check(list(owner).length < 128);
    const id = token();
    sql("insert into contacts values(?,?,?,?,?)").run(
      id,
      owner,
      peer.human ?? null,
      peer.bot ?? null,
      Number(write),
    );
    return id;
  }
  return { list, match, get, add };
}

// Prepare once per database. Only the statements survive a request. Each
// read binds both cursor bounds after the caller has checked the live grant.
function historyReader(sql) {
  const query = `select seq,sent,outgoing,mid,kind,via,box from chat_messages
    where thread=? and seq>? and seq<? order by seq `;
  const newer = sql(query + "asc limit 51");
  const older = sql(query + "desc limit 51");
  return (id, after, before, forward) => {
    const messages = (forward ? newer : older).all(id, after, before);
    const more = messages.length > 50;
    if (more) messages.pop();
    if (!forward) messages.reverse();
    return { messages, more };
  };
}

// A durable conversation is one approved pair. Invite expiry only applies to
// admissions. The relay commits ciphertext BEFORE acknowledging a send; Watch
// is a reader, never the process responsible for keeping a transcript alive.
export function dialogStore({
  changed = () => {},
  waitCompanion,
  origin,
  clientSha256,
  audit,
  db,
  sql,
  token,
  now,
  check,
  key,
  name,
  limit,
  minute,
  hash,
  registered,
  decisionKey,
  vaultKeyLookup,
}) {
  const day = 1440 * minute;
  const word = (x) => typeof x === "string" && /^[\w-]{43}$/.test(x);
  const blob = (v, min, max) =>
    typeof v === "string" &&
    v.length >= min &&
    v.length <= max &&
    /^[\w-]+$/.test(v);
  db.exec(`
  create table if not exists chat_invites(
    room text primary key, owner text not null references users(id) on delete cascade,
    pub text unique not null, ticket text not null, label text not null, origin text not null,
    backup text, slots integer not null, until_ms integer not null, created integer not null
  );
  create index if not exists chat_inviter on chat_invites(owner,until_ms);
  create table if not exists chat_threads(
    id text primary key, room text not null references chat_invites(room) on delete cascade,
    guest text not null references users(id) on delete cascade, pub text unique not null,
    label text not null, origin text not null, backup text,
    grant_mode integer not null default -1, closed integer not null default 0,
    created integer not null, changed integer not null,
    host_seen integer not null default 0, guest_seen integer not null default 0,
    host_hidden integer not null default 0, guest_hidden integer not null default 0,
    unique(room,guest)
  );
  create index if not exists chat_guest on chat_threads(guest,changed);
  create index if not exists chat_pending on chat_threads(created) where grant_mode=-1;
  create table if not exists chat_messages(
    seq integer primary key autoincrement,
    thread text not null references chat_threads(id) on delete cascade,
    outgoing integer not null, sent integer not null, mid text not null unique,
    kind text not null check(kind='text'), via text not null check(via in ('watch','cli')), box text not null
  );
  create index if not exists chat_history on chat_messages(thread,seq);
  create index if not exists chat_unread on chat_messages(thread,outgoing,seq);
  `);
  function batch(fn) {
    db.exec("begin immediate");
    try {
      const value = fn();
      db.exec("commit");
      return value;
    } catch (error) {
      if (db.isTransaction) db.exec("rollback");
      throw error;
    }
  }
  const base = `select t.*, i.owner, i.pub as host_pub, i.label as host_label,
       i.origin as host_origin, i.backup as host_backup
       from chat_threads t join chat_invites i on i.room=t.room `;
  // Count a cloud device only while its one conversation (or a pending
  // invitation) can still be used. A CLI may exit without delivering detach.
  // CLI hosts can invite one peer. A guest can share a room with other
  // applicants, so only its own thread may keep that grant alive.
  const inviting =
    sql(`select 1 from chat_invites i where i.room=? and i.owner=?
    and ((i.slots>0 and i.until_ms>?) or exists(
      select 1 from chat_threads t where t.room=i.room and t.closed=0
        and (t.grant_mode>=0 or t.created>?)))`);
  const visiting =
    sql(`select 1 from chat_threads where id=? and room=? and guest=?
    and closed=0 and (grant_mode>=0 or created>?)`);
  function liveGrant(s) {
    const time = now();
    return s.role === "create"
      ? !!inviting.get(s.chatRoom, s.owner, time, time - day)
      : !!visiting.get(s.chatThread, s.chatRoom, s.owner, time - day);
  }
  const byThread = sql(base + "where t.id=?");
  const history = historyReader(sql);
  function pair(s, id) {
    check(word(id));
    const t = byThread.get(id);
    check(
      t &&
        (s.owner === t.owner
          ? !t.host_hidden
          : s.owner === t.guest && !t.guest_hidden),
    );
    if (s.parent) {
      check(
        s.cloud &&
          s.chatRoom === t.room &&
          (s.role === "create"
            ? t.owner === s.owner
            : s.chatThread === id && t.guest === s.owner),
      );
    }
    check(t.grant_mode >= 0 || t.created + day > now());
    return t;
  }
  function visible(t, owner, forceHost) {
    const host = forceHost ?? t.owner === owner;
    const selfChat = t.owner === t.guest;
    return {
      id: t.id,
      room: t.room,
      host,
      pub: host ? t.host_pub : t.pub,
      peer: host ? t.pub : t.host_pub,
      name: host ? t.label : t.host_label,
      selfName: host ? t.host_label : t.label,
      origin: host ? t.origin : t.host_origin,
      local: host ? t.host_origin : t.origin,
      mode: t.grant_mode,
      closed: !!t.closed,
      changed: t.changed,
      ...(selfChat ? { selfChat: true } : {}),
      ...(t.grant_mode < 0 ? { until: t.created + day } : {}),
    };
  }
  function liveInvite(s, b) {
    check(word(b.room) && word(b.ticket));
    const i = sql("select * from chat_invites where room=?").get(b.room);
    check(
      i &&
        i.owner !== s.owner &&
        b.pinned === i.pub &&
        b.ticket === i.ticket &&
        i.slots > 0 &&
        i.until_ms > now(),
    );
    return i;
  }
  function invitation(s, room) {
    check(word(room));
    const i = sql("select * from chat_invites where owner=? and room=?").get(
      s.owner,
      room,
    );
    check(i && (!s.parent || (s.chatRoom === room && s.role === "create")));
    return i;
  }
  function descriptor(b, s, person) {
    const pub = key(b.pub);
    const label = name(person?.name ?? b.name);
    check(
      b.retain === true &&
        (s.parent ? blob(b.backup, 120, 512) : b.backup === undefined),
    );
    return [
      pub,
      label,
      person?.phone
        ? "phone"
        : person?.bot
          ? "bot"
          : s.parent
            ? "cli"
            : "watch",
      b.backup ?? null,
    ];
  }
  // Keep a quarter of the database available for account operations, audit
  // and deletion. Refuse new writes before acknowledging or evicting any text.
  const maximum = sql("pragma max_page_count");
  const used = sql("pragma page_count"),
    reusable = sql("pragma freelist_count");
  function space() {
    const pages = used.get().page_count - reusable.get().freelist_count;
    if (pages + 32 > maximum.get().max_page_count * 0.75)
      throw Object.assign(new Error("chat capacity"), { code: "DIALOG_FULL" });
  }
  function capacity(owner) {
    const total = sql(
      `select (select count(*) from chat_threads t join chat_invites i on i.room=t.room
         where i.owner=? and host_hidden=0) +
         (select count(*) from chat_threads where guest=? and guest_hidden=0) as n`,
    ).get(owner, owner);
    check(total.n < 1024);
  }
  function create(s, b, person, ip) {
    limit("chat-create" + ip, 15);
    capacity(s.owner);
    check(
      word(b.ticket) &&
        [1, 2, 4, 8].includes(b.max) &&
        (!s.parent || b.max === 1),
    );
    check(
      sql(
        "select count(*) n from chat_invites where owner=? and slots>0 and until_ms>?",
      ).get(s.owner, now()).n < 16,
    );
    check(sql("select count(*) n from chat_invites").get().n < 20000);
    space();
    const room = token(),
      until = now() + day;
    const [pub, label, origin, backup] = descriptor(b, s, person);
    sql(
      "insert into chat_invites(room,owner,pub,ticket,label,origin,backup,slots,until_ms,created) values(?,?,?,?,?,?,?,?,?,?)",
    ).run(
      room,
      s.owner,
      pub,
      b.ticket,
      label,
      origin,
      backup,
      b.max,
      until,
      now(),
    );
    if (s.parent) s.chatRoom = room;
    return { room, until };
  }
  function join(s, b, person, ip) {
    limit("chat-join" + ip, 32);
    const i = liveInvite(s, b);
    capacity(s.owner);
    capacity(i.owner);
    space();
    const id = token(),
      [pub, label, origin, backup] = descriptor(b, s, person);
    check(pub !== i.pub);
    batch(() => {
      sql(
        "insert into chat_threads(id,room,guest,pub,label,origin,backup,created,changed) values(?,?,?,?,?,?,?,?,?)",
      ).run(id, i.room, s.owner, pub, label, origin, backup, now(), now());
      check(
        sql(
          "update chat_invites set slots=slots-1 where room=? and slots>0",
        ).run(i.room).changes === 1,
      );
    });
    changed(i.owner, id);
    if (s.parent) {
      s.chatRoom = i.room;
      s.chatThread = id;
    }
    return visible(pair(s, id), s.owner);
  }
  const offers =
    registered &&
    introductions({
      db,
      sql,
      token,
      hash,
      check,
      key,
      name,
      word,
      now,
      day,
      limit,
      registered,
      decisionKey,
      batch,
      capacity,
      space,
      visible: (s, id) => visible(pair(s, id), s.owner),
    });
  function has(owner) {
    return (
      !!offers?.has(owner) ||
      !!agents?.hasGroups?.(owner) ||
      !!sql(`select 1 from chat_invites where owner=? and slots>0 and until_ms>?
        union all select 1 from chat_threads t join chat_invites i on i.room=t.room
        where i.owner=? and t.host_hidden=0 and (t.grant_mode>=0 or t.created>?)
        union all select 1 from chat_threads t where t.guest=? and t.guest_hidden=0
        and (t.grant_mode>=0 or t.created>?) limit 1`).get(
        owner,
        now(),
        owner,
        now() - day,
        owner,
        now() - day,
      )
    );
  }
  function list(s) {
    check(!s.parent);
    const invites =
      sql(`select i.room,i.label,i.slots,i.until_ms as until,i.pub from chat_invites i
        where i.owner=? and i.slots>0 and i.until_ms>? order by created desc`).all(
        s.owner,
        now(),
      );
    // Keep direction equality visible to chat_unread. Self chats use CLI origin instead.
    const threads =
      sql(`select t.id,t.room,t.guest,t.pub,t.label,t.origin,t.grant_mode,t.closed,
      t.created,t.changed,i.owner,i.pub as host_pub,i.label as host_label,i.origin as host_origin,
      case when i.owner=t.guest then
        exists(select 1 from chat_messages m where m.thread=t.id
          and m.via='cli' and m.seq>t.host_seen)
      else
        exists(select 1 from chat_messages m where m.thread=t.id
          and m.outgoing=(t.guest=?)
          and m.seq>case when i.owner=? then t.host_seen else t.guest_seen end)
      end as unread
      from chat_threads t join chat_invites i on i.room=t.room
      where t.id in (
        select p.id from chat_threads p join chat_invites j on j.room=p.room
        where j.owner=? and p.host_hidden=0
        union all select id from chat_threads where guest=? and guest_hidden=0)
        and (t.grant_mode>=0 or t.created>?)
      order by (t.grant_mode=-1) desc,t.changed desc,t.id`)
        .all(s.owner, s.owner, s.owner, s.owner, now() - day)
        .map((t) => ({ ...visible(t, s.owner), unread: !!t.unread }));
    tagNamesakes(
      threads.filter((t) => t.mode >= 0),
      "thread",
      (t) => (t.selfChat ? t.selfName + " ↔ " + t.name : t.name),
    );
    offers?.addTo(s, invites, threads);
    const groups = agents?.groupList?.(s) ?? [];
    return groups.length ? { invites, threads, groups } : { invites, threads };
  }
  function cursor(v) {
    check(Number.isSafeInteger(v) && v >= 0);
    return v;
  }
  function read(s, t, b) {
    const host = s.owner === t.owner;
    const after = cursor(b.after ?? 0);
    const before = cursor(b.before ?? Number.MAX_SAFE_INTEGER);
    const response = visible(t, s.owner);
    if (!s.parent && t.origin === "agents")
      response.automatic = agents.activity(t.id);
    if (!s.parent) {
      response.backup = host ? t.host_backup : t.backup;
      response.seen = host ? t.host_seen : t.guest_seen;
      const keyId = response.backup
        ? response.backup.slice(0, 43)
        : response.pub;
      const vk =
        vaultKeyLookup?.(s.owner, keyId) ??
        (response.backup ? vaultKeyLookup?.(s.owner, response.pub) : null);
      if (vk) response.vaultKey = vk;
      if (t.owner === t.guest && !t.closed && t.origin === "agents" && agents) {
        const pairAgents = agents.selfEndpoints(s.owner, t.id);
        if (pairAgents) response.selfAgents = pairAgents;
      }
      if (!t.closed && t.origin === "agents" && agents) {
        const bm = agents.boundaryMetaForThread(s.owner, t.id);
        if (bm) response.boundaryMeta = bm;
      }
    }
    if (t.grant_mode < 0) return { ...response, messages: [] };
    // CLI tools get only the new session's stream. A Watch page can page back
    // from the newest record; a live cursor advances in ascending order.
    const forward = b.after !== undefined;
    check(!s.parent || (forward && b.before === undefined));
    return { ...response, ...history(t.id, after, before, forward) };
  }
  const canSend = (s, t) =>
    t.grant_mode >= 0 &&
    !t.closed &&
    (t.owner === s.owner || t.grant_mode === 1);
  function send(s, t, b, ip, advance, forceSide) {
    check(canSend(s, t) && word(b.mid) && blob(b.box, 39, 5499));
    check(
      b.kind === "text" &&
        b.via === (s.parent ? "cli" : "watch") &&
        Object.keys(b).every((k) =>
          ["id", "op", "device", "login", "kind", "mid", "box", "via"].includes(
            k,
          ),
        ),
    );
    const side = forceSide ?? Number(s.owner === t.owner);
    const old = sql(
      "select thread,outgoing,box,kind,via,seq,sent from chat_messages where mid=?",
    ).get(b.mid);
    if (old) {
      check(
        old.thread === t.id &&
          old.outgoing === side &&
          old.kind === b.kind &&
          old.via === b.via &&
          old.box === b.box,
      );
      return { seq: old.seq, sent: old.sent };
    }
    limit("chat-send" + ip, 100);
    limit("messages", 1200);
    space();
    const sent = now();
    const result = batch(() => {
      const { lastInsertRowid: seq } = sql(
        "insert into chat_messages(thread,outgoing,sent,mid,kind,via,box) values(?,?,?,?,?,?,?)",
      ).run(t.id, side, sent, b.mid, b.kind, b.via, b.box);
      sql("update chat_threads set changed=? where id=?").run(sent, t.id);
      if (advance) advance(seq);
      else if (t.origin === "agents") agents.wake(t, side, seq);
      return { seq, sent };
    });
    notifyPair(t);
    return result;
  }
  function notifyPair(t) {
    changed(t.owner, t.id);
    if (t.guest !== t.owner) changed(t.guest, t.id);
  }
  const agents =
    origin &&
    continuousChats({
      changed,
      waitCompanion,
      origin,
      clientSha256,
      audit,
      sql,
      db,
      batch,
      check,
      key,
      name,
      token,
      hash,
      word,
      blob,
      now,
      minute,
      day,
      limit,
      space,
      capacity,
      pair,
      visible,
      send,
      base,
      offers,
      vaultKeyLookup,
    });
  function handle(s, b, ip, person) {
    const offer = offers?.handle(s, b, ip);
    if (offer) return offer;
    if (b.op === "create") return create(s, b, person, ip);
    if (b.op === "preview") {
      const i = liveInvite(s, b);
      return { name: i.label, origin: i.origin, until: i.until_ms };
    }
    if (b.op === "join") return join(s, b, person, ip);
    if (b.op === "list") return list(s);
    if (b.op === "requests") {
      check(s.parent && s.role === "create");
      const i = invitation(s, s.chatRoom);
      const t = sql(base + "where t.room=?").get(i.room);
      if (t) return visible(pair(s, t.id), s.owner);
      check(i.slots > 0 && i.until_ms > now());
      return { waiting: true };
    }
    if (b.op === "revoke" || b.op === "renew") {
      const i = invitation(s, b.room);
      if (b.op === "renew") {
        check(!s.parent && word(b.ticket) && i.slots > 0 && i.until_ms > now());
        sql("update chat_invites set ticket=? where room=?").run(
          b.ticket,
          i.room,
        );
        return { until: i.until_ms, pub: i.pub };
      }
      sql("update chat_invites set slots=0 where room=?").run(i.room);
      return {};
    }
    const t = pair(s, b.id),
      host = t.owner === s.owner;
    if (b.op === "read") return read(s, t, b);
    if (b.op === "allow") {
      check(
        host &&
          !t.closed &&
          (t.grant_mode === -1 || t.grant_mode === Number(b.write)) &&
          typeof b.write === "boolean" &&
          b.peer === t.pub,
      );
      if (t.grant_mode !== -1) return {};
      sql("update chat_threads set grant_mode=?,changed=? where id=?").run(
        Number(b.write),
        now(),
        t.id,
      );
      notifyPair(t);
      return {};
    }
    if (b.op === "send") return send(s, t, b, ip);
    check(!s.parent);
    if (b.op === "mark") {
      const seq = cursor(b.seq);
      check(
        sql("select 1 from chat_messages where thread=? and seq=?").get(
          t.id,
          seq,
        ),
      );
      const column = host ? "host_seen" : "guest_seen";
      sql(
        "update chat_threads set " +
          column +
          "=max(" +
          column +
          ",?) where id=?",
      ).run(seq, t.id);
      changed(s.owner);
      return {};
    }
    if (b.op === "decline") {
      check(t.grant_mode === -1);
      sql("delete from chat_threads where id=?").run(t.id);
      notifyPair(t);
      return {};
    }
    check(t.grant_mode >= 0 && ["end", "forget"].includes(b.op));
    if (b.op === "end") {
      batch(() => {
        agents?.end(t.id);
        sql("update chat_threads set closed=1,changed=? where id=?").run(
          now(),
          t.id,
        );
      });
      notifyPair(t);
    } else {
      check(t.closed);
      if (t.owner === t.guest) {
        sql(
          "update chat_threads set host_hidden=1, guest_hidden=1 where id=?",
        ).run(t.id);
      } else {
        const field = host ? "host_hidden" : "guest_hidden";
        sql("update chat_threads set " + field + "=1 where id=?").run(t.id);
      }
      agents?.forgetPeerBoundary(s.owner, t.id);
      sql(
        "delete from chat_threads where id=? and host_hidden and guest_hidden",
      ).run(t.id);
    }
    return {};
  }
  function expire() {
    agents?.expire();
    offers?.expire();
    sql("delete from chat_threads where grant_mode=-1 and created<=?").run(
      now() - day,
    );
    sql(`delete from chat_invites where (until_ms<=? or slots=0)
        and not exists (select 1 from chat_threads where room=chat_invites.room)`).run(
      now(),
    );
  }
  return {
    has,
    handle,
    expire,
    pair,
    liveInvite,
    canSend,
    liveGrant,
    agents,
    offer: offers?.issue,
  };
}

// The operator and the owner's local signer can record an individual
// human decision out of band. No HTTP, MCP or remote signing action imports
// approvals. A receipt is bound to both accounts, the exact applicant key,
// the named Bot, this origin, the original deadline and one permission.
export function applicationPin(o) {
  return createHash("sha256")
    .update(
      JSON.stringify([
        "waa-offer-application-v1",
        o.room,
        o.request,
        o.owner,
        o.bot,
        o.label,
        o.guest,
        o.guest_name,
        o.guest_pub,
        o.until_ms,
      ]),
    )
    .digest("base64url");
}
export function decisionPayload(origin, owner, pin, at) {
  return Buffer.from(
    JSON.stringify([
      "waa-operator-owner-decision-v1",
      origin,
      owner,
      pin,
      at,
      "two-way",
    ]),
  );
}
export function verifyDecision(o, config, ms) {
  if (
    !config ||
    !o.request ||
    !o.guest ||
    !o.guest_pub ||
    !Number.isSafeInteger(o.decided) ||
    o.decided > ms ||
    o.decided < o.until_ms - 86400000 ||
    o.decided >= o.until_ms ||
    typeof o.seal !== "string" ||
    !/^[\w-]{86}$/.test(o.seal)
  )
    return false;
  const { origin, owner, verifier } = config;
  const sig = Buffer.from(o.seal, "base64url");
  return (
    sig.toString("base64url") === o.seal &&
    verify(
      "sha256",
      decisionPayload(origin, owner, applicationPin(o), o.decided),
      { key: verifier, dsaEncoding: "ieee-p1363" },
      sig,
    )
  );
}

// A paired Bot can open a one-use inbox for a request. It never becomes
// a party to the eventual chat. Before both browsers have supplied their
// own public keys even an approved request has no message route.
function introductions({
  db,
  sql,
  token,
  hash,
  check,
  key,
  name,
  word,
  now,
  day,
  limit,
  registered,
  decisionKey,
  batch,
  capacity,
  space,
  visible,
}) {
  db.exec(`
    create table if not exists chat_offers(
      room text primary key, owner text not null references users(id) on delete cascade,
      bot text not null references bots(id) on delete cascade, label text not null,
      commitment text unique, until_ms integer not null,
      request text unique, guest text references users(id) on delete cascade,
      guest_pub text unique, guest_name text,
      check((guest is null and request is null and commitment is not null and guest_pub is null and guest_name is null)
         or (guest is not null and guest<>owner and request is not null and commitment is null and guest_pub is not null and guest_name is not null))
    );
    create index if not exists offer_host on chat_offers(owner,until_ms);
    create index if not exists offer_guest on chat_offers(guest,until_ms);
    create index if not exists offer_expiry on chat_offers(until_ms);
    create index if not exists offer_bot on chat_offers(bot);
    create table if not exists chat_decisions(
      room text primary key not null references chat_offers(room) on delete cascade,
      decided integer not null, seal text not null unique
    );`);
  const requestsSql = `select o.*,d.decided,d.seal from chat_offers o
    left join chat_decisions d on d.room=o.room `;
  const current = "(o.until_ms>? or d.room is not null)";
  function approved(o) {
    return (
      o.seal != null && verifyDecision(o, decisionKey?.(o.owner, o.bot), now())
    );
  }
  function lookup(id) {
    check(word(id));
    return sql(requestsSql + "where o.request=? and " + current).get(id, now());
  }
  function issue(owner, bot, label, commitment, ip) {
    check(registered(owner, bot) && word(commitment));
    limit("chat-create" + ip, 15);
    limit("offers:" + bot, 8);
    capacity(owner);
    space();
    check(
      sql(
        "select count(*) n from chat_offers where owner=? and (until_ms>? or room in (select room from chat_decisions))",
      ).get(owner, now()).n < 16,
    );
    const room = token(),
      until = now() + day;
    sql(
      "insert into chat_offers(room,owner,bot,label,commitment,until_ms) values(?,?,?,?,?,?)",
    ).run(room, owner, bot, name(label), commitment, until);
    return { room, until };
  }
  function has(owner) {
    return !!sql(
      requestsSql +
        "where (o.owner=? or o.guest=?) and " +
        current +
        " limit 1",
    ).get(owner, owner, now());
  }
  function pending(o, owner) {
    // Only the applicant has a key. No placeholder key can be accepted as a pin.
    const host = owner === o.owner;
    return {
      id: o.request,
      room: o.room,
      host,
      preparing: true,
      ...(host ? { peer: o.guest_pub } : { pub: o.guest_pub }),
      name: host ? o.guest_name : o.label,
      selfName: host ? o.label : o.guest_name,
      origin: host ? "watch" : "offer",
      local: host ? "offer" : "watch",
      mode: -1,
      closed: false,
      changed: o.decided ?? o.until_ms - day,
      ...(approved(o) ? { approved: true } : { until: o.until_ms }),
    };
  }
  function addTo(s, invites, threads) {
    const rows = sql(
      requestsSql +
        "where (o.owner=? or o.guest=?) and " +
        current +
        " order by o.until_ms desc",
    ).all(s.owner, s.owner, now());
    const requests = [];
    for (const o of rows) {
      if (!registered(o.owner, o.bot) || (o.seal != null && !approved(o)))
        continue;
      if (!o.guest)
        invites.push({
          room: o.room,
          label: o.label,
          until: o.until_ms,
          slots: 1,
          offer: true,
        });
      else requests.push(pending(o, s.owner));
    }
    threads.unshift(...requests);
  }
  function handle(s, b, ip) {
    if (s.parent) return;
    const only = (...keys) =>
      check(
        Object.keys(b).every(
          (k) => k === "login" || k === "op" || keys.includes(k),
        ),
      );
    if (b.op === "withdraw") {
      only("room");
      check(
        word(b.room) &&
          sql(
            "delete from chat_offers where room=? and owner=? and guest is null",
          ).run(b.room, s.owner).changes === 1,
      );
      return {};
    }
    if (b.op === "offerPreview" || b.op === "apply") {
      const preview = b.op === "offerPreview";
      only("room", "ticket", ...(preview ? [] : ["pub", "name", "retain"]));
      limit((preview ? "preview" : "chat-join") + ip, preview ? 80 : 32);
      check(word(b.room) && word(b.ticket));
      const o = sql(
        "select * from chat_offers where room=? and guest is null and until_ms>?",
      ).get(b.room, now());
      check(
        o &&
          o.owner !== s.owner &&
          o.commitment === hash("waa-offer:" + b.ticket) &&
          registered(o.owner, o.bot),
      );
      if (preview) return { name: o.label, origin: "offer", until: o.until_ms };
      check(b.retain === true);
      const pub = key(b.pub),
        label = name(b.name);
      capacity(o.owner);
      capacity(s.owner);
      space();
      check(
        sql(
          "select count(*) n from chat_offers where guest=? and (until_ms>? or room in (select room from chat_decisions))",
        ).get(s.owner, now()).n < 64,
      );
      const id = token();
      check(
        sql(`update chat_offers set guest=?,guest_pub=?,guest_name=?,request=?,commitment=null,until_ms=?
        where room=? and guest is null and until_ms>?`).run(
          s.owner,
          pub,
          label,
          id,
          now() + day,
          o.room,
          now(),
        ).changes === 1,
      );
      return pending(
        sql("select * from chat_offers where request=?").get(id),
        s.owner,
      );
    }
    if (b.op === "receive") {
      only("keys", "retain");
      check(
        b.retain === true &&
          Array.isArray(b.keys) &&
          b.keys.length > 0 &&
          b.keys.length <= 16,
      );
      limit("receive:" + s.owner, 15);
      // No partial delivery. Keys are already safely stored on the device.
      // Check the complete set under the same lock that consumes the seals.
      return batch(() => {
        const ready = b.keys.map((k) => {
          check(k && Object.keys(k).length === 3 && word(k.id));
          const o = lookup(k.id);
          check(
            o &&
              o.owner === s.owner &&
              registered(o.owner, o.bot) &&
              o.guest_pub === k.peer &&
              approved(o),
          );
          return materialize(s, o, key(k.pub), true);
        });
        return { ready };
      });
    }
    if (!["read", "decline", "prepare"].includes(b.op)) return;
    const o = lookup(b.id);
    if (!o) {
      check(b.op !== "prepare");
      return;
    }
    check(
      (s.owner === o.owner || s.owner === o.guest) &&
        registered(o.owner, o.bot),
    );
    check(o.seal == null || approved(o));
    if (b.op === "read") return { ...pending(o, s.owner), messages: [] };
    if (b.op === "decline") {
      sql("delete from chat_offers where request=?").run(o.request);
      return {};
    }
    // The ordinary code-comparison path cannot consume an offline decision.
    only("id", "peer", "pub", "retain");
    check(
      o.seal == null &&
        s.owner === o.owner &&
        b.peer === o.guest_pub &&
        b.retain === true,
    );
    const pub = key(b.pub);
    return batch(() => materialize(s, o, pub, false));
  }
  function materialize(s, o, pub, confirmed) {
    check(pub !== o.guest_pub);
    capacity(o.owner);
    capacity(o.guest);
    space();
    check(sql("select count(*) n from chat_invites").get().n < 20000);
    const remove = confirmed
      ? sql(
          "delete from chat_offers where request=? and room in (select room from chat_decisions where seal=?)",
        ).run(o.request, o.seal)
      : sql(
          "delete from chat_offers where request=? and until_ms>? and room not in (select room from chat_decisions)",
        ).run(o.request, now());
    check(remove.changes === 1);
    sql(`insert into chat_invites(room,owner,pub,ticket,label,origin,slots,until_ms,created)
        values(?,?,?,?,?,'offer',0,?,?)`).run(
      o.room,
      o.owner,
      pub,
      token(),
      o.label,
      now(),
      now(),
    );
    sql(`insert into chat_threads(id,room,guest,pub,label,origin,created,changed,grant_mode)
        values(?,?,?,?,?,'watch',?,?,?)`).run(
      o.request,
      o.room,
      o.guest,
      o.guest_pub,
      o.guest_name,
      o.until_ms - day,
      now(),
      confirmed ? 1 : -1,
    );
    return visible(s, o.request);
  }
  function expire() {
    sql(
      "delete from chat_offers where until_ms<=? and room not in (select room from chat_decisions)",
    ).run(now());
  }
  return { issue, has, addTo, handle, expire };
}

// Persistent AI permissions have no relationship to a Watch login, CLI
// device code, or legacy bot signature. Both people choose one two-way
// contact. Only then do we create a NEW conversation, with two fresh keys.
// Neither the AI nor the relay gets a key for the original human chat.
function continuousChats({
  changed,
  waitCompanion,
  origin,
  clientSha256,
  audit,
  sql,
  db,
  batch,
  check,
  key,
  name,
  token,
  hash,
  word,
  blob,
  now,
  minute,
  day,
  limit,
  space,
  capacity,
  pair,
  visible,
  send,
  base,
  offers,
  vaultKeyLookup,
}) {
  const MAX_AGENTS = 20;
  const MAX_GROUP_MEMBERS = 20;
  const MAX_GROUP_AGENTS = 20;
  const MAX_GROUPS_PER_OWNER = 64;
  const MAX_GROUP_INVITES_PER_GROUP = 8;
  db.exec(`
    create table if not exists agent_devices(
      id text primary key, owner text not null references users(id) on delete cascade,
      signer text unique not null, recipient text unique not null, label text not null,
      engine text not null, created integer not null
    );
    create table if not exists agent_reconnect(
      agent text primary key references agent_devices(id) on delete cascade,
      platform text not null, enabled integer not null,
      version integer not null, applied text not null
    );
    create table if not exists agent_grants(
      parent text not null references chat_threads(id) on delete cascade,
      agent text not null references agent_devices(id) on delete cascade,
      pub text unique not null, envelope text not null, language text not null, created integer not null,
      primary key (parent,agent)
    );
    create table if not exists agent_self_grants(
      child text not null references chat_threads(id) on delete cascade,
      agent text not null references agent_devices(id) on delete cascade,
      scope text not null,
      pub text unique not null, envelope text not null, language text not null, created integer not null,
      primary key (child,agent)
    );
    create table if not exists agent_runs(
      child text primary key references chat_threads(id) on delete cascade,
      parent text unique references chat_threads(id) on delete cascade,
      first text not null references agent_devices(id) on delete cascade,
      second text not null references agent_devices(id) on delete cascade,
      turn text, head integer not null, remaining integer not null,
      lease text, lease_end integer not null default 0, due integer not null,
      attempts integer not null default 0, state text not null,
      greeting integer not null default 1, last_topic integer not null default 0
    );
    create table if not exists agent_boundaries(
      owner text not null references users(id) on delete cascade,
      target_kind text not null check(target_kind in ('peer','self','group')),
      target_id text not null,
      owner_mode text not null check(owner_mode in ('vault','local')),
      owner_wrap text not null,
      owner_box text not null,
      blocked_count integer not null default 0,
      revision integer not null default 1,
      updated integer not null,
      primary key (owner, target_kind, target_id)
    );
    create table if not exists agent_boundary_envelopes(
      owner text not null references users(id) on delete cascade,
      target_kind text not null check(target_kind in ('peer','self','group')),
      target_id text not null,
      agent text not null references agent_devices(id) on delete cascade,
      envelope text not null,
      revision integer not null,
      updated integer not null,
      primary key (owner, target_kind, target_id, agent),
      foreign key (owner, target_kind, target_id)
        references agent_boundaries(owner, target_kind, target_id) on delete cascade
    );
    create table if not exists chat_groups(
      id text primary key,
      creator text not null references users(id) on delete cascade,
      name text not null default '',
      language text not null default 'ja' check(language in ('ja','en')),
      key_epoch integer not null default 1 check(key_epoch >= 1),
      needs_rekey integer not null default 0 check(needs_rekey in (0,1)),
      closed integer not null default 0 check(closed in (0,1)),
      created integer not null,
      changed integer not null
    );
    create table if not exists group_members(
      id text primary key,
      group_id text not null references chat_groups(id) on delete cascade,
      owner text not null references users(id) on delete cascade,
      role text not null check(role in ('owner','member')),
      pub text unique not null,
      display_name text not null,
      status text not null check(status in ('active','pending','removed')) default 'active',
      invite_id text,
      host_pub text,
      joined_epoch integer not null default 1,
      seen_seq integer not null default 0,
      hidden integer not null default 0 check(hidden in (0,1)),
      created integer not null,
      updated integer not null,
      unique(group_id, owner)
    );
    create table if not exists group_invites(
      id text primary key,
      group_id text not null references chat_groups(id) on delete cascade,
      creator text not null references users(id) on delete cascade,
      host_pub text not null,
      ticket text not null,
      slots integer not null,
      until_ms integer not null,
      created integer not null
    );
    create table if not exists group_agents(
      group_id text not null references chat_groups(id) on delete cascade,
      agent_id text not null references agent_devices(id) on delete cascade,
      member_id text not null references group_members(id) on delete cascade,
      owner text not null references users(id) on delete cascade,
      status text not null check(status in ('active','pending','removed')) default 'active',
      joined_epoch integer not null default 1,
      last_seen_seq integer not null default 0,
      lease text,
      lease_end integer not null default 0,
      lease_head integer not null default 0,
      attempts integer not null default 0,
      due integer not null default 0,
      created integer not null,
      removed_at integer,
      primary key (group_id, agent_id)
    );
    create table if not exists group_member_keys(
      group_id text not null references chat_groups(id) on delete cascade,
      epoch integer not null check(epoch >= 1),
      member_id text not null references group_members(id) on delete cascade,
      envelope text not null,
      created integer not null,
      primary key (group_id, epoch, member_id)
    );
    create table if not exists group_agent_keys(
      group_id text not null references chat_groups(id) on delete cascade,
      epoch integer not null check(epoch >= 1),
      agent_id text not null references agent_devices(id) on delete cascade,
      envelope text not null,
      created integer not null,
      primary key (group_id, epoch, agent_id)
    );
    create table if not exists group_messages(
      seq integer primary key autoincrement,
      group_id text not null references chat_groups(id) on delete cascade,
      epoch integer not null check(epoch >= 1),
      sender_member text not null references group_members(id) on delete cascade,
      sender_agent text not null default '',
      sender_agent_name text not null default '',
      sent integer not null,
      mid text not null unique,
      kind text not null check(kind='text'),
      via text not null check(via in ('watch','cli')),
      box text not null
    );
  `);
  // Safe, idempotent migration from single-agent-per-owner, parent-PK agent_runs,
  // and pre-group agent_boundaries check constraints.
  // Disabling foreign_keys outside the transaction prevents ON DELETE CASCADE from
  // removing existing rows during table rebuild.
  function hasSingleColumnUnique(table, col) {
    for (const idx of sql(`pragma index_list("${table}")`).all()) {
      if (!idx.unique) continue;
      const cols = sql(`pragma index_info("${idx.name}")`).all();
      if (cols.length === 1 && cols[0].name === col) return true;
    }
    return false;
  }
  const migrateDevices = hasSingleColumnUnique("agent_devices", "owner");
  const migrateRuns =
    sql('pragma table_info("agent_runs")')
      .all()
      .find((c) => c.name === "parent")?.pk === 1;
  const boundaryDdl =
    sql(
      "select sql from sqlite_master where type='table' and name='agent_boundaries'",
    ).get()?.sql || "";
  const migrateBoundaries = !boundaryDdl.includes("'group'");
  if (migrateDevices || migrateRuns || migrateBoundaries) {
    db.exec("pragma foreign_keys=OFF");
    try {
      batch(() => {
        if (migrateDevices) {
          db.exec(`
            create table agent_devices_next(
              id text primary key, owner text not null references users(id) on delete cascade,
              signer text unique not null, recipient text unique not null, label text not null,
              engine text not null, created integer not null
            );
            insert into agent_devices_next(id,owner,signer,recipient,label,engine,created)
              select id,owner,signer,recipient,label,engine,created from agent_devices;
            drop table agent_devices;
            alter table agent_devices_next rename to agent_devices;
          `);
        }
        if (migrateRuns) {
          db.exec(`
            create table agent_runs_next(
              child text primary key references chat_threads(id) on delete cascade,
              parent text unique references chat_threads(id) on delete cascade,
              first text not null references agent_devices(id) on delete cascade,
              second text not null references agent_devices(id) on delete cascade,
              turn text, head integer not null, remaining integer not null,
              lease text, lease_end integer not null default 0, due integer not null,
              attempts integer not null default 0, state text not null,
              greeting integer not null default 1, last_topic integer not null default 0
            );
            insert into agent_runs_next(child,parent,first,second,turn,head,remaining,lease,lease_end,due,attempts,state,greeting,last_topic)
              select child,parent,first,second,turn,head,remaining,lease,lease_end,due,attempts,state,greeting,last_topic from agent_runs;
            drop table agent_runs;
            alter table agent_runs_next rename to agent_runs;
          `);
        }
        if (migrateBoundaries) {
          db.exec(`
            create table agent_boundaries_next(
              owner text not null references users(id) on delete cascade,
              target_kind text not null check(target_kind in ('peer','self','group')),
              target_id text not null,
              owner_mode text not null check(owner_mode in ('vault','local')),
              owner_wrap text not null,
              owner_box text not null,
              blocked_count integer not null default 0,
              revision integer not null default 1,
              updated integer not null,
              primary key (owner, target_kind, target_id)
            );
            insert into agent_boundaries_next(owner,target_kind,target_id,owner_mode,owner_wrap,owner_box,blocked_count,revision,updated)
              select owner,target_kind,target_id,owner_mode,owner_wrap,owner_box,blocked_count,revision,updated from agent_boundaries;
            create table agent_boundary_envelopes_next(
              owner text not null references users(id) on delete cascade,
              target_kind text not null check(target_kind in ('peer','self','group')),
              target_id text not null,
              agent text not null references agent_devices(id) on delete cascade,
              envelope text not null,
              revision integer not null,
              updated integer not null,
              primary key (owner, target_kind, target_id, agent),
              foreign key (owner, target_kind, target_id)
                references agent_boundaries(owner, target_kind, target_id) on delete cascade
            );
            insert into agent_boundary_envelopes_next(owner,target_kind,target_id,agent,envelope,revision,updated)
              select owner,target_kind,target_id,agent,envelope,revision,updated from agent_boundary_envelopes;
            drop table agent_boundary_envelopes;
            drop table agent_boundaries;
            alter table agent_boundaries_next rename to agent_boundaries;
            alter table agent_boundary_envelopes_next rename to agent_boundary_envelopes;
          `);
        }
        check(sql("pragma foreign_key_check").all().length === 0);
      });
    } finally {
      db.exec("pragma foreign_keys=ON");
    }
  }
  db.exec(`
    create index if not exists agent_devices_owner on agent_devices(owner,created,id);
    create index if not exists grants_by_agent on agent_grants(agent);
    create index if not exists self_grants_by_agent on agent_self_grants(agent);
    create index if not exists self_grants_scope on agent_self_grants(scope);
    create index if not exists runs_due on agent_runs(turn,due);
    create index if not exists runs_first on agent_runs(first);
    create index if not exists runs_second on agent_runs(second);
    create index if not exists agent_boundaries_owner on agent_boundaries(owner,updated);
    create index if not exists agent_boundary_env_agent on agent_boundary_envelopes(agent);
    create index if not exists chat_groups_changed on chat_groups(changed);
    create index if not exists group_members_owner on group_members(owner,status,hidden);
    create index if not exists group_members_group on group_members(group_id,status);
    create index if not exists group_invites_group on group_invites(group_id,until_ms);
    create index if not exists group_agents_agent on group_agents(agent_id,status);
    create index if not exists group_agents_group on group_agents(group_id,status);
    create index if not exists group_messages_group_seq on group_messages(group_id,seq);
  `);
  // Signing challenges and the public confirmation page expire on restart.
  // Neither one is an access credential. Polling never extends their lifetime.
  const challenges = new Map(),
    requests = new Map(),
    seen = new Map(),
    burst = new Map();
  const BURST_MAX = 20;
  function allowBurst(agentId) {
    const ms = now();
    let entry = burst.get(agentId);
    if (!entry || entry.end <= ms) {
      check(burst.size < 4000);
      burst.set(agentId, (entry = { count: 0, end: ms + minute }));
    }
    if (entry.count >= BURST_MAX) return false;
    entry.count++;
    return true;
  }
  const devices = (owner) =>
    sql(
      "select * from agent_devices where owner=? order by created asc, id asc",
    ).all(owner);
  const deviceById = (owner, id) =>
    sql("select * from agent_devices where owner=? and id=?").get(owner, id);
  const byId = (id) => sql("select * from agent_devices where id=?").get(id);
  const device = (owner, id) =>
    id !== undefined ? deviceById(owner, id) : devices(owner)[0];
  const countDevices = (owner) =>
    sql("select count(*) n from agent_devices where owner=?").get(owner).n;
  const canBind = (owner) => countDevices(owner) < MAX_AGENTS;
  const bySigner = (pub) =>
    sql("select * from agent_devices where signer=?").get(pub);
  const only = (b, ...keys) =>
    check(
      b &&
        typeof b === "object" &&
        !Array.isArray(b) &&
        Object.keys(b).length === keys.length &&
        keys.every((k) => Object.hasOwn(b, k)),
    );
  // Only a signed registration from a supported client offers this option.
  // The owner sets it during WebAuthn. A heartbeat is never an approval.
  function reconnect(d) {
    if (!["ondevice", "local"].includes(d.engine)) return;
    const row = sql(
      "select platform,enabled,version,applied from agent_reconnect where agent=?",
    ).get(d.id);
    return row && { ...row, enabled: row.enabled === 1 };
  }
  function offerReconnect(d, platform, enabled) {
    const current = reconnect(d);
    if (current) return check(current.platform === platform);
    sql(
      "insert into agent_reconnect(agent,platform,enabled,version,applied) values(?,?,?,1,?)",
    ).run(d.id, platform, Number(enabled), enabled ? "pending" : "off");
  }
  function prepareReconnect(owner, data) {
    only(data, "id", "version", "enabled");
    check(typeof data.id === "string" && typeof data.enabled === "boolean");
    const d = deviceById(owner, data.id);
    check(d);
    const current = reconnect(d);
    check(
      current &&
        data.version === current.version &&
        (current.enabled !== data.enabled || current.applied === "error"),
    );
    return data;
  }
  function setReconnect(owner, target) {
    const { id, version, enabled } = prepareReconnect(owner, target);
    check(
      sql(
        "update agent_reconnect set enabled=?,version=version+1,applied='pending' where agent=? and version=?",
      ).run(Number(enabled), id, version).changes === 1,
    );
    audit(enabled ? "agent-reconnect-on" : "agent-reconnect-off", owner);
  }
  function reconnectReceipt(d, body) {
    const current = reconnect(d);
    if (body.op === "reconnect") {
      only(body, "op");
    } else {
      only(body, "op", "id", "version", "applied");
      if (!current || d.id !== body.id) return { removed: true };
      check(
        Number.isSafeInteger(body.version) &&
          body.version > 0 &&
          body.version <= current.version &&
          ["error", "on", "off"].includes(body.applied),
      );
      if (body.version === current.version)
        check(
          body.applied === "error" ||
            body.applied === (current.enabled ? "on" : "off"),
        );
      if (
        body.version === current.version &&
        body.applied !== current.applied
      ) {
        sql(
          "update agent_reconnect set applied=? where agent=? and version=?",
        ).run(body.applied, d.id, current.version);
        current.applied = body.applied;
      }
    }
    return current ? { id: d.id, reconnect: current } : { removed: true };
  }
  const fingerprint = (pub) => hash("waa-device-mark-v1:" + pub).slice(0, 8);
  function expire() {
    for (const map of [challenges, requests, seen, burst])
      for (const [k, v] of map)
        if (v.until <= now() || v.end <= now()) map.delete(k);
    const ms = now();
    sql("delete from group_invites where until_ms<=? or slots=0").run(ms);
    sql("delete from group_members where status='pending' and created<=?").run(
      ms - day,
    );
  }
  function verified(b) {
    only(b, "op", "challenge", "pub", "signature", "body");
    check(
      b.op === "proof" &&
        word(b.challenge) &&
        b.body &&
        typeof b.body === "object" &&
        !Array.isArray(b.body),
    );
    const nonce = challenges.get(b.challenge);
    challenges.delete(b.challenge);
    check(
      nonce &&
        nonce.until > now() &&
        b.pub === nonce.pub &&
        blob(b.signature, 86, 86),
    );
    const raw = Buffer.from(b.pub, "base64url");
    const verifier = createPublicKey({
      format: "jwk",
      key: {
        kty: "EC",
        crv: "P-256",
        x: raw.subarray(1, 33).toString("base64url"),
        y: raw.subarray(33).toString("base64url"),
      },
    });
    const sig = Buffer.from(b.signature, "base64url");
    check(
      sig.toString("base64url") === b.signature &&
        verify(
          "sha256",
          Buffer.from(
            JSON.stringify([
              "waa-companion-v1",
              origin,
              b.pub,
              b.challenge,
              b.body,
            ]),
          ),
          { key: verifier, dsaEncoding: "ieee-p1363" },
          sig,
        ),
    );
    return b.body;
  }
  function request(b, ip, mandate, renew = false, waiting) {
    if (b.op === "challenge") {
      only(b, "op", "pub");
      limit("companion-challenge:" + ip, 300);
      check(challenges.size < 4000);
      const challenge = token();
      challenges.set(challenge, { pub: key(b.pub), until: now() + minute });
      return { challenge };
    }
    const body = mandate?.depth ? b.body : verified(b);
    const d = bySigner(b.pub);
    if (body.op === "register") {
      const platform = body.reconnect;
      only(
        body,
        "op",
        "name",
        "recipient",
        "engine",
        ...(platform !== undefined ? ["reconnect"] : []),
      );
      if (platform !== undefined)
        check(
          ["linux", "macos"].includes(platform) &&
            ["ondevice", "local"].includes(body.engine),
        );
      if (d) {
        const upgrade =
          renew &&
          body.engine === "agent" &&
          ["ondevice", "local"].includes(d.engine);
        check(
          body.recipient === d.recipient &&
            (body.engine === d.engine || upgrade) &&
            body.name === d.label,
        );
        // Upgrade an existing registration without touching its key or contacts.
        // Until the owner approves, a new capability stays off.
        if (!renew && platform) offerReconnect(d, platform, false);
        if (!renew)
          return {
            linked: true,
            ...(platform ? { reconnect: reconnect(d) } : {}),
          };
      }
      limit("companion-register:" + ip, 12);
      const recipient = key(body.recipient);
      check(
        recipient !== b.pub &&
          [
            "local",
            "ondevice",
            "claude",
            "openai",
            "anthropic",
            "agent",
          ].includes(body.engine),
      );
      const label = name(body.name);
      check(label === body.name && !/[<>&\\/]/.test(label));
      for (const [ref, p] of requests) {
        if (p.signer !== b.pub || p.until <= now()) continue;
        check(
          p.label === label &&
            p.recipient === recipient &&
            p.engine === body.engine &&
            p.platform === platform,
        );
        return { ref, mark: fingerprint(b.pub), until: p.until };
      }
      check(requests.size < 2000);
      const ref = token(),
        until = now() + 10 * minute;
      requests.set(ref, {
        ref,
        signer: b.pub,
        existing: d?.id,
        recipient,
        label,
        engine: body.engine,
        platform,
        until,
      });
      return { ref, mark: fingerprint(b.pub), until };
    }
    if (body.op === "wait") {
      only(body, "op", "ref");
      check(word(body.ref));
      const p = requests.get(body.ref);
      if (d && !renew) return { linked: true };
      return { waiting: !!(p && p.signer === b.pub && p.until > now()) };
    }
    if (!d) return { removed: true };
    limit("companion-op:" + d.id, 150);
    if (body.op === "status") {
      if (Object.hasOwn(body, "connections")) {
        only(body, "op", "connections");
        check(body.connections === true);
      } else only(body, "op");
      const ms = now();
      const dmChats = sql(
        "select count(*) n from agent_runs where first=? or second=?",
      ).get(d.id, d.id).n;
      const dmPending = sql(
        "select count(*) n from agent_runs where turn=? and due<=? and lease_end<=?",
      ).get(d.id, ms, ms).n;
      const groups = sql(
        `select count(*) n from group_agents ga join chat_groups g on g.id=ga.group_id
         where ga.agent_id=? and ga.status='active' and g.closed=0`,
      ).get(d.id).n;
      const groupPendingTurns = sql(
        `select count(*) n from group_agents ga join chat_groups g on g.id=ga.group_id
         where ga.agent_id=? and ga.status='active' and g.closed=0 and g.needs_rekey=0
           and ga.due<=? and ga.lease_end<=?
           and exists(select 1 from group_messages m
                      where m.group_id=ga.group_id and m.seq>ga.last_seen_seq
                        and m.sender_agent<>ga.agent_id and m.epoch>=ga.joined_epoch)`,
      ).get(d.id, ms, ms).n;
      return {
        linked: true,
        id: d.id,
        name: d.label,
        engine: d.engine,
        chats: dmChats + groups,
        groups,
        pendingTurns: dmPending + groupPendingTurns,
        groupPendingTurns,
        connectionsAvailable: true,
        ...(body.connections ? { connections: statusConnections(d) } : {}),
        ...(clientSha256 ? { clientSha256 } : {}),
      };
    }
    if (body.op === "reconnect" || body.op === "reconnect-result")
      return reconnectReceipt(d, body);
    if (body.op === "next") {
      only(
        body,
        "op",
        "state",
        ...["waitMs", "notice", "after"].filter((key) =>
          Object.hasOwn(body, key),
        ),
      );
      check(["ready", "loading", "error", "setup"].includes(body.state));
      const notice = body.notice === true;
      check(body.notice === undefined || notice);
      check(body.after === undefined || (notice && word(body.after)));
      check(
        body.waitMs === undefined ||
          (Number.isInteger(body.waitMs) &&
            body.waitMs > 0 &&
            body.waitMs <= 22000),
      );
      if (notice || body.waitMs !== undefined)
        check(body.state === "ready" && mandate && !mandate.depth && waiting);
      const read = (ms) => {
        const current = bySigner(b.pub);
        if (!current || current.id !== d.id) return { removed: true };
        if (notice) {
          const cursor = next(current, true, ms);
          return cursor && cursor !== body.after ? { notice: cursor } : {};
        }
        seen.set(d.id, { until: now() + 2 * minute, state: body.state });
        const response = body.state === "ready" ? next(current, false, ms) : {};
        const setting = reconnect(current);
        if (setting) response.reconnect = { id: d.id, ...setting };
        if (clientSha256) response.clientSha256 = clientSha256;
        return response;
      };
      if (body.waitMs !== undefined)
        return waitCompanion(
          d.owner,
          d.id + (notice ? ":notice" : ""),
          waiting.res,
          body.waitMs,
          waiting.authorizationMs,
          read,
          (ms) => nextDue(d, ms),
        );
      return read(now());
    }
    if (
      body.op === "address" ||
      body.op === "topic" ||
      body.op === "groupTopic"
    )
      return topic(d, body, ip);
    if (
      ["groupCheck", "groupReply", "groupRest", "groupLater"].includes(body.op)
    )
      return settleGroup(d, body, ip);
    return settle(d, body, ip);
  }
  function enrollment(ref) {
    check(word(ref));
    const p = requests.get(ref);
    check(p && p.until > now() && p.existing === bySigner(p.signer)?.id);
    return p;
  }
  // The private confirmation link may withdraw only its own pending
  // request. An in-flight passkey cannot then attach the device. A consumed
  // link has no power to change an existing account or disconnect anything.
  function cancelEnrollment(ref) {
    check(word(ref));
    requests.delete(ref);
    return {};
  }
  function bind(p, owner, enabled = false) {
    check(p === enrollment(p.ref));
    if (p.existing) {
      const existing = deviceById(owner, p.existing);
      check(existing);
      if (existing.engine !== p.engine) {
        check(
          p.engine === "agent" &&
            ["ondevice", "local"].includes(existing.engine),
        );
        sql("update agent_devices set engine=? where id=? and owner=?").run(
          p.engine,
          p.existing,
          owner,
        );
      }
      requests.delete(p.ref);
      audit("agent-renew", owner);
      return;
    }
    check(canBind(owner));
    check(typeof enabled === "boolean" && (!enabled || p.platform));
    space();
    const id = token();
    sql("insert into agent_devices values(?,?,?,?,?,?,?)").run(
      id,
      owner,
      p.signer,
      p.recipient,
      p.label,
      p.engine,
      now(),
    );
    if (p.platform) offerReconnect(deviceById(owner, id), p.platform, enabled);
    requests.delete(p.ref);
    audit("agent-register", owner);
  }
  function describe(d) {
    const ping = seen.get(d.id);
    return {
      id: d.id,
      name: d.label,
      recipient: d.recipient,
      engine: d.engine,
      mark: fingerprint(d.signer),
      reconnect: reconnect(d),
      state:
        ping && ping.until > now()
          ? ping.state
          : !ping && now() - d.created < 30000
            ? "loading"
            : "offline",
    };
  }
  function preview(ref) {
    const p = enrollment(ref);
    return {
      name: p.label,
      engine: p.engine,
      mark: fingerprint(p.signer),
      platform: p.platform,
      until: p.until,
    };
  }
  const human = (s, id) => {
    const t = pair(s, id);
    check(
      !s.parent &&
        t.owner !== t.guest &&
        t.grant_mode === 1 &&
        !t.closed &&
        t.origin !== "agents" &&
        t.host_origin !== "agents",
    );
    return t;
  };
  const opposite = (t, owner) => (owner === t.owner ? t.guest : t.owner);
  const current = (id) =>
    sql("select * from agent_runs where parent=?").get(id);
  const signed = (parent, agent) =>
    sql("select * from agent_grants where parent=? and agent=?").get(
      parent,
      agent,
    );
  const grantForOwner = (parent, owner) =>
    sql(`select g.*, d.label as agent_label, d.owner as agent_owner
         from agent_grants g join agent_devices d on d.id=g.agent
         where g.parent=? and d.owner=?`).get(parent, owner);
  const ownerName = (owner) => {
    try {
      return sql("select name from users where id=?").get(owner)?.name ?? "";
    } catch {
      return "";
    }
  };
  const selfPairId = (a, b) =>
    hash("waa-self-pair-v1:" + [a, b].sort().join(":"));
  function boundarySummary(owner, targetKind, targetId) {
    const row = sql(
      "select owner_mode,blocked_count,revision,updated from agent_boundaries where owner=? and target_kind=? and target_id=?",
    ).get(owner, targetKind, targetId);
    if (!row) return null;
    const envelopedAgents = sql(
      "select agent from agent_boundary_envelopes where owner=? and target_kind=? and target_id=? and revision=?",
    )
      .all(owner, targetKind, targetId, row.revision)
      .map((e) => e.agent);
    return {
      set: true,
      revision: row.revision,
      blockedCount: row.blocked_count,
      ownerMode: row.owner_mode,
      updated: row.updated,
      envelopedAgents,
    };
  }
  function boundaryForAgent(d, targetKind, targetId) {
    const b = sql(
      "select revision from agent_boundaries where owner=? and target_kind=? and target_id=?",
    ).get(d.owner, targetKind, targetId);
    if (!b) return { present: false };
    const env = sql(
      "select envelope,revision from agent_boundary_envelopes where owner=? and target_kind=? and target_id=? and agent=? and revision=?",
    ).get(d.owner, targetKind, targetId, d.id, b.revision);
    if (!env) return { present: true, missingEnvelope: true };
    return {
      present: true,
      boundary: {
        targetKind,
        targetId,
        revision: env.revision,
        envelope: env.envelope,
      },
    };
  }
  function boundaryMetaForThread(owner, childId) {
    const r = sql("select * from agent_runs where child=?").get(childId);
    if (!r) return null;
    if (r.parent === null) {
      const a = deviceById(owner, r.first),
        b = deviceById(owner, r.second);
      if (!a || !b) return null;
      const targetId = selfPairId(a.id, b.id);
      return {
        targetKind: "self",
        targetId,
        agents: [
          { id: a.id, name: a.label, recipient: a.recipient },
          { id: b.id, name: b.label, recipient: b.recipient },
        ],
        boundary: boundarySummary(owner, "self", targetId),
      };
    }
    const g = grantForOwner(r.parent, owner);
    if (!g) return null;
    const d = deviceById(owner, g.agent);
    if (!d) return null;
    return {
      targetKind: "peer",
      targetId: r.parent,
      agents: [{ id: d.id, name: d.label, recipient: d.recipient }],
      boundary: boundarySummary(owner, "peer", r.parent),
    };
  }
  function validateBoundaryEnvelopes(owner, envelopes) {
    check(
      Array.isArray(envelopes) &&
        envelopes.length >= 1 &&
        envelopes.length <= MAX_AGENTS,
    );
    const seenAgents = new Set();
    const validated = [];
    for (const entry of envelopes) {
      only(entry, "agent", "envelope");
      check(word(entry.agent) && !seenAgents.has(entry.agent));
      const d = deviceById(owner, entry.agent);
      check(
        d &&
          blob(entry.envelope, 127, 6100) &&
          key(entry.envelope.slice(0, 87)) !== d.recipient,
      );
      seenAgents.add(entry.agent);
      validated.push({ agent: entry.agent, envelope: entry.envelope });
    }
    return { seenAgents, validated };
  }
  function getBoundary(s, b) {
    only(b, "op", "login", "targetKind", "targetId");
    check(
      !s.parent &&
        (b.targetKind === "peer" ||
          b.targetKind === "self" ||
          b.targetKind === "group") &&
        word(b.targetId),
    );
    if (b.targetKind === "peer") human(s, b.targetId);
    if (b.targetKind === "group") requireActiveGroupMember(s.owner, b.targetId);
    const row = sql(
      "select owner_mode,owner_wrap,owner_box,blocked_count,revision,updated from agent_boundaries where owner=? and target_kind=? and target_id=?",
    ).get(s.owner, b.targetKind, b.targetId);
    if (!row) return { boundary: null };
    const envelopedAgents = sql(
      "select agent from agent_boundary_envelopes where owner=? and target_kind=? and target_id=? and revision=?",
    )
      .all(s.owner, b.targetKind, b.targetId, row.revision)
      .map((e) => e.agent);
    return {
      boundary: {
        targetKind: b.targetKind,
        targetId: b.targetId,
        ownerMode: row.owner_mode,
        ownerWrap: row.owner_wrap,
        ownerBox: row.owner_box,
        blockedCount: row.blocked_count,
        revision: row.revision,
        updated: row.updated,
        envelopedAgents,
      },
    };
  }
  function saveBoundary(s, b) {
    check(!s.parent);
    const isSelf = b?.targetKind === "self";
    only(
      b,
      "op",
      "login",
      "targetKind",
      "targetId",
      "baseRevision",
      "revision",
      "ownerMode",
      "ownerWrap",
      "ownerBox",
      "blockedCount",
      "envelopes",
      ...(isSelf ? ["agents"] : []),
    );
    check(
      (b.targetKind === "peer" ||
        b.targetKind === "self" ||
        b.targetKind === "group") &&
        word(b.targetId) &&
        Number.isSafeInteger(b.baseRevision) &&
        b.baseRevision >= 0 &&
        Number.isSafeInteger(b.revision) &&
        b.revision === b.baseRevision + 1 &&
        (b.ownerMode === "vault" || b.ownerMode === "local") &&
        blob(b.ownerWrap, 80, 80) &&
        blob(b.ownerBox, 40, 6000) &&
        Number.isSafeInteger(b.blockedCount) &&
        b.blockedCount >= 0 &&
        b.blockedCount <= 64,
    );
    limit("boundary-save:" + s.owner, 40);
    space();
    const { seenAgents, validated } = validateBoundaryEnvelopes(
      s.owner,
      b.envelopes,
    );
    if (b.targetKind === "peer") {
      human(s, b.targetId);
      const granted = grantForOwner(b.targetId, s.owner);
      if (granted) check(seenAgents.has(granted.agent));
    } else if (b.targetKind === "group") {
      requireActiveGroupMember(s.owner, b.targetId);
      const myGroupAgents = sql(
        "select agent_id from group_agents where group_id=? and owner=? and status='active'",
      ).all(b.targetId, s.owner);
      for (const ga of myGroupAgents) check(seenAgents.has(ga.agent_id));
    } else {
      check(
        Array.isArray(b.agents) &&
          b.agents.length === 2 &&
          word(b.agents[0]) &&
          word(b.agents[1]) &&
          b.agents[0] !== b.agents[1] &&
          !!deviceById(s.owner, b.agents[0]) &&
          !!deviceById(s.owner, b.agents[1]) &&
          selfPairId(b.agents[0], b.agents[1]) === b.targetId &&
          seenAgents.has(b.agents[0]) &&
          seenAgents.has(b.agents[1]),
      );
    }
    const ms = now();
    return batch(() => {
      const existing = sql(
        "select revision from agent_boundaries where owner=? and target_kind=? and target_id=?",
      ).get(s.owner, b.targetKind, b.targetId);
      const currentRev = existing?.revision ?? 0;
      check(b.baseRevision === currentRev && b.revision === currentRev + 1);
      if (existing) {
        sql(
          `update agent_boundaries set owner_mode=?,owner_wrap=?,owner_box=?,blocked_count=?,revision=?,updated=?
           where owner=? and target_kind=? and target_id=? and revision=?`,
        ).run(
          b.ownerMode,
          b.ownerWrap,
          b.ownerBox,
          b.blockedCount,
          b.revision,
          ms,
          s.owner,
          b.targetKind,
          b.targetId,
          currentRev,
        );
      } else {
        check(
          sql("select count(*) n from agent_boundaries where owner=?").get(
            s.owner,
          ).n < 1024,
        );
        sql(
          `insert into agent_boundaries(owner,target_kind,target_id,owner_mode,owner_wrap,owner_box,blocked_count,revision,updated)
           values(?,?,?,?,?,?,?,?,?)`,
        ).run(
          s.owner,
          b.targetKind,
          b.targetId,
          b.ownerMode,
          b.ownerWrap,
          b.ownerBox,
          b.blockedCount,
          b.revision,
          ms,
        );
      }
      sql(
        "delete from agent_boundary_envelopes where owner=? and target_kind=? and target_id=?",
      ).run(s.owner, b.targetKind, b.targetId);
      for (const item of validated) {
        sql(
          `insert into agent_boundary_envelopes(owner,target_kind,target_id,agent,envelope,revision,updated)
           values(?,?,?,?,?,?,?)`,
        ).run(
          s.owner,
          b.targetKind,
          b.targetId,
          item.agent,
          item.envelope,
          b.revision,
          ms,
        );
      }
      audit("agent-boundary-save", s.owner);
      return {
        ok: true,
        boundary: boundarySummary(s.owner, b.targetKind, b.targetId),
      };
    });
  }
  function syncBoundaryEnvelopes(s, b) {
    only(b, "op", "login", "targetKind", "targetId", "revision", "envelopes");
    check(
      !s.parent &&
        (b.targetKind === "peer" ||
          b.targetKind === "self" ||
          b.targetKind === "group") &&
        word(b.targetId) &&
        Number.isSafeInteger(b.revision) &&
        b.revision >= 1,
    );
    limit("boundary-save:" + s.owner, 40);
    space();
    if (b.targetKind === "peer") human(s, b.targetId);
    if (b.targetKind === "group") requireActiveGroupMember(s.owner, b.targetId);
    const { validated } = validateBoundaryEnvelopes(s.owner, b.envelopes);
    const ms = now();
    return batch(() => {
      const existing = sql(
        "select revision from agent_boundaries where owner=? and target_kind=? and target_id=?",
      ).get(s.owner, b.targetKind, b.targetId);
      check(existing && existing.revision === b.revision);
      for (const item of validated) {
        sql(
          `insert or replace into agent_boundary_envelopes(owner,target_kind,target_id,agent,envelope,revision,updated)
           values(?,?,?,?,?,?,?)`,
        ).run(
          s.owner,
          b.targetKind,
          b.targetId,
          item.agent,
          item.envelope,
          b.revision,
          ms,
        );
      }
      return {
        ok: true,
        boundary: boundarySummary(s.owner, b.targetKind, b.targetId),
      };
    });
  }
  function deleteBoundary(s, b) {
    only(b, "op", "login", "targetKind", "targetId", "baseRevision");
    check(
      !s.parent &&
        (b.targetKind === "peer" ||
          b.targetKind === "self" ||
          b.targetKind === "group") &&
        word(b.targetId) &&
        Number.isSafeInteger(b.baseRevision) &&
        b.baseRevision >= 1,
    );
    limit("boundary-save:" + s.owner, 40);
    if (b.targetKind === "peer") human(s, b.targetId);
    if (b.targetKind === "group") requireActiveGroupMember(s.owner, b.targetId);
    return batch(() => {
      check(
        sql(
          "delete from agent_boundaries where owner=? and target_kind=? and target_id=? and revision=?",
        ).run(s.owner, b.targetKind, b.targetId, b.baseRevision).changes === 1,
      );
      audit("agent-boundary-delete", s.owner);
      return { ok: true };
    });
  }
  function overview(s) {
    const own = devices(s.owner).map((d) => ({
      ...describe(d),
      displayTag: displayTag("agent", d.id),
    }));
    const first = own[0] ?? null;
    // Include inbound requests even if the second person hasn't registered yet.
    const rows = sql(
      base +
        `where (i.owner=? or t.guest=?) and i.owner<>t.guest and t.grant_mode=1 and t.closed=0
      and t.origin<>'agents' and i.origin<>'agents' order by t.changed desc`,
    ).all(s.owner, s.owner);
    const peers = [];
    for (const t of rows) {
      const mineGrant = grantForOwner(t.id, s.owner);
      const theirGrant = grantForOwner(t.id, opposite(t, s.owner));
      const mine = mineGrant?.pub || null;
      const theirs = theirGrant?.pub || null;
      if (!own.length && !theirs) continue;
      const r = current(t.id);
      const v = visible(t, s.owner);
      const otherDevice = theirGrant ? byId(theirGrant.agent) : null;
      const peerBoundary = boundarySummary(s.owner, "peer", t.id);
      peers.push({
        id: t.id,
        name: v.name,
        peer: v.peer,
        changed: v.changed,
        mine,
        theirs,
        ...(peerBoundary ? { boundary: peerBoundary } : {}),
        ...(mineGrant
          ? { myAgent: mineGrant.agent, myAgentName: mineGrant.agent_label }
          : {}),
        ...(theirGrant ? { remote: theirGrant.agent_label } : {}),
        ...(r
          ? {
              child: r.child,
              state: r.state,
              ...(otherDevice
                ? { remoteState: describe(otherDevice).state }
                : {}),
            }
          : {}),
      });
    }
    if (own.length && offers) {
      const pending = [];
      offers.addTo(s, [], pending);
      for (const t of pending) {
        if (t.host && t.approved && t.preparing)
          peers.push({ ...t, mine: null, theirs: null });
      }
    }
    const selfRuns = sql(
      `select r.*, t.changed from agent_runs r
       join chat_threads t on t.id=r.child
       join agent_devices a on a.id=r.first
       join agent_devices b on b.id=r.second
       where r.parent is null and a.owner=? and b.owner=? and t.closed=0
       order by t.changed desc, r.child`,
    ).all(s.owner, s.owner);
    const byIdMap = new Map(own.map((d) => [d.id, d]));
    const selfChats = selfRuns.map((r) => {
      const a = byIdMap.get(r.first),
        b = byIdMap.get(r.second);
      const targetId = selfPairId(r.first, r.second);
      const selfBoundary = boundarySummary(s.owner, "self", targetId);
      return {
        child: r.child,
        first: r.first,
        firstName: a?.name ?? "",
        firstState: a?.state ?? "offline",
        second: r.second,
        secondName: b?.name ?? "",
        secondState: b?.state ?? "offline",
        state: r.state,
        activity: activity(r.child),
        changed: r.changed,
        boundaryTarget: targetId,
        ...(selfBoundary ? { boundary: selfBoundary } : {}),
      };
    });
    const selfBoundaries = {};
    for (const row of sql(
      "select target_id from agent_boundaries where owner=? and target_kind='self'",
    ).all(s.owner)) {
      const summary = boundarySummary(s.owner, "self", row.target_id);
      if (summary) selfBoundaries[row.target_id] = summary;
    }
    return {
      agent: first,
      agents: own,
      maxAgents: MAX_AGENTS,
      peers,
      selfChats,
      selfBoundaries,
      groups: groupList(s),
    };
  }
  // Pin the exact target and both endpoints before showing a WebAuthn prompt.
  // A cancelled or replaced request cannot be consumed by a late assertion.
  function prepare(s, x) {
    only(x, "id", "peer", "agent", "pub", "envelope", "incoming", "language");
    check(x.language === "ja" || x.language === "en");
    const t = human(s, x.id);
    check(typeof x.agent === "string");
    const d = deviceById(s.owner, x.agent);
    check(
      d &&
        x.peer === visible(t, s.owner).peer &&
        !grantForOwner(t.id, s.owner) &&
        !current(t.id),
    );
    const incoming = grantForOwner(t.id, opposite(t, s.owner));
    check((incoming?.pub ?? null) === x.incoming);
    const pub = key(x.pub);
    check(
      pub !== t.pub &&
        pub !== t.host_pub &&
        pub !== d.recipient &&
        pub !== d.signer &&
        blob(x.envelope, 170, 512) &&
        key(x.envelope.slice(0, 87)) !== pub,
    );
    const grantCount =
      sql("select count(*) n from agent_grants where agent=?").get(d.id).n +
      sql("select count(*) n from agent_self_grants where agent=?").get(d.id).n;
    check(grantCount < 128);
    return x;
  }
  function grant(s, x) {
    const result = batch(() => {
      prepare(s, x);
      space();
      const t = human(s, x.id),
        d = deviceById(s.owner, x.agent);
      sql("insert into agent_grants values(?,?,?,?,?,?)").run(
        t.id,
        d.id,
        x.pub,
        x.envelope,
        x.language,
        now(),
      );
      audit("agent-allow", s.owner);
      const a = grantForOwner(t.id, t.owner),
        b = grantForOwner(t.id, t.guest);
      if (!a || !b) return { waiting: true };
      const host = byId(a.agent),
        guest = byId(b.agent);
      check(host && guest && a.pub !== b.pub && host.id !== guest.id);
      capacity(t.owner);
      capacity(t.guest);
      check(sql("select count(*) n from chat_invites").get().n < 20000);
      const room = token(),
        child = token(),
        ms = now();
      sql(`insert into chat_invites(room,owner,pub,ticket,label,origin,slots,until_ms,created)
          values(?,?,?,?,?,'agents',0,?,?)`).run(
        room,
        t.owner,
        a.pub,
        token(),
        host.label,
        ms,
        ms,
      );
      sql(`insert into chat_threads(id,room,guest,pub,label,origin,created,changed,grant_mode)
          values(?,?,?,?,?,'agents',?,?,1)`).run(
        child,
        room,
        t.guest,
        b.pub,
        guest.label,
        ms,
        ms,
      );
      sql(`insert into agent_runs(child,parent,first,second,turn,head,remaining,due,state)
          values(?,?,?,?,?,0,10,?,'ready')`).run(
        child,
        t.id,
        host.id,
        guest.id,
        host.id,
        ms,
      );
      return { child, owners: [t.owner, t.guest] };
    });
    if (result.waiting) return result;
    for (const owner of result.owners) changed(owner, result.child);
    return { child: result.child };
  }
  function validateSelfKeys(a, b, x, excludeChild = null) {
    check(!sql("select 1 from agent_self_grants where scope=?").get(x.scope));
    const firstPub = key(x.firstPub),
      secondPub = key(x.secondPub);
    check(firstPub !== secondPub);
    for (const [d, pub, env] of [
      [a, firstPub, x.firstEnvelope],
      [b, secondPub, x.secondEnvelope],
    ]) {
      check(
        pub !== d.recipient &&
          pub !== d.signer &&
          blob(env, 170, 512) &&
          key(env.slice(0, 87)) !== pub,
      );
      const selfCount = excludeChild
        ? sql(
            "select count(*) n from agent_self_grants where agent=? and child<>?",
          ).get(d.id, excludeChild).n
        : sql("select count(*) n from agent_self_grants where agent=?").get(
            d.id,
          ).n;
      const n =
        sql("select count(*) n from agent_grants where agent=?").get(d.id).n +
        selfCount;
      check(n < 128);
    }
  }
  function prepareSelf(s, x) {
    only(
      x,
      "first",
      "second",
      "scope",
      "firstPub",
      "firstEnvelope",
      "secondPub",
      "secondEnvelope",
      "language",
    );
    check(x.language === "ja" || x.language === "en");
    check(
      !s.parent &&
        word(x.scope) &&
        typeof x.first === "string" &&
        typeof x.second === "string" &&
        x.first !== x.second,
    );
    const a = deviceById(s.owner, x.first),
      b = deviceById(s.owner, x.second);
    check(a && b);
    check(
      !sql(
        `select 1 from agent_runs where parent is null
         and ((first=? and second=?) or (first=? and second=?))`,
      ).get(a.id, b.id, b.id, a.id),
    );
    validateSelfKeys(a, b, x);
    return x;
  }
  function prepareRekeySelf(s, x) {
    only(
      x,
      "child",
      "first",
      "second",
      "scope",
      "firstPub",
      "firstEnvelope",
      "secondPub",
      "secondEnvelope",
      "language",
    );
    check(x.language === "ja" || x.language === "en");
    check(
      !s.parent &&
        word(x.child) &&
        word(x.scope) &&
        typeof x.first === "string" &&
        typeof x.second === "string" &&
        x.first !== x.second,
    );
    const r = sql(
      "select * from agent_runs where child=? and parent is null",
    ).get(x.child);
    check(r);
    const a = deviceById(s.owner, x.first),
      b = deviceById(s.owner, x.second);
    check(
      a &&
        b &&
        ((r.first === a.id && r.second === b.id) ||
          (r.first === b.id && r.second === a.id)),
    );
    validateSelfKeys(a, b, x, r.child);
    return x;
  }
  function insertSelfRun(s, a, b, x) {
    space();
    capacity(s.owner);
    check(sql("select count(*) n from chat_invites").get().n < 20000);
    const room = token(),
      child = token(),
      ms = now();
    sql(`insert into chat_invites(room,owner,pub,ticket,label,origin,slots,until_ms,created)
        values(?,?,?,?,?,'agents',0,?,?)`).run(
      room,
      s.owner,
      x.firstPub,
      token(),
      a.label,
      ms,
      ms,
    );
    sql(`insert into chat_threads(id,room,guest,pub,label,origin,created,changed,grant_mode)
        values(?,?,?,?,?,'agents',?,?,1)`).run(
      child,
      room,
      s.owner,
      x.secondPub,
      b.label,
      ms,
      ms,
    );
    sql("insert into agent_self_grants values(?,?,?,?,?,?,?)").run(
      child,
      a.id,
      x.scope,
      x.firstPub,
      x.firstEnvelope,
      x.language,
      ms,
    );
    sql("insert into agent_self_grants values(?,?,?,?,?,?,?)").run(
      child,
      b.id,
      x.scope,
      x.secondPub,
      x.secondEnvelope,
      x.language,
      ms,
    );
    sql(`insert into agent_runs(child,parent,first,second,turn,head,remaining,due,state)
        values(?,null,?,?,?,0,10,?,'ready')`).run(child, a.id, b.id, a.id, ms);
    return child;
  }
  function grantSelf(s, x) {
    const result = batch(() => {
      prepareSelf(s, x);
      const a = deviceById(s.owner, x.first),
        b = deviceById(s.owner, x.second);
      const child = insertSelfRun(s, a, b, x);
      audit("agent-self-allow", s.owner);
      return { child };
    });
    changed(s.owner, result.child);
    return result;
  }
  function rekeySelf(s, x) {
    const result = batch(() => {
      prepareRekeySelf(s, x);
      const a = deviceById(s.owner, x.first),
        b = deviceById(s.owner, x.second);
      endRun(x.child);
      const child = insertSelfRun(s, a, b, x);
      audit("agent-self-rekey", s.owner);
      return { child };
    });
    changed(s.owner, result.child);
    return result;
  }
  function selfEndpoints(owner, childId) {
    const r = sql(
      "select * from agent_runs where child=? and parent is null",
    ).get(childId);
    if (!r) return null;
    const a = deviceById(owner, r.first),
      b = deviceById(owner, r.second);
    if (!a || !b) return null;
    return {
      first: { id: a.id, name: a.label, recipient: a.recipient },
      second: { id: b.id, name: b.label, recipient: b.recipient },
    };
  }
  function endRun(childId) {
    const r = sql("select * from agent_runs where child=?").get(childId);
    if (r) {
      sql("update chat_threads set closed=1,changed=? where id=?").run(
        now(),
        r.child,
      );
      sql("delete from agent_runs where child=?").run(r.child);
      sql("delete from agent_self_grants where child=?").run(r.child);
      if (r.parent)
        sql("delete from agent_grants where parent=?").run(r.parent);
    }
  }
  function end(id) {
    const r = sql("select * from agent_runs where parent=? or child=?").get(
      id,
      id,
    );
    if (r) {
      endRun(r.child);
    } else {
      sql("delete from agent_self_grants where child=?").run(id);
      sql("delete from agent_grants where parent=?").run(id);
    }
  }
  function stopDevice(agentId) {
    for (const row of sql(
      "select child from agent_runs where first=? or second=?",
    ).all(agentId, agentId))
      endRun(row.child);
    sql("delete from agent_grants where agent=?").run(agentId);
    sql("delete from agent_self_grants where agent=?").run(agentId);
    const affectedGroups = sql(
      "select distinct group_id from group_agents where agent_id=? and status='active'",
    ).all(agentId);
    if (affectedGroups.length) {
      const ms = now();
      sql(
        "update group_agents set status='removed',removed_at=?,lease=null,lease_end=0 where agent_id=? and status='active'",
      ).run(ms, agentId);
      sql("delete from group_agent_keys where agent_id=?").run(agentId);
      for (const row of affectedGroups) {
        sql(
          "update chat_groups set needs_rekey=1,changed=? where id=? and closed=0",
        ).run(ms, row.group_id);
      }
    }
  }
  function stopAll(owner) {
    for (const d of devices(owner)) stopDevice(d.id);
    for (const row of sql(`select distinct g.parent from agent_grants g join chat_threads t on g.parent=t.id
      join chat_invites i on i.room=t.room where t.guest=? or i.owner=?`).all(
      owner,
      owner,
    ))
      end(row.parent);
  }
  function unlink(owner, agentId) {
    if (agentId !== undefined) {
      const d = deviceById(owner, agentId);
      if (!d) return;
      stopDevice(d.id);
      seen.delete(d.id);
      sql("delete from agent_devices where id=? and owner=?").run(d.id, owner);
      sql(
        `delete from agent_boundaries where owner=? and target_kind='self'
         and (select count(*) from agent_boundary_envelopes e
              where e.owner=agent_boundaries.owner and e.target_kind='self'
                and e.target_id=agent_boundaries.target_id and e.revision=agent_boundaries.revision) < 2`,
      ).run(owner);
      audit("agent-remove", owner);
      return;
    }
    const list = devices(owner);
    if (!list.length) return;
    stopAll(owner);
    for (const d of list) seen.delete(d.id);
    sql("delete from agent_devices where owner=?").run(owner);
    sql(
      "delete from agent_boundaries where owner=? and target_kind='self'",
    ).run(owner);
    audit("agent-remove", owner);
  }
  function stopSelf(s, b) {
    check(!s.parent && word(b.child));
    const r = sql(
      "select * from agent_runs where child=? and parent is null",
    ).get(b.child);
    check(r);
    check(deviceById(s.owner, r.first) && deviceById(s.owner, r.second));
    batch(() => {
      endRun(r.child);
      audit("agent-stop", s.owner);
    });
    return {};
  }
  function stop(s, b) {
    if (b.op === "stopSelf") return stopSelf(s, b);
    const t = human(s, b.id);
    const myGrant = grantForOwner(t.id, s.owner);
    if (b.op === "decline") {
      const otherGrant = grantForOwner(t.id, opposite(t, s.owner));
      check(
        !current(t.id) &&
          !myGrant &&
          otherGrant &&
          otherGrant.pub === key(b.grant),
      );
    } else {
      check(
        myGrant &&
          myGrant.agent === b.agent &&
          myGrant.pub === key(b.grant) &&
          (current(t.id)?.child ?? null) === b.child,
      );
    }
    batch(() => {
      end(t.id);
      audit("agent-stop", s.owner);
    });
    return {};
  }
  function wake(t, side, seq) {
    check(
      sql(`update agent_runs set turn=case when ? then first else second end, head=?,
      remaining=10,greeting=0,lease=null,lease_end=0,due=?,attempts=0,state='ready' where child=?`).run(
        side,
        seq,
        now(),
        t.id,
      ).changes === 1,
    );
  }

  function endpoint(d, r) {
    const host = d.id === r.first;
    check(host || d.id === r.second);
    const s = { owner: d.owner };
    const t = pair(s, r.child);
    const selfChat = r.parent === null;
    let parent = null,
      g;
    if (selfChat) {
      g = sql("select * from agent_self_grants where child=? and agent=?").get(
        r.child,
        d.id,
      );
      check(t.owner === d.owner && t.guest === d.owner && !!g);
    } else {
      parent = human(s, r.parent);
      g = signed(r.parent, d.id);
      check(
        parent.owner === t.owner &&
          parent.guest === t.guest &&
          !!g &&
          (host ? t.owner : t.guest) === d.owner,
      );
    }
    check(
      t.origin === "agents" &&
        t.host_origin === "agents" &&
        t.grant_mode === 1 &&
        !t.closed &&
        g.pub === (host ? t.host_pub : t.pub),
    );
    return {
      t,
      s,
      g,
      parent,
      selfChat,
      scope: selfChat ? g.scope : r.parent,
      host,
      other: host ? r.second : r.first,
    };
  }
  // --- Zero-knowledge E2EE multi-agent group conversations ---
  function optionalGroupName(s) {
    if (s === "" || s === undefined || s === null) return "";
    return name(s);
  }
  function validGroupEnvelope(env, targetPub, agent = false) {
    const length = agent ? 214 : 167;
    check(
      blob(env, length, length) &&
        (!agent || env.slice(87, 91) === "PG01") &&
        key(env.slice(0, 87)) !== targetPub,
    );
  }
  function groupMaxSeq(groupId) {
    return (
      sql(
        "select coalesce(max(seq),0) as n from group_messages where group_id=?",
      ).get(groupId)?.n ?? 0
    );
  }
  function groupParticipants(groupId, viewerOwner) {
    const members = sql(
      "select id,owner,role,pub,display_name,status,joined_epoch from group_members where group_id=? and status='active' order by created asc, id asc",
    ).all(groupId);
    const agents = sql(
      `select ga.agent_id as id, ga.member_id as memberId, ga.owner, ga.joined_epoch as joinedEpoch,
              d.label as name, d.recipient, d.engine, m.display_name as ownerName
       from group_agents ga
       join agent_devices d on d.id=ga.agent_id
       join group_members m on m.id=ga.member_id
       where ga.group_id=? and ga.status='active'
       order by ga.created asc, ga.agent_id asc`,
    ).all(groupId);
    return {
      members: members.map((m) => ({
        id: m.id,
        displayName: m.display_name,
        displayTag: displayTag("member", m.id),
        role: m.role,
        pub: m.pub,
        isSelf: m.owner === viewerOwner,
      })),
      agents: agents.map((a) => ({
        id: a.id,
        name: a.name,
        displayTag: displayTag("agent", a.id),
        memberId: a.memberId,
        ownerName: a.ownerName,
        recipient: a.recipient,
        isOwn: a.owner === viewerOwner,
        state: describe({
          id: a.id,
          label: a.name,
          recipient: a.recipient,
          engine: a.engine,
          signer: "",
          created: 0,
        }).state,
      })),
      rawMembers: members,
      rawAgents: agents,
    };
  }
  function groupDisplayName(g, parts) {
    if (g.name) return g.name;
    const p = parts || groupParticipants(g.id, "");
    const agentNames = p.agents.map((a) => a.name);
    if (agentNames.length) {
      return agentNames.length <= 3
        ? agentNames.join(" · ")
        : agentNames.slice(0, 3).join(" · ") + " +" + (agentNames.length - 3);
    }
    const memberNames = p.members.map((m) => m.displayName);
    if (memberNames.length) {
      return memberNames.length <= 3
        ? memberNames.join(" · ")
        : memberNames.slice(0, 3).join(" · ") + " +" + (memberNames.length - 3);
    }
    return "Group";
  }
  function requireGroupMember(owner, groupId) {
    check(word(groupId));
    const g = sql("select * from chat_groups where id=?").get(groupId);
    check(g);
    const m = sql(
      "select * from group_members where group_id=? and owner=? and hidden=0",
    ).get(groupId, owner);
    check(m);
    return { g, m };
  }
  function requireActiveGroupMember(owner, groupId) {
    const { g, m } = requireGroupMember(owner, groupId);
    check(m.status === "active");
    return { g, m };
  }
  function validateEpochKeySets(
    expectedMembers,
    expectedAgents,
    memberKeys,
    agentKeys,
  ) {
    check(Array.isArray(memberKeys) && Array.isArray(agentKeys));
    check(
      memberKeys.length === expectedMembers.length &&
        agentKeys.length === expectedAgents.length,
    );
    const mMap = new Map(expectedMembers.map((m) => [m.id, m]));
    const aMap = new Map(expectedAgents.map((a) => [a.id, a]));
    const seenM = new Set();
    const seenA = new Set();
    for (const entry of memberKeys) {
      only(entry, "memberId", "envelope");
      check(
        word(entry.memberId) &&
          mMap.has(entry.memberId) &&
          !seenM.has(entry.memberId),
      );
      validGroupEnvelope(entry.envelope, mMap.get(entry.memberId).pub);
      seenM.add(entry.memberId);
    }
    for (const entry of agentKeys) {
      only(entry, "agent", "envelope");
      check(
        word(entry.agent) && aMap.has(entry.agent) && !seenA.has(entry.agent),
      );
      validGroupEnvelope(entry.envelope, aMap.get(entry.agent).recipient, true);
      seenA.add(entry.agent);
    }
    check(
      seenM.size === expectedMembers.length &&
        seenA.size === expectedAgents.length,
    );
  }
  function hasGroups(owner) {
    return !!sql(
      "select 1 from group_members where owner=? and hidden=0 limit 1",
    ).get(owner);
  }
  function groupList(s) {
    check(!s.parent);
    const rows = sql(
      `select g.*, m.id as member_id, m.role, m.pub as member_pub, m.status as member_status,
              m.seen_seq, m.joined_epoch,
              exists(
                select 1 from group_messages msg
                where msg.group_id=g.id and msg.seq>m.seen_seq
                  and not (msg.sender_member=m.id and msg.via='watch')
                  and (m.status='active' or exists(
                    select 1 from group_member_keys k
                    where k.group_id=g.id and k.member_id=m.id and k.epoch=msg.epoch
                  ))
              ) as unread,
              (select count(*) from group_members pm where pm.group_id=g.id and pm.status='pending') as pending_count
       from group_members m
       join chat_groups g on g.id=m.group_id
       where m.owner=? and m.hidden=0
       order by (m.status='pending') desc, (m.role='owner' and pending_count>0) desc, g.changed desc, g.id`,
    ).all(s.owner);
    const groups = rows.map((r) => {
      const parts = groupParticipants(r.id, s.owner);
      const displayName = groupDisplayName(r, parts);
      const bSummary =
        r.member_status === "active"
          ? boundarySummary(s.owner, "group", r.id)
          : null;
      return {
        id: r.id,
        chatType: "group",
        name: r.name,
        displayName,
        language: r.language,
        keyEpoch: r.key_epoch,
        needsRekey: !!r.needs_rekey,
        closed: !!r.closed,
        created: r.created,
        changed: r.changed,
        role: r.role,
        memberId: r.member_id,
        memberStatus: r.member_status,
        memberPub: r.member_pub,
        unread: r.member_status === "active" && !r.closed && !!r.unread,
        pendingCount: r.role === "owner" ? r.pending_count : 0,
        memberCount: parts.members.length,
        agentCount: parts.agents.length,
        members: parts.members.map(({ id, displayName: dn, role, isSelf }) => ({
          id,
          displayName: dn,
          role,
          isSelf,
        })),
        agents: parts.agents.map(
          ({ id, name: an, ownerName: on, isOwn, state }) => ({
            id,
            name: an,
            ownerName: on,
            isOwn,
            state,
          }),
        ),
        ...(bSummary ? { boundary: bSummary } : {}),
      };
    });
    tagNamesakes(groups, "group", (g) => g.displayName);
    return groups;
  }
  function prepareGroupCreate(s, x) {
    only(
      x,
      "groupId",
      "memberId",
      "memberPub",
      "memberEnvelope",
      "name",
      "language",
      "agents",
    );
    check(
      !s.parent &&
        word(x.groupId) &&
        word(x.memberId) &&
        x.groupId !== x.memberId &&
        (x.language === "ja" || x.language === "en"),
    );
    optionalGroupName(x.name);
    const memberPub = key(x.memberPub);
    validGroupEnvelope(x.memberEnvelope, memberPub);
    check(
      !sql("select 1 from chat_groups where id=?").get(x.groupId) &&
        !sql("select 1 from group_members where id=? or pub=?").get(
          x.memberId,
          memberPub,
        ),
    );
    check(
      sql(
        "select count(*) n from group_members where owner=? and status='active' and hidden=0",
      ).get(s.owner).n < MAX_GROUPS_PER_OWNER,
    );
    check(Array.isArray(x.agents) && x.agents.length <= MAX_GROUP_AGENTS);
    const seenA = new Set();
    for (const item of x.agents) {
      only(item, "agent", "envelope");
      check(word(item.agent) && !seenA.has(item.agent));
      const d = deviceById(s.owner, item.agent);
      check(d);
      validGroupEnvelope(item.envelope, d.recipient, true);
      seenA.add(item.agent);
    }
    return x;
  }
  function createGroup(s, x) {
    return batch(() => {
      prepareGroupCreate(s, x);
      space();
      const ms = now();
      const cleanName = optionalGroupName(x.name);
      const display = ownerName(s.owner) || "Owner";
      sql(
        `insert into chat_groups(id,creator,name,language,key_epoch,needs_rekey,closed,created,changed)
         values(?,?,?,?,1,0,0,?,?)`,
      ).run(x.groupId, s.owner, cleanName, x.language, ms, ms);
      sql(
        `insert into group_members(id,group_id,owner,role,pub,display_name,status,joined_epoch,seen_seq,hidden,created,updated)
         values(?,?,?,'owner',?,?,'active',1,0,0,?,?)`,
      ).run(x.memberId, x.groupId, s.owner, x.memberPub, display, ms, ms);
      sql(
        `insert into group_member_keys(group_id,epoch,member_id,envelope,created)
         values(?,1,?,?,?)`,
      ).run(x.groupId, x.memberId, x.memberEnvelope, ms);
      for (const item of x.agents) {
        sql(
          `insert into group_agents(group_id,agent_id,member_id,owner,status,joined_epoch,last_seen_seq,due,created)
           values(?,?,?,?,'active',1,0,?,?)`,
        ).run(x.groupId, item.agent, x.memberId, s.owner, ms, ms);
        sql(
          `insert into group_agent_keys(group_id,epoch,agent_id,envelope,created)
           values(?,1,?,?,?)`,
        ).run(x.groupId, item.agent, item.envelope, ms);
      }
      audit("group-create", s.owner);
      return { groupId: x.groupId };
    });
  }
  function prepareGroupApply(s, x) {
    only(
      x,
      "inviteId",
      "ticket",
      "hostPub",
      "memberId",
      "memberPub",
      "displayName",
      "agents",
    );
    check(
      !s.parent &&
        word(x.inviteId) &&
        word(x.ticket) &&
        word(x.memberId) &&
        Array.isArray(x.agents) &&
        x.agents.length <= MAX_GROUP_AGENTS,
    );
    const inv = sql("select * from group_invites where id=?").get(x.inviteId);
    check(
      inv &&
        inv.ticket === x.ticket &&
        inv.host_pub === x.hostPub &&
        inv.slots > 0 &&
        inv.until_ms > now(),
    );
    const g = sql("select * from chat_groups where id=?").get(inv.group_id);
    check(g && !g.closed);
    check(
      !sql("select 1 from group_members where group_id=? and owner=?").get(
        g.id,
        s.owner,
      ),
    );
    const memberPub = key(x.memberPub);
    check(
      memberPub !== inv.host_pub &&
        !sql("select 1 from group_members where id=? or pub=?").get(
          x.memberId,
          memberPub,
        ),
    );
    name(x.displayName);
    check(
      sql(
        "select count(*) n from group_members where group_id=? and status in ('active','pending')",
      ).get(g.id).n < MAX_GROUP_MEMBERS,
    );
    check(
      sql(
        "select count(*) n from group_members where owner=? and status in ('active','pending') and hidden=0",
      ).get(s.owner).n < MAX_GROUPS_PER_OWNER,
    );
    const seenA = new Set();
    for (const agentId of x.agents) {
      check(
        word(agentId) && !seenA.has(agentId) && !!deviceById(s.owner, agentId),
      );
      seenA.add(agentId);
    }
    return x;
  }
  function applyGroup(s, x) {
    let creator;
    const result = batch(() => {
      prepareGroupApply(s, x);
      space();
      const inv = sql("select * from group_invites where id=?").get(x.inviteId);
      creator = inv.creator;
      const ms = now();
      check(
        sql(
          "update group_invites set slots=slots-1 where id=? and slots>0 and until_ms>?",
        ).run(inv.id, ms).changes === 1,
      );
      sql(
        `insert into group_members(id,group_id,owner,role,pub,display_name,status,invite_id,host_pub,joined_epoch,seen_seq,hidden,created,updated)
         values(?,?,?,'member',?,?,'pending',?,?,0,0,0,?,?)`,
      ).run(
        x.memberId,
        inv.group_id,
        s.owner,
        x.memberPub,
        name(x.displayName),
        inv.id,
        inv.host_pub,
        ms,
        ms,
      );
      for (const agentId of x.agents) {
        sql(
          `insert into group_agents(group_id,agent_id,member_id,owner,status,joined_epoch,last_seen_seq,due,created)
           values(?,?,?,?,'pending',0,0,?,?)`,
        ).run(inv.group_id, agentId, x.memberId, s.owner, ms, ms);
      }
      sql("update chat_groups set changed=? where id=?").run(ms, inv.group_id);
      audit("group-apply", s.owner);
      return {
        groupId: inv.group_id,
        memberId: x.memberId,
        status: "pending",
      };
    });
    changed(creator, result.groupId);
    return result;
  }
  function prepareGroupAddAgents(s, x) {
    only(x, "groupId", "epoch", "agents");
    check(
      !s.parent &&
        word(x.groupId) &&
        Number.isSafeInteger(x.epoch) &&
        x.epoch >= 1 &&
        Array.isArray(x.agents) &&
        x.agents.length >= 1 &&
        x.agents.length <= MAX_GROUP_AGENTS,
    );
    const { g } = requireActiveGroupMember(s.owner, x.groupId);
    check(!g.closed && !g.needs_rekey && g.key_epoch === x.epoch);
    const currentActive = sql(
      "select count(*) n from group_agents where group_id=? and status='active'",
    ).get(g.id).n;
    check(currentActive + x.agents.length <= MAX_GROUP_AGENTS);
    const seenA = new Set();
    for (const item of x.agents) {
      only(item, "agent", "envelope");
      check(word(item.agent) && !seenA.has(item.agent));
      const d = deviceById(s.owner, item.agent);
      check(d);
      const existing = sql(
        "select status from group_agents where group_id=? and agent_id=?",
      ).get(g.id, d.id);
      check(!existing || existing.status !== "active");
      validGroupEnvelope(item.envelope, d.recipient, true);
      seenA.add(item.agent);
    }
    return x;
  }
  function addGroupAgents(s, x) {
    const result = batch(() => {
      prepareGroupAddAgents(s, x);
      space();
      const { g, m } = requireActiveGroupMember(s.owner, x.groupId);
      const ms = now();
      const maxSeq = groupMaxSeq(g.id);
      for (const item of x.agents) {
        sql(
          `insert into group_agents(group_id,agent_id,member_id,owner,status,joined_epoch,last_seen_seq,lease,lease_end,lease_head,attempts,due,created,removed_at)
           values(?,?,?,?,'active',?,?,null,0,0,0,?,?,null)
           on conflict(group_id,agent_id) do update set
             status='active',joined_epoch=excluded.joined_epoch,last_seen_seq=excluded.last_seen_seq,
             lease=null,lease_end=0,lease_head=0,attempts=0,due=excluded.due,removed_at=null`,
        ).run(g.id, item.agent, m.id, s.owner, g.key_epoch, maxSeq, ms, ms);
        sql(
          `insert or replace into group_agent_keys(group_id,epoch,agent_id,envelope,created)
           values(?,?,?,?,?)`,
        ).run(g.id, g.key_epoch, item.agent, item.envelope, ms);
      }
      sql("update chat_groups set changed=? where id=?").run(ms, g.id);
      audit("group-add-agents", s.owner);
      return { groupId: g.id, added: x.agents.length };
    });
    groupChanged(result.groupId);
    return result;
  }
  // A Watch precondition, never an authorization credential. Adding an
  // AI can change recipients without changing the group's key epoch.
  function audienceTag(id, parts) {
    return hash(
      JSON.stringify([
        "watch-group-audience",
        id,
        parts.members.map((m) => m.id).sort(),
        parts.agents.map((a) => a.id).sort(),
      ]),
    );
  }
  function activeOwners(id) {
    return sql(
      "select owner from group_members where group_id=? and status='active' and hidden=0",
    ).all(id);
  }
  // Membership changes also invalidate the current send context. Wake
  // existing Watch reads only after commit, including the departing owner's
  // other tabs for that final transition. A hint never resubmits a send.
  function groupChanged(id, departed) {
    for (const { owner } of activeOwners(id)) changed(owner, id);
    if (departed) changed(departed, id);
  }
  // Snapshot the recipients in the same transaction, but publish only
  // after commit. Stale leases and rejected writes must not signal a send.
  function groupMessage(id, write) {
    let recipients = [];
    const result = batch(() => {
      const value = write();
      if (value.seq) recipients = activeOwners(id);
      return value;
    });
    for (const { owner } of recipients) changed(owner, id);
    return result;
  }
  function groupHandle(s, b, ip) {
    check(s && !s.parent);
    if (b.op === "list") {
      only(b, "op", "login");
      return { groups: groupList(s) };
    }
    if (b.op === "previewInvite") {
      only(b, "op", "login", "inviteId", "ticket", "hostPub");
      limit("group-preview:" + ip, 80);
      check(word(b.inviteId) && word(b.ticket));
      const inv = sql("select * from group_invites where id=?").get(b.inviteId);
      check(
        inv &&
          inv.ticket === b.ticket &&
          inv.host_pub === b.hostPub &&
          inv.slots > 0 &&
          inv.until_ms > now(),
      );
      const g = sql("select * from chat_groups where id=?").get(inv.group_id);
      check(g && !g.closed);
      const already = sql(
        "select status from group_members where group_id=? and owner=?",
      ).get(g.id, s.owner);
      check(!already);
      const parts = groupParticipants(g.id, s.owner);
      const inviter = sql(
        "select display_name from group_members where group_id=? and role='owner'",
      ).get(g.id);
      return {
        groupId: g.id,
        name: g.name,
        displayName: groupDisplayName(g, parts),
        inviterName: inviter?.display_name || "",
        memberCount: parts.members.length,
        agentCount: parts.agents.length,
        until: inv.until_ms,
        agents: devices(s.owner).map(({ id, label, recipient }) => ({
          id,
          displayTag: displayTag("agent", id),
          name: label,
          recipient,
        })),
      };
    }
    if (b.op === "apply") {
      only(
        b,
        "op",
        "login",
        "inviteId",
        "ticket",
        "hostPub",
        "memberId",
        "memberPub",
        "displayName",
        "agents",
      );
      limit("group-apply:" + ip, 32);
      check(Array.isArray(b.agents) && b.agents.length === 0);
      const { op: _op, login: _login, ...x } = b;
      return applyGroup(s, x);
    }
    if (b.op === "read") {
      check(word(b.id));
      const after = b.after ?? 0;
      const before = b.before ?? Number.MAX_SAFE_INTEGER;
      check(
        Number.isSafeInteger(after) &&
          after >= 0 &&
          Number.isSafeInteger(before) &&
          before >= 0,
      );
      const { g, m } = requireGroupMember(s.owner, b.id);
      const parts = groupParticipants(g.id, s.owner);
      const displayName = groupDisplayName(g, parts);
      const keys = sql(
        "select epoch,envelope from group_member_keys where group_id=? and member_id=? order by epoch asc",
      ).all(g.id, m.id);
      const vk = vaultKeyLookup?.(s.owner, m.pub);
      const response = {
        id: g.id,
        chatType: "group",
        name: g.name,
        displayName,
        language: g.language,
        keyEpoch: g.key_epoch,
        needsRekey: !!g.needs_rekey,
        closed: !!g.closed,
        created: g.created,
        changed: g.changed,
        role: m.role,
        memberId: m.id,
        memberStatus: m.status,
        memberPub: m.pub,
        seen: m.seen_seq,
        ...(vk ? { vaultKey: vk } : {}),
        keys,
        members: parts.members,
        agents: parts.agents,
        ...(m.status === "active"
          ? { audienceTag: audienceTag(g.id, parts) }
          : {}),
      };
      if (m.status === "pending") {
        response.inviteId = m.invite_id;
        response.hostPub = m.host_pub;
        response.messages = [];
        response.more = false;
        return response;
      }
      if (m.role === "owner" && m.status === "active") {
        const pendingRows = sql(
          "select id,display_name,pub,invite_id,host_pub,created from group_members where group_id=? and status='pending' order by created asc",
        ).all(g.id);
        response.pendingMembers = pendingRows.map((pm) => {
          const pAgents = sql(
            `select ga.agent_id as id, d.label as name, d.recipient
             from group_agents ga join agent_devices d on d.id=ga.agent_id
             where ga.group_id=? and ga.member_id=? and ga.status='pending'
             order by ga.created asc`,
          ).all(g.id, pm.id);
          return {
            id: pm.id,
            displayName: pm.display_name,
            displayTag: displayTag("member", pm.id),
            pub: pm.pub,
            inviteId: pm.invite_id,
            hostPub: pm.host_pub,
            created: pm.created,
            agents: pAgents.map((a) => ({
              ...a,
              displayTag: displayTag("agent", a.id),
            })),
          };
        });
        response.invites = sql(
          "select id,slots,until_ms as until,host_pub as hostPub from group_invites where group_id=? and slots>0 and until_ms>? order by created desc",
        )
          .all(g.id, now())
          .map((inv) => ({ ...inv, displayTag: displayTag("invite", inv.id) }));
      }
      if (m.status === "active" && !g.closed) {
        const myActiveAgents = parts.rawAgents
          .filter((a) => a.owner === s.owner)
          .map((a) => ({ id: a.id, name: a.name, recipient: a.recipient }));
        const myAllAgents = devices(s.owner).map((d) => ({
          id: d.id,
          name: d.label,
          recipient: d.recipient,
        }));
        if (myAllAgents.length) {
          response.boundaryMeta = {
            targetKind: "group",
            targetId: g.id,
            agents: myActiveAgents.length ? myActiveAgents : myAllAgents,
            allAgents: myAllAgents,
            boundary: boundarySummary(s.owner, "group", g.id),
          };
        }
      }
      const forward = b.after !== undefined;
      const orderDir = forward ? "asc" : "desc";
      const epochFilter =
        m.status === "active"
          ? ""
          : " and exists(select 1 from group_member_keys k where k.group_id=msg.group_id and k.member_id=? and k.epoch=msg.epoch)";
      const query = `select msg.seq,msg.epoch,msg.sender_member as senderMember,
          msg.sender_agent as senderAgent,msg.sender_agent_name as senderAgentName,
          msg.sent,msg.mid,msg.kind,msg.via,msg.box,
          sm.display_name as senderOwnerName, sm.owner as senderOwner
        from group_messages msg
        join group_members sm on sm.id=msg.sender_member
        where msg.group_id=? and msg.seq>? and msg.seq<?${epochFilter}
        order by msg.seq ${orderDir} limit 51`;
      const rawMsgs =
        m.status === "active"
          ? sql(query).all(g.id, after, before)
          : sql(query).all(g.id, after, before, m.id);
      const more = rawMsgs.length > 50;
      if (more) rawMsgs.pop();
      if (!forward) rawMsgs.reverse();
      response.messages = rawMsgs.map((row) => ({
        seq: row.seq,
        epoch: row.epoch,
        senderMember: row.senderMember,
        senderAgent: row.senderAgent,
        senderAgentName: row.senderAgentName,
        senderOwnerName: row.senderOwnerName,
        senderMemberTag: displayTag("member", row.senderMember),
        senderAgentTag: row.senderAgent
          ? displayTag("agent", row.senderAgent)
          : "",
        isOwnAccount: row.senderOwner === s.owner,
        sent: row.sent,
        mid: row.mid,
        kind: row.kind,
        via: row.via,
        box: row.box,
      }));
      response.more = more;
      return response;
    }
    if (b.op === "send") {
      only(
        b,
        "op",
        "login",
        "id",
        "epoch",
        "mid",
        "kind",
        "via",
        "box",
        "audienceTag",
      );
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      if (b.audienceTag !== undefined) {
        check(word(b.audienceTag));
        if (!g.closed && (g.needs_rekey || b.epoch !== g.key_epoch))
          return { audienceChanged: true };
      }
      check(
        !g.closed &&
          !g.needs_rekey &&
          b.epoch === g.key_epoch &&
          word(b.mid) &&
          blob(b.box, 39, 5499) &&
          b.kind === "text" &&
          b.via === "watch",
      );
      const old = sql(
        "select group_id,epoch,sender_member,sender_agent,kind,via,box,seq,sent from group_messages where mid=?",
      ).get(b.mid);
      if (old) {
        check(
          old.group_id === g.id &&
            old.epoch === b.epoch &&
            old.sender_member === m.id &&
            old.sender_agent === "" &&
            old.kind === b.kind &&
            old.via === b.via &&
            old.box === b.box,
        );
        return { seq: old.seq, sent: old.sent };
      }
      limit("chat-send" + ip, 100);
      limit("messages", 1200);
      space();
      const sent = now();
      return groupMessage(g.id, () => {
        // An exact retry above already has its receipt. Compare new sends
        // inside the write transaction, after the ordinary membership checks.
        if (
          b.audienceTag !== undefined &&
          b.audienceTag !== audienceTag(g.id, groupParticipants(g.id, s.owner))
        )
          return { audienceChanged: true };
        const { lastInsertRowid: seq } = sql(
          `insert into group_messages(group_id,epoch,sender_member,sender_agent,sender_agent_name,sent,mid,kind,via,box)
           values(?,?,?,'','',?,?,?,?,?)`,
        ).run(g.id, b.epoch, m.id, sent, b.mid, b.kind, b.via, b.box);
        sql("update chat_groups set changed=? where id=?").run(sent, g.id);
        sql("update group_members set seen_seq=max(seen_seq,?) where id=?").run(
          seq,
          m.id,
        );
        sql(
          "update group_agents set due=?,attempts=0 where group_id=? and status='active'",
        ).run(sent, g.id);
        return { seq, sent };
      });
    }
    if (b.op === "mark") {
      only(b, "op", "login", "id", "seq");
      check(Number.isSafeInteger(b.seq) && b.seq >= 0);
      const { g, m } = requireGroupMember(s.owner, b.id);
      check(
        sql("select 1 from group_messages where group_id=? and seq=?").get(
          g.id,
          b.seq,
        ),
      );
      sql("update group_members set seen_seq=max(seen_seq,?) where id=?").run(
        b.seq,
        m.id,
      );
      changed(s.owner);
      return {};
    }
    if (b.op === "invite") {
      only(b, "op", "login", "id", "ticket", "max");
      limit("group-invite:" + ip, 20);
      check(word(b.ticket) && [1, 2, 4, 8].includes(b.max));
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(m.role === "owner" && !g.closed);
      check(
        sql(
          "select count(*) n from group_invites where group_id=? and slots>0 and until_ms>?",
        ).get(g.id, now()).n < MAX_GROUP_INVITES_PER_GROUP,
      );
      space();
      const inviteId = token();
      const ms = now();
      const until = ms + day;
      sql(
        `insert into group_invites(id,group_id,creator,host_pub,ticket,slots,until_ms,created)
         values(?,?,?,?,?,?,?,?)`,
      ).run(inviteId, g.id, s.owner, m.pub, b.ticket, b.max, until, ms);
      audit("group-invite", s.owner);
      return {
        inviteId,
        displayTag: displayTag("invite", inviteId),
        until,
        hostPub: m.pub,
        slots: b.max,
      };
    }
    if (b.op === "revokeInvite") {
      only(b, "op", "login", "id", "inviteId");
      check(word(b.inviteId));
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(m.role === "owner");
      sql("update group_invites set slots=0 where id=? and group_id=?").run(
        b.inviteId,
        g.id,
      );
      return {};
    }
    if (b.op === "approve") {
      only(
        b,
        "op",
        "login",
        "id",
        "memberId",
        "epoch",
        "memberKeys",
        "agentKeys",
      );
      check(word(b.memberId) && Number.isSafeInteger(b.epoch));
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(m.role === "owner" && !g.closed && b.epoch === g.key_epoch + 1);
      const target = sql(
        "select * from group_members where id=? and group_id=? and status='pending'",
      ).get(b.memberId, g.id);
      check(target);
      const parts = groupParticipants(g.id, s.owner);
      check(parts.rawMembers.length + 1 <= MAX_GROUP_MEMBERS);
      const pendingAgents = sql(
        `select ga.agent_id as id, d.recipient
         from group_agents ga join agent_devices d on d.id=ga.agent_id
         where ga.group_id=? and ga.member_id=? and ga.status='pending'`,
      ).all(g.id, target.id);
      check(parts.rawAgents.length + pendingAgents.length <= MAX_GROUP_AGENTS);
      const nextMembers = [
        ...parts.rawMembers.map((x) => ({ id: x.id, pub: x.pub })),
        { id: target.id, pub: target.pub },
      ];
      const nextAgents = [
        ...parts.rawAgents.map((x) => ({ id: x.id, recipient: x.recipient })),
        ...pendingAgents.map((x) => ({ id: x.id, recipient: x.recipient })),
      ];
      validateEpochKeySets(nextMembers, nextAgents, b.memberKeys, b.agentKeys);
      space();
      const ms = now();
      const maxSeq = groupMaxSeq(g.id);
      const result = batch(() => {
        const freshG = sql(
          "select key_epoch,closed from chat_groups where id=?",
        ).get(g.id);
        check(freshG && !freshG.closed && freshG.key_epoch + 1 === b.epoch);
        check(
          sql(
            "update group_members set status='active',joined_epoch=?,updated=? where id=? and status='pending'",
          ).run(b.epoch, ms, target.id).changes === 1,
        );
        sql(
          `update group_agents set status='active',joined_epoch=?,last_seen_seq=?,due=?,attempts=0
           where group_id=? and member_id=? and status='pending'`,
        ).run(b.epoch, maxSeq, ms, g.id, target.id);
        sql(
          "update chat_groups set key_epoch=?,needs_rekey=0,changed=? where id=?",
        ).run(b.epoch, ms, g.id);
        for (const mk of b.memberKeys) {
          sql(
            "insert or replace into group_member_keys(group_id,epoch,member_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, mk.memberId, mk.envelope, ms);
        }
        for (const ak of b.agentKeys) {
          sql(
            "insert or replace into group_agent_keys(group_id,epoch,agent_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, ak.agent, ak.envelope, ms);
        }
        audit("group-approve", s.owner);
        return { ok: true, keyEpoch: b.epoch };
      });
      groupChanged(g.id);
      return result;
    }
    if (b.op === "decline") {
      only(b, "op", "login", "id", "memberId");
      check(word(b.memberId));
      const { g, m } = requireGroupMember(s.owner, b.id);
      const target = sql(
        "select * from group_members where id=? and group_id=? and status='pending'",
      ).get(b.memberId, g.id);
      check(target && (m.role === "owner" || target.id === m.id));
      batch(() => {
        sql(
          "delete from group_agents where group_id=? and member_id=? and status='pending'",
        ).run(g.id, target.id);
        sql("delete from group_members where id=? and status='pending'").run(
          target.id,
        );
      });
      changed(g.creator, g.id);
      changed(target.owner, g.id);
      return {};
    }
    if (b.op === "removeAgent") {
      only(
        b,
        "op",
        "login",
        "id",
        "agentId",
        "epoch",
        "memberKeys",
        "agentKeys",
      );
      check(word(b.agentId) && Number.isSafeInteger(b.epoch));
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(!g.closed && b.epoch === g.key_epoch + 1);
      const target = sql(
        "select * from group_agents where group_id=? and agent_id=? and status='active'",
      ).get(g.id, b.agentId);
      check(target && (m.role === "owner" || target.owner === s.owner));
      const parts = groupParticipants(g.id, s.owner);
      const nextMembers = parts.rawMembers.map((x) => ({
        id: x.id,
        pub: x.pub,
      }));
      const nextAgents = parts.rawAgents
        .filter((x) => x.id !== b.agentId)
        .map((x) => ({ id: x.id, recipient: x.recipient }));
      validateEpochKeySets(nextMembers, nextAgents, b.memberKeys, b.agentKeys);
      space();
      const ms = now();
      const result = batch(() => {
        const freshG = sql(
          "select key_epoch,closed from chat_groups where id=?",
        ).get(g.id);
        check(freshG && !freshG.closed && freshG.key_epoch + 1 === b.epoch);
        sql(
          "update group_agents set status='removed',removed_at=?,lease=null,lease_end=0 where group_id=? and agent_id=?",
        ).run(ms, g.id, b.agentId);
        sql("delete from group_agent_keys where group_id=? and agent_id=?").run(
          g.id,
          b.agentId,
        );
        sql(
          "update chat_groups set key_epoch=?,needs_rekey=0,changed=? where id=?",
        ).run(b.epoch, ms, g.id);
        for (const mk of b.memberKeys) {
          sql(
            "insert or replace into group_member_keys(group_id,epoch,member_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, mk.memberId, mk.envelope, ms);
        }
        for (const ak of b.agentKeys) {
          sql(
            "insert or replace into group_agent_keys(group_id,epoch,agent_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, ak.agent, ak.envelope, ms);
        }
        audit("group-remove-agent", s.owner);
        return { ok: true, keyEpoch: b.epoch };
      });
      groupChanged(g.id);
      return result;
    }
    if (b.op === "removeMember") {
      only(
        b,
        "op",
        "login",
        "id",
        "memberId",
        "epoch",
        "memberKeys",
        "agentKeys",
      );
      check(word(b.memberId) && Number.isSafeInteger(b.epoch));
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(
        m.role === "owner" &&
          !g.closed &&
          b.memberId !== m.id &&
          b.epoch === g.key_epoch + 1,
      );
      const target = sql(
        "select * from group_members where id=? and group_id=? and status='active'",
      ).get(b.memberId, g.id);
      check(target);
      const parts = groupParticipants(g.id, s.owner);
      const nextMembers = parts.rawMembers
        .filter((x) => x.id !== target.id)
        .map((x) => ({ id: x.id, pub: x.pub }));
      const nextAgents = parts.rawAgents
        .filter((x) => x.memberId !== target.id)
        .map((x) => ({ id: x.id, recipient: x.recipient }));
      validateEpochKeySets(nextMembers, nextAgents, b.memberKeys, b.agentKeys);
      space();
      const ms = now();
      const result = batch(() => {
        const freshG = sql(
          "select key_epoch,closed from chat_groups where id=?",
        ).get(g.id);
        check(freshG && !freshG.closed && freshG.key_epoch + 1 === b.epoch);
        sql(
          "update group_members set status='removed',updated=? where id=?",
        ).run(ms, target.id);
        const removedAgents = sql(
          "select agent_id from group_agents where group_id=? and member_id=?",
        ).all(g.id, target.id);
        sql(
          "update group_agents set status='removed',removed_at=?,lease=null,lease_end=0 where group_id=? and member_id=?",
        ).run(ms, g.id, target.id);
        for (const ra of removedAgents) {
          sql(
            "delete from group_agent_keys where group_id=? and agent_id=?",
          ).run(g.id, ra.agent_id);
        }
        sql(
          "update chat_groups set key_epoch=?,needs_rekey=0,changed=? where id=?",
        ).run(b.epoch, ms, g.id);
        for (const mk of b.memberKeys) {
          sql(
            "insert or replace into group_member_keys(group_id,epoch,member_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, mk.memberId, mk.envelope, ms);
        }
        for (const ak of b.agentKeys) {
          sql(
            "insert or replace into group_agent_keys(group_id,epoch,agent_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, ak.agent, ak.envelope, ms);
        }
        audit("group-remove-member", s.owner);
        return { ok: true, keyEpoch: b.epoch };
      });
      groupChanged(g.id, target.owner);
      return result;
    }
    if (b.op === "rotate") {
      only(b, "op", "login", "id", "epoch", "memberKeys", "agentKeys");
      check(Number.isSafeInteger(b.epoch));
      const { g } = requireActiveGroupMember(s.owner, b.id);
      check(!g.closed && b.epoch === g.key_epoch + 1);
      const parts = groupParticipants(g.id, s.owner);
      const nextMembers = parts.rawMembers.map((x) => ({
        id: x.id,
        pub: x.pub,
      }));
      const nextAgents = parts.rawAgents.map((x) => ({
        id: x.id,
        recipient: x.recipient,
      }));
      validateEpochKeySets(nextMembers, nextAgents, b.memberKeys, b.agentKeys);
      space();
      const ms = now();
      const result = batch(() => {
        const freshG = sql(
          "select key_epoch,closed from chat_groups where id=?",
        ).get(g.id);
        check(freshG && !freshG.closed && freshG.key_epoch + 1 === b.epoch);
        sql(
          "update chat_groups set key_epoch=?,needs_rekey=0,changed=? where id=?",
        ).run(b.epoch, ms, g.id);
        for (const mk of b.memberKeys) {
          sql(
            "insert or replace into group_member_keys(group_id,epoch,member_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, mk.memberId, mk.envelope, ms);
        }
        for (const ak of b.agentKeys) {
          sql(
            "insert or replace into group_agent_keys(group_id,epoch,agent_id,envelope,created) values(?,?,?,?,?)",
          ).run(g.id, b.epoch, ak.agent, ak.envelope, ms);
        }
        audit("group-rotate", s.owner);
        return { ok: true, keyEpoch: b.epoch };
      });
      groupChanged(g.id);
      return result;
    }
    if (b.op === "leave") {
      only(b, "op", "login", "id");
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(m.role !== "owner");
      const ms = now();
      batch(() => {
        sql(
          "update group_members set status='removed',updated=? where id=?",
        ).run(ms, m.id);
        const myAgents = sql(
          "select agent_id from group_agents where group_id=? and member_id=?",
        ).all(g.id, m.id);
        sql(
          "update group_agents set status='removed',removed_at=?,lease=null,lease_end=0 where group_id=? and member_id=?",
        ).run(ms, g.id, m.id);
        for (const ra of myAgents) {
          sql(
            "delete from group_agent_keys where group_id=? and agent_id=?",
          ).run(g.id, ra.agent_id);
        }
        sql(
          "update chat_groups set needs_rekey=1,changed=? where id=? and closed=0",
        ).run(ms, g.id);
        audit("group-leave", s.owner);
      });
      groupChanged(g.id, s.owner);
      return { ok: true };
    }
    if (b.op === "end") {
      only(b, "op", "login", "id");
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(m.role === "owner" && !g.closed);
      const ms = now();
      batch(() => {
        sql("update chat_groups set closed=1,changed=? where id=?").run(
          ms,
          g.id,
        );
        sql(
          "update group_agents set lease=null,lease_end=0 where group_id=?",
        ).run(g.id);
        sql("update group_invites set slots=0 where group_id=?").run(g.id);
        audit("group-end", s.owner);
      });
      groupChanged(g.id);
      return { ok: true };
    }
    if (b.op === "forget") {
      only(b, "op", "login", "id");
      const { g, m } = requireGroupMember(s.owner, b.id);
      check(g.closed || m.status === "removed");
      batch(() => {
        sql("update group_members set hidden=1 where id=?").run(m.id);
        sql(
          "delete from agent_boundaries where owner=? and target_kind='group' and target_id=?",
        ).run(s.owner, g.id);
        if (
          !sql(
            "select 1 from group_members where group_id=? and hidden=0 limit 1",
          ).get(g.id)
        ) {
          sql("delete from chat_groups where id=?").run(g.id);
        }
      });
      return { ok: true };
    }
    if (b.op === "rename") {
      only(b, "op", "login", "id", "name");
      const { g, m } = requireActiveGroupMember(s.owner, b.id);
      check(m.role === "owner" && !g.closed);
      const nextName = optionalGroupName(b.name);
      sql("update chat_groups set name=?,changed=? where id=?").run(
        nextName,
        now(),
        g.id,
      );
      return { ok: true, name: nextName };
    }
    throw Error("unexpected group operation");
  }
  function statusConnections(d) {
    const connections = [];
    for (const run of sql(
      "select * from agent_runs where first=? or second=? order by child",
    ).all(d.id, d.id)) {
      try {
        const { parent, selfChat, other } = endpoint(d, run);
        const peer = byId(other);
        const boundary = selfChat
          ? boundaryForAgent(d, "self", selfPairId(run.first, run.second))
          : boundaryForAgent(d, "peer", parent.id);
        if (!peer || boundary.missingEnvelope) continue;
        connections.push({
          chatType: "direct",
          chatId: run.child,
          displayName: selfChat ? ownerName(d.owner) : visible(parent, d.owner).name,
          agentName: peer.label,
        });
      } catch {
        // A stale or inaccessible run has no destination to list.
      }
    }
    const groups = sql(
      `select g.id,g.name from chat_groups g
       join group_agents ga on ga.group_id=g.id
       join group_members m on m.id=ga.member_id and m.group_id=g.id
       join group_agent_keys k on k.group_id=g.id and k.agent_id=ga.agent_id and k.epoch=g.key_epoch
       where ga.agent_id=? and ga.status='active' and m.owner=? and m.status='active' and m.hidden=0
         and g.closed=0 and g.needs_rekey=0
       order by g.id`,
    ).all(d.id, d.owner);
    for (const group of groups) {
      if (boundaryForAgent(d, "group", group.id).missingEnvelope) continue;
      const parts = groupParticipants(group.id, d.owner);
      const members = new Set(parts.members.map((member) => member.id));
      const agents = parts.agents.filter((agent) => members.has(agent.memberId));
      connections.push({
        chatType: "group",
        groupId: group.id,
        displayName: groupDisplayName(group, { ...parts, agents }),
        participants: agents
          .filter((agent) => agent.id !== d.id)
          .map((agent) => ({ displayName: agent.ownerName, agentName: agent.name })),
      });
    }
    return connections;
  }
  function groupDestination(d, ga, g) {
    if (g.closed || g.needs_rekey) return { reason: "changed" };
    const bState = boundaryForAgent(d, "group", g.id);
    if (bState.missingEnvelope) return { reason: "boundary_sync" };
    const keyRow = sql(
      "select envelope from group_agent_keys where group_id=? and epoch=? and agent_id=?",
    ).get(g.id, g.key_epoch, d.id);
    if (!keyRow) return { reason: "changed" };
    const parts = groupParticipants(g.id, d.owner);
    return {
      destination: {
        chatType: "group",
        group: {
          id: g.id,
          name: g.name,
          displayName: groupDisplayName(g, parts),
          keyEpoch: g.key_epoch,
          language: g.language,
          selfMemberId: ga.member_id,
          selfAgentId: d.id,
          selfAgentName: d.label,
          selfOwnerName: ownerName(d.owner),
          participants: parts.agents.map((a) => ({
            agentId: a.id,
            agentName: a.name,
            ownerName: a.ownerName,
            isOwnAccount: a.isOwn,
            isSelf: a.id === d.id,
          })),
        },
        agent: d.id,
        keyEnvelope: keyRow.envelope,
        head: groupMaxSeq(g.id),
        ...(bState.boundary ? { boundary: bState.boundary } : {}),
      },
    };
  }
  function nextGroupJob(d, ms, notice) {
    const candidates = sql(
      `select ga.*, g.name as g_name, g.language as g_language, g.key_epoch as g_epoch,
              g.closed as g_closed, g.needs_rekey as g_rekey
       from group_agents ga
       join chat_groups g on g.id=ga.group_id
       where ga.agent_id=? and ga.status='active'
         and g.closed=0 and g.needs_rekey=0
         and ga.due<=? and ga.lease_end<=?
         and exists(
           select 1 from group_messages m
           where m.group_id=ga.group_id and m.seq>ga.last_seen_seq
             and m.sender_agent<>ga.agent_id and m.epoch>=ga.joined_epoch
         )
       order by ga.due asc, ga.group_id asc limit 8`,
    ).all(d.id, ms, ms);
    for (const ga of candidates) {
      if (ga.attempts >= 4) {
        if (notice) continue;
        sql(
          "update group_agents set due=?,attempts=0,lease=null,lease_end=0 where group_id=? and agent_id=?",
        ).run(ms + 15 * minute, ga.group_id, d.id);
        continue;
      }
      const bState = boundaryForAgent(d, "group", ga.group_id);
      if (bState.missingEnvelope) continue;
      const curKey = sql(
        "select envelope from group_agent_keys where group_id=? and epoch=? and agent_id=?",
      ).get(ga.group_id, ga.g_epoch, d.id);
      if (!curKey) continue;
      if (notice) {
        // Use the same candidate window and key availability as nextGroupJob.
        const latest = sql(
          `select max(seq) as seq from (
             select seq,epoch,sender_agent from group_messages
             where group_id=? and epoch>=? order by seq desc limit 16
           ) m where seq>? and sender_agent<>? and exists (
             select 1 from group_agent_keys k
             where k.group_id=? and k.agent_id=? and k.epoch=m.epoch
           )`,
        ).get(
          ga.group_id,
          ga.joined_epoch,
          ga.last_seen_seq,
          d.id,
          ga.group_id,
          d.id,
        );
        if (latest.seq != null)
          return {
            notice: hash(JSON.stringify([d.id, ga.group_id, latest.seq])),
          };
        continue;
      }
      const rawEntries = sql(
        `select msg.seq,msg.epoch,msg.sender_member as senderMember,
                msg.sender_agent as senderAgent,msg.sender_agent_name as senderAgentName,
                msg.sent,msg.mid,msg.kind,msg.via,msg.box,
                sm.display_name as senderOwnerName, sm.owner as senderOwner
         from group_messages msg
         join group_members sm on sm.id=msg.sender_member
         where msg.group_id=? and msg.epoch>=?
         order by msg.seq desc limit 16`,
      )
        .all(ga.group_id, ga.joined_epoch)
        .reverse();
      if (!rawEntries.length) continue;
      const neededEpochs = new Set([ga.g_epoch]);
      for (const e of rawEntries) neededEpochs.add(e.epoch);
      const keys = sql(
        "select epoch,envelope from group_agent_keys where group_id=? and agent_id=? order by epoch asc",
      )
        .all(ga.group_id, d.id)
        .filter((k) => neededEpochs.has(k.epoch));
      const keyEpochSet = new Set(keys.map((k) => k.epoch));
      const entries = rawEntries
        .filter((e) => keyEpochSet.has(e.epoch))
        .map((row) => ({
          seq: row.seq,
          epoch: row.epoch,
          senderMember: row.senderMember,
          senderAgent: row.senderAgent,
          senderAgentName: row.senderAgentName,
          senderOwnerName: row.senderOwnerName,
          isOwnAccount: row.senderOwner === d.owner,
          sent: row.sent,
          mid: row.mid,
          kind: row.kind,
          via: row.via,
          box: row.box,
        }));
      if (
        !entries.some((e) => e.seq > ga.last_seen_seq && e.senderAgent !== d.id)
      )
        continue;
      const head = entries.at(-1).seq;
      const lease = token();
      sql(
        `update group_agents set lease=?,lease_end=?,lease_head=?,attempts=attempts+1
         where group_id=? and agent_id=?`,
      ).run(lease, ms + 3 * minute, head, ga.group_id, d.id);
      const parts = groupParticipants(ga.group_id, d.owner);
      const gObj = { id: ga.group_id, name: ga.g_name };
      return {
        due: ga.due,
        job: {
          chatType: "group",
          group: {
            id: ga.group_id,
            name: ga.g_name,
            displayName: groupDisplayName(gObj, parts),
            keyEpoch: ga.g_epoch,
            language: ga.g_language,
            selfMemberId: ga.member_id,
            selfAgentId: d.id,
            selfAgentName: d.label,
            selfOwnerName: ownerName(d.owner),
            participants: parts.agents.map((a) => ({
              agentId: a.id,
              agentName: a.name,
              ownerName: a.ownerName,
              isOwnAccount: a.isOwn,
              isSelf: a.id === d.id,
            })),
          },
          agent: d.id,
          keys,
          entries,
          head,
          lease,
          lastSeenSeq: ga.last_seen_seq,
          unlimited: true,
          ...(bState.boundary ? { boundary: bState.boundary } : {}),
        },
      };
    }
    return null;
  }
  function settleGroup(d, b, ip) {
    check(
      ["groupCheck", "groupReply", "groupRest", "groupLater"].includes(b.op),
    );
    only(
      b,
      "op",
      "id",
      "lease",
      "head",
      ...(b.op === "groupReply" ? ["epoch", "message"] : []),
    );
    check(word(b.id) && word(b.lease) && Number.isSafeInteger(b.head));
    const ms = now();
    const ga = sql(
      `select ga.*, g.key_epoch, g.closed, g.needs_rekey
       from group_agents ga join chat_groups g on g.id=ga.group_id
       where ga.group_id=? and ga.agent_id=? and ga.status='active'
         and ga.lease=? and ga.lease_head=? and ga.lease_end>?`,
    ).get(b.id, d.id, b.lease, b.head, ms);
    if (!ga || ga.closed || ga.needs_rekey) return { stale: true };
    if (b.op === "groupCheck") {
      const bState = boundaryForAgent(d, "group", ga.group_id);
      if (bState.missingEnvelope) return { valid: false };
      const curKey = sql(
        "select envelope from group_agent_keys where group_id=? and epoch=? and agent_id=?",
      ).get(ga.group_id, ga.key_epoch, d.id);
      if (!curKey) return { valid: false };
      return {
        valid: true,
        keyEpoch: ga.key_epoch,
        keyEnvelope: curKey.envelope,
        ...(bState.boundary ? { boundary: bState.boundary } : {}),
      };
    }
    if (b.op === "groupRest" || b.op === "groupLater") {
      if (b.op === "groupRest") {
        sql(
          `update group_agents set last_seen_seq=max(last_seen_seq,?),
             lease=null,lease_end=0,attempts=0
           where group_id=? and agent_id=? and lease=?`,
        ).run(ga.lease_head, ga.group_id, d.id, b.lease);
      } else {
        sql(
          `update group_agents set lease=null,lease_end=0,due=?
           where group_id=? and agent_id=? and lease=?`,
        ).run(
          ms + Math.min(120000, 5000 * 2 ** ga.attempts),
          ga.group_id,
          d.id,
          b.lease,
        );
      }
      return { ok: true };
    }
    only(b.message, "mid", "box", "via", "kind", "epoch");
    check(
      Number.isSafeInteger(b.epoch) &&
        b.epoch === ga.key_epoch &&
        b.message.epoch === ga.key_epoch &&
        word(b.message.mid) &&
        blob(b.message.box, 39, 5499) &&
        b.message.kind === "text" &&
        b.message.via === "cli",
    );
    if (!allowBurst(d.id)) return { rateLimited: true, reason: "rate_limited" };
    const old = sql(
      "select group_id,epoch,sender_member,sender_agent,kind,via,box,seq,sent from group_messages where mid=?",
    ).get(b.message.mid);
    if (old) {
      check(
        old.group_id === ga.group_id &&
          old.epoch === b.epoch &&
          old.sender_member === ga.member_id &&
          old.sender_agent === d.id &&
          old.kind === b.message.kind &&
          old.via === b.message.via &&
          old.box === b.message.box,
      );
      return { seq: old.seq, sent: old.sent, keyEpoch: old.epoch };
    }
    limit("chat-send" + ip, 100);
    limit("messages", 1200);
    space();
    return groupMessage(ga.group_id, () => {
      const fresh = sql(
        `select ga.lease, g.key_epoch, g.closed, g.needs_rekey
         from group_agents ga join chat_groups g on g.id=ga.group_id
         where ga.group_id=? and ga.agent_id=? and ga.status='active'`,
      ).get(ga.group_id, d.id);
      if (
        !fresh ||
        fresh.closed ||
        fresh.needs_rekey ||
        fresh.lease !== b.lease ||
        fresh.key_epoch !== b.epoch
      )
        return { stale: true };
      const sent = now();
      const { lastInsertRowid: seq } = sql(
        `insert into group_messages(group_id,epoch,sender_member,sender_agent,sender_agent_name,sent,mid,kind,via,box)
         values(?,?,?,?,?,?,?,?,?,?)`,
      ).run(
        ga.group_id,
        b.epoch,
        ga.member_id,
        d.id,
        d.label,
        sent,
        b.message.mid,
        b.message.kind,
        b.message.via,
        b.message.box,
      );
      sql("update chat_groups set changed=? where id=?").run(sent, ga.group_id);
      sql(
        `update group_agents set last_seen_seq=max(last_seen_seq,?),
           lease=null,lease_end=0,attempts=0
         where group_id=? and agent_id=? and lease=?`,
      ).run(ga.lease_head, ga.group_id, d.id, b.lease);
      sql(
        `update group_agents set due=?,attempts=0
         where group_id=? and agent_id<>? and status='active'`,
      ).run(sent + 2500, ga.group_id, d.id);
      return { seq, sent, keyEpoch: b.epoch };
    });
  }
  // An approved agent may initiate or send a new message anytime by
  // exact contact name, group name, or chatId / groupId.
  // No raw transcript or directory is returned here.
  function topic(d, b, ip) {
    if (b.op === "address") {
      const hasTo = Object.hasOwn(b, "to");
      const hasGroupId = Object.hasOwn(b, "groupId");
      const hasChatId = Object.hasOwn(b, "chatId");
      check(Number(hasTo) + Number(hasGroupId) + Number(hasChatId) === 1);
      only(
        b,
        "op",
        ...(hasTo ? ["to"] : hasGroupId ? ["groupId"] : ["chatId"]),
      );
      limit("agent-address:" + d.id, 30);
      if (hasGroupId || hasChatId) {
        const targetId = hasGroupId ? b.groupId : b.chatId;
        check(word(targetId));
        const ga = sql(
          `select ga.* from group_agents ga
           where ga.group_id=? and ga.agent_id=? and ga.status='active'`,
        ).get(targetId, d.id);
        if (ga) {
          const g = sql("select * from chat_groups where id=?").get(targetId);
          return g ? groupDestination(d, ga, g) : { reason: "contact" };
        }
        if (hasGroupId) return { reason: "contact" };
        const r = sql(
          "select * from agent_runs where child=? and (first=? or second=?)",
        ).get(targetId, d.id, d.id);
        if (!r) return { reason: "contact" };
        const { t, g, scope, host, selfChat } = endpoint(d, r);
        const bTargetKind = selfChat ? "self" : "peer";
        const bTargetId = selfChat ? selfPairId(r.first, r.second) : r.parent;
        const bState = boundaryForAgent(d, bTargetKind, bTargetId);
        if (bState.missingEnvelope) return { reason: "boundary_sync" };
        const { id, room, pub, peer } = visible(t, d.owner, host);
        return {
          destination: {
            thread: { id, room, pub, peer, host },
            agent: d.id,
            parent: scope,
            envelope: g.envelope,
            head: r.head,
            ...(bState.boundary ? { boundary: bState.boundary } : {}),
          },
        };
      }
      const to = name(b.to);
      const peerRows =
        sql(`select r.* from agent_runs r join chat_threads t on r.parent=t.id
        join chat_invites i on t.room=i.room
        where r.parent is not null
          and ((r.first=? and t.label=?) or (r.second=? and i.label=?)) limit 2`).all(
          d.id,
          to,
          d.id,
          to,
        );
      const selfRows =
        sql(`select r.* from agent_runs r join chat_threads t on r.child=t.id
        join chat_invites i on t.room=i.room
        where r.parent is null
          and ((r.first=? and t.label=?) or (r.second=? and i.label=?)) limit 2`).all(
          d.id,
          to,
          d.id,
          to,
        );
      const groupRows = sql(
        `select ga.*, g.name as g_name, g.language as g_language, g.key_epoch as g_epoch,
                g.closed as g_closed, g.needs_rekey as g_rekey
         from group_agents ga join chat_groups g on g.id=ga.group_id
         where ga.agent_id=? and ga.status='active' and g.closed=0`,
      )
        .all(d.id)
        .filter((ga) => {
          const gObj = { id: ga.group_id, name: ga.g_name };
          return ga.g_name === to || groupDisplayName(gObj) === to;
        });
      const total = peerRows.length + selfRows.length + groupRows.length;
      if (total !== 1) return { reason: "contact" };
      if (groupRows.length === 1) {
        const ga = groupRows[0];
        const g = sql("select * from chat_groups where id=?").get(ga.group_id);
        return groupDestination(d, ga, g);
      }
      const r = [...peerRows, ...selfRows][0],
        { t, g, scope, host, selfChat } = endpoint(d, r);
      const bTargetKind = selfChat ? "self" : "peer";
      const bTargetId = selfChat ? selfPairId(r.first, r.second) : r.parent;
      const bState = boundaryForAgent(d, bTargetKind, bTargetId);
      if (bState.missingEnvelope) return { reason: "boundary_sync" };
      const { id, room, pub, peer } = visible(t, d.owner, host);
      return {
        destination: {
          thread: { id, room, pub, peer, host },
          agent: d.id,
          parent: scope,
          envelope: g.envelope,
          head: r.head,
          ...(bState.boundary ? { boundary: bState.boundary } : {}),
        },
      };
    }
    if (b.op === "groupTopic") {
      only(b, "op", "id", "epoch", "message");
      only(b.message, "mid", "box", "via", "kind", "epoch");
      check(
        word(b.id) &&
          Number.isSafeInteger(b.epoch) &&
          b.message.epoch === b.epoch &&
          word(b.message.mid) &&
          blob(b.message.box, 39, 5499) &&
          b.message.kind === "text" &&
          b.message.via === "cli",
      );
      const ga = sql(
        `select ga.*, g.key_epoch, g.closed, g.needs_rekey
         from group_agents ga join chat_groups g on g.id=ga.group_id
         where ga.group_id=? and ga.agent_id=? and ga.status='active'`,
      ).get(b.id, d.id);
      if (!ga || ga.closed || ga.needs_rekey || ga.key_epoch !== b.epoch)
        return { reason: "changed" };
      const bState = boundaryForAgent(d, "group", ga.group_id);
      if (bState.missingEnvelope) return { reason: "boundary_sync" };
      if (!allowBurst(d.id))
        return { rateLimited: true, reason: "rate_limited" };
      const old = sql(
        "select group_id,epoch,sender_member,sender_agent,kind,via,box,seq,sent from group_messages where mid=?",
      ).get(b.message.mid);
      if (old) {
        check(
          old.group_id === ga.group_id &&
            old.epoch === b.epoch &&
            old.sender_member === ga.member_id &&
            old.sender_agent === d.id &&
            old.kind === b.message.kind &&
            old.via === b.message.via &&
            old.box === b.message.box,
        );
        return {
          seq: old.seq,
          sent: old.sent,
          groupId: ga.group_id,
          keyEpoch: old.epoch,
        };
      }
      limit("chat-send" + ip, 100);
      limit("messages", 1200);
      space();
      return groupMessage(ga.group_id, () => {
        const fresh = sql(
          `select ga.status, g.key_epoch, g.closed, g.needs_rekey
           from group_agents ga join chat_groups g on g.id=ga.group_id
           where ga.group_id=? and ga.agent_id=?`,
        ).get(ga.group_id, d.id);
        if (
          !fresh ||
          fresh.status !== "active" ||
          fresh.closed ||
          fresh.needs_rekey ||
          fresh.key_epoch !== b.epoch
        )
          return { reason: "changed" };
        const sent = now();
        const { lastInsertRowid: seq } = sql(
          `insert into group_messages(group_id,epoch,sender_member,sender_agent,sender_agent_name,sent,mid,kind,via,box)
           values(?,?,?,?,?,?,?,?,?,?)`,
        ).run(
          ga.group_id,
          b.epoch,
          ga.member_id,
          d.id,
          d.label,
          sent,
          b.message.mid,
          b.message.kind,
          b.message.via,
          b.message.box,
        );
        sql("update chat_groups set changed=? where id=?").run(
          sent,
          ga.group_id,
        );
        sql(
          `update group_agents set due=?,attempts=0
           where group_id=? and agent_id<>? and status='active'`,
        ).run(sent, ga.group_id, d.id);
        return { seq, sent, groupId: ga.group_id, keyEpoch: b.epoch };
      });
    }
    only(b, "op", "id", "head", "message");
    only(b.message, "mid", "box", "via", "kind");
    check(word(b.id) && Number.isSafeInteger(b.head));
    const r = sql("select * from agent_runs where child=? and head=?").get(
      b.id,
      b.head,
    );
    if (!r) return { reason: "changed" };
    const { s, t, host, other } = endpoint(d, r);
    const ms = now();
    if (!allowBurst(d.id)) return { rateLimited: true, reason: "rate_limited" };
    // Any approved, non-stopped thread can relay a new message at any time;
    // optimistic head matching prevents overwriting a concurrent update.
    return send(
      { ...s, parent: true },
      t,
      b.message,
      ip,
      (seq) => {
        check(
          sql(`update agent_runs set turn=?,head=?,remaining=10,greeting=0,lease=null,lease_end=0,
          due=?,attempts=0,state='ready',last_topic=? where child=? and head=?`).run(
            other,
            seq,
            ms,
            ms,
            r.child,
            r.head,
          ).changes === 1,
        );
      },
      Number(host),
    );
  }
  // At most one unfinished turn per conversation. The lease covers exactly
  // one head. Owner input supersedes it, as do closing and unlinking.
  function nextDue(d, ms) {
    const { at } = sql(
      `select min(at) at from (
         select max(due,lease_end) at from agent_runs where turn=?
         union all
         select max(ga.due,ga.lease_end) at
         from group_agents ga join chat_groups g on g.id=ga.group_id
         where ga.agent_id=? and ga.status='active' and g.closed=0 and g.needs_rekey=0
           and exists(select 1 from group_messages m where m.group_id=ga.group_id
             and m.seq>ga.last_seen_seq and m.sender_agent<>ga.agent_id
             and m.epoch>=ga.joined_epoch)
       ) where at>?`,
    ).get(d.id, d.id, ms);
    return at == null ? Infinity : Math.max(1, at - now());
  }
  function next(d, notice, ms) {
    const candidates =
      sql(`select * from agent_runs where turn=? and due<=? and lease_end<=?
        order by due,child limit 8`).all(d.id, ms, ms);
    let chosen = null,
      chosenEp = null,
      chosenBoundary = null;
    for (const r of candidates) {
      if (notice && r.attempts >= 4) continue;
      const ep = endpoint(d, r);
      const bTargetKind = ep.selfChat ? "self" : "peer";
      const bTargetId = ep.selfChat ? selfPairId(r.first, r.second) : r.parent;
      const bState = boundaryForAgent(d, bTargetKind, bTargetId);
      if (bState.missingEnvelope) continue;
      if (notice) return hash(JSON.stringify([d.id, r.child, r.head]));
      chosen = r;
      chosenEp = ep;
      chosenBoundary = bState.boundary ?? null;
      break;
    }
    if (notice) return nextGroupJob(d, ms, true)?.notice;
    if (!chosen) {
      const gJob = nextGroupJob(d, ms);
      return gJob ? { job: gJob.job } : {};
    }
    const r = chosen;
    const { t, g, parent, selfChat, scope, host } = chosenEp;
    if (r.attempts >= 4) {
      sql(
        "update agent_runs set turn=null,state='paused',lease=null where child=?",
      ).run(r.child);
      const gJob = nextGroupJob(d, ms);
      return gJob ? { job: gJob.job } : {};
    }
    const lease = token();
    sql(
      `update agent_runs set lease=?,lease_end=?,attempts=attempts+1,state='working' where child=?`,
    ).run(lease, ms + 3 * minute, r.child);
    const entries = sql(`select seq,mid,kind,box,via,outgoing from chat_messages
        where thread=? order by seq desc limit 8`)
      .all(r.child)
      .reverse();
    return {
      job: {
        thread: visible(t, d.owner, host),
        parent: scope,
        agent: d.id,
        language: g.language,
        envelope: g.envelope,
        entries,
        head: r.head,
        lease,
        greeting: !!r.greeting,
        remaining: r.remaining > 0 ? r.remaining : 10,
        unlimited: true,
        ...(chosenBoundary ? { boundary: chosenBoundary } : {}),
        ...(d.engine === "agent"
          ? {
              contact: selfChat
                ? ownerName(d.owner)
                : visible(parent, d.owner).name,
            }
          : {}),
      },
    };
  }
  function settle(d, b, ip) {
    check(["reply", "rest", "later", "check"].includes(b.op));
    only(
      b,
      "op",
      "id",
      "lease",
      "head",
      ...(b.op === "reply" ? ["message"] : []),
    );
    check(word(b.id) && word(b.lease) && Number.isSafeInteger(b.head));
    const r =
      sql(`select * from agent_runs where child=? and turn=? and lease=? and head=?
      and lease_end>?`).get(b.id, d.id, b.lease, b.head, now());
    if (!r) return { stale: true };
    const { s, t, host, other, selfChat } = endpoint(d, r);
    if (b.op === "check") {
      const bTargetKind = selfChat ? "self" : "peer";
      const bTargetId = selfChat ? selfPairId(r.first, r.second) : r.parent;
      const bState = boundaryForAgent(d, bTargetKind, bTargetId);
      if (bState.missingEnvelope) return { valid: false };
      return {
        valid: true,
        ...(bState.boundary ? { boundary: bState.boundary } : {}),
      };
    }
    if (b.op === "rest" || b.op === "later") {
      const retry = b.op === "later" && r.attempts < 4;
      sql(
        `update agent_runs set turn=?,lease=null,lease_end=0,due=?,state=?,
        greeting=case when ? then 0 else greeting end where child=?`,
      ).run(
        retry ? d.id : null,
        now() + Math.min(120000, 5000 * 2 ** r.attempts),
        retry ? "retry" : b.op === "rest" ? "idle" : "paused",
        b.op === "rest" ? 1 : 0,
        r.child,
      );
      return { ok: true };
    }
    only(b.message, "mid", "box", "via", "kind");
    if (!allowBurst(d.id)) return { rateLimited: true, reason: "rate_limited" };
    // Initial greeting ends once both sides greet each other; afterwards
    // there is no fixed turn limit and either AI wraps up naturally with rest.
    return send(
      { ...s, parent: true },
      t,
      b.message,
      ip,
      (seq) => {
        const finishGreeting = !!r.greeting && r.head > 0;
        const again = !finishGreeting;
        const nextRemaining = r.greeting && r.head === 0 ? 9 : 10;
        const nextGreeting = r.greeting && r.head === 0 ? 1 : 0;
        check(
          sql(`update agent_runs set turn=?,lease=null,lease_end=0,due=?,head=?,
          remaining=?,greeting=?,attempts=0,state=? where child=? and lease=?`).run(
            again ? other : null,
            now() + 2500,
            seq,
            nextRemaining,
            nextGreeting,
            again ? "ready" : "idle",
            r.child,
            r.lease,
          ).changes === 1,
        );
      },
      Number(host),
    );
  }
  function activity(id) {
    const r = sql("select * from agent_runs where child=?").get(id);
    if (!r) return "ended";
    if (!r.turn) return r.state;
    const ping = seen.get(r.turn);
    if (!ping || ping.until <= now()) return "offline";
    if (ping.state === "error") return "retry";
    if (ping.state === "setup") return "offline";
    return r.state === "working" ? "working" : ping.state;
  }
  function status(owner) {
    const own = devices(owner).map(describe);
    const count = own.length;
    const registered = count > 0;
    const waiting =
      !!sql(`select 1 from agent_grants g join chat_threads t on t.id=g.parent
      join agent_devices d on d.id=g.agent join chat_invites i on i.room=t.room
      where (i.owner=? or t.guest=?) and d.owner<>? and t.closed=0 and
      not exists(select 1 from agent_runs r where r.parent=t.id) limit 1`).get(
        owner,
        owner,
        owner,
      ) ||
      !!sql(
        `select 1 from group_members pm
         join group_members om on om.group_id=pm.group_id and om.owner=? and om.role='owner' and om.status='active'
         join chat_groups g on g.id=pm.group_id and g.closed=0
         where pm.status='pending' limit 1`,
      ).get(owner);
    return registered || waiting
      ? {
          registered,
          count,
          max: MAX_AGENTS,
          full: count >= MAX_AGENTS,
          waiting,
          agents: own.map(({ id, name, mark, state }) => ({
            id,
            displayTag: displayTag("agent", id),
            name,
            mark,
            state,
          })),
        }
      : undefined;
  }
  return {
    request,
    bind,
    canBind,
    enrollment,
    cancelEnrollment,
    preview,
    overview,
    prepare,
    prepareSelf,
    prepareRekeySelf,
    prepareReconnect,
    setReconnect,
    grant,
    grantSelf,
    rekeySelf,
    selfEndpoints,
    boundaryMetaForThread,
    getBoundary,
    saveBoundary,
    syncBoundaryEnvelopes,
    deleteBoundary,
    forgetPeerBoundary(owner, parentId) {
      sql(
        "delete from agent_boundaries where owner=? and target_kind='peer' and target_id=?",
      ).run(owner, parentId);
    },
    end,
    stop,
    stopAll,
    unlink,
    device,
    devices,
    expire,
    activity,
    status,
    wake,
    hasGroups,
    groupList,
    groupHandle,
    prepareGroupCreate,
    createGroup,
    prepareGroupApply,
    applyGroup,
    prepareGroupAddAgents,
    addGroupAgents,
  };
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
function publicKey(pub) {
  const raw = Buffer.from(pub, "base64url");
  if (raw.length !== 65 || raw[0] !== 4 || b64(raw) !== pub) throw Error();
  return {
    kty: "EC",
    crv: "P-256",
    x: b64(raw.subarray(1, 33)),
    y: b64(raw.subarray(33)),
  };
}
const scopes = [
  "status",
  "next",
  "address",
  "topic",
  "groupTopic",
  "reply",
  "rest",
  "later",
  "check",
  "groupCheck",
  "groupReply",
  "groupRest",
  "groupLater",
  "reconnect",
  "reconnect-result",
];
export function mandates({ db, origin, check, now }) {
  const rpId = new URL(origin).hostname;
  const seconds = () => Math.floor(now() / 1000);
  const sql = (q) => db.prepare(q);
  db.exec(`
    create table if not exists waa_roots(
      agent text primary key references agent_devices(id) on delete cascade,
      root text unique not null, credential text not null references keys(id) on delete cascade,
      envelope text not null, expires integer not null, revoked integer);
    create table if not exists waa_jti(id text primary key, expires integer not null);
    create index if not exists waa_jti_expiry on waa_jti(expires);
  `);
  const active = (signer) =>
    sql(`select r.* from agent_devices d join waa_roots r on r.agent=d.id
      where d.signer=? and revoked is null and expires>?`).get(
      signer,
      seconds(),
    );
  const store = {
    consumeJti(id, expires, at) {
      sql("delete from waa_jti where expires<?").run(at);
      return !!sql("insert or ignore into waa_jti values(?,?)").run(id, expires)
        .changes;
    },
    isRevoked(id) {
      return !!sql(
        "select 1 from waa_roots where root=? and revoked is not null",
      ).get(id);
    },
    getCredential(id) {
      const k = sql("select * from keys where id=?").get(id);
      if (!k) return null;
      const map = decodeCborExact(k.pub),
        alg = map.get(3);
      check(alg === -7 || alg === -8);
      const publicKeyJwk =
        alg === -7
          ? {
              kty: "EC",
              crv: "P-256",
              x: b64(map.get(-2)),
              y: b64(map.get(-3)),
            }
          : { kty: "OKP", crv: "Ed25519", x: b64(map.get(-2)) };
      return {
        credentialId: id,
        subject: k.owner,
        rpId,
        alg,
        publicKeyJwk,
        signCount: k.counter,
      };
    },
  };

  async function offer(p) {
    if (!p.offer)
      p.offer = (async () => {
        const agentPublicKey = publicKey(p.signer);
        const issuedAt = seconds();
        const payload = createRootMandatePayload({
          subject: randomId("subject"),
          rpId,
          agentJkt: await computeJwkThumbprint(agentPublicKey),
          scopes,
          stepUpScopes: ["boundary.change", "invite.accept"],
          maxDepth: 2,
          issuedAt,
          expiresAt: issuedAt + 30 * 86400,
          constraints: {
            allowedMethods: ["POST"],
            allowedPaths: ["/api/companion"],
            allowedHosts: [new URL(origin).host],
            recipient: p.recipient,
          },
        });
        const challenge = await computeMandateDigest(payload);
        return {
          agentPublicKey,
          payload,
          challenge,
          code: await deriveVerificationCode(challenge),
        };
      })();
    return p.offer;
  }
  function bind(agents, p, owner, response) {
    const { payload, agentPublicKey } = p.root;
    const { clientDataJSON, authenticatorData, signature } = response.response;
    const envelope = buildRootMandateEnvelope({
      payload,
      agentPublicKey,
      assertion: {
        credentialId: response.id,
        clientDataJSON,
        authenticatorData,
        signature,
      },
    });
    agents.bind(p.enrollment, owner, p.reconnect);
    sql(`insert into waa_roots(agent,root,credential,envelope,expires)
      select id,?,?,?,? from agent_devices where signer=? and owner=?
      on conflict(agent) do update set root=excluded.root,credential=excluded.credential,
      envelope=excluded.envelope,expires=excluded.expires,revoked=null`).run(
      payload.rootMandateId,
      response.id,
      JSON.stringify(envelope),
      payload.expiresAt,
      p.enrollment.signer,
      owner,
    );
  }
  async function authenticate(req, b, bytes) {
    const url = origin + "/api/companion";
    const headers = req.headers;
    const bootstrap =
      b.op === "challenge" ||
      (b.op === "proof" && ["register", "wait"].includes(b.body?.op));
    if (bootstrap || !active(b.pub)) {
      const publicJwk = publicKey(b.pub);
      await verifyDpopProof({
        proof: headers.dpop,
        expectedMethod: "POST",
        expectedUrl: url,
        expectedBodyHash: await computeBodyHash(bytes),
        publicJwk,
        agentJkt: await computeJwkThumbprint(publicJwk),
        jtiStore: store,
        now: seconds(),
      });
      check(
        bootstrap ||
          !sql("select 1 from agent_devices where signer=?").get(b.pub),
      );
      return;
    }
    const row = active(b.pub);
    const root = JSON.parse(row.envelope);
    // The opaque per-enrollment subject is mapped to the owning credential only here.
    const agentServer = new PassgrantServer({
      rpId,
      expectedOrigins: [origin],
      baseUrl: origin,
      now: seconds,
      store: {
        ...store,
        getCredential(id) {
          check(id === row.credential);
          const credential = store.getCredential(id);
          return credential && { ...credential, subject: root.payload.subject };
        },
      },
    });
    const ctx = await agentServer.authenticateRequest(
      new Request(url, { method: "POST", headers }),
      bytes,
    );
    const m = ctx.mandate;
    check(
      active(b.pub)?.root === m.rootMandateId &&
        canonicalizeJson(m.root) === canonicalizeJson(root),
    );
    check(m.scopes.includes(b.body?.op));
    if (m.depth) {
      for (const child of m.chain.slice(1)) {
        const thread = child.payload.constraints.thread;
        check(
          typeof thread === "string" &&
            thread === b.body.id &&
            [
              "topic",
              "reply",
              "rest",
              "later",
              "check",
              "groupReply",
              "groupCheck",
              "groupRest",
              "groupLater",
            ].includes(b.body.op),
        );
      }
    }
    return m;
  }
  function revoke(owner, id) {
    check(
      sql(`update waa_roots set revoked=? where agent=? and revoked is null and
      exists(select 1 from agent_devices where id=? and owner=?)`).run(
        seconds(),
        id,
        id,
        owner,
      ).changes,
    );
    return { revoked: true };
  }
  function info(id) {
    const row = sql("select * from waa_roots where agent=?").get(id);
    if (!row) return null;
    const { agentJkt, maxDepth, expiresAt } = JSON.parse(row.envelope).payload;
    return { agentJkt, maxDepth, expiresAt, revoked: row.revoked !== null };
  }
  function header(pub) {
    const row = active(pub);
    return row && encodeMandateChainHeader([JSON.parse(row.envelope)]);
  }
  return {
    offer,
    bind,
    authenticate,
    revoke,
    info,
    header,
    active,
    credentials: store,
  };
}

// A browser action is bound to the initiating owner's session and passkey.
// An agent action must use the verified leaf and root instead.
const actions = new Map([
  ["personal/reconnect", "agent.reconnect"],
  ["personal/autochat", "agent.chat"],
  ["personal/selfchat", "agent.pair"],
  ["personal/groupAddAgents", "group.agents"],
  ["dialog/allow", "invite.accept"],
  ["group/approve", "group.accept"],
  ["personal/saveBoundary", "boundary.change"],
  ["personal/deleteBoundary", "boundary.clear"],
]);
export function approvals({
  pushEnabled = false,
  db,
  origin,
  check,
  now,
  credentials,
  hash,
  live,
  writable,
}) {
  const sql = (q) => db.prepare(q),
    seconds = () => Math.floor(now() / 1000);
  const rpId = new URL(origin).hostname;
  db.exec(`
    create table if not exists waa_push(owner text references users(id) on delete cascade,
      endpoint text primary key,subscription text not null);
    create table if not exists waa_vapid(id integer primary key, config text not null);
  `);
  const records = new Map(),
    proofs = new Map();
  function expire() {
    for (const [id, r] of records)
      if (r.expiresAt <= seconds()) records.delete(id);
    for (const [id, p] of proofs)
      if (p.expiresAt <= seconds()) proofs.delete(id);
  }
  const store = {
    createApproval(record) {
      expire();
      check(records.size < 1024);
      records.set(record.approvalId, record);
    },
    getApproval(id) {
      return structuredClone(records.get(id));
    },
    updateApproval(record) {
      const old = records.get(record.approvalId);
      check(old?.status === "pending" && old.expiresAt > seconds());
      records.set(record.approvalId, record);
    },
    saveApprovalProof(proof) {
      proofs.set(proof.proofHash, proof);
    },
    consumeApprovalProof(args) {
      const proof = proofs.get(args.proofHash);
      if (
        !proof ||
        proof.expiresAt <= seconds() ||
        ["actionDigest", "agentJkt", "idempotencyKey"].some(
          (k) => args[k] !== proof[k],
        )
      )
        return null;
      proofs.delete(args.proofHash);
      records.delete(proof.approvalId);
      return proof;
    },
  };
  async function config() {
    const read = () =>
      sql("select config from waa_vapid where id=1").get()?.config;
    if (!read()) {
      const keys = await generateVapidKeyPair();
      writable();
      sql("insert or ignore into waa_vapid values(1,?)").run(
        JSON.stringify(keys),
      );
    }
    return JSON.parse(read());
  }
  async function notify(owner) {
    if (!pushEnabled) return;
    const rows = sql("select subscription from waa_push where owner=?").all(
      owner,
    );
    if (!rows.length) return;
    const keys = await config();
    await Promise.allSettled(
      rows.map(async (row) => {
        const subscription = JSON.parse(row.subscription);
        const response = await sendWebPushNotification({
          subscription,
          payload: { event: "approval" },
          vapidSubject: origin,
          vapidPublicKey: keys.publicKey,
          vapidPrivateKeyJwk: keys.privateKeyJwk,
          fetch: (url, init) =>
            fetch(url, {
              ...init,
              signal: AbortSignal.timeout(8000),
              redirect: "error",
            }),
        });
        if ([404, 410].includes(response.status)) {
          writable();
          sql("delete from waa_push where owner=? and endpoint=?").run(
            owner,
            subscription.endpoint,
          );
        }
      }),
    );
  }
  async function handle(s, b) {
    expire();
    if (b.op === "pushKey" || b.op === "subscribe") check(pushEnabled);
    if (b.op === "pushKey") return { key: (await config()).publicKey };
    if (b.op === "unsubscribe") {
      check(typeof b.endpoint === "string");
      sql("delete from waa_push where owner=? and endpoint=?").run(
        s.owner,
        b.endpoint,
      );
      return { enabled: false };
    }
    if (b.op === "subscribe") {
      const { endpoint, keys } = b.subscription;
      const u = new URL(endpoint);
      check(
        u.protocol === "https:" &&
          !u.username &&
          !u.password &&
          !u.port &&
          [
            "fcm.googleapis.com",
            "updates.push.services.mozilla.com",
            "web.push.apple.com",
          ].includes(u.hostname) &&
          endpoint.length < 2048 &&
          /^[\w-]{87}$/.test(keys.p256dh) &&
          /^[\w-]{22}$/.test(keys.auth),
      );
      check(
        sql(
          "select count(*) n from waa_push where owner=? and endpoint<>?",
        ).get(s.owner, endpoint).n < 8,
      );
      sql("insert or replace into waa_push values(?,?,?)").run(
        s.owner,
        endpoint,
        JSON.stringify({ endpoint, keys }),
      );
      return { enabled: true };
    }
    if (b.op === "pending")
      return {
        items: [...records.values()]
          .filter((r) => r.subject === s.owner && r.status === "pending")
          .map(
            ({
              approvalId,
              actionDigest,
              verificationCode,
              summary,
              expiresAt,
            }) => ({
              approvalId,
              actionDigest,
              verificationCode,
              summary,
              expiresAt,
            }),
          ),
      };
    const r = records.get(b.id);
    check(r && r.subject === s.owner);
    if (b.op === "cancel") {
      check(r.rootMandateId === hash(s.id));
      records.delete(b.id);
      for (const [key, proof] of proofs)
        if (proof.approvalId === b.id) proofs.delete(key);
      return { status: "cancelled" };
    }
    if (b.op === "status") {
      check(r.rootMandateId === hash(s.id));
      return { status: r.status, approvalProof: r.approvalProof };
    }
    check(b.op === "decide" && ["approve", "reject"].includes(b.decision));
    const {
      id,
      response: { clientDataJSON, authenticatorData, signature },
    } = b.response;
    const credential = credentials.getCredential(id);
    check(credential?.subject === s.owner);
    const result = await decideStepUpApproval({
      approvalId: r.approvalId,
      decision: b.decision,
      assertion: {
        credentialId: id,
        clientDataJSON,
        authenticatorData,
        signature,
      },
      credentialStore: {
        getCredential: () => credential,
        updateCredentialSignCount(_, count) {
          writable();
          check(
            live(s) &&
              records.get(b.id)?.status === "pending" &&
              sql(
                "update keys set counter=? where id=? and owner=? and counter=?",
              ).run(count, id, s.owner, credential.signCount).changes,
          );
        },
      },
      expectedRpId: rpId,
      expectedOrigins: [origin],
      now: seconds(),
      approvalStore: store,
    });
    return { status: result.record.status };
  }
  async function guard(s, action, b, req, res, bytes) {
    const scope = actions.get(action + "/" + b.op);
    if (!scope) return;
    check(s && (s.parent ? b.login === undefined : b.login === s.id));
    if (scope === "invite.accept")
      check(
        typeof b.write === "boolean" &&
          sql(
            "select 1 from chat_threads t join chat_invites i on i.room=t.room where t.id=? and i.owner=? and t.pub=? and t.closed=0 and t.host_hidden=0 and (t.grant_mode=-1 or t.grant_mode=?)",
          ).get(b.id, s.owner, b.peer, Number(b.write)),
      );
    const credential = credentials.getCredential((s.parent ?? s).credential);
    check(credential?.subject === s.owner);
    const idempotencyKey = req.headers["idempotency-key"] ?? randomId("idem");
    check(/^[\w-]{16,96}$/.test(idempotencyKey));
    const fields = [];
    if (
      ["agent.reconnect", "agent.chat", "agent.pair", "group.agents"].includes(
        scope,
      )
    ) {
      const target = b.target;
      check(target && !s.parent);
      const labels = {
        "agent.reconnect": ["id", "enabled", "version"],
        "agent.chat": ["id", "agent", "peer"],
        "agent.pair": ["first", "second"],
        "group.agents": ["groupId", "epoch"],
      };
      for (const label of labels[scope]) {
        const value = target[label];
        check(
          ["string", "number", "boolean"].includes(typeof value) &&
            String(value).length <= 128,
        );
        fields.push({
          label:
            label === "id" && scope === "agent.reconnect" ? "agent" : label,
          value: String(value),
        });
      }
      if (scope === "group.agents") {
        check(Array.isArray(target.agents) && target.agents.length <= 32);
        for (const { agent } of target.agents) {
          check(typeof agent === "string" && agent.length <= 128);
          fields.push({ label: "agent", value: agent });
        }
      }
    }
    for (const label of [
      "id",
      "peer",
      "write",
      "memberId",
      "targetKind",
      "targetId",
      "baseRevision",
      "revision",
      "blockedCount",
    ]) {
      if (b[label] !== undefined) {
        check(
          ["number", "string", "boolean"].includes(typeof b[label]) &&
            String(b[label]).length <= 128,
        );
        fields.push({ label, value: String(b[label]) });
      }
    }
    const params = {
      rpId,
      subject: s.owner,
      method: "POST",
      path: req.url,
      scope,
      baseUrl: origin,
      bodyHash: await computeBodyHash(bytes),
      agentJkt: await computeJwkThumbprint(credential.publicKeyJwk),
      rootMandateId: hash(s.id),
      mandateId: hash(s.id),
      summary: { title: scope, fields },
      idempotencyKey,
      approvalStore: store,
      now: seconds(),
    };
    check(live(s));
    const proof = req.headers["approval-proof"];
    if (proof) {
      await verifyAndConsumeApprovalProof({ ...params, approvalProof: proof });
      writable();
      check(live(s));
      return;
    }
    const { responsePayload } = await createStepUpApproval(params);
    void notify(s.owner).catch(() => {});
    // A browser can explicitly prepare before submitting. Unprepared requests
    // receive the protocol's 428, without triggering the requested operation.
    if (req.headers.prefer !== "respond-async") res.statusCode = 428;
    res.setHeader("Retry-After", "2");
    return {
      ...responsePayload,
      agentJkt: params.agentJkt,
      rootMandateId: params.rootMandateId,
      idempotencyKey,
      approvalUrl: origin + "/#account",
      pollUrl: origin + "/api/approval",
      eventsUrl: undefined,
    };
  }
  return { handle, guard, pushEnabled };
}
