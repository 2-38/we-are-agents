import { createHash, verify } from "node:crypto";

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

// A durable conversation is one approved pair. Invite expiry only applies to
// admissions. The relay commits ciphertext BEFORE acknowledging a send; Watch
// is a reader, never the process responsible for keeping a transcript alive.
export function dialogStore({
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
  function pair(s, id) {
    check(word(id));
    const t = sql(base + "where t.id=?").get(id);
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
  function visible(t, owner) {
    const host = t.owner === owner;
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
    const threads =
      sql(`select t.id,t.room,t.guest,t.pub,t.label,t.origin,t.grant_mode,t.closed,
      t.created,t.changed,i.owner,i.pub as host_pub,i.label as host_label,i.origin as host_origin,
      exists(select 1 from chat_messages m where m.thread=t.id and m.outgoing=(t.guest=?)
          and m.seq>case when i.owner=? then t.host_seen else t.guest_seen end) as unread
      from chat_threads t join chat_invites i on i.room=t.room
      where t.id in (
        select p.id from chat_threads p join chat_invites j on j.room=p.room
        where j.owner=? and p.host_hidden=0
        union all select id from chat_threads where guest=? and guest_hidden=0)
        and (t.grant_mode>=0 or t.created>?)
      order by (t.grant_mode=-1) desc,t.changed desc,t.id`)
        .all(s.owner, s.owner, s.owner, s.owner, now() - day)
        .map((t) => ({ ...visible(t, s.owner), unread: !!t.unread }));
    offers?.addTo(s, invites, threads);
    return { invites, threads };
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
    if (!s.parent) {
      response.backup = host ? t.host_backup : t.backup;
      response.seen = host ? t.host_seen : t.guest_seen;
    }
    if (t.grant_mode < 0) return { ...response, messages: [] };
    // CLI tools get only the new session's stream. A Watch page can page back
    // from the newest record; a live cursor advances in ascending order.
    const forward = b.after !== undefined;
    check(!s.parent || (forward && b.before === undefined));
    const messages = sql(
      `select m.seq,m.sent,m.outgoing,m.mid,m.kind,m.via,m.box from chat_messages m
      where m.thread=? and m.seq>? and m.seq<? order by m.seq ` +
        (forward ? "asc" : "desc") +
        " limit 51",
    ).all(t.id, after, before);
    response.more = messages.length > 50;
    if (response.more) messages.pop();
    response.messages = forward ? messages : messages.reverse();
    return response;
  }
  const canSend = (s, t) =>
    t.grant_mode >= 0 &&
    !t.closed &&
    (t.owner === s.owner || t.grant_mode === 1);
  function send(s, t, b, ip) {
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
    const side = Number(s.owner === t.owner);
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
    return batch(() => {
      const { lastInsertRowid: seq } = sql(
        "insert into chat_messages(thread,outgoing,sent,mid,kind,via,box) values(?,?,?,?,?,?,?)",
      ).run(t.id, side, sent, b.mid, b.kind, b.via, b.box);
      sql("update chat_threads set changed=? where id=?").run(sent, t.id);
      return { seq, sent };
    });
  }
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
      return {};
    }
    if (b.op === "decline") {
      check(t.grant_mode === -1);
      sql("delete from chat_threads where id=?").run(t.id);
      return {};
    }
    check(t.grant_mode >= 0 && ["end", "forget"].includes(b.op));
    if (b.op === "end") {
      sql("update chat_threads set closed=1,changed=? where id=?").run(
        now(),
        t.id,
      );
    } else {
      check(t.closed);
      const field = host ? "host_hidden" : "guest_hidden";
      sql("update chat_threads set " + field + "=1 where id=?").run(t.id);
      sql(
        "delete from chat_threads where id=? and host_hidden and guest_hidden",
      ).run(t.id);
    }
    return {};
  }
  function expire() {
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
