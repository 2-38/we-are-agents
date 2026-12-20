import { DatabaseSync } from "node:sqlite";
import { dialogStore } from "./contacts.mjs";

export function fixture(self = false) {
  const db = new DatabaseSync(":memory:");
  db.exec(
    "create table users(id text primary key); insert into users values('a'),('b')",
  );
  const sql = (q) => db.prepare(q);
  const store = dialogStore({
    db,
    sql,
    minute: 60000,
    now: Date.now,
    limit: () => {},
    check(ok) {
      if (!ok) throw Error("invalid fixture request");
    },
  });
  const id = "t".repeat(43);
  db.exec(
    "insert into chat_invites values('room','a','pub','ticket','A','watch',null,0,0,0)",
  );
  sql(
    "insert into chat_threads(id,room,guest,pub,label,origin,grant_mode,created,changed) values(?,'room',?,'peer','B','watch',1,0,0)",
  ).run(id, self ? "a" : "b");
  function seed(n, outgoing = 1, via = "watch") {
    sql(`with recursive rows(x) as (values(1) union all select x+1 from rows where x<?)
      insert into chat_messages(thread,outgoing,sent,mid,kind,via,box)
      select ?,?,0, printf('%043d',x+(select count(*) from chat_messages)), 'text',?,printf('%0256d',0) from rows`).run(
      n,
      id,
      outgoing,
      via,
    );
  }
  const call = (op, fields = {}, owner = "a") =>
    store.handle({ owner }, { id, op, ...fields }, "local");
  return { db, seed, call };
}
