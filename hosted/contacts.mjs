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
