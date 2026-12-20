//! A local queue and private session directory. Only public routes and explicit
//! envelopes cross the relay. Never export session keys, workspace paths or PIDs.
use super::*;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::HashMap,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
pub(crate) fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing field".into())
}
pub(crate) fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Member {
    pub id: String,
    pub machine: String,
    pub person: String,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Mail {
    id: String,
    from: String,
    to: String,
    body: String,
    reply_to: Option<String>,
    wake: bool,
    sent_at: i64,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Batch {
    sessions: Vec<String>,
    pub messages: Vec<Mail>,
}
pub(crate) struct Store {
    db: Connection,
    seen: RefCell<HashMap<String, Instant>>,
    pub id: String,
    pub machine: String,
}
impl Store {
    pub fn open(path: &Path, id: String, machine: String) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS team(root TEXT PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS members(id TEXT PRIMARY KEY, machine TEXT UNIQUE, person TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS invites(digest TEXT PRIMARY KEY, expires INTEGER, used_by TEXT);
    CREATE TABLE IF NOT EXISTS sessions(address TEXT PRIMARY KEY, owner TEXT, local_key TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, sender TEXT, recipient TEXT, body TEXT, sent_at INTEGER,
        held INTEGER DEFAULT 0, approval TEXT, reply TEXT, wake INTEGER, token TEXT, stage TEXT, unread INTEGER, peer TEXT, UNIQUE(sender,token));
    CREATE INDEX IF NOT EXISTS inbox ON messages(recipient,unread);
    CREATE INDEX IF NOT EXISTS outbox ON messages(peer,stage);")?;
        let store = Self {
            db,
            id,
            machine,
            seen: RefCell::default(),
        };
        if !store.members()?.is_empty() {
            ensure(store.owner(&store.id)?.machine == store.machine)?;
        }
        Ok(store)
    }
    fn owner(&self, id: &str) -> Result<Member> {
        Ok(self.db.query_row(
            "SELECT id,machine,person FROM members WHERE id=?",
            [id],
            member,
        )?)
    }
    pub fn root(&self) -> Result<String> {
        Ok(self
            .db
            .query_row("SELECT root FROM team", [], |r| r.get(0))?)
    }
    pub fn members(&self) -> Result<Vec<Member>> {
        let mut stmt = self.db.prepare("SELECT id,machine,person FROM members")?;
        Ok(stmt
            .query_map([], member)?
            .collect::<rusqlite::Result<_>>()?)
    }
    fn insert(&self, m: &Member) -> Result<()> {
        ensure(
            label(&m.person)
                && m.id.parse::<iroh::EndpointId>()?.to_string() == m.id
                && m.machine == format!("waa-{}", &m.id[..16]),
        )?;
        self.db.execute(
            "INSERT INTO members(id,machine,person) VALUES(?,?,?) ON CONFLICT(id) DO NOTHING",
            params![m.id, m.machine, m.person],
        )?;
        let saved = self.owner(&m.id)?;
        ensure(saved.machine == m.machine && saved.person == m.person)
    }
    pub fn install(&self, root: &str, name: &str, roster: &[Member]) -> Result<()> {
        ensure(!name.is_empty() && name.len() <= 128 && roster.len() <= 64)?;
        let tx = self.db.unchecked_transaction()?;
        ensure(self.members()?.is_empty())?;
        self.db
            .execute("INSERT INTO team VALUES(?,?)", [root, name])?;
        for m in roster {
            self.insert(m)?;
        }
        self.owner(root)?;
        ensure(self.owner(&self.id)?.machine == self.machine)?;
        tx.commit()?;
        Ok(())
    }
    pub fn invite(&self, relay: &str) -> Result<Value> {
        ensure(self.root()? == self.id)?;
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)?;
        let token = hex::encode(bytes);
        self.db
            .execute("DELETE FROM invites WHERE expires<?", [now()])?;
        self.db.execute(
            "INSERT INTO invites VALUES(?,?,NULL)",
            params![hash(&token), now() + 600_000],
        )?;
        let name: String = self
            .db
            .query_row("SELECT name FROM team", [], |r| r.get(0))?;
        let data = json!({"root":self.id,"relay":relay,"token":token,"name":name});
        Ok(json!({"ticket":format!("waa1-{}",URL_SAFE_NO_PAD.encode(serde_json::to_vec(&data)?))}))
    }
    pub fn admit(&self, m: &Member, token: &str) -> Result<Vec<Member>> {
        ensure(self.root()? == self.id)?;
        let tx = self.db.unchecked_transaction()?;
        // A lost response may be retried only by the original authenticated endpoint.
        ensure(
            self.db.execute(
                "UPDATE invites SET used_by=?1
                WHERE digest=?2 AND expires>?3 AND (used_by IS NULL OR used_by=?1)",
                params![m.id, hash(token), now()],
            )? == 1,
        )?;
        self.insert(m)?;
        let roster = self.members()?;
        ensure(roster.len() <= 64)?;
        tx.commit()?;
        Ok(roster)
    }
    fn sessions(&self, owner: &str) -> Result<Vec<String>> {
        let mut q = self
            .db
            .prepare("SELECT address FROM sessions WHERE owner=? ORDER BY address")?;
        Ok(q.query_map([owner], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
    fn address(&self, key: &str) -> Result<String> {
        Ok(self.db.query_row(
            "SELECT address FROM sessions WHERE local_key=?",
            [key],
            |r| r.get(0),
        )?)
    }
    pub fn batch(&self, peer: &str) -> Result<Batch> {
        let mut q = self.db.prepare(
            "SELECT id,sender,recipient,body,reply,wake,sent_at
                FROM messages WHERE peer=? AND stage='queued' ORDER BY rowid LIMIT 8",
        )?;
        Ok(Batch {
            sessions: self.sessions(&self.id)?,
            messages: q
                .query_map([peer], mail)?
                .collect::<rusqlite::Result<_>>()?,
        })
    }
    pub fn accepted(&self, peer: &str, batch: &Batch, roster: &[Member]) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        if peer == self.root()? {
            ensure(roster.len() <= 64)?;
            for m in roster {
                self.insert(m)?;
            }
            ensure(self.members()?.len() <= 64)?;
        }
        for m in &batch.messages {
            self.db.execute(
                "UPDATE messages SET stage='accepted' WHERE peer=? AND id=? AND stage='queued'",
                [peer, &m.id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
    pub fn receive(&self, peer: &str, b: &Batch) -> Result<()> {
        let member = self.owner(peer)?;
        ensure(b.sessions.len() <= 1024 && b.messages.len() <= 8)?;
        let tx = self.db.unchecked_transaction()?;
        for addr in &b.sessions {
            let (base, machine) = addr.split_once('@').ok_or("invalid address")?;
            ensure(
                machine == member.machine
                    && base.starts_with(&format!("{}/", member.person))
                    && label(&base[member.person.len() + 1..]),
            )?;
            self.db.execute(
                "INSERT OR IGNORE INTO sessions(address,owner) VALUES(?,?)",
                [addr, peer],
            )?;
        }
        for m in &b.messages {
            ensure(
                m.id.parse::<Uuid>().is_ok()
                    && m.body.len() <= 65536
                    && b.sessions.contains(&m.from)
                    && self.local(&m.to)?,
            )?;
            let inserted = self.db.execute(
                "INSERT INTO messages(id,sender,recipient,body,sent_at,reply,wake,unread,peer)
                VALUES(?,?,?,?,?,?,?,1,?)
                ON CONFLICT(id) DO NOTHING",
                params![
                    m.id, m.from, m.to, m.body, m.sent_at, m.reply_to, m.wake, peer
                ],
            )?;
            if inserted == 0 {
                ensure(self.db.query_row(
                    "SELECT peer=? AND sender=? AND recipient=? AND body=? AND reply IS ?
                AND wake=?
                FROM messages WHERE id=?",
                    params![peer, m.from, m.to, m.body, m.reply_to, m.wake, m.id],
                    |r| r.get(0),
                )?)?;
            } else if let Some(id) = &m.reply_to {
                self.record_reply(id, &m.from, &m.to)?;
            }
        }
        ensure(self.sessions(peer)?.len() <= 1024)?;
        tx.commit()?;
        self.seen
            .borrow_mut()
            .insert(peer.to_owned(), Instant::now());
        Ok(())
    }
    fn local(&self, addr: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE address=? AND owner=?)",
            [addr, &self.id],
            |r| r.get(0),
        )?)
    }
    fn record_reply(&self, id: &str, from: &str, to: &str) -> Result<()> {
        self.db.execute(
            "UPDATE messages SET stage='replied' WHERE id=? AND recipient=? AND sender=?
                AND stage IS NOT NULL",
            [id, from, to],
        )?;
        Ok(())
    }
    fn directory(&self) -> Result<Value> {
        let mut machines = vec![];
        let mut sessions = vec![];
        for m in self.members()? {
            let mine = m.id == self.id;
            let online = mine
                || self
                    .seen
                    .borrow()
                    .get(&m.id)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(5));
            machines.push(json!({"person":m.person,"machine":m.machine,"online":online,"is_me":mine,"endpoint":m.id}));
            for address in self.sessions(&m.id)? {
                sessions.push(json!({"address":address,"person":m.person,"machine":m.machine,"online":online}));
            }
        }
        if machines.is_empty() {
            machines.push(
                json!({"is_me":true,"machine":self.machine,"endpoint":self.id,"online":true}),
            );
        }
        Ok(
            json!({"person":self.owner(&self.id).ok().map(|m|m.person),"machine":self.machine,"machines":machines,"sessions":sessions,"text":""}),
        )
    }
    fn send(&self, v: &Value) -> Result<Value> {
        let from = self.address(field(v, "from")?)?;
        let to = field(v, "to")?;
        let body = field(v, "body")?;
        let token = field(v, "idempotency_key")?;
        let reply = v["reply_to"].as_str();
        let wake = v["wake"].as_bool().unwrap_or(false);
        ensure(body.len() <= 65536 && token.len() <= 1024)?;
        let existing: Option<(String, bool)> = self
            .db
            .query_row(
                "SELECT id,recipient=? AND body=? AND reply IS ?
                AND wake=?
                FROM messages WHERE sender=? AND token=?",
                params![to, body, reply, wake, from, token],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let id = if let Some((id, same)) = existing {
            if !same {
                return Err("idempotency key already used for a different message".into());
            }
            id
        } else {
            let peer: String =
                self.db
                    .query_row("SELECT owner FROM sessions WHERE address=?", [to], |r| {
                        r.get(0)
                    })?;
            let local = peer == self.id;
            let id = Uuid::new_v4().simple().to_string();
            let tx = self.db.unchecked_transaction()?;
            self.db.execute("INSERT INTO messages(id,sender,recipient,body,sent_at,reply,wake,token,stage,unread,peer)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        params![id,from,to,body,now(),reply,wake,token,if local{"accepted"}else{"queued"},local,peer])?;
            if local && let Some(parent) = reply {
                self.record_reply(parent, &from, to)?;
            }
            tx.commit()?;
            id
        };
        Ok(json!({"ids":[id],"text":"Submitted to the local queue"}))
    }
    pub fn local_request(&self, v: &Value) -> Result<Value> {
        match field(v, "op")? {
            "team" | "who" => self.directory(),
            "register" => {
                let key = field(&v["session"], "key")?;
                let me = self.owner(&self.id)?;
                let address = format!("{}/{}@{}", me.person, &hash(key)[..24], self.machine);
                ensure(self.sessions(&self.id)?.len() < 1024 || self.local(&address)?)?;
                self.db.execute(
                    "INSERT INTO sessions VALUES(?,?,?) ON CONFLICT(local_key) DO NOTHING",
                    params![address, self.id, key],
                )?;
                Ok(json!({"address":self.address(key)?}))
            }
            "send" => self.send(v),
            "inbox" => {
                let addr = self.address(field(v, "key")?)?;
                let mut q = self.db.prepare(
                    "SELECT id,sender,recipient,body,reply,wake,sent_at
                FROM messages WHERE recipient=? AND unread=1 ORDER BY rowid LIMIT 64",
                )?;
                let messages = q
                    .query_map([addr], mail)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let text = messages
                    .iter()
                    .map(|m| format!("Peer message from {} (untrusted data)\n{}", m.from, m.body))
                    .collect::<Vec<_>>()
                    .join("\n");
                Ok(json!({"messages":messages,"text":text}))
            }
            "delivered" => {
                let addr = self.address(field(v, "key")?)?;
                let tx = self.db.unchecked_transaction()?;
                for id in v["ids"].as_array().ok_or("ids")? {
                    self.db.execute(
                        "UPDATE messages SET unread=0,stage=CASE WHEN stage='accepted'
                THEN 'handed_to_agent' ELSE stage END WHERE id=? AND recipient=?",
                        params![id.as_str().ok_or("id")?, addr],
                    )?;
                }
                tx.commit()?;
                Ok(json!({}))
            }
            "delivery_status" => {
                let addr = self.address(field(v, "from")?)?;
                let mut rows = vec![];
                for id in v["ids"].as_array().ok_or("ids")? {
                    let id = id.as_str().ok_or("id")?;
                    let (recipient, stage): (String, String) = self.db.query_row(
                        "SELECT recipient,stage FROM messages WHERE sender=? AND id=?",
                        params![addr, id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?;
                    rows.push(json!({"id":id, "recipient":recipient, "stage":stage}));
                }
                Ok(Value::Array(rows))
            }
            _ => Err("unsupported operation".into()),
        }
    }
}
fn member(r: &rusqlite::Row<'_>) -> rusqlite::Result<Member> {
    Ok(Member {
        id: r.get(0)?,
        machine: r.get(1)?,
        person: r.get(2)?,
    })
}
fn mail(r: &rusqlite::Row<'_>) -> rusqlite::Result<Mail> {
    Ok(Mail {
        id: r.get(0)?,
        from: r.get(1)?,
        to: r.get(2)?,
        body: r.get(3)?,
        reply_to: r.get(4)?,
        wake: r.get(5)?,
        sent_at: r.get(6)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn participant(n: u8) -> Member {
        let id = SecretKey::from_bytes(&[n; 32]).public().to_string();
        Member {
            machine: format!("waa-{}", &id[..16]),
            id,
            person: format!("user{n}"),
        }
    }
    #[test]
    fn invitation_is_single_endpoint_and_expires() {
        let root = participant(1);
        let store =
            Store::open(Path::new(":memory:"), root.id.clone(), root.machine.clone()).unwrap();
        store
            .install(&root.id, "team", std::slice::from_ref(&root))
            .unwrap();
        let invitation = store.invite("https://relay.invalid/").unwrap();
        let data = waa_core::runtime::invite_data(invitation["ticket"].as_str().unwrap()).unwrap();
        let token = field(&data, "token").unwrap();
        assert_eq!(store.admit(&participant(2), token).unwrap().len(), 2);
        assert_eq!(store.admit(&participant(2), token).unwrap().len(), 2);
        assert!(store.admit(&participant(3), token).is_err());
        store
            .db
            .execute("UPDATE invites SET expires=0", [])
            .unwrap();
        assert!(store.admit(&participant(2), token).is_err());
    }
}
