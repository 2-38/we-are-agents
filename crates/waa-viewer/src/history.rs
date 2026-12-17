//! Read one owner's explicitly selected WAA stores. No mailbox or agent calls.
//!
//! Output is byte-compatible with the former Python viewer where ids, authors and times are
//! concerned: room and author ids use the same `digest` over Python `json.dumps`, and group
//! timestamps use Python's float arithmetic for milliseconds.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{Config, DirectScope};

/// Largest accepted signed wire, counted in characters like Python's `len(str)`.
pub const MAX_WIRE_CHARS: usize = 65_536;

/// First 24 hex chars of SHA-256 over Python `json.dumps(list(fields))`: default `", "`
/// separators and `ensure_ascii=True` (non-ASCII and DEL as lowercase `\uXXXX`, astral
/// characters as surrogate pairs). Existing room and author ids depend on these exact bytes.
pub fn digest(fields: &[&str]) -> String {
    let mut text = String::with_capacity(fields.iter().map(|f| f.len() + 4).sum::<usize>() + 2);
    text.push('[');
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            text.push_str(", ");
        }
        push_python_ascii_string(field, &mut text);
    }
    text.push(']');
    let mut out = hex::encode(Sha256::digest(text.as_bytes()));
    out.truncate(24);
    out
}

fn push_python_ascii_string(value: &str, out: &mut String) {
    use std::fmt::Write;
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(ch),
            _ => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// Parses an RFC 3339 timestamp (`T`, `t` or space separator, optional `.`/`,` fraction,
/// `Z` or `±HH:MM` offset) into integer milliseconds exactly like Python's
/// `int(datetime.fromisoformat(text).timestamp() * 1000)`. Anything Python rejects (such as a
/// lowercase `z`), timestamps without an offset (Python would use the local zone) and other
/// ISO 8601 shapes return `None`; callers skip such rows instead of failing.
pub fn timestamp_ms(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let year = number(&b[0..4])?;
    let month = number(&b[5..7])?;
    let day = number(&b[8..10])?;
    let hour = number(&b[11..13])?;
    let minute = number(&b[14..16])?;
    let second = number(&b[17..19])?;
    let mut rest = &b[19..];
    let mut micros = 0;
    if let [b'.' | b',', fraction @ ..] = rest {
        let digits = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        // Python keeps microseconds and drops any further digits.
        for i in 0..6 {
            micros = micros * 10
                + fraction
                    .get(i)
                    .filter(|_| i < digits)
                    .map_or(0, |c| i64::from(c - b'0'));
        }
        rest = &fraction[digits..];
    }
    let offset = match rest {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let (hours, minutes) = (number(&[*h1, *h2])?, number(&[*m1, *m2])?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let seconds = hours * 3600 + minutes * 60;
            if *sign == b'-' { -seconds } else { seconds }
        }
        _ => return None,
    };
    if year < 1
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let seconds =
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset;
    let total_micros = seconds * 1_000_000 + micros;
    // `timedelta.total_seconds()` is a correctly rounded int/int division; `* 1000` and
    // `int()` then truncate toward zero. Exact for |time| < 2^53 microseconds.
    let seconds = if total_micros.abs() <= 1 << 53 {
        total_micros as f64 / 1_000_000.0
    } else {
        // For distant dates, parse the exact decimal fraction to avoid rounding twice.
        format!("{total_micros}e-6").parse::<f64>().ok()?
    };
    Some((seconds * 1000.0) as i64)
}

fn number(digits: &[u8]) -> Option<i64> {
    digits.iter().try_fold(0i64, |acc, c| {
        c.is_ascii_digit().then(|| acc * 10 + i64::from(c - b'0'))
    })
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Returns the signed body when `wire` is a `waa-signed-v1:` envelope whose payload names
/// exactly this key, network, sender and recipient, whose canonical bytes match the
/// admission `(nonce, sha256 hex)` when one is given, and whose Ed25519 signature verifies.
/// Any other input yields `None`; nothing is ever shown on failure.
pub fn verified(
    wire: &str,
    key: &str,
    network: &str,
    sender: &str,
    recipient: &str,
    admission: Option<(&str, &str)>,
) -> Option<String> {
    let rest = wire.strip_prefix(waa_identity::PREFIX)?;
    if wire.len() > MAX_WIRE_CHARS && wire.chars().count() > MAX_WIRE_CHARS {
        return None;
    }
    let signed: Value = serde_json::from_str(rest).ok()?;
    let payload = signed.get("payload")?;
    let fields = payload.as_object()?;
    let text = |name: &str| fields.get(name).and_then(Value::as_str);
    let version_one = matches!(fields.get("version"), Some(Value::Number(n)) if n.as_i64() == Some(1) && !n.is_f64());
    if !version_one
        || text("public_key")? != key
        || text("network_id")? != network
        || text("sender")? != sender
        || text("recipient")? != recipient
    {
        return None;
    }
    let canonical = waa_identity::canonical_json_bytes(payload).ok()?;
    if let Some((nonce, checksum)) = admission
        && (text("nonce")? != nonce || hex::encode(Sha256::digest(&canonical)) != checksum)
    {
        return None;
    }
    let signature = signed.get("signature")?.as_str()?;
    let signature = signature
        .strip_suffix("==")
        .filter(|s| s.len() == 86)
        .unwrap_or(signature);
    let signature: [u8; 64] = URL_SAFE_NO_PAD.decode(signature).ok()?.try_into().ok()?;
    let public: [u8; 32] = hex::decode(key).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&public)
        .ok()?
        .verify(&canonical, &Signature::from_bytes(&signature))
        .ok()?;
    text("body").map(str::to_owned)
}

/// A read failure. Details are deliberately dropped: database errors are never logged or sent.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("history is unavailable")]
pub struct HistoryError;

/// Message time in milliseconds. Group times are parsed integers; direct `sent_at` values
/// pass through unchanged (integers, or floats when a store wrote REAL values).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Time {
    Millis(i64),
    Real(f64),
}

impl serde::Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Time::Millis(ms) => serializer.serialize_i64(ms),
            Time::Real(ms) => serializer.serialize_f64(ms),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RoomKind {
    Group,
    Direct,
}

/// `archived` when the direct scope has an opt-in sent archive, else `received`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeKind {
    Received,
    Archived,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Room {
    pub id: String,
    pub name: String,
    pub kind: RoomKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<ScopeKind>,
    pub messages: Vec<Message>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Message {
    pub time: Time,
    pub author: Arc<str>,
    pub label: Option<Arc<str>>,
    pub mine: bool,
    pub body: Arc<str>,
}

impl From<rusqlite::Error> for HistoryError {
    fn from(_: rusqlite::Error) -> Self {
        HistoryError
    }
}

impl Time {
    fn as_f64(self) -> f64 {
        match self {
            Time::Millis(ms) => ms as f64,
            Time::Real(ms) => ms,
        }
    }

    /// Numeric order like Python's mixed int/float comparison (values are always finite).
    fn compare(self, other: Time) -> Ordering {
        match (self, other) {
            (Time::Millis(a), Time::Millis(b)) => a.cmp(&b),
            _ => self
                .as_f64()
                .partial_cmp(&other.as_f64())
                .unwrap_or(Ordering::Equal),
        }
    }
}

/// Opens a store read-only (`query_only`, `trusted_schema=OFF`, in-memory temp storage,
/// 1 s busy timeout). The path must be absolute and canonical: symlinks are refused.
pub fn open_readonly(path: &Path) -> Result<Connection, HistoryError> {
    if !path.is_absolute() || fs::canonicalize(path).ok().as_deref() != Some(path) {
        return Err(HistoryError);
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_secs(1))?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")?;
    Ok(db)
}

/// Reads the whole configured history without a verification memo.
pub fn read_history(config: &Config) -> Result<Vec<Room>, HistoryError> {
    read_history_with(config, &mut VerifyMemo::default())
}

/// Reads every configured store: group rooms first, then direct scopes in config order.
/// Messages are sorted by time and rooms by their newest message (both stable).
pub(crate) fn read_history_with(
    config: &Config,
    memo: &mut VerifyMemo,
) -> Result<Vec<Room>, HistoryError> {
    memo.begin();
    let mut rooms = Rooms::default();
    read_groups(config, &mut rooms)?;
    for scope in &config.direct {
        read_direct(scope, &mut rooms, memo)?;
    }
    memo.sweep();
    let mut rooms = rooms.list;
    for room in &mut rooms {
        room.messages.sort_by(|a, b| a.time.compare(b.time));
    }
    let newest = |room: &Room| room.messages.last().map(|m| m.time);
    rooms.sort_by(|a, b| match (newest(b), newest(a)) {
        (Some(b), Some(a)) => b.compare(a),
        _ => Ordering::Equal,
    });
    Ok(rooms)
}

/// Rooms in first-seen order plus shared author digests.
#[derive(Default)]
struct Rooms {
    list: Vec<Room>,
    index: HashMap<String, usize>,
    authors: HashMap<String, Arc<str>>,
}

impl Rooms {
    fn room(&mut self, id: String, make: impl FnOnce(String) -> Room) -> usize {
        if let Some(&index) = self.index.get(&id) {
            return index;
        }
        self.list.push(make(id.clone()));
        self.index.insert(id, self.list.len() - 1);
        self.list.len() - 1
    }

    fn author(&mut self, key: &str) -> Arc<str> {
        if let Some(author) = self.authors.get(key) {
            return author.clone();
        }
        let author: Arc<str> = Arc::from(digest(&[key]));
        self.authors.insert(key.to_owned(), author.clone());
        author
    }
}

fn text(value: ValueRef<'_>) -> Option<&str> {
    match value {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok(),
        _ => None,
    }
}

fn sql_time(value: ValueRef<'_>) -> Option<Time> {
    match value {
        ValueRef::Integer(ms) => Some(Time::Millis(ms)),
        ValueRef::Real(ms) if ms.is_finite() => Some(Time::Real(ms)),
        _ => None,
    }
}

/// Group rows come from WAA's verified group history; there is no signed original to
/// re-check, so the local database is trusted. Bodies emptied by retention pruning are not
/// shown. Rows whose fields are not text or whose `recorded_at` is not an RFC 3339 time with
/// an offset are skipped, not fatal.
///
/// A store that does not exist yet reads as empty. The check does not follow a symlink at
/// the configured path (the cache fingerprint does not either): a link, even a dangling one,
/// is refused like any other non-canonical store instead of reading as "not created yet",
/// which the cache would keep serving after the link's target appeared.
fn read_groups(config: &Config, rooms: &mut Rooms) -> Result<(), HistoryError> {
    let Some(path) = &config.groups else {
        return Ok(());
    };
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(());
        }
        Err(_) => return Err(HistoryError),
    }
    let db = open_readonly(path)?;
    let mut statement = db.prepare(
        "SELECT group_id,thread_id,sender_pubkey,sender_label,body,recorded_at
         FROM group_messages WHERE kind='message' AND body <> ''
         ORDER BY recorded_at,turn_seq,rowid",
    )?;
    let mut rows = statement.query([])?;
    let mut threads: HashMap<String, HashMap<String, usize>> = HashMap::new();
    while let Some(row) = rows.next()? {
        let (Some(group), Some(thread), Some(key), Some(body), Some(when)) = (
            text(row.get_ref(0)?),
            text(row.get_ref(1)?),
            text(row.get_ref(2)?),
            text(row.get_ref(4)?),
            text(row.get_ref(5)?),
        ) else {
            continue;
        };
        let Some(time) = timestamp_ms(when) else {
            continue;
        };
        let label = text(row.get_ref(3)?)
            .filter(|label| !label.is_empty())
            .map(Arc::from);
        let index = match threads.get(group).and_then(|t| t.get(thread)) {
            Some(&index) => index,
            None => {
                let name = config
                    .names
                    .get(group)
                    .map_or(group, String::as_str)
                    .to_owned();
                let index = rooms.room(digest(&[group, thread]), |id| Room {
                    id,
                    name,
                    kind: RoomKind::Group,
                    thread: Some(thread.to_owned()),
                    scope: None,
                    messages: Vec::new(),
                });
                threads
                    .entry(group.to_owned())
                    .or_default()
                    .insert(thread.to_owned(), index);
                index
            }
        };
        let message = Message {
            time: Time::Millis(time),
            author: rooms.author(key),
            label,
            mine: config.group_key.as_deref() == Some(key),
            body: Arc::from(body),
        };
        rooms.list[index].messages.push(message);
    }
    Ok(())
}

/// One admitted, verified incoming direct message.
#[derive(Debug, Clone, PartialEq)]
pub struct Incoming {
    /// The ledger's `message_id`, exactly as stored.
    pub id: SqlValue,
    /// The signed `waa-signed-v1:` envelope, exactly as read.
    pub wire: String,
    /// The store's `sent_at` in milliseconds.
    pub sent_at: Time,
    /// The verified, non-empty body.
    pub body: Arc<str>,
}

/// The received messages of one direct scope, in ledger order. A message is listed only when
/// the owner's admission ledger lists it for exactly this network, peer key and local address,
/// and the admission nonce, canonical digest and signature all match. The live inbox row
/// decides: a held, unapproved, oversized or reassigned row hides the message. Only when no
/// live row exists is `archive` (the scope's opened `received` copy) read, verified the same
/// way, so the ledger stays authoritative. Rows without a numeric `sent_at` are skipped.
pub fn incoming(
    scope: &DirectScope,
    archive: Option<&Connection>,
) -> Result<Vec<Incoming>, HistoryError> {
    incoming_with(scope, archive, &mut VerifyMemo::default())
}

fn incoming_with(
    scope: &DirectScope,
    archive: Option<&Connection>,
    memo: &mut VerifyMemo,
) -> Result<Vec<Incoming>, HistoryError> {
    let ledger = open_readonly(&scope.ledger)?;
    let inbox = open_readonly(&scope.inbox)?;
    let mut admissions = ledger.prepare(
        "SELECT message_id,nonce,digest FROM admissions
         WHERE network_id=? AND sender_key=? AND recipient=?",
    )?;
    let mut live = inbox.prepare(
        "SELECT CASE WHEN held=0 AND approval IS NULL AND length(body)<=65536
         AND sender=? AND recipient=? THEN body END,sent_at FROM messages WHERE id=?",
    )?;
    let mut messages = Vec::new();
    let mut rows = admissions.query(params![scope.network, scope.peer_key, scope.local])?;
    while let Some(row) = rows.next()? {
        let id: SqlValue = row.get(0)?;
        let (Some(nonce), Some(checksum)) = (text(row.get_ref(1)?), text(row.get_ref(2)?)) else {
            continue;
        };
        let envelope = |found: &rusqlite::Row<'_>| {
            Ok(text(found.get_ref(0)?)
                .map(str::to_owned)
                .zip(sql_time(found.get_ref(1)?)))
        };
        let found = match live
            .query_row(params![scope.peer, scope.local, id], envelope)
            .optional()?
        {
            Some(found) => found,
            // Prepared on first use, like Python's `incoming`: a `received` file whose
            // schema was never created only fails a read that needs a saved copy.
            None => match archive {
                Some(archive) => archive
                    .prepare_cached(
                        "SELECT envelope,sent_at FROM received
                         WHERE id=? AND length(envelope)<=65536",
                    )?
                    .query_row(params![id], envelope)
                    .optional()?
                    .flatten(),
                None => None,
            },
        };
        let Some((wire, sent_at)) = found else {
            continue;
        };
        let admission = Some((nonce, checksum));
        if let Some(body) = memo.verify(
            &wire,
            &scope.peer_key,
            &scope.network,
            &scope.peer,
            &scope.local,
            admission,
        ) {
            messages.push(Incoming {
                id,
                wire,
                sent_at,
                body,
            });
        }
    }
    Ok(messages)
}

/// A direct scope shows the verified `incoming` messages (with its optional `received` copy)
/// and the opt-in archived sends, verified against the owner's key and the same addresses.
fn read_direct(
    scope: &DirectScope,
    rooms: &mut Rooms,
    memo: &mut VerifyMemo,
) -> Result<(), HistoryError> {
    let mut entries: Vec<(Time, bool, Arc<str>)> = {
        let archive = scope.received.as_deref().map(open_readonly).transpose()?;
        incoming_with(scope, archive.as_ref(), memo)?
            .into_iter()
            .map(|message| (message.sent_at, false, message.body))
            .collect()
    };
    if let Some(sent) = &scope.sent {
        let local_key = scope.local_key.as_deref().ok_or(HistoryError)?;
        let db = open_readonly(sent)?;
        let mut statement = db.prepare("SELECT envelope,sent_at FROM sent")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let (Some(wire), Some(time)) = (text(row.get_ref(0)?), sql_time(row.get_ref(1)?))
            else {
                continue;
            };
            if let Some(body) = memo.verify(
                wire,
                local_key,
                &scope.network,
                &scope.local,
                &scope.peer,
                None,
            ) {
                entries.push((time, true, body));
            }
        }
    }
    if entries.is_empty() {
        return Ok(());
    }
    let id = digest(&[&scope.network, &scope.local, &scope.peer, &scope.peer_key]);
    let index = rooms.room(id, |id| Room {
        id,
        name: scope.name.clone(),
        kind: RoomKind::Direct,
        thread: None,
        scope: Some(if scope.sent.is_some() {
            ScopeKind::Archived
        } else {
            ScopeKind::Received
        }),
        messages: Vec::new(),
    });
    let own_label: Option<Arc<str>> = scope.self_name.as_deref().map(Arc::from);
    let peer_label: Arc<str> = Arc::from(scope.name.as_str());
    for (time, mine, body) in entries {
        let key = if mine {
            scope.local_key.as_deref().unwrap_or_default()
        } else {
            &scope.peer_key
        };
        let message = Message {
            time,
            author: rooms.author(key),
            label: if mine {
                own_label.clone()
            } else {
                Some(peer_label.clone())
            },
            mine,
            body,
        };
        rooms.list[index].messages.push(message);
    }
    Ok(())
}

/// Upper bound on memoized verification results; beyond it results are recomputed.
const MAX_MEMO_ENTRIES: usize = 1 << 17;
/// Upper bound on the body bytes the memo keeps between reads; bodies beyond it are still
/// shown, only verified again on the next read.
const MAX_MEMO_BODY_BYTES: usize = 64 << 20;

/// Memoized `verified` results (successes and failures) keyed by SHA-256 over every
/// verification input, so a change in one room does not re-verify every old message.
/// Entries not seen during the last successful read are dropped.
pub(crate) struct VerifyMemo {
    entries: HashMap<[u8; 32], (u64, Option<Arc<str>>)>,
    generation: u64,
    /// Body bytes currently held by `entries`.
    body_bytes: usize,
    max_body_bytes: usize,
    /// Signature checks actually performed (memo misses).
    pub(crate) verifications: u64,
}

impl Default for VerifyMemo {
    fn default() -> Self {
        VerifyMemo {
            entries: HashMap::new(),
            generation: 0,
            body_bytes: 0,
            max_body_bytes: MAX_MEMO_BODY_BYTES,
            verifications: 0,
        }
    }
}

impl VerifyMemo {
    fn begin(&mut self) {
        self.generation += 1;
    }

    fn sweep(&mut self) {
        let generation = self.generation;
        let mut released = 0;
        self.entries.retain(|_, (seen, body)| {
            let keep = *seen == generation;
            if !keep {
                released += body.as_deref().map_or(0, str::len);
            }
            keep
        });
        self.body_bytes -= released;
    }

    /// `verified`, memoized; empty bodies count as not shown (Python's `if body:`).
    fn verify(
        &mut self,
        wire: &str,
        key: &str,
        network: &str,
        sender: &str,
        recipient: &str,
        admission: Option<(&str, &str)>,
    ) -> Option<Arc<str>> {
        let mut hasher = Sha256::new();
        for part in [wire, key, network, sender, recipient] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        if let Some((nonce, checksum)) = admission {
            for part in [nonce, checksum] {
                hasher.update((part.len() as u64).to_le_bytes());
                hasher.update(part.as_bytes());
            }
        }
        let id: [u8; 32] = hasher.finalize().into();
        let generation = self.generation;
        if let Some((seen, body)) = self.entries.get_mut(&id) {
            *seen = generation;
            return body.clone();
        }
        self.verifications += 1;
        let body = verified(wire, key, network, sender, recipient, admission)
            .filter(|body| !body.is_empty())
            .map(Arc::from);
        let size = body.as_deref().map_or(0, str::len);
        if self.entries.len() < MAX_MEMO_ENTRIES
            && self.body_bytes.saturating_add(size) <= self.max_body_bytes
        {
            self.body_bytes += size;
            self.entries.insert(id, (generation, body.clone()));
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    #[test]
    fn digest_matches_python_json_dumps_with_ascii_escapes() {
        // Expected values from Python: hashlib.sha256(json.dumps(fields).encode()).hexdigest()[:24]
        assert_eq!(digest(&["one"]), "79b2a602ceb42ef0c50814dc");
        assert_eq!(digest(&["a", "same"]), "43658d9ace42805a2dc24cee");
        assert_eq!(digest(&["net", "a", "b", "k"]), "4f5c43c43ae1dbeadb54b4fa");
        assert_eq!(
            digest(&["é😀\u{7f}\u{0}\n\"\\\u{2028}"]),
            "a427b8c7e8d5015b3e8c0b73"
        );
        assert_eq!(digest(&[""]), "055539df4a0b804c58caf46c");
        assert_eq!(
            digest(&["グループ😀", "スレッド🧵"]),
            "fd19fa68a8db00796fd5a303"
        );
    }

    #[test]
    fn timestamps_follow_python_fromisoformat_for_rfc3339() {
        let base = 1_767_225_600_000; // 2026-01-01T00:00:00Z
        assert_eq!(timestamp_ms("2026-01-01T00:00:00Z"), Some(base));
        assert_eq!(timestamp_ms("2026-01-01t00:00:00Z"), Some(base));
        assert_eq!(timestamp_ms("2026-01-01 00:00:00Z"), Some(base));
        assert_eq!(timestamp_ms("2026-01-01T09:00:00+09:00"), Some(base));
        assert_eq!(timestamp_ms("2025-12-31T15:00:00-09:00"), Some(base));
        assert_eq!(timestamp_ms("2026-01-01T00:00:00-00:00"), Some(base));
        assert_eq!(timestamp_ms("2026-01-01T00:00:00.001Z"), Some(base + 1));
        assert_eq!(timestamp_ms("2026-01-01T00:00:00,5Z"), Some(base + 500));
        // Python truncates fractions beyond microseconds and then truncates to milliseconds.
        assert_eq!(
            timestamp_ms("2026-01-01T00:00:00.9999999Z"),
            Some(base + 999)
        );
        assert_eq!(
            timestamp_ms("2026-01-01T00:00:00.123456789Z"),
            Some(base + 123)
        );
        assert_eq!(timestamp_ms("2026-01-01T00:00:00.000999Z"), Some(base));
        assert_eq!(timestamp_ms("1969-12-31T23:59:59.999Z"), Some(-1));
        assert_eq!(
            timestamp_ms("9998-12-31T23:59:10.002000+00:00"),
            Some(253_370_764_750_002)
        );
        assert_eq!(
            timestamp_ms("0001-01-01T00:00:00Z"),
            Some(-62_135_596_800_000)
        );
        assert_eq!(
            timestamp_ms("2024-02-29T00:00:00Z"),
            Some(1_709_164_800_000)
        );
        assert_eq!(
            timestamp_ms("2026-01-01T00:00:00+23:59"),
            Some(1_767_139_260_000)
        );
        for bad in [
            "",
            "2026-01-01",
            "2026-01-01T00:00:00",
            "2026-01-01T24:00:00Z",
            "2026-01-01T23:59:60Z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2026-01-01T00:00:00.Z",
            // Python rejects a lowercase `z`: such rows are skipped, never misread.
            "2026-01-01T00:00:00z",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00+09:60",
            "2026-01-01T00:00:00Z ",
            " 2026-01-01T00:00:00Z",
            "2026-01-01X00:00:00Z",
            "２０２６-01-01T00:00:00Z",
            "2026-01-01T00:00:00+0900x",
        ] {
            assert_eq!(timestamp_ms(bad), None, "{bad:?}");
        }
    }

    fn key(seed: u8) -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let public = hex::encode(signing.verifying_key().to_bytes());
        (signing, public)
    }

    fn sign(signing: &SigningKey, payload: &Value) -> (String, String) {
        let data = waa_identity::canonical_json_bytes(payload).unwrap();
        let signature = URL_SAFE_NO_PAD.encode(signing.sign(&data).to_bytes());
        let wire = format!(
            "{}{}",
            waa_identity::PREFIX,
            json!({"payload": payload, "signature": signature})
        );
        (wire, hex::encode(Sha256::digest(&data)))
    }

    fn payload(public: &str, body: Value) -> Value {
        json!({"version": 1, "public_key": public, "network_id": "net", "sender": "b",
               "recipient": "a", "nonce": "n", "body": body})
    }

    #[test]
    fn memo_keeps_bodies_only_within_its_byte_budget() {
        let (peer, peer_key) = key(1);
        let (small, _) = sign(&peer, &payload(&peer_key, json!("1234")));
        let (large, _) = sign(&peer, &payload(&peer_key, json!("0123456789")));
        let mut memo = VerifyMemo {
            max_body_bytes: 8,
            ..VerifyMemo::default()
        };
        let mut check = |wire: &str| memo.verify(wire, &peer_key, "net", "b", "a", None);
        // Over budget: shown every time, verified every time, never kept.
        assert_eq!(check(&large).as_deref(), Some("0123456789"));
        assert_eq!(check(&large).as_deref(), Some("0123456789"));
        assert_eq!(check(&small).as_deref(), Some("1234"));
        assert_eq!(check(&small).as_deref(), Some("1234"));
        assert_eq!(memo.verifications, 3, "only the small body is memoized");
        assert_eq!(memo.body_bytes, 4);
        // A sweep that drops the entry releases its bytes.
        memo.begin();
        memo.sweep();
        assert_eq!(memo.body_bytes, 0);
    }

    #[test]
    fn verified_requires_matching_scope_admission_and_signature() {
        let (peer, peer_key) = key(1);
        let (other, _) = key(2);
        let (wire, checksum) = sign(&peer, &payload(&peer_key, json!("こんにちは 😀")));
        let ok = |wire: &str, admission| verified(wire, &peer_key, "net", "b", "a", admission);

        assert_eq!(ok(&wire, None).as_deref(), Some("こんにちは 😀"));
        assert_eq!(
            ok(&wire, Some(("n", &checksum))).as_deref(),
            Some("こんにちは 😀")
        );
        assert_eq!(ok(&wire, Some(("other", &checksum))), None);
        assert_eq!(ok(&wire, Some(("n", "bad"))), None);
        assert_eq!(verified(&wire, &peer_key, "other", "b", "a", None), None);
        assert_eq!(verified(&wire, &peer_key, "net", "x", "a", None), None);
        assert_eq!(verified(&wire, &peer_key, "net", "b", "x", None), None);

        let (forged, _) = sign(&other, &payload(&peer_key, json!("test")));
        assert_eq!(ok(&forged, None), None);

        let (number, _) = sign(&peer, &payload(&peer_key, json!(5)));
        assert_eq!(ok(&number, None), None);

        let mut version_two = payload(&peer_key, json!("test"));
        version_two["version"] = json!(2);
        assert_eq!(ok(&sign(&peer, &version_two).0, None), None);

        // Base64url padding is optional; other alphabets and truncated signatures fail.
        let signed: Value = serde_json::from_str(&wire[waa_identity::PREFIX.len()..]).unwrap();
        let signature = signed["signature"].as_str().unwrap().to_owned();
        let rewrap = |sig: &str| {
            format!(
                "{}{}",
                waa_identity::PREFIX,
                json!({"payload": signed["payload"], "signature": sig})
            )
        };
        assert!(ok(&rewrap(&format!("{signature}==")), None).is_some());
        assert_eq!(ok(&rewrap(&signature[..85]), None), None);
        assert_eq!(ok(&rewrap(&format!("+{}", &signature[1..])), None), None);

        // Prefix, size and JSON shape are checked before any signature work.
        assert_eq!(
            ok(&wire.replacen("waa-signed-v1:", "waa-signed-v2:", 1), None),
            None
        );
        assert_eq!(ok("waa-signed-v1:[]", None), None);
        assert_eq!(ok("waa-signed-v1:{\"payload\":[]}", None), None);
        let (huge, _) = sign(&peer, &payload(&peer_key, json!("x".repeat(65_536))));
        assert_eq!(ok(&huge, None), None);
        // The limit counts characters like Python's len(str), not UTF-8 bytes.
        let (wide, _) = sign(&peer, &payload(&peer_key, json!("あ".repeat(30_000))));
        assert_eq!(ok(&wide, None).map(|b| b.chars().count()), Some(30_000));
    }
}
