//! Explicitly selected private-LAN media. Only the owner CLI opens files or sockets.
mod format;
mod wire;
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use waa_identity::IdentityGate;
use waa_policy::{AuditEntry, AuditLog, DlpScanner, PolicyConfig, TierName};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const CHUNK: usize = 1024 * 1024;
static CANCEL: AtomicBool = AtomicBool::new(false);
extern "C" fn cancel(_: libc::c_int) {
    CANCEL.store(true, Ordering::Relaxed);
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Select, screen and offer one file to the enrolled peer until expiry
    Send {
        #[command(flatten)]
        link: Link,
        #[arg(long)]
        file: PathBuf,
        /// Also announce the non-secret ID via a signed, silent WAA message
        #[arg(long)]
        announce_binding: Option<PathBuf>,
    },
    /// Receive one attachment into a dedicated private directory
    Receive {
        #[command(flatten)]
        link: Link,
        #[arg(long)]
        id: Uuid,
        #[arg(long)]
        directory: PathBuf,
    },
    /// Read-only status for a terminal-selected ID. No file, network or approval tool.
    Mcp {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        id: Uuid,
    },
}
#[derive(Debug, Args)]
pub struct Link {
    #[arg(long)]
    policy: PathBuf,
    #[arg(long)]
    identity: PathBuf,
    /// Unique peer label from policy.toml with a pinned media_ipv4
    #[arg(long)]
    peer: String,
    /// This machine's private IPv4 address
    #[arg(long)]
    local_ip: Ipv4Addr,
    /// One private high port on the sender
    #[arg(long,value_parser=clap::value_parser!(u16).range(1024..))]
    port: u16,
    #[arg(long,default_value_t=600,value_parser=clap::value_parser!(u64).range(1..=21600))]
    ttl: u64,
}

struct Peer {
    ip: Ipv4Addr,
    key: String,
    gate: IdentityGate,
    id: Uuid,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Offer {
    kind: String,
    size: u64,
    hash: [u8; 32],
    expires: u64,
}

#[derive(Debug)]
struct Problem(&'static str);
impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Problem {}
fn ensure(ok: bool, error: &'static str) -> Result<()> {
    if !ok {
        return Err(Problem(error).into());
    }
    Ok(())
}
fn bytes<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn check(deadline: Instant) -> Result<()> {
    ensure(!CANCEL.load(Ordering::Relaxed), "transfer cancelled")?;
    ensure(Instant::now() < deadline, "transfer expired")
}
fn confirm(deadline: Instant, text: &str) -> Result<()> {
    ensure(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "interactive owner terminal required",
    )?;
    eprintln!("{text}\nType YES to continue.");
    loop {
        check(deadline)?;
        let mut fd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one writable descriptor entry lives through this bounded poll.
        let n = unsafe { libc::poll(&mut fd, 1, 250) };
        if n > 0 {
            break;
        }
        if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(Problem("terminal unavailable").into());
        }
    }
    let mut answer = String::new();
    io::stdin().lock().take(32).read_line(&mut answer)?;
    check(deadline)?;
    ensure(answer.trim() == "YES", "owner declined")
}
fn trusted_dir(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    // SAFETY: getuid takes no arguments and has no failure mode.
    ensure(
        meta.is_dir()
            && meta.uid() == unsafe { libc::getuid() }
            && meta.mode() & 0o077 == 0
            && path.canonicalize()? == path,
        "use a canonical private directory owned by the local user (0700)",
    )
}
fn endpoint(policy: &PolicyConfig, label: &str) -> Result<(String, Ipv4Addr)> {
    let mut matches = policy.peers.iter().filter(|(_, p)| p.label == label);
    let (k, p) = matches.next().ok_or("unknown media peer")?;
    ensure(
        matches.next().is_none() && !matches!(p.tier, TierName::Deny | TierName::Stranger),
        "ambiguous or unapproved peer",
    )?;
    Ok((
        k.clone(),
        p.media_ipv4.ok_or("peer has no approved media IP")?,
    ))
}
impl Link {
    fn open(&self, id: Uuid) -> Result<(Peer, PolicyConfig)> {
        let policy = PolicyConfig::load(&self.policy)?;
        let (key, ip) = endpoint(&policy, &self.peer)?;
        ensure(
            (ip.is_private() && self.local_ip.is_private())
                || (ip.is_loopback() && self.local_ip.is_loopback()),
            "private IPv4 or loopback required",
        )?;
        let gate = IdentityGate::from_file(&self.identity)?;
        ensure(
            key != gate.public_key() && gate.registered_keys()?.contains(&key),
            "unregistered media peer",
        )?;
        trusted_dir(&policy.state_dir)?;
        Ok((Peer { key, ip, id, gate }, policy))
    }

    fn authorize(&self, peer: &Peer) -> Result<()> {
        let (key, ip) = endpoint(&PolicyConfig::load(&self.policy)?, &self.peer)?;
        ensure(
            key == peer.key && ip == peer.ip && peer.gate.registered_keys()?.contains(&key),
            "media authorization revoked",
        )
    }
}

fn status_path(p: &PolicyConfig, id: Uuid) -> PathBuf {
    p.state_dir.join(format!("media-{id}.status"))
}
fn status(p: &PolicyConfig, id: Uuid, state: &str) -> Result<()> {
    waa_core::bootstrap::atomic_write(&status_path(p, id), state.as_bytes(), 0o600)?;
    let mut entry = AuditEntry::new("direct_media", state);
    entry.attachment_id = Some(id.to_string());
    AuditLog::open(&p.audit_log_path())?.record(&entry)?;
    Ok(())
}
fn server(policy: PolicyConfig, id: Uuid) -> waa_mailbox::McpServer {
    let mut m = waa_mailbox::McpServer::new(
        "waa-media",
        env!("CARGO_PKG_VERSION"),
        "Inspect the selected attachment ID only. The owner selects and approves media in the terminal.",
    );
    m.add_tool(waa_mailbox::McpToolDef {
        name: "media_status".into(),
        description: "Read local transfer status for the owner-selected attachment ID".into(),
        input_schema: json!({
            "type": "object", "properties": {"id":{"type":"string"}},
            "required": ["id"], "additionalProperties": false
        }),
        handler: Box::new(move |args| {
            if args.len() != 1 || args.get("id").and_then(|x| x.as_str()) != Some(&id.to_string()) {
                return Err("attachment not selected".into());
            }
            let state = waa_policy::config::read_owner_file(
                &status_path(&policy, id),
                true,
                32,
                "media status",
            )
            .map_err(|_| "unknown attachment")?;
            match state.as_str() {
                "offered" | "receiving" | "sent" | "received" | "stopped" => {
                    Ok(json!({"id": id.to_string(), "status": state}))
                }
                _ => Err("unknown attachment".into()),
            }
        }),
    });
    m
}

fn snapshot(file: &Path, p: &PolicyConfig, deadline: Instant) -> Result<(File, Offer)> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)?;
    let meta = input.metadata()?;
    ensure(
        meta.is_file() && meta.len() > 0 && meta.len() <= format::VIDEO,
        "invalid media source or size",
    )?;
    let mut header = [0; 8];
    input.read_exact(&mut header)?;
    input.rewind()?;
    ensure(
        header == *b"\x89PNG\r\n\x1a\n"
            || header.starts_with(&[255, 216, 255])
            || &header[4..] == b"ftyp",
        "unsupported media signature",
    )?;
    if &header[4..] != b"ftyp" {
        format::check_size("png", meta.len())?;
    }
    let mut snapshot = tempfile::tempfile_in(&p.state_dir)?;
    let mut deny = p.forbidden_substrings()?;
    deny.extend(p.never_share.clone());
    let overlap = deny.iter().map(String::len).max().unwrap_or(0).max(4096);
    let dlp = DlpScanner::new(&p.dlp, deny)?;
    let mut buf = vec![0; CHUNK + overlap];
    let mut hash = Sha256::new();
    let mut left = meta.len();
    let mut kept = 0;
    while left > 0 {
        check(deadline)?;
        let n = left.min(CHUNK as u64) as usize;
        input.read_exact(&mut buf[kept..kept + n])?;
        dlp.scan(&String::from_utf8_lossy(&buf[..kept + n]))
            .map_err(|_| "blocked by outbound DLP")?;
        hash.update(&buf[kept..kept + n]);
        snapshot.write_all(&buf[kept..kept + n])?;
        let end = kept + n;
        kept = overlap.min(end);
        buf.copy_within(end - kept..end, 0);
        left -= n as u64;
    }
    ensure(input.metadata()?.len() == meta.len(), "source changed")?;
    let kind = format::inspect(&mut snapshot, meta.len())?;
    Ok((
        snapshot,
        Offer {
            kind: kind.into(),
            size: meta.len(),
            hash: hash.finalize().into(),
            expires: now()? + deadline.saturating_duration_since(Instant::now()).as_secs(),
        },
    ))
}

fn estimate(size: u64, deadline: Instant) -> String {
    let seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
    let rate = size as f64 / CHUNK as f64 / seconds.max(1) as f64;
    format!("{seconds}s left. Need at least {rate:.3} MiB/s plus time for verification.")
}

struct Progress {
    start: Instant,
    last: Instant,
    since: u64,
}
impl Progress {
    fn new(since: u64) -> Self {
        let start = Instant::now();
        Self {
            start,
            last: start,
            since,
        }
    }

    fn report(&mut self, offset: u64, total: u64, deadline: Instant) {
        if self.last.elapsed() < Duration::from_secs(5) || offset <= self.since {
            return;
        }
        self.last = Instant::now();
        let rate = (offset - self.since) as f64 / self.start.elapsed().as_secs_f64();
        let seconds = ((total - offset) as f64 / rate).ceil() as u64;
        let remaining = deadline.saturating_duration_since(self.last).as_secs();
        let warning = if seconds >= remaining {
            " (may expire before completion)"
        } else {
            ""
        };
        eprintln!(
            "{offset}/{total} bytes, {:.2} MiB/s, ETA {seconds}s, expires in {remaining}s{warning}",
            rate / CHUNK as f64
        );
    }
}

fn send_stream(
    io: &mut (impl Read + Write),
    src: &mut File,
    offer: &Offer,
    deadline: Instant,
) -> Result<()> {
    check(deadline)?;
    let header = serde_json::to_vec(offer)?;
    io.write_all(&(header.len() as u16).to_be_bytes())?;
    io.write_all(&header)?;
    io.flush()?;
    let mut offset = u64::from_be_bytes(bytes(io)?);
    ensure(
        offset <= offer.size && (offset == offer.size || offset % CHUNK as u64 == 0),
        "invalid resume offset",
    )?;
    src.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0; CHUNK];
    let mut progress = Progress::new(offset);
    while offset < offer.size {
        check(deadline)?;
        let b = &mut buf[..(offer.size - offset).min(CHUNK as u64) as usize];
        src.read_exact(b)?;
        io.write_all(&offset.to_be_bytes())?;
        io.write_all(b)?;
        offset += b.len() as u64;
        progress.report(offset, offer.size, deadline);
    }
    io.flush()?;
    // Once all bytes were written, a missing receipt is ambiguous. Do not
    // offer the same attachment a second time after a lost final response.
    ensure(
        bytes::<32>(io).is_ok_and(|hash| hash == offer.hash),
        "no verified receipt",
    )
}

fn read_offer(io: &mut impl Read) -> Result<Offer> {
    let len = u16::from_be_bytes(bytes(io)?) as usize;
    ensure(len <= 1024, "offer too large")?;
    let mut b = vec![0; len];
    io.read_exact(&mut b)?;
    let offer: Offer = serde_json::from_slice(&b)?;
    format::check_size(&offer.kind, offer.size)?;
    ensure(
        offer.expires > now()? && offer.expires <= now()? + 21600,
        "expired offer",
    )?;
    Ok(offer)
}

fn receive_stream(
    io: &mut (impl Read + Write),
    out: &mut File,
    offer: &Offer,
    hash: &mut Sha256,
    deadline: Instant,
) -> Result<()> {
    let mut offset = out.stream_position()?;
    io.write_all(&offset.to_be_bytes())?;
    io.flush()?;
    let mut buf = vec![0; CHUNK];
    let mut progress = Progress::new(offset);
    while offset < offer.size {
        check(deadline)?;
        ensure(
            u64::from_be_bytes(bytes(io)?) == offset,
            "out-of-order media",
        )?;
        let b = &mut buf[..(offer.size - offset).min(CHUNK as u64) as usize];
        io.read_exact(b)?;
        out.write_all(b).map_err(|_| "private media write failed")?;
        hash.update(&*b);
        offset += b.len() as u64;
        progress.report(offset, offer.size, deadline);
    }
    check(deadline)?;
    ensure(
        hash.clone().finalize().as_slice() == offer.hash,
        "media digest mismatch",
    )
}

// Connection setup, offer framing and data all consume the same four attempts.
// Authentication, format errors and changed offers are terminal.
fn open_receiver<T: Read, G>(
    attempt: usize,
    deadline: Instant,
    connect: impl FnOnce() -> Result<(T, G)>,
) -> Result<Option<(T, G, Offer)>> {
    check(deadline)?;
    let result = connect().and_then(|(mut stream, guard)| {
        let offer = read_offer(&mut stream)?;
        Ok((stream, guard, offer))
    });
    check(deadline)?;
    match result {
        Ok(session) => Ok(Some(session)),
        Err(e) if attempt < 3 && retry(e.as_ref()) => {
            std::thread::sleep(
                Duration::from_millis(200).min(deadline.saturating_duration_since(Instant::now())),
            );
            check(deadline)?;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn retry(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::TimedOut
                | io::ErrorKind::WouldBlock
        )
    })
}

struct Pending<'a> {
    policy: &'a PolicyConfig,
    id: Uuid,
    done: bool,
}
impl<'a> Pending<'a> {
    fn claim(policy: &'a PolicyConfig, id: Uuid, state: &str) -> Result<Self> {
        // Reserve the ID before contacting the sender. Never overwrite another transfer.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(status_path(policy, id))
            .map_err(|_| Problem("attachment ID unavailable"))?;
        let pending = Self {
            policy,
            id,
            done: false,
        };
        status(policy, id, state)?;
        Ok(pending)
    }
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.done && status_path(self.policy, self.id).exists() {
            let _ = status(self.policy, self.id, "stopped");
        }
    }
}

pub(crate) fn valid_address(owner: &str, to: &str) -> bool {
    let Some((name, machine)) = to.split_once('@') else {
        return false;
    };
    let Some((user, session)) = name.split_once('/') else {
        return false;
    };
    user == owner
        && [user, session, machine].iter().all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        })
}

fn announce(path: &Path, link: &Link, peer: &Peer, deadline: Instant) -> Result<()> {
    use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding};
    let policy = PolicyConfig::load(&link.policy)?;
    let to = policy
        .peers
        .get(&peer.key)
        .and_then(|p| p.media_address.as_deref())
        .ok_or(Problem("missing pinned media address"))?;
    ensure(
        valid_address(&peer.gate.registered_owner(&peer.key)?, to),
        "media address does not match trusted owner",
    )?;
    let binding = MailboxBinding::load(path, "Media")?;
    ensure(
        binding.identity.as_deref() == Some(link.identity.canonicalize()?.as_path()),
        "wrong signing profile for notice",
    )?;
    let body = format!("waa-media-v1 {}", peer.id);
    DlpScanner::from_policy(&policy)?
        .scan(&body)
        .map_err(|_| Problem("outbound notice blocked"))?;
    confirm(
        deadline,
        &format!("Send just the signed attachment ID to {to:?} with wake=false?"),
    )?;
    link.authorize(peer)?;
    check(deadline)?;
    let fresh = PolicyConfig::load(&link.policy)?;
    ensure(
        fresh
            .peers
            .get(&peer.key)
            .and_then(|p| p.media_address.as_deref())
            == Some(to)
            && valid_address(&peer.gate.registered_owner(&peer.key)?, to),
        "media destination changed",
    )?;
    let reason = waa_core::NetworkClient::connect(&binding.network_state)?;
    let mb = AgentMailbox::new(binding, "media-share", reason, AdapterKind::Mcp)?;
    mb.register()?;
    let mut args = serde_json::Map::new();
    args.insert("to".into(), json!(to));
    args.insert("message".into(), json!(body));
    args.insert("wake".into(), json!(false));
    args.insert(
        "idempotency_key".into(),
        json!(format!("media-{}", peer.id)),
    );
    mb.call("send_message", &args)?;
    Ok(())
}

fn transfer(command: Commands) -> Result<()> {
    let (link, id, source, directory, announce_binding) = match command {
        Commands::Mcp { policy, id } => {
            return Ok(server(PolicyConfig::load(&policy)?, id).run_stdio()?);
        }
        Commands::Send {
            link,
            file,
            announce_binding,
        } => (link, Uuid::new_v4(), Some(file), None, announce_binding),
        Commands::Receive {
            link,
            id,
            directory,
        } => (link, id, None, Some(directory), None),
    };
    let (peer, p) = link.open(id)?;
    let mut deadline = Instant::now() + Duration::from_secs(link.ttl);
    let local = SocketAddrV4::new(link.local_ip, link.port);
    let path = source
        .as_ref()
        .or(directory.as_ref())
        .ok_or("missing local selection")?;
    let action = if source.is_some() {
        "Read and offer"
    } else {
        "Connect and receive into"
    };
    confirm(
        deadline,
        &format!(
            "{action} {path:?} with enrolled peer {:?}? Local limit {}s. Both endpoints see private IPs. Direct private routes only. Check contents, metadata, peer rules and never_share yourself.",
            link.peer, link.ttl
        ),
    )?;
    // SAFETY: the handler only sets a lock-free atomic and this foreground CLI exits after one transfer.
    unsafe {
        libc::signal(libc::SIGINT, cancel as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, cancel as *const () as libc::sighandler_t);
    }
    if let Some(file) = source {
        let (mut src, offer) = snapshot(&file, &p, deadline)?;
        confirm(
            deadline,
            &format!(
                "Send the screened {} snapshot ({} bytes, SHA-256 {}) to {:?}? The original file is sent unchanged, including any GPS location and other metadata.\n撮影場所などのメタデータを含む原本がそのまま相手に届きます。 {}",
                offer.kind,
                offer.size,
                hex::encode(offer.hash),
                link.peer,
                estimate(offer.size, deadline)
            ),
        )?;
        check(deadline)?;
        link.authorize(&peer)?;
        let listener = wire::Listener::new(local)?;
        let mut pending = Pending::claim(&p, id, "offered")?;
        if let Some(path) = announce_binding {
            announce(&path, &link, &peer, deadline)?;
        }
        eprintln!("Attachment ID {id}");
        for attempt in 0..4 {
            let result = (|| -> Result<()> {
                let (mut tls, _guard) = listener.accept(&peer, deadline, attempt > 0)?;
                link.authorize(&peer)?;
                tls.sock.set_read_timeout(Some(
                    Duration::from_secs(120)
                        .min(deadline.saturating_duration_since(Instant::now())),
                ))?;
                send_stream(&mut tls, &mut src, &offer, deadline)
            })();
            match result {
                Ok(()) => {
                    pending.done = true;
                    status(&p, id, "sent")?;
                    eprintln!("Verified media receipt.");
                    return Ok(());
                }
                Err(e) if retry(e.as_ref()) && attempt < 3 => {
                    eprintln!("Connection interrupted. Waiting for the same receiver.")
                }
                _ => break,
            }
        }
    } else {
        let dir = directory.ok_or("missing destination")?;
        trusted_dir(&dir)?;
        ensure(
            !dir.starts_with(&p.state_dir)
                && dir != p.base_dir
                && !link.identity.canonicalize()?.starts_with(&dir),
            "choose a separate private media directory",
        )?;
        let mut pending = Pending::claim(&p, id, "receiving")?;
        let mut verified = None;
        let mut hash = Sha256::new();
        let mut partial = tempfile::Builder::new()
            .prefix(".waa-incoming-")
            .tempfile_in(&dir)?;
        for attempt in 0..4 {
            check(deadline)?;
            link.authorize(&peer)?;
            let Some((mut tls, mut guard, offer)) =
                open_receiver(attempt, deadline, || wire::connect(local, &peer, deadline))?
            else {
                eprintln!("Transient interruption before offer. Retrying the same sender.");
                continue;
            };
            if let Some(prior) = &verified {
                ensure(prior == &offer, "offer changed on reconnect")?;
            } else {
                deadline = deadline.min(
                    Instant::now() + Duration::from_secs(offer.expires.saturating_sub(now()?)),
                );
                guard.shorten(deadline)?;
                if let Err(err) = confirm(
                    deadline,
                    &format!(
                        "Save {} ({} bytes, SHA-256 {}) from {:?} without opening it? {}",
                        offer.kind,
                        offer.size,
                        hex::encode(offer.hash),
                        link.peer,
                        estimate(offer.size, deadline)
                    ),
                ) {
                    // A refused offer is terminal. Do not invite retries on this ID.
                    let _ = tls
                        .write_all(&u64::MAX.to_be_bytes())
                        .and_then(|_| tls.flush());
                    return Err(err);
                }
                verified = Some(offer.clone());
            }
            check(deadline)?;
            link.authorize(&peer)?;
            match receive_stream(&mut tls, partial.as_file_mut(), &offer, &mut hash, deadline) {
                Ok(()) => {
                    ensure(
                        format::inspect(partial.as_file_mut(), offer.size)? == offer.kind,
                        "media type mismatch",
                    )?;
                    partial.as_file().sync_all()?;
                    link.authorize(&peer)?;
                    check(deadline)?;
                    let name = format!("waa-{id}.{}", offer.kind);
                    partial
                        .persist_noclobber(dir.join(&name))
                        .map_err(|_| "cannot publish private file")?;
                    pending.done = true;
                    status(&p, id, "received")?;
                    eprintln!("Saved verified attachment {name}");
                    if tls
                        .write_all(&offer.hash)
                        .and_then(|_| tls.flush())
                        .is_err()
                    {
                        eprintln!("Receipt delivery unknown. Do not request a second transfer.");
                    }
                    return Ok(());
                }
                Err(e) if retry(e.as_ref()) && attempt < 3 => {
                    let offset = partial.as_file_mut().stream_position()?;
                    eprintln!(
                        "Connection interrupted. Resuming at verified TLS frame boundary {offset}."
                    );
                }
                _ => break,
            }
        }
    }
    check(deadline)?;
    Err(Problem("direct transfer interrupted or receipt unknown").into())
}

pub fn run(command: Commands) -> std::result::Result<i32, String> {
    transfer(command).map(|_| 0).map_err(|err| {
        let detail = err
            .downcast_ref::<Problem>()
            .map(|e| e.0)
            .unwrap_or("direct connection, authorization or file check failed");
        format!("Media stopped: {detail}. No relay fallback.")
    })
}

#[cfg(test)]
mod tests;
