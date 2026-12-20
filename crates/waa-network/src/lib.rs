//! WAA transport. Local control and remote peer operations deliberately use
//! distinct protocols. Only an authenticated endpoint may exchange peer data.
mod store;
mod wire;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{Endpoint, RelayMode, SecretKey, endpoint::presets};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    rc::Rc,
    time::Duration,
};
use store::{Member, Store, field, label};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Notify,
    task::spawn_local,
    time::timeout,
};
use waa_core::{
    NetworkClient, NetworkTransport,
    runtime::{create_dir_0700, relay_url},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err("invalid network request".into())
    }
}
const ALPN: &[u8] = b"waa/team/1";
// Eight 64 KiB envelopes may expand sixfold under JSON escaping, plus routes.
const LIMIT: usize = 4 * 1024 * 1024;
struct Node {
    store: Store,
    endpoint: Endpoint,
    relay: String,
    changed: Notify,
    stop: Notify,
}
impl Node {
    fn me(&self, person: &str) -> Member {
        Member {
            id: self.store.id.clone(),
            machine: self.store.machine.clone(),
            person: person.into(),
        }
    }
    async fn local(&self, req: &Value) -> Result<Value> {
        let op = field(req, "op")?;
        match op {
            "create_team" => {
                ensure(relay_url(field(req, "relay")?)? == self.relay)?;
                self.store.install(
                    &self.store.id,
                    field(req, "name")?,
                    &[self.me(field(req, "person")?)],
                )?;
                Ok(json!({}))
            }
            "link" => self.store.invite(&self.relay),
            "join" => {
                self.join(field(req, "ticket")?, field(req, "person")?)
                    .await
            }
            "shutdown" => Ok(json!({})),
            "inbox" => {
                let wait = req["wait_secs"].as_u64().unwrap_or(0).min(10);
                let until = tokio::time::Instant::now() + Duration::from_secs(wait);
                loop {
                    let pending = self.changed.notified();
                    let result = self.store.local_request(req)?;
                    if wait == 0
                        || result["messages"].as_array().is_some_and(|a| !a.is_empty())
                        || tokio::time::timeout_at(until, pending).await.is_err()
                    {
                        return Ok(result);
                    }
                }
            }
            _ => {
                let result = self.store.local_request(req)?;
                if matches!(op, "register" | "send") {
                    self.changed.notify_waiters();
                }
                Ok(result)
            }
        }
    }
    async fn ipc(&self, stream: UnixStream) -> Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut input = BufReader::new(reader);
        loop {
            let mut line = Vec::new();
            if (&mut input)
                .take(LIMIT as u64)
                .read_until(b'\n', &mut line)
                .await?
                == 0
            {
                return Ok(());
            }
            ensure(line.last() == Some(&b'\n'))?;
            let req: Value = serde_json::from_slice(&line)?;
            let response = match self.local(&req).await {
                Ok(value) => json!({"ok":true,"id":req["id"],"result":value}),
                Err(err) => {
                    let msg = if err.to_string()
                        == "idempotency key already used for a different message"
                    {
                        "idempotency key already used for a different message"
                    } else {
                        "Network request refused"
                    };
                    json!({"ok":false,"id":req["id"],"error":msg})
                }
            };
            let mut data = serde_json::to_vec(&response)?;
            data.push(b'\n');
            writer.write_all(&data).await?;
            if req["op"] == "shutdown" {
                self.stop.notify_one();
                return Ok(());
            }
        }
    }
}
fn private_file(path: &Path) -> Result<fs::File> {
    Ok(OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}
async fn serve(
    state: &Path,
    relay: &str,
    ready: Option<std::sync::mpsc::SyncSender<()>>,
    halt: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let relay = relay_url(relay)?;
    create_dir_0700(state)?;
    ensure(fs::metadata(state)?.permissions().mode() & 0o077 == 0)?;
    let lock = private_file(&state.join("waa.lock"))?;
    lock.try_lock()?;
    let key_path = state.join("waa.key");
    let database = state.join("network.db");
    let key = if key_path.exists() {
        let bytes: [u8; 32] = fs::read(key_path)?.try_into().map_err(|_| "invalid key")?;
        SecretKey::from_bytes(&bytes)
    } else {
        ensure(!database.try_exists()?)?;
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)?;
        let mut f = tempfile::NamedTempFile::new_in(state)?;
        std::io::Write::write_all(&mut f, &bytes)?;
        f.as_file().sync_all()?;
        f.persist_noclobber(&key_path)?;
        SecretKey::from_bytes(&bytes)
    };
    let id = key.public().to_string();
    let machine = format!("waa-{}", &id[..16]);
    private_file(&database)?;
    let store = Store::open(&database, id, machine)?;
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![ALPN.to_vec()])
        .clear_ip_transports()
        .relay_mode(RelayMode::custom([relay.parse()?]))
        .bind()
        .await?;
    let path = state.join("waa.sock");
    if path.try_exists()? {
        use std::os::unix::fs::FileTypeExt;
        ensure(fs::symlink_metadata(&path)?.file_type().is_socket())?;
        fs::remove_file(&path)?;
    }
    let socket = UnixListener::bind(&path)?;
    let node = Rc::new(Node {
        store,
        endpoint,
        relay,
        changed: Notify::new(),
        stop: Notify::new(),
    });
    if let Some(sender) = ready {
        sender.send(())?;
    }
    tokio::pin!(halt);
    spawn_local(node.clone().sync());
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(128));
    loop {
        tokio::select! {
            _=node.stop.notified()=>break,
            _= &mut halt=>break,
            Ok((stream,_))=socket.accept()=>{
                let n=node.clone();
                spawn_local(async move{let _=n.ipc(stream).await;});
            },
            Some(incoming)=node.endpoint.accept()=>{
                let Ok(permit)=slots.clone().try_acquire_owned() else {incoming.refuse();continue};
                let n=node.clone();
                spawn_local(async move{
                    let _guard=permit;
                    if let Ok(Ok(conn))=timeout(Duration::from_secs(10),incoming).await {
                        let _=n.receive(conn).await;
                    }
                });
            }
        }
    }
    drop(socket);
    fs::remove_file(path)?;
    node.endpoint.close().await;
    Ok(())
}
fn drive(
    state: &Path,
    relay: &str,
    ready: Option<std::sync::mpsc::SyncSender<()>>,
    halt: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    tokio::task::LocalSet::new().block_on(&runtime, serve(state, relay, ready, halt))
}

/// Stop only the instance this guard started, even if another process also
/// attempted to bind the same state directory.
pub struct Running {
    halt: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<Result<()>>>,
}
impl Running {
    pub fn start(state: &Path, relay: &str) -> Result<Self> {
        let dir = state.to_owned();
        let url = relay.to_owned();
        let (send, ready) = std::sync::mpsc::sync_channel(1);
        let (halt, stop) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || drive(&dir, &url, Some(send), stop));
        let running = Self {
            halt: Some(halt),
            thread: Some(thread),
        };
        ready.recv_timeout(Duration::from_secs(10))?;
        Ok(running)
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.halt.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub fn run(state: &Path, relay: &str, args: &[String]) -> Result<()> {
    let op = args.first().ok_or("missing command")?.as_str();
    if op == "daemon" {
        let (_guard, stop) = tokio::sync::oneshot::channel();
        return drive(state, relay, None, stop);
    }
    let _temporary = if NetworkClient::connect(state).is_err() {
        Some(Running::start(state, relay)?)
    } else {
        None
    };
    let mut client = NetworkClient::connect(state)?;
    let mut call = |op: &str, data: Value| client.request(op, data.as_object().unwrap().clone());
    let person = args
        .windows(2)
        .find(|a| a[0] == "--as")
        .map(|a| a[1].as_str());
    let result = match op {
        "init" => {
            call(
                "create_team",
                json!({"name":args.get(1),"relay":relay,"person":person}),
            )?;
            call("link", json!({}))?
        }
        "join" => call("join", json!({"ticket":args.get(1),"person":person}))?,
        "who" | "team" | "link" => call(op, json!({}))?,
        _ => return Err("Use init, join, daemon, link, who or team".into()),
    };
    if let Some(ticket) = result["ticket"].as_str() {
        println!("{ticket}");
    } else {
        println!("{result}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_private_endpoint_per_state_with_stable_public_id() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("node");
        let relay = "http://127.0.0.1:1";
        let read = || {
            let mut client = NetworkClient::connect(&state).unwrap();
            client.request("who", Default::default()).unwrap()["machines"][0]["endpoint"].clone()
        };
        let owner = Running::start(&state, relay).unwrap();
        let endpoint = read();
        assert!(endpoint.as_str().is_some_and(|id| id.len() == 64));
        assert!(Running::start(&state, relay).is_err());
        assert!(read() == endpoint);
        drop(owner);
        let _restart = Running::start(&state, relay).unwrap();
        assert!(read() == endpoint);
    }
}
