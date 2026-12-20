use super::*;
use iroh::{EndpointAddr, endpoint::Connection};
use std::collections::HashMap;
use store::Batch;

#[derive(Serialize, Deserialize)]
enum Request {
    Join {
        person: String,
        machine: String,
        token: String,
    },
    Sync(Batch),
}
impl Node {
    async fn connect(&self, id: &str) -> Result<Connection> {
        let addr = EndpointAddr::new(id.parse()?).with_relay_url(self.relay.parse()?);
        Ok(self.endpoint.connect(addr, ALPN).await?)
    }
    async fn exchange(conn: &Connection, req: &Request) -> Result<Vec<Member>> {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&serde_json::to_vec(req)?).await?;
        send.finish()?;
        Ok(serde_json::from_slice(&recv.read_to_end(LIMIT).await?)?)
    }
    pub(super) async fn join(&self, ticket: &str, person: &str) -> Result<Value> {
        ensure(self.store.members()?.is_empty() && label(person))?;
        let data = waa_core::runtime::invite_data(ticket)?;
        ensure(relay_url(field(&data, "relay")?)? == self.relay)?;
        let root = field(&data, "root")?;
        let req = Request::Join {
            person: person.into(),
            machine: self.store.machine.clone(),
            token: field(&data, "token")?.into(),
        };
        let roster = timeout(Duration::from_secs(12), async {
            Self::exchange(&self.connect(root).await?, &req).await
        })
        .await??;
        ensure(
            roster
                .iter()
                .any(|m| m.id == self.store.id && m.person == person),
        )?;
        self.store.install(root, field(&data, "name")?, &roster)?;
        Ok(json!({"joined":true}))
    }
    pub(super) async fn receive(&self, conn: Connection) -> Result<()> {
        let peer = conn.remote_id().to_string();
        loop {
            let (mut send, mut recv) = timeout(Duration::from_secs(15), conn.accept_bi()).await??;
            let req: Request = serde_json::from_slice(
                &timeout(Duration::from_secs(10), recv.read_to_end(LIMIT)).await??,
            )?;
            let roster = match req {
                Request::Join {
                    person,
                    machine,
                    token,
                } => self.store.admit(
                    &Member {
                        id: peer.clone(),
                        person,
                        machine,
                    },
                    &token,
                )?,
                Request::Sync(batch) => {
                    self.store.receive(&peer, &batch)?;
                    if !batch.messages.is_empty() {
                        self.changed.notify_waiters();
                    }
                    if self.store.root()? == self.store.id {
                        self.store.members()?
                    } else {
                        vec![]
                    }
                }
            };
            timeout(
                Duration::from_secs(10),
                send.write_all(&serde_json::to_vec(&roster)?),
            )
            .await??;
            send.finish()?;
        }
    }
    async fn push(&self, peer: &str, connection: &mut Option<Connection>) -> Result<()> {
        if connection.is_none() {
            *connection = Some(self.connect(peer).await?);
        }
        let request = Request::Sync(self.store.batch(peer)?);
        let roster = Self::exchange(connection.as_ref().unwrap(), &request).await?;
        if let Request::Sync(batch) = request {
            self.store.accepted(peer, &batch, &roster)?;
        }
        Ok(())
    }
    async fn follow(self: Rc<Self>, peer: String) {
        let mut connection = None;
        loop {
            let pending = self.changed.notified();
            if !matches!(
                timeout(Duration::from_secs(5), self.push(&peer, &mut connection)).await,
                Ok(Ok(()))
            ) {
                connection = None;
            }
            let _ = timeout(Duration::from_secs(1), pending).await;
        }
    }
    pub(super) async fn sync(self: Rc<Self>) {
        let mut workers = HashMap::new();
        loop {
            if let Ok(roster) = self.store.members() {
                for m in roster {
                    if m.id != self.store.id {
                        workers
                            .entry(m.id.clone())
                            .or_insert_with(|| spawn_local(self.clone().follow(m.id)));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}
