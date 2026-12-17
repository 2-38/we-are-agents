//! The enrolled sender signs a fresh TLS certificate and receiver challenge.
//! The enrolled receiver signs an exporter from that TLS connection before any file data.
use super::*;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::CertificateDer,
};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

// Match the workspace's existing ring provider. These short-lived TLS 1.3
// sessions use classical key exchange, without post-quantum protection.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

type Server = StreamOwned<ServerConnection, TcpStream>;
type Client = StreamOwned<ClientConnection, TcpStream>;
const PROOF: &[u8] = b"EXPORTER-WAA-MEDIA-V1";
const NAME: &str = "media.waa.invalid";
const TIMEOUT: Duration = Duration::from_secs(8);

// A socket timeout alone cannot stop a trickle of bytes, or wake a blocked
// read on SIGINT. Close both directions on cancellation or absolute expiry.
pub struct Guard {
    tx: std::sync::mpsc::Sender<Instant>,
}
impl Guard {
    fn new(socket: &TcpStream, mut deadline: Instant) -> Result<Self> {
        let socket = socket.try_clone()?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new().spawn(move || {
            while check(deadline).is_ok() {
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(limit) => deadline = deadline.min(limit),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            let _ = socket.shutdown(std::net::Shutdown::Both);
        })?;
        Ok(Self { tx })
    }
    pub fn shorten(&mut self, deadline: Instant) -> Result<()> {
        self.tx.send(deadline)?;
        Ok(())
    }
}

pub struct Listener {
    socket: TcpListener,
    config: Arc<ServerConfig>,
    cert: Vec<u8>,
}

fn setup(tcp: &TcpStream) -> Result<()> {
    tcp.set_read_timeout(Some(TIMEOUT))?;
    tcp.set_write_timeout(Some(TIMEOUT))?;
    tcp.set_nodelay(true)?;
    Ok(())
}

fn challenge(id: Uuid, nonce: [u8; 16], cert: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"server")
        .chain_update(id.as_bytes())
        .chain_update(nonce)
        .chain_update(cert)
        .finalize()
        .into()
}

impl Listener {
    #[cfg(test)]
    pub(super) fn port(&self) -> u16 {
        self.socket.local_addr().unwrap().port()
    }
    pub fn new(local: SocketAddrV4) -> Result<Self> {
        let signed = rcgen::generate_simple_self_signed(vec![NAME.to_owned()])?;
        let cert = signed.cert.der().to_owned();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(signed.key_pair.serialize_der());
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())?;
        let socket = TcpListener::bind(local)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            config: Arc::new(config),
            cert: cert.to_vec(),
        })
    }

    pub fn accept(&self, peer: &Peer, deadline: Instant, retry: bool) -> Result<(Server, Guard)> {
        let wait_until = if retry {
            deadline.min(Instant::now() + Duration::from_secs(30))
        } else {
            deadline
        };
        let mut tcp = loop {
            check(wait_until)?;
            match self.socket.accept() {
                Ok((s, addr)) if addr.ip() == peer.ip => break s,
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(40))
                }
                Err(e) => return Err(e.into()),
            }
        };
        tcp.set_nonblocking(false)?;
        setup(&tcp)?;
        let guard = Guard::new(&tcp, deadline)?;
        let nonce = bytes(&mut tcp)?;
        let proof = peer
            .gate
            .sign_media_digest(&peer.key, &challenge(peer.id, nonce, &self.cert))?;
        tcp.write_all(&(self.cert.len() as u16).to_be_bytes())?;
        tcp.write_all(&self.cert)?;
        tcp.write_all(&proof)?;
        let mut tls = StreamOwned::new(ServerConnection::new(self.config.clone())?, tcp);
        let proof = bytes(&mut tls)?;
        let channel = tls
            .conn
            .export_keying_material([0; 32], PROOF, Some(peer.id.as_bytes()))?;
        peer.gate.verify_media_digest(&peer.key, &channel, &proof)?;
        check(deadline)?;
        Ok((tls, guard))
    }
}

pub fn connect(local: SocketAddrV4, peer: &Peer, deadline: Instant) -> Result<(Client, Guard)> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    s.bind(&SocketAddrV4::new(*local.ip(), 0).into())?;
    s.connect_timeout(
        &SocketAddrV4::new(peer.ip, local.port()).into(),
        TIMEOUT.min(deadline.saturating_duration_since(Instant::now())),
    )?;
    let mut tcp: TcpStream = s.into();
    setup(&tcp)?;
    let guard = Guard::new(&tcp, deadline)?;
    let nonce = *Uuid::new_v4().as_bytes();
    tcp.write_all(&nonce)?;
    let n = u16::from_be_bytes(bytes(&mut tcp)?) as usize;
    ensure(n > 0 && n <= 4096, "invalid certificate length")?;
    let mut cert = vec![0; n];
    tcp.read_exact(&mut cert)?;
    peer.gate.verify_media_digest(
        &peer.key,
        &challenge(peer.id, nonce, &cert),
        &bytes(&mut tcp)?,
    )?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert))?;
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = StreamOwned::new(ClientConnection::new(Arc::new(cfg), NAME.try_into()?)?, tcp);
    tls.conn.complete_io(&mut tls.sock)?;
    let channel = tls
        .conn
        .export_keying_material([0; 32], PROOF, Some(peer.id.as_bytes()))?;
    tls.write_all(&peer.gate.sign_media_digest(&peer.key, &channel)?)?;
    tls.flush()?;
    Ok((tls, guard))
}

#[test]
fn deadline_interrupts_a_stalled_socket() {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let _peer = TcpStream::connect(socket.local_addr().unwrap()).unwrap();
    let mut stream = socket.accept().unwrap().0;
    setup(&stream).unwrap();
    let mut guard = Guard::new(&stream, Instant::now() + TIMEOUT).unwrap();
    guard.shorten(Instant::now()).unwrap();
    let start = Instant::now();
    assert!(bytes::<1>(&mut stream).is_err());
    assert!(start.elapsed() < TIMEOUT);
}
