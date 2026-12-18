//! HTTP/1.1 server (hyper on tokio): the request gate, the embedded UI, one-time-code login
//! and the history route.
//!
//! Every request must name the bound socket as its only `Host`, and may only carry a
//! same-origin `Origin` / `Sec-Fetch-Site`. `POST` additionally needs `X-WAA-Viewer: 1`,
//! which a cross-site form or `no-cors` fetch cannot send. Nothing about requests, tokens,
//! codes, bodies or database errors is ever logged.
//!
//! A stalled client cannot keep one of the `max_connections` slots: a request head must
//! arrive within `header_read_timeout`, the login body within `body_read_timeout`, other
//! bodies are never read, and a connection whose response writes make no progress for
//! `write_timeout` is closed.
//!
//! Two deviations from the former Python viewer come from hyper and have no hook:
//! - Requests hyper cannot parse (a malformed header line or method, conflicting
//!   `Content-Length` lines, a head still incomplete at the read buffer cap) get hyper's own
//!   empty 400 or 431 with `connection: close` and no security headers; no route runs.
//! - Identical repeated `Content-Length` lines are merged into one before routing (RFC 9110
//!   section 8.6), so `/login` cannot see them; Python answered 401. The body is still
//!   exactly the 16 code bytes.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST,
    HeaderMap, HeaderName, HeaderValue, ORIGIN, REFERRER_POLICY, TRANSFER_ENCODING,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Semaphore;

use crate::assets;
use crate::auth::{Access, CODE_LEN, SESSION_TTL};
use crate::cache::{DEFAULT_RACY_WINDOW, HistoryCache};
use crate::config::{BindTarget, Config, ConfigError, bind_target};
use crate::deadline::WriteDeadline;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
    font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'";
const JSON: &str = "application/json; charset=utf-8";
/// Per-connection read buffer cap. hyper refuses a request head that is still incomplete
/// once this much is buffered (431); it checks between reads, so a head that completes in
/// the read crossing the cap is still accepted.
const MAX_BUF_SIZE: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const NETBIRD_DEVICE: &[u8] = b"wt0";

static SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
static X_WAA_VIEWER: HeaderName = HeaderName::from_static("x-waa-viewer");
static X_REVISION: HeaderName = HeaderName::from_static("x-revision");
static CROSS_ORIGIN_RESOURCE_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-resource-policy");

#[derive(Debug, Clone, Copy)]
pub struct ServerOptions {
    /// Closes connections whose request head (or next request) does not arrive in time.
    pub header_read_timeout: Duration,
    /// Limit for receiving the 16-byte login body.
    pub body_read_timeout: Duration,
    /// Closes connections whose response writes make no progress for this long (a client
    /// that stopped reading), so stalled readers cannot hold connection slots.
    pub write_timeout: Duration,
    pub session_ttl: Duration,
    /// See [`crate::cache::DEFAULT_RACY_WINDOW`].
    pub racy_window: Duration,
    /// Connections beyond this are closed immediately.
    pub max_connections: usize,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            header_read_timeout: Duration::from_secs(5),
            body_read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            session_ttl: SESSION_TTL,
            racy_window: DEFAULT_RACY_WINDOW,
            max_connections: 128,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("Cannot listen on {address}: {reason}")]
    Bind { address: SocketAddr, reason: String },
}

struct App {
    /// `<bound ip>:<bound port>`: the only accepted `Host`.
    host: String,
    /// `http://<host>`: the only accepted `Origin`.
    origin: String,
    access: Access,
    cache: HistoryCache,
    body_read_timeout: Duration,
}

pub struct Server {
    listener: TcpListener,
    address: SocketAddr,
    app: Arc<App>,
    options: ServerOptions,
}

impl Server {
    /// Validates the address and binds the listener (port 0 picks a free port).
    pub async fn bind(
        config: Config,
        otp_path: PathBuf,
        options: ServerOptions,
    ) -> Result<Server, ServeError> {
        let target = bind_target(&config.address)?;
        let requested = SocketAddr::from((target.ip(), config.port));
        let bind_error = |e: io::Error| ServeError::Bind {
            address: requested,
            reason: e.to_string(),
        };
        let listener = listen(target, requested).map_err(bind_error)?;
        let address = listener.local_addr().map_err(bind_error)?;
        let host = address.to_string();
        let app = App {
            origin: format!("http://{host}"),
            host,
            access: Access::with_session_ttl(otp_path, options.session_ttl),
            cache: HistoryCache::with_racy_window(Arc::new(config), options.racy_window),
            body_read_timeout: options.body_read_timeout,
        };
        Ok(Server {
            listener,
            address,
            app: Arc::new(app),
            options,
        })
    }

    /// The bound address; the gate only accepts this exact `Host`.
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Serves until `shutdown` completes.
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let Server {
            listener,
            app,
            options,
            ..
        } = self;
        let slots = Arc::new(Semaphore::new(options.max_connections));
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(options.header_read_timeout)
            .keep_alive(true)
            .max_buf_size(MAX_BUF_SIZE);
        tokio::pin!(shutdown);
        loop {
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((stream, _)) = accepted else {
                // Out of descriptors or similar: back off instead of spinning.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let app = app.clone();
            let service = service_fn(move |request| {
                let app = app.clone();
                async move { Ok::<_, Infallible>(handle(&app, request).await) }
            });
            let stream = WriteDeadline::new(stream, options.write_timeout);
            let connection = builder.serve_connection(TokioIo::new(stream), service);
            tokio::spawn(async move {
                let _ = connection.await;
                drop(permit);
            });
        }
    }
}

fn listen(target: BindTarget, address: SocketAddr) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    if let BindTarget::NetBird(_) = target {
        bind_to_netbird_device(&socket)?;
    }
    socket.bind(address)?;
    socket.listen(1024)
}

/// Restricts the socket to the NetBird interface (`SO_BINDTODEVICE`).
#[cfg(target_os = "linux")]
fn bind_to_netbird_device(socket: &TcpSocket) -> io::Result<()> {
    socket.bind_device(Some(NETBIRD_DEVICE))
}

/// [`bind_target`] never yields a NetBird target off Linux; refuse rather than bind unscoped.
#[cfg(not(target_os = "linux"))]
fn bind_to_netbird_device(_: &TcpSocket) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "binding to the NetBird device wt0 requires Linux",
    ))
}

async fn handle(app: &Arc<App>, request: Request<Incoming>) -> Response<Full<Bytes>> {
    if !app.allowed(request.headers()) {
        return empty(StatusCode::FORBIDDEN);
    }
    let target = origin_form(request.uri()).map(str::to_owned);
    match *request.method() {
        Method::GET => match target.as_deref().and_then(assets::find) {
            Some(asset) => respond(
                StatusCode::OK,
                asset.content_type,
                Bytes::from_static(asset.body),
            ),
            None => empty(StatusCode::NOT_FOUND),
        },
        Method::POST => post(app, target.as_deref(), request).await,
        _ => empty(StatusCode::NOT_IMPLEMENTED),
    }
}

async fn post(
    app: &Arc<App>,
    target: Option<&str>,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let headers = request.headers();
    if first(headers, &X_WAA_VIEWER) != Some(b"1".as_slice()) {
        return empty(StatusCode::FORBIDDEN);
    }
    if target == Some("/login") {
        return login(app, request).await;
    }
    let token = first(headers, &AUTHORIZATION)
        .and_then(|value| value.strip_prefix(b"Bearer "))
        .and_then(|token| std::str::from_utf8(token).ok());
    let logout = target == Some("/logout");
    let active = token.is_some_and(|token| {
        if logout {
            app.access.logout(token)
        } else {
            app.access.is_active(token)
        }
    });
    if !active {
        return empty(StatusCode::UNAUTHORIZED);
    }
    if logout {
        return empty(StatusCode::NO_CONTENT);
    }
    if target != Some("/history") {
        return empty(StatusCode::NOT_FOUND);
    }
    let known = first(headers, &X_REVISION).map(<[u8]>::to_vec);
    match app.cache.snapshot().await {
        Ok(snapshot) if known.as_deref() == Some(snapshot.revision.as_bytes()) => {
            empty(StatusCode::NO_CONTENT)
        }
        Ok(snapshot) => respond(StatusCode::OK, JSON, snapshot.body.clone()),
        Err(_) => empty(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// `POST /login` with exactly one `Content-Length: 16` and the 16-byte code as the body.
/// hyper has already merged identical repeated lengths and refused conflicting ones.
async fn login(app: &Arc<App>, request: Request<Incoming>) -> Response<Full<Bytes>> {
    let headers = request.headers();
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let framed = matches!((lengths.next(), lengths.next()), (Some(length), None) if length == "16");
    if !framed || headers.contains_key(TRANSFER_ENCODING) {
        return empty(StatusCode::UNAUTHORIZED);
    }
    let body = Limited::new(request.into_body(), CODE_LEN).collect();
    let code = match tokio::time::timeout(app.body_read_timeout, body).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        _ => return empty(StatusCode::UNAUTHORIZED),
    };
    let token = if code.len() == CODE_LEN {
        let app = app.clone();
        tokio::task::spawn_blocking(move || app.access.login(&code))
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    match token.and_then(|token| serde_json::to_vec(&token).ok()) {
        Some(body) => respond(StatusCode::OK, JSON, Bytes::from(body)),
        None => empty(StatusCode::UNAUTHORIZED),
    }
}

impl App {
    fn allowed(&self, headers: &HeaderMap) -> bool {
        let mut hosts = headers.get_all(HOST).iter();
        let host = matches!((hosts.next(), hosts.next()), (Some(host), None) if host == self.host.as_str());
        let site = match first(headers, &SEC_FETCH_SITE) {
            None => true,
            Some(site) => site == b"none" || site == b"same-origin",
        };
        let mut origins = headers.get_all(ORIGIN).iter();
        let origin = match (origins.next(), origins.next()) {
            (None, _) => true,
            (Some(origin), None) => origin == self.origin.as_str(),
            _ => false,
        };
        host && site && origin
    }
}

/// The request target when it is in origin form (`/path?query`), exactly as sent.
fn origin_form(uri: &Uri) -> Option<&str> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return None;
    }
    uri.path_and_query().map(|target| target.as_str())
}

/// The first value of a header, like Python's `Message.get`.
fn first<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a [u8]> {
    headers.get(name).map(HeaderValue::as_bytes)
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    respond(status, JSON, Bytes::new())
}

fn respond(status: StatusCode, content_type: &'static str, body: Bytes) -> Response<Full<Bytes>> {
    let length = body.len();
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if status != StatusCode::NO_CONTENT {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CROSS_ORIGIN_RESOURCE_POLICY.clone(),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}
