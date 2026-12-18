//! HTTP behavior over real sockets: a port of the Python `test_auth_and_routes`, plus the
//! request gate, one-time codes, sessions and slow-client limits. A raw TCP client is used
//! so tests can send duplicate, missing or malformed headers.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value, json};
use tokio::sync::oneshot;

use common::{config, group_db, private_root};
use waa_viewer::assets::ASSETS;
use waa_viewer::auth::issue_code;
use waa_viewer::server::{Server, ServerOptions};

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
    font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'";

struct TestServer {
    addr: SocketAddr,
    host: String,
    otp: PathBuf,
    _dir: tempfile::TempDir,
    _stop: oneshot::Sender<()>,
    runtime: tokio::runtime::Runtime,
}

fn start(value: Value) -> TestServer {
    start_with(value, ServerOptions::default())
}

fn start_with(mut value: Value, options: ServerOptions) -> TestServer {
    let (dir, root) = private_root();
    value["port"] = json!(0);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let otp = root.join("config.json.otp");
    let server = runtime
        .block_on(Server::bind(config(value), otp.clone(), options))
        .unwrap();
    let addr = server.local_addr();
    assert_ne!(addr.port(), 0, "the gate must use the bound port");
    let (stop, stopped) = oneshot::channel::<()>();
    runtime.spawn(server.run(async {
        let _ = stopped.await;
    }));
    TestServer {
        addr,
        host: addr.to_string(),
        otp,
        _dir: dir,
        _stop: stop,
        runtime,
    }
}

#[derive(Debug)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.all(name).first().copied()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

fn parse(raw: &[u8]) -> Reply {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("incomplete response: {:?}", String::from_utf8_lossy(raw)));
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .map(|line| {
            let (key, value) = line.split_once(':').unwrap();
            (key.trim().to_owned(), value.trim().to_owned())
        })
        .collect();
    Reply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

impl TestServer {
    /// Sends raw bytes on a fresh connection and reads until the server closes it.
    fn raw(&self, request: &[u8]) -> Reply {
        let mut stream = TcpStream::connect(self.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(request).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        parse(&raw)
    }

    /// One request with `Connection: close`; `Content-Length` is added for POST bodies.
    /// Every response must carry the full set of security headers.
    fn send(&self, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let mut request = format!("{method} {target} HTTP/1.1\r\nConnection: close\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        let framed = headers.iter().any(|(n, _)| {
            n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding")
        });
        if method == "POST" && !framed {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        let mut bytes = request.into_bytes();
        bytes.extend_from_slice(body);
        let reply = self.raw(&bytes);
        assert_security_headers(&reply);
        reply
    }

    fn get(&self, target: &str) -> Reply {
        self.send("GET", target, &[("Host", &self.host)], b"")
    }

    /// Like the Python helper: `X-WAA-Viewer: 1` and `Authorization: Bearer <token>`.
    fn post(&self, target: &str, token: &str, body: &[u8]) -> Reply {
        self.post_with(target, token, body, &[])
    }

    fn post_with(&self, target: &str, token: &str, body: &[u8], extra: &[(&str, &str)]) -> Reply {
        let bearer = format!("Bearer {token}");
        let mut headers = vec![
            ("Host", self.host.as_str()),
            ("X-WAA-Viewer", "1"),
            ("Authorization", bearer.as_str()),
        ];
        for (name, value) in extra {
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
            headers.push((name, value));
        }
        self.send("POST", target, &headers, body)
    }

    /// Status of `GET target` on a fresh connection, or `None` when the server closes the
    /// connection without answering (for example because every slot is taken).
    fn status(&self, target: &str) -> Option<u16> {
        let mut stream = TcpStream::connect(self.addr).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let request = format!(
            "GET {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.host
        );
        stream.write_all(request.as_bytes()).ok()?;
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let line = std::str::from_utf8(raw.get(..12)?).ok()?;
        line.strip_prefix("HTTP/1.1 ")?.parse().ok()
    }

    /// A connection with a tiny receive buffer that pipelines `requests` and never reads
    /// the responses.
    fn stalled_reader(&self, requests: &[u8]) -> TcpStream {
        let stream = self
            .runtime
            .block_on(async {
                let socket = tokio::net::TcpSocket::new_v4()?;
                socket.set_recv_buffer_size(4096)?;
                socket.connect(self.addr).await
            })
            .unwrap()
            .into_std()
            .unwrap();
        // `into_std` leaves the socket non-blocking: send what fits and move on.
        let mut sent = 0;
        while sent < requests.len() {
            match (&stream).write(&requests[sent..]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("pipelining failed: {e}"),
            }
        }
        stream
    }

    fn login(&self) -> String {
        let code = issue_code(&self.otp).unwrap();
        let reply = self.post("/login", "", code.as_bytes());
        assert_eq!(reply.status, 200);
        reply.json().as_str().unwrap().to_owned()
    }
}

fn assert_security_headers(reply: &Reply) {
    let single = |name: &str| {
        let values = reply.all(name);
        assert_eq!(values.len(), 1, "{name} in {reply:?}");
        values[0].to_owned()
    };
    assert_eq!(single("Cache-Control"), "no-store, private");
    assert_eq!(single("Content-Security-Policy"), CSP);
    assert_eq!(single("Referrer-Policy"), "no-referrer");
    assert_eq!(single("X-Content-Type-Options"), "nosniff");
    assert_eq!(single("Cross-Origin-Resource-Policy"), "same-origin");
    assert_eq!(single("X-Frame-Options"), "DENY");
    // Text declares its charset; binary fonts must not.
    let content_type = single("Content-Type");
    assert_eq!(
        content_type.ends_with("; charset=utf-8"),
        !content_type.starts_with("font/"),
        "{content_type}"
    );
    if reply.status == 204 {
        // RFC 9110 forbids Content-Length on 204; hyper enforces it.
        assert!(reply.all("Content-Length").is_empty());
        assert!(reply.body.is_empty());
    } else {
        assert_eq!(single("Content-Length"), reply.body.len().to_string());
    }
    if reply.body.is_empty() {
        assert_eq!(single("Content-Type"), "application/json; charset=utf-8");
    }
}

#[test]
fn auth_and_routes() {
    let server = start(json!({}));
    assert_eq!(server.get("/").status, 200);
    assert_eq!(server.get("/../history.py").status, 404);
    assert_eq!(server.post("/history", "", b"").status, 401);
    assert_eq!(
        server
            .post_with("/history", "", b"", &[("Host", "example.invalid")])
            .status,
        403
    );
    assert_eq!(
        server
            .post_with("/login", "", b"", &[("Origin", "https://example.invalid")])
            .status,
        403
    );
    assert_eq!(
        server
            .post_with("/login", "", b"", &[("X-WAA-Viewer", "")])
            .status,
        403
    );

    let old = issue_code(&server.otp).unwrap();
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
    std::fs::File::options()
        .write(true)
        .open(&server.otp)
        .unwrap()
        .set_modified(past)
        .unwrap();
    assert_eq!(server.post("/login", "", old.as_bytes()).status, 401);
    let new = issue_code(&server.otp).unwrap();
    let token = server.post("/login", "", new.as_bytes()).json();
    let token = token.as_str().unwrap();
    assert_eq!(server.post("/login", "", new.as_bytes()).status, 401);

    let payload = server.post("/history", token, b"").json();
    assert_eq!(payload["rooms"], json!([]));
    let revision = payload["revision"].as_str().unwrap();
    assert_eq!(
        server
            .post_with("/history", token, b"", &[("X-Revision", revision)])
            .status,
        204
    );
    assert_eq!(server.post("/logout", token, b"").status, 204);
    assert_eq!(server.post("/history", token, b"").status, 401);
}

#[test]
fn assets_have_their_mime_types_and_security_headers() {
    let server = start(json!({}));
    for (route, content_type) in [
        ("/", "text/html; charset=utf-8"),
        ("/app.js", "text/javascript; charset=utf-8"),
        ("/app.css", "text/css; charset=utf-8"),
        ("/favicon.svg", "image/svg+xml; charset=utf-8"),
        ("/fonts/Geist-Variable.woff2", "font/woff2"),
        ("/fonts/GeistMono-Variable.woff2", "font/woff2"),
        ("/fonts/OFL.txt", "text/plain; charset=utf-8"),
    ] {
        let reply = server.get(route);
        assert_eq!(reply.status, 200, "{route}");
        assert_eq!(reply.header("Content-Type").unwrap(), content_type);
        let asset = ASSETS.iter().find(|asset| asset.route == route).unwrap();
        assert_eq!(reply.body, asset.body);
    }
}

#[test]
fn the_gate_rejects_foreign_requests() {
    let server = start(json!({}));
    let host = server.host.as_str();
    let same_origin = format!("http://{host}");
    let get = |headers: &[(&str, &str)]| server.send("GET", "/", headers, b"").status;

    assert_eq!(get(&[("Host", host)]), 200);
    assert_eq!(
        get(&[("Host", host), ("Host", host)]),
        403,
        "duplicate Host"
    );
    assert_eq!(get(&[("Host", "example.invalid")]), 403);
    assert_eq!(get(&[("Host", "localhost")]), 403);
    assert_eq!(
        get(&[("Host", &format!("127.0.0.1:{}", server.addr.port() + 1))]),
        403
    );
    assert_eq!(get(&[]), 403, "missing Host");
    assert_eq!(get(&[("Host", host), ("Origin", &same_origin)]), 200);
    assert_eq!(
        get(&[("Host", host), ("Origin", "https://example.invalid")]),
        403
    );
    assert_eq!(
        get(&[("Host", host), ("Origin", &format!("https://{host}"))]),
        403
    );
    assert_eq!(get(&[("Host", host), ("Origin", "null")]), 403);
    assert_eq!(
        get(&[
            ("Host", host),
            ("Origin", &same_origin),
            ("Origin", &same_origin)
        ]),
        403
    );
    for (site, status) in [
        ("none", 200),
        ("same-origin", 200),
        ("same-site", 403),
        ("cross-site", 403),
    ] {
        assert_eq!(
            get(&[("Host", host), ("Sec-Fetch-Site", site)]),
            status,
            "{site}"
        );
    }

    let token = server.login();
    assert_eq!(
        server
            .post_with("/history", &token, b"", &[("X-WAA-Viewer", "")])
            .status,
        403
    );
    assert_eq!(
        server
            .post_with("/history", &token, b"", &[("X-WAA-Viewer", "2")])
            .status,
        403
    );
    assert_eq!(
        server
            .post_with("/history", &token, b"", &[("Sec-Fetch-Site", "cross-site")])
            .status,
        403
    );
    assert_eq!(server.post("/history", &token, b"").status, 200);
}

#[test]
fn request_targets_match_exactly_including_query_strings() {
    let server = start(json!({}));
    for target in [
        "/?x",
        "/app.js?v=1",
        "//app.js",
        "/index.html",
        "/APP.JS",
        "/missing",
    ] {
        assert_eq!(server.get(target).status, 404, "{target}");
    }
    let absolute = format!("http://{}/", server.host);
    assert_eq!(
        server.get(&absolute).status,
        404,
        "absolute-form targets are not routes"
    );

    let token = server.login();
    assert_eq!(server.post("/history?x", &token, b"").status, 404);
    assert_eq!(server.post("/logout?x", &token, b"").status, 404);
    assert_eq!(server.post("/unknown", &token, b"").status, 404);
    assert_eq!(server.post("/unknown", "", b"").status, 401);
    assert_eq!(
        server.post("/history", &token, b"").status,
        200,
        "the session survived"
    );
    assert_eq!(server.post("/login?x", "", b"0123456789abcdef").status, 401);
}

#[test]
fn other_methods_are_not_implemented() {
    let server = start(json!({}));
    for method in ["HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"] {
        let reply = server.send(method, "/", &[("Host", &server.host)], b"");
        assert_eq!(reply.status, 501, "{method}");
    }
}

#[test]
fn login_requires_exactly_one_sixteen_byte_body() {
    let server = start(json!({}));
    let code = issue_code(&server.otp).unwrap();
    let login = |headers: &[(&str, &str)], body: &[u8]| {
        let mut all = vec![("Host", server.host.as_str()), ("X-WAA-Viewer", "1")];
        all.extend_from_slice(headers);
        server.send("POST", "/login", &all, body).status
    };
    let short = &code.as_bytes()[..15];
    let long = format!("{code}0");
    assert_eq!(login(&[("Content-Length", "15")], short), 401);
    assert_eq!(login(&[("Content-Length", "17")], long.as_bytes()), 401);
    assert_eq!(login(&[("Content-Length", "016")], code.as_bytes()), 401);
    assert_eq!(
        login(
            &[("Transfer-Encoding", "chunked")],
            format!("10\r\n{code}\r\n0\r\n\r\n").as_bytes()
        ),
        401
    );
    assert!(
        server.otp.exists(),
        "rejected attempts do not consume the code"
    );
    assert_eq!(login(&[], code.as_bytes()), 200);
}

/// Documented deviation from the Python viewer, which answered 401: hyper keeps one of
/// several identical `Content-Length` lines (RFC 9110 section 8.6 allows a recipient to do
/// so) before the handler sees the request, and offers no way to see the duplicate. The
/// framing is unambiguous and no proxy sits in front, so the login still reads exactly the
/// 16 code bytes. Conflicting lengths never reach the handler (see the next test).
#[test]
fn identical_content_lengths_are_merged_before_the_login_handler() {
    let server = start(json!({}));
    let code = issue_code(&server.otp).unwrap();
    let identical = format!(
        "POST /login HTTP/1.1\r\nHost: {}\r\nX-WAA-Viewer: 1\r\nContent-Length: 16\r\n\
         Content-Length: 16\r\nConnection: close\r\n\r\n{code}",
        server.host
    );
    let reply = server.raw(identical.as_bytes());
    assert_security_headers(&reply);
    assert_eq!(reply.status, 200);
    assert!(!server.otp.exists(), "the code was used once");
    assert_eq!(server.raw(identical.as_bytes()).status, 401, "single use");
}

/// Documented deviation from the Python viewer: requests hyper cannot parse (a header line
/// without a colon, an invalid method, conflicting `Content-Length` lines, a head over the
/// read buffer cap) are answered by hyper itself before any route runs. hyper has no hook
/// for these responses, so they carry only `connection: close`, `content-length: 0` and
/// `date`, without the viewer's security headers; their bodies are always empty.
#[test]
fn unparsable_requests_get_hypers_bare_error_and_a_closed_connection() {
    let server = start(json!({}));
    let code = issue_code(&server.otp).unwrap();
    let host = &server.host;
    // Still incomplete when the 64 KiB read buffer cap (server.rs) is reached, and exactly
    // that long, so the server has read all of it when it answers and closes.
    let mut oversized = format!("GET / HTTP/1.1\r\nHost: {host}\r\nX-Pad: ").into_bytes();
    oversized.resize(64 * 1024, b'a');
    let requests = [
        (
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nBad Header Line\r\n\r\n").into_bytes(),
            400,
        ),
        (
            format!("G(T / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            400,
        ),
        (
            format!(
                "POST /login HTTP/1.1\r\nHost: {host}\r\nX-WAA-Viewer: 1\r\n\
                 Content-Length: 16\r\nContent-Length: 17\r\n\r\n{code}0"
            )
            .into_bytes(),
            400,
        ),
        (oversized, 431),
    ];
    for (request, status) in requests {
        let reply = server.raw(&request);
        assert_eq!(reply.status, status, "{reply:?}");
        assert!(reply.body.is_empty());
        assert_eq!(reply.header("Connection"), Some("close"));
        assert_eq!(reply.header("Content-Length"), Some("0"));
        for header in [
            "Content-Type",
            "Cache-Control",
            "Content-Security-Policy",
            "Referrer-Policy",
            "X-Content-Type-Options",
            "Cross-Origin-Resource-Policy",
            "X-Frame-Options",
        ] {
            assert_eq!(reply.header(header), None, "{header} in {reply:?}");
        }
    }
    assert!(server.otp.exists(), "no route ran");
}

#[test]
fn codes_expire_reject_future_times_and_cannot_be_reused() {
    let server = start(json!({}));
    let set_mtime = |time: SystemTime| {
        std::fs::File::options()
            .write(true)
            .open(&server.otp)
            .unwrap()
            .set_modified(time)
            .unwrap();
    };
    let code = issue_code(&server.otp).unwrap();
    set_mtime(SystemTime::now() - Duration::from_secs(181));
    assert_eq!(server.post("/login", "", code.as_bytes()).status, 401);
    set_mtime(SystemTime::now() + Duration::from_secs(60));
    assert_eq!(server.post("/login", "", code.as_bytes()).status, 401);

    let first = issue_code(&server.otp).unwrap();
    let second = issue_code(&server.otp).unwrap();
    assert_eq!(
        server.post("/login", "", first.as_bytes()).status,
        401,
        "reissue invalidates"
    );
    assert_eq!(server.post("/login", "", second.as_bytes()).status, 200);
    assert_eq!(
        server.post("/login", "", second.as_bytes()).status,
        401,
        "single use"
    );
}

#[test]
fn logout_revokes_and_sessions_expire() {
    let options = ServerOptions {
        session_ttl: Duration::from_millis(1000),
        ..ServerOptions::default()
    };
    let server = start_with(json!({}), options);
    let token = server.login();
    let other = server.login();
    assert_eq!(server.post("/logout", &token, b"").status, 204);
    assert_eq!(server.post("/logout", &token, b"").status, 401);
    assert_eq!(
        server.post("/history", &other, b"").status,
        200,
        "other sessions stay"
    );
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(server.post("/history", &other, b"").status, 401);
}

#[test]
fn history_uses_revisions_and_hides_read_errors() {
    let options = ServerOptions {
        racy_window: Duration::ZERO,
        ..ServerOptions::default()
    };
    let (_dir, root) = private_root();
    let db = root.join("groups.sqlite3");
    group_db(
        &db,
        &[(
            "g",
            "t",
            "k",
            "L",
            "hello",
            "2026-01-01T00:00:00Z",
            "message",
            1,
        )],
    );
    let server = start_with(json!({"groups": db}), options);
    let token = server.login();

    let reply = server.post("/history", &token, b"");
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.header("Content-Type"),
        Some("application/json; charset=utf-8")
    );
    let body = std::str::from_utf8(&reply.body).unwrap();
    assert!(body.starts_with("{\"revision\":\""), "compact: {body}");
    assert!(
        !body.contains(": ") && !body.contains(", "),
        "compact: {body}"
    );
    let payload = reply.json();
    assert_eq!(payload["rooms"][0]["messages"][0]["body"], "hello");
    let revision = payload["revision"].as_str().unwrap();
    assert_eq!(
        server
            .post_with("/history", &token, b"", &[("X-Revision", revision)])
            .status,
        204
    );
    assert_eq!(
        server
            .post_with("/history", &token, b"", &[("X-Revision", "stale")])
            .status,
        200
    );

    std::fs::write(&db, b"not a database").unwrap();
    let reply = server.post("/history", &token, b"");
    assert_eq!(reply.status, 503);
    assert!(reply.body.is_empty(), "database errors are never sent");
}

#[test]
fn keep_alive_serves_several_requests_on_one_connection() {
    let server = start(json!({}));
    let mut stream = TcpStream::connect(server.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!("GET /app.css HTTP/1.1\r\nHost: {}\r\n\r\n", server.host);
    let css = ASSETS
        .iter()
        .find(|asset| asset.route == "/app.css")
        .unwrap()
        .body;
    for _ in 0..3 {
        stream.write_all(request.as_bytes()).unwrap();
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        while !received.ends_with(css) {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0, "connection closed early");
            received.extend_from_slice(&buffer[..n]);
        }
        assert_eq!(parse(&received).status, 200);
    }
}

#[test]
fn slow_clients_are_cut_off() {
    let options = ServerOptions {
        header_read_timeout: Duration::from_millis(200),
        body_read_timeout: Duration::from_millis(200),
        ..ServerOptions::default()
    };
    let server = start_with(json!({}), options);

    let started = Instant::now();
    let mut stream = TcpStream::connect(server.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\nHost: ").unwrap();
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "incomplete headers time out"
    );
    assert!(
        rest.is_empty() || rest.starts_with(b"HTTP/1.1 408"),
        "{rest:?}"
    );

    let code = issue_code(&server.otp).unwrap();
    let started = Instant::now();
    let partial = format!(
        "POST /login HTTP/1.1\r\nHost: {}\r\nX-WAA-Viewer: 1\r\nContent-Length: 16\r\n\
         Connection: close\r\n\r\n{}",
        server.host,
        &code[..4]
    );
    let mut stream = TcpStream::connect(server.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(partial.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    assert_eq!(parse(&raw).status, 401, "a stalled body is rejected");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(server.otp.exists());
}

#[test]
fn connections_beyond_the_limit_are_closed() {
    let options = ServerOptions {
        max_connections: 1,
        header_read_timeout: Duration::from_secs(60),
        ..ServerOptions::default()
    };
    let server = start_with(json!({}), options);
    let held = TcpStream::connect(server.addr).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let mut extra = TcpStream::connect(server.addr).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The header deadline (60 s here) is far beyond this read timeout, so only the
    // connection limit can close the extra connection in time; a timeout is a failure.
    let mut buffer = [0u8; 1];
    match extra.read(&mut buffer) {
        Ok(read) => assert_eq!(read, 0, "closed without a response"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ),
            "the extra connection was left open: {e}"
        ),
    }
    drop(held);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.get("/").status, 200, "the slot is released");
}

#[test]
fn stalled_readers_cannot_hold_every_connection_slot() {
    // The header timer never runs while a response is stuck, so only the write deadline can
    // free these slots.
    let options = ServerOptions {
        max_connections: 4,
        header_read_timeout: Duration::from_secs(60),
        write_timeout: Duration::from_millis(1000),
        ..ServerOptions::default()
    };
    let server = start_with(json!({}), options);
    let pipelined = format!("GET /app.js HTTP/1.1\r\nHost: {}\r\n\r\n", server.host).repeat(600);
    let stalled: Vec<TcpStream> = (0..4)
        .map(|_| server.stalled_reader(pipelined.as_bytes()))
        .collect();
    assert_eq!(server.status("/"), None, "every slot is taken");

    let started = Instant::now();
    while server.status("/") != Some(200) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "readers that never read keep every slot"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(stalled);
}

#[test]
fn only_loopback_or_private_netbird_addresses_bind() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (_dir, root) = private_root();
    let bind = |address: &str| {
        let config = config(json!({"address": address, "port": 0}));
        runtime
            .block_on(Server::bind(
                config,
                root.join("otp"),
                ServerOptions::default(),
            ))
            .map(|server| server.local_addr())
            .map_err(|e| e.to_string())
    };
    assert_eq!(bind("127.0.0.1").unwrap().ip().to_string(), "127.0.0.1");
    for refused in [
        "0.0.0.0",
        "8.8.8.8",
        "::1",
        "localhost",
        "127.0.0.2",
        "100.128.0.1",
    ] {
        let error = bind(refused).unwrap_err();
        assert!(error.contains("127.0.0.1"), "{refused}: {error}");
    }
    if !cfg!(target_os = "linux") {
        let error = bind("100.64.0.1").unwrap_err();
        assert!(error.contains("requires Linux"), "{error}");
    }
}
