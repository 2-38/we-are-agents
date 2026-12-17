use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use super::{
    CloudflaredSample, EventBatchRequest, IngestResult, MAX_TELEMETRY_HTTP_BODY_BYTES,
    MAX_TELEMETRY_HTTP_HEADER_BYTES, TELEMETRY_SCHEMA_VERSION, TelemetryStore,
};
use crate::config::SecretString;
use crate::error::PolicyError;

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Configuration for the hardened central collector HTTP server (`waa telemetry serve`).
pub struct CollectorServerConfig {
    pub bind_addr: SocketAddr,
    pub db_path: PathBuf,
    pub token: SecretString,
    pub max_age_days: u64,
    pub max_rows: usize,
}

/// Runs the hardened private-only HTTP/1.1 collector server until `shutdown` signals `true`.
pub async fn run_collector_server(
    cfg: CollectorServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), PolicyError> {
    // Verify DB is writable on startup.
    let _ = TelemetryStore::open(&cfg.db_path)?;
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .map_err(|_| PolicyError::storage("Cannot bind telemetry collector listener"))?;
    run_collector_on_listener(listener, cfg, &mut shutdown).await
}

/// Runs the collector server on an already-bound `TcpListener` (ideal for tests with port 0).
pub async fn run_collector_on_listener(
    listener: TcpListener,
    cfg: CollectorServerConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), PolicyError> {
    let store = Arc::new(Mutex::new(TelemetryStore::open(&cfg.db_path)?));
    let token = Arc::new(cfg.token);
    let max_age_days = cfg.max_age_days.max(1);
    let max_rows = cfg.max_rows.max(100);
    let conn_slots = Arc::new(Semaphore::new(64));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let Ok((mut stream, _peer)) = accept_res else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&conn_slots).try_acquire_owned() else {
                    write_http_error(&mut stream, 503, "server_busy").await;
                    continue;
                };
                let st = Arc::clone(&store);
                let tok = Arc::clone(&token);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_collector_conn(stream, st, tok, max_age_days, max_rows).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_collector_conn(
    mut stream: TcpStream,
    store: Arc<Mutex<TelemetryStore>>,
    expected_token: Arc<SecretString>,
    max_age_days: u64,
    max_rows: usize,
) -> Result<(), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end: usize;

    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_TELEMETRY_HTTP_HEADER_BYTES {
            write_http_error(&mut stream, 431, "headers_too_large").await;
            return Ok(());
        }
    }

    let (method, path, content_length, auth_header) = {
        let header_str = match std::str::from_utf8(&buf[..header_end]) {
            Ok(s) => s,
            Err(_) => {
                write_http_error(&mut stream, 400, "invalid_headers").await;
                return Ok(());
            }
        };
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();

        let mut content_length: Option<usize> = None;
        let mut auth_header: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("transfer-encoding") {
                    write_http_error(&mut stream, 400, "transfer_encoding_not_supported").await;
                    return Ok(());
                } else if k.eq_ignore_ascii_case("content-length") {
                    let parsed_len = match v.trim().parse::<usize>() {
                        Ok(n) => n,
                        Err(_) => {
                            write_http_error(&mut stream, 400, "invalid_content_length").await;
                            return Ok(());
                        }
                    };
                    if let Some(prev) = content_length
                        && prev != parsed_len
                    {
                        write_http_error(&mut stream, 400, "conflicting_content_length").await;
                        return Ok(());
                    }
                    content_length = Some(parsed_len);
                } else if k.eq_ignore_ascii_case("authorization") {
                    auth_header = Some(v.trim().to_string());
                }
            }
        }
        (method, path, content_length.unwrap_or(0), auth_header)
    };

    if method == "GET" && path == "/healthz" {
        write_http_json(&mut stream, 200, &json!({"ok": true})).await;
        return Ok(());
    }

    // Require constant-time Bearer token authentication BEFORE reading request body.
    let provided_token = auth_header
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(
        provided_token.as_bytes(),
        expected_token.expose().as_bytes(),
    ) {
        write_http_error(&mut stream, 401, "unauthorized").await;
        return Ok(());
    }

    if content_length > MAX_TELEMETRY_HTTP_BODY_BYTES {
        write_http_error(&mut stream, 413, "payload_too_large").await;
        return Ok(());
    }

    while buf.len() < header_end + content_length {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            write_http_error(&mut stream, 400, "truncated_body").await;
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > header_end + MAX_TELEMETRY_HTTP_BODY_BYTES {
            write_http_error(&mut stream, 413, "payload_too_large").await;
            return Ok(());
        }
    }

    let body = &buf[header_end..header_end + content_length];
    match ingest((&method, &path), body, &store, max_age_days, max_rows) {
        Ok(result) => {
            write_http_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "accepted": result.accepted,
                    "deduplicated": result.deduplicated,
                    "pruned": result.pruned,
                }),
            )
            .await
        }
        Err((status, error)) => write_http_error(&mut stream, status, error).await,
    }
    Ok(())
}

// Decode before locking and release the store before writing any HTTP response.
fn ingest(
    route: (&str, &str),
    body: &[u8],
    store: &Mutex<TelemetryStore>,
    max_age_days: u64,
    max_rows: usize,
) -> Result<IngestResult, (u16, &'static str)> {
    let lock = || store.lock().map_err(|_| (500, "store_locked"));
    let (result, invalid) = match route {
        ("POST", "/v1/events") => {
            let batch: EventBatchRequest =
                serde_json::from_slice(body).map_err(|_| (400, "invalid_event_schema"))?;
            if batch.schema != TELEMETRY_SCHEMA_VERSION {
                return Err((400, "unsupported_schema"));
            }
            (
                lock()?.ingest_events(&batch.events, max_age_days, max_rows),
                "invalid_event_values",
            )
        }
        ("POST", "/v1/cloudflared") => {
            let sample: CloudflaredSample =
                serde_json::from_slice(body).map_err(|_| (400, "invalid_cloudflared_schema"))?;
            (
                lock()?.ingest_cloudflared(&sample, max_age_days, max_rows),
                "invalid_cloudflared_values",
            )
        }
        _ => return Err((404, "not_found")),
    };
    result.map_err(|err| match err {
        PolicyError::Storage(_) => (500, "storage_error"),
        _ => (400, invalid),
    })
}

async fn write_http_error(stream: &mut TcpStream, status: u16, error: &str) {
    write_http_json(stream, status, &json!({"ok": false, "error": error})).await;
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn write_http_json(stream: &mut TcpStream, status: u16, payload: &Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.flush().await;
}
