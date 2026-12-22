//! End-to-end CLI regression tests for `waa telemetry`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::thread;
use std::time::Duration;

use serde_json::Value;
use waa_policy::{
    DEFAULT_RETENTION_MAX_AGE_DAYS, DEFAULT_RETENTION_MAX_ROWS, TelemetryComponent, TelemetryEvent,
    TelemetryEventKind, TelemetryOutcome, TelemetryStore, generate_token_file,
};

fn spawn_one_shot_http(
    status: &'static str,
    content_type: &'static str,
    body: &'static str,
) -> (SocketAddr, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut headers = String::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
            headers.push_str(&line);
        }
        if content_length > 0 {
            let mut discard = vec![0u8; content_length];
            let _ = reader.read_exact(&mut discard);
        }

        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        headers
    });
    (addr, handle)
}

#[test]
fn summary_rejects_invalid_period_and_format_without_creating_database() {
    let dir = tempfile::tempdir().unwrap();

    for (flag, value, expected_err) in [
        ("--period", "yearly", "Invalid --period"),
        ("--format", "xml", "Invalid --format"),
    ] {
        let db = dir.path().join(format!("{value}.sqlite3"));
        let output = Command::new(env!("CARGO_BIN_EXE_waa"))
            .args(["telemetry", "summary", "--db"])
            .arg(&db)
            .args([flag, value])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected_err),
            "stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !db.exists(),
            "database file must not be created when {flag}={value} is rejected"
        );
    }
}

#[test]
fn summary_clamps_extreme_since_hours_without_overflow_or_future_cutoff() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("telemetry.sqlite3");

    let mut store = TelemetryStore::open(&db).unwrap();
    let ev = TelemetryEvent::new(
        TelemetryComponent::Mcp,
        TelemetryEventKind::DmSend,
        TelemetryOutcome::Ok,
    );
    store
        .ingest_events(
            &[ev],
            DEFAULT_RETENTION_MAX_AGE_DAYS,
            DEFAULT_RETENTION_MAX_ROWS,
        )
        .unwrap();
    drop(store);

    for hours in ["3000000000000000", "18446744073709551615"] {
        let output = Command::new(env!("CARGO_BIN_EXE_waa"))
            .args([
                "telemetry",
                "summary",
                "--db",
                db.to_str().unwrap(),
                "--since-hours",
                hours,
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "hours={hours} failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(parsed["period"], format!("{hours}h"));
        assert_eq!(parsed["since_epoch_secs"], 0);
        assert_eq!(parsed["endpoint_operations"]["total_events"], 1);
    }
}

#[test]
fn scrape_cloudflared_resolves_relative_token_and_spool_paths_from_cwd() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().canonicalize().unwrap();
    let token_path = cwd.join("private").join("telemetry.token");
    generate_token_file(&token_path).unwrap();
    let expected_token = fs::read_to_string(&token_path).unwrap().trim().to_string();

    let metrics_body = concat!(
        "cloudflared_tunnel_total_requests 42\n",
        "cloudflared_tunnel_request_errors 1\n",
        "cloudflared_tunnel_ha_connections 4\n",
        "cloudflared_tunnel_concurrent_requests_per_tunnel 2\n"
    );
    let (metrics_addr, metrics_handle) =
        spawn_one_shot_http("200 OK", "text/plain; version=0.0.4", metrics_body);
    let (collector_addr, collector_handle) =
        spawn_one_shot_http("200 OK", "application/json", "{\"ok\":true}");

    let output = Command::new(env!("CARGO_BIN_EXE_waa"))
        .current_dir(&cwd)
        .args([
            "telemetry",
            "scrape-cloudflared",
            "--metrics-url",
            &format!("http://{metrics_addr}/metrics"),
            "--collector-url",
            &format!("http://{collector_addr}"),
            "--token-file",
            "private/telemetry.token",
            "--spool",
            "var/spool.sqlite3",
            "--once",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "scrape-cloudflared failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["sent"], 1);
    assert_eq!(parsed["spooled_remaining"], 0);

    let _ = metrics_handle.join().unwrap();
    let collector_headers = collector_handle.join().unwrap();
    let expected_value = format!("Bearer {expected_token}");
    let auth_matched = collector_headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("authorization") && value.trim() == expected_value
        })
    });
    assert!(
        auth_matched,
        "collector request must authenticate with token read from cwd/private/telemetry.token"
    );

    assert!(cwd.join("var").join("spool.sqlite3").is_file());
    assert!(!cwd.join("private").join("var").exists());
}
