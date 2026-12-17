use std::fs;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use waa_policy::{
    CloudflaredSample, CollectorServerConfig, PolicyConfig, QuarantineReasonCode,
    ResolvedTelemetryClient, TELEMETRY_SCHEMA_VERSION, TelemetryComponent, TelemetryConfig,
    TelemetryDriver, TelemetryEvent, TelemetryEventKind, TelemetryLink, TelemetryOutcome,
    TelemetrySpool, TelemetryStore, default_policy_toml, format_summary_text, generate_token_file,
    load_token_file, parse_cloudflared_prometheus_metrics, run_collector_on_listener,
    scrape_loopback_cloudflared_metrics, validate_collector_bind_addr, validate_collector_url,
    validate_loopback_metrics_url,
};

#[test]
fn telemetry_is_disabled_by_default_and_enforces_bind_and_url_safety() {
    let temp = tempfile::Builder::new()
        .prefix("waa-tel-cfg-")
        .tempdir_in("/tmp")
        .unwrap();
    let policy_path = temp.path().join("policy.toml");
    fs::write(
        &policy_path,
        default_policy_toml(&["antigravity".to_string()], Some("TestBot")),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let policy = PolicyConfig::load(&policy_path).unwrap();
    assert!(!policy.telemetry.enabled);
    assert!(policy.telemetry_client().unwrap().is_none());

    // Bind address restrictions: refuse wildcard and public IPs; allow loopback & private VPN IPs.
    assert!(validate_collector_bind_addr("0.0.0.0:19420").is_err());
    assert!(validate_collector_bind_addr("[::]:19420").is_err());
    assert!(validate_collector_bind_addr("8.8.8.8:19420").is_err());
    assert!(validate_collector_bind_addr("127.0.0.1:19420").is_ok());
    assert!(validate_collector_bind_addr("[::1]:19420").is_ok());
    assert!(validate_collector_bind_addr("10.10.0.15:19420").is_ok());
    assert!(validate_collector_bind_addr("100.64.0.10:19420").is_ok());

    // Collector URL restrictions: refuse public plain HTTP and embedded credentials/query.
    assert!(validate_collector_url("http://example.com:19420").is_err());
    assert!(validate_collector_url("http://user:pass@127.0.0.1:19420").is_err());
    assert!(validate_collector_url("http://127.0.0.1:19420?x=1").is_err());
    assert!(validate_collector_url("http://127.0.0.1:19420").is_ok());
    assert!(validate_collector_url("http://10.10.0.15:19420").is_ok());
    assert!(validate_collector_url("https://collector.example.invalid").is_ok());

    // Cloudflared metrics URL restrictions: strictly loopback HTTP only.
    assert!(validate_loopback_metrics_url("http://10.10.0.15:20241/metrics").is_err());
    assert!(validate_loopback_metrics_url("https://127.0.0.1:20241/metrics").is_err());
    assert!(validate_loopback_metrics_url("http://example.com/metrics").is_err());
    assert!(validate_loopback_metrics_url("http://127.0.0.1:20241/metrics").is_ok());
    assert!(validate_loopback_metrics_url("http://[::1]:20241/metrics").is_ok());
}

#[test]
fn collector_auth_strict_schema_dedup_nonblocking_spool_and_retention_pruning() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let temp = tempfile::Builder::new()
        .prefix("waa-tel-e2e-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    let token_path = root.join("telemetry-token");
    generate_token_file(&token_path).unwrap();
    // Refuses to overwrite existing token file.
    assert!(generate_token_file(&token_path).is_err());
    let token = load_token_file(&token_path).unwrap();
    let db_path = root.join("collector.sqlite3");

    // 1. Offline non-blocking spool before collector starts: queues without failing.
    let dead_port_client = ResolvedTelemetryClient::from_config(
        &root,
        &root,
        &TelemetryConfig {
            enabled: true,
            collector_url: Some("http://127.0.0.1:1".to_string()),
            token_file: Some("telemetry-token".to_string()),
            spool_file: Some("spool.sqlite3".to_string()),
            timeout_secs: 1,
            max_spool_events: 100,
        },
    )
    .unwrap()
    .unwrap();

    let mut ev1 = TelemetryEvent::new(
        TelemetryComponent::OrcaDaemon,
        TelemetryEventKind::GroupReceive,
        TelemetryOutcome::Ok,
    );
    ev1.transport_link = TelemetryLink::Direct;
    ev1.duration_ms = 85;

    let mut ev2 = TelemetryEvent::new(
        TelemetryComponent::Projection,
        TelemetryEventKind::JudgeEval,
        TelemetryOutcome::Blocked,
    );
    ev2.driver = TelemetryDriver::Antigravity;
    ev2.fallback_count = 1;
    ev2.duration_ms = 420;

    dead_port_client.record_event_nonblocking(ev1.clone());
    dead_port_client.record_event_nonblocking(ev2.clone());
    let (sent_dead, rem_dead) = rt.block_on(dead_port_client.flush_events_best_effort());
    assert_eq!(sent_dead, 0);
    assert_eq!(
        rem_dead, 2,
        "Events must remain spooled when collector is unreachable"
    );

    // 2. Start collector on ephemeral loopback port.
    let (tx, mut rx) = watch::channel(false);
    let (addr, server_handle) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let db_clone = db_path.clone();
        let tok_clone = load_token_file(&token_path).unwrap();
        let handle = tokio::spawn(async move {
            let _ = run_collector_on_listener(
                listener,
                CollectorServerConfig {
                    bind_addr: addr,
                    db_path: db_clone,
                    token: tok_clone,
                    max_age_days: 90,
                    max_rows: 10_000,
                },
                &mut rx,
            )
            .await;
        });
        (addr, handle)
    });

    let collector_url = format!("http://{addr}");
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();

    // 3. Healthz works; unauthenticated ingest returns 401; unknown/leaky field returns 400.
    rt.block_on(async {
        let hz = http
            .get(format!("{collector_url}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(hz.status(), 200);

        let unauth = http
            .post(format!("{collector_url}/v1/events"))
            .json(&json!({ "schema": 1, "events": [ev1] }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        let bad_auth = http
            .post(format!("{collector_url}/v1/events"))
            .header("Authorization", "Bearer wrong-token-000000000000000000")
            .json(&json!({ "schema": 1, "events": [ev1] }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_auth.status(), 401);

        // Injecting an arbitrary unknown field (e.g. `body` / `raw_log` / `error_message`) MUST fail 400!
        let mut leaky = serde_json::to_value(&ev1).unwrap();
        leaky["body"] = Value::String("secret message text".to_string());
        let rejected = http
            .post(format!("{collector_url}/v1/events"))
            .header("Authorization", format!("Bearer {}", token.expose()))
            .json(&json!({ "schema": 1, "events": [leaky] }))
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), 400);
    });

    // 4. Flush previously spooled events to live collector & test idempotent retry deduplication!
    let live_client = ResolvedTelemetryClient::from_config(
        &root,
        &root,
        &TelemetryConfig {
            enabled: true,
            collector_url: Some(collector_url.clone()),
            token_file: Some("telemetry-token".to_string()),
            spool_file: Some("spool.sqlite3".to_string()),
            timeout_secs: 3,
            max_spool_events: 100,
        },
    )
    .unwrap()
    .unwrap();
    let (sent, rem) = rt.block_on(live_client.flush_events_best_effort());
    assert_eq!(sent, 2);
    assert_eq!(rem, 0);

    // Re-send exact same `ev1` directly (simulating network retry after timeout) -> deduplicated!
    let dup_resp: Value = rt.block_on(async {
        http.post(format!("{collector_url}/v1/events"))
            .header("Authorization", format!("Bearer {}", token.expose()))
            .json(&json!({ "schema": TELEMETRY_SCHEMA_VERSION, "events": [ev1] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    });
    assert_eq!(dup_resp["accepted"], 0);
    assert_eq!(dup_resp["deduplicated"], 1);

    // 5. Verify summary and quarantine counts + retention pruning.
    let mut store = TelemetryStore::open(&db_path).unwrap();
    let mut old_ev = TelemetryEvent::new(
        TelemetryComponent::OrcaDaemon,
        TelemetryEventKind::Quarantine,
        TelemetryOutcome::Blocked,
    );
    old_ev.quarantine_reason = QuarantineReasonCode::ManifestEpochRollback;
    old_ev.ts_epoch_secs -= 200 * 86_400; // 200 days old
    // Insert via ingest with 365-day window first, then prune with legacy settings.
    let ins = store.ingest_events(&[old_ev], 365, 10_000).unwrap();
    assert_eq!(ins.accepted, 1);

    let pruned = store.prune(90, 10_000).unwrap();
    assert_eq!(pruned.events_deleted, 1);

    let summary = store.summarize("week", None).unwrap();
    assert_eq!(summary["endpoint_operations"]["total_events"], 2);
    assert_eq!(
        summary["endpoint_operations"]["by_transport_link"]["direct"],
        1
    );
    assert_eq!(
        summary["endpoint_operations"]["by_driver"]["antigravity"],
        1
    );
    assert_eq!(summary["endpoint_operations"]["total_fallbacks"], 1);
    let text = format_summary_text(&summary);
    assert!(text.contains("Endpoint Events: 2"));
    assert!(text.contains("Cloudflared Tunnel Counters"));

    // Reject the second sample. Only the successful prefix may leave the spool.
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_sample BEFORE INSERT ON cloudflared_samples
        WHEN NEW.total_requests = 2 BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;",
    )
    .unwrap();
    let sample_time = waa_policy::telemetry::now_epoch_secs();
    let mut queue = TelemetrySpool::open(live_client.spool_path(), 100).unwrap();
    for n in [3, 1, 2] {
        queue
            .enqueue_cloudflared(&CloudflaredSample {
                schema: 1,
                sample_id: uuid::Uuid::new_v4().to_string(),
                ts_epoch_secs: sample_time + n,
                total_requests: n as u64,
                request_errors: 0,
                ha_connections: 1,
                concurrent_requests: 0,
            })
            .unwrap();
    }
    let flush = || {
        rt.block_on(live_client.flush_cloudflared_best_effort())
            .unwrap()
    };
    assert_eq!(flush(), (1, 2));
    assert_eq!(queue.peek_cloudflared(1).unwrap()[0].total_requests, 2);
    db.execute_batch("DROP TRIGGER fail_sample").unwrap();
    assert_eq!(flush(), (2, 0));
    let summary = store.summarize("retry", Some(sample_time + 2)).unwrap();
    let tunnel = &summary["cloudflared_tunnel"];
    assert_eq!(tunnel["sample_count"], 2);
    assert_eq!(tunnel["period_delta_total_requests"], 2);

    // Legacy caps must never drop pending rows.
    let mut capped_spool = TelemetrySpool::open(&root.join("cap-spool.sqlite3"), 10).unwrap();
    for i in 0..15 {
        let mut e = TelemetryEvent::new(
            TelemetryComponent::GroupCli,
            TelemetryEventKind::GroupPost,
            TelemetryOutcome::Ok,
        );
        e.ts_epoch_secs += i;
        capped_spool.enqueue_event(&e).unwrap();
    }
    assert_eq!(capped_spool.event_count().unwrap(), 15);

    let _ = tx.send(true);
    let _ = rt.block_on(server_handle);
}

#[test]
fn cloudflared_loopback_scraper_allowlist_no_redirect_and_restart_delta_summary() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let temp = tempfile::Builder::new()
        .prefix("waa-tel-cf-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();

    // 1. Parse Prometheus output containing allowlisted + non-allowlisted + labeled metrics.
    let prom_body = "\
# HELP cloudflared_tunnel_total_requests Total requests proxied\n\
# TYPE cloudflared_tunnel_total_requests counter\n\
cloudflared_tunnel_total_requests{tunnel=\"sensitive-name\"} 120\n\
cloudflared_tunnel_request_errors{tunnel=\"sensitive-name\"} 3\n\
cloudflared_tunnel_ha_connections 4\n\
cloudflared_tunnel_concurrent_requests_per_tunnel{tunnel=\"sensitive-name\"} 2\n\
process_open_fds 999\n\
go_goroutines 42\n\
";
    let parsed = parse_cloudflared_prometheus_metrics(prom_body).unwrap();
    assert_eq!(parsed.total_requests, 120);
    assert_eq!(parsed.request_errors, 3);
    assert_eq!(parsed.ha_connections, 4);
    assert_eq!(parsed.concurrent_requests, 2);
    // Serialized JSON must contain ZERO label strings or unallowed metric names!
    let json_str = serde_json::to_string(&parsed).unwrap();
    assert!(!json_str.contains("sensitive-name"));
    assert!(!json_str.contains("process_open_fds"));

    // 2. Live loopback HTTP scrape + redirect refusal.
    let (metrics_addr, redirect_addr) = rt.block_on(async {
        let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let m_addr = m_listener.local_addr().unwrap();
        let body_bytes = prom_body.as_bytes().to_vec();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = m_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(&body_bytes).await;
            }
        });

        let r_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r_addr = r_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = r_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{m_addr}/metrics\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        (m_addr, r_addr)
    });

    let scraped = rt
        .block_on(scrape_loopback_cloudflared_metrics(
            &format!("http://{metrics_addr}/metrics"),
            Duration::from_secs(3),
        ))
        .unwrap();
    assert_eq!(scraped.total_requests, 120);
    assert_eq!(scraped.request_errors, 3);
    assert_eq!(scraped.ha_connections, 4);
    assert_eq!(scraped.concurrent_requests, 2);

    // Redirect MUST be rejected (redirect::Policy::none())!
    assert!(
        rt.block_on(scrape_loopback_cloudflared_metrics(
            &format!("http://{redirect_addr}/metrics"),
            Duration::from_secs(3),
        ))
        .is_err()
    );

    // 3. Summary distinguishes cumulative vs period delta vs counter reset (restart)
    //    AND separates cloudflared counters from endpoint post counts!
    let mut store = TelemetryStore::open(&root.join("cf-summary.sqlite3")).unwrap();
    let base_ts = waa_policy::telemetry::now_epoch_secs() - 300;
    let s1 = CloudflaredSample {
        schema: 1,
        sample_id: uuid::Uuid::new_v4().to_string(),
        ts_epoch_secs: base_ts,
        total_requests: 100,
        request_errors: 2,
        ha_connections: 4,
        concurrent_requests: 1,
    };
    let s2 = CloudflaredSample {
        schema: 1,
        sample_id: uuid::Uuid::new_v4().to_string(),
        ts_epoch_secs: base_ts + 60,
        total_requests: 150, // +50 requests
        request_errors: 3,   // +1 error
        ha_connections: 4,
        concurrent_requests: 5,
    };
    // Simulate cloudflared restart (counter resets to 0, then climbs to 20 requests / 0 errors)
    let s3 = CloudflaredSample {
        schema: 1,
        sample_id: uuid::Uuid::new_v4().to_string(),
        ts_epoch_secs: base_ts + 120,
        total_requests: 20, // reset! +20 since restart
        request_errors: 0,  // reset! +0 since restart
        ha_connections: 2,
        concurrent_requests: 2,
    };
    store.ingest_cloudflared(&s1, 90, 10_000).unwrap();
    store.ingest_cloudflared(&s2, 90, 10_000).unwrap();
    store.ingest_cloudflared(&s3, 90, 10_000).unwrap();

    let summary = store.summarize("day", Some(base_ts - 60)).unwrap();
    assert_eq!(summary["endpoint_operations"]["total_events"], 0);
    let cf = &summary["cloudflared_tunnel"];
    assert_eq!(cf["sample_count"], 3);
    assert_eq!(cf["latest_cumulative_total_requests"], 20);
    assert_eq!(cf["latest_cumulative_request_errors"], 0);
    assert_eq!(cf["period_delta_total_requests"], 70); // (150 - 100) + 20
    assert_eq!(cf["period_delta_request_errors"], 1); // (3 - 2) + 0
    assert_eq!(cf["counter_resets_detected"], 1);
    assert_eq!(cf["latest_ha_connections"], 2);
    assert_eq!(cf["min_ha_connections"], 2);
    assert_eq!(cf["max_concurrent_requests"], 5);
}

#[test]
fn legacy_collector_limits_keep_six_months_even_at_high_volume() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("collector");
    let mut store = TelemetryStore::open(&path).unwrap();
    for _ in 0..2 {
        let batch: Vec<_> = (0..80)
            .map(|_| {
                let mut event = TelemetryEvent::new(
                    TelemetryComponent::GroupCli,
                    TelemetryEventKind::GroupPost,
                    TelemetryOutcome::Ok,
                );
                event.ts_epoch_secs -= 179 * 86_400;
                event
            })
            .collect();
        assert_eq!(store.ingest_events(&batch, 90, 100).unwrap().accepted, 80);
    }
    drop(store);
    let mut store = TelemetryStore::open(&path).unwrap();
    store.prune(u64::MAX, 1).unwrap();
    assert_eq!(
        store.summarize("all", None).unwrap()["endpoint_operations"]["total_events"],
        160
    );
}

#[test]
fn v1_spool_round_trips_legacy_payloads_and_orders_equal_timestamps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spool");
    let legacy = json!({
        "schema": 1, "event_id": "00000000-0000-4000-8000-000000000002",
        "ts_epoch_secs": 1750000000, "waa_version": "0.4.0", "os_arch": "other",
        "component": "group_cli", "event_kind": "group_post", "outcome": "ok",
        "transport_link": "unknown", "duration_ms": 8, "driver": "none",
        "fallback_count": 0, "retry_count": 1, "quarantine_reason": "none"
    });
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE spool_events (event_id TEXT PRIMARY KEY,
        ts_epoch_secs INTEGER NOT NULL, payload_json TEXT NOT NULL);",
    )
    .unwrap();
    db.execute(
        "INSERT INTO spool_events VALUES (?1, ?2, ?3)",
        rusqlite::params![
            legacy["event_id"].as_str(),
            legacy["ts_epoch_secs"].as_i64(),
            legacy.to_string()
        ],
    )
    .unwrap();
    let mut spool = TelemetrySpool::open(&path, 1).unwrap();
    let mut first = spool.peek_events(1).unwrap().pop().unwrap();
    assert_eq!(serde_json::to_value(&first).unwrap(), legacy);
    first.event_id = "00000000-0000-4000-8000-000000000001".into();
    spool.enqueue_event(&first).unwrap();
    first.duration_ms = 99;
    spool.enqueue_event(&first).unwrap();
    drop(spool);

    let raw: String = db
        .query_row(
            "SELECT payload_json FROM spool_events WHERE event_id = ?1",
            [&first.event_id],
            |r| r.get(0),
        )
        .unwrap();
    let mut expected = legacy;
    expected["event_id"] = json!(first.event_id);
    assert_eq!(serde_json::from_str::<Value>(&raw).unwrap(), expected);
    let reopened = TelemetrySpool::open(&path, 1).unwrap();
    assert_eq!(reopened.event_count().unwrap(), 2);
    assert_eq!(reopened.peek_events(1).unwrap()[0].event_id, first.event_id);
}

#[test]
fn failed_batch_rolls_back_and_retry_preserves_both_retention_windows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("collector");
    let mut store = TelemetryStore::open(&path).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_second BEFORE INSERT ON telemetry_events
        WHEN NEW.duration_ms = 2 BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;",
    )
    .unwrap();
    let now = waa_policy::telemetry::now_epoch_secs();
    let mut events = Vec::new();
    for (index, days) in [179, 181].into_iter().enumerate() {
        let mut event = TelemetryEvent::new(
            TelemetryComponent::GroupCli,
            TelemetryEventKind::GroupPost,
            TelemetryOutcome::Ok,
        );
        event.ts_epoch_secs = now - days * 86_400;
        event.duration_ms = index as u64 + 1;
        events.push(event);
    }
    assert!(store.ingest_events(&events, 365, 1).is_err());
    assert_eq!(
        store.summarize("all", None).unwrap()["endpoint_operations"]["total_events"],
        0
    );
    db.execute_batch("DROP TRIGGER fail_second").unwrap();
    assert_eq!(store.ingest_events(&events, 365, 1).unwrap().accepted, 2);
    assert_eq!(
        store.ingest_events(&events, 365, 1).unwrap().deduplicated,
        2
    );
    for event in &events {
        let sample = CloudflaredSample {
            schema: 1,
            sample_id: event.event_id.clone(),
            ts_epoch_secs: event.ts_epoch_secs,
            total_requests: event.duration_ms,
            request_errors: 0,
            ha_connections: 1,
            concurrent_requests: 0,
        };
        assert_eq!(
            store.ingest_cloudflared(&sample, 365, 1).unwrap().accepted,
            1
        );
        assert_eq!(
            store
                .ingest_cloudflared(&sample, 365, 1)
                .unwrap()
                .deduplicated,
            1
        );
    }
    drop(store);
    let mut reopened = TelemetryStore::open(&path).unwrap();
    let pruned = reopened.prune(179, 1).unwrap();
    assert_eq!((pruned.events_deleted, pruned.cloudflared_deleted), (1, 1));
    let summary = reopened.summarize("all", None).unwrap();
    assert_eq!(
        summary["endpoint_operations"]["by_event_kind"]["group_post"]["latency_ms"]["max"],
        1
    );
    assert_eq!(
        summary["cloudflared_tunnel"]["latest_cumulative_total_requests"],
        1
    );
}

#[test]
fn flush_counts_unreadable_prefix_without_sending_past_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    generate_token_file(&root.join("token")).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = ResolvedTelemetryClient::from_config(
        &root,
        &root,
        &TelemetryConfig {
            enabled: true,
            collector_url: Some(format!("http://{}", listener.local_addr().unwrap())),
            token_file: Some("token".into()),
            timeout_secs: 1,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let flush = || {
        rt.block_on(async {
            (
                client.flush_events_best_effort().await,
                client.flush_cloudflared_best_effort().await.unwrap(),
            )
        })
    };
    assert_eq!(flush(), ((0, 0), (0, 0)));
    let mut spool = TelemetrySpool::open(client.spool_path(), 100).unwrap();
    let db = rusqlite::Connection::open(client.spool_path()).unwrap();
    for i in 0..50 {
        db.execute("INSERT INTO spool_events VALUES (?1, 1, '{')", [i])
            .unwrap();
        if i < 20 {
            db.execute("INSERT INTO spool_cloudflared VALUES (?1, 1, x'FF')", [i])
                .unwrap();
        }
    }
    let at_limit = flush();
    let event = TelemetryEvent::new(
        TelemetryComponent::GroupCli,
        TelemetryEventKind::GroupPost,
        TelemetryOutcome::Ok,
    );
    spool.enqueue_event(&event).unwrap();
    spool
        .enqueue_cloudflared(&CloudflaredSample {
            schema: 1,
            sample_id: uuid::Uuid::new_v4().to_string(),
            ts_epoch_secs: event.ts_epoch_secs,
            total_requests: 1,
            request_errors: 0,
            ha_connections: 1,
            concurrent_requests: 0,
        })
        .unwrap();
    for _ in 0..2 {
        let result = flush();
        let (sent, remaining) = rt.block_on(client.flush_events_with_count());
        assert_eq!((sent, remaining.unwrap()), (0, 51));
        assert_eq!(spool.event_count().unwrap(), 51);
        assert_eq!(spool.cloudflared_count().unwrap(), 21);
        assert_eq!(spool.peek_events(51).unwrap().len(), 1);
        assert_eq!(spool.peek_cloudflared(21).unwrap().len(), 1);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        assert_eq!(result, ((0, 51), (0, 21)));
    }
    assert_eq!(at_limit, ((0, 50), (0, 20)));

    drop(db);
    drop(spool);
    fs::write(client.spool_path(), b"invalid sqlite").unwrap();
    assert_eq!(rt.block_on(client.flush_events_best_effort()), (0, 0));
    let (sent, remaining) = rt.block_on(client.flush_events_with_count());
    assert_eq!(sent, 0);
    assert!(remaining.is_err());
    assert!(rt.block_on(client.flush_cloudflared_best_effort()).is_err());
}
