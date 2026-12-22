use super::print_json;
use clap::Subcommand;
use std::path::{Path, PathBuf};
use std::time::Duration;
use waa_policy::{
    CollectorServerConfig, DEFAULT_CLIENT_TIMEOUT_SECS, DEFAULT_RETENTION_MAX_AGE_DAYS,
    DEFAULT_RETENTION_MAX_ROWS, DEFAULT_SPOOL_MAX_EVENTS, PolicyConfig, ResolvedTelemetryClient,
    TelemetryConfig, TelemetryStore, format_summary_text, generate_token_file, load_token_file,
    run_collector_server, scrape_loopback_cloudflared_metrics, validate_collector_bind_addr,
    validate_collector_url, validate_loopback_metrics_url,
};

#[derive(Debug, Subcommand)]
pub(super) enum TelemetryCommands {
    /// Generate a 256-bit Bearer token file with mode 0600 (refuses to overwrite existing file)
    InitToken {
        #[arg(long)]
        output: PathBuf,
    },

    /// Run the private-only central telemetry collector (loopback or private VPN IP only, Bearer auth required)
    Serve {
        /// Explicit loopback or private VPN bind address (e.g. 127.0.0.1:19420 or <vpn-ip>:19420; refuses 0.0.0.0)
        #[arg(long)]
        bind: String,

        /// SQLite collector database path (created with mode 0600)
        #[arg(long)]
        db: PathBuf,

        /// Owner-only (0600/0400) Bearer token file
        #[arg(long)]
        token_file: PathBuf,

        /// Age in days before automatic pruning (minimum 180)
        #[arg(long, default_value_t = DEFAULT_RETENTION_MAX_AGE_DAYS)]
        max_age_days: u64,

        /// Legacy option, ignored to preserve the full retention window
        #[arg(long, hide = true, default_value_t = DEFAULT_RETENTION_MAX_ROWS)]
        max_rows: usize,
    },

    /// Display period-based operational telemetry summary (endpoint operations separate from cloudflared tunnel counters)
    Summary {
        /// Path to the central collector SQLite database
        #[arg(long)]
        db: PathBuf,

        /// Summary period: day, week, month, or all (overridden if --since-hours is set)
        #[arg(long, default_value = "week")]
        period: String,

        /// Custom lookback window in hours (overrides --period)
        #[arg(long)]
        since_hours: Option<u64>,

        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Manually prune collector database rows older than the retention window (minimum 180 days)
    Prune {
        #[arg(long)]
        db: PathBuf,

        #[arg(long, default_value_t = DEFAULT_RETENTION_MAX_AGE_DAYS)]
        max_age_days: u64,

        #[arg(long, hide = true, default_value_t = DEFAULT_RETENTION_MAX_ROWS)]
        max_rows: usize,
    },

    /// Scrape strictly 4 allowlisted local loopback cloudflared tunnel metrics and forward to central collector
    ScrapeCloudflared {
        /// Fixed local loopback Prometheus metrics URL (e.g. http://127.0.0.1:20241/metrics)
        #[arg(long)]
        metrics_url: String,

        /// Central collector URL (HTTPS, or HTTP on loopback / private VPN IP only)
        #[arg(long)]
        collector_url: String,

        /// Owner-only (0600/0400) Bearer token file
        #[arg(long)]
        token_file: PathBuf,

        /// Local spool SQLite file for non-blocking retry on collector outage
        #[arg(long)]
        spool: PathBuf,

        /// Scrape interval in seconds when running continuously
        #[arg(long, default_value_t = 60)]
        interval_secs: u64,

        /// Perform a single scrape+flush cycle and exit
        #[arg(long)]
        once: bool,
    },

    /// Flush locally spooled telemetry events using a policy.toml or standalone telemetry-client.toml
    Flush {
        /// Path to policy.toml or standalone telemetry-client.toml
        #[arg(long)]
        config: PathBuf,
    },
}

pub(super) fn run(command: TelemetryCommands) -> Result<i32, String> {
    match command {
        TelemetryCommands::InitToken { output } => {
            let path = generate_token_file(&output).map_err(|e| e.to_string())?;
            print_json(&serde_json::json!({
                "ok": true,
                "token_file": path.to_string_lossy(),
                "mode": "0600",
            }))
        }
        TelemetryCommands::Serve {
            bind,
            db,
            token_file,
            max_age_days,
            max_rows,
        } => {
            let bind_addr = validate_collector_bind_addr(&bind).map_err(|e| e.to_string())?;
            let token = load_token_file(&token_file).map_err(|e| e.to_string())?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("Failed initializing async runtime: {e}"))?;
            rt.block_on(async move {
                let (tx, rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    let _ = tx.send(true);
                });
                eprintln!("waa telemetry collector listening on {bind_addr}");
                run_collector_server(
                    CollectorServerConfig {
                        bind_addr,
                        db_path: db,
                        token,
                        max_age_days,
                        max_rows,
                    },
                    rx,
                )
                .await
                .map_err(|e| e.to_string())
            })?;
            Ok(0)
        }
        TelemetryCommands::Summary {
            db,
            period,
            since_hours,
            format,
        } => {
            let now = waa_policy::telemetry::now_epoch_secs();
            let (label, since) = resolve_summary_window(&period, since_hours, now)?;
            let output_format = SummaryFormat::parse(&format)?;
            let store = TelemetryStore::open(&db).map_err(|e| e.to_string())?;
            let summary = store.summarize(&label, since).map_err(|e| e.to_string())?;
            match output_format {
                SummaryFormat::Json => {
                    return print_json(&summary);
                }
                SummaryFormat::Text => {
                    println!("{}", format_summary_text(&summary));
                }
            }
            Ok(0)
        }
        TelemetryCommands::Prune {
            db,
            max_age_days,
            max_rows,
        } => {
            let mut store = TelemetryStore::open(&db).map_err(|e| e.to_string())?;
            let res = store
                .prune(max_age_days, max_rows)
                .map_err(|e| e.to_string())?;
            print_json(&res)
        }
        TelemetryCommands::ScrapeCloudflared {
            metrics_url,
            collector_url,
            token_file,
            spool,
            interval_secs,
            once,
        } => {
            let valid_metrics =
                validate_loopback_metrics_url(&metrics_url).map_err(|e| e.to_string())?;
            let valid_collector =
                validate_collector_url(&collector_url).map_err(|e| e.to_string())?;
            let client = build_scrape_client(valid_collector, &token_file, &spool, Path::new("."))?;

            let rt = client_runtime()?;
            rt.block_on(scrape(client, valid_metrics, interval_secs, once))?;
            Ok(0)
        }
        TelemetryCommands::Flush { config } => {
            let client_opt = if let Ok(policy) = PolicyConfig::load(&config) {
                policy.telemetry_client().map_err(|e| e.to_string())?
            } else {
                ResolvedTelemetryClient::from_standalone_file(&config).map_err(|e| e.to_string())?
            };
            let Some(client) = client_opt else {
                return print_json(&serde_json::json!({
                    "ok": true,
                    "enabled": false,
                    "events_sent": 0,
                    "events_remaining": 0,
                }));
            };
            let rt = client_runtime()?;
            let ((ev_sent, ev_rem), cloudflared) = rt.block_on(async move {
                let events = client.flush_events_with_count().await;
                (events, client.flush_cloudflared_best_effort().await)
            });
            let (cf_sent, cf_rem) = cloudflared.map_err(|_| "Cannot read cloudflared spool")?;
            let ev_rem = ev_rem.map_err(|_| "Cannot count spool events")?;
            print_json(&serde_json::json!({
                "ok": true,
                "enabled": true,
                "events_sent": ev_sent,
                "events_remaining": ev_rem,
                "cloudflared_sent": cf_sent,
                "cloudflared_remaining": cf_rem,
            }))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SummaryFormat {
    Text,
    Json,
}

impl SummaryFormat {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err("Invalid --format; expected text or json".to_string()),
        }
    }
}

fn resolve_summary_window(
    period: &str,
    since_hours: Option<u64>,
    now_epoch_secs: i64,
) -> Result<(String, Option<i64>), String> {
    if let Some(hours) = since_hours {
        let delta_secs = i64::try_from(hours.saturating_mul(3600)).unwrap_or(i64::MAX);
        let since = now_epoch_secs.saturating_sub(delta_secs).max(0);
        return Ok((format!("{hours}h"), Some(since)));
    }
    let (label, delta_secs) = match period {
        "day" | "24h" => ("day", Some(86_400i64)),
        "week" | "7d" => ("week", Some(7 * 86_400i64)),
        "month" | "30d" => ("month", Some(30 * 86_400i64)),
        "all" => ("all", None),
        _ => {
            return Err("Invalid --period; expected day, week, month, or all".to_string());
        }
    };
    Ok((
        label.to_string(),
        delta_secs.map(|d| now_epoch_secs.saturating_sub(d).max(0)),
    ))
}

fn build_scrape_client(
    valid_collector: String,
    token_file: &Path,
    spool: &Path,
    cwd: &Path,
) -> Result<ResolvedTelemetryClient, String> {
    let token_str = token_file
        .to_str()
        .ok_or_else(|| "Invalid --token-file path".to_string())?;
    let spool_str = spool
        .to_str()
        .ok_or_else(|| "Invalid --spool path".to_string())?;
    ResolvedTelemetryClient::from_config(
        cwd,
        cwd,
        &TelemetryConfig {
            enabled: true,
            collector_url: Some(valid_collector),
            token_file: Some(token_str.to_string()),
            spool_file: Some(spool_str.to_string()),
            timeout_secs: DEFAULT_CLIENT_TIMEOUT_SECS,
            max_spool_events: DEFAULT_SPOOL_MAX_EVENTS,
        },
    )
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "Telemetry client disabled".to_string())
}

fn client_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Failed initializing async runtime: {e}"))
}

async fn scrape(
    client: ResolvedTelemetryClient,
    valid_metrics: String,
    interval_secs: u64,
    once: bool,
) -> Result<(), String> {
    let sleep_secs = interval_secs.max(5);
    loop {
        match scrape_loopback_cloudflared_metrics(
            &valid_metrics,
            Duration::from_secs(DEFAULT_CLIENT_TIMEOUT_SECS),
        )
        .await
        {
            Ok(sample) => match client.record_and_flush_cloudflared(&sample).await {
                Ok((sent, remaining)) => {
                    if once {
                        let out = serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "sent": sent,
                            "spooled_remaining": remaining,
                            "sample": sample,
                        }))
                        .map_err(|e| e.to_string())?;
                        println!("{out}");
                        return Ok(());
                    }
                }
                Err(err) => {
                    if once {
                        return Err(err.to_string());
                    }
                    eprintln!("waa telemetry scrape-cloudflared flush deferred");
                }
            },
            Err(err) => {
                // Still try flushing any previously spooled samples even if local scrape errored.
                let _ = client.flush_cloudflared_best_effort().await;
                if once {
                    return Err(err.to_string());
                }
                eprintln!("waa telemetry scrape-cloudflared: {err}");
            }
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = tokio::time::sleep(Duration::from_secs(sleep_secs)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_window_validates_period_and_clamps_large_since_hours() {
        let now = 1_797_900_000i64;
        assert_eq!(
            resolve_summary_window("day", None, now).unwrap(),
            ("day".to_string(), Some(now - 86_400))
        );
        assert_eq!(
            resolve_summary_window("24h", None, now).unwrap(),
            ("day".to_string(), Some(now - 86_400))
        );
        assert_eq!(
            resolve_summary_window("week", None, now).unwrap(),
            ("week".to_string(), Some(now - 7 * 86_400))
        );
        assert_eq!(
            resolve_summary_window("7d", None, now).unwrap(),
            ("week".to_string(), Some(now - 7 * 86_400))
        );
        assert_eq!(
            resolve_summary_window("month", None, now).unwrap(),
            ("month".to_string(), Some(now - 30 * 86_400))
        );
        assert_eq!(
            resolve_summary_window("30d", None, now).unwrap(),
            ("month".to_string(), Some(now - 30 * 86_400))
        );
        assert_eq!(
            resolve_summary_window("all", None, now).unwrap(),
            ("all".to_string(), None)
        );
        assert_eq!(
            resolve_summary_window("yearly", None, now).unwrap_err(),
            "Invalid --period; expected day, week, month, or all"
        );

        assert_eq!(
            resolve_summary_window("week", Some(0), now).unwrap(),
            ("0h".to_string(), Some(now))
        );
        assert_eq!(
            resolve_summary_window("week", Some(6), now).unwrap(),
            ("6h".to_string(), Some(now - 6 * 3600))
        );
        // --since-hours overrides --period, including extreme values that previously
        // panicked on multiplication overflow or wrapped to negative i64 deltas.
        for huge in [
            1_000_000u64,
            (i64::MAX as u64) / 3600 + 1,
            3_000_000_000_000_000,
            u64::MAX / 3600 + 1,
            u64::MAX,
        ] {
            let (label, since) = resolve_summary_window("invalid", Some(huge), now).unwrap();
            assert_eq!(label, format!("{huge}h"));
            assert_eq!(since, Some(0), "hours={huge} must clamp cleanly to epoch 0");
        }

        assert_eq!(SummaryFormat::parse("text").unwrap(), SummaryFormat::Text);
        assert_eq!(SummaryFormat::parse("json").unwrap(), SummaryFormat::Json);
        assert_eq!(
            SummaryFormat::parse("xml").unwrap_err(),
            "Invalid --format; expected text or json"
        );
    }

    #[test]
    fn summary_validates_flags_before_creating_database() {
        let dir = tempfile::tempdir().unwrap();

        let bad_period_db = dir.path().join("bad-period.sqlite3");
        let err = run(TelemetryCommands::Summary {
            db: bad_period_db.clone(),
            period: "yearly".to_string(),
            since_hours: None,
            format: "text".to_string(),
        })
        .unwrap_err();
        assert!(err.contains("Invalid --period"));
        assert!(!bad_period_db.exists());

        let bad_format_db = dir.path().join("bad-format.sqlite3");
        let err = run(TelemetryCommands::Summary {
            db: bad_format_db.clone(),
            period: "week".to_string(),
            since_hours: None,
            format: "xml".to_string(),
        })
        .unwrap_err();
        assert!(err.contains("Invalid --format"));
        assert!(!bad_format_db.exists());

        let both_bad_db = dir.path().join("both-bad.sqlite3");
        let err = run(TelemetryCommands::Summary {
            db: both_bad_db.clone(),
            period: "yearly".to_string(),
            since_hours: None,
            format: "xml".to_string(),
        })
        .unwrap_err();
        assert!(err.contains("Invalid --period"));
        assert!(!both_bad_db.exists());
    }

    #[test]
    fn scrape_cloudflared_resolves_relative_paths_against_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().canonicalize().unwrap();
        let rel_token = cwd.join("private").join("telemetry.token");
        generate_token_file(&rel_token).unwrap();

        // Relative --token-file and --spool inside subdirectories must resolve once from cwd.
        let client = build_scrape_client(
            "http://127.0.0.1:19420".to_string(),
            Path::new("private/telemetry.token"),
            Path::new("var/spool.sqlite3"),
            &cwd,
        )
        .unwrap();
        assert_eq!(client.spool_path(), cwd.join("var").join("spool.sqlite3"));

        // Absolute --token-file with relative --spool must still resolve --spool from cwd,
        // not inside the token file's parent directory.
        let other_dir = tempfile::tempdir().unwrap();
        let abs_token = other_dir.path().canonicalize().unwrap().join("auth.token");
        generate_token_file(&abs_token).unwrap();
        let mixed = build_scrape_client(
            "http://127.0.0.1:19420".to_string(),
            &abs_token,
            Path::new("local/spool.sqlite3"),
            &cwd,
        )
        .unwrap();
        assert_eq!(mixed.spool_path(), cwd.join("local").join("spool.sqlite3"));
    }
}
