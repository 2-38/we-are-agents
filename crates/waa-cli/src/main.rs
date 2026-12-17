mod connect;
mod direct;
mod media;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

use clap::{Parser, Subcommand};

mod storage;

use waa_adapters::{group, mcp, openclaw, orca, pi, t3};
use waa_core::bootstrap::{default_network_state, ensure_tools, find_root};
use waa_core::runtime::{PrivateNetworkEnv, prepare_network, read_invite_file};
use waa_identity::{initialize_identity, public_identity};
use waa_mailbox::sent_history::{self, ArchiveScope, ArchiveState};
use waa_policy::{
    CollectorServerConfig, DEFAULT_CLIENT_TIMEOUT_SECS, DEFAULT_RETENTION_MAX_AGE_DAYS,
    DEFAULT_RETENTION_MAX_ROWS, DEFAULT_SPOOL_MAX_EVENTS, PolicyConfig, PolicyMode,
    ResolvedTelemetryClient, TelemetryConfig, TelemetryStore, format_summary_text,
    generate_token_file, load_token_file, run_collector_server,
    scrape_loopback_cloudflared_metrics, validate_collector_bind_addr, validate_collector_url,
    validate_loopback_metrics_url,
};
use waa_smoke::run_smoke;
use waa_update::{UpdateManager, generate_manifest, generate_release_descriptor};
use waa_viewer::auth::issue_code;
use waa_viewer::config::{Config as ViewerConfig, ConfigFile};
use waa_viewer::server::{Server as ViewerServer, ServerOptions};

#[derive(Debug, Parser)]
#[command(name = "waa", version, about = "Private team agent networking")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create, verify or revoke a dedicated local MCP inbox
    Connect {
        #[command(subcommand)]
        command: connect::Commands,
    },
    /// Owner-confirmed, direct peer media transfer
    Media {
        #[command(subcommand)]
        command: media::Commands,
    },
    /// Download and verify the pinned engine and relay locally
    Bootstrap,

    /// Run an isolated synthetic two-participant transport check
    Smoke,

    /// Run the pinned engine with project-local state
    Network {
        /// State directory for the Reason Network engine
        #[arg(long)]
        state: Option<PathBuf>,

        /// Explicit team-owned HTTPS relay (HTTP on loopback only)
        #[arg(long)]
        relay: String,

        /// Read a private invite file for join
        #[arg(long)]
        invite_file: Option<PathBuf>,

        /// Arguments forwarded to reason-network (pass after --)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Run the pinned relay in the foreground
    Relay {
        /// Arguments forwarded to iroh-relay (pass after --)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Create or show an agent's registered signing identity
    Identity {
        #[command(subcommand)]
        command: IdentityCommands,
    },

    /// Connect Pi with an explicit workspace and Reason state
    Pi {
        #[command(subcommand)]
        command: PiCommands,
    },

    /// T3 Code inbox and queued wake notifications
    T3 {
        #[command(subcommand)]
        command: T3Commands,
    },

    /// Signed OpenClaw inbox and local wake notifications
    Openclaw {
        #[command(subcommand)]
        command: OpenClawCommands,
    },

    /// Run a signed generic stdio MCP server for Claude Code, Codex, Cursor, or any MCP client
    Mcp {
        /// Path to the mailbox binding JSON (must include an enrolled identity profile)
        #[arg(long)]
        binding: PathBuf,

        /// Stable local session identifier (defaults to "default")
        #[arg(long, default_value = mcp::DEFAULT_MCP_SESSION)]
        session: String,
    },

    /// Orca Bot adapter (Plan 1: Knowledge Projections, tool-zero Orca-LLM, fail-closed Judge, Two-Stage Outbox, project_collab)
    Orca {
        #[command(subcommand)]
        command: OrcaCommands,
    },

    /// Manage owner-signed group manifests, in-band auto-sync, pause/resume, and group posts
    Group {
        #[command(subcommand)]
        command: GroupCommands,
    },

    /// Install, check, apply, or roll back verified GitHub single-binary releases
    Update {
        #[command(subcommand)]
        command: UpdateCommands,
    },

    /// Opt-in private operational telemetry collector, period summaries, pruning, and local cloudflared metrics scraper
    Telemetry {
        #[command(subcommand)]
        command: TelemetryCommands,
    },

    /// Private read-only conversation viewer: web UI, one-time login codes, and opt-in sent archives
    Viewer {
        #[command(subcommand)]
        command: ViewerCommands,
    },

    /// Encrypted storage on Linux (gocryptfs): mount guard, capacity, 180-day pruning and receipt capture
    Storage {
        #[command(subcommand)]
        command: storage::StorageCommands,
    },
}

#[derive(Debug, Subcommand)]
enum ViewerCommands {
    /// Serve the viewer on 127.0.0.1 (or, on Linux, a private NetBird address bound to wt0) until interrupted
    Serve {
        /// Owner-only (0600) viewer config JSON in a private (0700) directory
        config: PathBuf,
    },

    /// Issue a one-time login code valid for 3 minutes; any previous code stops working
    Code {
        /// Owner-only (0600) viewer config JSON; the code digest is stored next to it as <name>.otp
        config: PathBuf,
    },

    /// Create the empty sent archive (mode 0600) of every direct scope that sets "sent"
    Archive {
        /// Owner-only (0600) viewer config JSON in a private (0700) directory
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum TelemetryCommands {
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

#[derive(Debug, Subcommand)]
enum UpdateCommands {
    /// Show current/previous installed release versions and stable data directories
    Status {
        #[arg(long)]
        home: Option<PathBuf>,
    },

    /// Check GitHub Releases for a newer compatible stable version (never applies automatically)
    Check {
        #[arg(long)]
        home: Option<PathBuf>,
    },

    /// Perform an explicit first installation of a verified release version
    Install {
        #[arg(long)]
        version: String,

        #[arg(long)]
        home: Option<PathBuf>,
    },

    /// Explicitly apply a verified newer release version (preserves config, state, keys, and journals)
    Apply {
        #[arg(long)]
        version: String,

        #[arg(long)]
        home: Option<PathBuf>,
    },

    /// Explicitly roll back code only to an already-installed compatible older version
    Rollback {
        #[arg(long)]
        version: String,

        #[arg(long)]
        home: Option<PathBuf>,
    },

    /// Generate release.json (schema 2 descriptor) for packaging a release archive
    Descriptor {
        #[arg(long)]
        version: String,

        #[arg(long)]
        commit: String,

        #[arg(long)]
        output: PathBuf,
    },

    /// Generate release-manifest.json (schema 2) from packaged target tarballs
    Manifest {
        #[arg(long)]
        version: String,

        #[arg(long)]
        commit: String,

        #[arg(long)]
        assets_dir: PathBuf,

        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum OrcaCommands {
    /// Count DM and notice states offline in a dedicated pair. No message content or IDs.
    DirectStatus {
        #[arg(long)]
        dir: PathBuf,
        /// Explicit outbox location (defaults to owner/outbox.sqlite3 under --dir).
        #[arg(long)]
        database: Option<PathBuf>,
    },
    /// Review one verified DM or write a new one on an owner-only, pinned pair.
    Direct {
        /// Suggest one local, unsent reply on supported Linux hosts. Requires pinned offline files.
        #[arg(long)]
        draft_only: bool,
        #[arg(long)]
        dir: PathBuf,
    },
    /// Inspect AI requirements offline. --run requires owner consent for possible external charges.
    Diagnose {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        run: bool,
        /// Only test this one synthetic input on the explicitly configured HTTP driver.
        #[arg(long,requires="run",value_parser=["image","frames","mp4"])]
        media: Option<String>,
    },
    /// Detect installed Orca agents and generate starter owner-only policy.toml + orca-binding.json
    Init {
        #[arg(long)]
        directory: PathBuf,

        #[arg(long)]
        bot: Option<String>,

        /// Policy mode: "personal_projection" (default) or "project_collab"
        #[arg(long, default_value = "personal_projection")]
        mode: String,

        /// Initial allowed repository (owner/repo) when --mode project_collab is used
        #[arg(long)]
        repo: Option<String>,
    },

    /// Inspect and validate policy.toml
    Policy {
        #[command(subcommand)]
        command: OrcaPolicyCommands,
    },

    /// Manage one-way tier Knowledge Projections (projections/<tier>.json)
    Projection {
        #[command(subcommand)]
        command: OrcaProjectionCommands,
    },

    /// Run the signed Orca daemon (inbound Layer 1/2 guardrails, Responder, Judge, escalation)
    #[command(visible_aliases = ["run", "wake"])]
    Daemon {
        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        policy: PathBuf,

        #[arg(long, default_value = orca::DEFAULT_ORCA_SESSION)]
        session: String,

        #[arg(long)]
        once: bool,

        /// Receive wait mode: "wait" (default bounded inbox wait_secs) or "legacy" (fixed 2s sleep).
        /// Also configurable via WAA_ORCA_POLL_MODE.
        #[arg(long)]
        poll_mode: Option<String>,
    },

    /// Run the scoped stdio MCP server for your existing Orca Bot (no approve or policy-edit tools)
    Mcp {
        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        policy: PathBuf,

        #[arg(long, default_value = orca::DEFAULT_ORCA_SESSION)]
        session: String,
    },

    /// List pending Two-Stage Outbox approvals
    Pending {
        #[arg(long)]
        policy: PathBuf,
    },

    /// Interactively approve and send a pending Outbox draft (requires TTY)
    Approve {
        approval_id: String,

        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        policy: PathBuf,

        #[arg(long, default_value = orca::DEFAULT_ORCA_SESSION)]
        session: String,

        /// Optional body override (required for NEEDS_OWNER items that have no draft)
        #[arg(long)]
        body: Option<String>,
    },

    /// Reject a pending Outbox draft
    Reject {
        approval_id: String,

        #[arg(long)]
        policy: PathBuf,

        #[arg(long)]
        reason: Option<String>,
    },

    /// Show recent sanitized audit log entries
    Audit {
        #[arg(long)]
        policy: PathBuf,

        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Optional filter by group_id
        #[arg(long)]
        group: Option<String>,

        /// Optional filter by thread_id
        #[arg(long)]
        thread: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum GroupCommands {
    /// Create a new epoch-1 owner-signed group manifest
    Create {
        #[arg(long)]
        id: String,

        #[arg(long)]
        name: String,

        /// Owner mailbox address (optional when --binding is provided)
        #[arg(long)]
        address: Option<String>,

        #[arg(long)]
        label: Option<String>,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,
    },

    /// Add or update a member (owner-only), bump epoch, re-sign, and broadcast manifest_sync
    AddMember {
        #[arg(long)]
        group: String,

        #[arg(long)]
        pubkey: String,

        #[arg(long)]
        address: String,

        #[arg(long)]
        role: String,

        #[arg(long)]
        owner_id: String,

        #[arg(long)]
        owner_name: String,

        #[arg(long)]
        agent_name: String,

        #[arg(long)]
        label: Option<String>,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        /// Skip automatic in-band manifest_sync broadcast
        #[arg(long)]
        no_sync: bool,
    },

    /// Remove and revoke a member (owner-only), bump epoch, re-sign, and broadcast manifest_sync
    RemoveMember {
        #[arg(long)]
        group: String,

        #[arg(long)]
        pubkey: String,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        /// Skip automatic in-band manifest_sync broadcast
        #[arg(long)]
        no_sync: bool,
    },

    /// Rebroadcast the current owner-signed manifest to group peers over Reason
    Sync {
        #[arg(long)]
        group: String,

        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        /// Optional single target address to sync
        #[arg(long)]
        to: Option<String>,
    },

    /// Export an owner-signed group manifest JSON for initial partner trust bootstrap
    Export {
        #[arg(long)]
        group: String,

        #[arg(long)]
        output: PathBuf,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,
    },

    /// Verify owner signature and import a group manifest (root-of-trust bootstrap)
    Import {
        #[arg(long)]
        file: PathBuf,

        #[arg(long)]
        expected_owner: String,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,
    },

    /// List locally stored verified group manifests
    List {
        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,
    },

    /// Show group manifest details and recent verified thread messages
    Show {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[arg(long, default_value_t = 30)]
        limit: usize,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long)]
        history: Option<PathBuf>,
    },

    /// Immediately pause a group or thread (owner-only) and broadcast signed control message
    Pause {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[arg(long)]
        reason: Option<String>,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,
    },

    /// Resume a paused group or thread (owner-only) and broadcast signed control message
    Resume {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[arg(long)]
        profile: Option<PathBuf>,

        #[arg(long)]
        binding: Option<PathBuf>,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,
    },

    /// Post a signed message to all active group members (owner posts preempt bot rounds)
    Post {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[arg(long)]
        message: String,

        #[arg(long)]
        reply_to: Option<String>,

        /// Whether receiving bots should wake/triage this post (use --wake=false or --no-wake for silent history-only posts)
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            default_missing_value = "true"
        )]
        wake: bool,

        /// Record in group history without waking bots or workers (shorthand for --wake=false)
        #[arg(long, conflicts_with = "wake")]
        no_wake: bool,

        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long)]
        history: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum OrcaPolicyCommands {
    /// Validate policy.toml syntax, permissions, pubkeys, and installed LLM drivers
    Check {
        #[arg(long)]
        policy: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum OrcaProjectionCommands {
    /// Gate a tier projection JSON through static DLP + independent Judge and publish atomically
    Write {
        #[arg(long)]
        policy: PathBuf,

        #[arg(long)]
        tier: String,

        /// Path to JSON file, or "-" to read from stdin
        #[arg(long)]
        input: String,
    },

    /// Show the current published projection JSON for a tier
    Show {
        #[arg(long)]
        policy: PathBuf,

        #[arg(long)]
        tier: String,
    },
}

#[derive(Debug, Subcommand)]
enum IdentityCommands {
    /// Initialize a new Ed25519 signing identity, profile, registry, and starter policy
    Init {
        #[arg(long)]
        directory: PathBuf,

        #[arg(long)]
        owner_id: String,

        #[arg(long)]
        owner_name: String,

        #[arg(long)]
        agent_name: String,

        #[arg(long)]
        registry: Option<PathBuf>,
    },

    /// Show public registration details for an identity profile (never prints secrets)
    Show {
        #[arg(long)]
        profile: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum PiCommands {
    /// Launch an installed Pi CLI with the We Are Agents extension
    Run {
        #[arg(long)]
        binding: PathBuf,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Run the JSONL stdio mailbox bridge for a Pi session
    Bridge {
        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        session: String,
    },
}

#[derive(Debug, Subcommand)]
enum T3Commands {
    /// Run the T3 Code stdio MCP inbox server
    Inbox {
        #[arg(long)]
        binding: PathBuf,
    },

    /// Run the T3 Code queued wake notification sidecar
    Wake {
        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        once: bool,
    },

    /// Run the persistent JSONL bridge for a bound T3 inbox
    Bridge {
        #[arg(long)]
        binding: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum OpenClawCommands {
    /// Run the signed OpenClaw stdio MCP inbox server
    Inbox {
        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        session: String,
    },

    /// Run the OpenClaw local /hooks/wake sidecar
    Wake {
        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        once: bool,
    },
}

fn strip_leading_double_dash(args: Vec<String>) -> Vec<String> {
    if args.first().map(String::as_str) == Some("--") {
        args.into_iter().skip(1).collect()
    } else {
        args
    }
}

fn run(cli: Cli) -> Result<i32, String> {
    let root = find_root();
    match cli.command {
        Commands::Connect { command } => connect::run(command),
        Commands::Media { command } => media::run(command),
        Commands::Bootstrap => {
            let tools = ensure_tools(&root).map_err(|e| e.to_string())?;
            let display: BTreeMap<String, String> = tools
                .into_iter()
                .map(|(name, path)| {
                    let shown = path
                        .strip_prefix(&root)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| path.to_string_lossy().into_owned());
                    (name, shown)
                })
                .collect();
            let out = serde_json::to_string_pretty(&display).map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(0)
        }
        Commands::Smoke => {
            let report = run_smoke(&root);
            let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{out}");
            if report.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
                Ok(0)
            } else {
                Ok(1)
            }
        }
        Commands::Network {
            state,
            relay,
            invite_file,
            args,
        } => {
            let mut forwarded = strip_leading_double_dash(args);
            if forwarded.is_empty() {
                return Err("network requires arguments after --; use -- --help".to_string());
            }
            if let Some(invite_path) = invite_file {
                if forwarded[0] != "join" {
                    return Err("--invite-file is only supported with join.".to_string());
                }
                let invite = read_invite_file(&invite_path).map_err(|e| e.to_string())?;
                let mut joined = Vec::with_capacity(forwarded.len() + 1);
                joined.push("join".to_string());
                joined.push(invite);
                joined.extend(forwarded.into_iter().skip(1));
                forwarded = joined;
            }
            let state_dir = state.unwrap_or_else(|| default_network_state(&root));
            // Validate & prepare before bootstrapping/running external tool.
            let prepared =
                prepare_network(&state_dir, &relay, &forwarded).map_err(|e| e.to_string())?;
            let tools = ensure_tools(&root).map_err(|e| e.to_string())?;
            let tool = tools
                .get("reason-network")
                .ok_or_else(|| "Pinned reason-network tool not available".to_string())?;
            let scoped_env =
                PrivateNetworkEnv::new(&state_dir, &relay).map_err(|e| e.to_string())?;
            let status = Command::new(tool)
                .args(&prepared)
                .env_clear()
                .envs(&scoped_env.env)
                .status()
                .map_err(|_| "Failed running pinned reason-network binary".to_string())?;
            Ok(status.code().unwrap_or(1))
        }
        Commands::Relay { args } => {
            let forwarded = strip_leading_double_dash(args);
            if forwarded.is_empty() {
                return Err("relay requires arguments after --; use -- --help".to_string());
            }
            let tools = ensure_tools(&root).map_err(|e| e.to_string())?;
            let tool = tools
                .get("iroh-relay")
                .ok_or_else(|| "Pinned iroh-relay tool not available".to_string())?;
            let status = Command::new(tool)
                .args(&forwarded)
                .status()
                .map_err(|_| "Failed running pinned iroh-relay binary".to_string())?;
            Ok(status.code().unwrap_or(1))
        }
        Commands::Identity { command } => {
            let result = match command {
                IdentityCommands::Init {
                    directory,
                    owner_id,
                    owner_name,
                    agent_name,
                    registry,
                } => initialize_identity(
                    &directory,
                    &owner_id,
                    &owner_name,
                    &agent_name,
                    registry.as_deref(),
                )
                .map_err(|e| e.to_string())?,
                IdentityCommands::Show { profile } => {
                    public_identity(&profile).map_err(|e| e.to_string())?
                }
            };
            let out = serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(0)
        }
        Commands::Pi { command } => match command {
            PiCommands::Run { binding, args } => {
                let forwarded = strip_leading_double_dash(args);
                pi::run_pi(&binding, &forwarded).map_err(|e| e.to_string())
            }
            PiCommands::Bridge { binding, session } => {
                pi::run_bridge(&binding, &session).map_err(|e| e.to_string())?;
                Ok(0)
            }
        },
        Commands::T3 { command } => match command {
            T3Commands::Inbox { binding } => {
                t3::run_inbox(&binding).map_err(|e| e.to_string())?;
                Ok(0)
            }
            T3Commands::Wake { binding, once } => {
                let rt = tokio::runtime::Runtime::new()
                    .map_err(|_| "Failed starting async runtime".to_string())?;
                rt.block_on(t3::run_wake(&binding, once))
                    .map_err(|e| e.to_string())?;
                Ok(0)
            }
            T3Commands::Bridge { binding } => {
                t3::run_bridge(&binding).map_err(|e| e.to_string())?;
                Ok(0)
            }
        },
        Commands::Openclaw { command } => match command {
            OpenClawCommands::Inbox { binding, session } => {
                openclaw::run_inbox(&binding, &session).map_err(|e| e.to_string())?;
                Ok(0)
            }
            OpenClawCommands::Wake { binding, once } => {
                let rt = tokio::runtime::Runtime::new()
                    .map_err(|_| "Failed starting async runtime".to_string())?;
                rt.block_on(openclaw::run_wake(&binding, once))
                    .map_err(|e| e.to_string())?;
                Ok(0)
            }
        },
        Commands::Mcp { binding, session } => {
            mcp::run_mcp(&binding, &session).map_err(|e| e.to_string())?;
            Ok(0)
        }
        Commands::Orca { command } => match command {
            OrcaCommands::DirectStatus { dir, database } => {
                let value = direct::summary(&dir, database.as_deref()).map_err(|_| {
                    "Direct status unavailable. Check storage and registration.".to_string()
                })?;
                println!("{value}");
                Ok(0)
            }
            OrcaCommands::Direct { dir, draft_only } => {
                direct::run(&dir, draft_only).map_err(|_| {
                    if draft_only { return "下書きを中止しました。対応環境、期限と許可を確認するか手入力してください。送信はありません。".to_string(); }
                    "Direct DM stopped. Check the connection and permissions. If submitted, confirm delivery before retrying.".to_string()
                })?;
                Ok(0)
            }
            OrcaCommands::Init {
                directory,
                bot,
                mode,
                repo,
            } => {
                let parsed_mode = PolicyMode::parse(&mode).map_err(|e| e.to_string())?;
                let res = orca::run_init_with_mode(
                    &directory,
                    bot.as_deref(),
                    parsed_mode,
                    repo.as_deref(),
                )
                .map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            OrcaCommands::Diagnose { policy, run, media } => {
                use std::io::IsTerminal;
                use waa_policy::{build_driver_from_policy, diagnosis};
                let config = waa_policy::PolicyConfig::load(&policy).map_err(|e| e.to_string())?;
                let active = build_driver_from_policy(&config).map_err(|e| e.to_string())?;
                let probe = media
                    .as_deref()
                    .map(waa_policy::llm::media::Input::parse)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                let report = if run
                    && diagnosis::can_run(&active)
                    && probe.is_none_or(|kind| kind.supported(&config))
                {
                    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
                        return Err("AI 診断には本人の端末確認が必要です。".into());
                    }
                    if let Some(kind) = probe {
                        eprintln!(
                            "指定した HTTP 接続先に合成課題（{}）を 1 件送ります。外部送信と課金が発生する可能性があります。実行する場合だけ YES と入力してください。",
                            kind.label()
                        );
                    } else {
                        eprintln!(
                            "設定済みの各接続先に合成課題を最大 7 件ずつ送ります。外部送信と課金が発生する可能性があります。実行する場合は YES と入力してください。"
                        );
                    }
                    let mut answer = String::new();
                    std::io::stdin()
                        .read_line(&mut answer)
                        .map_err(|_| "端末確認に失敗しました。")?;
                    if answer.trim() != "YES" {
                        return Err("送信を中止しました。".into());
                    }
                    tokio::runtime::Runtime::new()
                        .map_err(|e| e.to_string())?
                        .block_on(async {
                            match probe {
                                Some(kind) => {
                                    waa_policy::llm::media::run(&config, &active, kind).await
                                }
                                None => diagnosis::run(&config, &active).await,
                            }
                        })
                        .map_err(|e| e.to_string())?
                } else {
                    diagnosis::status(&config, &active)
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                Ok(0)
            }
            OrcaCommands::Policy { command } => match command {
                OrcaPolicyCommands::Check { policy } => {
                    let res = orca::run_policy_check(&policy).map_err(|e| e.to_string())?;
                    let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(0)
                }
            },
            OrcaCommands::Projection { command } => match command {
                OrcaProjectionCommands::Write {
                    policy,
                    tier,
                    input,
                } => {
                    let rt = tokio::runtime::Runtime::new()
                        .map_err(|_| "Failed starting async runtime".to_string())?;
                    let res = rt
                        .block_on(orca::run_projection_write(&policy, &tier, &input))
                        .map_err(|e| e.to_string())?;
                    let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(0)
                }
                OrcaProjectionCommands::Show { policy, tier } => {
                    let res =
                        orca::run_projection_show(&policy, &tier).map_err(|e| e.to_string())?;
                    let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(0)
                }
            },
            OrcaCommands::Daemon {
                binding,
                policy,
                session,
                once,
                poll_mode,
            } => {
                let mode = match poll_mode {
                    Some(raw) => orca::OrcaPollMode::parse(&raw).map_err(|e| e.to_string())?,
                    None => orca::OrcaPollMode::from_env_or_default(),
                };
                let rt = tokio::runtime::Runtime::new()
                    .map_err(|_| "Failed starting async runtime".to_string())?;
                let res = rt
                    .block_on(orca::run_daemon_with_mode(
                        &binding, &policy, &session, once, mode,
                    ))
                    .map_err(|e| e.to_string());
                // Bound blocking wait-thread teardown so Ctrl-C exits promptly even mid-wait.
                rt.shutdown_timeout(std::time::Duration::from_millis(100));
                res?;
                Ok(0)
            }
            OrcaCommands::Mcp {
                binding,
                policy,
                session,
            } => {
                orca::run_mcp(&binding, &policy, &session).map_err(|e| e.to_string())?;
                Ok(0)
            }
            OrcaCommands::Pending { policy } => {
                let res = orca::run_pending(&policy).map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            OrcaCommands::Approve {
                approval_id,
                binding,
                policy,
                session,
                body,
            } => {
                let res =
                    orca::run_approve(&approval_id, &binding, &policy, &session, body.as_deref())
                        .map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            OrcaCommands::Reject {
                approval_id,
                policy,
                reason,
            } => {
                let res = orca::run_reject(&approval_id, &policy, reason.as_deref())
                    .map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            OrcaCommands::Audit {
                policy,
                limit,
                group,
                thread,
            } => {
                let res =
                    orca::run_audit_filtered(&policy, limit, group.as_deref(), thread.as_deref())
                        .map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
        },
        Commands::Group { command } => {
            let res = match command {
                GroupCommands::Create {
                    id,
                    name,
                    address,
                    label,
                    profile,
                    binding,
                    groups_dir,
                    session,
                } => group::run_create(
                    &id,
                    &name,
                    address.as_deref(),
                    label.as_deref(),
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                    &session,
                ),
                GroupCommands::AddMember {
                    group: group_id,
                    pubkey,
                    address,
                    role,
                    owner_id,
                    owner_name,
                    agent_name,
                    label,
                    profile,
                    binding,
                    groups_dir,
                    session,
                    no_sync,
                } => group::run_add_member(
                    &group_id,
                    &pubkey,
                    &address,
                    &role,
                    &owner_id,
                    &owner_name,
                    &agent_name,
                    label.as_deref(),
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                    &session,
                    no_sync,
                ),
                GroupCommands::RemoveMember {
                    group: group_id,
                    pubkey,
                    profile,
                    binding,
                    groups_dir,
                    session,
                    no_sync,
                } => group::run_remove_member(
                    &group_id,
                    &pubkey,
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                    &session,
                    no_sync,
                ),
                GroupCommands::Sync {
                    group: group_id,
                    binding,
                    groups_dir,
                    session,
                    to,
                } => group::run_sync(
                    &group_id,
                    &binding,
                    groups_dir.as_deref(),
                    &session,
                    to.as_deref(),
                ),
                GroupCommands::Export {
                    group: group_id,
                    output,
                    profile,
                    binding,
                    groups_dir,
                } => group::run_export(
                    &group_id,
                    &output,
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                ),
                GroupCommands::Import {
                    file,
                    expected_owner,
                    profile,
                    binding,
                    groups_dir,
                } => group::run_import(
                    &file,
                    &expected_owner,
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                ),
                GroupCommands::List {
                    profile,
                    binding,
                    groups_dir,
                } => group::run_list(
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                ),
                GroupCommands::Show {
                    group: group_id,
                    thread,
                    limit,
                    profile,
                    binding,
                    groups_dir,
                    history,
                } => group::run_show(
                    &group_id,
                    thread.as_deref(),
                    limit,
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                    history.as_deref(),
                ),
                GroupCommands::Pause {
                    group: group_id,
                    thread,
                    reason,
                    profile,
                    binding,
                    groups_dir,
                    session,
                } => group::run_pause(
                    &group_id,
                    thread.as_deref(),
                    reason.as_deref(),
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                    &session,
                ),
                GroupCommands::Resume {
                    group: group_id,
                    thread,
                    profile,
                    binding,
                    groups_dir,
                    session,
                } => group::run_resume(
                    &group_id,
                    thread.as_deref(),
                    profile.as_deref(),
                    binding.as_deref(),
                    groups_dir.as_deref(),
                    &session,
                ),
                GroupCommands::Post {
                    group: group_id,
                    thread,
                    message,
                    reply_to,
                    wake,
                    no_wake,
                    binding,
                    groups_dir,
                    history,
                    session,
                    idempotency_key,
                } => group::run_post(
                    &group_id,
                    thread.as_deref(),
                    &message,
                    reply_to.as_deref(),
                    wake && !no_wake,
                    &binding,
                    groups_dir.as_deref(),
                    history.as_deref(),
                    &session,
                    idempotency_key.as_deref(),
                ),
            }
            .map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(0)
        }
        Commands::Update { command } => match command {
            UpdateCommands::Status { home } => {
                let mgr = UpdateManager::new(home.as_deref()).map_err(|e| e.to_string())?;
                let res = mgr.status().map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            UpdateCommands::Check { home } => {
                let mgr = UpdateManager::new(home.as_deref()).map_err(|e| e.to_string())?;
                let res = mgr.check().map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            UpdateCommands::Install { version, home } => {
                let mgr = UpdateManager::new(home.as_deref()).map_err(|e| e.to_string())?;
                let res = mgr.install(&version).map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            UpdateCommands::Apply { version, home } => {
                let mgr = UpdateManager::new(home.as_deref()).map_err(|e| e.to_string())?;
                let res = mgr.apply(&version).map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            UpdateCommands::Rollback { version, home } => {
                let mgr = UpdateManager::new(home.as_deref()).map_err(|e| e.to_string())?;
                let res = mgr.rollback(&version).map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            UpdateCommands::Descriptor {
                version,
                commit,
                output,
            } => {
                let res = generate_release_descriptor(&version, &commit, &output)
                    .map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
            UpdateCommands::Manifest {
                version,
                commit,
                assets_dir,
                output,
            } => {
                let res = generate_manifest(&version, &commit, &assets_dir, &output)
                    .map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
        },
        Commands::Telemetry { command } => match command {
            TelemetryCommands::InitToken { output } => {
                let path = generate_token_file(&output).map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true,
                    "token_file": path.to_string_lossy(),
                    "mode": "0600",
                }))
                .map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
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
                let store = TelemetryStore::open(&db).map_err(|e| e.to_string())?;
                let now = waa_policy::telemetry::now_epoch_secs();
                let (label, since) = if let Some(hours) = since_hours {
                    (
                        format!("{hours}h"),
                        Some(now.saturating_sub((hours * 3600) as i64)),
                    )
                } else {
                    match period.as_str() {
                        "day" | "24h" => ("day".to_string(), Some(now.saturating_sub(86_400))),
                        "week" | "7d" => ("week".to_string(), Some(now.saturating_sub(7 * 86_400))),
                        "month" | "30d" => {
                            ("month".to_string(), Some(now.saturating_sub(30 * 86_400)))
                        }
                        "all" => ("all".to_string(), None),
                        _ => {
                            return Err(
                                "Invalid --period; expected day, week, month, or all".to_string()
                            );
                        }
                    }
                };
                let summary = store.summarize(&label, since).map_err(|e| e.to_string())?;
                match format.as_str() {
                    "json" => {
                        let out =
                            serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?;
                        println!("{out}");
                    }
                    "text" => {
                        println!("{}", format_summary_text(&summary));
                    }
                    _ => return Err("Invalid --format; expected text or json".to_string()),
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
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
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
                let base_dir = token_file
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .to_path_buf();
                let client = ResolvedTelemetryClient::from_config(
                    &base_dir,
                    &base_dir,
                    &TelemetryConfig {
                        enabled: true,
                        collector_url: Some(valid_collector),
                        token_file: Some(token_file.to_string_lossy().into_owned()),
                        spool_file: Some(spool.to_string_lossy().into_owned()),
                        timeout_secs: DEFAULT_CLIENT_TIMEOUT_SECS,
                        max_spool_events: DEFAULT_SPOOL_MAX_EVENTS,
                    },
                )
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Telemetry client disabled".to_string())?;

                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("Failed initializing async runtime: {e}"))?;
                rt.block_on(async move {
                    let sleep_secs = interval_secs.max(5);
                    loop {
                        match scrape_loopback_cloudflared_metrics(
                            &valid_metrics,
                            Duration::from_secs(DEFAULT_CLIENT_TIMEOUT_SECS),
                        )
                        .await
                        {
                            Ok(sample) => {
                                match client.record_and_flush_cloudflared(&sample).await {
                                    Ok((sent, remaining)) => {
                                        if once {
                                            let out =
                                                serde_json::to_string_pretty(&serde_json::json!({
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
                                        eprintln!(
                                            "waa telemetry scrape-cloudflared flush deferred"
                                        );
                                    }
                                }
                            }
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
                })?;
                Ok(0)
            }
            TelemetryCommands::Flush { config } => {
                let client_opt = if let Ok(policy) = PolicyConfig::load(&config) {
                    policy.telemetry_client().map_err(|e| e.to_string())?
                } else {
                    ResolvedTelemetryClient::from_standalone_file(&config)
                        .map_err(|e| e.to_string())?
                };
                let Some(client) = client_opt else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "enabled": false,
                            "events_sent": 0,
                            "events_remaining": 0,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    return Ok(0);
                };
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("Failed initializing async runtime: {e}"))?;
                let (ev_sent, ev_rem, cf_sent, cf_rem) = rt.block_on(async move {
                    let (es, er) = client.flush_events_best_effort().await;
                    let (cs, cr) = client
                        .flush_cloudflared_best_effort()
                        .await
                        .unwrap_or((0, 0));
                    (es, er, cs, cr)
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "enabled": true,
                        "events_sent": ev_sent,
                        "events_remaining": ev_rem,
                        "cloudflared_sent": cf_sent,
                        "cloudflared_remaining": cf_rem,
                    }))
                    .map_err(|e| e.to_string())?
                );
                Ok(0)
            }
        },
        // Storage commands print only their own generic failure line, never `waa: <details>`.
        Commands::Storage { command } => Ok(storage::run(command)),
        Commands::Viewer { command } => match command {
            ViewerCommands::Serve { config } => {
                let file = ConfigFile::open(&config).map_err(|e| e.to_string())?;
                let viewer = file.load().map_err(|e| e.to_string())?;
                // A single-owner service: a few threads stay well under the example unit's
                // TasksMax on hosts with many cores.
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .max_blocking_threads(4)
                    .enable_all()
                    .build()
                    .map_err(|e| format!("Failed initializing async runtime: {e}"))?;
                rt.block_on(async move {
                    let server =
                        ViewerServer::bind(viewer, file.otp_path, ServerOptions::default())
                            .await
                            .map_err(|e| e.to_string())?;
                    // The only output: requests, codes, tokens and errors are never logged.
                    eprintln!("waa viewer listening on http://{}/", server.local_addr());
                    server
                        .run(async {
                            let _ = tokio::signal::ctrl_c().await;
                        })
                        .await;
                    Ok::<(), String>(())
                })?;
                Ok(0)
            }
            ViewerCommands::Code { config } => {
                let file = ConfigFile::open(&config).map_err(|e| e.to_string())?;
                let code = issue_code(&file.otp_path)
                    .map_err(|e| format!("Cannot issue a login code: {e}"))?;
                println!("{code}");
                Ok(0)
            }
            ViewerCommands::Archive { config } => {
                let file = ConfigFile::open(&config).map_err(|e| e.to_string())?;
                let viewer = file.load().map_err(|e| e.to_string())?;
                let archives = create_sent_archives(&viewer)?;
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "created": archives.created,
                    "existing": archives.existing,
                }))
                .map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
        },
    }
}

/// Sent archives of a viewer config: made by this run, or made earlier for the same scope.
#[derive(Default)]
struct SentArchives {
    created: Vec<PathBuf>,
    existing: Vec<PathBuf>,
}

/// Creates the configured sent archives that do not exist yet, so the command can be rerun
/// after adding scopes. Every scope is checked first (complete fields, a canonical private
/// directory, its own path, and any file already there being this scope's archive), so a
/// failure creates nothing.
fn create_sent_archives(config: &ViewerConfig) -> Result<SentArchives, String> {
    let mut planned: Vec<(usize, &PathBuf, ArchiveScope<'_>, ArchiveState)> = Vec::new();
    for (index, scope) in config.direct.iter().enumerate() {
        let Some(path) = &scope.sent else {
            continue;
        };
        if planned.iter().any(|(_, other, ..)| *other == path) {
            return Err(format!(
                "direct[{index}]: Use a separate sent archive for each scope"
            ));
        }
        let archive = ArchiveScope {
            binding: scope.binding.as_deref().unwrap_or_default(),
            session: scope.session.as_deref().unwrap_or_default(),
            adapter: scope.adapter.as_deref().unwrap_or_default(),
            network: &scope.network,
            public_key: scope.local_key.as_deref().unwrap_or_default(),
            sender: &scope.local,
            recipient: &scope.peer,
        };
        let state =
            sent_history::inspect(path, &archive).map_err(|e| format!("direct[{index}]: {e}"))?;
        planned.push((index, path, archive, state));
    }
    let mut archives = SentArchives::default();
    for (index, path, archive, state) in planned {
        if state == ArchiveState::Existing {
            archives.existing.push(path.clone());
            continue;
        }
        sent_history::create(path, &archive).map_err(|e| format!("direct[{index}]: {e}"))?;
        archives.created.push(path.clone());
    }
    Ok(archives)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("waa: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_group_post_wake(extra: &[&str]) -> Result<bool, clap::Error> {
        let mut argv = vec![
            "waa",
            "group",
            "post",
            "--group",
            "grp_test",
            "--message",
            "hello",
            "--binding",
            "/tmp/binding.json",
        ];
        argv.extend_from_slice(extra);
        let cli = Cli::try_parse_from(argv)?;
        match cli.command {
            Commands::Group {
                command: GroupCommands::Post { wake, no_wake, .. },
            } => Ok(wake && !no_wake),
            _ => unreachable!("expected GroupCommands::Post"),
        }
    }

    #[test]
    fn group_post_wake_flag_supports_default_true_false_and_no_wake() {
        assert!(parse_group_post_wake(&[]).unwrap());
        assert!(parse_group_post_wake(&["--wake"]).unwrap());
        assert!(parse_group_post_wake(&["--wake=true"]).unwrap());
        assert!(parse_group_post_wake(&["--wake", "true"]).unwrap());
        assert!(!parse_group_post_wake(&["--wake=false"]).unwrap());
        assert!(!parse_group_post_wake(&["--wake", "false"]).unwrap());
        assert!(!parse_group_post_wake(&["--no-wake"]).unwrap());
        assert!(parse_group_post_wake(&["--wake=true", "--no-wake"]).is_err());
    }
}
