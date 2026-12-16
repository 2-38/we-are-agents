use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand};

use waa_adapters::{mcp, openclaw, orca, pi, t3};
use waa_core::bootstrap::{default_network_state, ensure_tools, find_root};
use waa_core::runtime::{PrivateNetworkEnv, prepare_network, read_invite_file};
use waa_identity::{initialize_identity, public_identity};
use waa_smoke::run_smoke;
use waa_update::{UpdateManager, generate_manifest, generate_release_descriptor};

#[derive(Debug, Parser)]
#[command(name = "waa", version, about = "Private team agent networking")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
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

    /// Orca Bot adapter (Plan 1: Knowledge Projections, tool-zero Orca-LLM, fail-closed Judge, Two-Stage Outbox)
    Orca {
        #[command(subcommand)]
        command: OrcaCommands,
    },

    /// Install, check, apply, or roll back verified GitHub single-binary releases
    Update {
        #[command(subcommand)]
        command: UpdateCommands,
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
    /// Detect installed Orca agents and generate starter owner-only policy.toml + orca-binding.json
    Init {
        #[arg(long)]
        directory: PathBuf,

        #[arg(long)]
        bot: Option<String>,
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
            OrcaCommands::Init { directory, bot } => {
                let res = orca::run_init(&directory, bot.as_deref()).map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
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
            } => {
                let rt = tokio::runtime::Runtime::new()
                    .map_err(|_| "Failed starting async runtime".to_string())?;
                rt.block_on(orca::run_daemon(&binding, &policy, &session, once))
                    .map_err(|e| e.to_string())?;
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
            OrcaCommands::Audit { policy, limit } => {
                let res = orca::run_audit(&policy, limit).map_err(|e| e.to_string())?;
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(0)
            }
        },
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
    }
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
