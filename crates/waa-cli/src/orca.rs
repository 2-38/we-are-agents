use super::direct;
use super::print_json;
use clap::Subcommand;
use std::path::PathBuf;
use waa_adapters::orca;
use waa_policy::PolicyMode;

#[derive(Debug, Subcommand)]
pub(super) enum OrcaCommands {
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
pub(super) enum OrcaPolicyCommands {
    /// Validate policy.toml syntax, permissions, pubkeys, and installed LLM drivers
    Check {
        #[arg(long)]
        policy: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum OrcaProjectionCommands {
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

pub(super) fn run(command: OrcaCommands) -> Result<i32, String> {
    match command {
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
            let res =
                orca::run_init_with_mode(&directory, bot.as_deref(), parsed_mode, repo.as_deref())
                    .map_err(|e| e.to_string())?;
            print_json(&res)
        }
        OrcaCommands::Diagnose { policy, run, media } => diagnose(&policy, run, media.as_deref()),
        OrcaCommands::Policy { command } => match command {
            OrcaPolicyCommands::Check { policy } => {
                let res = orca::run_policy_check(&policy).map_err(|e| e.to_string())?;
                print_json(&res)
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
                print_json(&res)
            }
            OrcaProjectionCommands::Show { policy, tier } => {
                let res = orca::run_projection_show(&policy, &tier).map_err(|e| e.to_string())?;
                print_json(&res)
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
            print_json(&res)
        }
        OrcaCommands::Approve {
            approval_id,
            binding,
            policy,
            session,
            body,
        } => {
            let res = orca::run_approve(&approval_id, &binding, &policy, &session, body.as_deref())
                .map_err(|e| e.to_string())?;
            print_json(&res)
        }
        OrcaCommands::Reject {
            approval_id,
            policy,
            reason,
        } => {
            let res = orca::run_reject(&approval_id, &policy, reason.as_deref())
                .map_err(|e| e.to_string())?;
            print_json(&res)
        }
        OrcaCommands::Audit {
            policy,
            limit,
            group,
            thread,
        } => {
            let res = orca::run_audit_filtered(&policy, limit, group.as_deref(), thread.as_deref())
                .map_err(|e| e.to_string())?;
            print_json(&res)
        }
    }
}

fn diagnose(policy: &std::path::Path, run: bool, media: Option<&str>) -> Result<i32, String> {
    use std::io::IsTerminal;
    use waa_policy::{build_driver_from_policy, diagnosis};
    let config = waa_policy::PolicyConfig::load(policy).map_err(|e| e.to_string())?;
    let active = build_driver_from_policy(&config).map_err(|e| e.to_string())?;
    let probe = media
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
                    Some(kind) => waa_policy::llm::media::run(&config, &active, kind).await,
                    None => diagnosis::run(&config, &active).await,
                }
            })
            .map_err(|e| e.to_string())?
    } else {
        diagnosis::status(&config, &active)
    };
    print_json(&report)
}
