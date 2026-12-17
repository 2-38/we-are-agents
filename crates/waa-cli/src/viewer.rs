use super::print_json;
use clap::Subcommand;
use std::path::PathBuf;
use waa_mailbox::sent_history::{self, ArchiveScope, ArchiveState};
use waa_viewer::auth::issue_code;
use waa_viewer::config::{Config as ViewerConfig, ConfigFile};
use waa_viewer::server::{Server as ViewerServer, ServerOptions};

#[derive(Debug, Subcommand)]
pub(super) enum ViewerCommands {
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

pub(super) fn run(command: ViewerCommands) -> Result<i32, String> {
    match command {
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
                let server = ViewerServer::bind(viewer, file.otp_path, ServerOptions::default())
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
            print_json(&serde_json::json!({
                "created": archives.created,
                "existing": archives.existing,
            }))
        }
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
