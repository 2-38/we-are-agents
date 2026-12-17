//! `waa storage`: the owner-operated gocryptfs guard, 180-day retention and receipt capture.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use clap::Subcommand;
use clap::builder::PossibleValuesParser;
use waa_storage::StorageError;

#[derive(Debug, Subcommand)]
pub enum StorageCommands {
    /// Print free and total bytes of the mount as JSON; exit 1 below 20% or 1 GiB free
    Capacity {
        /// gocryptfs cipher directory
        cipher: PathBuf,
        /// Canonical, owner-only (0700) gocryptfs mount point with a private state/ directory
        mount: PathBuf,
    },

    /// Check the mount, then replace this process with PROGRAM inside it (never on plaintext storage)
    Run {
        /// gocryptfs cipher directory
        cipher: PathBuf,
        /// Canonical, owner-only (0700) gocryptfs mount point with a private state/ directory
        mount: PathBuf,
        /// Program and arguments; the working directory becomes MOUNT, so use absolute paths
        #[arg(
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "PROGRAM"
        )]
        command: Vec<OsString>,
    },

    /// Count (or with --apply, erase) content older than 180 days in one private file
    Prune {
        /// Erase instead of only counting
        #[arg(long)]
        apply: bool,
        /// gocryptfs cipher directory
        cipher: PathBuf,
        /// Canonical, owner-only (0700) gocryptfs mount point with a private state/ directory
        mount: PathBuf,
        /// What FILE holds
        #[arg(value_parser = PossibleValuesParser::new(waa_storage::Kind::NAMES))]
        kind: String,
        /// Private (0600) file inside MOUNT, relative to MOUNT or absolute
        file: PathBuf,
    },

    /// Copy verified incoming direct messages into each scope's "received" store
    Capture {
        /// gocryptfs cipher directory
        cipher: PathBuf,
        /// Canonical, owner-only (0700) gocryptfs mount point with a private state/ directory
        mount: PathBuf,
        /// Private (0600) viewer config JSON inside MOUNT, relative to MOUNT or absolute
        config: PathBuf,
    },
}

const RETENTION_FAILED: &str =
    "Storage check or maintenance failed. Check mount, permissions, schema and space.";
const CAPTURE_FAILED: &str = "Cannot archive incoming messages. Check encrypted storage and scope.";

/// Runs one storage command and returns its exit code. Any failure prints only the generic
/// line (never paths, row content, keys or envelopes) and exits 1; `run` never returns when
/// the program starts.
pub fn run(command: StorageCommands) -> i32 {
    let failed = match command {
        StorageCommands::Capture { .. } => CAPTURE_FAILED,
        _ => RETENTION_FAILED,
    };
    execute(command).unwrap_or_else(|_| {
        eprintln!("{failed}");
        1
    })
}

fn execute(command: StorageCommands) -> Result<i32, StorageError> {
    match command {
        StorageCommands::Capacity { cipher, mount } => {
            waa_storage::enter(&cipher, &mount)?;
            let found = waa_storage::capacity(&mount)?;
            print_line(&format!(
                "{{\"free_bytes\": {}, \"total_bytes\": {}}}",
                found.free_bytes, found.total_bytes
            ))?;
            Ok(i32::from(found.is_low()))
        }
        StorageCommands::Run {
            cipher,
            mount,
            command,
        } => {
            let guard = waa_storage::enter(&cipher, &mount)?;
            let (program, args) = command.split_first().ok_or(StorageError)?;
            // `exec` only returns when the program could not be started.
            let _ = Command::new(program)
                .args(args)
                .current_dir(guard.mount())
                .env("TMPDIR", guard.state())
                .env("SQLITE_TMPDIR", guard.state())
                .exec();
            Err(StorageError)
        }
        StorageCommands::Prune {
            apply,
            cipher,
            mount,
            kind,
            file,
        } => {
            waa_storage::enter(&cipher, &mount)?;
            let kind = kind.parse()?;
            let expired = waa_storage::prune(&mount, kind, &file, apply, waa_storage::now())?;
            print_line(&format!("{{\"apply\": {apply}, \"expired\": {expired}}}"))?;
            Ok(0)
        }
        StorageCommands::Capture {
            cipher,
            mount,
            config,
        } => {
            waa_storage::enter(&cipher, &mount)?;
            waa_storage::capture_config(&mount, &config, waa_storage::now)?;
            Ok(0)
        }
    }
}

/// One stdout line, in the Python tool's `json.dumps` spacing; a write failure is a failure.
fn print_line(line: &str) -> Result<(), StorageError> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|_| StorageError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Cli {
        #[command(subcommand)]
        command: StorageCommands,
    }

    fn parse(args: &[&str]) -> Result<StorageCommands, clap::Error> {
        Cli::try_parse_from(std::iter::once("storage").chain(args.iter().copied()))
            .map(|cli| cli.command)
    }

    #[test]
    fn run_passes_everything_after_the_mount_to_the_program() {
        let Ok(StorageCommands::Run { command, .. }) =
            parse(&["run", "/c", "/m", "test", "-f", "history", "--apply", "--"])
        else {
            panic!("expected run");
        };
        assert_eq!(command, ["test", "-f", "history", "--apply", "--"]);
        let Ok(StorageCommands::Run { command, .. }) = parse(&["run", "/c", "/m", "-x"]) else {
            panic!("expected run");
        };
        assert_eq!(command, ["-x"]);
        assert!(parse(&["run", "/c", "/m"]).is_err());
    }

    #[test]
    fn prune_accepts_apply_anywhere_and_only_known_kinds() {
        for args in [
            &["prune", "--apply", "/c", "/m", "groups", "f"][..],
            &["prune", "/c", "/m", "--apply", "groups", "f"],
            &["prune", "/c", "/m", "groups", "f", "--apply"],
        ] {
            let Ok(StorageCommands::Prune { apply, kind, .. }) = parse(args) else {
                panic!("expected prune: {args:?}");
            };
            assert!(apply);
            assert_eq!(kind, "groups");
        }
        let Ok(StorageCommands::Prune { apply, .. }) = parse(&["prune", "/c", "/m", "audit", "f"])
        else {
            panic!("expected prune");
        };
        assert!(!apply);
        for kind in waa_storage::Kind::NAMES {
            assert!(parse(&["prune", "/c", "/m", kind, "f"]).is_ok(), "{kind}");
        }
        assert!(parse(&["prune", "/c", "/m", "all", "f"]).is_err());
    }
}
