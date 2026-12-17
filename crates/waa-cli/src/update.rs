use super::print_json;
use clap::Subcommand;
use std::path::PathBuf;
use waa_update::{UpdateManager, generate_manifest, generate_release_descriptor};

#[derive(Debug, Subcommand)]
pub(super) enum UpdateCommands {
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

pub(super) fn run(command: UpdateCommands) -> Result<i32, String> {
    let manager =
        |home: Option<PathBuf>| UpdateManager::new(home.as_deref()).map_err(|e| e.to_string());
    let result = match command {
        UpdateCommands::Status { home } => manager(home)?.status(),
        UpdateCommands::Check { home } => manager(home)?.check(),
        UpdateCommands::Install { version, home } => manager(home)?.install(&version),
        UpdateCommands::Apply { version, home } => manager(home)?.apply(&version),
        UpdateCommands::Rollback { version, home } => manager(home)?.rollback(&version),
        UpdateCommands::Descriptor {
            version,
            commit,
            output,
        } => {
            let res = generate_release_descriptor(&version, &commit, &output)
                .map_err(|e| e.to_string())?;
            return print_json(&res);
        }
        UpdateCommands::Manifest {
            version,
            commit,
            assets_dir,
            output,
        } => {
            let res = generate_manifest(&version, &commit, &assets_dir, &output)
                .map_err(|e| e.to_string())?;
            return print_json(&res);
        }
    }
    .map_err(|e| e.to_string())?;
    print_json(&result)
}
