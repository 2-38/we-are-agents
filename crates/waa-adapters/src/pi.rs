use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use sha2::{Digest, Sha256};

use waa_core::NetworkClient;
use waa_core::bootstrap::{atomic_write, find_root};
use waa_core::validation::expand_tilde;
use waa_mailbox::{AdapterKind, AgentMailbox, MailboxBinding, MailboxError, serve_bridge};

pub const EMBEDDED_PI_EXTENSION_MJS: &str = include_str!("../../../integrations/pi/extension.mjs");
pub const EMBEDDED_PI_ADAPTER_MJS: &str = include_str!("../../../integrations/pi/adapter.mjs");

fn find_on_path(executable: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(executable);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

/// Resolves the Pi extension path: prefers the repository's `integrations/pi/extension.mjs`
/// if present, otherwise materializes the embedded `extension.mjs` & `adapter.mjs` into
/// a content-addressed cache directory so standalone single-binary installs work anywhere.
pub fn resolve_pi_extension_path() -> Result<PathBuf, MailboxError> {
    let root = find_root();
    let repo_ext = root.join("integrations").join("pi").join("extension.mjs");
    let repo_adapter = root.join("integrations").join("pi").join("adapter.mjs");
    if repo_ext.is_file() && repo_adapter.is_file() {
        return Ok(repo_ext);
    }

    let mut hasher = Sha256::new();
    hasher.update(EMBEDDED_PI_EXTENSION_MJS.as_bytes());
    hasher.update(b"\0");
    hasher.update(EMBEDDED_PI_ADAPTER_MJS.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let short = &digest[..16];

    let cache_base = if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        expand_tilde(&xdg)
            .join("we-are-agents")
            .join("pi")
            .join(short)
    } else {
        expand_tilde("~/.cache/we-are-agents/pi").join(short)
    };

    let ext_path = cache_base.join("extension.mjs");
    let adapter_path = cache_base.join("adapter.mjs");

    if fs::read(&ext_path).ok().as_deref() != Some(EMBEDDED_PI_EXTENSION_MJS.as_bytes()) {
        atomic_write(&ext_path, EMBEDDED_PI_EXTENSION_MJS.as_bytes(), 0o644)
            .map_err(|_| MailboxError::msg("Cannot materialize embedded Pi extension"))?;
    }
    if fs::read(&adapter_path).ok().as_deref() != Some(EMBEDDED_PI_ADAPTER_MJS.as_bytes()) {
        atomic_write(&adapter_path, EMBEDDED_PI_ADAPTER_MJS.as_bytes(), 0o644)
            .map_err(|_| MailboxError::msg("Cannot materialize embedded Pi adapter"))?;
    }

    Ok(ext_path)
}

/// Runs the JSONL stdio bridge for one Pi session (`waa pi bridge`).
pub fn run_bridge(binding_path: &Path, session: &str) -> Result<(), MailboxError> {
    let binding = MailboxBinding::load(binding_path, "Pi")?;
    let reason = NetworkClient::connect(&binding.network_state)?;
    let mailbox = AgentMailbox::new(binding, session, reason, AdapterKind::Pi)?;
    mailbox.register()?;
    serve_bridge(&mailbox)
}

/// Launches the installed `pi` CLI with the We Are Agents extension and
/// `WAA_PI_BRIDGE_ARGV` pointing back to this Rust `waa` executable (`waa pi run`).
pub fn run_pi(binding_path: &Path, forwarded_args: &[String]) -> Result<i32, MailboxError> {
    let binding = MailboxBinding::load(binding_path, "Pi")?;
    let executable = find_on_path("pi").ok_or_else(|| {
        MailboxError::msg("Pi must already be installed; no global install is performed")
    })?;
    let extension = resolve_pi_extension_path()?;
    let waa_exe = env::current_exe()
        .map_err(|_| MailboxError::msg("Cannot determine current waa executable path"))?;

    let bridge_argv = json!([
        waa_exe.to_string_lossy(),
        "pi",
        "bridge",
        "--binding",
        binding.path.to_string_lossy(),
    ]);

    let status = Command::new(&executable)
        .arg("--extension")
        .arg(&extension)
        .args(forwarded_args)
        .current_dir(&binding.workspace)
        .env("WAA_PI_BINDING", &binding.path)
        .env("WAA_PI_BRIDGE_ARGV", bridge_argv.to_string())
        .status()
        .map_err(|_| MailboxError::msg("Failed launching installed Pi executable"))?;

    Ok(status.code().unwrap_or(1))
}
