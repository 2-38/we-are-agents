use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::error::CoreError;
use crate::validation::{expand_tilde, resolve_path};

pub const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
pub const UPSTREAM_LOCK_FILENAME: &str = "upstream.lock.json";
pub const EMBEDDED_UPSTREAM_LOCK: &str = include_str!("../../../upstream.lock.json");

#[derive(Debug, Deserialize)]
pub struct UpstreamLock {
    pub schema: u32,
    pub tools: BTreeMap<String, ToolSpec>,
}

#[derive(Debug, Deserialize)]
pub struct ToolSpec {
    pub repository: String,
    pub version: String,
    pub commit: String,
    pub assets: BTreeMap<String, AssetSpec>,
}

#[derive(Debug, Deserialize)]
pub struct AssetSpec {
    pub url: String,
    pub sha256: String,
}

/// Returns the pinned upstream target triple for the current host OS and architecture.
pub fn target() -> Result<&'static str, CoreError> {
    let arch = match env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        _ => {
            return Err(CoreError::bootstrap(
                "This bootstrap supports macOS and Linux on arm64 and x86_64.",
            ));
        }
    };
    let suffix = match env::consts::OS {
        "macos" => "apple-darwin",
        "linux" => "unknown-linux-musl",
        _ => {
            return Err(CoreError::bootstrap(
                "This bootstrap supports macOS and Linux on arm64 and x86_64.",
            ));
        }
    };
    match (arch, suffix) {
        ("aarch64", "apple-darwin") => Ok("aarch64-apple-darwin"),
        ("x86_64", "apple-darwin") => Ok("x86_64-apple-darwin"),
        ("aarch64", "unknown-linux-musl") => Ok("aarch64-unknown-linux-musl"),
        ("x86_64", "unknown-linux-musl") => Ok("x86_64-unknown-linux-musl"),
        _ => Err(CoreError::bootstrap(
            "This bootstrap supports macOS and Linux on arm64 and x86_64.",
        )),
    }
}

/// Finds the project or installation root directory containing `upstream.lock.json`,
/// falling back to `WAA_HOME` or `~/.local/share/we-are-agents`.
pub fn find_root() -> PathBuf {
    if let Ok(explicit) = env::var("WAA_ROOT")
        && !explicit.is_empty()
        && let Ok(resolved) = resolve_path(&expand_tilde(&explicit))
    {
        return resolved;
    }

    // 1. Installed release binary sitting next to upstream.lock.json.
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
        && exe_dir.join(UPSTREAM_LOCK_FILENAME).is_file()
        && let Ok(resolved) = resolve_path(exe_dir)
    {
        return resolved;
    }

    // 2. Current working directory or its ancestors (dev checkout).
    if let Ok(cwd) = env::current_dir() {
        for ancestor in cwd.ancestors() {
            if ancestor.join(UPSTREAM_LOCK_FILENAME).is_file() {
                if let Ok(resolved) = resolve_path(ancestor) {
                    return resolved;
                }
                return ancestor.to_path_buf();
            }
        }
    }

    // 3. Ancestors of the current executable (e.g. target/debug/waa invoked from /tmp).
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1) {
            if ancestor.join(UPSTREAM_LOCK_FILENAME).is_file() {
                if let Ok(resolved) = resolve_path(ancestor) {
                    return resolved;
                }
                return ancestor.to_path_buf();
            }
        }
    }

    // 4. Standalone binary fallback: WAA_HOME -> XDG_DATA_HOME/we-are-agents -> ~/.local/share/we-are-agents.
    if let Ok(home) = env::var("WAA_HOME")
        && !home.is_empty()
        && let Ok(resolved) = resolve_path(&expand_tilde(&home))
    {
        return resolved;
    }
    if let Ok(xdg) = env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
        && let Ok(resolved) = resolve_path(&expand_tilde(&xdg).join("we-are-agents"))
    {
        return resolved;
    }
    let fallback = expand_tilde("~/.local/share/we-are-agents");
    resolve_path(&fallback).unwrap_or(fallback)
}

/// Computes the default `--state` directory for `waa network`, matching Python `waa/cli.py`.
pub fn default_network_state(root: &Path) -> PathBuf {
    if let Ok(waa_home) = env::var("WAA_HOME")
        && !waa_home.is_empty()
    {
        let home =
            resolve_path(&expand_tilde(&waa_home)).unwrap_or_else(|_| PathBuf::from(waa_home));
        return home.join("state").join("network");
    }
    if root.parent().and_then(|p| p.file_name()) == Some(OsStr::new("releases"))
        && root.join("release.json").is_file()
        && let Some(install_home) = root.parent().and_then(|p| p.parent())
    {
        return install_home.join("state").join("network");
    }
    root.join(".local").join("network")
}

/// Verifies an archive's SHA-256 digest and safely extracts exactly one regular executable
/// file into memory, rejecting symlinks, path traversal, and files over 128 MiB.
pub fn checked_archive(
    data: &[u8],
    expected_digest: &str,
    executable: &str,
) -> Result<Vec<u8>, CoreError> {
    let actual_digest = hex::encode(Sha256::digest(data));
    if actual_digest != expected_digest {
        return Err(CoreError::bootstrap(format!(
            "Checksum mismatch for {executable}; nothing was installed."
        )));
    }

    let decoder = GzDecoder::new(Cursor::new(data));
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|_| CoreError::bootstrap(format!("Invalid archive for {executable}.")))?;

    let mut extracted: Option<Vec<u8>> = None;
    let mut match_count: usize = 0;

    for entry_result in entries {
        let entry = entry_result.map_err(|_| {
            CoreError::bootstrap(format!("Corrupt archive entry for {executable}."))
        })?;

        let entry_path = entry.path().map_err(|_| {
            CoreError::bootstrap(format!("Invalid entry path in {executable} archive."))
        })?;

        // Reject path traversal or absolute paths in archive entries.
        for component in entry_path.components() {
            match component {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(CoreError::bootstrap(format!(
                        "Archive contains unsafe path traversal for {executable}."
                    )));
                }
                Component::Normal(_) | Component::CurDir => {}
            }
        }

        if entry.header().entry_type().is_file()
            && entry_path.file_name() == Some(OsStr::new(executable))
        {
            match_count += 1;
            if match_count > 1 {
                return Err(CoreError::bootstrap(format!(
                    "Archive must contain exactly one regular {executable} binary."
                )));
            }
            let mut buf = Vec::new();
            entry
                .take((MAX_DOWNLOAD_BYTES as u64) + 1)
                .read_to_end(&mut buf)
                .map_err(|_| {
                    CoreError::bootstrap(format!("Failed reading {executable} from archive."))
                })?;
            if buf.len() > MAX_DOWNLOAD_BYTES {
                return Err(CoreError::bootstrap(format!(
                    "Extracted binary too large for {executable}."
                )));
            }
            extracted = Some(buf);
        }
    }

    match (match_count, extracted) {
        (1, Some(bytes)) => Ok(bytes),
        _ => Err(CoreError::bootstrap(format!(
            "Archive must contain exactly one regular {executable} binary."
        ))),
    }
}

/// Atomically writes `data` to `path` with POSIX `mode`, fsynced before rename.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<(), CoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::io("Target path has no parent directory"))?;
    fs::create_dir_all(parent).map_err(|_| CoreError::io("Cannot create parent directory"))?;

    let mut temp = tempfile::Builder::new()
        .prefix(".waa-")
        .tempfile_in(parent)
        .map_err(|_| CoreError::io("Cannot create temporary file for atomic write"))?;

    temp.write_all(data)
        .map_err(|_| CoreError::io("Failed writing temporary file"))?;
    temp.flush()
        .map_err(|_| CoreError::io("Failed flushing temporary file"))?;
    temp.as_file()
        .sync_all()
        .map_err(|_| CoreError::io("Failed syncing temporary file"))?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| CoreError::io("Failed setting file permissions"))?;

    temp.persist(path)
        .map_err(|_| CoreError::io("Failed atomically replacing target file"))?;
    Ok(())
}

/// Loads `upstream.lock.json` from `root` if present, otherwise uses the embedded lockfile.
pub fn load_lock(root: &Path) -> Result<UpstreamLock, CoreError> {
    let disk_lock = root.join(UPSTREAM_LOCK_FILENAME);
    let raw = if disk_lock.is_file() {
        fs::read_to_string(&disk_lock)
            .map_err(|_| CoreError::bootstrap("Cannot read upstream.lock.json"))?
    } else {
        EMBEDDED_UPSTREAM_LOCK.to_string()
    };
    let lock: UpstreamLock = serde_json::from_str(&raw)
        .map_err(|_| CoreError::bootstrap("Invalid upstream.lock.json"))?;
    if lock.schema != 1 {
        return Err(CoreError::bootstrap(
            "Unsupported upstream.lock.json schema version.",
        ));
    }
    Ok(lock)
}

fn download_https_bounded(url: &str, name: &str) -> Result<Vec<u8>, CoreError> {
    let parsed = url::Url::parse(url)
        .map_err(|_| CoreError::bootstrap(format!("Invalid download URL for {name}.")))?;
    if parsed.scheme() != "https" {
        return Err(CoreError::bootstrap(format!(
            "Upstream download URL for {name} must use HTTPS."
        )));
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent("we-are-agents-bootstrap/0.1")
        .build()
        .map_err(|_| CoreError::bootstrap("Cannot initialize HTTPS client for bootstrap."))?;

    let response = client
        .get(url)
        .send()
        .map_err(|_| CoreError::bootstrap(format!("Failed downloading {name}.")))?;
    if !response.status().is_success() {
        return Err(CoreError::bootstrap(format!(
            "Failed downloading {name} (HTTP {}).",
            response.status().as_u16()
        )));
    }

    let mut data = Vec::new();
    response
        .take((MAX_DOWNLOAD_BYTES as u64) + 1)
        .read_to_end(&mut data)
        .map_err(|_| CoreError::bootstrap(format!("Failed reading download stream for {name}.")))?;
    if data.len() > MAX_DOWNLOAD_BYTES {
        return Err(CoreError::bootstrap(format!(
            "Download too large for {name}."
        )));
    }
    Ok(data)
}

/// Ensures pinned `reason-network` and `iroh-relay` binaries are downloaded, SHA-256 verified,
/// and installed under `<root>/.tools/` matching Python `waa/bootstrap.py`.
pub fn ensure_tools(root: &Path) -> Result<BTreeMap<String, PathBuf>, CoreError> {
    let lock = load_lock(root)?;
    let selected = target()?;
    let mut tools = BTreeMap::new();

    for (name, spec) in &lock.tools {
        let asset = spec.assets.get(selected).ok_or_else(|| {
            CoreError::bootstrap(format!("No pinned asset for {name} on target {selected}."))
        })?;

        let cache = root
            .join(".tools")
            .join("downloads")
            .join(format!("{}.tar.gz", asset.sha256));

        let cached_hit = cache.is_file();
        let data = if cached_hit {
            fs::read(&cache).map_err(|_| {
                CoreError::bootstrap(format!("Cannot read cached archive for {name}."))
            })?
        } else {
            download_https_bounded(&asset.url, name)?
        };

        let binary = checked_archive(&data, &asset.sha256, name)?;
        if !cached_hit {
            atomic_write(&cache, &data, 0o600)?;
        }

        let destination = root
            .join(".tools")
            .join(name)
            .join(&spec.version)
            .join(name);
        let needs_write = match fs::read(&destination) {
            Ok(existing) => existing != binary,
            Err(_) => true,
        };
        if needs_write {
            atomic_write(&destination, &binary, 0o755)?;
        }
        tools.insert(name.clone(), destination);
    }

    Ok(tools)
}
