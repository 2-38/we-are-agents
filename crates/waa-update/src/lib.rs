use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Cursor, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tar::Archive;
use thiserror::Error;
use uuid::Uuid;

use waa_core::bootstrap::{EMBEDDED_UPSTREAM_LOCK, UpstreamLock, atomic_write, target};
use waa_core::validation::{expand_tilde, resolve_path};

pub const REPOSITORY: &str = "kandotrun/we-are-agents";
pub const MANIFEST_FILENAME: &str = "release-manifest.json";
pub const MANIFEST_SCHEMA: u32 = 2;
pub const STATE_FORMAT_VERSION: u32 = 1;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_EXPANDED_BYTES: usize = 256 * 1024 * 1024;

pub const RELEASE_TARGETS: &[&str] = &[
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
];

const FORBIDDEN_PARTS: &[&str] = &[
    ".git",
    ".tools",
    ".local",
    "private",
    ".venv",
    "__pycache__",
];
const REQUIRED_FILES: &[&str] = &["waa", "release.json", "upstream.lock.json"];

#[derive(Debug, Error)]
#[error("{0}")]
pub struct UpdateError(pub String);

impl UpdateError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compatibility {
    pub state_format: u32,
    pub reason_network: String,
    pub iroh_relay: String,
    pub adapters: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseDescriptor {
    pub schema: u32,
    pub version: String,
    pub tag: String,
    pub repository: String,
    pub source_commit: String,
    pub compatibility: Compatibility,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetAsset {
    pub archive: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema: u32,
    pub version: String,
    pub tag: String,
    pub repository: String,
    pub source_commit: String,
    pub compatibility: Compatibility,
    pub assets: BTreeMap<String, TargetAsset>,
}

impl ReleaseManifest {
    pub fn descriptor(&self) -> ReleaseDescriptor {
        ReleaseDescriptor {
            schema: self.schema,
            version: self.version.clone(),
            tag: self.tag.clone(),
            repository: self.repository.clone(),
            source_commit: self.source_commit.clone(),
            compatibility: self.compatibility.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstalledReceipt {
    manifest: ReleaseManifest,
    target: String,
    payload_sha256: BTreeMap<String, String>,
}

pub fn parse_version_tuple(raw: &str) -> Result<(u64, u64, u64), UpdateError> {
    if raw.len() > 64 {
        return Err(UpdateError::new(
            "Use an explicit stable version such as 0.3.0",
        ));
    }
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 3 {
        return Err(UpdateError::new(
            "Use an explicit stable version such as 0.3.0",
        ));
    }
    let mut nums = [0u64; 3];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(UpdateError::new(
                "Use an explicit stable version such as 0.3.0",
            ));
        }
        nums[idx] = part
            .parse::<u64>()
            .map_err(|_| UpdateError::new("Use an explicit stable version such as 0.3.0"))?;
    }
    Ok((nums[0], nums[1], nums[2]))
}

fn is_lower_hex_len(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_descriptor(
    desc: &ReleaseDescriptor,
    expected_version: Option<&str>,
) -> Result<(), UpdateError> {
    let reject =
        || UpdateError::new("Release descriptor does not match the supported format or repository");
    if desc.schema != MANIFEST_SCHEMA {
        return Err(reject());
    }
    parse_version_tuple(&desc.version).map_err(|_| reject())?;
    if let Some(exp) = expected_version
        && desc.version != exp
    {
        return Err(reject());
    }
    if desc.tag != format!("v{}", desc.version)
        || desc.repository != REPOSITORY
        || !is_lower_hex_len(&desc.source_commit, 40)
    {
        return Err(reject());
    }
    if desc.compatibility.state_format < 1 {
        return Err(reject());
    }
    for tool_ver in [
        &desc.compatibility.reason_network,
        &desc.compatibility.iroh_relay,
    ] {
        let stripped = tool_ver.strip_prefix('v').ok_or_else(reject)?;
        parse_version_tuple(stripped).map_err(|_| reject())?;
    }
    for (adapter, versions) in &desc.compatibility.adapters {
        if adapter.is_empty() || versions.is_empty() {
            return Err(reject());
        }
        for ver in versions {
            parse_version_tuple(ver).map_err(|_| reject())?;
        }
    }
    Ok(())
}

pub fn validate_manifest(
    manifest: &ReleaseManifest,
    expected_version: &str,
) -> Result<(), UpdateError> {
    validate_descriptor(&manifest.descriptor(), Some(expected_version))?;
    if manifest.assets.is_empty() {
        return Err(UpdateError::new(
            "Release manifest must name at least one target archive",
        ));
    }
    for (triple, asset) in &manifest.assets {
        if !RELEASE_TARGETS.contains(&triple.as_str()) {
            return Err(UpdateError::new(format!(
                "Unsupported target triple '{triple}' in release manifest"
            )));
        }
        let expected_archive = format!("waa-v{}-{triple}.tar.gz", manifest.version);
        if asset.archive != expected_archive
            || !is_lower_hex_len(&asset.sha256, 64)
            || asset.size == 0
            || asset.size > MAX_ARCHIVE_BYTES as u64
        {
            return Err(UpdateError::new("Invalid release asset digest or size"));
        }
    }
    Ok(())
}

pub fn default_home() -> PathBuf {
    if let Ok(explicit) = env::var("WAA_HOME")
        && !explicit.is_empty()
    {
        let expanded = expand_tilde(&explicit);
        return resolve_path(&expanded).unwrap_or(expanded);
    }
    let base = if let Ok(xdg) = env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        expand_tilde(&xdg)
    } else {
        expand_tilde("~/.local/share")
    };
    let combined = base.join("we-are-agents");
    resolve_path(&combined).unwrap_or(combined)
}

fn current_uid() -> u32 {
    // SAFETY: getuid() is always safe.
    unsafe { libc::getuid() }
}

fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, UpdateError> {
    let reject =
        || UpdateError::new("Cannot read a complete regular release file within its size limit");
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| reject())?;
    let meta = file.metadata().map_err(|_| reject())?;
    let mode = meta.mode();
    if (mode & libc::S_IFMT) != libc::S_IFREG || meta.len() > max_bytes as u64 {
        return Err(reject());
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|_| reject())?;
    if buf.len() > max_bytes {
        return Err(reject());
    }
    Ok(buf)
}

/// Safely extracts a verified single-binary release tar.gz archive in memory,
/// rejecting symlinks, path traversal, forbidden paths, missing required files,
/// and mismatched `release.json`.
fn unpack_release_archive(
    raw: &[u8],
    manifest: &ReleaseManifest,
) -> Result<Vec<(String, Vec<u8>, u32)>, UpdateError> {
    let reject = || {
        UpdateError::new("Release archive has unsafe paths, missing files, or mismatched metadata")
    };
    let root_prefix = format!("waa-v{}", manifest.version);
    let decoder = GzDecoder::new(Cursor::new(raw));
    let mut archive = Archive::new(decoder);
    let entries = archive.entries().map_err(|_| reject())?;

    let mut files: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut expanded: usize = 0;

    for (idx, entry_res) in entries.enumerate() {
        if idx >= 10_000 {
            return Err(reject());
        }
        let mut entry = entry_res.map_err(|_| reject())?;
        let entry_path = entry.path().map_err(|_| reject())?.into_owned();
        let path_str = entry_path.to_string_lossy();
        if path_str.len() > 1024 || path_str.contains('\\') {
            return Err(reject());
        }

        let mut comps = Vec::new();
        for comp in entry_path.components() {
            match comp {
                Component::Normal(part) => comps.push(part.to_string_lossy().into_owned()),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(reject());
                }
            }
        }
        if comps.is_empty() || comps[0] != root_prefix {
            return Err(reject());
        }
        let normalized = comps.join("/");
        if !seen.insert(normalized) {
            return Err(reject());
        }

        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() && !entry_type.is_dir() {
            return Err(reject());
        }

        let relative = &comps[1..];
        if relative.is_empty() {
            if entry_type.is_dir() {
                continue;
            }
            return Err(reject());
        }
        if relative
            .iter()
            .any(|p| FORBIDDEN_PARTS.contains(&p.as_str()) || p.starts_with(".waa-"))
        {
            return Err(reject());
        }
        if entry_type.is_dir() {
            continue;
        }

        let size = entry.header().size().map_err(|_| reject())? as usize;
        expanded = expanded.saturating_add(size);
        if expanded > MAX_EXPANDED_BYTES {
            return Err(reject());
        }
        let mut body = Vec::with_capacity(size.min(1024 * 1024));
        entry
            .by_ref()
            .take((size as u64) + 1)
            .read_to_end(&mut body)
            .map_err(|_| reject())?;
        if body.len() != size {
            return Err(reject());
        }

        let raw_mode = entry.header().mode().unwrap_or(0o644);
        let rel_path = relative.join("/");
        let mode = if rel_path == "waa" || (raw_mode & 0o111) != 0 {
            0o755
        } else {
            0o644
        };
        files.push((rel_path, body, mode));
    }

    let file_map: BTreeMap<&str, &[u8]> = files
        .iter()
        .map(|(name, body, _)| (name.as_str(), body.as_slice()))
        .collect();
    for req in REQUIRED_FILES {
        if !file_map.contains_key(req) {
            return Err(reject());
        }
    }

    let desc: ReleaseDescriptor =
        serde_json::from_slice(file_map["release.json"]).map_err(|_| reject())?;
    validate_descriptor(&desc, Some(&manifest.version)).map_err(|_| reject())?;
    if desc != manifest.descriptor() {
        return Err(reject());
    }

    Ok(files)
}

/// Command runner trait for `gh` and prepared `waa` verification (injectable in unit tests).
pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        argv: &[String],
        cwd: Option<&Path>,
        env_overrides: &[(String, String)],
    ) -> Result<String, UpdateError>;
}

pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(
        &self,
        argv: &[String],
        cwd: Option<&Path>,
        env_overrides: &[(String, String)],
    ) -> Result<String, UpdateError> {
        let Some((program, args)) = argv.split_first() else {
            return Err(UpdateError::new("Empty command"));
        };
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for (k, v) in env_overrides {
            cmd.env(k, v);
        }
        let output = cmd.output().map_err(|_| {
            UpdateError::new(
                "Release command failed; install current gh and inspect the command locally; remote output omitted",
            )
        })?;
        if !output.status.success() {
            return Err(UpdateError::new(
                "Release command failed; install current gh and inspect the command locally; remote output omitted",
            ));
        }
        String::from_utf8(output.stdout)
            .map_err(|_| UpdateError::new("Release command returned non-UTF-8 output"))
    }
}

struct FlockGuard(File);

impl Drop for FlockGuard {
    fn drop(&mut self) {
        // SAFETY: fd is owned by self.0 and valid until drop finishes.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn shell_quote(s: &str) -> String {
    let mut out = String::from("'");
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub struct UpdateManager<R: CommandRunner = SystemRunner> {
    home: PathBuf,
    runner: R,
    host_target: String,
}

impl UpdateManager<SystemRunner> {
    pub fn new(home: Option<&Path>) -> Result<Self, UpdateError> {
        let host = target().map_err(|e| UpdateError::new(e.to_string()))?;
        Self::with_runner(home, SystemRunner, host)
    }
}

impl<R: CommandRunner> UpdateManager<R> {
    pub fn with_runner(
        home: Option<&Path>,
        runner: R,
        host_target: &str,
    ) -> Result<Self, UpdateError> {
        let resolved = match home {
            Some(p) => resolve_path(&expand_tilde(&p.to_string_lossy()))
                .map_err(|_| UpdateError::new("Invalid installation home path"))?,
            None => default_home(),
        };
        if resolved.parent().is_none() {
            return Err(UpdateError::new(
                "Choose a dedicated installation directory",
            ));
        }
        if !RELEASE_TARGETS.contains(&host_target) {
            return Err(UpdateError::new(format!(
                "Unsupported release target '{host_target}'"
            )));
        }
        Ok(Self {
            home: resolved,
            runner,
            host_target: host_target.to_string(),
        })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    fn ensure_layout(&self) -> Result<(), UpdateError> {
        let dirs = [
            self.home.clone(),
            self.home.join("bin"),
            self.home.join("releases"),
            self.home.join("config"),
            self.home.join("state"),
            self.home.join("workspace"),
        ];
        for dir in &dirs {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|_| {
                    UpdateError::new("Installation directories must be owned, private directories")
                })?;
            let meta = fs::symlink_metadata(dir).map_err(|_| {
                UpdateError::new("Installation directories must be owned, private directories")
            })?;
            let mode = meta.mode();
            if (mode & libc::S_IFMT) != libc::S_IFDIR
                || meta.uid() != current_uid()
                || (mode & 0o077) != 0
            {
                return Err(UpdateError::new(
                    "Installation directories must be owned, private directories",
                ));
            }
        }
        Ok(())
    }

    fn acquire_lock(&self) -> Result<FlockGuard, UpdateError> {
        self.ensure_layout()?;
        let lock_path = self.home.join("update.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|_| UpdateError::new("Cannot lock the private installation directory"))?;
        let meta = file
            .metadata()
            .map_err(|_| UpdateError::new("Cannot lock the private installation directory"))?;
        let mode = meta.mode();
        if (mode & libc::S_IFMT) != libc::S_IFREG
            || meta.uid() != current_uid()
            || (mode & 0o077) != 0
        {
            return Err(UpdateError::new(
                "Update lock must be an owned private file",
            ));
        }
        // SAFETY: file descriptor is open and valid.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(UpdateError::new(
                "Another installation or update is in progress",
            ));
        }
        Ok(FlockGuard(file))
    }

    fn pointer(&self, name: &str) -> Result<Option<String>, UpdateError> {
        let path = self.home.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(UpdateError::new(
                    "Installation pointers must be managed symlinks",
                ));
            }
        };
        if !meta.file_type().is_symlink() {
            return Err(UpdateError::new(
                "Installation pointers must be managed symlinks",
            ));
        }
        let target_path = fs::canonicalize(&path).map_err(|_| {
            UpdateError::new("Installation pointer is outside the release directory")
        })?;
        let releases_dir = fs::canonicalize(self.home.join("releases"))
            .unwrap_or_else(|_| self.home.join("releases"));
        if target_path.parent() != Some(releases_dir.as_path()) {
            return Err(UpdateError::new(
                "Installation pointer is outside the release directory",
            ));
        }
        let version = target_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| UpdateError::new("Installation pointer has invalid version name"))?;
        parse_version_tuple(version)?;
        Ok(Some(version.to_string()))
    }

    fn verify_installed(&self, version: &str) -> Result<ReleaseManifest, UpdateError> {
        parse_version_tuple(version)?;
        let dir = self.home.join("releases").join(version);
        let meta = fs::symlink_metadata(&dir).map_err(|_| {
            UpdateError::new("Requested version is not a completed local installation")
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(UpdateError::new(
                "Requested version is not a completed local installation",
            ));
        }

        let receipt_raw =
            read_regular_bounded(&dir.join(".waa-installed.json"), MAX_MANIFEST_BYTES * 16)
                .map_err(|_| UpdateError::new("Invalid installed-release receipt"))?;
        let receipt: InstalledReceipt = serde_json::from_slice(&receipt_raw)
            .map_err(|_| UpdateError::new("Invalid installed-release receipt"))?;
        validate_manifest(&receipt.manifest, version)?;

        for req in REQUIRED_FILES {
            if !receipt.payload_sha256.contains_key(*req) {
                return Err(UpdateError::new("Invalid installed payload receipt"));
            }
        }
        for (name, expected_digest) in &receipt.payload_sha256 {
            let rel = Path::new(name);
            if rel.is_absolute()
                || rel.components().any(|c| {
                    matches!(
                        c,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    )
                })
                || !is_lower_hex_len(expected_digest, 64)
            {
                return Err(UpdateError::new(
                    "Installed release payload changed; leave the current version running",
                ));
            }
            let bytes = read_regular_bounded(&dir.join(rel), MAX_EXPANDED_BYTES).map_err(|_| {
                UpdateError::new(
                    "Installed release payload changed; leave the current version running",
                )
            })?;
            let actual = hex::encode(Sha256::digest(&bytes));
            if actual != *expected_digest {
                return Err(UpdateError::new(
                    "Installed release payload changed; leave the current version running",
                ));
            }
        }

        let desc_bytes = read_regular_bounded(&dir.join("release.json"), MAX_MANIFEST_BYTES)
            .map_err(|_| {
                UpdateError::new("Installed descriptor does not match its verified receipt")
            })?;
        let desc: ReleaseDescriptor = serde_json::from_slice(&desc_bytes).map_err(|_| {
            UpdateError::new("Installed descriptor does not match its verified receipt")
        })?;
        if desc != receipt.manifest.descriptor() {
            return Err(UpdateError::new(
                "Installed descriptor does not match its verified receipt",
            ));
        }

        let exe = dir.join("waa");
        let exe_meta = fs::symlink_metadata(&exe)
            .map_err(|_| UpdateError::new("Installed version is missing its executable"))?;
        if !exe_meta.is_file() || (exe_meta.permissions().mode() & 0o111) == 0 {
            return Err(UpdateError::new(
                "Installed version is missing its executable",
            ));
        }

        Ok(receipt.manifest)
    }

    fn compatible(first: &ReleaseManifest, second: &ReleaseManifest) -> bool {
        first.compatibility.state_format == second.compatibility.state_format
            && first.compatibility.reason_network == second.compatibility.reason_network
    }

    fn fetch_latest_version(&self) -> Result<String, UpdateError> {
        let stdout = self.runner.run(
            &[
                "gh".into(),
                "release".into(),
                "view".into(),
                "--repo".into(),
                REPOSITORY.into(),
                "--json".into(),
                "tagName,isDraft,isPrerelease".into(),
            ],
            None,
            &[],
        )?;
        let val: Value = serde_json::from_str(&stdout)
            .map_err(|_| UpdateError::new("Latest release is not a published stable version"))?;
        let tag = val
            .get("tagName")
            .and_then(Value::as_str)
            .ok_or_else(|| UpdateError::new("Latest release is not a published stable version"))?;
        if val.get("isDraft").and_then(Value::as_bool) != Some(false)
            || val.get("isPrerelease").and_then(Value::as_bool) != Some(false)
        {
            return Err(UpdateError::new(
                "Latest release is not a published stable version",
            ));
        }
        let ver = tag
            .strip_prefix('v')
            .ok_or_else(|| UpdateError::new("Latest release is not a published stable version"))?;
        parse_version_tuple(ver)?;
        Ok(ver.to_string())
    }

    fn fetch_manifest(
        &self,
        version: &str,
        download_dir: &Path,
    ) -> Result<ReleaseManifest, UpdateError> {
        parse_version_tuple(version)?;
        let tag = format!("v{version}");
        self.runner.run(
            &[
                "gh".into(),
                "release".into(),
                "verify".into(),
                tag.clone(),
                "--repo".into(),
                REPOSITORY.into(),
            ],
            None,
            &[],
        )?;
        self.runner.run(
            &[
                "gh".into(),
                "release".into(),
                "download".into(),
                tag.clone(),
                "--repo".into(),
                REPOSITORY.into(),
                "--pattern".into(),
                MANIFEST_FILENAME.into(),
                "--dir".into(),
                download_dir.to_string_lossy().into_owned(),
            ],
            None,
            &[],
        )?;
        let manifest_path = download_dir.join(MANIFEST_FILENAME);
        self.runner.run(
            &[
                "gh".into(),
                "release".into(),
                "verify-asset".into(),
                tag,
                manifest_path.to_string_lossy().into_owned(),
                "--repo".into(),
                REPOSITORY.into(),
            ],
            None,
            &[],
        )?;
        let raw = read_regular_bounded(&manifest_path, MAX_MANIFEST_BYTES)?;
        let manifest: ReleaseManifest = serde_json::from_slice(&raw)
            .map_err(|_| UpdateError::new("Invalid release manifest"))?;
        validate_manifest(&manifest, version)?;
        Ok(manifest)
    }

    fn verify_staged_binary(&self, dir: &Path, version: &str) -> Result<(), UpdateError> {
        let exe = dir.join("waa");
        let exe_meta = fs::symlink_metadata(&exe)
            .map_err(|_| UpdateError::new("Prepared release did not create its executable"))?;
        if !exe_meta.is_file() || (exe_meta.permissions().mode() & 0o111) == 0 {
            return Err(UpdateError::new(
                "Prepared release did not create its executable",
            ));
        }

        let env_overrides = vec![
            ("WAA_HOME".into(), self.home.to_string_lossy().into_owned()),
            ("WAA_NO_UPDATE_CHECK".into(), "1".into()),
        ];

        let ver_out = self.runner.run(
            &[exe.to_string_lossy().into_owned(), "--version".into()],
            Some(dir),
            &env_overrides,
        )?;
        let ver_trimmed = ver_out.trim();
        let reported = ver_trimmed.strip_prefix("waa ").unwrap_or(ver_trimmed);
        if reported != version {
            return Err(UpdateError::new(
                "Prepared executable reports a different release version",
            ));
        }

        self.runner.run(
            &[exe.to_string_lossy().into_owned(), "bootstrap".into()],
            Some(dir),
            &env_overrides,
        )?;
        let smoke_out = self.runner.run(
            &[exe.to_string_lossy().into_owned(), "smoke".into()],
            Some(dir),
            &env_overrides,
        )?;
        let smoke: Value = serde_json::from_str(&smoke_out).map_err(|_| {
            UpdateError::new("Prepared release did not pass its isolated transport check")
        })?;
        if smoke.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(UpdateError::new(
                "Prepared release did not pass its isolated transport check",
            ));
        }
        Ok(())
    }

    fn stage(
        &self,
        version: &str,
        active: Option<&ReleaseManifest>,
    ) -> Result<ReleaseManifest, UpdateError> {
        let dir = self.home.join("releases").join(version);
        if dir.symlink_metadata().is_ok() {
            let metadata = self.verify_installed(version)?;
            if let Some(cur) = active
                && !Self::compatible(cur, &metadata)
            {
                return Err(UpdateError::new(
                    "This release changes state or engine compatibility; a reviewed migration is required",
                ));
            }
            self.verify_staged_binary(&dir, version)?;
            return Ok(metadata);
        }

        let download_tmp = tempfile::Builder::new()
            .prefix("waa-release-download-")
            .tempdir_in(&self.home)
            .map_err(|_| UpdateError::new("Cannot create temporary download directory"))?;

        let metadata = self.fetch_manifest(version, download_tmp.path())?;
        if let Some(cur) = active
            && !Self::compatible(cur, &metadata)
        {
            return Err(UpdateError::new(
                "This release changes state or engine compatibility; a reviewed migration is required",
            ));
        }

        let asset = metadata.assets.get(&self.host_target).ok_or_else(|| {
            UpdateError::new(format!(
                "Release {} does not provide a prebuilt binary for target {}",
                version, self.host_target
            ))
        })?;

        let tag = format!("v{version}");
        self.runner.run(
            &[
                "gh".into(),
                "release".into(),
                "download".into(),
                tag.clone(),
                "--repo".into(),
                REPOSITORY.into(),
                "--pattern".into(),
                asset.archive.clone(),
                "--dir".into(),
                download_tmp.path().to_string_lossy().into_owned(),
            ],
            None,
            &[],
        )?;
        let archive_path = download_tmp.path().join(&asset.archive);
        self.runner.run(
            &[
                "gh".into(),
                "release".into(),
                "verify-asset".into(),
                tag,
                archive_path.to_string_lossy().into_owned(),
                "--repo".into(),
                REPOSITORY.into(),
            ],
            None,
            &[],
        )?;

        let raw = read_regular_bounded(&archive_path, MAX_ARCHIVE_BYTES)?;
        let actual_sha = hex::encode(Sha256::digest(&raw));
        if raw.len() as u64 != asset.size || actual_sha != asset.sha256 {
            return Err(UpdateError::new(
                "Release archive digest or size does not match its verified manifest",
            ));
        }

        let payload = unpack_release_archive(&raw, &metadata)?;
        drop(download_tmp);

        DirBuilder::new().mode(0o700).create(&dir).map_err(|_| {
            UpdateError::new("Candidate release directory already exists or cannot be created")
        })?;

        let stage_result = (|| -> Result<(), UpdateError> {
            let mut hashes = BTreeMap::new();
            for (name, body, mode) in payload {
                let target_path = dir.join(&name);
                if let Some(parent) = target_path.parent() {
                    DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)
                        .map_err(|_| UpdateError::new("Cannot create release payload directory"))?;
                }
                atomic_write(&target_path, &body, mode)
                    .map_err(|_| UpdateError::new("Cannot write staged release file"))?;
                hashes.insert(name, hex::encode(Sha256::digest(&body)));
            }
            self.verify_staged_binary(&dir, version)?;
            let receipt = InstalledReceipt {
                manifest: metadata.clone(),
                target: self.host_target.clone(),
                payload_sha256: hashes,
            };
            let mut encoded = serde_json::to_vec_pretty(&receipt)
                .map_err(|_| UpdateError::new("Cannot encode installation receipt"))?;
            encoded.push(b'\n');
            atomic_write(&dir.join(".waa-installed.json"), &encoded, 0o600)
                .map_err(|_| UpdateError::new("Cannot write installation receipt"))?;
            Ok(())
        })();

        if let Err(err) = stage_result {
            let _ = fs::remove_dir_all(&dir);
            return Err(err);
        }

        Ok(metadata)
    }

    fn activate(&self, version: &str, previous: Option<&str>) -> Result<(), UpdateError> {
        let _ = self.pointer("previous")?;
        let launcher = self.home.join("bin").join("waa");
        if launcher.symlink_metadata().is_ok() {
            let existing = read_regular_bounded(&launcher, 64 * 1024)?;
            if !existing.starts_with(b"#!/bin/sh\n# Managed by We Are Agents\n") {
                return Err(UpdateError::new(
                    "Existing launcher is not managed by We Are Agents",
                ));
            }
        }
        let current_bin = self.home.join("current").join("waa");
        let launcher_script = format!(
            "#!/bin/sh\n# Managed by We Are Agents\nexport WAA_HOME={}\nexec {} \"$@\"\n",
            shell_quote(&self.home.to_string_lossy()),
            shell_quote(&current_bin.to_string_lossy()),
        );
        atomic_write(&launcher, launcher_script.as_bytes(), 0o755)
            .map_err(|_| UpdateError::new("Cannot write managed launcher script"))?;

        for (link_name, target_ver) in [("previous", previous), ("current", Some(version))] {
            let Some(ver) = target_ver else {
                continue;
            };
            let temp_link = self
                .home
                .join(format!(".waa-link-{}", Uuid::new_v4().simple()));
            let rel_target = Path::new("releases").join(ver);
            symlink(&rel_target, &temp_link)
                .map_err(|_| UpdateError::new("Cannot create temporary activation symlink"))?;
            if fs::rename(&temp_link, self.home.join(link_name)).is_err() {
                let _ = fs::remove_file(&temp_link);
                return Err(UpdateError::new("Cannot atomically update release pointer"));
            }
        }

        Ok(())
    }

    pub fn status(&self) -> Result<Value, UpdateError> {
        let current = self.pointer("current")?;
        if let Some(ref cur) = current {
            let _ = self.verify_installed(cur)?;
        }
        let previous = self.pointer("previous")?;

        let mut versions: Vec<String> = Vec::new();
        let releases_dir = self.home.join("releases");
        if releases_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&releases_dir)
        {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if parse_version_tuple(&name).is_ok()
                    && entry.path().join(".waa-installed.json").is_file()
                {
                    versions.push(name);
                }
            }
        }
        versions.sort_by_key(|v| parse_version_tuple(v).unwrap_or((0, 0, 0)));

        Ok(json!({
            "installed": current.is_some(),
            "current_version": current,
            "previous_version": previous,
            "installed_versions": versions,
            "target": self.host_target,
            "home": self.home.to_string_lossy(),
            "config": self.home.join("config").to_string_lossy(),
            "state": self.home.join("state").to_string_lossy(),
            "workspace": self.home.join("workspace").to_string_lossy(),
            "launcher": self.home.join("bin/waa").to_string_lossy(),
        }))
    }

    pub fn check(&self) -> Result<Value, UpdateError> {
        let current = self.pointer("current")?;
        let active = match &current {
            Some(ver) => Some(self.verify_installed(ver)?),
            None => None,
        };
        let latest = self.fetch_latest_version()?;
        let tmp = tempfile::Builder::new()
            .prefix("waa-release-check-")
            .tempdir()
            .map_err(|_| UpdateError::new("Cannot create temporary check directory"))?;
        let metadata = self.fetch_manifest(&latest, tmp.path())?;
        let compatible = active
            .as_ref()
            .is_none_or(|cur| Self::compatible(cur, &metadata));
        let update_available = match &current {
            Some(cur) => parse_version_tuple(&latest)? > parse_version_tuple(cur)?,
            None => false,
        };
        Ok(json!({
            "current_version": current,
            "latest_version": latest,
            "update_available": update_available,
            "compatible": compatible,
            "compatibility": metadata.compatibility,
            "repository": REPOSITORY,
            "automatic_apply": false,
        }))
    }

    pub fn install(&self, version: &str) -> Result<Value, UpdateError> {
        parse_version_tuple(version)?;
        let _lock = self.acquire_lock()?;
        if self.pointer("current")?.is_some() {
            return Err(UpdateError::new(
                "An active installation already exists; use apply for an update",
            ));
        }
        self.stage(version, None)?;
        self.activate(version, None)?;
        let mut st = self.status()?;
        st["action"] = Value::from("installed");
        st["restart_required"] = Value::Bool(false);
        Ok(st)
    }

    pub fn apply(&self, version: &str) -> Result<Value, UpdateError> {
        parse_version_tuple(version)?;
        let _lock = self.acquire_lock()?;
        let current = self.pointer("current")?.ok_or_else(|| {
            UpdateError::new("Install an explicit first version before applying updates")
        })?;
        let active = self.verify_installed(&current)?;
        if parse_version_tuple(version)? < parse_version_tuple(&current)? {
            return Err(UpdateError::new(
                "Use rollback to select an older installed version",
            ));
        }
        if current == version {
            let mut st = self.status()?;
            st["action"] = Value::from("already_current");
            st["restart_required"] = Value::Bool(false);
            return Ok(st);
        }
        self.stage(version, Some(&active))?;
        self.activate(version, Some(&current))?;
        let mut st = self.status()?;
        st["action"] = Value::from("updated");
        st["restart_required"] = Value::Bool(true);
        st["notice"] = Value::from(
            "Restart owned adapter processes; read messages again before acknowledging them.",
        );
        Ok(st)
    }

    pub fn rollback(&self, version: &str) -> Result<Value, UpdateError> {
        parse_version_tuple(version)?;
        let _lock = self.acquire_lock()?;
        let current = self.pointer("current")?.ok_or_else(|| {
            UpdateError::new("Rollback requires an older completed local installation")
        })?;
        if parse_version_tuple(version)? >= parse_version_tuple(&current)? {
            return Err(UpdateError::new(
                "Rollback requires an older completed local installation",
            ));
        }
        let active = self.verify_installed(&current)?;
        let target_meta = self.verify_installed(version)?;
        if !Self::compatible(&active, &target_meta) {
            return Err(UpdateError::new(
                "Rollback changes state or engine compatibility; leave the current version running",
            ));
        }
        self.verify_staged_binary(&self.home.join("releases").join(version), version)?;
        self.activate(version, Some(&current))?;
        let mut st = self.status()?;
        st["action"] = Value::from("rolled_back");
        st["restart_required"] = Value::Bool(true);
        st["notice"] = Value::from(
            "Code only was switched. Keys, registry, unread mail and journals were not restored.",
        );
        Ok(st)
    }
}

/// Generates `release-manifest.json` (`schema: 2`) from prebuilt `waa-v<ver>-<target>.tar.gz`
/// archives inside `assets_dir` for CI and release workflows.
pub fn generate_manifest(
    version: &str,
    source_commit: &str,
    assets_dir: &Path,
    output_path: &Path,
) -> Result<ReleaseManifest, UpdateError> {
    parse_version_tuple(version)?;
    if !is_lower_hex_len(source_commit, 40) {
        return Err(UpdateError::new(
            "source_commit must be a 40-character lowercase hex Git SHA",
        ));
    }

    let lock: UpstreamLock = serde_json::from_str(EMBEDDED_UPSTREAM_LOCK)
        .map_err(|_| UpdateError::new("Invalid embedded upstream.lock.json"))?;
    let reason_ver = lock
        .tools
        .get("reason-network")
        .map(|t| t.version.clone())
        .ok_or_else(|| UpdateError::new("Missing reason-network in upstream.lock.json"))?;
    let relay_ver = lock
        .tools
        .get("iroh-relay")
        .map(|t| t.version.clone())
        .ok_or_else(|| UpdateError::new("Missing iroh-relay in upstream.lock.json"))?;

    let mut adapters = BTreeMap::new();
    adapters.insert("pi".to_string(), vec!["0.87.1".to_string()]);
    adapters.insert("openclaw".to_string(), vec!["2026.11.4".to_string()]);

    let mut assets = BTreeMap::new();
    for triple in RELEASE_TARGETS {
        let filename = format!("waa-v{version}-{triple}.tar.gz");
        let path = assets_dir.join(&filename);
        if path.is_file() {
            let raw = read_regular_bounded(&path, MAX_ARCHIVE_BYTES)?;
            assets.insert(
                (*triple).to_string(),
                TargetAsset {
                    archive: filename,
                    sha256: hex::encode(Sha256::digest(&raw)),
                    size: raw.len() as u64,
                },
            );
        }
    }
    if assets.is_empty() {
        return Err(UpdateError::new(
            "No waa-v<version>-<target>.tar.gz archives found in assets_dir",
        ));
    }

    let manifest = ReleaseManifest {
        schema: MANIFEST_SCHEMA,
        version: version.to_string(),
        tag: format!("v{version}"),
        repository: REPOSITORY.to_string(),
        source_commit: source_commit.to_string(),
        compatibility: Compatibility {
            state_format: STATE_FORMAT_VERSION,
            reason_network: reason_ver,
            iroh_relay: relay_ver,
            adapters,
        },
        assets,
    };
    validate_manifest(&manifest, version)?;

    let mut encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|_| UpdateError::new("Cannot serialize release-manifest.json"))?;
    encoded.push(b'\n');
    atomic_write(output_path, &encoded, 0o644)
        .map_err(|_| UpdateError::new("Cannot write release-manifest.json"))?;

    Ok(manifest)
}

/// Writes `release.json` matching the `schema: 2` `ReleaseDescriptor` for packaging a release archive.
pub fn generate_release_descriptor(
    version: &str,
    source_commit: &str,
    output_path: &Path,
) -> Result<ReleaseDescriptor, UpdateError> {
    parse_version_tuple(version)?;
    if !is_lower_hex_len(source_commit, 40) {
        return Err(UpdateError::new(
            "source_commit must be a 40-character lowercase hex Git SHA",
        ));
    }
    let lock: UpstreamLock = serde_json::from_str(EMBEDDED_UPSTREAM_LOCK)
        .map_err(|_| UpdateError::new("Invalid embedded upstream.lock.json"))?;
    let reason_ver = lock
        .tools
        .get("reason-network")
        .map(|t| t.version.clone())
        .ok_or_else(|| UpdateError::new("Missing reason-network in upstream.lock.json"))?;
    let relay_ver = lock
        .tools
        .get("iroh-relay")
        .map(|t| t.version.clone())
        .ok_or_else(|| UpdateError::new("Missing iroh-relay in upstream.lock.json"))?;

    let mut adapters = BTreeMap::new();
    adapters.insert("pi".to_string(), vec!["0.87.1".to_string()]);
    adapters.insert("openclaw".to_string(), vec!["2026.11.4".to_string()]);

    let desc = ReleaseDescriptor {
        schema: MANIFEST_SCHEMA,
        version: version.to_string(),
        tag: format!("v{version}"),
        repository: REPOSITORY.to_string(),
        source_commit: source_commit.to_string(),
        compatibility: Compatibility {
            state_format: STATE_FORMAT_VERSION,
            reason_network: reason_ver,
            iroh_relay: relay_ver,
            adapters,
        },
    };
    validate_descriptor(&desc, Some(version))?;
    let mut encoded = serde_json::to_vec_pretty(&desc)
        .map_err(|_| UpdateError::new("Cannot serialize release.json"))?;
    encoded.push(b'\n');
    atomic_write(output_path, &encoded, 0o644)
        .map_err(|_| UpdateError::new("Cannot write release.json"))?;
    Ok(desc)
}
