use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::thread;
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
const BOOTSTRAP_USER_AGENT: &str = "we-are-agents-bootstrap/0.3";
const MAX_REDIRECTS: usize = 10;
const MAX_DOWNLOAD_ATTEMPTS: usize = 4;
const BASE_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_AFTER_SECS: u64 = 15;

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
    if lock.schema != 1 || !lock.tools.contains_key("iroh-relay") {
        return Err(CoreError::bootstrap(
            "Unsupported upstream.lock.json schema version.",
        ));
    }
    Ok(lock)
}

fn github_auth_token_from_env() -> Option<String> {
    env::var("GITHUB_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| env::var("GH_TOKEN").ok().filter(|v| !v.trim().is_empty()))
}

fn should_attach_github_auth(parsed: &url::Url) -> bool {
    if parsed.scheme() != "https" {
        return false;
    }
    matches!(
        parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("github.com") | Some("api.github.com")
    )
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 403 | 408 | 429 | 500 | 502 | 503 | 504)
}

fn parse_retry_after_secs(value: Option<&str>) -> Option<u64> {
    let raw = value?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(secs.min(MAX_RETRY_AFTER_SECS))
}

fn validate_download_url(
    parsed: &url::Url,
    name: &str,
    allow_loopback_http: bool,
) -> Result<(), CoreError> {
    match parsed.scheme() {
        "https" => Ok(()),
        "http"
            if allow_loopback_http
                && matches!(parsed.host_str(), Some("127.0.0.1") | Some("localhost")) =>
        {
            Ok(())
        }
        _ => Err(CoreError::bootstrap(format!(
            "Upstream download URL for {name} must use HTTPS."
        ))),
    }
}

fn download_once(
    client: &reqwest::blocking::Client,
    start_url: &url::Url,
    name: &str,
    github_token: Option<&str>,
    allow_loopback_http: bool,
) -> Result<Vec<u8>, (CoreError, Option<u16>, Option<u64>)> {
    let mut current = start_url.clone();

    for hop in 0..=MAX_REDIRECTS {
        validate_download_url(&current, name, allow_loopback_http)
            .map_err(|err| (err, None, None))?;

        let mut req = client
            .get(current.as_str())
            .header(reqwest::header::ACCEPT, "application/octet-stream");
        if let Some(token) = github_token
            && should_attach_github_auth(&current)
        {
            req = req.bearer_auth(token);
        }

        let response = req.send().map_err(|_| {
            (
                CoreError::bootstrap(format!("Failed downloading {name}.")),
                None,
                None,
            )
        })?;

        let status = response.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECTS {
                return Err((
                    CoreError::bootstrap(format!("Too many redirects while downloading {name}.")),
                    None,
                    None,
                ));
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    (
                        CoreError::bootstrap(format!(
                            "Invalid redirect response while downloading {name}."
                        )),
                        None,
                        None,
                    )
                })?;
            current = current.join(location).map_err(|_| {
                (
                    CoreError::bootstrap(format!("Invalid redirect URL while downloading {name}.")),
                    None,
                    None,
                )
            })?;
            continue;
        }

        if !status.is_success() {
            let code = status.as_u16();
            let retry_after = parse_retry_after_secs(
                response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
            );
            return Err((
                CoreError::bootstrap(format!("Failed downloading {name} (HTTP {code}).")),
                Some(code),
                retry_after,
            ));
        }

        let mut data = Vec::new();
        response
            .take((MAX_DOWNLOAD_BYTES as u64) + 1)
            .read_to_end(&mut data)
            .map_err(|_| {
                (
                    CoreError::bootstrap(format!("Failed reading download stream for {name}.")),
                    None,
                    None,
                )
            })?;
        if data.len() > MAX_DOWNLOAD_BYTES {
            return Err((
                CoreError::bootstrap(format!("Download too large for {name}.")),
                None,
                None,
            ));
        }
        return Ok(data);
    }

    Err((
        CoreError::bootstrap(format!("Too many redirects while downloading {name}.")),
        None,
        None,
    ))
}

fn download_bounded_with_retry(
    url: &str,
    name: &str,
    github_token: Option<&str>,
    allow_loopback_http: bool,
    base_delay: Duration,
) -> Result<Vec<u8>, CoreError> {
    let parsed = url::Url::parse(url)
        .map_err(|_| CoreError::bootstrap(format!("Invalid download URL for {name}.")))?;
    validate_download_url(&parsed, name, allow_loopback_http)?;

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(BOOTSTRAP_USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| CoreError::bootstrap("Cannot initialize HTTPS client for bootstrap."))?;

    let mut active_token = github_token;
    let mut last_err: Option<CoreError> = None;

    for attempt in 0..MAX_DOWNLOAD_ATTEMPTS {
        match download_once(&client, &parsed, name, active_token, allow_loopback_http) {
            Ok(data) => return Ok(data),
            Err((err, status_opt, retry_after)) => {
                // If an ambient local token was rejected on a GitHub host, retry once without auth.
                let drop_stale_token = active_token.is_some()
                    && should_attach_github_auth(&parsed)
                    && matches!(status_opt, Some(401) | Some(403));
                if drop_stale_token {
                    active_token = None;
                }

                let retryable = drop_stale_token
                    || match status_opt {
                        Some(code) => is_retryable_status(code),
                        None => {
                            !err.to_string().contains("must use HTTPS")
                                && !err.to_string().contains("Too many redirects")
                                && !err.to_string().contains("Download too large")
                        }
                    };

                last_err = Some(err);
                if !retryable || attempt + 1 >= MAX_DOWNLOAD_ATTEMPTS {
                    break;
                }

                let backoff = if let Some(secs) = retry_after {
                    Duration::from_secs(secs)
                } else {
                    let mult = 1u32 << attempt;
                    base_delay.saturating_mul(mult)
                };
                if !backoff.is_zero() {
                    thread::sleep(backoff);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| CoreError::bootstrap(format!("Failed downloading {name}."))))
}

fn download_https_bounded(url: &str, name: &str) -> Result<Vec<u8>, CoreError> {
    let token = github_auth_token_from_env();
    download_bounded_with_retry(url, name, token.as_deref(), false, BASE_RETRY_DELAY)
}

/// Ensures pinned `iroh-relay` binary is downloaded, SHA-256 verified,
/// and installed under `<root>/.tools/` matching Python `waa/bootstrap.py`.
pub fn ensure_tools(root: &Path) -> Result<BTreeMap<String, PathBuf>, CoreError> {
    let lock = load_lock(root)?;
    let selected = target()?;
    let mut tools = BTreeMap::new();

    // Ignore retired tools even when a previous installation left its lock on disk.
    for (name, spec) in lock
        .tools
        .iter()
        .filter(|(name, _)| name.as_str() == "iroh-relay")
    {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn github_auth_attaches_only_to_https_github_hosts() {
        for allowed in [
            "https://github.com/n0-computer/iroh/releases/download/v1.4.1/iroh-relay.tar.gz",
            "https://GITHUB.COM/org/repo/releases/download/v1/a.tar.gz",
            "https://api.github.com/repos/org/repo/releases/assets/123",
        ] {
            let parsed = url::Url::parse(allowed).unwrap();
            assert!(
                should_attach_github_auth(&parsed),
                "expected auth for {allowed}"
            );
        }

        for denied in [
            "http://github.com/org/repo/releases/download/v1/a.tar.gz",
            "https://objects.githubusercontent.com/github-production-release-asset/foo",
            "https://release-assets.githubusercontent.com/foo",
            "https://evil-github.com/foo",
            "https://github.com.evil.example/foo",
            "http://127.0.0.1:8080/foo",
        ] {
            let parsed = url::Url::parse(denied).unwrap();
            assert!(
                !should_attach_github_auth(&parsed),
                "must NOT attach auth for {denied}"
            );
        }
    }

    #[test]
    fn download_retries_transient_403_429_follows_redirect_and_strips_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let handle = thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();

                let mut seen_ua = false;
                let mut seen_auth = false;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("user-agent:") && lower.contains("we-are-agents-bootstrap")
                    {
                        seen_ua = true;
                    }
                    if lower.starts_with("authorization:") {
                        seen_auth = true;
                    }
                }
                assert!(seen_ua, "User-Agent header must be sent");
                assert!(
                    !seen_auth,
                    "Authorization header must NEVER be sent to non-GitHub hosts"
                );

                let n = hits_srv.fetch_add(1, Ordering::SeqCst);
                let resp = match n {
                    0 => "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                    1 => "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string(),
                    2 => format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/blob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    _ => {
                        assert!(request_line.starts_with("GET /blob "));
                        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload"
                            .to_string()
                    }
                };
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let url = format!("http://{addr}/release.tar.gz");
        let body = download_bounded_with_retry(
            &url,
            "iroh-relay",
            Some("ghs_synthetic_test_token_never_sent"),
            true,
            Duration::from_millis(1),
        )
        .unwrap();
        assert_eq!(body, b"payload");
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        handle.join().unwrap();
    }

    #[test]
    fn download_rejects_redirect_to_non_https_remote_host() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://example.com/evil.tar.gz\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let url = format!("http://{addr}/start");
        let err =
            download_bounded_with_retry(&url, "iroh-relay", None, true, Duration::from_millis(1))
                .unwrap_err();
        assert!(err.to_string().contains("must use HTTPS"));
        handle.join().unwrap();
    }
}
