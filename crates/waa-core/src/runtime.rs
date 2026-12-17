use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use url::Url;

use crate::error::CoreError;
use crate::validation::resolve_path;

const BLOCKED_NETWORK_SUBCOMMANDS: &[&str] = &["setup", "upgrade", "relay", "proof"];
const REQUIRED_FALSE_CONFIG_KEYS: &[&str] =
    &["share_unmanaged", "lan", "tray", "reason", "auto_update"];
const STRIPPED_ENV_PREFIXES: &[&str] = &[
    "CLAUDE",
    "CODEX_",
    "CURSOR_",
    "GEMINI_",
    "OPENCODE_",
    "REASON_NETWORK_",
];

/// Base environment variables for running `reason-network` with an explicit state directory.
pub fn network_env(state: &Path) -> Result<BTreeMap<String, String>, CoreError> {
    let resolved = resolve_path(state)?;
    let mut env_map: BTreeMap<String, String> = env::vars().collect();
    env_map.insert(
        "REASON_NETWORK_HOME".to_string(),
        resolved.to_string_lossy().into_owned(),
    );
    env_map.insert("REASON_NETWORK_NO_SERVICE".to_string(), "1".to_string());
    env_map.insert("REASON_NETWORK_NO_UPDATE".to_string(), "1".to_string());
    env_map.insert("REASON_NETWORK_NO_TRAY".to_string(), "1".to_string());
    env_map.insert("DO_NOT_TRACK".to_string(), "1".to_string());
    Ok(env_map)
}

/// Isolated environment for synthetic smoke daemons (no inherited live agent state).
pub fn isolated_env(state: &Path, machine: &str) -> Result<BTreeMap<String, String>, CoreError> {
    create_dir_0700(state)?;
    let empty_claude = state.join("empty-claude");
    create_dir_0700(&empty_claude)?;

    let resolved_state = resolve_path(state)?;
    let resolved_claude = resolve_path(&empty_claude)?;

    let mut env_map: BTreeMap<String, String> = network_env(state)?
        .into_iter()
        .filter(|(key, _)| {
            !STRIPPED_ENV_PREFIXES
                .iter()
                .any(|prefix| key.starts_with(prefix))
        })
        .collect();

    env_map.insert(
        "REASON_NETWORK_HOME".to_string(),
        resolved_state.to_string_lossy().into_owned(),
    );
    env_map.insert("REASON_NETWORK_MACHINE".to_string(), machine.to_string());
    env_map.insert("REASON_NETWORK_NO_SERVICE".to_string(), "1".to_string());
    env_map.insert("REASON_NETWORK_NO_UPDATE".to_string(), "1".to_string());
    env_map.insert("REASON_NETWORK_NO_TRAY".to_string(), "1".to_string());
    env_map.insert("REASON_NETWORK_NO_MDNS".to_string(), "1".to_string());
    env_map.insert(
        "CLAUDE_CONFIG_DIR".to_string(),
        resolved_claude.to_string_lossy().into_owned(),
    );
    Ok(env_map)
}

/// Validates and normalizes a private relay URL.
///
/// Requires HTTPS (HTTP allowed only on loopback), forbids credentials/path/query/fragment,
/// and rejects upstream hosted `*.reasonmachines.com` and `*.iroh.link` relays.
pub fn relay_url(value: &str) -> Result<String, CoreError> {
    if value.contains('?') || value.contains('#') {
        return Err(CoreError::validation(
            "Relay URL must contain only a scheme, host, and optional port.",
        ));
    }
    let parsed = Url::parse(value).map_err(|_| CoreError::validation("Invalid relay URL."))?;
    let host_raw = parsed.host_str().ok_or_else(|| {
        CoreError::validation("Relay URL must contain only a scheme, host, and optional port.")
    })?;
    if host_raw.is_empty()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return Err(CoreError::validation(
            "Relay URL must contain only a scheme, host, and optional port.",
        ));
    }

    // url::Url::host_str() keeps brackets around IPv6 addresses like "[::1]".
    let bare_host = host_raw
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host_raw)
        .to_ascii_lowercase();

    let is_loopback = match bare_host.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => bare_host == "localhost",
    };

    let scheme = parsed.scheme();
    if scheme != "https" && !(scheme == "http" && is_loopback) {
        return Err(CoreError::validation(
            "Use HTTPS for the private relay; HTTP is allowed only on loopback.",
        ));
    }

    let check_host = bare_host.trim_end_matches('.');
    if check_host == "reasonmachines.com"
        || check_host == "iroh.link"
        || check_host.ends_with(".reasonmachines.com")
        || check_host.ends_with(".iroh.link")
    {
        return Err(CoreError::validation(
            "Use your team's own relay, rather than an upstream hosted relay.",
        ));
    }

    let authority = if bare_host.contains(':') {
        format!("[{bare_host}]")
    } else {
        bare_host
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let authority = match parsed.port() {
        Some(port) if port != default_port => format!("{authority}:{port}"),
        _ => authority,
    };

    Ok(format!("{scheme}://{authority}/"))
}

/// Extracts and validates the explicit relay URL from an `rn1-` or `tincan1` invite ticket.
pub fn ticket_relay(ticket: &str) -> Result<String, CoreError> {
    let reject =
        || CoreError::validation("Invite must name your own explicit relay; ticket was not used.");

    let encoded = ticket.rsplit_once('#').map(|(_, r)| r).unwrap_or(ticket);
    let body = encoded
        .strip_prefix("rn1-")
        .or_else(|| encoded.strip_prefix("tincan1"))
        .ok_or_else(reject)?;

    if body.len() > 16384 {
        return Err(reject());
    }

    // Match Python's `base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)`.
    // Reject any embedded '=' padding characters in the unpadded body if invalid.
    let unpadded = body.trim_end_matches('=');
    let pad_count = body.len() - unpadded.len();
    if pad_count > 2 || (pad_count > 0 && !body.len().is_multiple_of(4)) {
        return Err(reject());
    }
    let raw = URL_SAFE_NO_PAD.decode(unpadded).map_err(|_| reject())?;

    let mut at: usize = 32;
    let mut texts: Vec<String> = Vec::with_capacity(2);
    for _ in 0..2 {
        let &len_byte = raw.get(at).ok_or_else(reject)?;
        at += 1;
        if len_byte == 255 {
            return Err(reject());
        }
        let len = len_byte as usize;
        let slice = raw.get(at..at + len).ok_or_else(reject)?;
        let text = std::str::from_utf8(slice).map_err(|_| reject())?;
        texts.push(text.to_string());
        at += len;
    }

    relay_url(&texts[1]).map_err(|_| reject())
}

/// Validates and prepares `reason-network` arguments, pins `waa-relay.json`,
/// and enforces hardened `config.toml` defaults.
pub fn prepare_network(
    state: &Path,
    relay: &str,
    arguments: &[String],
) -> Result<Vec<String>, CoreError> {
    let selected = relay_url(relay)?;
    if arguments.is_empty() || BLOCKED_NETWORK_SUBCOMMANDS.contains(&arguments[0].as_str()) {
        return Err(CoreError::validation(
            "Use explicit network commands; global setup, upgrades, and relay switching are not exposed.",
        ));
    }

    let mut command = arguments.to_vec();
    let mut sep_pos = command
        .iter()
        .position(|a| a == "--")
        .unwrap_or(command.len());

    if command[0] == "init" {
        let mut saw_relay = false;
        let mut idx = 1;
        while idx < sep_pos {
            let arg = &command[idx];
            if arg == "--relay" {
                saw_relay = true;
                let Some(val) = command.get(idx + 1).filter(|_| idx + 1 < sep_pos) else {
                    return Err(CoreError::validation(
                        "Init relay must match the wrapper's --relay.",
                    ));
                };
                if relay_url(val).ok().as_deref() != Some(selected.as_str()) {
                    return Err(CoreError::validation(
                        "Init relay must match the wrapper's --relay.",
                    ));
                }
                idx += 2;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--relay=") {
                saw_relay = true;
                if relay_url(val).ok().as_deref() != Some(selected.as_str()) {
                    return Err(CoreError::validation(
                        "Init relay must match the wrapper's --relay.",
                    ));
                }
            }
            idx += 1;
        }
        if !saw_relay {
            command.splice(sep_pos..sep_pos, ["--relay".to_string(), selected.clone()]);
            sep_pos += 2;
        }
    }

    if command[0] == "join"
        && (command.len() < 2
            || command[1].starts_with('-')
            || ticket_relay(&command[1]).ok().as_deref() != Some(selected.as_str()))
    {
        return Err(CoreError::validation(
            "Put the invite first after join; it must name the selected private relay.",
        ));
    }

    if matches!(command[0].as_str(), "init" | "join")
        && !command[..sep_pos].iter().any(|a| a == "--no-setup")
    {
        command.insert(sep_pos, "--no-setup".to_string());
    }

    create_dir_0700(state)?;

    let pin_path = state.join("waa-relay.json");
    if pin_path.exists() {
        let raw = fs::read_to_string(&pin_path)
            .map_err(|_| CoreError::runtime("Cannot read waa-relay.json"))?;
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).map_err(|_| CoreError::runtime("Invalid waa-relay.json"))?;
        if parsed.get("relay").and_then(|v| v.as_str()) != Some(selected.as_str()) {
            return Err(CoreError::validation(
                "This state belongs to another relay; choose a fresh --state directory.",
            ));
        }
    }

    let config_path = state.join("config.toml");
    if config_path.exists() {
        let raw = fs::read_to_string(&config_path)
            .map_err(|_| CoreError::runtime("Cannot read state config.toml"))?;
        let current: toml::Table =
            toml::from_str(&raw).map_err(|_| CoreError::runtime("Invalid state config.toml"))?;
        let all_false = REQUIRED_FALSE_CONFIG_KEYS
            .iter()
            .all(|k| current.get(*k) == Some(&toml::Value::Boolean(false)));
        if !all_false {
            return Err(CoreError::validation(
                "State config must disable unmanaged discovery, LAN discovery, tray, Reason cloud, and auto updates.",
            ));
        }
    } else {
        let mut content = String::new();
        for key in REQUIRED_FALSE_CONFIG_KEYS {
            content.push_str(key);
            content.push_str(" = false\n");
        }
        fs::write(&config_path, content)
            .map_err(|_| CoreError::io("Cannot write state config.toml"))?;
    }

    let pin_json = format!("{}\n", json!({ "relay": selected }));
    fs::write(&pin_path, pin_json).map_err(|_| CoreError::io("Cannot write waa-relay.json"))?;

    Ok(command)
}

/// Reads an invite file with strict UTF-8, single-line, and 16 KiB limits,
/// never quoting file contents in errors.
pub fn read_invite_file(path: &Path) -> Result<String, CoreError> {
    use std::io::Read;

    const LIMIT: usize = 16384;
    const MAX_BYTES: usize = LIMIT + 3 + 2; // UTF-8 BOM + CRLF

    let file = fs::File::open(path).map_err(|_| CoreError::io("Cannot open invite file."))?;
    let mut data = Vec::new();
    file.take((MAX_BYTES as u64) + 1)
        .read_to_end(&mut data)
        .map_err(|_| CoreError::io("Cannot read invite file."))?;

    if data.len() > MAX_BYTES {
        return Err(CoreError::validation("Invite file is too large."));
    }

    let text = std::str::from_utf8(&data)
        .map_err(|_| CoreError::validation("Invite file must be UTF-8."))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let invite = text.trim();

    if invite.len() > LIMIT {
        return Err(CoreError::validation("Invite file is too large."));
    }
    if invite.is_empty() {
        return Err(CoreError::validation("Invite file is empty."));
    }
    if invite.lines().count() != 1 || invite.contains('\n') || invite.contains('\r') {
        return Err(CoreError::validation("Put the invite on a single line."));
    }

    Ok(invite.to_string())
}

/// Holds a bound, non-listening loopback TCP socket so connections to its port fail
/// immediately with ECONNREFUSED, blocking default upstream relay refreshes while
/// `NO_PROXY` permits only loopback and the explicit private relay host.
pub struct ReservedRefusingPort {
    fd: libc::c_int,
    port: u16,
}

impl ReservedRefusingPort {
    pub fn bind() -> Result<Self, CoreError> {
        // SAFETY: Standard POSIX socket/bind/getsockname on IPv4 loopback.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            if fd < 0 {
                return Err(CoreError::runtime(
                    "Cannot reserve local proxy refusal port.",
                ));
            }
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = 0;
            addr.sin_addr = libc::in_addr {
                s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
            };
            if libc::bind(
                fd,
                (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) != 0
            {
                libc::close(fd);
                return Err(CoreError::runtime("Cannot bind local proxy refusal port."));
            }
            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::getsockname(
                fd,
                (&mut bound as *mut libc::sockaddr_in).cast::<libc::sockaddr>(),
                &mut len,
            ) != 0
            {
                libc::close(fd);
                return Err(CoreError::runtime(
                    "Cannot inspect local proxy refusal port.",
                ));
            }
            let port = u16::from_be(bound.sin_port);
            Ok(Self { fd, port })
        }
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for ReservedRefusingPort {
    fn drop(&mut self) {
        // SAFETY: fd was created by libc::socket and owned exclusively by self.
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// Scoped environment with proxy isolation for `waa network` invocations.
pub struct PrivateNetworkEnv {
    _guard: ReservedRefusingPort,
    pub env: BTreeMap<String, String>,
}

impl PrivateNetworkEnv {
    pub fn new(state: &Path, relay: &str) -> Result<Self, CoreError> {
        let normalized = relay_url(relay)?;
        let parsed =
            Url::parse(&normalized).map_err(|_| CoreError::validation("Invalid relay URL."))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| CoreError::validation("Invalid relay URL."))?;
        let bare_host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);

        let guard = ReservedRefusingPort::bind()?;
        let proxy = guard.proxy_url();
        let mut env_map = network_env(state)?;

        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            env_map.insert(key.to_string(), proxy.clone());
        }
        let no_proxy = format!("localhost,127.0.0.1,::1,{bare_host}");
        env_map.insert("NO_PROXY".to_string(), no_proxy.clone());
        env_map.insert("no_proxy".to_string(), no_proxy);
        env_map.insert("REASON_NETWORK_NO_MDNS".to_string(), "1".to_string());

        Ok(Self {
            _guard: guard,
            env: env_map,
        })
    }
}

pub fn create_dir_0700(path: &Path) -> Result<(), CoreError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|_| CoreError::io("Cannot create private state directory"))
}
