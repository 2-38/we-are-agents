use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use url::Url;

use crate::error::CoreError;

const BLOCKED_NETWORK_SUBCOMMANDS: &[&str] = &["setup", "upgrade", "relay", "proof"];
/// Network commands the built-in engine implements; anything else is rejected before state is touched.
const ALLOWED_NETWORK_SUBCOMMANDS: &[&str] = &["init", "join", "link", "who", "team", "daemon"];
const REQUIRED_FALSE_CONFIG_KEYS: &[&str] = &["share_unmanaged", "lan", "tray", "auto_update"];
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

/// Decode only a WAA invite. Never reflect invite contents in errors.
pub fn invite_data(ticket: &str) -> Result<serde_json::Value, CoreError> {
    let reject = || {
        CoreError::validation("Invalid WAA invitation. Ask the team creator for a fresh invite.")
    };
    let body = ticket
        .strip_prefix("waa1-")
        .filter(|b| b.len() <= 16384)
        .ok_or_else(reject)?;
    let raw = URL_SAFE_NO_PAD.decode(body).map_err(|_| reject())?;
    serde_json::from_slice(&raw).map_err(|_| reject())
}
pub fn ticket_relay(ticket: &str) -> Result<String, CoreError> {
    relay_url(invite_data(ticket)?["relay"].as_str().unwrap_or_default())
}

/// Validates the private relay before any network activity.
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

    if !ALLOWED_NETWORK_SUBCOMMANDS.contains(&arguments[0].as_str()) {
        // Reject typos and unknown commands before creating or pinning any state directory.
        return Err(CoreError::validation(
            "Unknown network command. Use init, join, link, who, team or daemon.",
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

    if state.join("network.db").exists() && !state.join("waa.key").exists() {
        return Err(CoreError::validation(
            "Existing network archive preserved. Choose a fresh --state for WAA and request a new invitation.",
        ));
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
                "State config must disable unmanaged discovery, LAN discovery, tray and auto updates.",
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

pub fn create_dir_0700(path: &Path) -> Result<(), CoreError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|_| CoreError::io("Cannot create private state directory"))
}
