//! Viewer configuration: one private JSON file per owner.
//!
//! Unknown keys are ignored. Malformed values fail at startup with the offending field named,
//! instead of surfacing later as an unavailable history.

use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

pub const DEFAULT_ADDRESS: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 18473;
pub const PRIVATE_HINT: &str = "Use a private directory (0700) and config file (0600)";
const ADDRESS_HINT: &str = "Use 127.0.0.1 or a private NetBird IPv4 address \
    (100.64.0.0/10, 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Cannot open viewer config {path}: {reason}")]
    Open { path: PathBuf, reason: String },
    #[error("{PRIVATE_HINT}")]
    NotPrivate,
    #[error("Invalid viewer config: {0}")]
    Invalid(String),
    #[error("{0}")]
    Address(String),
}

#[derive(Debug, Clone)]
pub struct Config {
    pub address: String,
    pub port: u16,
    /// Group history database; skipped while the file does not exist.
    pub groups: Option<PathBuf>,
    /// The owner's public key in groups; matching senders are shown as `mine`.
    pub group_key: Option<String>,
    /// Display names by group id.
    pub names: HashMap<String, String>,
    pub direct: Vec<DirectScope>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirectScope {
    pub name: String,
    pub network: String,
    pub local: String,
    pub peer: String,
    pub peer_key: String,
    pub ledger: PathBuf,
    pub inbox: PathBuf,
    /// Label for the owner's archived messages; `null` in the history when absent.
    #[serde(default)]
    pub self_name: Option<String>,
    #[serde(default)]
    pub local_key: Option<String>,
    #[serde(default)]
    pub binding: Option<String>,
    #[serde(default)]
    pub adapter: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    /// Opt-in sent archive (`waa viewer archive`); an empty string means "not configured".
    #[serde(default, deserialize_with = "optional_path")]
    pub sent: Option<PathBuf>,
    /// Optional copy of verified receipts kept by `integrations/storage/capture.py`; used only
    /// for admitted messages whose live inbox row no longer exists.
    #[serde(default, deserialize_with = "optional_path")]
    pub received: Option<PathBuf>,
}

fn optional_path<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PathBuf>, D::Error> {
    Ok(Option::<String>::deserialize(d)?
        .filter(|path| !path.is_empty())
        .map(PathBuf::from))
}

impl Config {
    pub fn from_json(text: &str) -> Result<Config, ConfigError> {
        let value: Value = serde_json::from_str(text).map_err(|e| invalid(e.to_string()))?;
        let object = value
            .as_object()
            .ok_or_else(|| invalid("the top level must be a JSON object".into()))?;
        let groups: Option<Option<String>> = field(object, "groups")?;
        let config = Config {
            address: field(object, "address")?.unwrap_or_else(|| DEFAULT_ADDRESS.to_owned()),
            port: field(object, "port")?.unwrap_or(DEFAULT_PORT),
            groups: groups
                .flatten()
                .filter(|p| !p.is_empty())
                .map(PathBuf::from),
            group_key: field::<Option<String>>(object, "group_key")?.flatten(),
            names: field(object, "names")?.unwrap_or_default(),
            direct: match object.get("direct") {
                None => Vec::new(),
                Some(Value::Array(items)) => items
                    .iter()
                    .enumerate()
                    .map(|(i, item)| parse(item, &format!("direct[{i}]")))
                    .collect::<Result<_, _>>()?,
                Some(_) => return Err(invalid("direct must be an array of scopes".into())),
            },
        };
        config.validate()?;
        Ok(config)
    }

    /// Every configured database: groups, then each scope's ledger, inbox, received and
    /// sent archives.
    pub fn databases(&self) -> Vec<&Path> {
        let mut paths: Vec<&Path> = self.groups.iter().map(PathBuf::as_path).collect();
        for scope in &self.direct {
            paths.extend([scope.ledger.as_path(), scope.inbox.as_path()]);
            paths.extend(scope.received.as_deref());
            paths.extend(scope.sent.as_deref());
        }
        paths
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if let Some(groups) = &self.groups {
            database_path("groups", groups)?;
        }
        for (i, scope) in self.direct.iter().enumerate() {
            database_path(&format!("direct[{i}].ledger"), &scope.ledger)?;
            database_path(&format!("direct[{i}].inbox"), &scope.inbox)?;
            if !is_public_key(&scope.peer_key) {
                return Err(invalid(format!(
                    "direct[{i}].peer_key must be 64 lowercase hex characters"
                )));
            }
            match (&scope.local_key, &scope.sent) {
                (Some(key), _) if !is_public_key(key) => {
                    return Err(invalid(format!(
                        "direct[{i}].local_key must be 64 lowercase hex characters"
                    )));
                }
                (None, Some(_)) => {
                    return Err(invalid(format!(
                        "direct[{i}].local_key is required when sent is set"
                    )));
                }
                _ => {}
            }
            if let Some(sent) = &scope.sent {
                database_path(&format!("direct[{i}].sent"), sent)?;
            }
            if let Some(received) = &scope.received {
                database_path(&format!("direct[{i}].received"), received)?;
            }
        }
        Ok(())
    }
}

fn invalid(reason: String) -> ConfigError {
    ConfigError::Invalid(reason)
}

fn parse<T: DeserializeOwned>(value: &Value, name: &str) -> Result<T, ConfigError> {
    T::deserialize(value).map_err(|e| invalid(format!("{name}: {e}")))
}

fn field<T: DeserializeOwned>(
    object: &Map<String, Value>,
    name: &str,
) -> Result<Option<T>, ConfigError> {
    object.get(name).map(|value| parse(value, name)).transpose()
}

/// Databases are opened by absolute path; symlinks are rejected again when reading.
fn database_path(name: &str, path: &Path) -> Result<(), ConfigError> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid(format!(
            "{name} must be an absolute, canonical path"
        )));
    }
    Ok(())
}

fn is_public_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A canonical config path that passed the owner-only permission checks.
#[derive(Debug, Clone)]
pub struct ConfigFile {
    pub path: PathBuf,
    /// `<config file name>.otp` next to the config; holds the SHA-256 of the login code.
    pub otp_path: PathBuf,
}

impl ConfigFile {
    pub fn open(path: &Path) -> Result<ConfigFile, ConfigError> {
        let open_error = |reason: String| ConfigError::Open {
            path: path.to_owned(),
            reason,
        };
        let canonical = fs::canonicalize(path).map_err(|e| open_error(e.to_string()))?;
        let metadata = fs::metadata(&canonical).map_err(|e| open_error(e.to_string()))?;
        if !metadata.is_file() {
            return Err(open_error("not a regular file".into()));
        }
        let (Some(parent), Some(name)) = (canonical.parent(), canonical.file_name()) else {
            return Err(open_error("not a file path".into()));
        };
        let directory = fs::metadata(parent).map_err(|e| open_error(e.to_string()))?;
        if metadata.permissions().mode() & 0o077 != 0 || directory.permissions().mode() & 0o077 != 0
        {
            return Err(ConfigError::NotPrivate);
        }
        let mut otp_name = name.to_os_string();
        otp_name.push(".otp");
        Ok(ConfigFile {
            otp_path: parent.join(otp_name),
            path: canonical,
        })
    }

    pub fn load(&self) -> Result<Config, ConfigError> {
        let text = fs::read_to_string(&self.path).map_err(|e| ConfigError::Open {
            path: self.path.clone(),
            reason: e.to_string(),
        })?;
        Config::from_json(&text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindTarget {
    Loopback,
    /// A private NetBird address; the socket is also bound to device `wt0` (Linux only).
    NetBird(Ipv4Addr),
}

impl BindTarget {
    pub fn ip(self) -> Ipv4Addr {
        match self {
            BindTarget::Loopback => Ipv4Addr::LOCALHOST,
            BindTarget::NetBird(ip) => ip,
        }
    }
}

/// `127.0.0.1`, or (Linux only) a private IPv4 address that is additionally bound to `wt0`.
pub fn bind_target(address: &str) -> Result<BindTarget, ConfigError> {
    if address == DEFAULT_ADDRESS {
        return Ok(BindTarget::Loopback);
    }
    let ip = address
        .parse::<Ipv4Addr>()
        .ok()
        .filter(is_private_netbird)
        .ok_or_else(|| ConfigError::Address(ADDRESS_HINT.to_owned()))?;
    if cfg!(target_os = "linux") {
        Ok(BindTarget::NetBird(ip))
    } else {
        Err(ConfigError::Address(format!(
            "Binding {ip} to the NetBird device wt0 requires Linux; use 127.0.0.1 here"
        )))
    }
}

fn is_private_netbird(ip: &Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 10
        || (a == 100 && (64..128).contains(&b))
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn defaults_unknown_keys_and_empty_optional_paths() {
        let config = Config::from_json("{}").unwrap();
        assert_eq!(config.address, "127.0.0.1");
        assert_eq!(config.port, 18473);
        assert!(config.groups.is_none() && config.names.is_empty() && config.direct.is_empty());

        let config = Config::from_json(
            &json!({"groups": "", "unknown": [1], "direct": [{
                "name": "相手", "network": "net", "local": "a", "peer": "b",
                "peer_key": "ab".repeat(32), "ledger": "/l", "inbox": "/i", "sent": "",
                "received": "", "extra": true
            }]})
            .to_string(),
        )
        .unwrap();
        assert!(config.groups.is_none());
        assert!(config.direct[0].sent.is_none());
        assert!(config.direct[0].received.is_none());
        assert!(config.direct[0].self_name.is_none());
    }

    #[test]
    fn full_config_round_trips_every_field() {
        let config = Config::from_json(
            &json!({
                "address": "127.0.0.1", "port": 0, "groups": "/g.sqlite3", "group_key": "k",
                "names": {"project": "制作チーム"},
                "direct": [{
                    "name": "peer", "network": "net", "local": "a", "peer": "b",
                    "peer_key": "ab".repeat(32), "ledger": "/l", "inbox": "/i",
                    "self_name": "わたし", "local_key": "cd".repeat(32), "binding": "/b",
                    "adapter": "pi", "session": "s", "sent": "/s"
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(config.port, 0);
        assert_eq!(config.groups.as_deref(), Some(Path::new("/g.sqlite3")));
        assert_eq!(config.group_key.as_deref(), Some("k"));
        assert_eq!(config.names["project"], "制作チーム");
        let scope = &config.direct[0];
        assert_eq!(scope.self_name.as_deref(), Some("わたし"));
        assert_eq!(scope.sent.as_deref(), Some(Path::new("/s")));
        assert_eq!(scope.session.as_deref(), Some("s"));
    }

    #[test]
    fn malformed_config_fails_with_a_clear_message() {
        let scope = || {
            json!({"name": "peer", "network": "net", "local": "a", "peer": "b",
                   "peer_key": "ab".repeat(32), "ledger": "/l", "inbox": "/i"})
        };
        let with = |key: &str, value: serde_json::Value| {
            let mut s = scope();
            s[key] = value;
            json!({ "direct": [s] }).to_string()
        };
        let cases = [
            ("[]".to_owned(), "JSON object"),
            ("{".to_owned(), "EOF"),
            (json!({"port": 70000}).to_string(), "port"),
            (json!({"port": "80"}).to_string(), "port"),
            (json!({"groups": "relative.sqlite3"}).to_string(), "groups"),
            (json!({"names": null}).to_string(), "names"),
            (
                json!({"direct": [{"name": "peer"}]}).to_string(),
                "missing field",
            ),
            (with("ledger", json!("ledger.sqlite3")), "direct[0].ledger"),
            (with("inbox", json!("../inbox")), "direct[0].inbox"),
            (
                with("peer_key", json!("AB".repeat(32))),
                "direct[0].peer_key",
            ),
            (with("peer_key", json!("ab")), "direct[0].peer_key"),
            (with("sent", json!("/s")), "direct[0].local_key"),
            (with("local_key", json!("xyz")), "direct[0].local_key"),
            (
                with("received", json!("received.sqlite3")),
                "direct[0].received",
            ),
            (with("received", json!(7)), "direct[0]"),
        ];
        for (text, needle) in cases {
            let error = Config::from_json(&text).unwrap_err().to_string();
            assert!(error.starts_with("Invalid viewer config"), "{error}");
            assert!(error.contains(needle), "{text} -> {error}");
        }
    }

    #[test]
    fn bind_address_is_loopback_or_private_netbird() {
        assert_eq!(bind_target("127.0.0.1").unwrap(), BindTarget::Loopback);
        for public in [
            "8.8.8.8",
            "0.0.0.0",
            "127.0.0.2",
            "100.128.0.1",
            "100.63.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "11.0.0.1",
            "localhost",
            "::1",
            "",
            "010.0.0.1",
        ] {
            let error = bind_target(public).unwrap_err().to_string();
            assert!(error.contains("private NetBird"), "{public}: {error}");
        }
        for private in [
            "100.64.0.1",
            "100.127.255.254",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.1",
            "192.168.1.1",
        ] {
            let result = bind_target(private);
            if cfg!(target_os = "linux") {
                assert_eq!(
                    result.unwrap(),
                    BindTarget::NetBird(private.parse().unwrap())
                );
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("requires Linux"), "{private}: {error}");
            }
        }
    }

    fn private_dir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, root)
    }

    fn write_mode(path: &Path, text: &str, mode: u32) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn config_file_must_be_owner_only_and_is_canonicalized() {
        let (_dir, root) = private_dir();
        let path = root.join("config.json");
        write_mode(&path, "{\"port\": 0}", 0o600);

        let link_dir = tempfile::tempdir().unwrap();
        let link = link_dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let file = ConfigFile::open(&link).unwrap();
        assert_eq!(file.path, path);
        assert_eq!(file.otp_path, root.join("config.json.otp"));
        assert_eq!(file.load().unwrap().port, 0);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ConfigFile::open(&path),
            Err(ConfigError::NotPrivate)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let error = ConfigFile::open(&path).unwrap_err();
        assert_eq!(error.to_string(), PRIVATE_HINT);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(matches!(
            ConfigFile::open(&root.join("missing.json")),
            Err(ConfigError::Open { .. })
        ));
        fs::create_dir(root.join("dir.json")).unwrap();
        fs::set_permissions(root.join("dir.json"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            ConfigFile::open(&root.join("dir.json")),
            Err(ConfigError::Open { .. })
        ));

        write_mode(&path, "{\"port\": -1}", 0o600);
        assert!(matches!(
            ConfigFile::open(&path).unwrap().load(),
            Err(ConfigError::Invalid(_))
        ));
    }
}
