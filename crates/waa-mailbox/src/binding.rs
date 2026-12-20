use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use waa_core::validation::{expand_tilde, resolve_local_path, resolve_path};

use crate::error::MailboxError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxBinding {
    pub path: PathBuf,
    pub network_state: PathBuf,
    pub workspace: PathBuf,
    pub identity: Option<PathBuf>,
}

impl MailboxBinding {
    pub fn load(path: &Path, label: &str) -> Result<Self, MailboxError> {
        let resolved = resolve_path(&expand_tilde(&path.to_string_lossy()))
            .map_err(|_| MailboxError::msg(format!("Cannot read {label} binding JSON")))?;
        let text = fs::read_to_string(&resolved)
            .map_err(|_| MailboxError::msg(format!("Cannot read {label} binding JSON")))?;
        let data: Value = serde_json::from_str(&text)
            .map_err(|_| MailboxError::msg(format!("Cannot read {label} binding JSON")))?;

        let mut obj = data.as_object().cloned().ok_or_else(|| {
            MailboxError::msg(format!(
                "{label} binding requires network_state, workspace, and optional identity"
            ))
        })?;
        // Existing private bindings keep their session identity. Reject ambiguous paths.
        if !obj.contains_key("network_state")
            && let Some(path) = obj.remove("reason_state")
        {
            obj.insert("network_state".into(), path);
        }

        if !obj.contains_key("network_state")
            || !obj.contains_key("workspace")
            || obj
                .keys()
                .any(|k| !matches!(k.as_str(), "network_state" | "workspace" | "identity"))
        {
            return Err(MailboxError::msg(format!(
                "{label} binding requires network_state, workspace, and optional identity"
            )));
        }

        let parent = resolved.parent().ok_or_else(|| {
            MailboxError::msg(format!("{label} binding paths must be valid local paths"))
        })?;

        let local = |name: &str| -> Result<PathBuf, MailboxError> {
            let value = obj.get(name).and_then(Value::as_str).ok_or_else(|| {
                MailboxError::msg(format!("{label} binding paths must be nonempty strings"))
            })?;
            if value.is_empty() {
                return Err(MailboxError::msg(format!(
                    "{label} binding paths must be nonempty strings"
                )));
            }
            resolve_local_path(parent, value).map_err(|_| {
                MailboxError::msg(format!("{label} binding paths must be valid local paths"))
            })
        };

        let workspace = local("workspace")?;
        if !workspace.is_dir() {
            return Err(MailboxError::msg(format!(
                "{label} workspace must be an existing local directory"
            )));
        }
        let network_state = local("network_state")?;
        let identity = if obj.contains_key("identity") {
            Some(local("identity")?)
        } else {
            None
        };

        Ok(Self {
            path: resolved,
            network_state,
            workspace,
            identity,
        })
    }
}

/// Encodes a slice of strings identically to Python's `json.dumps(list(items))`
/// (`ensure_ascii=True`, with `", "` when `space_after_comma` is true and `","` when false).
///
/// This guarantees 100% byte-level compatibility with Python's persisted session keys
/// and wake journal binding digests, even for non-ASCII paths.
pub fn python_json_string_array(items: &[&str], space_after_comma: bool) -> String {
    let mut out = String::new();
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            if space_after_comma {
                out.push_str(", ");
            } else {
                out.push(',');
            }
        }
        push_python_ascii_json_string(item, &mut out);
    }
    out.push(']');
    out
}

fn push_python_ascii_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) <= 0x7f => {
                out.push(c);
            }
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}
