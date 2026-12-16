use std::collections::HashSet;
use std::env;
use std::path::{Component, Path, PathBuf};

use crate::error::CoreError;

/// Validates a message/session/idempotency identifier: `^[A-Za-z0-9_.:-]{1,256}$`.
pub fn is_valid_message_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Validates and deduplicates a list of message IDs preserving original order.
pub fn dedup_message_ids(values: &[String]) -> Result<Vec<String>, CoreError> {
    let mut seen = HashSet::with_capacity(values.len());
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        if !is_valid_message_id(value) {
            return Err(CoreError::validation("Invalid message IDs"));
        }
        if seen.insert(value.as_str()) {
            out.push(value.clone());
        }
    }
    Ok(out)
}

/// Validates a signed mailbox address (1..=512 chars, no whitespace or control/DEL chars).
pub fn is_valid_address(value: &str) -> bool {
    let count = value.chars().count();
    count > 0
        && count <= 512
        && !value
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 32 || (c as u32) == 127)
}

/// Validates a T3 / general non-whitespace ASCII-printable+Unicode identifier (1..=512 chars, no <=0x20 or DEL).
pub fn is_valid_identifier(value: &str) -> bool {
    let count = value.chars().count();
    count > 0 && count <= 512 && !value.chars().any(|c| (c as u32) < 33 || (c as u32) == 127)
}

/// Expands a leading `~` or `~/` using `$HOME`.
pub fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~"
        && let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Resolves a path like Python's `Path.resolve()`, canonicalizing the deepest existing
/// ancestor (resolving symlinks) and normalizing any non-existent trailing components.
pub fn resolve_path(path: &Path) -> Result<PathBuf, CoreError> {
    if path.to_string_lossy().contains('\0') {
        return Err(CoreError::validation("Path must not contain NUL bytes"));
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|_| CoreError::io("Cannot determine current working directory"))?
            .join(path)
    };

    // Fast path when the full path exists.
    if let Ok(canonical) = std::fs::canonicalize(&abs) {
        return Ok(canonical);
    }

    // Walk components, resolving existing prefixes as we go, matching Python's Path.resolve().
    let mut current = PathBuf::new();
    let mut unresolved_tail = false;

    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => current.push(p.as_os_str()),
            Component::RootDir => current.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !unresolved_tail {
                    if let Ok(canon) = std::fs::canonicalize(&current) {
                        current = canon;
                    }
                    current.pop();
                } else {
                    current.pop();
                }
            }
            Component::Normal(part) => {
                current.push(part);
                if !unresolved_tail {
                    match std::fs::canonicalize(&current) {
                        Ok(canon) => current = canon,
                        Err(_) => {
                            // Canonicalize parent once before entering non-existent tail.
                            if let Some(parent) = current.parent()
                                && let Ok(canon_parent) = std::fs::canonicalize(parent)
                            {
                                current = canon_parent.join(part);
                            }
                            unresolved_tail = true;
                        }
                    }
                }
            }
        }
    }

    Ok(current)
}

/// Resolves a path field from a config/binding JSON relative to `base_dir`, supporting `~`.
pub fn resolve_local_path(base_dir: &Path, raw: &str) -> Result<PathBuf, CoreError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(CoreError::validation("Path must be a nonempty string"));
    }
    let expanded = expand_tilde(raw);
    let combined = if expanded.is_absolute() {
        expanded
    } else {
        base_dir.join(expanded)
    };
    resolve_path(&combined)
}

/// Computes a relative path from `base` to `target` (equivalent to Python `os.path.relpath`).
pub fn relpath(target: &Path, base: &Path) -> PathBuf {
    let target_comps: Vec<Component<'_>> = target.components().collect();
    let base_comps: Vec<Component<'_>> = base.components().collect();

    let mut common = 0;
    while common < target_comps.len()
        && common < base_comps.len()
        && target_comps[common] == base_comps[common]
    {
        common += 1;
    }

    let mut result = PathBuf::new();
    for _ in common..base_comps.len() {
        result.push("..");
    }
    for comp in &target_comps[common..] {
        result.push(comp.as_os_str());
    }
    if result.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        result
    }
}
