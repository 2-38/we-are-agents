//! Owner-operated storage tools for one private gocryptfs mount at a time (Linux).
//!
//! `enter` refuses to continue unless the mount is the owner's gocryptfs mount of the given
//! cipher directory, so nothing falls back to plaintext storage. Retention pruning erases only
//! content and keeps every row used for replay protection or sequence allocation. `capture`
//! keeps a local copy of verified direct receipts for the read-only viewer.

mod capture;
mod guard;
mod prune;

pub use capture::{capture, capture_config};
pub use guard::{Capacity, Guard, capacity, enter, private_file};
pub use prune::{Kind, prune, prune_audit, prune_db};

/// Retention window: 180 days in seconds. Content older than `now - WINDOW` expires.
pub const WINDOW: i64 = 180 * 86_400;

/// A storage check or maintenance failure. Details are dropped on purpose: paths, row content,
/// keys and envelopes must never reach logs or terminals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("storage check or maintenance failed")]
pub struct StorageError;

impl From<std::io::Error> for StorageError {
    fn from(_: std::io::Error) -> Self {
        StorageError
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(_: rusqlite::Error) -> Self {
        StorageError
    }
}

impl From<waa_viewer::history::HistoryError> for StorageError {
    fn from(_: waa_viewer::history::HistoryError) -> Self {
        StorageError
    }
}

/// Current UTC time in whole seconds since the Unix epoch, like Python's `int(time.time())`.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}
