//! One-time login codes and in-memory sessions.
//!
//! `waa viewer code` stores only the SHA-256 of a fresh 16-hex-character code next to the
//! config. A login consumes the file when the digest matches and the file is younger than
//! three minutes. Sessions are random bearer tokens kept in process memory only.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// A code is accepted while its file is `0 <= age < 180 s` old.
pub const CODE_TTL: Duration = Duration::from_secs(180);
/// Sessions expire one hour after login (monotonic clock).
pub const SESSION_TTL: Duration = Duration::from_secs(3600);
/// Length of a login code in bytes (16 lowercase hex characters).
pub const CODE_LEN: usize = 16;

/// Issues a new code: writes its SHA-256 hex digest to a fresh 0600 temporary file in the
/// same directory and renames it over `otp_path`, so the previous code stops working.
pub fn issue_code(otp_path: &Path) -> io::Result<String> {
    let (Some(directory), Some(name)) = (otp_path.parent(), otp_path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid code file path",
        ));
    };
    let code = hex::encode(random::<8>()?);
    let mut temporary = name.to_os_string();
    temporary.push(format!(".{}.tmp", hex::encode(random::<8>()?)));
    let temporary = directory.join(temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let digest = hex::encode(Sha256::digest(code.as_bytes()));
    let stored = file
        .write_all(digest.as_bytes())
        .and_then(|()| fs::rename(&temporary, otp_path));
    if stored.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    stored.map(|()| code)
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|_| io::Error::other("system random source unavailable"))?;
    Ok(bytes)
}

/// Accepts `code` once: the code file must be a regular file younger than [`CODE_TTL`]
/// (a future modification time is rejected) holding the code's SHA-256 hex digest.
fn consume_code(path: &Path, code: &[u8], now: SystemTime) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    let fresh = metadata
        .modified()
        .ok()
        .and_then(|modified| now.duration_since(modified).ok())
        .is_some_and(|age| age < CODE_TTL);
    if !metadata.is_file() || !fresh {
        return false;
    }
    let mut stored = Vec::with_capacity(64);
    let read = File::open(path).and_then(|file| file.take(65).read_to_end(&mut stored));
    let expected = hex::encode(Sha256::digest(code));
    read.is_ok() && constant_time_eq(&stored, expected.as_bytes()) && fs::remove_file(path).is_ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let difference = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && std::hint::black_box(difference) == 0
}

/// Active bearer tokens (stored as SHA-256) and their monotonic expiry.
#[derive(Debug, Default)]
pub struct Sessions {
    expiries: HashMap<[u8; 32], Instant>,
}

impl Sessions {
    /// A new 32-byte random token, base64url without padding (43 characters).
    pub fn create(&mut self, now: Instant, ttl: Duration) -> Option<String> {
        self.prune(now);
        let token = URL_SAFE_NO_PAD.encode(random::<32>().ok()?);
        self.expiries.insert(token_key(&token), now + ttl);
        Some(token)
    }

    pub fn is_active(&mut self, token: &str, now: Instant) -> bool {
        self.prune(now);
        self.expiries.contains_key(&token_key(token))
    }

    pub fn revoke(&mut self, token: &str, now: Instant) -> bool {
        self.prune(now);
        self.expiries.remove(&token_key(token)).is_some()
    }

    pub fn len(&self) -> usize {
        self.expiries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn prune(&mut self, now: Instant) {
        self.expiries.retain(|_, expiry| *expiry > now);
    }
}

fn token_key(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Login and session checks for one viewer process.
pub struct Access {
    otp_path: PathBuf,
    session_ttl: Duration,
    sessions: Mutex<Sessions>,
}

impl Access {
    pub fn new(otp_path: PathBuf) -> Self {
        Self::with_session_ttl(otp_path, SESSION_TTL)
    }

    pub fn with_session_ttl(otp_path: PathBuf, session_ttl: Duration) -> Self {
        Self {
            otp_path,
            session_ttl,
            sessions: Mutex::default(),
        }
    }

    /// Exchanges a valid one-time code for a session token. Logins are serialized, so a
    /// code is accepted at most once.
    pub fn login(&self, code: &[u8]) -> Option<String> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if !consume_code(&self.otp_path, code, SystemTime::now()) {
            return None;
        }
        sessions.create(Instant::now(), self.session_ttl)
    }

    pub fn is_active(&self, token: &str) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.is_active(token, Instant::now())
    }

    pub fn logout(&self, token: &str) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.revoke(token, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::SystemTime;

    fn otp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("config.json.otp");
        (dir, path)
    }

    fn set_mtime(path: &Path, time: SystemTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    #[test]
    fn issued_codes_store_only_a_private_digest() {
        let (dir, path) = otp();
        let code = issue_code(&path).unwrap();
        assert_eq!(code.len(), 16);
        assert!(
            code.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            hex::encode(Sha256::digest(code.as_bytes()))
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let next = issue_code(&path).unwrap();
        assert_ne!(code, next);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["config.json.otp"], "no temporary files remain");
    }

    #[test]
    fn codes_are_single_use_and_reissue_invalidates_the_previous_one() {
        let (_dir, path) = otp();
        let access = Access::new(path.clone());
        let old = issue_code(&path).unwrap();
        let new = issue_code(&path).unwrap();
        assert_eq!(access.login(old.as_bytes()), None);
        assert_eq!(access.login(b"0000000000000000"), None);
        let token = access.login(new.as_bytes()).unwrap();
        assert_eq!(token.len(), 43);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert!(access.is_active(&token));
        assert!(!path.exists(), "a used code is deleted");
        assert_eq!(access.login(new.as_bytes()), None);
    }

    #[test]
    fn codes_expire_after_three_minutes_and_reject_future_times() {
        let (_dir, path) = otp();
        let access = Access::new(path.clone());
        let code = issue_code(&path).unwrap();
        let now = SystemTime::now();
        set_mtime(&path, now - Duration::from_secs(181));
        assert_eq!(access.login(code.as_bytes()), None);
        set_mtime(&path, now + Duration::from_secs(60));
        assert_eq!(access.login(code.as_bytes()), None);
        assert!(path.exists(), "rejected attempts do not consume the code");
        set_mtime(&path, now - Duration::from_secs(170));
        assert!(access.login(code.as_bytes()).is_some());
    }

    #[test]
    fn symlinked_or_oversized_code_files_are_rejected() {
        let (dir, path) = otp();
        let access = Access::new(path.clone());
        let code = issue_code(&path).unwrap();
        let real = dir.path().join("real");
        fs::rename(&path, &real).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert_eq!(access.login(code.as_bytes()), None);
        fs::remove_file(&path).unwrap();
        let digest = hex::encode(Sha256::digest(code.as_bytes()));
        fs::write(&path, format!("{digest}{digest}")).unwrap();
        assert_eq!(access.login(code.as_bytes()), None);
    }

    #[test]
    fn sessions_expire_and_logout_revokes() {
        let mut sessions = Sessions::default();
        let start = Instant::now();
        let ttl = Duration::from_secs(3600);
        let token = sessions.create(start, ttl).unwrap();
        let other = sessions.create(start, ttl).unwrap();
        assert_ne!(token, other);
        assert!(sessions.is_active(&token, start + Duration::from_secs(3599)));
        assert!(!sessions.is_active(&token, start + ttl));
        assert!(sessions.is_empty(), "expired sessions are pruned");

        let token = sessions.create(start, ttl).unwrap();
        assert!(!sessions.is_active("unknown", start));
        assert!(!sessions.revoke("unknown", start));
        assert!(sessions.revoke(&token, start));
        assert!(!sessions.is_active(&token, start));
        assert!(!sessions.revoke(&token, start));
    }

    #[test]
    fn access_sessions_use_the_configured_ttl() {
        let (_dir, path) = otp();
        let access = Access::with_session_ttl(path.clone(), Duration::from_millis(500));
        let token = access.login(issue_code(&path).unwrap().as_bytes()).unwrap();
        assert!(access.is_active(&token));
        std::thread::sleep(Duration::from_millis(600));
        assert!(!access.is_active(&token));

        let access = Access::new(path.clone());
        let token = access.login(issue_code(&path).unwrap().as_bytes()).unwrap();
        assert!(access.logout(&token));
        assert!(!access.is_active(&token));
        assert!(!access.logout(&token));
    }
}
