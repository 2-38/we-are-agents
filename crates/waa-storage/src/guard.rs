//! The mount guard and the private-file check every command relies on.

use std::env;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::StorageError;

/// Proof that `enter` checked the mount. The process now works inside the mount with umask
/// 077 and core dumps disabled; children started from it inherit both.
#[derive(Debug, Clone)]
pub struct Guard {
    mount: PathBuf,
    state: PathBuf,
}

impl Guard {
    /// The checked mount, which is also the current directory.
    pub fn mount(&self) -> &Path {
        &self.mount
    }

    /// `MOUNT/state`: the only place for temporary files (`TMPDIR`, `SQLITE_TMPDIR`).
    pub fn state(&self) -> &Path {
        &self.state
    }
}

fn uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

fn c_path(path: &Path) -> Result<CString, StorageError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| StorageError)
}

/// `path` resolves to itself: it exists, and no component is a symlink, `.` or `..`.
fn is_canonical(path: &Path) -> bool {
    fs::canonicalize(path).is_ok_and(|resolved| resolved == path)
}

/// Checks that `mount` is the owner's gocryptfs mount of `cipher` before anything runs on it.
///
/// The mount must be absolute and canonical. The process changes into it first, which pins
/// it (a normal unmount fails while it is in use). It must be owned by the current user,
/// closed to group and others, and still the same directory as `.`. `findmnt` must report it
/// as a `fuse.gocryptfs` mount of the canonical `cipher`; without `findmnt` (such as on macOS)
/// this fails closed. Then the umask becomes 077, core dumps are disabled, and `MOUNT/state`
/// must be a canonical, private, writable directory on the same device.
pub fn enter(cipher: &Path, mount: &Path) -> Result<Guard, StorageError> {
    if !mount.is_absolute() || !is_canonical(mount) {
        return Err(StorageError);
    }
    env::set_current_dir(mount)?;
    let info = fs::metadata(mount)?;
    let here = fs::metadata(".")?;
    if info.uid() != uid()
        || info.mode() & 0o077 != 0
        || (info.dev(), info.ino()) != (here.dev(), here.ino())
    {
        return Err(StorageError);
    }
    let source = fs::canonicalize(cipher)?;
    let found = Command::new("findmnt")
        .arg("--mountpoint")
        .arg(mount)
        .arg("--source")
        .arg(&source)
        .args(["--types", "fuse.gocryptfs"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !found.success() {
        return Err(StorageError);
    }
    // SAFETY: umask has no preconditions and cannot fail.
    unsafe { libc::umask(0o077) };
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `no_core` is a valid rlimit for the duration of the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        return Err(StorageError);
    }
    let state = mount.join("state");
    if !is_canonical(&state) {
        return Err(StorageError);
    }
    let meta = fs::metadata(&state)?;
    // SAFETY: the path is a valid NUL-terminated string for the duration of the call.
    let writable = unsafe { libc::access(c_path(&state)?.as_ptr(), libc::W_OK) } == 0;
    if meta.dev() != info.dev() || !meta.is_dir() || meta.mode() & 0o077 != 0 || !writable {
        return Err(StorageError);
    }
    Ok(Guard {
        mount: mount.to_owned(),
        state,
    })
}

/// Resolves `path` against `mount` (an absolute `path` replaces it) and returns it only when
/// it is a canonical regular file inside the mount, on the mount's device, with a single
/// link, owned by the current user and closed to group and others.
pub fn private_file(mount: &Path, path: &Path) -> Result<PathBuf, StorageError> {
    let path = mount.join(path);
    let info = fs::metadata(&path)?;
    if !path.starts_with(mount)
        || !is_canonical(&path)
        || !info.is_file()
        || info.nlink() != 1
        || info.dev() != fs::metadata(mount)?.dev()
        || info.uid() != uid()
        || info.mode() & 0o077 != 0
    {
        return Err(StorageError);
    }
    Ok(path)
}

/// Free and total bytes of a file system, as Python's `shutil.disk_usage` reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    /// Bytes available to unprivileged users (`f_bavail * f_frsize`).
    pub free_bytes: u64,
    /// Size of the file system (`f_blocks * f_frsize`).
    pub total_bytes: u64,
}

impl Capacity {
    /// Less than 20% or less than 1 GiB is free.
    pub fn is_low(&self) -> bool {
        self.free_bytes < (self.total_bytes / 5).max(1 << 30)
    }
}

/// `statvfs` of the file system holding `mount`.
pub fn capacity(mount: &Path) -> Result<Capacity, StorageError> {
    let path = c_path(mount)?;
    // SAFETY: statvfs is plain old data; all-zero bytes are a valid value.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the duration of the call.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(StorageError);
    }
    #[allow(clippy::useless_conversion)] // the field widths differ between Linux and macOS
    let (blocks, available, fragment) = (
        u64::from(stat.f_blocks),
        u64::from(stat.f_bavail),
        u64::from(stat.f_frsize),
    );
    Ok(Capacity {
        free_bytes: available.saturating_mul(fragment),
        total_bytes: blocks.saturating_mul(fragment),
    })
}
