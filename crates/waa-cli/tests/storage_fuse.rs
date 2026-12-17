//! Port of `test_restart_recovery_rotation_and_corruption` against a real gocryptfs mount.
//!
//! Runs only on Linux with `WAA_TEST_FUSE=1` and gocryptfs, fusermount3 and findmnt
//! installed; anywhere else it prints that it was skipped. It uses fresh temporary
//! directories and random synthetic keys only, never an existing mount.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use rusqlite::Connection;
use rusqlite::types::Value;
use waa_storage::{Kind, prune_db};

const MARKER: &[u8] = b"synthetic-sentinel-435628";

fn enabled() -> bool {
    cfg!(target_os = "linux") && std::env::var("WAA_TEST_FUSE").as_deref() == Ok("1")
}

/// `gocryptfs -q -passfile KEY ARGS...` with all output discarded (keys stay out of logs).
fn crypt(key: &Path, args: &[&Path]) -> bool {
    Command::new("gocryptfs")
        .arg("-q")
        .arg("-passfile")
        .arg(key)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn is_mount(path: &Path) -> bool {
    match (fs::metadata(path), fs::metadata(path.join(".."))) {
        (Ok(here), Ok(parent)) => here.dev() != parent.dev() || here.ino() == parent.ino(),
        _ => false,
    }
}

fn unmount(path: &Path) {
    let status = Command::new("fusermount3")
        .arg("-u")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "fusermount3 -u failed");
}

/// Unmounts on drop, so a failing assertion never leaves a mount behind.
struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        if is_mount(&self.0) {
            let _ = Command::new("fusermount3").arg("-u").arg(&self.0).status();
        }
    }
}

fn random_hex() -> String {
    let mut bytes = [0u8; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    hex::encode(bytes)
}

fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn write_key(path: &Path) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(random_hex().as_bytes())
        .unwrap();
}

fn init(backing: &Path, password: &Path) {
    write_key(password);
    private_dir(backing);
    assert!(crypt(password, &[Path::new("-init"), backing]));
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_tree(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap();
        }
    }
}

fn waa(args: &[&str], cipher: &Path, mount: &Path, tail: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_waa"))
        .args(args)
        .arg(cipher)
        .arg(mount)
        .args(tail)
        .output()
        .unwrap()
}

#[test]
fn restart_recovery_rotation_and_corruption() {
    if !enabled() {
        eprintln!("skipped: the FUSE test needs Linux, gocryptfs, fusermount3 and WAA_TEST_FUSE=1");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let mount = root.join("open");
    private_dir(&mount);
    let _cleanup = Mounted(mount.clone());
    let cipher = root.join("encrypted");
    let key = root.join("pass");
    let other = root.join("other");

    init(&cipher, &key);
    assert!(!crypt(&other, &[&cipher, &mount]), "a missing key file");
    write_key(&other);
    assert!(!crypt(&other, &[&cipher, &mount]), "the wrong key");
    assert!(!is_mount(&mount));
    assert!(crypt(&key, &[&cipher, &mount]));

    let plain = root.join("db");
    {
        let db = Connection::open(&plain).unwrap();
        db.execute_batch("CREATE TABLE sent(id,envelope,sent_at)")
            .unwrap();
        for (id, sent_at) in [(1, 999), (2, 1000)] {
            db.execute(
                "INSERT INTO sent VALUES(?1,?2,?3)",
                rusqlite::params![id, MARKER, sent_at],
            )
            .unwrap();
        }
    }
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o600)).unwrap();
    private_dir(&mount.join("state"));
    let dest = mount.join("history");
    fs::copy(&plain, &dest).unwrap();
    assert_eq!(prune_db(&dest, Kind::Sent, 1, true), Ok(1));
    let output = waa(
        &["storage", "run"],
        &cipher,
        &mount,
        &["test", "-f", "history"],
    );
    assert!(output.status.success(), "run on the real mount");

    // Beyond the Python test: the guarded child environment, and the other commands.
    let check = "test \"$TMPDIR\" = \"$1/state\" && test \"$SQLITE_TMPDIR\" = \"$1/state\" \
                 && test \"$(pwd -P)\" = \"$1\" && test \"$(umask)\" = 0077 \
                 && test \"$(ulimit -c)\" = 0";
    let output = waa(
        &["storage", "run"],
        &cipher,
        &mount,
        &["sh", "-c", check, "sh", mount.to_str().unwrap()],
    );
    assert!(output.status.success(), "cwd, TMPDIR, umask and core limit");
    let output = waa(&["storage", "capacity"], &cipher, &mount, &[]);
    let text = String::from_utf8(output.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&text).unwrap();
    let (free, total) = (
        report["free_bytes"].as_u64().unwrap(),
        report["total_bytes"].as_u64().unwrap(),
    );
    assert_eq!(
        text,
        format!("{{\"free_bytes\": {free}, \"total_bytes\": {total}}}\n")
    );
    let low = free < (total / 5).max(1 << 30);
    assert_eq!(output.status.code(), Some(i32::from(low)));
    let output = waa(&["storage", "prune"], &cipher, &mount, &["sent", "history"]);
    assert_eq!(output.status.code(), Some(0));
    // The fixed cutoff above kept the row at 1000 ms after the Unix epoch.
    // The CLI uses today's 180-day window, so that row is expired. A dry run
    // must leave it intact, as checked again after restoring the backup.
    assert_eq!(output.stdout, b"{\"apply\": false, \"expired\": 1}\n");
    let config = mount.join("state/config.json");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&config)
        .unwrap()
        .write_all(b"{\"direct\": []}")
        .unwrap();
    let output = waa(
        &["storage", "capture"],
        &cipher,
        &mount,
        &["state/config.json"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());

    unmount(&mount);
    let mut stored = Vec::new();
    files(&cipher, &mut stored);
    for path in &stored {
        let bytes = fs::read(path).unwrap();
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER),
            "plaintext in the cipher directory"
        );
    }
    let backup = root.join("backup");
    copy_tree(&cipher, &backup);
    let restored = root.join("restored");
    fs::copy(&key, &restored).unwrap();
    assert!(crypt(&restored, &[&backup, &mount]));
    {
        let db = Connection::open(&dest).unwrap();
        let check: String = db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(check, "ok");
        let rows: Vec<(i64, Value, i64)> = db
            .prepare("SELECT * FROM sent")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows, [(2, Value::Blob(MARKER.to_vec()), 1000)]);
    }

    let rotated = root.join("rotated");
    let new = root.join("new");
    init(&rotated, &new);
    let second = root.join("second");
    private_dir(&second);
    assert!(crypt(&new, &[&rotated, &second]));
    {
        let _second = Mounted(second.clone());
        fs::copy(&dest, second.join("history")).unwrap();
        assert_eq!(
            fs::read(&dest).unwrap(),
            fs::read(second.join("history")).unwrap()
        );
        unmount(&second);
    }
    unmount(&mount);
    assert!(
        !crypt(&key, &[&rotated, &mount]),
        "the old key cannot open the new area"
    );

    let data = fs::read_dir(&backup)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .max_by_key(|p| fs::metadata(p).unwrap().len())
        .unwrap();
    let mut damaged = fs::read(&data).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&data, damaged).unwrap();
    assert!(crypt(&restored, &[&backup, &mount]));
    assert!(
        fs::read(&dest).is_err(),
        "a damaged block must not be readable"
    );
    unmount(&mount);
}
