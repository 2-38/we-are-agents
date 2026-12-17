//! `waa storage capacity|run|prune|capture` without a gocryptfs mount: every command must
//! fail closed with only the generic line, and `run` must never start the program.
//! The mounted behaviour is covered by `storage_fuse.rs` (Linux, `WAA_TEST_FUSE=1`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const RETENTION_FAILED: &str =
    "Storage check or maintenance failed. Check mount, permissions, schema and space.\n";
const CAPTURE_FAILED: &str =
    "Cannot archive incoming messages. Check encrypted storage and scope.\n";

fn waa(args: &[&str], paths: &[&Path], tail: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_waa"))
        .args(args)
        .args(paths)
        .args(tail)
        .output()
        .unwrap()
}

/// A canonical owner-only directory with a private `state/` and private files in it: it
/// passes every check before `findmnt`, so only the missing gocryptfs mount refuses it.
fn plain_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(root.join("state")).unwrap();
    fs::set_permissions(root.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
    for (name, bytes) in [
        (
            "state/audit.jsonl",
            &b"{\"timestamp\":\"1970-01-01T00:00:00Z\"}\n"[..],
        ),
        ("state/config.json", b"{\"direct\": []}"),
    ] {
        fs::write(root.join(name), bytes).unwrap();
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    (dir, root)
}

fn assert_refused(output: &Output, message: &str, what: &str) {
    assert_eq!(output.status.code(), Some(1), "{what}");
    assert!(output.stdout.is_empty(), "{what}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), message, "{what}");
}

#[test]
fn no_plaintext_fallback() {
    let (_dir, root) = plain_dir();
    let target = root.join("db");
    let output = waa(
        &["storage", "run"],
        &[&root, &root],
        &["touch", target.to_str().unwrap()],
    );
    assert_ne!(output.status.code(), Some(0));
    assert!(!target.exists(), "the program must never start");
    assert_refused(&output, RETENTION_FAILED, "run");
}

#[test]
fn every_command_fails_closed_with_only_the_generic_line() {
    let (_dir, root) = plain_dir();
    let cases: [(&[&str], &[&str], &str); 5] = [
        (&["storage", "capacity"], &[], RETENTION_FAILED),
        (
            &["storage", "prune"],
            &["audit", "state/audit.jsonl"],
            RETENTION_FAILED,
        ),
        (
            &["storage", "prune", "--apply"],
            &["audit", "state/audit.jsonl"],
            RETENTION_FAILED,
        ),
        (
            &["storage", "capture"],
            &["state/config.json"],
            CAPTURE_FAILED,
        ),
        (&["storage", "run"], &["true"], RETENTION_FAILED),
    ];
    for (args, tail, message) in cases {
        let output = waa(args, &[&root, &root], tail);
        assert_refused(&output, message, &format!("{args:?}"));
    }
    // Nothing was pruned.
    assert_eq!(
        fs::read(root.join("state/audit.jsonl")).unwrap(),
        b"{\"timestamp\":\"1970-01-01T00:00:00Z\"}\n"
    );

    // Non-canonical, relative, missing or shared mounts are refused the same way.
    let link = tempfile::tempdir().unwrap();
    let link = link.path().canonicalize().unwrap().join("link");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o750)).unwrap();
    for mount in [
        link.as_path(),
        Path::new("relative"),
        Path::new("/nonexistent/waa-mount"),
        root.as_path(),
    ] {
        let output = waa(&["storage", "capacity"], &[&root, mount], &[]);
        assert_refused(&output, RETENTION_FAILED, &format!("{mount:?}"));
        let output = waa(
            &["storage", "capture"],
            &[&root, mount],
            &["state/config.json"],
        );
        assert_refused(&output, CAPTURE_FAILED, &format!("{mount:?}"));
    }
}

#[test]
fn usage_errors_exit_2_before_any_check() {
    let (_dir, root) = plain_dir();
    for (args, tail) in [
        (&["storage", "run"][..], &[][..]),
        (&["storage", "prune"], &["everything", "state/audit.jsonl"]),
        (&["storage", "prune"], &["groups"]),
        (&["storage", "capture"], &[]),
        (&["storage", "capacity"], &["extra"]),
    ] {
        let output = waa(args, &[&root, &root], tail);
        assert_eq!(output.status.code(), Some(2), "{args:?} {tail:?}");
    }
}
