//! `waa viewer serve|code|archive <CONFIG>` against private temporary configs.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Generous limit for any single CLI step; a hang fails the test instead of blocking CI.
const DEADLINE: Duration = Duration::from_secs(30);

fn waa(args: &[&str], config: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_waa"))
        .args(args)
        .arg(config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).unwrap();
            bytes
        })
    };
    let stdout = drain(Box::new(child.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.stderr.take().unwrap()));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "waa {args:?} did not exit within {DEADLINE:?}; stderr: {}",
                String::from_utf8_lossy(&stderr.join().unwrap())
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A canonical 0700 directory holding a 0600 `config.json`.
fn private_config(value: &Value) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::Builder::new()
        .prefix("waa-viewer-cli-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("config.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(value.to_string().as_bytes()).unwrap();
    (dir, path)
}

#[test]
fn every_subcommand_requires_a_private_config() {
    for args in [
        ["viewer", "serve"],
        ["viewer", "code"],
        ["viewer", "archive"],
    ] {
        let (_dir, config) = private_config(&json!({}));
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        let output = waa(&args, &config);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&output).contains("Use a private directory (0700) and config file (0600)"),
            "{args:?}: {}",
            stderr(&output)
        );

        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(config.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
        let output = waa(&args, &config);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(stderr(&output).contains("(0700)"), "{args:?}");
        assert!(!config.with_file_name("config.json.otp").exists());
    }
    let output = waa(&["viewer", "code"], Path::new("/nonexistent/config.json"));
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("Cannot open viewer config"));
}

#[test]
fn code_issues_a_fresh_code_and_stores_only_its_digest() {
    let (_dir, config) = private_config(&json!({}));
    // A symlinked config resolves to its canonical location for the code file.
    let link = config.with_file_name("link.json");
    std::os::unix::fs::symlink(&config, &link).unwrap();
    let output = waa(&["viewer", "code"], &link);
    assert!(output.status.success(), "{}", stderr(&output));
    let code = String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned();
    assert_eq!(code.len(), 16);
    assert!(
        code.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );

    let otp = config.with_file_name("config.json.otp");
    assert_eq!(
        fs::metadata(&otp).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_to_string(&otp).unwrap(),
        hex::encode(Sha256::digest(code.as_bytes()))
    );
    let again = waa(&["viewer", "code"], &config);
    assert!(again.status.success(), "{}", stderr(&again));
    let fresh = String::from_utf8(again.stdout)
        .unwrap()
        .trim_end()
        .to_owned();
    assert_eq!(fresh.len(), 16);
    assert!(
        fresh
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_ne!(fresh, code);
    assert_eq!(
        fs::read_to_string(&otp).unwrap(),
        hex::encode(Sha256::digest(fresh.as_bytes())),
        "re-issuing replaces the stored digest"
    );
}

#[test]
fn archive_creates_missing_sent_archives_after_checking_every_scope() {
    let (dir, config) = private_config(&json!({}));
    let root = fs::canonicalize(dir.path()).unwrap();
    let scope = |name: &str, sent: &Path| {
        json!({
            "name": name, "network": "net", "local": "a", "peer": name,
            "peer_key": "ab".repeat(32), "ledger": root.join("ledger"), "inbox": root.join("inbox"),
            "local_key": "cd".repeat(32), "binding": root.join("binding.json"),
            "adapter": "pi", "session": "s", "sent": sent,
        })
    };
    let archive = |scopes: &[Value]| {
        fs::write(&config, json!({ "direct": scopes }).to_string()).unwrap();
        waa(&["viewer", "archive"], &config)
    };
    let one = root.join("one.sqlite3");
    let output = archive(&[scope("one", &one), scope("skipped", Path::new(""))]);
    assert!(output.status.success(), "{}", stderr(&output));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed, json!({"created": [one], "existing": []}));
    assert_eq!(
        fs::metadata(&one).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let row: Vec<String> = rusqlite::Connection::open(&one)
        .unwrap()
        .query_row("SELECT * FROM scope", [], |r| {
            (0..7).map(|i| r.get(i)).collect()
        })
        .unwrap();
    let binding = root.join("binding.json");
    let expected = [
        binding.to_str().unwrap(),
        "s",
        "pi",
        "net",
        &"cd".repeat(32),
        "a",
        "one",
    ];
    assert_eq!(row, expected);

    // Rerunning after adding a scope creates only the new archive.
    let before = fs::read(&one).unwrap();
    let two = root.join("two.sqlite3");
    let output = archive(&[scope("one", &one), scope("two", &two)]);
    assert!(output.status.success(), "{}", stderr(&output));
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed, json!({"created": [two], "existing": [one]}));
    assert_eq!(
        fs::read(&one).unwrap(),
        before,
        "existing archives are untouched"
    );

    // Every scope is checked before anything is created.
    let three = root.join("three.sqlite3");
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
    let notes = root.join("notes.sqlite3");
    fs::write(&notes, "keep").unwrap();
    fs::set_permissions(&notes, fs::Permissions::from_mode(0o600)).unwrap();
    let mut incomplete = scope("four", &root.join("four.sqlite3"));
    incomplete.as_object_mut().unwrap().remove("session");
    for (second, message) in [
        (
            scope("four", &shared.join("four.sqlite3")),
            "direct[1]: Use a canonical path in a private directory",
        ),
        (incomplete, "direct[1]: Missing archive scope"),
        (
            scope("four", &one),
            "direct[1]: Refusing to overwrite an existing file that is not this scope's sent archive",
        ),
        (
            scope("four", &notes),
            "direct[1]: Refusing to overwrite an existing file that is not this scope's sent archive",
        ),
        (
            scope("four", &three),
            "direct[1]: Use a separate sent archive for each scope",
        ),
    ] {
        let output = archive(&[scope("three", &three), second]);
        assert_eq!(output.status.code(), Some(1), "{message}");
        assert!(stderr(&output).contains(message), "{}", stderr(&output));
        assert!(!three.exists(), "{message}: nothing is created");
    }
    assert_eq!(fs::read_to_string(&notes).unwrap(), "keep");
    assert!(!shared.join("four.sqlite3").exists());
}

#[test]
fn serve_refuses_malformed_configs_clearly() {
    for (value, message) in [
        (json!({"port": "x"}), "Invalid viewer config: port"),
        (json!({"address": "0.0.0.0"}), "Use 127.0.0.1"),
        (
            json!({"groups": "relative.sqlite3"}),
            "groups must be an absolute",
        ),
        (json!({"direct": {}}), "direct must be an array"),
    ] {
        let (_dir, config) = private_config(&value);
        let output = waa(&["viewer", "serve"], &config);
        assert_eq!(output.status.code(), Some(1), "{value}");
        assert!(
            stderr(&output).contains(message),
            "{value}: {}",
            stderr(&output)
        );
    }
    let (_dir, config) = private_config(&json!({}));
    fs::write(&config, "{not json").unwrap();
    let output = waa(&["viewer", "serve"], &config);
    assert!(
        stderr(&output).starts_with("waa: Invalid viewer config"),
        "{}",
        stderr(&output)
    );
}

struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serve_listens_on_the_announced_port_and_logs_nothing_else() {
    let (_dir, config) = private_config(&json!({"port": 0}));
    let mut child = Child(
        Command::new(env!("CARGO_BIN_EXE_waa"))
            .args(["viewer", "serve"])
            .arg(&config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // Read the announcement on a thread so a server that never prints it fails the test
    // (the child is killed on drop) instead of blocking forever.
    let (sent, announced) = mpsc::channel();
    let mut stderr = BufReader::new(child.0.stderr.take().unwrap());
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        stderr.read_line(&mut line).unwrap();
        sent.send(line).unwrap();
        stderr
    });
    let line = announced
        .recv_timeout(DEADLINE)
        .unwrap_or_else(|_| panic!("no announcement within {DEADLINE:?}"));
    let mut stderr = reader.join().unwrap();
    let url = line
        .strip_prefix("waa viewer listening on http://")
        .and_then(|rest| rest.trim_end().strip_suffix('/'))
        .unwrap_or_else(|| panic!("unexpected announcement: {line:?}"))
        .to_owned();
    assert!(
        url.starts_with("127.0.0.1:") && !url.ends_with(":0"),
        "{url}"
    );

    let code = waa(&["viewer", "code"], &config);
    let code = String::from_utf8(code.stdout).unwrap();
    let mut stream = TcpStream::connect(&url).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST /login HTTP/1.1\r\nHost: {url}\r\nX-WAA-Viewer: 1\r\nContent-Length: 16\r\n\
         Connection: close\r\n\r\n{}",
        code.trim_end()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    let token = response.rsplit("\r\n\r\n").next().unwrap();
    assert!(!token.is_empty());

    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert!(!rest.contains(code.trim_end()) && !rest.contains(token.trim_matches('"')));
    assert_eq!(rest, "", "nothing about requests is logged");
    let mut stdout = String::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert_eq!(stdout, "");
}
