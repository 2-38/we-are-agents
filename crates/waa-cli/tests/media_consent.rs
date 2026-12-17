use std::{
    io::Write,
    net::TcpListener,
    process::{Command, Stdio},
};

#[test]
fn media_requires_one_selection_and_terminal_consent() {
    let home = tempfile::tempdir().unwrap();
    let policy = home.path().join("policy.toml");
    let endpoint = TcpListener::bind("127.0.0.1:0").unwrap();
    endpoint.set_nonblocking(true).unwrap();
    let data = format!(
        "schema=1\n[llm]\nmode='http_override'\n[llm.http_override]\nmodel='synthetic'\nprovider='openai'\nendpoint='http://{}/v1/chat/completions'\n",
        endpoint.local_addr().unwrap()
    );
    waa_core::bootstrap::atomic_write(&policy, data.as_bytes(), 0o600).unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_waa"));
        cmd.env_clear()
            .env("HOME", home.path())
            .args(["orca", "diagnose", "--policy"])
            .arg(&policy);
        cmd
    };
    for args in [
        vec!["--media", "image"],
        vec!["--run", "--media", "image", "--media", "frames"],
        vec!["--run", "--media", "file"],
    ] {
        assert_eq!(cli().args(args).output().unwrap().status.code(), Some(2));
    }
    for kind in ["image", "frames", "mp4"] {
        let mut child = cli()
            .args(["--run", "--media", kind])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"YES\n");
        let result = child.wait_with_output().unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("端末確認"));
    }
    let report = cli().output().unwrap();
    assert!(report.status.success());
    let status: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    for key in ["image", "frames", "video"] {
        assert_eq!(status["media_checks"][key]["reason"], "未実施");
    }
    assert_eq!(
        endpoint.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
