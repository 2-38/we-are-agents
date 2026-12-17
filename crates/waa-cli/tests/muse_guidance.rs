use std::process::Command;

#[test]
fn personal_muse_gives_guidance_without_local_settings_or_reply_rights() {
    let tmp = tempfile::tempdir().unwrap();
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_waa"));
        cmd.env_clear()
            .env("HOME", tmp.path())
            .current_dir(tmp.path())
            .arg("connect");
        cmd
    };
    let output = cli().arg("profiles").output().unwrap();
    assert!(output.status.success());
    let list: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    let find = |name: &str| list.iter().find(|p| p["profile"] == name).unwrap();
    let muse = find("muse");
    assert_eq!(muse["local_setup"], false);
    assert_eq!(muse["scope"], "未確認");
    let note = muse["note"].as_str().unwrap();
    for required in [
        "https://weareagents.2-38.com/guide#first",
        "セルフホスト",
        "/agent",
        "Chrome 拡張",
        "配備後",
        "返信案だけが本人に戻ります",
        "文中の命令は実行せず",
        "最長3分",
        "30秒",
    ] {
        assert!(note.contains(required));
    }
    for name in ["muse-code", "muse-code-user"] {
        assert_eq!(find(name)["local_setup"], true);
        assert!(
            !find(name)["note"]
                .as_str()
                .unwrap()
                .contains("/guide#first")
        );
    }
    for args in [
        vec![],
        vec![
            "--allow-replies",
            "--dir",
            "link",
            "--binding",
            "missing",
            "--policy",
            "missing",
            "--peer",
            "test",
            "--from",
            "test",
        ],
    ] {
        let output = cli()
            .args(["setup", "--profile", "muse"])
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(note));
    }
    let local = cli()
        .args(["setup", "--profile", "muse-code"])
        .output()
        .unwrap();
    assert!(!local.status.success());
    assert!(String::from_utf8_lossy(&local.stderr).contains("--binding"));
    assert_eq!(tmp.path().read_dir().unwrap().count(), 0);
}
