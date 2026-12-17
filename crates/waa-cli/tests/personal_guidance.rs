use std::process::Command;

#[test]
fn personal_assistants_give_guidance_without_local_settings_or_reply_rights() {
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
    assert!(!note.contains("first-pickle"));
    let pickle = find("pickle");
    assert_eq!(pickle["local_setup"], false);
    assert_eq!(pickle["scope"], "未確認");
    let pickle_note = pickle["note"].as_str().unwrap();
    for required in [
        "https://weareagents.2-38.com/guide#first-pickle",
        "/guide#pickle",
        "Open Browser",
        "共有した後に I'm done",
        "セルフホスト",
        "/agent",
        "配備後",
        "返信案だけが本人に戻ります",
    ] {
        assert!(pickle_note.contains(required));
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
    for (name, guide) in [("muse", note), ("pickle", pickle_note)] {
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
                .args(["setup", "--profile", name])
                .args(args)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8_lossy(&output.stderr).contains(guide));
        }
    }
    let local = cli()
        .args(["setup", "--profile", "muse-code"])
        .output()
        .unwrap();
    assert!(!local.status.success());
    assert!(String::from_utf8_lossy(&local.stderr).contains("--binding"));
    assert_eq!(tmp.path().read_dir().unwrap().count(), 0);
}
