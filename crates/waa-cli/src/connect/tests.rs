use super::*;
use waa_identity::initialize_identity;

fn fixture() -> (tempfile::TempDir, PathBuf, Link) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let local = root.join("local");
    initialize_identity(&local, "alice", "Alice", "Agent", None).unwrap();
    let team = local.join("team.json");
    let b = initialize_identity(&root.join("remote"), "bob", "Bob", "Peer", Some(&team)).unwrap();
    let mut registry: Value = serde_json::from_slice(&fs::read(&team).unwrap()).unwrap();
    registry["agents"][&b.public_key] =
        json!({"owner_id":"bob","owner_name":"Bob","agent_name":"Peer"});
    save(&local, "team.json", &registry).unwrap();
    save(
        &root,
        "binding.json",
        &json!({"reason_state":root,"workspace":root,"identity":local.join("profile.json")}),
    )
    .unwrap();
    let policy = root.join("policy.toml");
    atomic_write(&policy,format!("schema=1\n[tiers.colleague]\ndescription='test'\n[peers.'{}']\nlabel='peer'\ntier='colleague'\n",b.public_key).as_bytes(),0o600).unwrap();
    let dir = local.join("test");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let mut link = Link {
        id: Uuid::new_v4().to_string(),
        profile: "t3-code".into(),
        project_id: Some("sandbox".into()),
        binding: root.join("binding.json"),
        policy,
        peer: "peer".into(),
        from: "bob/test@lab".into(),
        replies: false,
        seal: String::new(),
    };
    link.seal = link.context().unwrap().1;
    save(&dir, "link.json", &link).unwrap();
    (tmp, dir, link)
}

#[test]
fn isolated_grant_cannot_follow_another_process_or_survive_revocation() {
    let (_tmp, dir, link) = fixture();
    let instance = Uuid::new_v4().simple().to_string();
    assert_eq!(owner_status(&dir).unwrap()["status"], "未設定");
    let _lease = lock(&dir, "server.lock").unwrap().unwrap();
    atomic_write(&dir.join("instance"), instance.as_bytes(), 0o600).unwrap();
    assert_eq!(owner_status(&dir).unwrap()["status"], "承認待ち");
    assert!(link.active(&dir, &instance).is_err());
    let issued = now().unwrap();
    for (until, ok) in [
        (issued, false),
        (issued + 3601, false),
        (issued + 900, true),
    ] {
        save(
            &dir,
            "grant.json",
            &Grant {
                instance: instance.clone(),
                issued,
                start_ns: ticks().unwrap(),
                until,
            },
        )
        .unwrap();
        assert_eq!(link.active(&dir, &instance).is_ok(), ok);
    }
    assert!(link.active(&dir, "other").is_err());
    assert_eq!(owner_status(&dir).unwrap()["status"], "接続済み");
    execute(Commands::Disconnect { dir: dir.clone() }).unwrap();
    assert!(link.active(&dir, &instance).is_err());
    assert_eq!(owner_status(&dir).unwrap()["status"], "切断済み");
}

#[test]
fn t3_scoped_only_and_policy_changes_block_access() {
    let (_tmp, dir, mut link) = fixture();
    let val: Value = serde_json::from_str(&link.fragment(&dir).unwrap()).unwrap();
    assert!(val.get("mcpServers").is_none());
    assert_eq!(
        val["projectSettingsOverrides"]["sandbox"]["mcpServers"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    for id in [None, Some("__proto__".into()), Some("bad/id".into())] {
        link.project_id = id;
        assert!(link.fragment(&dir).is_err());
    }
    let mut link = Link::load(&dir).unwrap();
    link.replies = true;
    assert!(link.validate(&dir).is_err());
    link.replies = false;
    atomic_write(&link.policy, b"schema=1", 0o600).unwrap();
    assert!(link.validate(&dir).is_err());
}

#[test]
fn inbox_filters_sender_key_address_groups_and_excess_bytes() {
    let (_tmp, dir, link) = fixture();
    let ctx = link.validate(&dir).unwrap();
    let direct = json!({"id":"one","verified_identity":{"public_key":ctx.key},"from":"bob/test","body":"data"});
    let mut messages = vec![direct.clone()];
    for (field, value) in [
        ("from", json!("bob/other")),
        ("from", json!("bob/test@other")),
        ("verified_identity", json!({})),
        ("protocol", json!("waa-group-v1")),
        ("body", json!("x".repeat(ctx.policy.max_inbound_bytes + 1))),
    ] {
        let mut bad = direct.clone();
        bad[field] = value;
        messages.push(bad)
    }
    let seen = link.selected(&ctx, &json!({"messages":messages})).unwrap();
    assert_eq!(seen, vec![json!({"id":"one","untrusted_text":"data"})]);
}

#[test]
fn expired_permission_cannot_revive_when_wall_clock_rolls_back() {
    let dir = tempfile::tempdir().unwrap();
    for (wall, instant) in [(110, 2), (105, 10_000_000_001), (99, 2), (105, 0)] {
        let g = Grant {
            instance: Uuid::new_v4().to_string(),
            issued: 100,
            until: 110,
            start_ns: 1,
        };
        assert!(g.check_time(dir.path(), 105, 2).is_ok());
        assert!(g.check_time(dir.path(), wall, instant).is_err());
        assert!(g.check_time(dir.path(), 105, 3).is_err());
    }
}
