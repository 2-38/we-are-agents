use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use waa_identity::{
    GroupManifest, GroupMember, GroupRole, GroupSignParams, IdentityGate, ManifestSyncOutcome,
    initialize_identity, validate_manifest_update, validate_manifest_update_with_chain,
};

struct GroupFixture {
    _temp: tempfile::TempDir,
    owner: IdentityGate,
    owner_pub: String,
    project_bot: IdentityGate,
    project_bot_pub: String,
    partner_bot: IdentityGate,
    partner_bot_pub: String,
    late_peer: IdentityGate,
    late_peer_pub: String,
    observer: IdentityGate,
    observer_pub: String,
    root: PathBuf,
}

impl GroupFixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("waa-grp-id-")
            .tempdir_in("/tmp")
            .unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();

        let owner_dir = root.join("owner");
        let pbot_dir = root.join("pbot");
        let fbot_dir = root.join("fbot");
        let late_dir = root.join("late");
        let obs_dir = root.join("obs");

        let owner_info =
            initialize_identity(&owner_dir, "kan", "Kan", "Kan Owner CLI", None).unwrap();
        let reg_path = owner_dir.join("team.json");
        let pbot_info = initialize_identity(
            &pbot_dir,
            "kan",
            "Kan",
            "koujo-koujo Master",
            Some(&reg_path),
        )
        .unwrap();
        let fbot_info = initialize_identity(
            &fbot_dir,
            "furuta",
            "Furuta",
            "Furuta Orca Bot",
            Some(&reg_path),
        )
        .unwrap();
        // NOTE: Intentionally do NOT add `late_peer` to `pbot`'s team.json initially,
        // only enroll `late_peer` in its own copy of the registry with the same network_id,
        // to prove newly added members via in-band `manifest_sync` verify without manual team.json redistribution!
        let late_info = initialize_identity(
            &late_dir,
            "sato",
            "Sato",
            "Sato Helper Bot",
            Some(&reg_path),
        )
        .unwrap();
        let obs_info = initialize_identity(
            &obs_dir,
            "auditor",
            "Auditor",
            "Observer Bot",
            Some(&reg_path),
        )
        .unwrap();

        let mut reg: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
        for info in [&pbot_info, &fbot_info, &obs_info] {
            reg["agents"][&info.public_key] = json!({
                "owner_id": info.owner_id,
                "owner_name": info.owner_name,
                "agent_name": info.agent_name,
            });
        }
        fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

        // Give `late_peer` its own registry file enrolling itself under the same network_id.
        let late_reg_path = late_dir.join("team-late.json");
        let mut late_reg = reg.clone();
        late_reg["agents"][&late_info.public_key] = json!({
            "owner_id": late_info.owner_id,
            "owner_name": late_info.owner_name,
            "agent_name": late_info.agent_name,
        });
        fs::write(&late_reg_path, serde_json::to_string(&late_reg).unwrap()).unwrap();
        let mut late_prof: Value =
            serde_json::from_str(&fs::read_to_string(late_dir.join("profile.json")).unwrap())
                .unwrap();
        late_prof["registry_file"] = Value::from("team-late.json");
        fs::write(
            late_dir.join("profile.json"),
            serde_json::to_string(&late_prof).unwrap(),
        )
        .unwrap();

        let owner = IdentityGate::from_file(&owner_dir.join("profile.json")).unwrap();
        let project_bot = IdentityGate::from_file(&pbot_dir.join("profile.json")).unwrap();
        let partner_bot = IdentityGate::from_file(&fbot_dir.join("profile.json")).unwrap();
        let late_peer = IdentityGate::from_file(&late_dir.join("profile.json")).unwrap();
        let observer = IdentityGate::from_file(&obs_dir.join("profile.json")).unwrap();

        Self {
            _temp: temp,
            owner,
            owner_pub: owner_info.public_key,
            project_bot,
            project_bot_pub: pbot_info.public_key,
            partner_bot,
            partner_bot_pub: fbot_info.public_key,
            late_peer,
            late_peer_pub: late_info.public_key,
            observer,
            observer_pub: obs_info.public_key,
            root,
        }
    }

    fn member(
        pub_key: &str,
        addr: &str,
        oid: &str,
        oname: &str,
        aname: &str,
        role: GroupRole,
    ) -> GroupMember {
        GroupMember {
            public_key: pub_key.to_string(),
            address: addr.to_string(),
            owner_id: oid.to_string(),
            owner_name: oname.to_string(),
            agent_name: aname.to_string(),
            role,
            label: Some(aname.to_string()),
        }
    }
}

#[test]
fn group_manifest_lifecycle_inband_sync_revocation_and_anti_equivocation() {
    let f = GroupFixture::new();

    // 1. Owner creates epoch 1 and adds project_bot (epoch 2) and partner_bot (epoch 3).
    let m1 = f
        .owner
        .create_group(
            "grp_koujo",
            "工場向上グループ",
            "kan/owner@mbp",
            Some("Kan"),
        )
        .unwrap();
    assert_eq!(m1.group_epoch, 1);
    assert!(m1.prev_manifest_sha256.is_none());

    let m2 = f
        .owner
        .add_group_member(
            "grp_koujo",
            GroupFixture::member(
                &f.project_bot_pub,
                "kan/orca-koujo@mbp",
                "kan",
                "Kan",
                "koujo-koujo Master",
                GroupRole::ProjectBot,
            ),
        )
        .unwrap();
    assert_eq!(m2.group_epoch, 2);
    assert_eq!(
        m2.prev_manifest_sha256.as_deref(),
        Some(m1.canonical_sha256().unwrap().as_str())
    );

    let m3 = f
        .owner
        .add_group_member(
            "grp_koujo",
            GroupFixture::member(
                &f.partner_bot_pub,
                "furuta/orca-main@mac",
                "furuta",
                "Furuta",
                "Furuta Orca Bot",
                GroupRole::PartnerBot,
            ),
        )
        .unwrap();
    assert_eq!(m3.group_epoch, 3);

    // 2. Bootstrap project_bot and partner_bot via export + import (--expected-owner).
    let export_path = f.root.join("grp_koujo_e3.json");
    f.owner.export_group("grp_koujo", &export_path).unwrap();

    // Wrong expected owner must be refused!
    assert!(
        f.project_bot
            .import_group(&export_path, &f.partner_bot_pub)
            .is_err()
    );
    f.project_bot
        .import_group(&export_path, &f.owner_pub)
        .unwrap();
    f.partner_bot
        .import_group(&export_path, &f.owner_pub)
        .unwrap();

    // 3. Non-owner CANNOT mutate manifest!
    assert!(
        f.project_bot
            .add_group_member(
                "grp_koujo",
                GroupFixture::member(
                    &f.late_peer_pub,
                    "sato/bot@mac",
                    "sato",
                    "Sato",
                    "Sato Bot",
                    GroupRole::PartnerBot,
                ),
            )
            .is_err()
    );

    // 4. Owner adds `late_peer` (epoch 4) — NOTE `late_peer` is NOT in project_bot's team.json!
    let m4 = f
        .owner
        .add_group_member(
            "grp_koujo",
            GroupFixture::member(
                &f.late_peer_pub,
                "sato/bot@mac",
                "sato",
                "Sato",
                "Sato Helper Bot",
                GroupRole::PartnerBot,
            ),
        )
        .unwrap();
    assert_eq!(m4.group_epoch, 4);

    // Build an in-band `manifest_sync` control message + a follow-up message from `late_peer`
    // in the SAME inbox batch!
    let sync_body = json!({
        "action": "manifest_sync",
        "manifest": m4,
        "chain": [],
    })
    .to_string();
    let (sync_env, _, _) = f
        .owner
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: m4.group_epoch,
            thread_id: "ctrl_sync_e4",
            turn_seq: 4,
            kind: "control",
            sender: "kan/owner@mbp",
            recipient: "kan/orca-koujo@mbp",
            participants: &m4.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "sync-e4",
            body: &sync_body,
        })
        .unwrap();

    let (late_msg_env, late_logical_id, _) = f
        .late_peer
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: m4.group_epoch,
            thread_id: "thr_csv",
            turn_seq: 1,
            kind: "message",
            sender: "sato/bot@mac",
            recipient: "kan/orca-koujo@mbp",
            participants: &m4.active_participants(),
            reply_to: None,
            wake: true,
            idempotency_key: "late-hello-1",
            body: "CSV仕様の件、参加しました。",
        })
        .unwrap();

    let res = f
        .project_bot
        .filter_inbox(
            &json!({
                "text": "RAW",
                "messages": [
                    { "id": "m-sync-4", "wake": false, "reply_to": null, "body": sync_env },
                    { "id": "m-late-1", "wake": true, "reply_to": null, "body": late_msg_env },
                ]
            }),
            "kan/orca-koujo",
            Some("mbp"),
        )
        .unwrap();
    assert_eq!(res["quarantined"], json!([]));
    assert_eq!(res["messages"].as_array().unwrap().len(), 2);
    assert_eq!(res["messages"][0]["control_action"], "manifest_sync");
    assert_eq!(res["messages"][0]["manifest_sync_outcome"], "applied");
    // Newly added member verified immediately without updating team.json!
    assert_eq!(res["messages"][1]["logical_msg_id"], late_logical_id);
    assert_eq!(
        res["messages"][1]["verified_identity"]["public_key"],
        f.late_peer_pub
    );
    assert_eq!(
        res["messages"][1]["verified_identity"]["role"],
        "partner_bot"
    );
    assert_eq!(
        f.project_bot
            .group_store()
            .load("grp_koujo")
            .unwrap()
            .group_epoch,
        4
    );

    // 5. Cross-recipient replay MUST be rejected (`wrong_recipient`).
    let cross_res = f
        .partner_bot
        .filter_inbox(
            &json!({
                "text": "RAW",
                "messages": [
                    { "id": "m-cross-1", "wake": true, "reply_to": null, "body": late_msg_env },
                ]
            }),
            "furuta/orca-main",
            Some("mac"),
        )
        .unwrap();
    assert_eq!(cross_res["messages"], json!([]));
    assert_eq!(cross_res["quarantined"][0]["reason"], "wrong_recipient");

    // 6. Anti-equivocation: omitting a participant from `participants` MUST be rejected!
    let partial_participants = vec![f.owner_pub.clone(), f.project_bot_pub.clone()];
    let (equiv_env, _, _) = f
        .owner
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 4,
            thread_id: "thr_csv",
            turn_seq: 2,
            kind: "message",
            sender: "kan/owner@mbp",
            recipient: "kan/orca-koujo@mbp",
            participants: &partial_participants,
            reply_to: None,
            wake: true,
            idempotency_key: "equiv-1",
            body: "Hidden message",
        })
        .unwrap();
    let eq_res = f
        .project_bot
        .filter_inbox(
            &json!({
                "text": "RAW",
                "messages": [
                    { "id": "m-eq-1", "wake": true, "reply_to": null, "body": equiv_env },
                ]
            }),
            "kan/orca-koujo",
            Some("mbp"),
        )
        .unwrap();
    assert_eq!(eq_res["messages"], json!([]));
    assert_eq!(
        eq_res["quarantined"][0]["reason"],
        "group_participants_mismatch"
    );

    // 7. Same logical_msg_id replayed under a different Reason message_id MUST be rejected!
    let replay_res = f
        .project_bot
        .filter_inbox(
            &json!({
                "text": "RAW",
                "messages": [
                    { "id": "m-late-1-replayed", "wake": true, "reply_to": null, "body": late_msg_env },
                ]
            }),
            "kan/orca-koujo",
            Some("mbp"),
        )
        .unwrap();
    assert_eq!(replay_res["messages"], json!([]));
    assert_eq!(replay_res["quarantined"][0]["reason"], "replayed_message");

    // 8. Owner removes `late_peer` (epoch 5) and syncs -> subsequent message from `late_peer` quarantined as `group_member_revoked`!
    let (m5, removed) = f
        .owner
        .remove_group_member("grp_koujo", &f.late_peer_pub)
        .unwrap();
    assert_eq!(m5.group_epoch, 5);
    assert_eq!(removed.unwrap().public_key, f.late_peer_pub);
    assert!(m5.is_revoked(&f.late_peer_pub));

    // Apply m5 on project_bot via apply_manifest_sync.
    let applied = f.project_bot.apply_manifest_sync(&m5, &[]).unwrap();
    assert_eq!(
        applied,
        ManifestSyncOutcome::Applied {
            old_epoch: 4,
            new_epoch: 5
        }
    );

    let (revoked_env, _, _) = f
        .late_peer
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 5,
            thread_id: "thr_csv",
            turn_seq: 3,
            kind: "message",
            sender: "sato/bot@mac",
            recipient: "kan/orca-koujo@mbp",
            participants: &m5.active_participants(),
            reply_to: None,
            wake: true,
            idempotency_key: "late-after-revoke",
            body: "Should be blocked",
        })
        .unwrap();
    let rev_res = f
        .project_bot
        .filter_inbox(
            &json!({
                "text": "RAW",
                "messages": [
                    { "id": "m-rev-1", "wake": true, "reply_to": null, "body": revoked_env },
                ]
            }),
            "kan/orca-koujo",
            Some("mbp"),
        )
        .unwrap();
    assert_eq!(rev_res["messages"], json!([]));
    assert_eq!(rev_res["quarantined"][0]["reason"], "group_member_revoked");

    // 9. Epoch rollback (sending m3 or m4 to epoch-5 peer) MUST be rejected as `manifest_epoch_rollback`!
    assert_eq!(
        validate_manifest_update(&m5, &m4),
        ManifestSyncOutcome::EpochRollback {
            local_epoch: 5,
            incoming_epoch: 4
        }
    );

    // 10. Skipped-epoch catch-up (partner_bot is still at epoch 3, receives m5 directly) MUST succeed!
    let catchup = f.partner_bot.apply_manifest_sync(&m5, &[]).unwrap();
    assert_eq!(
        catchup,
        ManifestSyncOutcome::Applied {
            old_epoch: 3,
            new_epoch: 5
        }
    );

    // 11. Manifest equivocation (conflicting owner-signed manifest at same epoch 5) MUST be detected!
    // Create a second independent fork at epoch 5 by re-importing m4 on a temp owner copy and pausing it.
    let mut forked_m5 = m5.clone();
    forked_m5.paused = !m5.paused;
    // Sign forked_m5 using owner's gate by resetting owner's store to m4 temporarily:
    f.owner.group_store().save(&m4).unwrap();
    let forked_signed: GroupManifest = f.owner.set_group_paused("grp_koujo", true).unwrap();
    assert_eq!(forked_signed.group_epoch, 5);
    assert_ne!(
        forked_signed.canonical_sha256().unwrap(),
        m5.canonical_sha256().unwrap()
    );
    match validate_manifest_update_with_chain(&m5, &forked_signed, &[]) {
        ManifestSyncOutcome::Equivocation { epoch, .. } => assert_eq!(epoch, 5),
        other => panic!("Expected Equivocation, got {other:?}"),
    }

    // Also verify filter_inbox quarantines equivocation with structured metadata and NEVER overwrites local manifest!
    let eq_sync_body = json!({
        "action": "manifest_sync",
        "manifest": forked_signed,
        "chain": [],
    })
    .to_string();
    let (eq_sync_env, _, _) = f
        .owner
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 5,
            thread_id: "ctrl_sync_e5_fork",
            turn_seq: 5,
            kind: "control",
            sender: "kan/owner@mbp",
            recipient: "kan/orca-koujo@mbp",
            participants: &forked_signed.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "sync-e5-fork",
            body: &eq_sync_body,
        })
        .unwrap();
    let eq_sync_res = f
        .project_bot
        .filter_inbox(
            &json!({
                "text": "RAW",
                "messages": [
                    { "id": "m-eq-sync", "wake": false, "reply_to": null, "body": eq_sync_env },
                ]
            }),
            "kan/orca-koujo",
            Some("mbp"),
        )
        .unwrap();
    assert_eq!(eq_sync_res["messages"], json!([]));
    assert_eq!(
        eq_sync_res["quarantined"][0]["reason"],
        "manifest_equivocation"
    );
    assert_eq!(eq_sync_res["quarantined"][0]["group_id"], "grp_koujo");
    // Local manifest remains untouched (not paused)!
    assert!(
        !f.project_bot
            .group_store()
            .load("grp_koujo")
            .unwrap()
            .paused
    );

    // 12. Observer cannot post (`group_role_forbidden`) and non-owner cannot send `pause` (`group_control_forbidden`).
    f.owner.group_store().save(&m5).unwrap();
    let m6 = f
        .owner
        .add_group_member(
            "grp_koujo",
            GroupFixture::member(
                &f.observer_pub,
                "auditor/obs@box",
                "auditor",
                "Auditor",
                "Observer Bot",
                GroupRole::Observer,
            ),
        )
        .unwrap();
    f.project_bot.apply_manifest_sync(&m6, &[]).unwrap();

    let (obs_env, _, _) = f
        .observer
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 6,
            thread_id: "thr_obs",
            turn_seq: 1,
            kind: "message",
            sender: "auditor/obs@box",
            recipient: "kan/orca-koujo@mbp",
            participants: &m6.active_participants(),
            reply_to: None,
            wake: true,
            idempotency_key: "obs-1",
            body: "Observer trying to post",
        })
        .unwrap();
    let (bot_pause_env, _, _) = f
        .partner_bot
        .sign_group(&GroupSignParams {
            group_id: "grp_koujo",
            group_epoch: 6,
            thread_id: "ctrl_group",
            turn_seq: 6,
            kind: "control",
            sender: "furuta/orca-main@mac",
            recipient: "kan/orca-koujo@mbp",
            participants: &m6.active_participants(),
            reply_to: None,
            wake: false,
            idempotency_key: "bot-pause-1",
            body: r#"{"action":"pause","thread_id":null,"reason":"fake"}"#,
        })
        .unwrap();
    let role_res = f
        .project_bot
        .filter_inbox(
            &json!({
                "text": "RAW",
                "messages": [
                    { "id": "m-obs-1", "wake": true, "reply_to": null, "body": obs_env },
                    { "id": "m-bot-pause", "wake": false, "reply_to": null, "body": bot_pause_env },
                ]
            }),
            "kan/orca-koujo",
            Some("mbp"),
        )
        .unwrap();
    assert_eq!(role_res["messages"], json!([]));
    assert_eq!(role_res["quarantined"][0]["reason"], "group_role_forbidden");
    assert_eq!(
        role_res["quarantined"][1]["reason"],
        "group_control_forbidden"
    );
}
