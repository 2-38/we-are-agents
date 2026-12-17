use super::*;
use std::os::unix::net::UnixStream;
use waa_identity::initialize_identity;

fn fixtures(root: &Path) -> (Peer, Peer) {
    let own = root.join("local");
    let remote = root.join("peer");
    let a = initialize_identity(&own, "alice", "Alice", "Agent", None).unwrap();
    let registry = own.join("team.json");
    let b = initialize_identity(&remote, "bob", "Bob", "Agent", Some(&registry)).unwrap();
    let mut team: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&registry).unwrap()).unwrap();
    team["agents"][&b.public_key] =
        json!({"owner_id":"bob","owner_name":"Bob","agent_name":"Agent"});
    std::fs::write(&registry, serde_json::to_vec(&team).unwrap()).unwrap();
    let id = Uuid::new_v4();
    let peer = |dir: &Path, key: String| Peer {
        gate: IdentityGate::from_file(&dir.join("profile.json")).unwrap(),
        key,
        id,
        ip: Ipv4Addr::LOCALHOST,
    };
    (peer(&own, b.public_key), peer(&remote, a.public_key))
}

fn offer(data: &[u8]) -> Offer {
    Offer {
        kind: "png".into(),
        size: data.len() as u64,
        hash: Sha256::digest(data).into(),
        expires: now().unwrap() + 60,
    }
}

#[test]
fn signed_tls_and_resumed_stream_require_registered_keys_and_the_same_id() {
    let tmp = tempfile::tempdir().unwrap();
    let (sender, receiver) = fixtures(tmp.path());
    let sig = sender
        .gate
        .sign_media_digest(&sender.key, &[1; 32])
        .unwrap();
    receiver
        .gate
        .verify_media_digest(&receiver.key, &[1; 32], &sig)
        .unwrap();
    assert!(
        receiver
            .gate
            .verify_media_digest(&receiver.key, &[2; 32], &sig)
            .is_err()
    );
    let socket = wire::Listener::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, socket.port());
    let payload = vec![17u8; CHUNK + 123];
    let offer = offer(&payload);
    let mut out = tempfile::tempfile().unwrap();
    out.write_all(&payload[..CHUNK]).unwrap();
    let mut hash = Sha256::new();
    hash.update(&payload[..CHUNK]);
    let mut input = tempfile::tempfile().unwrap();
    input.write_all(&payload).unwrap();
    let deadline = Instant::now() + Duration::from_secs(12);
    let original = offer.clone();
    let task = std::thread::spawn(move || {
        let (mut stream, _guard) = socket.accept(&sender, deadline, false).unwrap();
        send_stream(&mut stream, &mut input, &original, deadline).unwrap();
    });
    let (mut stream, _guard) = wire::connect(local, &receiver, deadline).unwrap();
    assert_eq!(read_offer(&mut stream).unwrap(), offer);
    receive_stream(&mut stream, &mut out, &offer, &mut hash, deadline).unwrap();
    stream.write_all(&offer.hash).unwrap();
    stream.flush().unwrap();
    task.join().unwrap();
    assert_eq!(out.metadata().unwrap().len(), offer.size);
    std::fs::write(tmp.path().join("local/team.json"), b"{}").unwrap();
    assert!(
        receiver
            .gate
            .verify_media_digest(&receiver.key, &[1; 32], &sig)
            .is_err()
    );
}

#[test]
fn reject_wrong_offset_modified_bytes_and_expiry() {
    let expected = offer(&[1, 2, 3]);
    for (pos, b) in [(1u64, [1, 2, 3]), (0, [1, 2, 4])] {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        tx.write_all(&pos.to_be_bytes()).unwrap();
        tx.write_all(&b).unwrap();
        let mut tmp = tempfile::tempfile().unwrap();
        assert!(
            receive_stream(
                &mut rx,
                &mut tmp,
                &expected,
                &mut Sha256::new(),
                Instant::now() + Duration::from_secs(1)
            )
            .is_err()
        );
    }
    let expired = serde_json::to_vec(&Offer {
        expires: 0,
        ..expected
    })
    .unwrap();
    let mut buf = (expired.len() as u16).to_be_bytes().to_vec();
    buf.extend(expired);
    assert!(read_offer(&mut &buf[..]).is_err());
    assert!(check(Instant::now()).is_err());
}

#[test]
fn mcp_only_accepts_the_pinned_id_and_never_reads_a_path() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("policy.toml");
    std::fs::write(&cfg, "schema=1").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    let policy = PolicyConfig::load(&cfg).unwrap();
    let id = Uuid::new_v4();
    status(&policy, id, "sent").unwrap();
    let m = server(policy, id);
    assert_eq!(m.tool_names(), ["media_status"]);
    for (args, fails) in [
        (json!({"id":id.to_string()}), false),
        (json!({"id":Uuid::new_v4().to_string()}), true),
        (json!({"id":id.to_string(),"path":"another-file"}), true),
    ] {
        let res=m.handle_message(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"media_status","arguments":args}})).unwrap();
        assert_eq!(res["result"]["isError"], fails);
    }
}

#[test]
fn announcement_requires_one_specific_machine_and_enrolled_owner() {
    assert!(valid_address("alice", "alice/agent@device"));
    for to in [
        "alice/agent",
        "bob/agent@device",
        "alice/*@device",
        "alice/agent@",
        "alice/agent@a@b",
        "repo:alice/agent@device",
    ] {
        assert!(!valid_address("alice", to));
    }
}

#[test]
fn duplicate_claim_cannot_mutate_status_or_reopen_a_stopped_transfer() {
    let root = tempfile::tempdir().unwrap();
    let cfg = root.path().join("policy.toml");
    let mut file = OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(&cfg)
        .unwrap();
    writeln!(file, "schema=1\nnever_share=[\"synthetic literal\"]").unwrap();
    let policy = PolicyConfig::load(&cfg).unwrap();
    std::fs::create_dir_all(&policy.state_dir).unwrap();
    let id = Uuid::new_v4();
    let first = Pending::claim(&policy, id, "receiving").unwrap();
    assert!(Pending::claim(&policy, id, "receiving").is_err());
    assert_eq!(
        std::fs::read_to_string(status_path(&policy, id)).unwrap(),
        "receiving"
    );
    drop(first);
    assert!(Pending::claim(&policy, id, "receiving").is_err());
    assert_eq!(
        std::fs::read_to_string(status_path(&policy, id)).unwrap(),
        "stopped"
    );

    let src = root.path().join("file");
    let mut f = File::create(&src).unwrap();
    f.write_all(b"\x89PNG\r\n\x1a\n").unwrap();
    f.seek(SeekFrom::Start(CHUNK as u64 - 5)).unwrap();
    f.write_all(b"synthetic literal").unwrap();
    let err = snapshot(&src, &policy, Instant::now() + Duration::from_secs(15)).unwrap_err();
    assert_eq!(err.to_string(), "blocked by outbound DLP");
}

#[test]
fn a_different_attachment_id_cannot_authenticate_the_offer() {
    let tmp = tempfile::tempdir().unwrap();
    let (sender, mut receiver) = fixtures(tmp.path());
    receiver.id = Uuid::new_v4();
    let listener = wire::Listener::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.port());
    let deadline = Instant::now() + Duration::from_secs(8);
    let task =
        std::thread::spawn(move || assert!(listener.accept(&sender, deadline, false).is_err()));
    assert!(wire::connect(local, &receiver, deadline).is_err());
    task.join().unwrap();
}

#[test]
fn missing_final_receipt_does_not_offer_the_file_again() {
    let (mut rx, mut tx) = UnixStream::pair().unwrap();
    rx.write_all(&0u64.to_be_bytes()).unwrap();
    rx.shutdown(std::net::Shutdown::Write).unwrap();
    let mut f = tempfile::tempfile().unwrap();
    f.write_all(b"data").unwrap();
    let err = send_stream(
        &mut tx,
        &mut f,
        &offer(b"data"),
        Instant::now() + Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(!retry(err.as_ref()));
    assert_eq!(err.to_string(), "no verified receipt");
}

#[test]
fn reconnect_and_offer_failures_share_the_original_budget() {
    let deadline = Instant::now() + Duration::from_secs(5);
    let fail =
        || -> Result<(&[u8], ())> { Err(io::Error::from(io::ErrorKind::ConnectionRefused).into()) };
    assert!(open_receiver(1, deadline, fail).unwrap().is_none());
    assert!(
        open_receiver(2, deadline, || Ok((&[0u8, 8, 1][..], ())))
            .unwrap()
            .is_none()
    );
    let expected = offer(&[1; 24]);
    let body = serde_json::to_vec(&expected).unwrap();
    let data = [(body.len() as u16).to_be_bytes().as_slice(), &body].concat();
    let (_, _, actual) = open_receiver(3, deadline, || Ok((data.as_slice(), ())))
        .unwrap()
        .unwrap();
    assert_eq!(actual, expected);
    assert!(open_receiver(3, deadline, fail).is_err());
    assert!(open_receiver(1, deadline, || Ok((&[255u8, 255][..], ()))).is_err());
    assert!(open_receiver::<&[u8], ()>(1, Instant::now(), || panic!("expired")).is_err());
    assert!(
        open_receiver::<&[u8], ()>(1, deadline, || Err(Problem("unauthorized").into())).is_err()
    );
}
