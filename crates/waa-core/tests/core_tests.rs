use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::os::unix::net::UnixListener;
use std::thread;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use waa_core::bootstrap::{checked_archive, load_lock};
use waa_core::network::{
    MAX_NDJSON_LINE_BYTES, read_ndjson_response, read_ndjson_response_bounded,
};
use waa_core::runtime::{prepare_network, read_invite_file, relay_url, ticket_relay};
use waa_core::{NetworkClient, NetworkError, NetworkTransport};

fn make_tar_gz(name: &str, payload: &[u8], symlink_target: Option<&str>) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = tar::Builder::new(&mut encoder);
        let mut header = tar::Header::new_gnu();
        if let Some(target) = symlink_target {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_cksum();
            builder.append_link(&mut header, name, target).unwrap();
        } else {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, payload).unwrap();
        }
        builder.finish().unwrap();
    }
    encoder.finish().unwrap()
}

fn make_tar_gz_raw_traversal(raw_name: &[u8], payload: &[u8]) -> Vec<u8> {
    // Construct a minimal POSIX ustar header manually so we can include `../` bytes
    // that tar::Builder refuses to emit.
    let mut tar_bytes = Vec::new();
    let mut header = [0u8; 512];
    header[..raw_name.len()].copy_from_slice(raw_name);
    header[100..107].copy_from_slice(b"0000755");
    header[108..115].copy_from_slice(b"0000000");
    header[116..123].copy_from_slice(b"0000000");
    let size_octal = format!("{:011o}", payload.len());
    header[124..135].copy_from_slice(size_octal.as_bytes());
    header[136..147].copy_from_slice(b"00000000000");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    let cksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());
    tar_bytes.extend_from_slice(&header);
    tar_bytes.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    tar_bytes.extend(std::iter::repeat_n(0u8, pad));
    tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).unwrap();
    encoder.finish().unwrap()
}

fn make_ticket(prefix: &str, relay: &str) -> String {
    format!(
        "{prefix}{}",
        URL_SAFE_NO_PAD.encode(json!({"relay":relay}).to_string())
    )
}

#[test]
fn bootstrap_checksum_symlink_and_traversal_checks() {
    let good = make_tar_gz("dir/sample-tool", b"binary", None);
    let good_digest = hex::encode(Sha256::digest(&good));
    assert_eq!(
        checked_archive(&good, &good_digest, "sample-tool").unwrap(),
        b"binary"
    );

    let err = checked_archive(&good, &"0".repeat(64), "sample-tool").unwrap_err();
    assert!(err.to_string().contains("Checksum mismatch"));

    let link = make_tar_gz("sample-tool", b"", Some("/bin/sh"));
    let link_digest = hex::encode(Sha256::digest(&link));
    let err = checked_archive(&link, &link_digest, "sample-tool").unwrap_err();
    assert!(err.to_string().contains("regular"));

    let trav = make_tar_gz_raw_traversal(b"../../sample-tool", b"binary");
    let trav_digest = hex::encode(Sha256::digest(&trav));
    let err = checked_archive(&trav, &trav_digest, "sample-tool").unwrap_err();
    assert!(err.to_string().contains("traversal"));

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let lock = load_lock(root).unwrap();
    assert_eq!(lock.schema, 1);
    assert_eq!(lock.tools.len(), 1);
    assert!(lock.tools.contains_key("iroh-relay"));
}

#[test]
fn relay_url_validation_and_ticket_extraction() {
    for bad in [
        "http://relay.internal",
        "https://user:secret@relay.internal",
        "https://relay.reasonmachines.com",
        "https://sub.iroh.link",
        "https://reasonmachines.com",
        "https://iroh.link",
        "https://relay.internal/?token=secret",
        "https://relay.internal/#frag",
        "https://relay.internal/extra/path",
    ] {
        assert!(relay_url(bad).is_err(), "expected error for {bad}");
    }

    assert_eq!(
        relay_url("http://127.0.0.1:3340").unwrap(),
        "http://127.0.0.1:3340/"
    );
    assert_eq!(
        relay_url("http://[::1]:3340").unwrap(),
        "http://[::1]:3340/"
    );
    assert_eq!(
        relay_url("http://localhost:80").unwrap(),
        "http://localhost/"
    );
    assert_eq!(
        relay_url("https://relay.internal:443").unwrap(),
        "https://relay.internal/"
    );

    assert_eq!(
        ticket_relay(&make_ticket("waa1-", "https://relay.internal/")).unwrap(),
        "https://relay.internal/"
    );
    assert!(ticket_relay(&make_ticket("rn1-", "https://relay.internal")).is_err());
    assert!(ticket_relay(&make_ticket("waa1-", "")).is_err());
}

#[test]
fn prepare_network_hardens_config_and_enforces_relay_pinning() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");

    // Join with empty or wrong relay must fail before creating waa-relay.json.
    assert!(
        prepare_network(
            &state,
            "https://relay.internal",
            &["join".to_string(), make_ticket("rn1-", "")]
        )
        .is_err()
    );
    assert!(
        prepare_network(
            &state,
            "https://relay.internal",
            &[
                "join".to_string(),
                make_ticket("waa1-", "https://other.internal")
            ]
        )
        .is_err()
    );
    assert!(!state.join("waa-relay.json").exists());

    // Init injects --relay and --no-setup and creates hardened config.toml.
    let prepared = prepare_network(
        &state,
        "https://relay.internal",
        &["init".to_string(), "team".to_string()],
    )
    .unwrap();
    assert_eq!(
        prepared,
        vec![
            "init",
            "team",
            "--relay",
            "https://relay.internal/",
            "--no-setup"
        ]
    );
    assert!(state.join("waa-relay.json").is_file());
    let cfg = fs::read_to_string(state.join("config.toml")).unwrap();
    assert!(cfg.contains("share_unmanaged = false"));
    assert!(cfg.contains("auto_update = false"));

    // Switching relay on existing state is refused.
    let err = prepare_network(&state, "https://other.internal", &["who".to_string()]).unwrap_err();
    assert!(err.to_string().contains("another relay"));

    // Blocked subcommands are refused.
    for blocked in ["setup", "upgrade", "relay", "proof"] {
        assert!(prepare_network(&state, "https://relay.internal", &[blocked.to_string()]).is_err());
    }

    // Tampered config.toml is refused.
    fs::write(
        state.join("config.toml"),
        "share_unmanaged = true\nlan = false\ntray = false\nreason = false\nauto_update = false\n",
    )
    .unwrap();
    assert!(prepare_network(&state, "https://relay.internal", &["who".to_string()]).is_err());
}

#[test]
fn prepare_network_rejects_unknown_commands_before_touching_state() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");

    // Typos, flags, case variants and a bare separator must not create or pin any state.
    for unknown in [
        "whoo", "Who", "INIT", "--help", "-h", "--as", "--", "status", " who",
    ] {
        let err =
            prepare_network(&state, "https://relay.internal", &[unknown.to_string()]).unwrap_err();
        assert!(
            err.to_string().contains("Unknown network command"),
            "expected unknown-command error for {unknown:?}, got: {err}"
        );
        assert!(
            !state.exists(),
            "state directory must not be created for unknown command {unknown:?}"
        );
    }

    // Every command the engine implements is still accepted and pins the relay.
    for (idx, ok) in ["who", "team", "link", "daemon"].iter().enumerate() {
        let state = dir.path().join(format!("state-{idx}"));
        let prepared =
            prepare_network(&state, "https://relay.internal", &[ok.to_string()]).unwrap();
        assert_eq!(prepared[0], *ok);
        assert!(state.join("waa-relay.json").is_file());
    }
}

#[test]
fn prepare_network_init_validates_every_relay_flag_and_keeps_flags_before_separator() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");

    // Repeated --relay / --relay= overrides with a different relay must be rejected.
    let mismatch_cases: &[&[&str]] = &[
        &[
            "init",
            "team",
            "--relay",
            "https://relay.internal",
            "--relay",
            "https://other.internal",
        ],
        &[
            "init",
            "team",
            "--relay",
            "https://relay.internal",
            "--relay=https://other.internal",
        ],
        &[
            "init",
            "team",
            "--relay=https://relay.internal",
            "--relay=https://other.internal",
        ],
        &[
            "init",
            "team",
            "--relay=https://relay.internal",
            "--relay",
            "https://other.internal",
        ],
        &["init", "team", "--relay=https://relay.internal", "--relay"],
    ];
    for case in mismatch_cases {
        let args: Vec<String> = case.iter().map(|s| (*s).to_string()).collect();
        let err = prepare_network(&state, "https://relay.internal", &args).unwrap_err();
        assert!(
            err.to_string().contains("Init relay must match"),
            "expected relay mismatch for {case:?}, got: {err}"
        );
    }
    assert!(!state.join("waa-relay.json").exists());

    // Multiple matching --relay forms are accepted.
    let matched = prepare_network(
        &state,
        "https://relay.internal",
        &[
            "init".to_string(),
            "team".to_string(),
            "--relay".to_string(),
            "https://relay.internal".to_string(),
            "--relay=https://relay.internal:443".to_string(),
        ],
    )
    .unwrap();
    assert_eq!(
        matched,
        vec![
            "init",
            "team",
            "--relay",
            "https://relay.internal",
            "--relay=https://relay.internal:443",
            "--no-setup",
        ]
    );

    // Injected --relay and --no-setup must appear before `--` so they remain flags.
    let with_sep = prepare_network(
        &state,
        "https://relay.internal",
        &["init".to_string(), "--".to_string(), "team".to_string()],
    )
    .unwrap();
    assert_eq!(
        with_sep,
        vec![
            "init",
            "--relay",
            "https://relay.internal/",
            "--no-setup",
            "--",
            "team",
        ]
    );
}

#[test]
fn legacy_data_is_not_modified_by_setup() {
    let dir = tempfile::tempdir().unwrap();
    for file in ["network.db", "key", "config.toml"] {
        fs::write(dir.path().join(file), b"preserve").unwrap();
    }
    assert!(
        prepare_network(
            dir.path(),
            "https://relay.internal",
            &["init".into(), "team".into()]
        )
        .is_err()
    );
    for file in ["network.db", "key", "config.toml"] {
        assert_eq!(fs::read(dir.path().join(file)).unwrap(), b"preserve");
    }
    assert!(!dir.path().join("waa.key").exists());
}

#[test]
fn invite_file_validation_never_leaks_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invite.txt");

    let cases: &[(&[u8], &str)] = &[
        (b" \r\n", "empty"),
        (b"example-one\nexample-two", "single line"),
        (b"example-\xff", "UTF-8"),
        (
            &[b"example".as_slice(), &vec![b' '; 20000]].concat(),
            "too large",
        ),
    ];
    for (content, expected) in cases {
        fs::write(&path, content).unwrap();
        let err = read_invite_file(&path).unwrap_err().to_string();
        assert!(err.contains(expected), "expected '{expected}' in '{err}'");
        assert!(!err.contains("example"));
    }

    // BOM + CRLF at exact 16384 limit succeeds; 16385 fails.
    let mut exact = vec![0xef, 0xbb, 0xbf];
    exact.extend(std::iter::repeat_n(b'a', 16384));
    exact.extend_from_slice(b"\r\n");
    fs::write(&path, &exact).unwrap();
    assert_eq!(read_invite_file(&path).unwrap(), "a".repeat(16384));

    fs::write(&path, "a".repeat(16385)).unwrap();
    assert!(
        read_invite_file(&path)
            .unwrap_err()
            .to_string()
            .contains("too large")
    );
}

#[test]
fn network_ndjson_skips_deliver_events_and_distinguishes_disconnect() {
    let stream = concat!(
        "{\"event\":\"deliver\",\"message\":{\"id\":\"m1\"}}\n",
        "{\"id\":1,\"ok\":true,\"result\":{\"address\":\"alice/cli\"}}\n"
    );
    let mut cursor = Cursor::new(stream.as_bytes());
    let result = read_ndjson_response(&mut cursor, 1).unwrap();
    assert_eq!(result["address"], "alice/cli");

    let mut eof_cursor = Cursor::new(b"" as &[u8]);
    assert!(matches!(
        read_ndjson_response(&mut eof_cursor, 1),
        Err(NetworkError::Disconnected(_))
    ));

    let mut partial_cursor = Cursor::new(b"{\"id\":1" as &[u8]);
    assert!(matches!(
        read_ndjson_response(&mut partial_cursor, 1),
        Err(NetworkError::Disconnected(_))
    ));

    let mut refusal_cursor =
        Cursor::new(b"{\"id\":1,\"ok\":false,\"error\":\"synthetic refusal\"}\n" as &[u8]);
    assert!(matches!(
        read_ndjson_response(&mut refusal_cursor, 1),
        Err(NetworkError::Protocol(ref msg)) if msg == "synthetic refusal"
    ));

    // Real Unix domain socket round-trip.
    let dir = tempfile::Builder::new()
        .prefix("waa-sock-")
        .tempdir_in("/tmp")
        .unwrap();
    let sock_path = dir.path().join("waa.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let req: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(req["op"], "who");
        stream
            .write_all(b"{\"event\":\"deliver\",\"id\":999}\n")
            .unwrap();
        let reply = format!(
            "{}\n",
            json!({"id": req["id"], "ok": true, "result": {"machine": "local-test"}})
        );
        stream.write_all(reply.as_bytes()).unwrap();
    });

    let mut client = NetworkClient::connect(dir.path()).unwrap();
    let res = client.request("who", Map::new()).unwrap();
    assert_eq!(res["machine"], "local-test");
    server.join().unwrap();
}

#[test]
fn network_ndjson_skips_deliver_event_even_when_id_matches_expected() {
    let stream = concat!(
        "{\"event\":\"deliver\",\"id\":1,\"message\":{\"id\":\"m1\"}}\n",
        "{\"id\":1,\"ok\":true,\"result\":{\"address\":\"alice/cli\"}}\n"
    );
    let mut cursor = Cursor::new(stream.as_bytes());
    let result = read_ndjson_response(&mut cursor, 1).unwrap();
    assert_eq!(result["address"], "alice/cli");
}

#[test]
fn network_ndjson_enforces_maximum_line_size_without_unbounded_reads() {
    let exact = "{\"id\":1,\"ok\":true,\"result\":{\"v\":\"ok\"}}\n";
    let mut exact_cursor = Cursor::new(exact.as_bytes());
    let ok = read_ndjson_response_bounded(&mut exact_cursor, 1, exact.len()).unwrap();
    assert_eq!(ok["v"], "ok");

    let mut over_by_one = Cursor::new(exact.as_bytes());
    let err = read_ndjson_response_bounded(&mut over_by_one, 1, exact.len() - 1).unwrap_err();
    assert!(matches!(
        err,
        NetworkError::Disconnected(ref msg) if msg.contains("maximum line size")
    ));
    assert!(err.is_recoverable_transport());

    // Unterminated infinite stream stops immediately once the limit is exceeded.
    let mut endless = BufReader::new(std::io::repeat(b'a'));
    let err = read_ndjson_response_bounded(&mut endless, 1, 128).unwrap_err();
    assert!(matches!(
        err,
        NetworkError::Disconnected(ref msg) if msg.contains("maximum line size")
    ));

    // Worst-case legitimate `inbox` response (64 messages x 65,536-byte bodies duplicated in
    // `messages[].body` and `text`, even with 6x JSON control-char escaping) must fit under
    // `MAX_NDJSON_LINE_BYTES`.
    let max_body_escaped = serde_json::to_string(&"\x01".repeat(65_536)).unwrap();
    let worst_case_inbox_estimate = 64 * (max_body_escaped.len() * 2 + 1024) + 1024;
    assert!(
        worst_case_inbox_estimate <= MAX_NDJSON_LINE_BYTES,
        "MAX_NDJSON_LINE_BYTES ({MAX_NDJSON_LINE_BYTES}) must accommodate worst-case inbox ({worst_case_inbox_estimate})"
    );
}

#[test]
fn network_client_drops_desynchronized_connection_on_oversized_line_and_recovers() {
    let dir = tempfile::Builder::new()
        .prefix("waa-oversize-")
        .tempdir_in("/tmp")
        .unwrap();
    let sock_path = dir.path().join("waa.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = thread::spawn(move || {
        use std::io::{BufRead, BufReader};

        // Connection 1: return an oversized NDJSON response followed by trailing bytes.
        let (mut stream1, _) = listener.accept().unwrap();
        let mut reader1 = BufReader::new(stream1.try_clone().unwrap());
        let mut line1 = String::new();
        reader1.read_line(&mut line1).unwrap();
        let req1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(req1["op"], "inbox");
        let oversized = format!(
            "{}\n",
            json!({"id": req1["id"], "ok": true, "result": {"blob": "x".repeat(512)}})
        );
        let _ = stream1.write_all(oversized.as_bytes());
        let _ = stream1.flush();

        // Connection 2: client must have dropped connection 1 and reconnected cleanly for the next RPC.
        let (mut stream2, _) = listener.accept().unwrap();
        let mut reader2 = BufReader::new(stream2.try_clone().unwrap());
        let mut line2 = String::new();
        reader2.read_line(&mut line2).unwrap();
        let req2: Value = serde_json::from_str(&line2).unwrap();
        assert_eq!(req2["op"], "who");
        assert_eq!(req2["id"], 1);
        let reply2 = format!(
            "{}\n",
            json!({"id": req2["id"], "ok": true, "result": {"machine": "recovered"}})
        );
        stream2.write_all(reply2.as_bytes()).unwrap();
        stream2.flush().unwrap();
    });

    let mut client = NetworkClient::connect(dir.path())
        .unwrap()
        .with_max_line_bytes(128);
    let err = client.request("inbox", Map::new()).unwrap_err();
    assert!(matches!(
        err,
        NetworkError::Disconnected(ref msg) if msg.contains("maximum line size")
    ));
    assert!(err.is_recoverable_transport());

    // Subsequent RPC succeeds cleanly on a fresh connection without reading stale trailing bytes.
    let recovered = client.request("who", Map::new()).unwrap();
    assert_eq!(recovered["machine"], "recovered");
    server.join().unwrap();
}
