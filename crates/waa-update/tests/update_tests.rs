use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;

use waa_core::bootstrap::EMBEDDED_UPSTREAM_LOCK;
use waa_update::{
    CommandRunner, MANIFEST_FILENAME, MANIFEST_SCHEMA, ReleaseManifest, UpdateError, UpdateManager,
    generate_manifest, generate_release_descriptor,
};

const TEST_TARGET: &str = "x86_64-unknown-linux-musl";
const TEST_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn build_release_archive(
    assets_dir: &Path,
    version: &str,
    binary_bytes: &[u8],
    tamper_symlink: bool,
) -> PathBuf {
    let desc_path = assets_dir.join(format!("release-{version}.json"));
    generate_release_descriptor(version, TEST_COMMIT, &desc_path).unwrap();
    let desc_bytes = fs::read(&desc_path).unwrap();
    fs::remove_file(&desc_path).unwrap();

    let archive_name = format!("waa-v{version}-{TEST_TARGET}.tar.gz");
    let archive_path = assets_dir.join(&archive_name);
    let root_prefix = format!("waa-v{version}");

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut encoder);
        let mut add_file = |rel: &str, data: &[u8], mode: u32| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(data.len() as u64);
            h.set_mode(mode);
            h.set_cksum();
            tar.append_data(&mut h, format!("{root_prefix}/{rel}"), data)
                .unwrap();
        };
        add_file("waa", binary_bytes, 0o755);
        add_file("release.json", &desc_bytes, 0o644);
        add_file(
            "upstream.lock.json",
            EMBEDDED_UPSTREAM_LOCK.as_bytes(),
            0o644,
        );
        if tamper_symlink {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_cksum();
            tar.append_link(&mut h, format!("{root_prefix}/evil"), "/etc/passwd")
                .unwrap();
        }
        tar.finish().unwrap();
    }
    let gz_bytes = encoder.finish().unwrap();
    fs::write(&archive_path, gz_bytes).unwrap();
    archive_path
}

struct FakeGhRunner {
    releases: Mutex<BTreeMap<String, PathBuf>>,
    latest_tag: Mutex<String>,
    smoke_ok: Mutex<bool>,
    calls: Arc<Mutex<Vec<Vec<String>>>>,
}

impl FakeGhRunner {
    fn new(latest_tag: &str) -> Self {
        Self {
            releases: Mutex::new(BTreeMap::new()),
            latest_tag: Mutex::new(latest_tag.to_string()),
            smoke_ok: Mutex::new(true),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn register_release(&self, tag: &str, dir: PathBuf) {
        self.releases.lock().unwrap().insert(tag.to_string(), dir);
    }
}

impl CommandRunner for FakeGhRunner {
    fn run(
        &self,
        argv: &[String],
        _cwd: Option<&Path>,
        _env_overrides: &[(String, String)],
    ) -> Result<String, UpdateError> {
        self.calls.lock().unwrap().push(argv.to_vec());
        if argv.first().map(String::as_str) == Some("gh") {
            match argv.get(2).map(String::as_str) {
                Some("view") => {
                    let tag = self.latest_tag.lock().unwrap().clone();
                    return Ok(json!({
                        "tagName": tag,
                        "isDraft": false,
                        "isPrerelease": false
                    })
                    .to_string());
                }
                Some("verify") | Some("verify-asset") => {
                    return Ok("verified".to_string());
                }
                Some("download") => {
                    let tag = &argv[3];
                    let pattern_idx = argv.iter().position(|a| a == "--pattern").unwrap();
                    let pattern = &argv[pattern_idx + 1];
                    let dir_idx = argv.iter().position(|a| a == "--dir").unwrap();
                    let dest_dir = Path::new(&argv[dir_idx + 1]);
                    let src_dir = self
                        .releases
                        .lock()
                        .unwrap()
                        .get(tag)
                        .cloned()
                        .ok_or_else(|| UpdateError::new("Release not found"))?;
                    fs::copy(src_dir.join(pattern), dest_dir.join(pattern))
                        .map_err(|_| UpdateError::new("Asset not found"))?;
                    return Ok(String::new());
                }
                _ => return Err(UpdateError::new("Unexpected gh command")),
            }
        }

        // Simulated staged `waa` binary commands: --version, bootstrap, smoke.
        match argv.get(1).map(String::as_str) {
            Some("--version") => {
                // Read version from binary contents `waa-bin-<ver>`
                let raw = fs::read_to_string(&argv[0]).unwrap_or_default();
                let ver = raw.trim().strip_prefix("waa-bin-").unwrap_or("0.0.0");
                Ok(format!("waa {ver}\n"))
            }
            Some("bootstrap") => Ok("{}".to_string()),
            Some("smoke") => Ok(json!({ "ok": *self.smoke_ok.lock().unwrap() }).to_string()),
            _ => Err(UpdateError::new("Unexpected staged binary command")),
        }
    }
}

#[test]
fn install_check_apply_rollback_and_tamper_rejection() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-upd-")
        .tempdir()
        .unwrap();
    let home = tmp.path().join("home");
    let rel_030 = tmp.path().join("rel-0.3.0");
    let rel_031 = tmp.path().join("rel-0.3.1");
    fs::create_dir(&rel_030).unwrap();
    fs::create_dir(&rel_031).unwrap();

    build_release_archive(&rel_030, "0.3.0", b"waa-bin-0.3.0\n", false);
    let m030 = generate_manifest(
        "0.3.0",
        TEST_COMMIT,
        &rel_030,
        &rel_030.join(MANIFEST_FILENAME),
    )
    .unwrap();
    assert_eq!(m030.schema, MANIFEST_SCHEMA);
    assert!(m030.assets.contains_key(TEST_TARGET));

    build_release_archive(&rel_031, "0.3.1", b"waa-bin-0.3.1\n", false);
    generate_manifest(
        "0.3.1",
        TEST_COMMIT,
        &rel_031,
        &rel_031.join(MANIFEST_FILENAME),
    )
    .unwrap();

    let runner = FakeGhRunner::new("v0.3.1");
    runner.register_release("v0.3.0", rel_030.clone());
    runner.register_release("v0.3.1", rel_031.clone());

    let mgr = UpdateManager::with_runner(Some(&home), runner, TEST_TARGET).unwrap();

    // 1. Fresh install 0.3.0
    let st_init = mgr.status().unwrap();
    assert_eq!(st_init["installed"], false);
    let installed = mgr.install("0.3.0").unwrap();
    assert_eq!(installed["action"], "installed");
    assert_eq!(installed["current_version"], "0.3.0");
    assert!(home.join("bin/waa").is_file());
    assert!(home.join("config").is_dir());
    assert!(home.join("state").is_dir());

    // Place a private config file to verify updates/rollbacks NEVER touch user state!
    let sentinel = home.join("config/my-identity.json");
    fs::write(&sentinel, r#"{"keep":true}"#).unwrap();

    // 2. Check detects 0.3.1 without activating it.
    let chk = mgr.check().unwrap();
    assert_eq!(chk["update_available"], true);
    assert_eq!(chk["latest_version"], "0.3.1");
    assert_eq!(chk["compatible"], true);
    assert_eq!(chk["automatic_apply"], false);
    assert_eq!(mgr.status().unwrap()["current_version"], "0.3.0");

    // 3. Apply 0.3.1 switches current -> 0.3.1, previous -> 0.3.0, preserves config!
    let updated = mgr.apply("0.3.1").unwrap();
    assert_eq!(updated["action"], "updated");
    assert_eq!(updated["current_version"], "0.3.1");
    assert_eq!(updated["previous_version"], "0.3.0");
    assert_eq!(updated["restart_required"], true);
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), r#"{"keep":true}"#);

    // 4. Rollback to 0.3.0 switches code only and preserves config!
    let rolled = mgr.rollback("0.3.0").unwrap();
    assert_eq!(rolled["action"], "rolled_back");
    assert_eq!(rolled["current_version"], "0.3.0");
    assert_eq!(rolled["previous_version"], "0.3.1");
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), r#"{"keep":true}"#);

    // 5. Tampering with installed binary is caught immediately by status/apply!
    fs::write(home.join("releases/0.3.0/waa"), b"TAMPERED").unwrap();
    assert!(mgr.status().is_err());
}

#[test]
fn rejects_tampered_checksum_and_symlink_archive() {
    let tmp = tempfile::Builder::new()
        .prefix("waa-upd-bad-")
        .tempdir()
        .unwrap();
    let home = tmp.path().join("home");

    // 1. Archive containing symlink is rejected before creating releases/0.3.0!
    let bad_sym = tmp.path().join("bad-sym");
    fs::create_dir(&bad_sym).unwrap();
    build_release_archive(&bad_sym, "0.3.0", b"waa-bin-0.3.0\n", true);
    generate_manifest(
        "0.3.0",
        TEST_COMMIT,
        &bad_sym,
        &bad_sym.join(MANIFEST_FILENAME),
    )
    .unwrap();

    let runner = FakeGhRunner::new("v0.3.0");
    runner.register_release("v0.3.0", bad_sym);
    let mgr = UpdateManager::with_runner(Some(&home), runner, TEST_TARGET).unwrap();
    assert!(mgr.install("0.3.0").is_err());
    assert!(!home.join("current").exists());

    // 2. Archive whose SHA-256 doesn't match manifest is rejected!
    let bad_hash = tmp.path().join("bad-hash");
    fs::create_dir(&bad_hash).unwrap();
    build_release_archive(&bad_hash, "0.3.0", b"waa-bin-0.3.0\n", false);
    let mut manifest: ReleaseManifest = generate_manifest(
        "0.3.0",
        TEST_COMMIT,
        &bad_hash,
        &bad_hash.join(MANIFEST_FILENAME),
    )
    .unwrap();
    manifest.assets.get_mut(TEST_TARGET).unwrap().sha256 = "0".repeat(64);
    fs::write(
        bad_hash.join(MANIFEST_FILENAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let runner2 = FakeGhRunner::new("v0.3.0");
    runner2.register_release("v0.3.0", bad_hash);
    let mgr2 = UpdateManager::with_runner(Some(&home), runner2, TEST_TARGET).unwrap();
    assert!(mgr2.install("0.3.0").is_err());
    assert!(!home.join("current").exists());
}

#[test]
fn team_transport_boundary_requires_a_separate_installation() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let runner = FakeGhRunner::new("v0.5.0");
    // Even a development 0.4.0 receipt with state_format 2 is ambiguous.
    for version in ["0.4.0", "0.5.0"] {
        let dir = tmp.path().join(version);
        fs::create_dir(&dir).unwrap();
        build_release_archive(
            &dir,
            version,
            format!("waa-bin-{version}\n").as_bytes(),
            false,
        );
        let manifest =
            generate_manifest(version, TEST_COMMIT, &dir, &dir.join(MANIFEST_FILENAME)).unwrap();
        assert_eq!(manifest.compatibility.state_format, 2);
        runner.register_release(&format!("v{version}"), dir);
    }
    let fresh_home = tmp.path().join("fresh");
    let fresh_runner = FakeGhRunner::new("v0.5.0");
    fresh_runner.register_release("v0.5.0", tmp.path().join("0.5.0"));
    let fresh = UpdateManager::with_runner(Some(&fresh_home), fresh_runner, TEST_TARGET).unwrap();
    fresh.install("0.5.0").unwrap();

    let mgr = UpdateManager::with_runner(Some(&home), runner, TEST_TARGET).unwrap();
    mgr.install("0.4.0").unwrap();
    let state = home.join("state");
    for name in ["network.db", "network.db-wal", "key", "queue"] {
        fs::write(state.join(name), name).unwrap();
    }
    let check = mgr.check().unwrap();
    assert_eq!(check["compatible"], false);
    assert_eq!(check["automatic_apply"], false);
    assert!(mgr.install("0.5.0").is_err());
    assert!(mgr.apply("0.5.0").is_err());
    assert_eq!(mgr.status().unwrap()["current_version"], "0.4.0");
    assert!(!home.join("releases/0.5.0").exists());

    // Simulate a valid older release retained in the new installation.
    let old = home.join("releases/0.4.0");
    let retained = fresh_home.join("releases/0.4.0");
    fs::create_dir(&retained).unwrap();
    for entry in fs::read_dir(old).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), retained.join(entry.file_name())).unwrap();
    }
    let error = fresh.rollback("0.4.0").unwrap_err();
    assert!(error.to_string().contains("compatibility"));
    assert_eq!(fresh.status().unwrap()["current_version"], "0.5.0");
    for name in ["network.db", "network.db-wal", "key", "queue"] {
        assert_eq!(fs::read_to_string(state.join(name)).unwrap(), name);
    }
}
