//! The public origin is never a source of executable verifier code. Match
//! ops/hosted/policy.py, then rebuild assets from authenticated bytes in memory.
use super::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use passgrant_core::{self as pg, sha256_hex};
use reqwest::{blocking::Client, redirect::Policy};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    process::{Command, Stdio},
    time::Duration,
};

const ORIGIN: &str = "https://weareagents.2-38.com";
const REPO: &str = "kandotrun/we-are-agents";
const WORKFLOW: &str = "kandotrun/we-are-agents/.github/workflows/hosted-deploy.yml";
const META: &str = "/.well-known/waa-build.json";
const ARCHIVE: &str = "/_deploy/artifact";
const BUNDLE: &str = "/_deploy/bundle";
const MIB: u64 = 1024 * 1024;

pub fn requires_verification(origin: &url::Url, self_hosted: bool) -> Result<bool> {
    if origin.origin().ascii_serialization() == ORIGIN {
        return Ok(true);
    }
    let host = origin
        .host_str()
        .ok_or("invalid host")?
        .trim_end_matches('.');
    if host == "weareagents.2-38.com" || !(self_hosted || host == "localhost") {
        return Err("unexpected origin".into());
    }
    Ok(false)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    schema: u8,
    signed: bool,
    repository: String,
    commit: String,
    sha256: String,
    run: String,
    attempt: String,
    source: String,
    actions: String,
    attestations: String,
    artifact: String,
    bundle: String,
    files: BTreeMap<String, String>,
}

fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err("inconsistent deployment evidence".into())
    }
}

impl Build {
    fn validate(&self) -> Result<()> {
        let hex = |s: &str, n| {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        };
        let number = |s: &str| {
            (1..=20).contains(&s.len())
                && !s.starts_with('0')
                && s.bytes().all(|b| b.is_ascii_digit())
        };
        let root = format!("https://github.com/{REPO}");
        require(
            self.schema == 1
                && self.signed
                && self.repository == REPO
                && hex(&self.commit, 40)
                && hex(&self.sha256, 64)
                && number(&self.run)
                && number(&self.attempt)
                && self.source == format!("{root}/tree/{}/hosted", self.commit)
                && self.actions
                    == format!("{root}/actions/runs/{}/attempts/{}", self.run, self.attempt)
                && self.attestations == format!("{root}/attestations/sha256:{}", self.sha256)
                && self.artifact == ARCHIVE
                && self.bundle == BUNDLE,
        )
    }

    fn check_evidence(&self, verified: &Value) -> Result<()> {
        require(verified.as_array().is_some_and(|a| a.len() == 1))?;
        let evidence = &verified[0]["verificationResult"];
        let cert = &evidence["signature"]["certificate"];
        let stmt = &evidence["statement"];
        require(
            cert["issuer"] == "https://token.actions.githubusercontent.com"
                && cert["buildTrigger"] == "push"
                && cert["runnerEnvironment"] == "github-hosted"
                && cert["sourceRepositoryRef"] == "refs/heads/main"
                && cert["sourceRepositoryIdentifier"] == "1459502498"
                && cert["sourceRepositoryOwnerIdentifier"] == "79746996"
                && cert["sourceRepositoryDigest"] == self.commit
                && cert["buildSignerDigest"] == self.commit
                && cert["runInvocationURI"] == self.actions
                && cert["buildSignerURI"]
                    == format!("https://github.com/{WORKFLOW}@refs/heads/main")
                && stmt["subject"].as_array().is_some_and(|a| a.len() == 1)
                && stmt["subject"][0]["digest"]["sha256"] == self.sha256
                && stmt["predicateType"] == "https://slsa.dev/provenance/v1"
                && stmt["predicate"]["runDetails"]["metadata"]["invocationId"] == self.actions,
        )
    }

    fn authenticate(&self, archive: &[u8], bundle: &[u8]) -> Result<()> {
        require(sha256_hex(archive) == self.sha256)?;
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("waa-hosted.tar.gz");
        let proof = dir.path().join("bundle.json");
        fs::write(&file, archive)?;
        fs::write(&proof, bundle)?;
        let output = Command::new("gh")
            .args(["attestation", "verify"])
            .arg(file)
            .args(["--repo", REPO, "--bundle"])
            .arg(proof)
            .args([
                "--source-ref",
                "refs/heads/main",
                "--source-digest",
                &self.commit,
                "--signer-digest",
                &self.commit,
                "--signer-workflow",
                WORKFLOW,
                "--deny-self-hosted-runners",
                "--format",
                "json",
            ])
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("GH_PROMPT_DISABLED", "1")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        require(output.status.success())?;
        self.check_evidence(&serde_json::from_slice(&output.stdout)?)
    }
}

// Only these reviewed paths may be fetched. No URL is followed from a response.
const STATIC: &[(&str, &str, &str)] = &[
    ("/", "index.html", "text/html"),
    ("/vault.js", "vault.js", "text/javascript"),
    ("/app.js", "app.js", "text/javascript"),
    ("/channel.js", "channel.js", "text/javascript"),
    ("/style.css", "style.css", "text/css"),
    (
        "/qr.js",
        "node_modules/qrcode-generator/dist/qrcode.js",
        "text/javascript",
    ),
    (
        "/auth.js",
        "node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js",
        "text/javascript",
    ),
    (
        "/fonts/Geist-Variable.woff2",
        "fonts/Geist-Variable.woff2",
        "font/woff2",
    ),
    (
        "/fonts/GeistMono-Variable.woff2",
        "fonts/GeistMono-Variable.woff2",
        "font/woff2",
    ),
    ("/fonts/OFL.txt", "fonts/OFL.txt", "text/plain"),
];
type Assets = BTreeMap<&'static str, (Vec<u8>, &'static str)>;

fn assets(build: &Build, archive: &[u8]) -> Result<Assets> {
    let mut sources = BTreeMap::new();
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive).take(256 * MIB));
    for entry in tar.entries()? {
        let mut entry = entry?;
        let name = entry
            .path()?
            .to_str()
            .ok_or("invalid path")?
            .trim_start_matches("./")
            .to_owned();
        if !(STATIC.iter().any(|(_, file, _)| *file == name)
            || matches!(name.as_str(), "client.mjs" | "guide.html" | "verify.html"))
        {
            continue;
        }
        require(entry.header().entry_type().is_file() && entry.size() <= MIB)?;
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        require(sources.insert(name, bytes).is_none())?;
    }
    let mut files = Assets::new();
    for &(path, name, kind) in STATIC {
        files.insert(
            path,
            (sources.remove(name).ok_or("missing static file")?, kind),
        );
    }
    let mut text = |name: &str| -> Result<String> {
        Ok(String::from_utf8(
            sources.remove(name).ok_or("missing source")?,
        )?)
    };
    let channel = STANDARD.encode(&files["/channel.js"].0);
    let cli = text("client.mjs")?
        .replacen(
            "\"./channel.js\"",
            &format!("\"data:text/javascript;base64,{channel}\""),
            1,
        )
        .replacen(
            "const origin = process.env.WAA_ORIGIN;",
            &format!("const origin = \"{ORIGIN}\";"),
            1,
        );
    let digest = sha256_hex(cli.as_bytes());
    files.insert(
        "/waa-session.mjs",
        (cli.into_bytes(), "application/octet-stream"),
    );
    let guide = text("guide.html")?
        .replacen("__DIGEST__", &digest, 1)
        .replace("__AGENT_URL__", &format!("{ORIGIN}/agent"));
    let template = |id: &str| -> Result<&str> {
        Ok(guide
            .split_once(&format!("<template id=\"{id}\">"))
            .and_then(|(_, s)| s.split_once("</template>"))
            .ok_or("missing template")?
            .0)
    };
    for (id, path, kind) in [
        ("registrationSkill", "/SKILL.md", "text/markdown"),
        ("agentIndex", "/llms.txt", "text/plain"),
    ] {
        files.insert(
            path,
            (
                template(id)?
                    .replace("@@ORIGIN@@", ORIGIN)
                    .replace("@@DIGEST@@", &digest)
                    .into_bytes(),
                kind,
            ),
        );
    }
    let agent = format!(
        r#"{}<title>WeAreAgents</title><link rel="stylesheet" href="/style.css"><script type="module" src="/channel.js"></script>{}</html>"#,
        guide.split_once("<title>").ok_or("missing title")?.0,
        template("participantPage")?
    );
    files.insert("/agent", (agent.into_bytes(), "text/html"));
    let skill = template("poppySkill")?;
    let desc = skill
        .lines()
        .nth(2)
        .and_then(|s| s.strip_prefix("description: "))
        .ok_or("invalid skill")?;
    let skill_path = "/poppy/waa-reply-draft/SKILL.md";
    files.insert(skill_path, (skill.as_bytes().to_vec(), "text/markdown"));
    // Use the wire order of public-build.mjs, regardless of serde_json features.
    let tasks=r#"{"excluded_tasks":[{"task":"Send a message on the user's behalf"},{"task":"Access conversation history or attachments"}],"skill_index":{"$schema":"https://schemas.agentskills.io/discovery/0.2.0/schema.json","skills":[{"name":"waa-reply-draft","description":DESCRIPTION,"type":"skill-md","url":URL,"digest":"sha256:DIGEST"}]}}"#
        .replace("DIGEST",&sha256_hex(skill.as_bytes())).replace("URL",&json!(format!("{ORIGIN}{skill_path}")).to_string()).replace("DESCRIPTION",&json!(desc).to_string());
    files.insert(
        "/poppy/tasks.json",
        (tasks.into_bytes(), "application/json"),
    );
    let discovery = r#"{"protocol_version":"1.0","organization":{"name":"WeAreAgents","domain":"weareagents.2-38.com"},"auth":{"disabled":true},"web":{"disabled":false},"tasks":{"endpoint":"https://weareagents.2-38.com/poppy/tasks.json"}}"#;
    files.insert(
        "/.well-known/poppy.json",
        (discovery.as_bytes().to_vec(), "application/json"),
    );
    files.insert("/guide", (guide.into_bytes(), "text/html"));
    let links = format!(
        r#"<p><a href="{}">Actions の実行と成果物</a>　<a href="{}">GitHub の証明</a></p>
 <p><a href="/_deploy/artifact" download="waa-hosted.tar.gz">配布物</a>　<a href="/_deploy/bundle" download="bundle.json">署名</a></p>"#,
        build.actions, build.attestations
    );
    let verify = text("verify.html")?
        .replace("__STATUS__", "署名検証を経て配備した版")
        .replace("__SOURCE__", &build.source)
        .replace("__SHA__", &build.sha256)
        .replace("__COMMIT__", &build.commit)
        .replace("__PROVENANCE__", &links);
    files.insert("/verify", (verify.into_bytes(), "text/html"));
    require(files.len() == build.files.len())?;
    for (path, (body, _)) in &files {
        if build.files.get(*path) != Some(&sha256_hex(body)) {
            return Err(format!("asset mismatch at {path}").into());
        }
    }
    Ok(files)
}

fn get(client: &Client, path: &str, limit: u64) -> Result<(Vec<u8>, String)> {
    let response = client.get(format!("{ORIGIN}{path}")).send()?;
    require(response.status() == 200)?;
    let kind = response
        .headers()
        .get("content-type")
        .ok_or("content type missing")?
        .to_str()?
        .to_owned();
    let mut bytes = Vec::new();
    response.take(limit + 1).read_to_end(&mut bytes)?;
    require(bytes.len() as u64 <= limit)?;
    Ok((bytes, kind))
}

pub fn verify_public(expected: Option<&str>, save_client: Option<&std::path::Path>) -> Result<()> {
    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(60))
        .build()?;
    let (raw, kind) = get(&client, META, 65536)?;
    require(kind.starts_with("application/json"))?;
    let build: Build = serde_json::from_slice(&raw)?;
    build.validate()?;
    require(expected.is_none_or(|commit| commit == build.commit))?;
    let bundle = get(&client, BUNDLE, 512 * 1024)?.0;
    let archive = get(&client, ARCHIVE, 64 * MIB)?.0;
    build.authenticate(&archive, &bundle)?;
    let files = assets(&build, &archive)?;
    let inputs = files
        .iter()
        .map(|(path, (bytes, kind))| pg::ManifestFileInput {
            path,
            content: bytes,
            content_type: Some(kind),
        })
        .collect::<Vec<_>>();
    let manifest = pg::generate_release_manifest(REPO, &build.commit, &build.commit, "", &inputs)?;
    let result = pg::verify_manifest_assets(&manifest, ORIGIN, |path| {
        let (bytes, kind) = get(&client, path, MIB)
            .map_err(|_| pg::PassgrantError::forbidden("fetch_failed", "asset unavailable"))?;
        Ok((bytes, Some(kind)))
    })?;
    require(get(&client, META, 65536)?.0 == raw)?;
    if let Some(path) = save_client {
        super::write_new(path, &files["/waa-session.mjs"].0)?;
    }
    eprintln!(
        "Verified {} public assets for commit {}",
        result.checked_count, build.commit
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_host_is_explicit_and_never_disables_official_check() -> Result<()> {
        for opt in [false, true] {
            assert!(requires_verification(&ORIGIN.parse()?, opt)?);
            assert!(requires_verification(&format!("{ORIGIN}:8443").parse()?, opt).is_err());
            assert!(requires_verification(&format!("{ORIGIN}.").parse()?, opt).is_err());
        }
        let local = "http://localhost:18476".parse()?;
        let other = "https://example.invalid".parse()?;
        assert!(!requires_verification(&local, false)?);
        assert!(requires_verification(&other, false).is_err());
        assert!(!requires_verification(&other, true)?);
        Ok(())
    }

    #[test]
    fn compare_synthetic_public_build_and_evidence() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../hosted");
        for name in [
            "public-build.mjs",
            "download.mjs",
            "client.mjs",
            "guide.html",
            "verify.html",
        ] {
            fs::copy(source.join(name), root.join(name))?;
        }
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for &(_, name, _) in STATIC {
            fs::create_dir_all(root.join(name).parent().unwrap())?;
            fs::write(root.join(name), name)?;
            tar.append_path_with_name(root.join(name), name)?;
        }
        for name in ["client.mjs", "guide.html", "verify.html"] {
            tar.append_path_with_name(root.join(name), name)?;
        }
        let archive = tar.into_inner()?.finish()?;
        let output=Command::new("node").current_dir(root).args(["--input-type=module","-e",r#"
            import {publicFiles,attachManifest} from './public-build.mjs';
            const files=publicFiles(process.argv[1]);
            attachManifest(files,{signed:true,commit:"a".repeat(40),sha256:process.argv[2],run:"12",attempt:"1"});
            process.stdout.write(files.get("/.well-known/waa-build.json").body);
        "#,ORIGIN,&sha256_hex(&archive)]).output()?;
        require(output.status.success())?;
        let mut build: Build = serde_json::from_slice(&output.stdout)?;
        build.validate()?;
        assert_eq!(assets(&build, &archive)?.len(), 19);
        let verified = json!([{"verificationResult":{
            "signature":{"certificate":{
                "issuer":"https://token.actions.githubusercontent.com","runnerEnvironment":"github-hosted",
                "buildTrigger":"push","sourceRepositoryRef":"refs/heads/main",
                "sourceRepositoryIdentifier":"1459502498","sourceRepositoryOwnerIdentifier":"79746996",
                "sourceRepositoryDigest":build.commit,"buildSignerDigest":build.commit,
                "buildSignerURI":format!("https://github.com/{WORKFLOW}@refs/heads/main"),
                "runInvocationURI":build.actions}},
            "statement":{"predicateType":"https://slsa.dev/provenance/v1",
                "subject":[{"digest":{"sha256":build.sha256}}],
                "predicate":{"runDetails":{"metadata":{"invocationId":build.actions}}}}
        }}]);
        build.check_evidence(&verified)?;
        assert!(build.check_evidence(&json!([])).is_err());
        build.files.insert("/app.js".into(), "0".repeat(64));
        assert!(assets(&build, &archive).is_err());
        build.signed = false;
        assert!(build.validate().is_err());
        build.actions.push('2');
        assert!(build.check_evidence(&verified).is_err());
        Ok(())
    }
}
