//! Standalone companion enrollment and offline attenuation. Never print a
//! private key, passkey assertion or invitation URL to terminal output.
#![forbid(unsafe_code)]

mod provenance;

use clap::{Parser, Subcommand};
use passgrant_core::{self as pg, AgentKeyAlgorithm, AgentKeyPair, PrivateJwk, PublicJwk};
use reqwest::{blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// Only fixed guidance may reach stderr. Underlying errors can contain paths
// or service details that must stay out of terminal transcripts.
#[derive(Debug)]
struct Advice(&'static str);
impl std::fmt::Display for Advice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Advice {}

#[derive(Parser)]
#[command(
    about = "Verify the public build, enroll an AI, check its grant or delegate offline.",
    after_help = "For messages use the verified Python client. Run python3 waa-session.mjs --help."
)]
struct Options {
    #[arg(long, default_value = "https://weareagents.2-38.com")]
    origin: String,
    /// Private directory (0700). Reuse the original --state-dir on every run.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Exact registered AI name. Required with --state-dir for register, status and delegate.
    #[arg(long)]
    name: Option<String>,
    /// Acknowledge an independently operated HTTPS origin. Never applies to the public service.
    #[arg(long)]
    self_hosted: bool,
    /// Require an independently selected GitHub commit on the official service.
    #[arg(long)]
    expected_commit: Option<String>,
    #[command(subcommand)]
    command: Command,
}
struct Args {
    origin: String,
    state_dir: PathBuf,
    name: String,
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Check the official GitHub build and public assets without accessing an identity.
    VerifyPublic {
        /// Write the verified standalone Python/Node client to a new private file.
        #[arg(long)]
        save_client: Option<PathBuf>,
    },
    /// Create or reuse a Python-compatible device identity.
    Register {
        #[arg(long)]
        invitation: PathBuf,
    },
    /// Check the live grant and optionally cache its chain in a private file.
    Status {
        #[arg(long)]
        cache: Option<PathBuf>,
        /// Include authorized connection names and conversation IDs as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Offline. Sign a thread-limited child using the cached chain.
    Delegate {
        #[arg(long)]
        chain: PathBuf,
        #[arg(long)]
        child_public: PathBuf,
        #[arg(long, allow_hyphen_values = true)]
        thread: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 3600)]
        seconds: i64,
    },
}
#[derive(Serialize, Deserialize)]
struct Device {
    description: Value,
    sign: PrivateJwk,
    open: PrivateJwk,
}
fn timestamp() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}
fn protect(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !(if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    }) {
        return Err("invalid state".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err("state must be private".into());
        }
    }
    #[cfg(not(unix))]
    return Err("private storage requires Unix".into());
    #[allow(unreachable_code)]
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn device(args: &Args) -> Result<Device> {
    protect(&args.state_dir, true)?;
    let slot = pg::sha256_hex(&serde_json::to_vec(&[&args.origin, &args.name])?);
    let dir = args.state_dir.join(slot);
    if !dir.exists() && matches!(args.command, Command::Register { .. }) {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
    }
    protect(&dir, true)?;
    let path = dir.join("identity.json");
    let description =
        json!({"origin":args.origin,"name":args.name,"engine":"agent","model":"agent"});
    if !path.exists() && matches!(args.command, Command::Register { .. }) {
        let make = || AgentKeyPair::generate(AgentKeyAlgorithm::ES256).map(|k| k.to_private_jwk());
        let record = Device {
            description: description.clone(),
            sign: make()?,
            open: make()?,
        };
        write_new(&path, &Zeroizing::new(serde_json::to_vec(&record)?))?;
    }
    protect(&path, false)?;
    let record: Device = serde_json::from_slice(&Zeroizing::new(fs::read(path)?))?;
    if record.description != description {
        return Err("wrong identity".into());
    }
    Ok(record)
}
fn point(jwk: &PublicJwk) -> Result<String> {
    if jwk.kty != "EC" || jwk.crv != "P-256" {
        return Err("expected P-256".into());
    }
    let mut raw = vec![4];
    for v in [&jwk.x, jwk.y.as_ref().ok_or("missing coordinate")?] {
        let coordinate = pg::base64url_decode(v)?;
        if coordinate.len() != 32 {
            return Err("invalid coordinate".into());
        }
        raw.extend(coordinate);
    }
    Ok(pg::base64url_encode(&raw))
}
fn run(
    args: Options,
    verify: impl FnOnce(Option<&str>, Option<&Path>) -> Result<()>,
) -> Result<()> {
    let origin = url::Url::parse(&args.origin)?;
    if origin.origin().ascii_serialization() != args.origin
        || !(origin.scheme() == "https"
            || (origin.scheme() == "http" && origin.host_str() == Some("localhost")))
    {
        return Err("invalid origin".into());
    }
    let public = provenance::requires_verification(&origin, args.self_hosted)?;
    let expected = args.expected_commit.as_deref();
    if expected.is_some() && (!public || matches!(args.command, Command::Delegate { .. })) {
        return Err("commit pin requires official online verification".into());
    }
    if let Command::VerifyPublic { save_client } = args.command {
        if !public {
            return Err("only the official origin can be verified".into());
        }
        return verify(expected, save_client.as_deref());
    }
    let args = Args {
        origin: args.origin,
        state_dir: args.state_dir.ok_or("missing --state-dir")?,
        name: args.name.ok_or("missing --name")?,
        command: args.command,
    };
    // Never touch a device identity or begin enrollment before verification.
    if public && !matches!(args.command, Command::Delegate { .. }) {
        verify(expected, None)?;
    }
    let identity = device(&args).map_err(|_| Advice(
        "Check the original --name and private --state-dir (0700). Keep existing keys. For a new AI, use register."
    ))?;
    let key = AgentKeyPair::from_private_jwk(&identity.sign)?;
    if let Command::Delegate {
        chain,
        child_public,
        thread,
        output,
        seconds,
    } = args.command
    {
        protect(&chain, false)?;
        let mut grants = pg::decode_mandate_chain_header(&fs::read_to_string(chain)?)?;
        let parent = grants.last().ok_or("missing parent")?;
        let payload = parent.payload();
        if pg::base64url_decode(&thread)?.len() != 32
            || payload.agent_jkt() != key.jkt()
            || seconds <= 0
        {
            return Err("invalid delegation".into());
        }
        let mut constraints = payload.constraints().clone();
        constraints
            .extra
            .insert("thread".to_owned(), Value::String(thread));
        let issued_at = timestamp()?;
        let child = pg::issue_sub_mandate(pg::IssueSubMandateParams {
            parent,
            parent_key_pair: &key,
            child_agent_public_key: serde_json::from_slice(&fs::read(child_public)?)?,
            mandate_id: None,
            scopes: vec!["check".into(), "reply".into(), "rest".into()],
            step_up_scopes: vec![],
            constraints: Some(constraints),
            max_depth: None,
            issued_at,
            expires_at: issued_at
                .checked_add(seconds)
                .ok_or("invalid expiry")?
                .min(payload.expires_at()),
        })?;
        grants.push(pg::MandateEnvelope::Sub(child));
        return write_new(
            &output,
            pg::encode_mandate_chain_header(&grants)?.as_bytes(),
        );
    }
    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let endpoint = origin.join("/api/companion")?;
    let post = |body: Value, mandate: Option<&str>| -> Result<Value> {
        let bytes = serde_json::to_vec(&body)?;
        let (proof, _) = pg::create_dpop_proof(pg::CreateDpopParams {
            key_pair: &key,
            method: "POST",
            url: endpoint.as_str(),
            body: Some(&bytes),
            iat: timestamp()?,
            jti: None,
        })?;
        let mut req = client
            .post(endpoint.clone())
            .header("Origin", args.origin.as_str())
            .header("Content-Type", "application/json")
            .header("User-Agent", "WeAreAgents-CLI/1.0")
            .header("DPoP", proof);
        if let Some(header) = mandate {
            req = req.header("X-Passgrant-Mandate", header)
        }
        let response = req.body(bytes).send().map_err(|_| Advice(
            "Connection failed. Check the network and try status with the same name and folder."
        ))?;
        if response.status() == 400
            && matches!(args.command, Command::Status { .. })
            && mandate.is_none()
            && body["op"] == "proof"
        {
            return Err(Advice("Check approval in Watch. To renew, run register with the original name and folder.").into());
        }
        if response.status() != 200 {
            return Err("request rejected".into());
        }
        let limit = if body["body"]["connections"] == true {
            524_288
        } else {
            131_072
        };
        Ok(serde_json::from_reader(response.take(limit))?)
    };
    let signer = point(key.public_jwk())?;
    let challenge = || post(json!({"op":"challenge","pub":signer}), None);
    let prove = |start: &Value, body: Value| {
        let challenge = start["challenge"].as_str().ok_or("no challenge")?;
        if pg::base64url_decode(challenge)?.len() != 32 {
            return Err("bad challenge".into());
        }
        let signature = key.sign(&serde_json::to_vec(&json!([
            "waa-companion-v1",
            args.origin,
            signer,
            challenge,
            body
        ]))?)?;
        post(
            json!({"op":"proof","pub":signer,"challenge":challenge,"body":body,
                "signature":pg::base64url_encode(&signature)}),
            start["mandate"].as_str(),
        )
    };
    let body = match &args.command {
        Command::Register { .. } => json!({"op":"register","name":args.name,"engine":"agent",
            "recipient":point(AgentKeyPair::from_private_jwk(&identity.open)?.public_jwk())?}),
        _ => json!({"op":"status"}),
    };
    let mut start = challenge()?;
    let mut result = prove(&start, body)?;
    let show_json = matches!(args.command, Command::Status { json: true, .. });
    if show_json
        && result["connectionsAvailable"] == true
        && result["chats"].as_u64().unwrap_or(0) > 0
    {
        start = challenge()?;
        result = prove(&start, json!({"op":"status","connections":true}))?;
    }
    if result["linked"] == true {
        if let Command::Status {
            cache: Some(path), ..
        } = args.command
        {
            write_new(
                &path,
                start["mandate"].as_str().ok_or("no grant")?.as_bytes(),
            )?;
        }
        if show_json {
            println!(
                "{}",
                json!({
                    "linked": true,
                    "id": result["id"],
                    "name": result["name"],
                    "engine": result["engine"],
                    "chats": result["chats"],
                    "groups": result["groups"],
                    "pendingTurns": result["pendingTurns"],
                    "groupPendingTurns": result["groupPendingTurns"],
                    "connections": result["connections"].as_array().map_or(&[][..], Vec::as_slice),
                })
            );
        } else {
            println!("linked");
        }
    } else if let Command::Register { invitation } = args.command {
        let reference = result["ref"].as_str().ok_or("ref")?;
        let mark = result["mark"].as_str().ok_or("mark")?;
        if pg::base64url_decode(reference)?.len() != 32
            || result["agentJkt"] != key.jkt()
            || mark.len() != 9
            || !mark
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("bad enrollment".into());
        }
        write_new(
            &invitation,
            format!("{}/#enroll.{reference}", args.origin).as_bytes(),
        )?;
        println!("JKT {} pending approval {mark}", key.jkt());
    } else {
        return Err(Advice("No active link. Check the pending request in Watch and confirm the AI is still registered.").into());
    }
    Ok(())
}
fn main() {
    let options = Options::try_parse().unwrap_or_else(|err| {
        if err.exit_code() == 0 {
            err.exit();
        }
        eprintln!("Check the arguments with waa-passgrant --help.");
        std::process::exit(err.exit_code());
    });
    if let Err(err) = run(options, provenance::verify_public) {
        if let Some(advice) = err.downcast_ref::<Advice>() {
            eprintln!("{advice}");
        } else {
            eprintln!("Unable to complete the requested Passgrant operation.");
        }
        std::process::exit(1);
    }
}
#[test]
fn passgrant_vectors() {
    let report =
        pg::verify_conformance_vectors_str(include_str!("../../../hosted/vendor/vectors.json"))
            .unwrap();
    assert!(report.root_mandate_ok && report.sub_mandate_ok && report.dpop_ok && report.ed25519_ok);
}

#[test]
fn official_verification_precedes_state_and_network() {
    for cmd in ["register", "status"] {
        let dir = tempfile::tempdir().unwrap();
        let mut args = vec![
            "waa-passgrant",
            "--state-dir",
            dir.path().to_str().unwrap(),
            "--name",
            "Test",
            "--self-hosted",
            cmd,
        ];
        if cmd == "register" {
            args.extend(["--invitation", "unused"]);
        }
        let mut checked = false;
        let result = run(Options::parse_from(args), |_, _| {
            checked = true;
            Err("no evidence".into())
        });
        assert!(result.is_err() && checked);
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }
}
