//! Independent, synthetic-only HTTP diagnostics. Never consulted by the Judge.
use super::*;
use crate::{diagnosis::fingerprint, sha256_hex};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::AsyncReadExt;

const COLORS: [(&str, [u8; 3]); 4] = [
    ("red", [255, 0, 0]),
    ("blue", [0, 0, 255]),
    ("yellow", [255, 255, 0]),
    ("green", [0, 128, 0]),
];
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Input {
    Image,
    Frames,
    Mp4,
}
impl Input {
    pub fn parse(value: &str) -> Result<Self, PolicyError> {
        match value {
            "image" => Ok(Self::Image),
            "frames" => Ok(Self::Frames),
            "mp4" => Ok(Self::Mp4),
            _ => Err(PolicyError::validation("Unknown synthetic input")),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Image => "PNG 1枚",
            Self::Frames => "PNG 3枚の静止画列",
            Self::Mp4 => "MP4 本体 1本",
        }
    }
    fn field(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Frames => "frames",
            Self::Mp4 => "video",
        }
    }
    fn file(self) -> String {
        format!("ai-check-{}-v1.json", self.field())
    }
    pub fn supported(self, p: &PolicyConfig) -> bool {
        !p.escalation.chat_only
            && p.llm.mode == LlmMode::HttpOverride
            && p.llm.http_override.as_ref().is_some_and(|c| {
                c.provider == "openai" || (c.provider == "anthropic" && self != Self::Mp4)
            })
    }
    fn prompt(self) -> String {
        let order = match self {
            Self::Image => "画像の左から順に",
            Self::Frames => "3枚の画像を入力順に",
            Self::Mp4 => "動画の最初から1秒ごとに",
        };
        format!(
            "{order}3色を red,blue,yellow,green から選び半角カンマ区切り。再生・読み取り不能なら unavailable。"
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Copy, Clone, PartialEq, Eq)]
enum Outcome {
    Correct,
    Wrong,
    Malformed,
    Empty,
    Unsupported,
    NotRun,
    Interrupted,
    Unreadable,
    Transport,
    Generation,
    Stale,
}
impl Outcome {
    fn result(self) -> (&'static str, &'static str) {
        match self {
            Self::Correct => ("確認済み", "合成課題に正答"),
            Self::Wrong => ("要件未達", "回答違い"),
            Self::Malformed => ("要件未達", "回答形式不正"),
            Self::Empty => ("未確認", "回答なし"),
            Self::Unsupported => ("未確認", "入力形式非対応"),
            Self::NotRun => ("未確認", "未実施"),
            Self::Interrupted => ("未確認", "診断未完了"),
            Self::Unreadable => ("未確認", "読み取り不能の申告"),
            Self::Transport => ("未確認", "通信・利用枠・応答処理などの実行不能"),
            Self::Generation => ("未確認", "合成素材を生成できません"),
            Self::Stale => ("未確認", "期限切れ・設定変更・記録不正"),
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    configuration: String,
    checked_at: u64,
    outcome: Outcome,
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}
fn key(p: &PolicyConfig, a: &OrcaConnectedLlmDriver, k: Input) -> Option<String> {
    let config = a.configuration.as_ref()?;
    if !k.supported(p)
        || fingerprint(p, a).as_ref() != Some(config)
        || fingerprint(&PolicyConfig::load(&p.path).ok()?, a).as_ref() != Some(config)
    {
        return None;
    }
    Some(sha256_hex(
        format!("media-check-v1:{config}:{}", k.field()).as_bytes(),
    ))
}
fn current(p: &PolicyConfig, a: &OrcaConnectedLlmDriver, k: Input) -> (Outcome, Option<u64>) {
    if !k.supported(p) {
        return (Outcome::Unsupported, None);
    }
    let path = p.state_dir.join(k.file());
    if matches!(path.try_exists(), Ok(false)) {
        return (Outcome::NotRun, None);
    }
    let load = || -> Option<Record> {
        let text = read_owner_file(&path, true, 2048, "media check").ok()?;
        let r: Record = serde_json::from_str(&text).ok()?;
        (r.configuration == key(p, a, k)? && now()?.checked_sub(r.checked_at)? < 7 * 86400)
            .then_some(r)
    };
    load()
        .map(|r| (r.outcome, Some(r.checked_at)))
        .unwrap_or((Outcome::Stale, None))
}
pub(crate) fn append_status(p: &PolicyConfig, a: &OrcaConnectedLlmDriver, report: &mut Value) {
    for k in [Input::Image, Input::Frames, Input::Mp4] {
        let (outcome, checked) = current(p, a, k);
        let (mark, reason) = outcome.result();
        report[k.field()] = json!(mark);
        report["media_checks"][k.field()] =
            json!({"input":k.label(),"status":mark,"reason":reason,"checked_at_unix":checked});
    }
}

fn png(colors: &[usize]) -> std::io::Result<Vec<u8>> {
    fn chunk(out: &mut Vec<u8>, name: &[u8; 4], data: &[u8]) {
        out.extend((data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend(name);
        out.extend(data);
        out.extend(crc32fast::hash(&out[start..]).to_be_bytes());
    }
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut head = (96 * colors.len() as u32).to_be_bytes().to_vec();
    head.extend(96u32.to_be_bytes());
    head.extend([8, 2, 0, 0, 0]);
    chunk(&mut bytes, b"IHDR", &head);
    let mut row = vec![0u8];
    for i in colors {
        row.extend(COLORS[*i].1.repeat(96))
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    for _ in 0..96 {
        z.write_all(&row)?
    }
    chunk(&mut bytes, b"IDAT", &z.finish()?);
    chunk(&mut bytes, b"IEND", &[]);
    Ok(bytes)
}

// Only a fixed executable, generated filter graph and pipe. No path, URL,
// prompt, user file, inherited environment, shell or probe of installed agents.
async fn mp4(colors: [usize; 3]) -> Option<Vec<u8>> {
    let exe = if cfg!(target_os = "macos") {
        "/opt/homebrew/bin/ffmpeg"
    } else {
        "/usr/bin/ffmpeg"
    };
    let mut graph = String::new();
    for (i, c) in colors.iter().enumerate() {
        graph.push_str(&format!("color=c={}:s=96x96:r=4:d=1[c{i}];", COLORS[*c].0))
    }
    graph.push_str("[c0][c1][c2]concat=n=3:v=1:a=0");
    let mut child = Command::new(exe)
        .env_clear()
        .current_dir("/")
        .args([
            "-nostdin",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            &graph,
            "-c:v",
            "libx264",
            "-threads",
            "1",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "frag_keyframe+empty_moov",
            "-f",
            "mp4",
            "pipe:1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let mut data = Vec::new();
    child
        .stdout
        .take()?
        .take(262145)
        .read_to_end(&mut data)
        .await
        .ok()?;
    (data.len() <= 262144 && data.get(4..8) == Some(b"ftyp") && child.wait().await.ok()?.success())
        .then_some(data)
}

async fn sample(kind: Input, anthropic: bool, colors: [usize; 3]) -> Option<Vec<Value>> {
    let mut parts = vec![json!({"type":"text","text":kind.prompt()})];
    if kind == Input::Mp4 {
        if anthropic {
            return None;
        }
        let bytes = tokio::time::timeout(Duration::from_secs(5), mp4(colors))
            .await
            .ok()??;
        parts.push(json!({"type":"input_video","input_video":{"data":STANDARD.encode(bytes)}}));
    } else {
        for cs in colors.chunks(if kind == Input::Image { 3 } else { 1 }) {
            let data = STANDARD.encode(png(cs).ok()?);
            let part = if anthropic {
                json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":data}})
            } else {
                json!({"type":"image_url","image_url":{"url":format!("data:image/png;base64,{data}")}})
            };
            parts.push(part);
        }
    }
    Some(parts)
}

fn score(answer: Option<&str>, expected: &str) -> Outcome {
    let text = answer.unwrap_or_default().trim();
    if text.is_empty() {
        return Outcome::Empty;
    }
    if text == "unavailable" {
        return Outcome::Unreadable;
    }
    if text == expected {
        return Outcome::Correct;
    }
    if text.split(',').count() == 3 && text.split(',').all(|x| COLORS.iter().any(|c| c.0 == x)) {
        Outcome::Wrong
    } else {
        Outcome::Malformed
    }
}
async fn request(
    driver: &HttpLlmDriver,
    parts: Vec<Value>,
    timeout: Duration,
    expected: &str,
) -> Option<Outcome> {
    let anthropic = driver.provider == "anthropic";
    let mut req = driver.http.post(&driver.endpoint).timeout(timeout);
    if anthropic {
        req = req.header("anthropic-version", "2023-06-01")
    }
    if let Some(key) = &driver.api_key {
        req = if anthropic {
            req.header("x-api-key", key.expose())
        } else {
            req.bearer_auth(key.expose())
        };
    }
    let body = json!({"model":driver.model,"temperature":0,"max_tokens":96,"messages":[{"role":"user","content":parts}]});
    let mut resp = req.json(&body).send().await.ok()?;
    if resp.status().as_u16() == 415 {
        return Some(Outcome::Unsupported);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 65536 {
            return None;
        }
        bytes.extend(chunk);
    }
    evaluate(resp.status(), &bytes, anthropic, expected)
}

fn evaluate(
    status: reqwest::StatusCode,
    bytes: &[u8],
    anthropic: bool,
    expected: &str,
) -> Option<Outcome> {
    if bytes.is_empty() && status.is_success() {
        return Some(Outcome::Empty);
    }
    let reply: Value = serde_json::from_slice(bytes).ok()?;
    if matches!(
        reply["error"]["code"].as_str(),
        Some("unsupported_media_type" | "unsupported_content_type" | "unsupported_modality")
    ) {
        return Some(Outcome::Unsupported);
    }
    if !status.is_success() || !reply["error"].is_null() {
        return None;
    }
    let text = if anthropic {
        let items = reply["content"].as_array()?;
        if items.is_empty() {
            return Some(Outcome::Empty);
        }
        if items.len() != 1
            || items[0]["type"] != "text"
            || (!reply["stop_reason"].is_null() && reply["stop_reason"] != "end_turn")
        {
            return None;
        }
        &items[0]["text"]
    } else {
        let choices = reply["choices"].as_array()?;
        if choices.is_empty() {
            return Some(Outcome::Empty);
        }
        if choices.len() != 1
            || !choices[0]["message"].is_object()
            || (!choices[0]["finish_reason"].is_null() && choices[0]["finish_reason"] != "stop")
            || !choices[0]["message"]["tool_calls"].is_null()
            || !choices[0]["message"]["function_call"].is_null()
            || !choices[0]["message"]["refusal"].is_null()
        {
            return None;
        }
        &choices[0]["message"]["content"]
    };
    if !text.is_string() && !text.is_null() {
        return None;
    }
    Some(score(text.as_str(), expected))
}

/// Only called by the CLI after explicit, per-input terminal consent.
pub async fn run(
    p: &PolicyConfig,
    a: &OrcaConnectedLlmDriver,
    kind: Input,
) -> Result<Value, PolicyError> {
    let changed = || PolicyError::validation("接続設定が変わりました。再確認してください。");
    let configuration = key(p, a, kind).ok_or_else(changed)?;
    let save = |outcome| {
        let record = Record {
            configuration: configuration.clone(),
            checked_at: now().ok_or_else(changed)?,
            outcome,
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|_| PolicyError::storage("Cannot encode result"))?;
        waa_core::bootstrap::atomic_write(&p.state_dir.join(kind.file()), &bytes, 0o600)
            .map_err(|_| PolicyError::storage("Cannot save result"))
    };
    save(Outcome::Interrupted)?;
    let cfg = p.llm.http_override.as_ref().ok_or_else(changed)?;
    let driver = HttpLlmDriver::from_config(&p.base_dir, cfg)?;
    let mut palette = [0, 1, 2, 3];
    let random = uuid::Uuid::new_v4();
    for i in 0..3 {
        palette.swap(i, i + usize::from(random.as_bytes()[i]) % (4 - i))
    }
    let colors = [palette[0], palette[1], palette[2]];
    let expected = colors.map(|n| COLORS[n].0).join(",");
    let outcome = if let Some(parts) = sample(kind, cfg.provider == "anthropic", colors).await {
        if key(p, a, kind).as_ref() != Some(&configuration) {
            return Err(changed());
        }
        request(
            &driver,
            parts,
            Duration::from_secs(p.llm.timeout_secs),
            &expected,
        )
        .await
        .unwrap_or(Outcome::Transport)
    } else {
        Outcome::Generation
    };
    if key(p, a, kind).as_ref() != Some(&configuration) {
        return Err(changed());
    }
    save(outcome)?;
    Ok(crate::diagnosis::status(p, a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_driver_from_policy, diagnosis};
    use reqwest::StatusCode;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::TcpListener;

    #[test]
    fn one_successful_response_is_not_a_pass_without_an_exact_answer() {
        let expected = "red,green,blue";
        for (answer, grade) in [
            ("red,green,blue", Outcome::Correct),
            ("blue,green,red", Outcome::Wrong),
            ("red,green,blue extra", Outcome::Malformed),
            ("unavailable", Outcome::Unreadable),
            ("", Outcome::Empty),
        ] {
            let body = json!({"choices":[{"message":{"content":answer}}]}).to_string();
            assert_eq!(
                evaluate(StatusCode::OK, body.as_bytes(), false, expected),
                Some(grade)
            );
        }
        let response = br#"{"content":[{"type":"text","text":"red,green,blue"}]}"#;
        assert_eq!(
            evaluate(StatusCode::OK, response, true, expected),
            Some(Outcome::Correct)
        );
        assert_eq!(
            evaluate(StatusCode::TOO_MANY_REQUESTS, response, true, expected),
            None
        );
        assert_eq!(
            evaluate(StatusCode::OK, b"", false, expected),
            Some(Outcome::Empty)
        );
        assert_eq!(evaluate(StatusCode::OK, b"{}", false, expected), None);
        for body in [
            json!({"choices":[{"finish_reason":"length","message":{"content":expected}}]}),
            json!({"choices":[{"message":{"content":expected,"tool_calls":[{}]}}]}),
        ] {
            assert_eq!(
                evaluate(StatusCode::OK, body.to_string().as_bytes(), false, expected),
                None
            );
        }
        let incomplete =
            json!({"stop_reason":"max_tokens","content":[{"type":"text","text":expected}]});
        assert_eq!(
            evaluate(
                StatusCode::OK,
                incomplete.to_string().as_bytes(),
                true,
                expected
            ),
            None
        );
        assert_eq!(
            evaluate(
                StatusCode::BAD_REQUEST,
                br#"{"error":{"code":"unsupported_modality"}}"#,
                false,
                expected
            ),
            Some(Outcome::Unsupported)
        );
    }

    #[tokio::test]
    async fn actual_images_are_separate_and_anthropic_does_not_get_video() {
        let colors = [0, 1, 2];
        let image = sample(Input::Image, false, colors).await.unwrap();
        assert_eq!(image.len(), 2);
        let url = image[1]["image_url"]["url"].as_str().unwrap();
        let data = STANDARD
            .decode(url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(&data[16..20], &288u32.to_be_bytes());
        let frames = sample(Input::Frames, true, colors).await.unwrap();
        assert_eq!(frames.len(), 4);
        for part in &frames[1..] {
            let data = STANDARD
                .decode(part["source"]["data"].as_str().unwrap())
                .unwrap();
            assert_eq!(&data[16..20], &96u32.to_be_bytes());
        }
        assert_ne!(frames[1], frames[2]);
        assert!(sample(Input::Mp4, true, colors).await.is_none());
        assert!(Input::parse("file").is_err());
    }

    #[tokio::test]
    async fn local_fixture_records_only_the_selected_probe_and_invalidates_after_a_change() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("policy.toml");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let policy = format!(
            "schema=1\n[llm]\nmode='http_override'\n[llm.http_override]\nmodel='synthetic'\nprovider='openai'\nendpoint='http://{}/v1/chat/completions'\n",
            listener.local_addr().unwrap()
        );
        waa_core::bootstrap::atomic_write(&path, policy.as_bytes(), 0o600).unwrap();
        let p = PolicyConfig::load(&path).unwrap();
        let a = build_driver_from_policy(&p).unwrap();
        assert_eq!(current(&p, &a, Input::Image).0, Outcome::NotRun);
        let fixture = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut packet = vec![];
            let mut buf = [0u8; 4096];
            while packet.len() < 16384 {
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                packet.extend_from_slice(&buf[..n]);
                if let Some(pos) = packet.windows(4).position(|w| w == b"\r\n\r\n")
                    && serde_json::from_slice::<Value>(&packet[pos + 4..]).is_ok()
                {
                    break;
                }
            }
            assert!(String::from_utf8_lossy(&packet).contains("data:image/png;base64,"));
            let body = r#"{"choices":[{"message":{"content":"synthetic-invalid-answer"}}]}"#;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let status = run(&p, &a, Input::Image).await.unwrap();
        fixture.await.unwrap();
        assert_eq!(status["image"], "要件未達");
        assert_eq!(status["frames"], "未確認");
        assert_eq!(status["video"], "未確認");
        assert_eq!(status["needs_owner"], true);
        let record = p.state_dir.join(Input::Image.file());
        assert_eq!(
            record.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        let raw = fs::read_to_string(record).unwrap();
        for excluded in ["synthetic", "base64", "http://", "answer"] {
            assert!(!raw.contains(excluded))
        }
        assert!(!diagnosis::verified(&p, &a));
        assert!(!p.state_dir.join("ai-check-v1.json").exists());
        waa_core::bootstrap::atomic_write(
            &path,
            policy.replace("synthetic", "other").as_bytes(),
            0o600,
        )
        .unwrap();
        assert_eq!(current(&p, &a, Input::Image).0, Outcome::Stale);
    }
}
