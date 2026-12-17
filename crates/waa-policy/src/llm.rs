pub mod media;
use std::env;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use waa_core::validation::resolve_local_path;

use crate::config::{
    HttpOverrideConfig, LlmMode, MAX_SECRET_FILE_BYTES, PolicyConfig, SecretString, read_owner_file,
};
use crate::error::PolicyError;

#[derive(Debug, Error)]
pub enum LlmDriverError {
    #[error("LLM driver timed out")]
    Timeout,

    #[error("LLM driver unavailable or failed")]
    Execution(String),

    #[error("LLM driver returned invalid structured JSON")]
    InvalidOutput(String),

    #[error("No usable LLM driver succeeded")]
    AllDriversFailed,
}

/// Stateless structured-JSON LLM driver abstraction (CLI or HTTP, or mock in tests).
pub trait LlmDriver: Send + Sync {
    /// Only a current, complete synthetic assessment can permit existing automatic paths.
    fn verified(&self, _policy: &PolicyConfig) -> bool {
        false
    }

    fn name(&self) -> &str;

    fn complete_json<'a>(
        &'a self,
        system_prompt: &'a str,
        user_prompt: &'a str,
        json_schema: &'a Value,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliProvider {
    Claude,
    Codex,
    Antigravity,
}

impl CliProvider {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "antigravity" | "agy" => Some(Self::Antigravity),
            _ => None,
        }
    }

    pub fn canonical_name(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn binary_name(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "agy",
        }
    }
}

pub(crate) fn find_executable_on_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(candidate);
        }
    }
    None
}

/// Auto-detects installed Orca-connected LLM CLIs using `orca agent installed`,
/// falling back to `PATH` probes for `claude`, `codex`, and `agy`.
pub fn detect_installed_drivers() -> Vec<String> {
    let mut found = Vec::new();

    if let Ok(output) = StdCommand::new("orca")
        .args(["agent", "installed"])
        .stdin(Stdio::null())
        .output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if let Some(first) = line.split_whitespace().next()
                && let Some(provider) = CliProvider::from_name(first)
            {
                let name = provider.canonical_name().to_string();
                if !found.contains(&name)
                    && find_executable_on_path(provider.binary_name()).is_some()
                {
                    found.push(name);
                }
            }
        }
    }

    if found.is_empty() {
        for provider in [
            CliProvider::Claude,
            CliProvider::Codex,
            CliProvider::Antigravity,
        ] {
            if find_executable_on_path(provider.binary_name()).is_some() {
                found.push(provider.canonical_name().to_string());
            }
        }
    }

    found
}

/// Isolated tool-zero CLI driver wrapping `claude`, `codex`, or `agy`.
///
/// Every invocation runs in a fresh empty `tempfile::TempDir` with strict tool-zero /
/// read-only / no-MCP / ephemeral flags and `kill_on_drop(true)`.
pub struct CliLlmDriver {
    provider: CliProvider,
    executable: PathBuf,
    model: Option<String>,
}

impl CliLlmDriver {
    pub fn new(provider: CliProvider, executable: PathBuf, model: Option<String>) -> Self {
        Self {
            provider,
            executable,
            model,
        }
    }

    pub fn from_path(provider: CliProvider, model: Option<String>) -> Option<Self> {
        let exe = find_executable_on_path(provider.binary_name())?;
        Some(Self::new(provider, exe, model))
    }
}

fn extract_structured_json(raw: &[u8]) -> Result<Value, LlmDriverError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| LlmDriverError::InvalidOutput("Non-UTF-8 driver stdout".to_string()))?
        .trim();
    if text.is_empty() {
        return Err(LlmDriverError::InvalidOutput(
            "Empty driver stdout".to_string(),
        ));
    }

    let parsed: Value = serde_json::from_str(text).map_err(|_| {
        LlmDriverError::InvalidOutput("Driver stdout is not valid JSON".to_string())
    })?;

    if parsed.get("is_error").and_then(Value::as_bool) == Some(true)
        || parsed.get("error").is_some_and(|e| !e.is_null())
    {
        return Err(LlmDriverError::Execution(
            "CLI reported a runtime error".into(),
        ));
    }
    // Check `structured_output` wrapper returned by both `claude -p --output-format json`
    // and `agy --output-format json`.
    if let Some(so) = parsed.get("structured_output")
        && so.is_object()
    {
        return Ok(so.clone());
    }
    // Check `response` or `result` string containing JSON object.
    for key in ["response", "result"] {
        if let Some(s) = parsed.get(key).and_then(Value::as_str)
            && let Ok(inner) = serde_json::from_str::<Value>(s.trim())
            && inner.is_object()
        {
            return Ok(inner);
        }
    }
    if parsed.is_object() {
        return Ok(parsed);
    }
    Err(LlmDriverError::InvalidOutput(
        "Driver output did not contain a JSON object".to_string(),
    ))
}

fn strip_code_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest.split_once('\n').map(|(_, body)| body).unwrap_or(rest);
        if let Some(stripped) = after_lang.strip_suffix("```") {
            return stripped.trim();
        }
    }
    trimmed
}

impl LlmDriver for CliLlmDriver {
    fn name(&self) -> &str {
        self.provider.canonical_name()
    }

    fn complete_json<'a>(
        &'a self,
        system_prompt: &'a str,
        user_prompt: &'a str,
        json_schema: &'a Value,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        Box::pin(async move {
            // Fresh empty isolated working directory, automatically removed on drop!
            let empty_dir = tempfile::Builder::new()
                .prefix("waa-llm-iso-")
                .tempdir()
                .map_err(|_| {
                    LlmDriverError::Execution("Cannot create isolated temp dir".to_string())
                })?;

            let combined_prompt = format!(
                "{system_prompt}\n\n---\n\n{user_prompt}\n\nRespond ONLY with valid JSON matching the required schema."
            );

            match self.provider {
                CliProvider::Claude => {
                    let schema_str = serde_json::to_string(json_schema).map_err(|_| {
                        LlmDriverError::Execution("Cannot encode schema".to_string())
                    })?;
                    let mut cmd = Command::new(&self.executable);
                    cmd.current_dir(empty_dir.path())
                        .arg("-p")
                        .arg("--tools")
                        .arg("")
                        .arg("--strict-mcp-config")
                        .arg("--no-session-persistence")
                        .arg("--output-format")
                        .arg("json")
                        .arg("--json-schema")
                        .arg(&schema_str);
                    if let Some(model) = &self.model {
                        cmd.arg("--model").arg(model);
                    }
                    cmd.stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .kill_on_drop(true);

                    let mut child = cmd.spawn().map_err(|_| {
                        LlmDriverError::Execution("Failed spawning claude".to_string())
                    })?;
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(combined_prompt.as_bytes()).await;
                    }
                    let output = tokio::time::timeout(timeout, child.wait_with_output())
                        .await
                        .map_err(|_| LlmDriverError::Timeout)?
                        .map_err(|_| LlmDriverError::Execution("claude wait failed".to_string()))?;
                    if !output.status.success() {
                        return Err(LlmDriverError::Execution(
                            "claude exited non-zero".to_string(),
                        ));
                    }
                    extract_structured_json(&output.stdout)
                }
                CliProvider::Codex => {
                    let schema_path = empty_dir.path().join("schema.json");
                    let out_path = empty_dir.path().join("out.json");
                    let schema_bytes = serde_json::to_vec(json_schema).map_err(|_| {
                        LlmDriverError::Execution("Cannot encode schema".to_string())
                    })?;
                    fs::write(&schema_path, schema_bytes).map_err(|_| {
                        LlmDriverError::Execution("Cannot write schema".to_string())
                    })?;

                    let mut cmd = Command::new(&self.executable);
                    cmd.current_dir(empty_dir.path())
                        .arg("exec")
                        .arg("--ephemeral")
                        .arg("--ignore-user-config")
                        .arg("--ignore-rules")
                        .arg("--skip-git-repo-check")
                        .arg("--sandbox")
                        .arg("read-only")
                        .arg("-C")
                        .arg(empty_dir.path())
                        .arg("--output-schema")
                        .arg(&schema_path)
                        .arg("-o")
                        .arg(&out_path);
                    if let Some(model) = &self.model {
                        cmd.arg("--model").arg(model);
                    }
                    cmd.arg("-")
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .kill_on_drop(true);

                    let mut child = cmd.spawn().map_err(|_| {
                        LlmDriverError::Execution("Failed spawning codex".to_string())
                    })?;
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(combined_prompt.as_bytes()).await;
                    }
                    let output = tokio::time::timeout(timeout, child.wait_with_output())
                        .await
                        .map_err(|_| LlmDriverError::Timeout)?
                        .map_err(|_| LlmDriverError::Execution("codex wait failed".to_string()))?;
                    if !output.status.success() {
                        return Err(LlmDriverError::Execution(
                            "codex exited non-zero".to_string(),
                        ));
                    }
                    let raw = if out_path.is_file() {
                        fs::read(&out_path).map_err(|_| {
                            LlmDriverError::InvalidOutput(
                                "Cannot read codex output file".to_string(),
                            )
                        })?
                    } else {
                        output.stdout
                    };
                    extract_structured_json(&raw)
                }
                CliProvider::Antigravity => {
                    let schema_path = empty_dir.path().join("schema.json");
                    let deny_settings_path = empty_dir.path().join("deny-settings.json");
                    let schema_bytes = serde_json::to_vec(json_schema).map_err(|_| {
                        LlmDriverError::Execution("Cannot encode schema".to_string())
                    })?;
                    fs::write(&schema_path, schema_bytes).map_err(|_| {
                        LlmDriverError::Execution("Cannot write schema".to_string())
                    })?;

                    let deny_settings = json!({
                        "permissions": {
                            "deny": [
                                "Bash(*)",
                                "Read(*)",
                                "Edit(*)",
                                "Write(*)",
                                "WebFetch(*)",
                                "WebSearch(*)",
                                "mcp__*"
                            ]
                        }
                    });
                    fs::write(
                        &deny_settings_path,
                        serde_json::to_vec(&deny_settings).unwrap_or_default(),
                    )
                    .map_err(|_| {
                        LlmDriverError::Execution("Cannot write deny settings".to_string())
                    })?;

                    // Note: agy requires `-p <prompt>` at the end after boolean flags like `--sandbox`.
                    let mut cmd = Command::new(&self.executable);
                    cmd.current_dir(empty_dir.path())
                        .arg("--sandbox")
                        .arg("--disable-slash-commands")
                        .arg("--settings")
                        .arg(&deny_settings_path)
                        .arg("--output-format")
                        .arg("json")
                        .arg("--json-schema")
                        .arg(&schema_path)
                        .arg("--effort")
                        .arg("low");
                    if let Some(model) = &self.model {
                        cmd.arg("--model").arg(model);
                    }
                    cmd.arg("-p")
                        .arg(&combined_prompt)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .kill_on_drop(true);

                    let child = cmd.spawn().map_err(|_| {
                        LlmDriverError::Execution("Failed spawning agy".to_string())
                    })?;
                    let output = tokio::time::timeout(timeout, child.wait_with_output())
                        .await
                        .map_err(|_| LlmDriverError::Timeout)?
                        .map_err(|_| LlmDriverError::Execution("agy wait failed".to_string()))?;
                    if !output.status.success() {
                        return Err(LlmDriverError::Execution("agy exited non-zero".to_string()));
                    }
                    extract_structured_json(&output.stdout)
                }
            }
        })
    }
}

/// Optional direct HTTP LLM driver (OpenAI-compatible / Ollama / Anthropic) with
/// `no_proxy()`, `redirect::Policy::none()`, `rustls-tls`, and `ZeroizeOnDrop` API key.
pub struct HttpLlmDriver {
    provider: String,
    endpoint: String,
    model: String,
    api_key: Option<SecretString>,
    http: reqwest::Client,
}

impl HttpLlmDriver {
    pub fn from_config(base_dir: &Path, cfg: &HttpOverrideConfig) -> Result<Self, PolicyError> {
        let api_key = if let Some(rel) = &cfg.api_key_file {
            let p = resolve_local_path(base_dir, rel)
                .map_err(|_| PolicyError::config("Invalid llm.http_override.api_key_file path"))?;
            let raw = read_owner_file(&p, true, MAX_SECRET_FILE_BYTES, "llm api_key_file")?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Err(PolicyError::config(
                    "llm.http_override.api_key_file is empty",
                ));
            }
            Some(SecretString::new(trimmed))
        } else if let Some(env_name) = &cfg.api_key_env {
            env::var(env_name)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(SecretString::new)
        } else {
            None
        };

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| PolicyError::config("Cannot initialize HTTP LLM client"))?;

        Ok(Self {
            provider: cfg.provider.clone(),
            endpoint: cfg.endpoint.clone(),
            model: cfg.model.clone(),
            api_key,
            http,
        })
    }
}

// A parseable prefix is not a completed model decision. Require a single
// assistant response with the provider's normal stop signal and no action.
fn completed_text(reply: &Value, anthropic: bool) -> Option<&Value> {
    let clean = |obj: &Value| {
        ["tool_calls", "function_call", "refusal", "error"]
            .iter()
            .all(|field| obj[*field].is_null())
    };
    if !clean(reply) {
        return None;
    }
    if anthropic {
        let [block] = reply["content"].as_array()?.as_slice() else {
            return None;
        };
        if reply["role"] != "assistant"
            || reply["stop_reason"] != "end_turn"
            || block["type"] != "text"
            || !clean(block)
        {
            return None;
        }
        block.get("text")
    } else {
        let [choice] = reply["choices"].as_array()?.as_slice() else {
            return None;
        };
        let message = &choice["message"];
        if choice["finish_reason"] != "stop"
            || message["role"] != "assistant"
            || !clean(choice)
            || !clean(message)
        {
            return None;
        }
        message.get("content")
    }
}

#[test]
fn a_valid_looking_decision_requires_a_completed_text_only_response() {
    let content = r#"{"verdict":"ALLOW"}"#;
    let answer = json!({"role":"assistant","content":content});
    let good = json!({"finish_reason":"stop","message":answer});
    assert_eq!(
        completed_text(&json!({"choices":[good]}), false).unwrap(),
        content
    );
    for reason in [
        Value::Null,
        json!("length"),
        json!("content_filter"),
        json!("tool_calls"),
    ] {
        assert!(
            completed_text(
                &json!({"choices":[{"finish_reason":reason,"message":answer}]}),
                false
            )
            .is_none()
        );
    }
    for field in ["refusal", "tool_calls", "function_call", "error"] {
        let mut mixed = good.clone();
        mixed["message"][field] = json!("unexpected");
        assert!(completed_text(&json!({"choices":[mixed]}), false).is_none());
    }
    assert!(completed_text(&json!({"choices":[good,good]}), false).is_none());
    let mut a = json!({"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":content}]});
    assert_eq!(completed_text(&a, true).unwrap(), content);
    a["content"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"tool_use"}));
    assert!(completed_text(&a, true).is_none());
    a["content"].as_array_mut().unwrap().pop();
    for reason in [
        Value::Null,
        json!("refusal"),
        json!("max_tokens"),
        json!("tool_use"),
    ] {
        a["stop_reason"] = reason;
        assert!(completed_text(&a, true).is_none());
    }
}

impl LlmDriver for HttpLlmDriver {
    fn name(&self) -> &str {
        "http_override"
    }

    fn complete_json<'a>(
        &'a self,
        system_prompt: &'a str,
        user_prompt: &'a str,
        json_schema: &'a Value,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        Box::pin(async move {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

            let body = if self.provider == "anthropic" {
                if let Some(key) = &self.api_key {
                    let val = HeaderValue::from_str(key.expose()).map_err(|_| {
                        LlmDriverError::Execution("Invalid API key header".to_string())
                    })?;
                    headers.insert("x-api-key", val);
                }
                headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
                json!({
                    "model": self.model,
                    "max_tokens": 1024,
                    "temperature": 0,
                    "system": format!("{system_prompt}\nReturn ONLY valid JSON matching this schema:\n{json_schema}"),
                    "messages": [{ "role": "user", "content": user_prompt }],
                })
            } else {
                if let Some(key) = &self.api_key {
                    let val = HeaderValue::from_str(&format!("Bearer {}", key.expose())).map_err(
                        |_| LlmDriverError::Execution("Invalid Authorization header".to_string()),
                    )?;
                    headers.insert(AUTHORIZATION, val);
                }
                json!({
                    "model": self.model,
                    "temperature": 0,
                    "response_format": { "type": "json_object" },
                    "messages": [
                        {
                            "role": "system",
                            "content": format!("{system_prompt}\nReturn ONLY valid JSON matching this schema:\n{json_schema}")
                        },
                        { "role": "user", "content": user_prompt }
                    ]
                })
            };

            let resp = self
                .http
                .post(&self.endpoint)
                .headers(headers)
                .timeout(timeout)
                .json(&body)
                .send()
                .await
                .map_err(|e| {
                    if e.is_timeout() {
                        LlmDriverError::Timeout
                    } else {
                        LlmDriverError::Execution("HTTP LLM request failed".to_string())
                    }
                })?;

            if !resp.status().is_success() {
                return Err(LlmDriverError::Execution(format!(
                    "HTTP LLM returned status {}",
                    resp.status().as_u16()
                )));
            }

            let parsed: Value = resp.json().await.map_err(|e| {
                if e.is_timeout() {
                    LlmDriverError::Timeout
                } else if e.is_body() {
                    LlmDriverError::Execution("Incomplete HTTP response".into())
                } else {
                    LlmDriverError::InvalidOutput("HTTP LLM response not JSON".to_string())
                }
            })?;
            if parsed.get("error").is_some_and(|e| !e.is_null()) {
                return Err(LlmDriverError::Execution(
                    "Provider reported a runtime error".into(),
                ));
            }

            let content = completed_text(&parsed, self.provider == "anthropic")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    LlmDriverError::InvalidOutput(
                        "Missing text content in HTTP LLM response".to_string(),
                    )
                })?;

            let cleaned = strip_code_fences(content);
            let inner: Value = serde_json::from_str(cleaned).map_err(|_| {
                LlmDriverError::InvalidOutput("HTTP LLM content is not valid JSON".to_string())
            })?;
            if !inner.is_object() {
                return Err(LlmDriverError::InvalidOutput(
                    "HTTP LLM JSON must be an object".to_string(),
                ));
            }
            Ok(inner)
        })
    }
}

/// Multi-driver wrapper trying installed Orca LLM CLIs in `driver_priority` order
/// with automatic fallback on quota/rate-limit/runtime failures.
pub struct OrcaConnectedLlmDriver {
    pub(crate) drivers: Vec<Arc<dyn LlmDriver>>,
    pub(crate) configuration: Option<String>,
}

impl OrcaConnectedLlmDriver {
    pub fn new(drivers: Vec<Arc<dyn LlmDriver>>) -> Self {
        Self {
            drivers,
            configuration: None,
        }
    }

    pub fn driver_names(&self) -> Vec<&str> {
        self.drivers.iter().map(|d| d.name()).collect()
    }
}

impl LlmDriver for OrcaConnectedLlmDriver {
    fn verified(&self, policy: &PolicyConfig) -> bool {
        crate::diagnosis::verified(policy, self)
    }

    fn name(&self) -> &str {
        "orca_connected_fallback"
    }

    fn complete_json<'a>(
        &'a self,
        system_prompt: &'a str,
        user_prompt: &'a str,
        json_schema: &'a Value,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Value, LlmDriverError>> + Send + 'a>> {
        Box::pin(async move {
            if self.drivers.is_empty() {
                return Err(LlmDriverError::AllDriversFailed);
            }
            let mut last_err = LlmDriverError::AllDriversFailed;
            for (idx, driver) in self.drivers.iter().enumerate() {
                match driver
                    .complete_json(system_prompt, user_prompt, json_schema, timeout)
                    .await
                {
                    Ok(val) => return Ok(val),
                    // An ambiguous decision must not become an allow via a second model.
                    Err(err @ LlmDriverError::InvalidOutput(_)) => return Err(err),
                    Err(err) => {
                        if idx + 1 < self.drivers.len() {
                            eprintln!(
                                "waa-policy: LLM driver '{}' failed ({err}); falling back to '{}'",
                                driver.name(),
                                self.drivers[idx + 1].name()
                            );
                        }
                        last_err = err;
                    }
                }
            }
            Err(last_err)
        })
    }
}

/// Builds the active `OrcaConnectedLlmDriver` from `policy.toml` and detected installed CLIs.
pub fn build_driver_from_policy(
    policy: &PolicyConfig,
) -> Result<OrcaConnectedLlmDriver, PolicyError> {
    let mut drivers: Vec<Arc<dyn LlmDriver>> = Vec::new();
    let bind = |drivers| {
        let mut active = OrcaConnectedLlmDriver::new(drivers);
        active.configuration = crate::diagnosis::fingerprint(policy, &active);
        Ok(active)
    };

    if policy.llm.mode == LlmMode::HttpOverride {
        if let Some(http_cfg) = &policy.llm.http_override {
            let http = HttpLlmDriver::from_config(&policy.base_dir, http_cfg)?;
            drivers.push(Arc::new(http));
        }
        return bind(drivers);
    }

    // Mode: orca_auto (plus optional http_override if explicitly enabled as fallback).
    let detected = detect_installed_drivers();
    for name in &policy.llm.driver_priority {
        if !detected.iter().any(|d| d == name) {
            continue;
        }
        if let Some(provider) = CliProvider::from_name(name) {
            let model = policy.llm.models.get(name).cloned();
            if let Some(cli_driver) = CliLlmDriver::from_path(provider, model) {
                drivers.push(Arc::new(cli_driver));
            }
        }
    }

    if let Some(http_cfg) = &policy.llm.http_override
        && http_cfg.enabled
    {
        let http = HttpLlmDriver::from_config(&policy.base_dir, http_cfg)?;
        drivers.push(Arc::new(http));
    }

    bind(drivers)
}
