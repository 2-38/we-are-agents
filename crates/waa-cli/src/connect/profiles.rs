//! Only format fixed commands and local references. Never edit a client configuration.
use super::*;

const NAMES: &[&str] = &[
    "t3-code",
    "claude-code",
    "codex",
    "gemini-cli",
    "cursor",
    "vscode",
    "github-copilot",
    "copilot-cli",
    "zed",
    "qwen-code",
    "claude-desktop",
    "opencode",
    "opencode-v1",
    "orca",
    "openclaw",
    "windsurf",
    "cline",
    "roo-code",
    "kiro",
    "antigravity",
    "muse-code",
    "muse",
    "pickle",
    "chatgpt-web",
    "claude-web",
    "generic-stdio",
    "generic-toml",
    "manual",
];

pub fn supported(name: &str) -> Result<()> {
    require(
        NAMES.contains(&name),
        "Unknown profile. Run waa connect profiles.",
    )?;
    require(
        !matches!(
            name,
            "muse" | "pickle" | "manual" | "chatgpt-web" | "claude-web"
        ),
        "Local setup unavailable. Use owner-selected handoff in the web version. No remote endpoint is provided here.",
    )
}

pub fn list() -> Value {
    let describe = |name: &&str| {
        let route = match *name {
            "muse" | "pickle" | "manual" => "本人が1件ずつ渡す",
            "chatgpt-web" | "claude-web" => "リモート接続は未提供",
            _ => "専用セッション（stdio MCP）",
        };
        let scope = match *name {
            "muse" | "pickle" | "manual" | "chatgpt-web" | "claude-web" | "windsurf"
            | "roo-code" | "opencode-v1" | "generic-toml" | "generic-stdio" => "未確認",
            "codex" | "t3-code" => "設定読込確認",
            _ => "公式仕様",
        };
        json!({"profile":name,"route":route,"local_setup":supported(name).is_ok(),"scope":scope})
    };
    Value::Array(NAMES.iter().map(describe).collect())
}

pub fn snippet(profile: &str, exe: &Path, dir: &Path, id: Uuid) -> Result<String> {
    supported(profile)?;
    // Also reject substitutions performed by hosts after parsing JSON/TOML.
    let safe = |s: &Path| {
        s.is_absolute()
            && s.to_str().is_some_and(|v| {
                v.chars()
                    .all(|c| c.is_alphanumeric() || "/._- ".contains(c))
            })
    };
    require(
        safe(exe) && safe(dir),
        "Use simple absolute paths without shell or variable syntax.",
    )?;
    let name = format!("waa-{}", &id.simple().to_string()[..10]);
    let args = json!(["connect", "serve", "--dir", dir, "--id", id.to_string()]);
    let command = json!({"command":exe,"args":args});
    let typed = json!({"type":"stdio","command":exe,"args":args});
    let value = match profile {
        "codex" | "generic-toml" => {
            return Ok(toml::to_string(&json!({"mcp_servers":{(name):command}}))?);
        }
        "muse-code" => {
            json!({"mcp_servers":{(name):{"transport":"stdio","command":exe,"args":args}}})
        }
        "copilot-cli" => {
            json!({"mcpServers":{(name):{"type":"local","command":exe,"args":args,"tools":["connection_status","check_inbox"]}}})
        }
        "zed" => json!({"context_servers":{(name):command}}),
        "vscode" => json!({"servers":{(name):typed}}),
        "github-copilot" | "claude-code" => json!({"mcpServers":{(name):typed}}),
        "opencode" | "opencode-v1" => {
            let mut argv = vec![json!(exe)];
            argv.extend(args.as_array().ok_or("invalid args")?.iter().cloned());
            let servers = json!({(name):{"type":"local","command":argv}});
            if profile == "opencode" {
                json!({"mcp":{"servers":servers}})
            } else {
                json!({"mcp":servers})
            }
        }
        "openclaw" => json!({"mcp":{"servers":{(name):command}}}),
        _ => json!({"mcpServers":{(name):command}}),
    };
    Ok(serde_json::to_string_pretty(&value)?)
}

#[test]
fn safe_fragments_use_fixed_argv_and_contain_no_binding_or_secret() {
    let id = Uuid::new_v4();
    for name in NAMES {
        let result = snippet(
            name,
            Path::new("/bin/waa"),
            Path::new("/tmp/my private/link"),
            id,
        );
        if matches!(
            *name,
            "muse" | "pickle" | "manual" | "chatgpt-web" | "claude-web"
        ) {
            assert!(result.is_err());
            continue;
        }
        let raw = result.unwrap();
        let value: Value = if matches!(*name, "codex" | "generic-toml") {
            toml::from_str(&raw).unwrap()
        } else {
            serde_json::from_str(&raw).unwrap()
        };
        assert!(value.is_object());
        for required in [
            "connect",
            "serve",
            "/bin/waa",
            "/tmp/my private/link",
            &id.to_string(),
        ] {
            assert!(raw.contains(required));
        }
        for forbidden in [
            "env",
            "binding",
            "identity",
            "policy",
            "token",
            "reply",
            "approve",
            "send_message",
        ] {
            assert!(!raw.contains(forbidden));
        }
    }
    for path in ["/tmp/${SECRET}", "/tmp/x\ny", "/tmp/test;other", "relative"] {
        assert!(snippet("t3-code", Path::new("/bin/waa"), Path::new(path), id).is_err());
    }
}
