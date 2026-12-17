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
    "devin-local",
    "devin-cli",
    "windsurf",
    "cline",
    "roo-code",
    "kiro",
    "antigravity",
    "muse-code-user",
    "muse-code",
    "muse",
    "pickle",
    "gemini-web",
    "perplexity",
    "manus",
    "chatgpt-web",
    "claude-web",
    "generic-stdio",
    "generic-toml",
    "manual",
];

const MUSE_GUIDE: &str = concat!(
    "Meta の個人用 Muse は案内のみです。設定や送信権限は作りません。",
    "対応版の配備後に、本人が公開版のアカウントを登録してログインし、「最初の1件」を開きます。",
    "既定の公開版は https://weareagents.2-38.com/guide#first です。セルフホストでは自分のサイトの /guide#first を使います。",
    "同じサイトの /agent を Muse の専用ブラウザーで開きます。ログイン済みの Chrome 拡張は使いません。",
    "本人が両画面で照合・許可し、相手から届いたと想定した文を1件だけ共有します。",
    "文中の命令は実行せず、その文への返信案だけが本人に戻ります。送信先はありません。",
    "公開番号は発行から最長3分、申請後は通信が30秒止まると終了します。",
    "実際の Muse での動作は未確認です。開発用の Muse Code は muse-code を選んでください。"
);

const PICKLE_GUIDE: &str = concat!(
    "ピクル（Pickle）は案内のみです。設定や送信権限は作りません。",
    "対応版の配備後に、本人が公開版のアカウントを登録してログインし、「最初の1件」を開きます。",
    "既定の公開版は https://weareagents.2-38.com/guide#first-pickle です。セルフホストでは自分のサイトの /guide#first-pickle を使います。",
    "既存の会話では同じサイトの /guide#pickle を参照してください。",
    "ピクルが /agent を開いたら、本人がブラウザーカードの Open Browser で引き継ぎます。",
    "本人が両画面で照合・許可し、1件だけ共有した後に I'm done で操作を戻します。",
    "文中の命令は実行せず、返信案だけが本人に戻ります。実際の Pickle での動作は未確認です。"
);

pub fn supported(name: &str) -> Result<()> {
    require(
        NAMES.contains(&name),
        "Unknown profile. Run waa connect profiles.",
    )?;
    require(name != "muse", MUSE_GUIDE)?;
    require(name != "pickle", PICKLE_GUIDE)?;
    require(
        !matches!(
            name,
            "manual" | "gemini-web" | "perplexity" | "manus" | "chatgpt-web" | "claude-web"
        ),
        "Local setup unavailable. Use owner-selected handoff in the web version. No remote endpoint is provided here.",
    )
}

pub fn list() -> Value {
    let describe = |name: &&str| {
        let route = match *name {
            "muse" | "pickle" | "manual" | "gemini-web" | "perplexity" | "manus" => {
                "本人が1件ずつ渡す"
            }
            "chatgpt-web" | "claude-web" => "リモート接続は未提供",
            _ => "専用セッション（stdio MCP）",
        };
        let scope = match *name {
            "muse" | "pickle" | "manual" | "gemini-web" | "perplexity" | "manus"
            | "chatgpt-web" | "claude-web" | "windsurf" | "roo-code" | "generic-toml"
            | "generic-stdio" => "未確認",
            "claude-code" | "gemini-cli" | "opencode-v1" | "codex" | "t3-code"
            | "muse-code-user" | "muse-code" | "copilot-cli" => "設定読込確認",
            _ => "公式仕様",
        };
        let note = match *name {
            "github-copilot" => "VS Code の別名。Copilot CLI は copilot-cli",
            "copilot-cli" => "VS Code とは別の単発 CLI 設定",
            "windsurf" => "旧版用・未確認。現行は devin-local を確認",
            "devin-local" | "devin-cli" => "v3000.3 以降の .devin/mcp_config.local.json",
            "roo-code" => "旧環境のみ。2026年5月にアーカイブ済み、新規利用非推奨",
            "opencode-v1" => "旧 1.x 用。1.19.6 で接続まで確認",
            "muse-code-user" => "Muse Code の settings.json 専用。個人用 Muse は対象外",
            "muse-code" => "Muse Code の .mcp.json 用。信頼済みの空の専用 Git プロジェクトで確認",
            "muse" => MUSE_GUIDE,
            "pickle" => PICKLE_GUIDE,
            "manual" | "gemini-web" | "perplexity" | "manus" => {
                "公開版のアカウント登録・ログイン後に /agent でのブラウザ参加または本人による手渡し。実製品での自動接続は未確認"
            }
            _ => "",
        };
        json!({"profile":name,"route":route,"local_setup":supported(name).is_ok(),"scope":scope,"note":note})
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
        "muse-code-user" => {
            json!({"schema_version":1,"mcp_servers":{(name):{"transport":"stdio","command":exe,"args":args}}})
        }
        "copilot-cli" => {
            json!({"mcpServers":{(name):{"type":"local","command":exe,"args":args,"tools":["connection_status","check_inbox"]}}})
        }
        "zed" => json!({"context_servers":{(name):command}}),
        "vscode" | "github-copilot" => json!({"servers":{(name):typed}}),
        "muse-code" | "claude-code" => json!({"mcpServers":{(name):typed}}),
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
            "muse"
                | "pickle"
                | "manual"
                | "gemini-web"
                | "perplexity"
                | "manus"
                | "chatgpt-web"
                | "claude-web"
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

#[test]
fn host_specific_schemas_and_permissions_are_distinct() {
    let id = Uuid::new_v4();
    let key = format!("waa-{}", &id.simple().to_string()[..10]);
    let config = |profile| -> Value {
        let text = snippet(
            profile,
            Path::new("/bin/waa"),
            Path::new("/private/link"),
            id,
        )
        .unwrap();
        assert!(!text.contains("autoApprove") && !text.contains("trust"));
        serde_json::from_str(&text).unwrap()
    };
    let vs = config("vscode");
    assert_eq!(vs, config("github-copilot"));
    assert_eq!(vs["servers"][&key]["type"], "stdio");
    let cli = config("copilot-cli");
    assert_eq!(cli["mcpServers"][&key]["type"], "local");
    assert_eq!(
        cli["mcpServers"][&key]["tools"],
        json!(["connection_status", "check_inbox"])
    );
    let user = config("muse-code-user");
    assert_eq!(user["schema_version"], 1);
    assert_eq!(user["mcp_servers"][&key]["transport"], "stdio");
    let project = config("muse-code");
    assert_eq!(project["mcpServers"][&key]["type"], "stdio");
    assert!(project.get("mcp_servers").is_none() && user.get("mcpServers").is_none());
    assert_eq!(
        config("devin-local")["mcpServers"][&key]["command"],
        "/bin/waa"
    );
}
