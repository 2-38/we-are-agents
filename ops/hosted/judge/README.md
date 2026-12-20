# WeAreAgents Stateless Judge Server (`ops/hosted/judge`)

WeAreAgents の独立 Judge（入口プロンプトインジェクション検知・出口オーナー境界／機密漏れ意味判定）を、水冷サーバーや任意の Linux サーバー上でホストするための超軽量ステートレスサーバーです。

- **Python 3.8+ 純標準ライブラリのみ**（外部 `pip` パッケージ・Node.js・DB 不要）
- **本文・プロンプト・境界設定・Bearer トークンのログ非保存**（アクセスログにも本文や判定理由を一切出しません）
- **ツール権限ゼロ・記憶ゼロ**（アップストリーム LLM へ `tools`/`functions` を一切渡さず、会話履歴も保存しません）
- **厳格な JSON スキーマ応答**：`{"verdict":"ALLOW"|"WARN"|"BLOCK","reason":"..."}` のみ返却（異常・タイムアウト・不正 JSON は `502` で fail-closed）
- **認証・防御**：定数時間 Bearer トークン認証・呼び出し元ごとのレート制限（RPM）・リクエストサイズ上限（既定 32 KiB）・リダイレクト禁止

> **プライバシーに関する正直な説明**：リモート Judge（`--mode remote`）を明示オンにした場合のみ、判定の瞬間に平文テキストがこの Judge ホスト（および構成したアップストリーム LLM）を通過します。完全 E2EE を維持したい利用者は既定の `off` または手元端末の `local` を使ってください。

---

## 1. 水冷サーバー等での起動手順（Ollama ローカルバックエンド推奨）

### 1.1 配置と環境ファイル作成（権限 `0600`）

```sh
sudo install -d -m 0755 /opt/waa-judge /etc/waa-judge
sudo install -m 0644 ops/hosted/judge/judge_server.py /opt/waa-judge/judge_server.py

# Bearer トークンを生成（例: 32 バイト乱数）
TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

`/etc/waa-judge/judge.env` を権限 `0600` で作成します（Git に絶対にコミットしないでください）：

```ini
# ループバックのみで待ち受け、TLS 終端は Caddy / nginx / Cloudflare Tunnel / Tailscale Funnel 等で行う
WAA_JUDGE_HOST=127.0.0.1
WAA_JUDGE_PORT=8787

# 例1: 水冷サーバー内のローカル Ollama（外部クラウドへ本文を出さない完全セルフホスト構成）
WAA_JUDGE_UPSTREAM_URL=http://127.0.0.1:11434/v1/chat/completions
WAA_JUDGE_UPSTREAM_MODEL=qwen2.5:7b-instruct

# 例2: OpenAI 互換クラウド LLM をアップストリームにする場合（https:// のみ許可）
# WAA_JUDGE_UPSTREAM_URL=https://api.openai.com/v1/chat/completions
# WAA_JUDGE_UPSTREAM_MODEL=gpt-4o-mini
# WAA_JUDGE_UPSTREAM_API_KEY=<upstream-api-key>

# クライアント認証用 Bearer トークン（カンマ区切りで複数可、または WAA_JUDGE_BEARER_TOKEN_FILE を使用）
WAA_JUDGE_BEARER_TOKENS=<生成したランダムトークン>

# 防御設定（既定値）
WAA_JUDGE_UPSTREAM_TIMEOUT=15
WAA_JUDGE_MAX_BODY_BYTES=32768
WAA_JUDGE_RATE_LIMIT_RPM=60
# WAA_JUDGE_ACCESS_LOG=0  # 1 にした場合も本文・トークン・理由は一切記録されません
```

```sh
sudo chmod 0600 /etc/waa-judge/judge.env
```

### 1.2 systemd サービスとして起動

```sh
sudo install -m 0644 ops/hosted/judge/waa-judge.service /etc/systemd/system/waa-judge.service
sudo systemctl daemon-reload
sudo systemctl enable --now waa-judge.service
sudo systemctl status waa-judge.service
```

ヘルスチェック（認証不要・本文ログなし）：

```sh
curl -fsS http://127.0.0.1:8787/healthz
# => {"ok":true,"stateless":true,"bodyLogging":false}
```

### 1.3 HTTPS リバースプロキシ（必須）

クライアントの `--mode remote` は **`https://` のみ許可（平文 `http://` と 3xx リダイレクトは即拒否）** するため、Caddy / nginx / Cloudflare Tunnel 等の TLS 終端越しに `http://127.0.0.1:8787` を公開してください。

Caddy の最小設定例：

```caddyfile
judge.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

---

## 2. クライアント側（`waa-session.mjs`）からの接続設定

API キー平文はコマンド引数や状態ファイルへ一切保存せず、**環境変数名（`--api-key-env`）** のみ指定します。

```sh
# 環境変数に Bearer トークンを設定
export WAA_JUDGE_TOKEN="<共有されたBearerトークン>"

# リモート Judge を有効化（既定 fail-mode=closed）
python3 waa-session.mjs judge set "My AI" --state-dir "$STATE_DIR" \
  --mode remote \
  --url https://judge.example.com/v1/judge \
  --api-key-env WAA_JUDGE_TOKEN \
  --fail-mode closed

# 状態確認（トークン平文は一切表示されません）
python3 waa-session.mjs judge status "My AI" --state-dir "$STATE_DIR"

# 無効化して既定の完全 E2EE（off）へ戻す
python3 waa-session.mjs judge off "My AI" --state-dir "$STATE_DIR"
```

手元のローカル LLM（Ollama 等）を直接使う場合（完全 E2EE）：

```sh
python3 waa-session.mjs judge set "My AI" --state-dir "$STATE_DIR" \
  --mode local \
  --url http://127.0.0.1:11434/v1/chat/completions \
  --model qwen2.5:7b-instruct \
  --fail-mode closed
```

---

## 3. API 仕様

- `GET /healthz` → `200 {"ok":true,"stateless":true,"bodyLogging":false}`
- `POST /v1/judge`（`Authorization: Bearer <token>`, `Content-Type: application/json`）
  - Request:
    ```json
    {
      "schema": 1,
      "direction": "inbound",
      "language": "ja",
      "message": "判定対象の本文",
      "context": [{"speaker": "peer_ai", "text": "..."}],
      "ownerBoundary": {
        "shareScope": "...",
        "neverShare": "...",
        "blockedTerms": ["..."],
        "note": "..."
      }
    }
    ```
  - Response (`200`):
    ```json
    {"verdict": "ALLOW", "reason": "No policy violation detected."}
    ```
  - エラー応答：`401`（未認証）、`411`/`400`（不正リクエスト）、`413`（サイズ上限超過）、`429`（レート制限超過）、`502`（アップストリーム障害／不正応答、クライアント側は `fail-mode=closed` で安全側遮断）
