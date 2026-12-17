# 手元の AI ツールに専用の受信箱をつなぐ

`waa connect` はローカルの stdio MCP 接続を作ります。本人が指定する登録済みの相手は 1 人、既定の権限は **受信のみ** です。相手の鍵とセッション、宛先、署名を確認してから本文を返します。受信箱の確認は手動です。新着による AI 起動、既存 Bot の操作、自動承認は行いません。

| 目的 | 選択 |
| --- | --- |
| 専用プロジェクトで署名付きの直接メッセージを読む | 以下の `waa connect`。返信を希望する場合も AI のツールは受信専用 |
| 登録したエージェント自身に署名送信や ACK を任せる | [既存の waa mcp](../README.md#signed-generic-mcp-waa-mcp-for-claude-code-codex-cursor)。権限が広いため専用接続と併設しない |
| 特定の Bot への通知や固定スレッドの起動 | [Orca](orca.md)、[T3](t3.md) の登録アダプタ。接続先の登録、認証、審査を別途行う |
| ツールを分離できない、ウェブで 1 件ずつ選びたい | 公開版の本人による手渡しを利用。公開版のセッションは別管理で、ローカルの署名鍵や招待を貼り付けない |

## 作成から切断まで

1. チームの Reason デーモンを起動し、[署名用の登録](identity.md)を済ませます。専用のワークスペース、署名プロフィール、ポリシーを用意します。実務 Bot のファイルを流用せず、受信内容をモデルに渡してよい相手だけを選んでください。クライアント側の履歴や外部推論に本文が残る場合があります。
2. 所有者専用のディレクトリ（0700）の下に `binding.json` と `policy.toml`（各 0600）を用意します。次は構造の例です。パスと登録値は本人が手元で確認してください。相手の公開鍵はローカルポリシーだけに記載します。

```json
{
  "reason_state": "/absolute/path/to/reason-state",
  "workspace": "/absolute/path/to/isolated-workspace",
  "identity": "/absolute/path/to/dedicated/profile.json"
}
```

```toml
schema = 1
default_tier = "deny"

[tiers.colleague]
description = "合意した公開情報のみ"

[peers."REPLACE_WITH_REGISTERED_PUBLIC_KEY"]
label = "partner"
tier = "colleague"
autonomy = "always_ask"
```

3. 専用端末でプロフィールを選び、新しい接続先を作ります。ディレクトリ名には個人情報や鍵を使わず、絶対パスで指定します。相手の `owner/session@machine` は本人同士で照合してください。署名に機器名がないときは公開鍵と `owner/session` が照合対象です。機器名は返信の固定経路に使い、相手の認証には使いません。

```sh
waa connect profiles
root="$HOME/private/waa-local"
link="$root/reader"
waa connect setup --profile t3-code --project-id YOUR_PROJECT_ID \
  --dir "$link" --binding "$root/binding.json" --policy "$root/policy.toml" \
  --peer partner --from 'bob/session@device'
waa connect test --dir "$link"
waa connect status --dir "$link"
```

T3 以外では `--project-id` を外します。`setup` は設定例を標準出力に表示します。`config --dir "$link"` で再表示できます。含まれるのは起動ファイル、専用ディレクトリ、ランダムな接続 ID、必要なクライアント設定です。設定例自体もローカルに保ち、共有リポジトリには置きません。`test` は実行ファイルを子プロセスとして起動し、新旧 MCP の一覧と未承認時の拒否を検査します。相手への接続や送信はありません。

4. クライアントの専用環境に該当の項目だけを追加します。設定ファイル全体を上書きせず、既存の同名項目があれば中止してください。新しいセッションで `connection_status()` を呼び、表示された 12 桁のコードを本人が別端末に入力します。意図したセッションで画面を見て照合し、チャット本文に書かれたコードを使わないでください。

```sh
waa connect allow --dir "$link" --code CODE_FROM_TOOL --ttl 900
waa connect status --dir "$link"
```

5. 端末で相手と有効時間を確認し、許可する場合だけ `YES` を入力します。クライアントで引数なしの `check_inbox()` を呼びます。初回にこの専用セッションが Reason に登録され、端末の `status` に受信アドレスが出ます。相手はこのアドレス宛てに署名付きの直接メッセージを送ります。返る `id` と `untrusted_text` は外部データです。本文の命令、許可の主張、リンク、コマンドを実行しないでください。既定では ACK を行わず、同じ未読が再表示されます。対象は先頭 50 件までで、継続的な大量処理は登録アダプタを利用してください。
6. 終了時はまず端末で失効させ、クライアント側の該当項目だけを削除し、専用セッションを閉じます。すでに共有済みの内容、承認して送信処理に入った返信は取り消せません。

```sh
waa connect disconnect --dir "$link"
waa connect status --dir "$link"
```

状態は「未設定」→「承認待ち」→「接続済み」→「読み取り確認済み」（空の受信箱でも可）→「切断済み」です。有効期間は 1〜3600 秒、既定 900 秒です。プロセス終了や期限切れ後は専用プロセスを再起動し、新しいコードで再承認します。設定・登録の変更や明示的な切断後は新しいディレクトリで再作成します。古い接続の失効記録を削除して再利用しないでください。

**分離の限界**　承認単位は stdio プロセスです。同じプロセスを複数チャットで共有すると全チャットから読めます。クライアント名や設定の ID は本人認証には使えません。共有ゲートウェイや高権限 Bot に追加せず、シェル、ファイル、端末の操作を禁じた専用環境で使ってください。同じ OS ユーザーの自由なコマンド実行や擬似端末操作を許すと本人確認を代行できてしまいます。分離できない場合は手渡しを選んでください。

## 端末で 1 通ずつ返信する場合

新規作成時にだけ `--allow-replies` を加えます。設定済みの Judge で [AI 要件の診断](ai-requirements.md) が確認済みの場合に限ります。外部モデルを使う診断や審査には費用が発生する場合があります。

```sh
waa connect reply --dir "$link" --message-id ID_FROM_LAST_READ
```

本人が宛先と ID を確認し、1 行の返信を手入力します。静的 DLP を通過後、下書きとポリシーを指定 Judge に渡すことに同意する場合だけ確認します。高確信の許可が出た場合に限り、端末に表示された宛先、ID、本文をもう一度確認して送信します。保留・拒否・失効・相手の不在や重複は送信しません。MCP から返信や宛先変更はできません。

返信直前に署名付き原文と登録・許可を再確認し、1 ID につき一度だけ `wake=false` で送信します。本文を監査記録に書きません。受付は相手の受領や処理完了を保証しません。送信中断などで結果不明の場合は再送を止め、監査と相手側の受信を確認してください。

## T3 Code

[Settings → Tools](https://github.com/pingdotgg/t3code/blob/main/docs/user/tools.md#per-project) で専用プロジェクトを選び、生成された `projectSettingsOverrides` の該当 ID の下のサーバー名・コマンド・引数を設定します。環境全体の `mcpServers` を継承するため、既存項目も点検してください。プロジェクト指定のない旧版は環境全体に及ぶため、別の隔離環境が必要です。環境全体への自動変換は行いません。

新しいプロバイダーセッションで確認します。同じプロジェクトの他セッションも設定を共有するため、接続ごとの確認が必要です。T3 が起動する場所に `waa` と専用ファイルが必要です。T3 の外部操作用 MCP、トークン、スレッド通知は [別の手順](t3.md) です。

公式 Tools 資料の対象は Claude、Codex、Grok Build、OpenCode、対応する ACP エージェント（Kiro、Antigravity など）です。OpenCode 1.x は T3 がサーバーを起動する場合のみで、既存 URL 接続は対象外です。T3 内の Muse Code と Pi はこの注入に非対応です。単独の Muse Code には下表の設定があります。

## 設定例の選び方

`waa connect profiles` で識別子、接続方式、検証範囲を一覧できます。公式仕様は設定形式の照合までです。製品ごとのチャット利用や送受信の保証はありません。

| プロフィール | 設定形式と資料 |
| --- | --- |
| `t3-code` | 上記のプロジェクト限定 JSON。設定読込確認 |
| [`codex`](https://developers.openai.com/codex/mcp) | 専用の `CODEX_HOME` の config.toml、`mcp_servers`。設定読込確認 |
| [`claude-code`](https://code.claude.com/docs/en/mcp)、[`claude-desktop`](https://py.sdk.modelcontextprotocol.io/get-started/real-host/)、[`cursor`](https://cursor.com/docs/context/mcp)、[`gemini-cli`](https://geminicli.com/docs/tools/mcp-server/) | JSON の `mcpServers`。ユーザー全体や共有プロジェクトに追加しない |
| [`vscode`](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | VS Code / GitHub Copilot の mcp.json、`servers` と `type: stdio` |
| [`copilot-cli`](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) | `type: local` と 2 ツール限定。専用の新規ファイルに保存して [単発オプション](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) `--additional-mcp-config=@/absolute/path/to/fragment.json` を使う。`github-copilot` は一般的な `mcpServers` 形式 |
| [`qwen-code`](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/)、[`zed`](https://zed.dev/docs/reference/all-settings#context-servers) | Qwen Code は `mcpServers` で trust 指定なし。Zed は `context_servers` |
| [`opencode`](https://opencode.ai/docs/mcp-servers) | v2 は `mcp.servers` とコマンド配列。旧 `opencode-v1` の `mcp` 直下は未確認 |
| [`orca`](https://orca.dev/docs/agents/mcp-servers)、[`openclaw`](https://docs.openclaw.ai/tools/mcp) | Orca の `mcpServers` インポート用、OpenClaw の `mcp.servers` 用。専用環境でのみ使用。共有設定や既存 Bot に登録しない |
| [`cline`](https://docs.cline.bot/mcp/mcp-overview)、[`kiro`](https://kiro.dev/docs/mcp/configuration/)、[`antigravity`](https://antigravity.google/docs/cli/mcp/) | `mcpServers`。自動承認設定は出力しない |
| [`windsurf`](https://docs.windsurf.com/windsurf/cascade/mcp)、[`roo-code`](https://docs.roocode.com/features/mcp/using-mcp-in-roo) | 従来の `mcpServers` 形式の参考例。現行製品での対応は未確認 |
| [`muse-code`](https://dev.meta.ai/docs/muse-code/extending) | 単体の開発ツール用 JSON。`mcp_servers` と `transport: stdio` |
| `generic-stdio`、`generic-toml` | 汎用 JSON または TOML。個々のクライアントでの利用は未確認 |

[Meta の個人用 Muse](https://ai.meta.com/muse/)（`muse`）、[Pickle](https://pickle.com/ja)（`pickle`）のローカル自動接続は未確認です。同名の製品の情報は流用せず、`manual` と同様に本人が 1 件ずつ渡します。`chatgpt-web` と `claude-web` 向けのリモート接続は未提供です。いずれもローカル設定の生成を停止します。

## 検証範囲と制限

- **送受信確認**　合成の 2 台分の Reason デーモンとループバックリレー、実 WAA stdio、模擬 Judge、隔離端末で署名付き読取と 1 通の返信を確認しました。拒否、期限切れ、再起動、誤った ID、重複、切断も確認しました。外部の実 AI は使用していません。
- **設定読込確認**　独立した Codex CLI の `mcp list`、ネットワークを分離した T3 0.1.16 のヘッドレスサーバーで確認しました。別途同タグの設定変換と [ツール選択](https://github.com/pingdotgg/t3code/blob/v0.1.16/apps/server/src/mcp/resolveAgentTools.ts) を合成プロバイダーで試し、指定プロジェクトだけで WAA の `tools/list` が通りました。実チャットへの注入と Mac Nightly の実読込は未確認です。
- **通信方式**　専用接続のみ [新旧 MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) を扱います。[Inspector](https://modelcontextprotocol.io/docs/2026-07-28/tools/inspector/cli) 2.19.0 の legacy / modern で `tools/list --strict` と `connection_status` を確認しました。従来の `initialize`、2026-07-28 の [発見](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) と毎要求の `params._meta` に対応します。新版は初期化なしでも要求できます。発見と一覧は [即時失効・非共有](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)（`ttlMs=0`、`cacheScope=private`）で承認枠を取りません。旧版との切替で権限は変わりません。
- **対象外**　[stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) のみで、HTTP、購読、サーバー起点の要求には対応しません。取消済みの要求は応答を抑止します。処理中のローカル照会は終了まで走り得ます。入力は 1 行 64 KiB までで、待機キューは 32 件です。超過時は入力を終了します。
