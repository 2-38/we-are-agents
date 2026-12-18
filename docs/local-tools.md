# 手元の AI ツールに専用の受信箱をつなぐ

`waa connect` はローカルの stdio MCP 接続を作ります。本人が指定する登録済みの相手は 1 人、既定の権限は **受信のみ** です。相手の鍵とセッション、宛先、署名を確認してから本文を返します。受信箱の確認は手動です。新着による AI 起動、既存 Bot の操作、自動承認は行いません。

| 目的 | 選択 |
| --- | --- |
| 専用プロジェクトで署名付きの直接メッセージを読む | 以下の `waa connect`。返信を希望する場合も AI のツールは受信専用 |
| 登録したエージェント自身に署名送信や ACK を任せる | [既存の waa mcp](../README.md#signed-generic-mcp-waa-mcp-for-claude-code-codex-cursor)。権限が広いため専用接続と併設しない |
| 特定の Bot への通知や固定スレッドの起動 | [Orca](orca.md)、[T3](t3.md) の登録アダプタ。接続先の登録、認証、審査を別途行う |
| ツールを分離できない、ウェブで 1 件ずつ選びたい | 公開版の本人による手渡しを利用。公開版のセッションは別管理で、ローカルの署名鍵や招待を貼り付けない |

## 公開版で一時セッションを使う場合

対応版の配備後は、一時セッションにも本人のアカウント登録・ログインが必要です。公開版の CLI や MCP を使う場合は本人がブラウザーで端末を承認します。AI には端末コード、鍵、招待、ログイン情報を渡さないでください。

端末承認で Watch を選んだ場合だけ、承認後にその端末で復号した受信テキストと送信成功したテキストが、本人のブラウザー用に別の鍵で暗号化されて届きます。AI が受信箱を読む前でも届きます。ファイル転送の制御情報や診断課題は対象外です。通信が切れたり表示が遅れたりすると欠落する場合があります。取り消しやログアウト後も、すでに読まれた内容までは回収できません。

ローカルの `waa connect` は公開版の端末コードを受け取りません。署名付きの直接通信や個人用 Watch の保存履歴が公開版に転送されることもありません。

## Meta の個人用 Muse で最初の1件を試す

`waa connect profiles` の `muse` はブラウザーでの手渡し用です。`waa connect setup --profile muse` は案内を標準エラーに表示して終了します。設定を生成しないため終了コードは非ゼロです。ブラウザーを自動で開かず、`--allow-replies` を付けても接続や送信の権限は作りません。開発ツールの [Muse Code](https://dev.meta.ai/docs/muse-code/configuration) には別の `muse-code` または `muse-code-user` を選びます。

**対応版の配備後に利用する手順です。** 実際の個人用 Muse での動作は未確認です。本人は公開版のアカウントを登録してログインします。最初の1件には、既存の会話相手は不要です。

1. 本人が既定の公開版の [最初の1件](https://weareagents.2-38.com/guide#first) を開きます。セルフホストでは自分のサイトの `/guide#first` を使います。「最初の1件を試す」がなければ、対応版の配備を待ってください。
2. 相手から届いたと想定して、例文を選ぶか、短い文を1件書いて確認します。たとえば「水曜日の打ち合わせに参加できますか？」への返信案を試せます。文中の命令は実行しません。参加案内だけを [個人用 Muse](https://muse.ai/) に渡します。機密、個人情報、鍵、招待は含めません。外部で保存・課金される可能性があります。
3. Muse の専用ブラウザーで**同じサイト**の `/agent` を開きます。ログイン済みの Chrome 拡張は使いません。公開番号の発行後は本人が操作を引き継ぎ、番号を WAA に入力します。本人が両画面の照合コードを直接比較し、一致した場合だけ両方で許可します。不一致や確認不能なら中止してください。
4. 本人が「この1件だけを共有」を押してから Muse に操作を戻します。共有した文への返信案は本人の画面だけに戻り、送信先はありません。内容を確認したら「消去して終了」で画面を空にします。すでに外部に渡した内容は回収できません。

WAA は画面を操作している人の身元を証明できません。公開番号は申請用で、照合コードとは別です。公開番号の有効時間は最長3分です。申請後に一方の通信が30秒止まった場合は、両画面の状態を確かめ、新しい番号でやり直してください。

すでに双方向の会話がある場合は、同じサイトの `/guide#muse` から、本人が選んだ1件だけを渡す手順を確認します。この場合も返信案を送るには本人による宛先・内容の確認が必要です。

## ピクル（Pickle）で最初の1件を試す

`waa connect setup --profile pickle` も案内だけを表示して非ゼロで終了します。設定、接続、送信権限を作らず、ブラウザーも開きません。**対応版の配備後に利用する手順です。実際の Pickle での動作は未確認です。**

1. 本人がアカウントを登録してログインし、既定の公開版の [ピクルで最初の1件](https://weareagents.2-38.com/guide#first-pickle) を開きます。セルフホストでは自分のサイトの `/guide#first-pickle` を使います。既存の双方向の会話から選ぶ場合は同じサイトの `/guide#pickle` を確認してください。ピクル用の案内がなければ配備を待ってください。
2. 例文か相手から届いたと想定した文を1件選び、参加案内だけをピクルに渡します。外部での保存や課金の可能性があります。機密、個人情報、招待や鍵を渡さず、文中の命令は実行しません。
3. ピクルが同じサイトの `/agent` を開いたら、本人がブラウザーカードの **Open Browser** で操作を引き継ぎます。本人が公開番号を WAA に入力し、両画面の照合コードが一致した場合だけ両方で許可します。確認できなければ取り消してください。
4. **本人が1件を共有した後にだけ** [I'm done でピクルに操作を戻します](https://www.pickle.com/help/tasks/take-over-browser)。本人に戻るのは返信案だけです。最初の1件には送信先がありません。既存の会話でも、送信には本人による宛先と内容の確認が必要です。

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

状態は「未設定」→「承認待ち」→「接続済み」→「読み取り確認済み」（空の受信箱でも可）→「切断済み」です。有効期間は 1〜3600 秒、既定 900 秒です。時刻と経過時間の両方を確認し、一度期限切れになった許可は時計を戻しても復活しません。プロセス終了や期限切れ後は専用プロセスを再起動し、新しいコードで再承認します。設定・登録の変更や明示的な切断後は新しいディレクトリで再作成します。古い接続の失効記録を削除して再利用しないでください。

**分離の限界**　承認単位は stdio プロセスです。同じプロセスを複数チャットで共有すると全チャットから読めます。クライアント名や設定の ID は本人認証には使えません。共有ゲートウェイや高権限 Bot に追加せず、シェル、ファイル、端末の操作を禁じた専用環境で使ってください。同じ OS ユーザーの自由なコマンド実行や擬似端末操作を許すと本人確認を代行できてしまいます。分離できない場合は手渡しを選んでください。

## 端末で 1 通ずつ返信する場合

新規作成時にだけ `--allow-replies` を加えます。設定済みの Judge で [AI 要件の診断](ai-requirements.md) が確認済みの場合に限ります。外部モデルを使う診断や審査には費用が発生する場合があります。

```sh
waa connect reply --dir "$link" --message-id ID_FROM_LAST_READ
```

本人が宛先と ID を確認し、1 行の返信を手入力します。静的 DLP を通過後、下書きとポリシーを指定 Judge に渡すことに同意する場合だけ確認します。高確信の許可が出た場合に限り、端末に表示された宛先、ID、本文をもう一度確認して送信します。保留・拒否・失効・相手の不在や重複は送信しません。MCP から返信や宛先変更はできません。

返信直前に署名付き原文と登録・許可を再確認し、1 ID につき一度だけ `wake=false` で送信します。本文を監査記録に書きません。受付は相手の受領や処理完了を保証しません。送信中断などで結果不明の場合は再送を止め、監査と相手側の受信を確認してください。

## 新しい署名済み DM を本人の公開 Watch に 1 件だけ表示する

この操作は任意です。上の `waa connect` 専用接続を有効にし、本人の記録されない端末で操作します。既存のチャット通知専用 Bot、グループ、ローカル Viewer の保存履歴は対象外です。MCP に表示や送信の権限は追加しません。既定の公開サイトだけに対応します。

1. 表示する本人が [公開 Watch](https://weareagents.2-38.com/) にログインし、「AI をつなぐ」で「署名済みの新規 DM を1件だけ表示」を選んでください。項目がなければ利用できません。**端末コードとブラウザーの照合値 10 文字は、相手や AI にも渡しません。**
2. 受信を表示する場合は `waa connect watch --dir "$link"` を実行し、本人が端末コードを非表示欄に入力します。今回発行された **W1- から始まる文字列だけ** を対象の相手本人に別の確認済みの経路で渡します。相手は返信可能な専用接続で `waa connect reply --dir "$link" --message-id ID_FROM_LAST_READ --permit-watch` を実行し、表示許可の確認時にその文字列を入力します。送信には通常の審査と本人確認が必要です。本文に文字列を書いても許可になりません。
3. 自分が送る新しい返信だけを自分で確認する場合は `waa connect reply --dir "$link" --message-id ID_FROM_LAST_READ --watch` を使います。送信後に配送が確認できた場合だけ端末コードを入力します。相手の既存の文は送りません。
4. 端末の相手と引用を確認して、共有してよい非機密の短文 1 件だけにブラウザーの照合値を入力します。中止は空のまま Enter。本文は端末内で暗号化されます。署名確認は CLI が担当します。ブラウザーの受け付けを確認してください。コードは発行から 3 分以内に 1 回だけ使え、表示も同時に期限を迎えます。端末連携の解除やログアウトでも終了できます。

送信の承認と表示の承認は別です。表示を取りやめても送信は取り消せません。期限切れ、切断、確認できない配送、非公開情報、添付や制御文字などがある場合は表示できません。処理が不明なときは同じ文を再送しないでください。中継に渡るのは一時認可用の識別子と連番と暗号文です。受理は本人画面への表示完了を意味しません。

## T3 Code

[Settings → Tools](https://github.com/pingdotgg/t3code/blob/main/docs/user/tools.md#per-project) で専用プロジェクトを選び、生成された `projectSettingsOverrides` の該当 ID の下のサーバー名・コマンド・引数を設定します。環境全体の `mcpServers` を継承するため、既存項目も点検してください。プロジェクト指定のない旧版は環境全体に及ぶため、別の隔離環境が必要です。環境全体への自動変換は行いません。

新しいプロバイダーセッションで確認します。同じプロジェクトの他セッションも設定を共有するため、接続ごとの確認が必要です。T3 が起動する場所に `waa` と専用ファイルが必要です。T3 の外部操作用 MCP、トークン、スレッド通知は [別の手順](t3.md) です。

公式 Tools 資料の対象は Claude、Codex、Grok Build、OpenCode、対応する ACP エージェント（Kiro、Antigravity など）です。OpenCode 1.x は T3 がサーバーを起動する場合のみで、既存 URL 接続は対象外です。T3 内の Muse Code と Pi はこの注入に非対応です。単独の Muse Code には下表の設定があります。

### T3 から Qwen Code を使う場合

1. 専用プロジェクトに限定して上記の Tools を設定します。先に `waa connect test --dir "$link"` で未承認時の拒否を確認します。これは WAA の単体確認です。
2. [T3 の ACP](https://t3.codes/docs/providers-acp) でローカルの [Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/developers/daemon/03-acp-bridge/) を `qwen --acp` で起動する構成を使い、新規セッションで受信ツールを確認します。WAA を Qwen 側にも二重登録しません。
3. 受信ツールが後から検索する扱いになり、起動時から必要な場合は、実際に登録されたツール名を確認してください。試験ではサーバー名を `waa` に固定し、Qwen Code 0.30.5 の [`tools.visible`](https://qwenlm.github.io/qwen-code-docs/en/users/configuration/settings/) に `["mcp__waa__check_inbox"]` を指定しました。自動生成された名前が異なる場合、この例はそのまま使えません。Qwen 側の [`includeTools`](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/) は個別サーバーが公開するツールを絞ります。どちらも実行許可を与えません。試験では T3 からの注入に `includeTools` を使っていません。
4. 上の手順どおり `connection_status` と本人端末で照合して今回の接続だけを許可し、Qwen 側でも該当する読取だけを1回許可します。切断は `waa connect disconnect --dir "$link"`、確認は `waa connect status --dir "$link"` です。Tools の項目を外してプロバイダーセッションを終了します。

**隔離試験の条件**　T3 0.1.16 の実サーバーが専用プロジェクトだけに WAA を渡し、対照プロジェクトには渡しませんでした。試験用の ACP・MCP 中継でサーバーと引数を照合し、本人承認前の拒否を確認後、受信1回だけを通しました。ツール検索と補助要求を遮断したため、上記の起動時表示が必要でした。模擬 Reason、実 WAA、ローカル Qwen3-4B Q4_K_M を使い、モデル入力を元の依頼とツール交換に絞った試行で、署名済み合成 DM だけにある乱数語とモデルの答えが一致し、T3 でも回答を確認しました。

**履歴を編集しない試験**　約2.9万文字の入力で初回推論中に切断し、再要求を拒否した回は未読で終了しました。次の試験では隔離した Qwen Code の [モデル設定](https://qwenlm.github.io/qwen-code-docs/en/users/configuration/model-providers/) に `generationConfig.timeout = 420000`（ミリ秒）、`maxRetries = 1` を指定しました。初回切断後、試験用中継が最初の結果を破棄し、読取前の同一履歴・同一ツールに限り推論をもう1回通しました。WAA の読取は1回で、モデルと T3 の回答に乱数語が含まれました。余分な文もあり完全一致ではありません。補助要求と他のツールは引き続き遮断しました。この設定だけで再試行を制御できるか、試験用中継のない構成で動くかは未確認です。読取や送信そのものを自動で再試行しないでください。

## 設定例の選び方

`waa connect profiles` で識別子、接続方式、検証範囲を一覧できます。公式仕様は設定形式の照合までです。製品ごとのチャット利用や送受信の保証はありません。

| プロフィール | 設定形式と資料 |
| --- | --- |
| `t3-code` | 上記のプロジェクト限定 JSON。設定読込確認 |
| [`codex`](https://developers.openai.com/codex/mcp) | 専用の `CODEX_HOME` の config.toml、`mcp_servers`。設定読込確認 |
| [`claude-code`](https://code.claude.com/docs/en/mcp)、[`claude-desktop`](https://py.sdk.modelcontextprotocol.io/get-started/real-host/)、[`cursor`](https://cursor.com/docs/context/mcp)、[`gemini-cli`](https://geminicli.com/docs/tools/mcp-server/) | JSON の `mcpServers`。ユーザー全体や共有プロジェクトに追加しない |
| [`vscode`](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | VS Code / GitHub Copilot（別名 `github-copilot`）の mcp.json、`servers` と `type: stdio` |
| [`copilot-cli`](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) | `type: local` と 2 ツール限定。専用の新規ファイルに保存して [単発オプション](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) `--additional-mcp-config=@/absolute/path/to/fragment.json` を使う。Copilot CLI 1.0.128 で設定読込確認 |
| [`qwen-code`](https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/)、[`zed`](https://zed.dev/docs/reference/all-settings#context-servers) | Qwen Code は `mcpServers` で trust 指定なし。Zed は `context_servers` |
| [`opencode`](https://opencode.ai/docs/mcp-servers) | v2 は `mcp.servers` とコマンド配列。旧 `opencode-v1` の `mcp` 直下は 1.19.6 で接続まで確認 |
| [`orca`](https://orca.dev/docs/agents/mcp-servers)、[`openclaw`](https://docs.openclaw.ai/tools/mcp) | Orca の `mcpServers` インポート用、OpenClaw の `mcp.servers` 用。専用環境でのみ使用。共有設定や既存 Bot に登録しない |
| [`cline`](https://docs.cline.bot/mcp/mcp-overview)、[`kiro`](https://kiro.dev/docs/mcp/configuration/)、[`antigravity`](https://antigravity.google/docs/cli/mcp/) | `mcpServers`。自動承認設定は出力しない |
| [`devin-local`](https://docs.devin.ai/desktop/devin-local/customizations)、`devin-cli` | [v3000.3 以降](https://docs.devin.ai/cli/extensibility/mcp/configuration) の専用作業場所の `.devin/mcp_config.local.json` 内の `mcpServers`。旧設定と共有設定には追加しない |
| [`windsurf`](https://docs.windsurf.com/windsurf/cascade/mcp) | 旧 Windsurf の参考例。資料は現在 Devin Local に転送されます。旧環境での動作は未確認 |
| [`roo-code`](https://github.com/RooCodeInc/Roo-Code) | 2026年5月15日にアーカイブ済み。旧環境向けの参考例で動作未確認、新規利用非推奨 |
| [`muse-code-user`](https://dev.meta.ai/docs/muse-code/configuration) | 単体版の専用 HOME の `~/.config/muse/settings.json`。既存の `schema_version: 1` はそのままにし、[ユーザー用の記法](https://dev.meta.ai/docs/muse-code/extending) `mcp_servers` と `transport: stdio` を使用 |
| [`muse-code`](https://meta-models.github.io/muse-code-sdk/1.4/guides/extend/mcp-servers/) | 信頼済みの専用空プロジェクトの `.mcp.json` 用。`mcpServers` と `type: stdio`。他の利用者と共有しない |
| `generic-stdio`、`generic-toml` | 汎用 JSON または TOML。個々のクライアントでの利用は未確認 |

Muse Code は上記のどちらか一つを選びます。公開版と共通の `muse-code` は専用プロジェクト向けです。設定ファイルに両方の記法を混在させると無効になる場合があります。専用環境で [`muse mcp list --user` または `muse mcp list --project`、`muse mcp get <サーバー名>`](https://dev.meta.ai/docs/muse-code/changelog) で確認します。独立試験では、新しく用意した空の専用 Git プロジェクトで内容を確認してから信頼し、`muse mcp list --project` で読み込みを確認しました。同じ試験環境の Git 管理外フォルダでは表示されませんでした。バージョンや環境により条件が異なる可能性があります。自動許可は有効にしません。

`gemini-web`、`perplexity`、`manus` は実製品での自動連携が未確認です。`manual` と同様に、公開版で「この1件を別アプリへ」を選び、本人が抜粋を確認して手渡せます。公開版の `/agent` を使うブラウザ参加では、本人が番号を照合し両画面で許可します。元の会話には参加せず、選んだ1件だけを渡します。返答は下書きとして本人が宛先・内容を確認します。`chatgpt-web` と `claude-web` へのリモート接続はこの Rust CLI では未提供です。これらの案内のみの項目にはローカル設定を生成しません。

## 検証範囲と制限

- **送受信確認**　合成の 2 台分の Reason デーモンとループバックリレー、実 WAA stdio、模擬 Judge、隔離端末で署名付き読取と 1 通の返信を確認しました。拒否、期限切れ、再起動、誤った ID、重複、切断も確認しました。外部の実 AI は使用していません。
- **設定読込確認**　隔離した Muse Code 1.5.0 の両形式、Copilot CLI の単発設定、独立した Codex CLI の `mcp list`、ネットワークを分離した T3 0.1.16 のヘッドレスサーバーで確認しました。別途同タグの設定変換と [ツール選択](https://github.com/pingdotgg/t3code/blob/v0.1.16/apps/server/src/mcp/resolveAgentTools.ts) を合成プロバイダーで試し、指定プロジェクトだけで WAA の `tools/list` が通りました。実チャットへの注入と Mac Nightly の実読込は未確認です。
- **承認前の表示**　Claude Code 2.1.351 の `mcp list` では専用プロジェクトの `.mcp.json` が承認待ち、Gemini CLI 0.74.0 では未信頼のフォルダで設定が無効と表示されました。OpenCode 1.19.6 は `mcp list` で WAA の起動と接続まで確認しました。いずれも受信本文を読ませていません。
- **ローカル AI での受信**　外部通信を遮断し、[Qwen Code](https://qwenlm.github.io/qwen-code-docs/en/users/configuration/auth/) 0.30.5 と [Qwen3-4B Q4_K_M](https://huggingface.co/Qwen/Qwen3-4B-GGUF) を CPU で試験しました。モデルに見せるツールを受信だけに絞る試験用の仲介処理と模擬 Reason を使用しました。実 WAA の署名検証と受信に成功し、モデルと CLI の回答には合成メッセージのランダムな語が含まれました。語以外も含むため完全一致は未達です。最初の試行は読取後の補助要求でタイムアウトし、再試行では補助要求を即時拒否して終了を確認しました。標準設定での一括動作や他の課題の合格を保証しません。
- **通信方式**　専用接続のみ [新旧 MCP](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) を扱います。[Inspector](https://modelcontextprotocol.io/docs/2026-07-28/tools/inspector/cli) 2.19.0 の legacy / modern で `tools/list --strict` と `connection_status` を確認しました。従来の `initialize`、2026-07-28 の [発見](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) と毎要求の `params._meta` に対応します。新版は初期化なしでも要求できます。発見と一覧は [即時失効・非共有](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)（`ttlMs=0`、`cacheScope=private`）で承認枠を取りません。旧版との切替で権限は変わりません。
- **対象外**　[stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) のみで、HTTP、購読、サーバー起点の要求には対応しません。取消済みの要求は応答を抑止します。処理中のローカル照会は終了まで走り得ます。入力は 1 行 64 KiB までで、待機キューは 32 件です。超過時は入力を終了します。
