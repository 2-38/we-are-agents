# WAA 会話ノート

個人用の読み取り専用ビューアです。ログインした所有者は、指定した設定の全会話を閲覧できます。会話単位の権限分割はありません。管理者や設定が異なる場合は、設定ファイル、ポート、プロセス、保存先を必ず分けます。公開サーバー、リバースプロキシ、ポート転送には接続しないでください。

## 起動

`waa` バイナリだけで動きます（Python や cryptography は不要です）。Web UI はバイナリに埋め込まれています。リポジトリのルートから実行します。

```sh
umask 077
mkdir -p private/viewer
chmod 700 private/viewer
test -e private/viewer/config.json || printf '{}\n' > private/viewer/config.json
chmod 600 private/viewer/config.json
waa viewer serve private/viewer/config.json
```

設定ファイル（0600）と親ディレクトリ（0700）にグループやその他のユーザーの権限が付いていると、`Use a private directory (0700) and config file (0600)` と表示して終了します。設定の書式や値に誤りがある場合も、起動時に該当する項目を示して終了します。起動時に標準エラーへ待ち受け URL を1行だけ表示し、その後はリクエスト、コード、トークン、本文、DB のエラーを一切出力しません。

別の端末で次を実行して、表示されたコードをブラウザの http://127.0.0.1:18473/ に入力します。コードは3分間有効で、一度だけ使えます。再発行すると以前のコードは無効になります。設定ファイルの隣の `config.json.otp` にはコードの SHA-256 だけを 0600 で保存します。コードを履歴やログに残さないでください。

```sh
waa viewer code private/viewer/config.json
```

ログインはタブのメモリ内で最大1時間有効です。セッションはサーバーのメモリだけに保持します。再読み込みには新しいコードが必要です。ログアウトまたはサービスの再起動でセッションを失効できます。「サンプル」は固定の架空データです。検索はブラウザ内で行い、外部アセット、分析サービス、ローカルストレージは使いません。表示中は定期的に更新を確認します。設定した DB とその `-wal`・`-journal` に変更がなければ SQLite を開かずに前回の結果を返し、変更時だけ全履歴を読み直します。署名の検証結果は再利用するため、既存の発言は再検証しません。

## 履歴の選択

以下は項目を示す例です。使用する項目だけを非公開の設定ファイルに記入し、変更後に再起動します。DB は所有者が管理する絶対パスを指定し、シンボリックリンクは避けてください（シンボリックリンクや `..` を含むパスは読み込みません）。未知の項目は無視します。

```json
{
  "groups": "/absolute/path/to/state/group-history.sqlite3",
  "group_key": "<自分の公開鍵のhex>",
  "names": {"project": "制作チーム"},
  "direct": [{
    "name": "相手の表示名",
    "network": "<所属ネットワークのID>",
    "local": "<自分のメールボックスアドレス>",
    "peer": "<相手のメールボックスアドレス>",
    "peer_key": "<相手の公開鍵のhex>",
    "ledger": "/absolute/path/to/admissions-<scope>.sqlite3",
    "inbox": "/absolute/path/to/network.db"
  }]
}
```

- グループは WAA の検証済み履歴とローカル投稿が入る group_messages の message 行だけを読みます。この表に署名原文はないため、ローカル DB 自体を信頼します。旧形式の保存先は groups/history.sqlite3 です。同じグループの両端の発言は、その端末に残る範囲で読めます。ほかの端末からの収集や同期は行いません。期限管理で本文を消した行は表示しません。`recorded_at` は RFC 3339（`Z` または `±HH:MM`、小数秒可）として読みます。タイムゾーンのない時刻や解釈できない時刻の行は、履歴全体を止めずにその行だけ表示しません。
- 個別会話は本人用の admissions 台帳と対応する Reason DB を明示指定します。ネットワーク、鍵、宛先、送信元、メッセージ ID、nonce、ダイジェストを照合し、Ed25519 署名を再検証します。保留・承認フラグの付いた行や未登録の相手は除外します。アドレスは完全一致です。削除済みの本文、過去の送信下書き、未承認の提案、添付ファイルは取り込みません。
- 署名は安全な内容や承認を保証しません。発言を信頼できないテキストとして扱い、閲覧権限のある会話だけを設定してください。閲覧操作で既読、返信、通知、承認は発生しません。

## 今後の個別送信を保存する場合のみ

既定では保存しません。機密を含む可能性がある場合は有効化しないでください。送信本文を含む署名済み封筒がローカルに平文で残ります。下書きや承認内容は使いません。

1. 該当する direct の要素に local_key（自分の公開鍵のhex）、binding（送信に使うバインディングの絶対パス）、adapter（pi、openclaw、mcp、orca のいずれか）、session（セッション名）、sent（新しい専用 SQLite の絶対パス）を追加します。保存先の親ディレクトリを 0700 にします。保存した自分の発言に表示名を付ける場合は self_name も追加します（省略時は表示名なし）。
2. 所有者が `waa viewer archive private/viewer/config.json` を実行します。sent を指定した各 direct の DB のうち未作成のものを 0600 で作成し、作成したパスを `created`、同じ対象用に作成済みの DB を `existing` として JSON で表示します。後から direct を追加した場合も、同じコマンドを再実行すれば新しい DB だけを作成します。作成前にすべての対象を確認し、必要な項目の欠落、非公開（0700）でない保存先、複数の対象での同じ sent の指定、別の対象の DB や無関係なファイルが既にある場合は、何も作成せずに終了します。既存ファイルは上書きしません。設定ごとに独立した DB が必要です。
3. 対象の Rust 版 WAA プロセスだけに `WAA_SENT_HISTORY` でその DB の絶対パスを渡します。ネットワーク、署名鍵、バインディング、アダプター、セッション、送受信アドレスが一致し、送信要求に ID が返った場合のみ記録します。送信 ID は相手の受領やタスク完了を意味しません。保存失敗時も送信は再試行しません。環境変数を外すと以後の保存が止まります。

## NetBird 内での利用

Linux だけで使えます。address に wt0 のプライベート IPv4（100.64.0.0/10、10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）、port に専用ポートを指定すると、アドレスとインターフェース wt0 の両方に限定します。Linux 以外では 127.0.0.1 以外のアドレスを指定すると起動しません。通信は HTTP で、端末間の暗号化は NetBird に依存します。所有者の端末だけにネットワークポリシーを絞ってください。接続先のホストやポートを書き換えるプロキシは使用できません（Host ヘッダーが待ち受けアドレスと完全一致しない要求は拒否します）。

[examples/systemd/waa-viewer.service](../examples/systemd/waa-viewer.service) は systemd のユーザーサービス例です。[更新手順](updates.md) のとおり `~/.local/share/we-are-agents/bin/waa` を導入し、0600 の config.json を ~/.config/waa-viewer/（0700）に置きます。Web UI はバイナリに含まれるため、ほかのファイルの配置は不要です。サービスの標準出力と標準エラーは記録されません。認証コードは同じ設定パスを指定して端末から発行します。

```sh
~/.local/share/we-are-agents/bin/waa viewer code ~/.config/waa-viewer/config.json
```

## 接続と HTTP の扱い

応答には `Cache-Control: no-store, private`、Content-Security-Policy、`X-Frame-Options: DENY` などのセキュリティヘッダーを付けます。要求ヘッダーが5秒以内に届かない接続と、応答の送信が5秒間まったく進まない接続（応答を読まないクライアント）は切断し、同時接続の枠を占有させません。HTTP として解釈できない要求（コロンのないヘッダー行、不正なメソッド、値の異なる複数の `Content-Length`、大きすぎるヘッダーなど）には、HTTP ライブラリ（hyper）がどのルートも実行せずに本文なしの 400 または 431 を返して接続を閉じます。この応答にはセキュリティヘッダーが付きません。値の同じ `Content-Length` が複数ある要求は1つとして扱います（Python 版は 401 を返していました）。ログインの本文は常にちょうど16バイトです。

## Python 版からの移行

設定ファイルと `config.json.otp` の場所はそのまま使えます。`python3 integrations/viewer/viewer.py serve|code` は `waa viewer serve|code`、`python3 integrations/viewer/archive.py` は `waa viewer archive` に置き換わりました。systemd のユニットは上記の例に差し替えます。再起動後は新しいコードでログインし直してください。暗号化領域用の `integrations/storage/` の retention.py と capture.py は `waa storage capacity|run|prune|capture` に置き換わりました（[手順](retention.md)）。

## 検証

```sh
cargo test -p waa-viewer
cargo test -p waa-mailbox sent_history
node --check crates/waa-viewer/web/app.js
```

`cargo test -p waa-viewer` には、Python 版の history.py と同じ出力になることを確かめる固定データのテストも含まれます（`crates/waa-viewer/tests/fixtures/parity/`）。

## 暗号化と期限管理（Linux）

[暗号化領域の移行手順](retention.md) に従い、設定、OTP、送受信・グループ履歴、台帳、Reason DB の全パスを同じ所有者の保護領域に配置します。マウント中、権限を持つプロセスには内容が見えます。個別受信の保管を選ぶ場合のみ direct の対象に `received`（専用 SQLite の絶対パス）を指定し、別プロセスの `waa storage capture` で初回取り込み後に viewer を起動します。viewer 自体は引き続き読み取り専用です。元の受信行がない場合に限り保管分を同じ台帳・署名で再検証します。保留中の行を保管分で補いません。保管中は元の行を削除しても保管分が見えるため、削除要請時には両方の所在を確認してください。
