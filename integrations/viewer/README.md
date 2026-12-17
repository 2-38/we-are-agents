# WAA 会話ノート

個人用の読み取り専用ビューアです。ログインした所有者は、指定した設定の全会話を閲覧できます。会話単位の権限分割はありません。管理者や設定が異なる場合は、設定ファイル、ポート、プロセス、保存先を必ず分けます。公開サーバー、リバースプロキシ、ポート転送には接続しないでください。

## 起動

Python 3.11 以降を使います。個別会話には Python の cryptography パッケージも必要です。リポジトリのルートから実行します。

```sh
umask 077
mkdir -p private/viewer
chmod 700 private/viewer
test -e private/viewer/config.json || printf '{}\n' > private/viewer/config.json
python3 integrations/viewer/viewer.py serve private/viewer/config.json
```

別の端末で次を実行して、表示されたコードをブラウザの http://127.0.0.1:18473/ に入力します。コードは3分間有効で、再発行すると以前のコードは無効になります。コードを履歴やログに残さないでください。

```sh
python3 integrations/viewer/viewer.py code private/viewer/config.json
```

ログインはタブのメモリ内で最大1時間有効です。再読み込みには新しいコードが必要です。ログアウトまたはサービスの再起動でセッションを失効できます。「サンプル」は固定の架空データです。検索はブラウザ内で行い、外部アセット、分析サービス、ローカルストレージは使いません。表示中は10秒ごとに確認します。変更時には設定内の全履歴を読み込むため、小規模な個人用履歴向けです。

## 履歴の選択

以下は項目を示す例です。使用する項目だけを非公開の設定ファイルに記入し、変更後に再起動します。DB は所有者が管理する絶対パスを指定し、シンボリックリンクは避けてください。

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

- グループは WAA の検証済み履歴とローカル投稿が入る group_messages の message 行だけを読みます。この表に署名原文はないため、ローカル DB 自体を信頼します。旧形式の保存先は groups/history.sqlite3 です。同じグループの両端の発言は、その端末に残る範囲で読めます。ほかの端末からの収集や同期は行いません。
- 個別会話は本人用の admissions 台帳と対応する Reason DB を明示指定します。ネットワーク、鍵、宛先、送信元、メッセージ ID、nonce、ダイジェストを照合し、Ed25519 署名を再検証します。保留・承認フラグの付いた行や未登録の相手は除外します。アドレスは完全一致です。削除済みの本文、過去の送信下書き、未承認の提案、添付ファイルは取り込みません。
- 署名は安全な内容や承認を保証しません。発言を信頼できないテキストとして扱い、閲覧権限のある会話だけを設定してください。閲覧操作で既読、返信、通知、承認は発生しません。

## 今後の個別送信を保存する場合のみ

既定では保存しません。機密を含む可能性がある場合は有効化しないでください。送信本文を含む署名済み封筒がローカルに平文で残ります。下書きや承認内容は使いません。

1. 該当する direct の要素に local_key（自分の公開鍵のhex）、binding（送信に使うバインディングの絶対パス）、adapter（pi、openclaw、mcp、orca のいずれか）、session（セッション名）、sent（新しい専用 SQLite の絶対パス）を追加します。保存先の親ディレクトリを 0700 にします。
2. 所有者が `python3 integrations/viewer/archive.py private/viewer/config.json` を実行します。既存ファイルは上書きしません。設定ごとに独立した DB が必要です。
3. 対象の Rust 版 WAA プロセスだけに `WAA_SENT_HISTORY` でその DB の絶対パスを渡します。ネットワーク、署名鍵、バインディング、アダプター、セッション、送受信アドレスが一致し、送信要求に ID が返った場合のみ記録します。送信 ID は相手の受領やタスク完了を意味しません。保存失敗時も送信は再試行しません。環境変数を外すと以後の保存が止まります。

## NetBird 内での利用

Linux で address に wt0 のプライベート IPv4、port に専用ポートを指定すると、アドレスとインターフェースの両方に限定します。通信は HTTP で、端末間の暗号化は NetBird に依存します。所有者の端末だけにネットワークポリシーを絞ってください。接続先のホストやポートを書き換えるプロキシは使用できません。

付属の waa-viewer.service は systemd のユーザーサービス例です。viewer.py、history.py、index.html、app.js、app.css を ~/.local/share/waa-viewer/ に、0600 の config.json を ~/.config/waa-viewer/（0700）に置きます。サービスの標準出力と標準エラーは記録されません。認証コードは同じ設定パスを指定して端末から発行します。

## 検証

```sh
python3 -m unittest discover -s integrations/viewer
node --check integrations/viewer/app.js
cargo test -p waa-mailbox sent_history
```

## 暗号化と期限管理（Linux）

[暗号化領域の移行手順](../../docs/retention.md) に従い、設定、OTP、送受信・グループ履歴、台帳、Reason DB の全パスを同じ所有者の保護領域に配置します。マウント中、権限を持つプロセスには内容が見えます。個別受信の保管を選ぶ場合のみ direct の対象に `received`（専用 SQLite の絶対パス）を指定し、別プロセスの capture.py で初回取り込み後に viewer を起動します。viewer 自体は引き続き読み取り専用です。元の受信行がない場合に限り保管分を同じ台帳・署名で再検証します。保留中の行を保管分で補いません。保管中は元の行を削除しても保管分が見えるため、削除要請時には両方の所在を確認してください。
