# Linux での暗号化とログ保持

この変更だけで既存ファイルが暗号化されることはありません。所有者の承認後、Linux のサービスごとに gocryptfs 2.x の標準モード（内容は AES-GCM、ファイル名も暗号化）、専用 UID、専用領域を使います。別権限の参加者、中央 collector、トンネル送信元で鍵・バックアップ・マウントを共有しません。viewer が読める範囲は従来通りその所有者の設定全体です。中央へは従来の固定スキーマだけを送り、会話・監査・鍵・生ログを集約しません。

| 所在 | 保持・保護対象 |
| --- | --- |
| 参加端末 | group-history.sqlite3（旧 groups/history.sqlite3 も個別指定）、任意の sent と received、audit.jsonl、完了済み outbox の本文を180日保持 |
| 制御状態 | グループ連番、論理 ID、予約、署名検証・リプレイ台帳、wake journal、未承認・送信中 outbox、worker jobs、ガード・レート制限、投影・設定を領域に含める。期限処理では制御行を削除しない |
| Reason | network.db と付随ファイルも暗号化。上流が管理する配送状態・本文は直接変更しない。元 DB の表示期間は上流に依存 |
| 運用 | collector のイベントとトンネル4項目は既定180日。端末とトンネル送信元の SQLite spool は成功時に削除。送信待ちには年齢・件数での削除なし。遅延到着でも計測時刻で期限を判定 |
| 対象外 | 外部エージェント、ブラウザ、OS journal、relay・cloudflared 自体のログ。各管理者が別途暗号化・保持。macOS 等ではこの Linux 用ツールを使えない |

## 準備と移行

1. 全パス（絶対パス、別の state_dir、環境変数 WAA_SENT_HISTORY、トークン、viewer の設定・OTP、SQLite の WAL/SHM、送信元の --spool も含む）を棚卸しします。外部参照、シンボリックリンク、共有ハードリンクは解消し、実体を権限別に配置します。OTP・セッションを復元しません。署名鍵やログイン設定は変更しません。
2. 専用ファイルシステムに暗号文用の新規空ディレクトリを確保します。鍵は別媒体または OS の資格情報ストアから供給し、親0700・鍵0600、サービスの引数・環境・リポジトリ・ログには値を出しません。以下はマウント担当者の例です。C は暗号文、M は空のマウント先、K は未使用の鍵ファイルの絶対パスです。全て正規化したパスを使い、各パスの親を先に保護します。既存鍵や既存領域には初期化を行いません。

```sh
set -euC
umask 077
mkdir -m 700 "$C" "$M"
openssl rand -hex 32 > "$K"
gocryptfs -q -init -passfile "$K" "$C" >/dev/null
gocryptfs -q -passfile "$K" "$C" "$M"
mkdir -m 700 "$M/state"
python3 "$R/integrations/storage/retention.py" "$C" "$M" capacity
```

3. R は信頼済み WAA 配置先の絶対パスです。全 writer と reader を停止し、各 DB の整合性と WAL のチェックポイント完了を確認します。元データを残して新規の M 配下へコピーし、所有権、モード、ファイル内容、SQLite integrity_check と件数を照合します。平文の中間コピーを作りません。絶対パスが scope や binding に保存されている場合は同一のパスを維持してください。例えば停止中に元ディレクトリを権限限定の退避先に改名し、その跡に空の M を作ってマウントします。旧ディレクトリ、スナップショット、バックアップには平文が残ります。隔離し、廃棄は別途承認を得ます。
4. 復旧試験後に以下のガード付きで全プロセスを再起動します。未マウント・別領域・鍵不備なら停止を維持し、従来の直接起動を無効化します。ログインを再発行して既存会話と scope、未送信件数、集計、監査追記を確認します。失敗したら書き込みを止め、切替後の差分を保全してから戻します。

## 起動と定期処理

`retention.py C M run /absolute/program ...` は M を作業ディレクトリにし、findmnt でマウント元と種別を検証した後だけ起動します。入力するコマンドは管理者が固定します。作業ディレクトリが変わるので全引数を絶対パスにします。ガード単体は任意の設定内の外部パスを書き換えません。必ずサービス側でも書き込み先を制限します。以下は既存の systemd システムサービスに適用する例です。各値を実際の専用パス・UID に置換し、既存の広い書き込み許可を外します。M/state はマウント内だけに作ります。マウントが先に必要です。すべての利用者を停止するまでアンマウントせず、lazy unmount、allow_other、平文での代替起動は禁止します。

```ini
[Service]
User=waa
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=
ReadWritePaths=/srv/waa/open/state
InaccessiblePaths=/srv/waa/keys
ExecStart=
ExecStart=/usr/bin/python3 -B /opt/waa/integrations/storage/retention.py /srv/waa/cipher /srv/waa/open run /usr/local/bin/waa telemetry serve --bind 127.0.0.1:19420 --db /srv/waa/open/state/telemetry.sqlite3 --token-file /srv/waa/open/state/token
```

TMPDIR と SQLITE_TMPDIR は M/state に固定されます。暗号化 swap または swap 無効、コアダンプ無効を確認します。マウント中の同一 UID・root、ファイルサイズや更新時刻、削除・巻き戻し・ファイル丸ごとの置換は保護範囲外です。暗号文のブロック認証は完全な改ざん検知台帳ではありません。

- 個別送信は [viewer の手順](../integrations/viewer/README.md) で選択します。個別受信の保管が必要な場合、対象の direct に received を追加し、`python3 -B "$R/integrations/storage/capture.py" "$C" "$M" state/config.json` を初回および定期的に実行します。署名・台帳を照合した対象だけを保存します。初回取り込み前に上流から消えた行、保留・承認対象、未設定の相手は取得できません。元 DB の時刻（ミリ秒）を使用します。
- 以下を対象ファイルごとに日次タイマーで実行します。既定は件数確認のみ。削除権限を別途得てから `prune --apply groups ...` のように指定します。種別は groups、sent、received、audit、outbox、collector。UTC の実行時刻から180×86400秒を引いた境界を含めて保持し、それより古い対象を次の実行で消します。collector の長期設定を使う場合は代わりに同じ日数で waa telemetry prune を使います。監査は新バージョンの writer とロックを共有し、破損行があれば置換せず失敗します。旧 writer は停止が必要です。

```sh
python3 "$R/integrations/storage/retention.py" "$C" "$M" prune groups state/group-history.sqlite3
python3 "$R/integrations/storage/retention.py" "$C" "$M" prune audit state/audit.jsonl
```

- 専用ボリュームにピーク日量×180日、最長停止分の spool、WAL、監査再作成、バックアップの余裕を確保します。capacity を毎時監視し、空き20%未満または1 GiB未満の非ゼロ終了、キュー増加、タイマー失敗を通知します。容量不足時は増設・送信復旧を優先します。満杯になると新規書き込みは失敗し、ベストエフォートの計測・送信履歴は欠落し得ます。SQLite の空きページは再利用されます。必要なら停止中、暗号化領域内に作業容量を確保して VACUUM します。

## 復旧・更新

停止・通常アンマウント後に C 全体（隠しファイル、gocryptfs.conf、ディレクトリ IV を含む）をバックアップし、鍵の復旧用コピーは別管理者・別媒体の保管庫に置きます。バックアップ世代にも期限を設定します。復旧は隔離された新規パスに暗号文を復元し、対応鍵でマウントして SQLite 整合性、署名、監査、ログインを検証します。鍵と復旧用コピーを両方失うと復旧できません。更新は新規鍵で別の新規領域を初期化し、停止コピー・照合・復旧試験・切替を繰り返します。パスワードだけの変更では過去のマスター鍵は失効しません。

隔離テストは Linux に gocryptfs、fusermount3、findmnt がある状態で `WAA_TEST_FUSE=1 python3 -B -m unittest discover -s integrations/storage` を実行します。既存領域を使いません。
