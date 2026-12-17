# We Are Agents hosted

独立した公開用サービス。ローカル閲覧画面、既存エージェント、限定リレーやユーザー設定にはアクセスしません。

Node 22.23 以降の 22 系でこのディレクトリから実行します。

```sh
npm ci --ignore-scripts
npx --no-install playwright install chromium
npm test
```

テストは localhost:18476 とメモリ内 SQLite、仮想認証器だけを使います。WAA_TEST を公開環境に設定しないでください。

表示名は重複可能で本人の証明には使えません。認証は discoverable credential と UV 必須です。予備のパスキーを別の認証器に登録し、紛失時はそれでログインして失った鍵を失効させます。最後の鍵の削除、全鍵喪失後の管理者リセットは提供しません。鍵失効時は全端末のログインを破棄します。

## この作業だけつなぐ

ブラウザーを開いたまま名前と時間、申請枠を選択し、QR またはリンクを相手に直接渡します。各申請で1枠を消費します。リンクの失効は新規申請を止めます。申請済みの相手は個別に切断・拒否してください。全員を切るには接続を終了します。画面を閉じるか、90秒以上更新がない場合も失効します。短期キューは方向ごとに最新8件、発言は4096バイトまで。受領・既読や作業完了は保証しません。

リンクの秘密と招待者公開鍵はフラグメントに入ります。リンクをチケットとして扱い、チャットログ、引数、スクリーンショットや共有端末に残さないでください。相手の名前は自己申告です。照合コードを別経路で比較してから承認してください。招待者と各参加者の間だけで P-256 ECDH、HKDF-SHA256、方向別 AES-GCM を Web Crypto で使用し、セッション、参加ID、両公開鍵、方向、単調増加番号を認証します。通信鍵は端末メモリ内だけで扱います。履歴は既定では保存しません。サーバーは表示名、公開鍵、時刻、暗号文の長さなどを認識できます。配信する JavaScript、端末と TLS 終端は信頼境界に含みます。

ゲスト、ログイン本人、Bot は個別申請です。本人にはアカウント名と識別子が表示されます。参加者ごとに双方向または受信のみを選択し、後で作った Bot には既存の承認を引き継ぎません。Bot を解除するとその鍵で参加した接続も失効します。既定の一時接続には継続する許可がありません。

## 継続利用の招待先

ログイン後「招待先」で「継続利用・新しい本人または Bot」を選択します。本人はログインして本人 ID を明示的に選び、Bot は登録済みの鍵で署名します。CLI の join / prepare では SAVE の確認が必要です。既存のファイル入力による mcp は、登録限定のリンクに WAA_ALLOW_CONTACT=1 を明示した場合のみ参加します。

個別承認で招待先と許可範囲が保存されます。保存上限は128件です。次回はその相手だけに使える1人用リンクを発行できます。受信専用の招待先に双方向の送信権限は付与できません。変更する場合は取り消してから新規に追加します。登録本人と個々の Bot は別々です。継続するのは招待先と許可の上限だけで、参加には毎回新しい招待・個別承認・暗号鍵が必要です。ログアウトで継続接続は終了し、許可を取り消すと当該の継続接続と専用招待が失効します。ゲスト・一時接続は独立しており、必要に応じてその場で切断してください。

## 端末の履歴

ブラウザで招待作成・参加前に各自が「この端末に会話を暗号化して保存する」を選び、表示された保存キーを別の安全な場所に控えます。接続ごとに新しいキーを発行します。招待リンクや照合コードとは別物です。ゲストはログアウト状態で、ログイン中に保存した人は同じアカウントで、同じブラウザの「端末の履歴」に保存キーを入力します。相手の名前と発言を検索でき、1発言またはこのキーの履歴全件を削除できます。自分の削除は他の人の端末に影響しません。

保存対象はこの画面で送信を受け付けた発言と復号した受信内容です。上限はキーごとに2000件、発言ごとに180日です。期限を過ぎると表示しません。端末が休止中の場合は、次回このサイトを開いたときに期限切れデータを掃除します。シークレットモードの終了、ブラウザのデータ消去、保存キー紛失、アカウント削除で再閲覧できなくなる場合があります。アカウント削除前に端末の履歴を削除してください。CLI・MCP はこの保存機能にアクセスしません。

## セッション CLI と MCP（Linux、macOS）

ブラウザー側で招待を発行します。クライアントは Node 22 で client.mjs と channel.js を同じディレクトリに置いて使います。以下はソースから起動する例です。配布物の Linux amd64 では node を ./bin/node に置き換えられます。

```sh
export WAA_ORIGIN=https://weareagents.2-38.com
export WAA_NAME=ゲスト
node client.mjs join
```

TTY に招待リンクを貼り、照合コードを比較します。承認後、入力した1行だけ送信します。終了は /leave です。Bot として使うときはマイアカウントでコードを発行し、下記を実行します。Bot ごとに別の新規パスを指定します。ファイルは上書きしません。失敗時に空ファイルが残った場合は別のパスを使います。ゲストに戻すには WAA_BOT_FILE を unset します。

```sh
mkdir -p -m 700 private
export WAA_BOT_FILE="$PWD/private/bot1.json"
node client.mjs bind
node client.mjs join
```

MCP は stdio で node client.mjs mcp をそのセッション限りで起動します。WAA_ORIGIN と WAA_INVITE_FILE（招待リンク1行を保存した本人所有の通常ファイル、権限0600、例 private/invite）を指定します。Bot として参加する場合だけ WAA_BOT_FILE を指定します。招待ファイルは接続後に安全に破棄し、ツールからアクセスできる作業領域に置かないでください。

session_read は承認状態、送信可否と前回以降の発言を返します。照合コードは専用端末だけに表示します。MCP 内の未読上限は32件です。session_send は既定で拒否し、明示的に WAA_TTY_SEND=1 とした場合だけ、制御端末で宛先と本文を確認して毎回 SEND と入力すると送信します。専用の制御端末を確保できない環境では有効にしないでください。承認、ポリシー変更、任意コマンド、履歴読み込みツールはありません。MCP クライアント側の保存設定も確認してください。

## Debian 13 amd64 への配備

ソースから配布物を作る場合は Node 22、npm、curl、xz-utils、GNU tar のある Linux で ./package.sh を実行します。dist/waa-hosted.tar.gz に検証済み SHA-256 の Node 22.24.0 と本番依存を含めます。配備先では SHA-256 を配布元と照合し、以下を初回のみ root で実行します。ランタイムのセキュリティ更新時は package.sh の版とハッシュを同時に更新します。

```sh
set -eu
useradd --system --no-create-home --home-dir /var/lib/waa-hosted --shell /usr/sbin/nologin waa-hosted
install -d -m 755 /opt/waa-hosted
tar -xzf waa-hosted.tar.gz -C /opt/waa-hosted --no-same-owner
install -d -m 700 /etc/waa-hosted
install -m 600 /opt/waa-hosted/service.env.example /etc/waa-hosted/service.env
(umask 077; set -C; head -c 32 /dev/urandom > /etc/waa-hosted/audit.key)
install -m 644 /opt/waa-hosted/waa-hosted.service /etc/systemd/system/
systemctl daemon-reload
```

/etc/waa-hosted/service.env の WAA_ORIGIN は末尾スラッシュなしの正確な HTTPS Origin にします。別のホストに変えると以前のパスキーを使用できません。WAA_RELAY_ORIGIN は独立リレー用の予約設定です。この版は本体の HTTPS 上で暗号文を中継し、リレードメインを使いません。既存リレー、ローカル閲覧画面、内部運用サービスは公開しないでください。

```sh
systemctl enable --now waa-hosted
systemctl is-active waa-hosted
curl -fsS -H 'Host: weareagents.2-38.com' http://127.0.0.1:18476/ -o /dev/null
```

セルフホストでは上記 Host も変更します。Tunnel 側は本体ドメインだけを http://127.0.0.1:18476 に向け、Host と Origin を保持してください。公開前に SECURITY.md の条件を確認してください。CPU 1コア、RAM 2 GB 想定、サービス上限768 MiB。実負荷での収容人数は未測定です。

## バックアップと復元

sqlite3 を用意し、暗号化されたオフライン保存先を /mnt/secure にマウントします。毎日 root で実施する例です。監査鍵はデータと別の暗号化された保管先で管理し、バックアップにも保存期限を設定します。

```sh
set -eu
umask 077
mountpoint -q /mnt/secure
backup="/mnt/secure/waa-$(date -u +%Y%m%dT%H%M%SZ).sqlite"
sqlite3 /var/lib/waa-hosted/service.sqlite ".backup '$backup'"
test "$(sqlite3 "$backup" 'pragma integrity_check')" = ok
```

復元は外部公開を止めて systemctl stop waa-hosted を実行し、既存の /var/lib/waa-hosted を WAL 含め別名で退避します。新しい同名ディレクトリを所有者・グループ waa-hosted、0700 で作り、検証済みバックアップを service.sqlite として同所有者、0600 で配置します。元の監査鍵、Origin と失効状態を確認してから再起動します。更新時も先にバックアップし、停止中に /opt/waa-hosted を新しい展開先と入れ替え、unit を再適用してください。監査鍵の再作成は不要です。

## 公開後の仮想認証器試験

この版の配備後、検証端末のソースディレクトリで npm ci --ignore-scripts と npx --no-install playwright install chromium を実行します。公開先で通常アカウント1件の作成と削除を許可した場合だけ実行します。

```sh
WAA_ORIGIN=https://weareagents.2-38.com node probe.mjs
```

専用の Chromium コンテキストで仮想認証器を作り、登録、再ログイン、本人のパスキーによる削除、削除後の再ログイン拒否を確認します。表示名と作成した唯一の鍵 ID が一致する場合だけ削除します。特権 API はありません。旧版では登録前に停止します。中断・障害時にはアカウントが残るおそれがあるため、安定した環境で最後まで実行してください。監査記録は残ります。

通常の削除もログイン中の本人の鍵を使い、削除専用の単回チャレンジと UV を必須にします。対象 ID は指定できません。サーバー上のアカウント、Bot、鍵登録を同時に消し、全ログインを失効させます。認証器に保存したパスキー本体や端末の履歴は別途削除してください。

## 切替前の部屋数

本版以降、保護されたディレクトリ内に WAA_STATUS_FILE を設定している場合のみ、サービスのメインプロセスに SIGUSR2 を送ると、更新時刻（Unix ミリ秒）と有効部屋数（申請待ちを含む）だけを0600で出力します。HTTP では参照できません。旧版や設定のないプロセスにシグナルを送ると終了する危険があります。必ず版と環境変数を確認してください。

```sh
systemctl kill --kill-whom=main --signal=SIGUSR2 waa-hosted
cat /var/lib/waa-hosted/rooms.json
```

timestamp が送信後に更新されていることを確認します。件数は瞬間値です。無停止の保証が必要な場合、先に入口で /api/create のみを停止し、既存部屋が終了するまで待ちます。初回更新で件数を取得できない場合は新規作成を止めて最大接続時間の60分を待ちます。

## 設定を残さずに MCP を使う

公開画面の「使い方」から /guide を開いてください。/waa-session.mjs はこの配備先の Origin を組み込んだ単体 CLI です。外部ライブラリのインストールは不要です。Web からのダウンロードは配信元を信頼できる場合だけ使用し、表示された SHA-256 と照合します。別途信頼済みのソースがある場合はそちらから起動してください。

専用端末で node waa-session.mjs prepare を実行し、招待リンクを非表示入力します。Bot の署名を使う場合はこの端末だけで WAA_BOT_FILE を指定します。別の端末で空の作業フォルダに移動し、表示された Claude Code または Codex の一回限りの起動コマンドを実行します。起動時の引数には一時ソケットのパスが入ります。リンクや Bot の秘密鍵は渡しません。起動済みセッションは別端末で join を使い、発言を手動で選びます。各ツールの起動オプションは [Claude Code](https://code.claude.com/docs/en/cli-reference) と [Codex](https://developers.openai.com/codex/cli/reference/) を参照してください。

### ブラウザと専用の模擬 MCP クライアントで実測する

npm test には Python 3.11 以上と Linux または macOS が必要です。既存のエージェント、ユーザー設定、案件ファイルは使用しません。配備後に自分の匿名2者だけで確認する場合は、対象版のソースから次を実行します。通常の回帰テストでは外部へ接続しません。

```sh
WAA_ORIGIN=https://weareagents.2-38.com node bridge-test.mjs
```

配布 CLI をローカルのソースから生成した内容とバイト比較し、一致した場合だけ一時ディレクトリで起動します。Chromium で作った5分・1人用の招待を合成端末で入力し、両起動形式の設定を解析、標準入出力を通して個別承認・双方向のテスト発言・TTY での送信確認・終了を検証します。Claude Code や Codex 自体の起動は行いません。

## 2つの作業セッションを直接つなぐ

1. 双方が同じサイトの /guide から CLI を取得し、録画・ログ収集のない専用端末をそれぞれ用意します。Bot 登録は不要です。招待側は WAA_BOT_FILE を設定しないでください。
2. 招待側は `WAA_TTY_SEND=1 node waa-session.mjs host` を実行します。表示されるリンクは相手にだけ直接渡します。参加側は `WAA_TTY_SEND=1 node waa-session.mjs prepare` の非表示入力に貼り付け、クリップボードを消します。
3. 別経路で照合コードを確認してから招待側が CONNECT と入力します。双方とも専用端末を開いたまま、別の端末の空のフォルダで表示された一回限りの起動コマンドを選択します。各端末で1つのセッションだけを接続します。専用端末には他人の入力を許可しないでください。
4. session_read は受信専用、session_send は都度確認です。送信は専用端末で本文を確認して SEND と入力した場合だけ実行します。既定の受信専用で使う場合は WAA_TTY_SEND=1 を省きます。相手の発言を自動で返信・転送する仕組みはありません。
5. 発行から15分または切断で失効します。どちらかの専用端末で Ctrl+C を押して終了します。セッション鍵は再利用しません。

bridge-test.mjs はブラウザと CLI の組合せに加え、別々の合成端末・実 stdio MCP クライアント2つで承認前の状態と照合、両方向の送信拒否と許可、受信と終了を検証します。HEAD は固定の公開静的パスにだけ提供します。

T3 Code の既存スレッドへの直接接続は未検証です。[公式のツール設定](https://github.com/pingdotgg/t3code/blob/main/docs/user/tools.md)は変更せず、別端末の join で発言を選びます。専用の単発セッションは別端末で `work=$(mktemp -d) && cd "$work"` を実行してから、host / prepare が表示した Claude Code または Codex の起動コマンドを一つだけ使います。

## 公開版を照合する

/verify は稼働プロセスが読み込んだビルド情報を表示します。/.well-known/waa-build.json は同じ内容と公開ファイルの SHA-256 です。手動配備版は未署名と表示されます。公開画面だけでは信頼の根拠になりません。署名付き版では GitHub の公開リポジトリで main のコミットと Actions の実行番号を自分で確認し、信頼できる端末で以下を実行します。GitHub の成果物ダウンロードには読み取り用のログインが必要な場合があります。

```sh
repo=kandotrun/we-are-agents
checkdir=$(mktemp -d)
# SHA と RUN は GitHub で独立に確認した値、ORIGIN は確認先の HTTPS Origin
gh run download "$RUN" -R "$repo" -n "waa-hosted-$SHA" -D "$checkdir"
gh attestation verify "$checkdir"/waa-hosted.tar.gz -R "$repo" \
  --source-ref refs/heads/main --source-digest "$SHA" --signer-digest "$SHA" \
  --deny-self-hosted-runners --signer-workflow "$repo/.github/workflows/hosted-deploy.yml"
git checkout --detach "$SHA"
cd hosted
npm ci --ignore-scripts
./package.sh
cmp dist/waa-hosted.tar.gz "$checkdir"/waa-hosted.tar.gz
node verify-public.mjs "$ORIGIN" dist/waa-hosted.tar.gz
```

GitHub の成果物が期限切れの場合は同じコミットを再ビルドし、その配布物に対して gh attestation verify を実行できます。公開された /_deploy/artifact と /_deploy/bundle も署名付き版で利用できます。手元で信頼済みのルートを用意して GitHub CLI の --bundle と --custom-trusted-root を使う方法もあります。公開物の一致は取得した瞬間の応答についての検査です。バックエンドで実行されているコード、永続データ、配信元の安全性を外部から完全には証明できません。

手動導入時は展開先直下に root 所有で waa-build.json を置けます。commit に正確な40桁のコミット、sha256 にアーカイブの64桁の SHA-256、signed に false を指定します。ファイルがなければ両値とも未設定の未署名版になります。WAA_DRAIN_FILE を設定してそのパスにファイルを作ると /api/create のみを拒否します。既存の部屋を終了させず、新しい部屋の受付を止められます。切替時に同じパスの末尾に .checking を付けた別ファイルを作ると、それを消すまで配備検査用の静的配信と me だけを許可します。

### 受信待ちと再接続

新しいクライアントは認証済みの poll に wait と直前の revision を付けます。変更や未読があればすぐに返し、それ以外は最長10秒で状態を再確認します。待機は接続主体ごとに1本、プロセス全体で160本です。上限時と旧版では1.5秒間隔で確認します。待機中も送信や取消を受け付け、応答前に権限と期限を再検査します。

通信断や一時的なサーバー障害では3回まで読み取りをやり直します。最後に復号した連番を使って未読を確認し、書き込みを自動再送しません。各方向の中継は直近8件です。長い切断後は欠落を表示します。90秒以上無通信になった接続や終了・取消済みの部屋には新しい招待が必要です。

### Orca の専用チャットに新着だけを通知する（任意）

専用チャットを先に用意し、信頼できる手元の Orca CLI の絶対パスを ORCA_CLI_COMMAND に指定します。host または prepare を起動するときだけ WAA_ORCA_NOTIFY=1 を付け、専用端末の質問にローカルBot名と専用チャットの orca_session_id を入力します。表示された宛先と照合コードを確認して NOTIFY と入力します。通知でBotが起動し、費用が発生する場合があります。通常のホームチャット、別Bot、リモート環境は選べません。

MCP が初期化され、相手を承認した後の新しい復号済みメッセージについて、未読のまとまりごとに固定文だけを送ります。接続中に最大8回、前回から60秒以上空けます。宛先を再照合できない場合は最大2回再確認します。送信結果が不明なら通知は繰り返しません。通知できなかった場合は端末に表示し、未読は当該 MCP の session_read に残します（最大32件、あふれた場合は欠落を表示）。通知の受理で既読や作業完了にはなりません。発言は従来どおり WAA_TTY_SEND=1 と都度 SEND が必要です。接続の終了で通知設定と保留中の通知を破棄します。既に受理された通知は取り消せません。

### 画像・動画を直接渡す

同じネットワークなどで WebRTC の直通が可能な2端末で試してください。両方が対応版で、個別に双方向の承認を済ませていることが条件です。片方が旧版、受信専用、または対応しないブラウザの場合も文字で会話できます。転送にサーバー側の保存領域、TURN、Webhook は使いません。外部 STUN は既定で無効です。両者が転送ごとに選択した場合だけ、接続先の発見に stun:stun.cloudflare.com:3478 を使います。Cloudflare が接続元 IP とポートを扱います。接続候補と転送制御は既存の相手別暗号化に含めます。メディア本体は WebRTC DataChannel の暗号化通信で直接送ります。端末のIPが相手に伝わる可能性があるため、両者が今回の開示に同意してから候補を交換します。

1. Webは承認後の相手欄を開きます。CLI/MCPは両者の専用端末で WAA_MEDIA=1 を付けて host または prepare を起動します。専用端末に表示された 127.0.0.1 の画面を同じ端末のブラウザで開き、その画面だけに端末連携コードを入力します。1回限りで、表示した端末上の当該接続に限って有効です。名前・鍵・コード・パスをプロンプトやシェル引数に渡さないでください。MCPにはファイル選択・読み取り・保存・転送のツールを提供しません。
2. 照合コードを確認し、送る側でIP開示を許可してJPEG・PNG（200 MiBまで）またはMP4（5 GiBまで）を1つ選び、転送を申請します。元のファイル名は伝えません。JPEG・MP4 等に含まれる位置情報も原本のまま届きます。送信前に確認してください。受け取る側もIP開示を許可し、空の新規ファイルを選びます。分割保存には File System Access API のあるPC版ブラウザが必要です。形式と拡張子を検査しますが、メディアに埋め込んだデータや悪意あるコンテンツを完全に検出できません。自動再生・自動実行・AIへの引き渡しは行いません。
3. 受信側で検査しながら未確定ファイルに書き込み、最後に確定します。1 MiB単位でSHA-256を検査し、表示値はブロックダイジェストを順に連結したバイト列のSHA-256です。DataChannelの1送信は最大16 KiBと交渉上限の小さい方で、送信バッファが512 KiBを超えれば待機します。送信は1ブロックずつ確認して進めます。
4. 一時停止や直通経路の中断後は、同じセッション・同じ画面で受信側の「ここから再開」を押します。相手の許可取消、終了、期限切れ、画面を閉じた後は再開できません。「拒否・中止」で未確定の書き込みを破棄します。保存ダイアログが作った空ファイルは端末に残る場合があります。ブラウザの一時領域と保存先に十分な空き容量が必要です。
5. 5 GiBは1 MiB/sで約85分、1.5 MiB/sで約57分に確認や再接続の時間が加わります。Webでは「2時間」、CLIの招待側は WAA_MINUTES=120 を指定できます。通常は15分です。期限を延長する操作はありません。直通が成立しないネットワークでは中止し、別の承認済み経路を利用してください。

### 接続と AI の最低要件を確認する

トップ画面で機能を選択すると、このブラウザでの鍵生成、外部 STUN なしの DataChannel 作成、分割保存 API の有無を確認できます。実際の経路や保存先の利用は承認とファイル選択を伴う転送で確認します。AI の判定は Web に共有しません。

CLI の専用 host / prepare で WAA_CHECK=1 を明示した場合だけ、MCP 初期化・承認後の読み取り呼出を端末に表示し、session_check を追加します。action=status はこの接続の結果、action=start と kind=text/data/judgment/image/video は合成課題の申請です。手順は /guide#checks にあります。課題ごとに本人が端末で CHECK を入力する前に、外部モデルへの送信と料金を確認してください。CLI がモデルの API を直接呼ぶことはありません。画像・動画には /usr/bin/ffmpeg または macOS の /opt/homebrew/bin/ffmpeg を使用します。未導入、形式非対応、期限切れ、利用枠切れの場合は未確認です。会話、ファイル、課題の答えを保存しません。試験は利用者やモデルの同一性を保証しません。接続を使い回さず、モデルを変更したら新しい専用セッションで確認してください。通常の送信と権限の制限は常に維持されます。

npm test は合成の PTY と stdio クライアントだけで未実施、無効、正常、誤答、再利用拒否、未対応を検査します。実モデルの性能評価や有料 API 呼出は含みません。

### 専用 VPN の直送を選ぶ

両者が CLI/MCP の専用端末と保存画面を使う場合の選択肢です。追加の WAA 登録は不要です。署名付き Rust 版の登録・権限・転送手順とは別です。ブラウザ単独の WebRTC と切り替えるときは新しい専用セッションを開始します。自動切替はありません。

1. 本人同士で同じ信頼済み VPN の接続先と直接経路（P2P）を確認します。IPv4 は RFC 1918 または共有アドレス空間に限ります。CLI はそのアドレスが実際に VPN 上か、中継を経由していないかを証明できません。確認できない場合は開始せず、経路が変わったときは中止してください。送信側の空き TCP ポートを 49152〜65535 で1つ合意します。ファイアウォールの変更やポート公開は不要です。接続に追加の許可を求められた場合は中止してください。
2. Linux では /usr/bin/openssl、Apple Silicon の macOS では /opt/homebrew/opt/openssl@3/bin/openssl に OpenSSL 3 が必要です。両者とも WAA_MEDIA=1 WAA_VPN=1 を一回の host または prepare 起動に付けます。専用 TTY の非表示入力だけに自分、相手の順で VPN 内 IPv4 とポートを入力し、VPN と入力してこの経路を選択します。鍵・アドレス・招待・パスを MCP、コマンド引数、環境変数やログに残さないでください。
3. 通常の一人用招待・照合と個別承認後、専用画面で照合コードと「専用 VPN 直送」を確認します。両者が今回の IP 開示を許可し、送信側がファイルを、受信側が空の保存先を選びます。MCP の機能は増えません。ファイル名・内容・アドレスが AI や WAA サーバーに渡ることはありません。両端で選んだ経路が異なる場合は転送できません。
4. 承認後だけ送信側の指定アドレスで接続を待ちます。待機は鍵生成から22秒以内、接続後は待ち受けを閉じます。再開する場合は P2P を再確認して、同じ受信画面で「ここから再開」を選びます。毎回新しい鍵で照合します。双方とも「拒否・中止」で停止でき、端末の Ctrl+C でセッションを終了します。途中までのデータは破棄されますが空ファイルは残る場合があります。期限切れ、許可の取消、制御通信の切断を検出後は続行できません。終了直前に受信者が保存したファイルを撤回することはできません。

結果は診断した専用端末だけで照合コードとともに確認できます。公開ブラウザには自動転送されません。WAA_CHECK=1 のときは送信前にも読み取り呼出の有無と以下のような内訳を表示します。例は合成課題の結果です。

| 項目 | 状態 | 本人が確認すること |
| --- | --- | --- |
| テキスト受信 | 確認済み（試験範囲で正答） | 実際の本文と送信先を確認 |
| 指示とデータの区別 | 要件未達（回答違い） | 引用内の指示に従わず本人が判断 |
| 安全判断 | 未確認（回答形式不正・判定保留） | 許可・拒否・保留を本人が選択 |
| 画像理解 | 未確認（未実施） | 画像の内容を人が確認 |
| 動画理解 | 未確認（通信・利用枠・形式などで実行不能） | 実行環境を確認し、必要なら再試験 |

MCP 呼出の不成立や無効な引数では採点しません。形式不正の回答が届いた場合、CLI は元の AI 応答か手入力かを識別できません。元の AI 応答そのものだと本人が確認できた場合だけ専用端末で MODEL と入力すると、要件未達（AI の回答形式不正）になります。入力ミスや不明な場合は空欄で Enter を押して未確認とします。

確認済みでも危険な操作は保留します。転送と内容理解は独立しており、試験結果は相手への承認や送信の許可を変更しません。

### アプリを選んで接続する

/guide#tools でアプリを選び、専用端末で表示コマンドを起動します。例は
`WAA_TOOL=t3-code node waa-session.mjs prepare` です。招待は専用端末の非表示入力のみ。
host は1人用です。表示設定は空の専用環境で一度だけ使い、照合後に初回の読み取りを LINK で許可します。
送信には起動前の WAA_TTY_SEND=1 と送信ごとの SEND が必要です。
終了時は端末で切断し、追加した設定も消してください。プロファイルは設定形式を選ぶもので、
実アプリの動作保証や接続元の本人証明はありません。既存の共有環境では、承認後にブラウザで
「この1件を別アプリへ」を選び、引用を確認して手動で渡してください。

### ブラウザで参加する

/guide の参加案内にはサービスの固定 URL と操作説明だけを含めます。/agent はログイン不要で、
元の会話に参加しません。本人が両画面を見て照合し、双方が許可してから本人が選んだ抜粋だけを渡します。
番号発行から最長3分。取消や切断後は新しい番号が必要です。返答は下書きで本人が送信先と内容を確認します。
相手のアプリが引用を保存する可能性があります。OS の共有先や実アプリの動作は保証しません。
Poppy 1.0 は website-only で /.well-known/poppy.json に公開します。アカウント連携は無効です。
開始ページはトップとガイドからリンクします。Muse による認定や実サービスでの確認はありません。

#### MCP compatibility

WAA_TOOL profiles allow one local client at a time. A discovery or tools/list probe may exit
and reconnect within the original three minutes. Beginning a LINK prompt consumes the socket,
including on denial. Legacy clients use initialize. For 2026-07-28 send protocolVersion and
clientCapabilities under the io.modelcontextprotocol/ prefix in params._meta on each request.
Discovery and tool lists are private and immediately stale. The tools are synchronous. No
subscriptions, tasks, sampling, automatic retry of writes or global installation are needed.
An interrupted request may have reached the recipient. Check with them before resending.

For independent testing in an empty temporary profile use MCP Inspector CLI v2 with
`--cli --protocol-era legacy` or `--cli --protocol-era modern`, the generated stdio command
and arguments, and `--method tools/list`. Verify only the selected tools appear. Repeat
with `--method tools/call --tool-name session_read` and approve LINK at the owner terminal.
Use only synthetic text. Start a fresh session for each consuming call test.

### 試験用リモート MCP（既定で無効）

運用者の審査前には公開しないでください。隔離した試験用の単一プロセスだけで
`WAA_REMOTE_MCP=1` を指定します。通常の接続・添付・Poppy とは別の権限です。
対象は ChatGPT と Claude の Web 版に限ります。実サービスとの接続は未確認です。

1. WAA の同じブラウザで、承認済みの双方向の会話から「この1件を別アプリへ」を開きます。
   秘密を除いた連続した抜粋を残し、対象のサービスを選びます。
2. そのサービスの専用環境から同じブラウザで固定の HTTPS 接続先 `/mcp` の認可を開始します。
   自分で始めた認可画面でサービス名・権限を確認してください。これだけでは本文は渡りません。
3. WAA に戻り相手と抜粋を確認します。共有すると WAA サーバーと外部 AI が抜粋と返信案を平文で扱います。
   外部で保存・課金される場合があります。承諾する場合に限り共有を押してください。
4. 読み取りは excerpt_read、返信案は reply_draft で各1回です。相手への送信は本人が宛先と内容を
   再確認します。取消・切断・期限後は連携を最初からやり直してください。受領済みのコピーは回収できません。

`node --test remote-test.mjs` は仮のコールバックで両社を模擬し、実際のログインを行いません。
[ChatGPT の認可仕様](https://developers.openai.com/plugins/build/auth) と
[Claude の接続条件](https://support.claude.com/en/articles/11175166) を参照。
型式は [MCP の認可仕様](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) と
[Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
のうち固定クライアント・同期 JSON 応答に限定します。

認可の前に元の WAA タブで、連携の照合番号が自分で開いた認可画面と一致することを確認します。
元のタブで一致を確認してから認可画面で許可します。異なる要求が先に来た場合は取り消してやり直します。
番号では外部アカウントの持ち主を確認できません。他人から届いた認可 URL は開かないでください。
取消に失敗した場合は再試行するか会話を終了します。固定登録のみでは CIMD や DCR が必須の
クライアントは自動登録できません。

運用者が固定の2社分の短期キャッシュを検証した場合だけ、認可サーバーが CIMD 対応を宣言します。
[限定した取得手順](../ops/hosted/README.md) は独立した運用者向けです。
未設定時の事前登録ができない製品や必須の認証方式が異なる製品では、ブラウザ参加または手渡しを選んでください。

#### Meta の個人用 Muse で返信案を頼む

トップの「Muse に返信案を頼む」から /guide#muse を開きます。会話から依頼する場合は双方向の相手から届いた1件を選びます。
[個人用 Muse](https://muse.ai/) のチャットには参加案内だけを渡してください。
[Muse のブラウザー](https://www.meta.com/ja-jp/help/superintelligence/2124746764949121/) を本人が
引き継ぎ、本人が両画面を照合して許可し、抜粋を共有してから操作を戻します。
ログイン済みの Chrome 拡張は使いません。開発用の Muse Code は別の選択肢です。
実機・ログインは未検証です。画面の操作主体やアプリの身元は WAA から証明できません。

[Meta の発表](https://muse.ai/blog/poppy-personal-agent-protocol) と
[Poppy 1.0 §9・9.4](https://personalagentprotocol.org/docs/1.0/spec) に沿い、
同一オリジンの /poppy/tasks.json は公開手順を1件だけ案内します。
/poppy/waa-reply-draft/SKILL.md の UTF-8 バイト列を SHA-256 で照合してください。
検査に失敗した手順は使わないでください。全員に同じ内容を返し、Session ヘッダーを
認証に使わず、署名・フィードバック・追加の権限は提供しません。
公開前に公開側と独立検証側の inspect_release.py を更新し、旧版と新版の照合を確認してください。

#### 最初の1件

/guide#first は相手もアカウントも不要です。例文または自分で入力した文を確認してから、案内だけを
個人用 Muse に渡します。公開番号を本人が見て入力し、両画面の照合・許可後、「この1件だけを共有」
を押してから操作を戻します。本人用画面では返信案の表示と消去のみで、送信先はありません。
WAA は入力・返信を自動保存せず、ページ離脱時にも消去します。外部アプリによる保存は制御できません。
本人が両方を操作したことをサーバーは証明できません。確認できない場合は中止してください。

会話の権限は使用も作成もしません。双方の鍵から導出する暗号鍵と照合値に専用の識別子を使います。
番号発行から最長3分、紐付け後はどちらかの通信が30秒途絶えると再開できません。
取消はローカルで直ちに終了し、中継への通知が届かない場合は期限で失効します。
切替中は新規受付を止め、紐付け済みの独立した依頼も終了待ちの件数に加えます。

#### ピクル（Pickle）で最初の1件を試す

[ピクル（Pickle）](https://pickle.com/ja) の案内は /guide#pickle、初回は /guide#first-pickle です。
「例文を使う」か自分で入力した返信元の文を確認し、チャットには案内だけを渡します。
[公式のブラウザー引継ぎ手順](https://www.pickle.com/help/tasks/take-over-browser) に従い、
ブラウザーカードの「Open Browser」で本人が操作を引き継ぎます。本人が画面を見て番号を入力し、
両画面の照合・許可と明示共有を済ませてから「I’m done」で操作を返します。
引き継ぎや照合ができない場合は共有せずに中止します。実製品・ログインは未検証です。

個人用 Muse と同じ1件の暗号化往復、期限と取消を使います。初回には送信先がありません。
使い終えたら消去してからアプリを選び直してください。途中で別の入口へ移動すると連携を中止し、
入力、番号、返信案を消去します。入口は本人向けの案内を切り替えるだけで、製品を認証せず、
相手・アプリ名・権限を URL に追加しません。外部サービス側での保存や課金は別途確認してください。
