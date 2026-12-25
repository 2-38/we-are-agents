# 配備後の独立した再検査

公開版のビルド・署名・配備は GitHub-hosted runner で行います。この任意の後段検査は、署名付き配備が成功した時点の成果物を同じマシンの専用 UID で再検査します。公開リポジトリには runner を登録しません。公開版を更新する権限は付与しません。検査失敗は private Actions 上で報告し、自動ロールバックは行いません。別の配備に追い越された場合も旧版を成功と扱いません。

## 準備

1. 管理者だけが書き込める非公開の専用リポジトリを作り、private.yml.in を .github/workflows/check.yml として格納します。他のワークフロー、PR、外部コラボレーター、汎用 runner、機密情報は追加しません。リポジトリ名とラベルは雛形と一致させます。default branch とタグの更新・削除を制限します。レビュー済みワークフローの固定コミット40桁を /etc/waa-check/workflow-commit に root 所有 0644 で保存します。
2. ログインシェルなし、追加グループなしの別々のシステムユーザー waa-trigger と waa-runner を作成します。送信専用の /etc/waa-trigger ディレクトリは root:waa-trigger 0750 とし、鍵 key は waa-trigger 0400、known_hosts は GitHub 公式のホスト鍵の指紋と照合して root 所有 0644 にします。公開鍵を専用 private repo のみに書き込み可能な deploy key として登録します。鍵自体には特定タグ以外を書き込める権限もあるので、runner と共有せず、private repo への他の書き込み経路を最小化してください。
3. 公式の self-hosted runner を /var/lib/waa-runner/runner に設置し、private repo だけに waa-linode ラベルで1台登録します。サービスには runner-hardening.conf 相当の制約を付けます。実行ユーザーは waa-runner、同時1ジョブ、CPUQuota 50%、MemoryMax 640M です。Docker、sudo、SSH鍵、DB、サービス設定へのアクセスは禁止します。ホスト側で送信先を GitHub Actions、GitHub 公開API・ソース、npm、Node配布元、公開サービスのHTTPSと名前解決に絞り、内部ネットワークやメタデータサービスを遮断してください。runner 自体が持つ登録資格情報の保護と更新は管理者が担当します。サービスの外部公開は不要です。
4. 既存の配備検証用 gh、trusted-root、origin と root 所有の稼働ディレクトリ・公開済み証明を読み取り専用で利用します。Node 22.24.0 の Linux x64 公式アーカイブを hosted/package.sh の SHA-256 で検査し、/opt/waa-check/toolchain に先頭ディレクトリを除いて npm を含め展開します。再構築に必要な git、OpenSSH、curl、GNU tar、gzip、xz、Python 3 も用意します。専用の一時領域に少なくとも1 GiBの余裕を用意し、容量とI/Oを監視します。tmpfs に展開するとメモリ上限を超え得るため、ディスク上に専用ディレクトリ /var/lib/waa-runner/worktmp を waa-runner 0700 で作り、TMPDIR に設定します。
5. 信頼できるチェックアウトのルートで以下を実行して管理者用ファイルをまとめます。チェックアウトは承認済みのコミットに固定し、展開内容とハッシュを別経路で確認します。アプリやアップロードされたソースからこの処理を実行しません。

```sh
mkdir -p hosted/dist/check-install
cp ops/hosted/linode/{check.py,trigger.py,start.sh,hook.py,install-check.sh,private.yml.in,runner-hardening.conf,waa-trigger.service,waa-trigger.path} hosted/dist/check-install/
cp ops/hosted/{policy.py,inspect_release.py,activate.py} hosted/package.sh hosted/dist/check-install/
(cd ops/hosted && /usr/bin/python3 -B -W always::ResourceWarning -m unittest -v)
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C hosted/dist/check-install -cf - . | gzip -n > hosted/dist/waa-check.tar.gz
sha256sum hosted/dist/waa-check.tar.gz
```

6. root 専用の空の場所に展開して install-check.sh を実行します。公開側のサービスや署名設定には触れません。既に署名付き成功版があるときだけ、初回を systemctl start waa-trigger.service で実行できます。以降は results の変更で起動します。送信専用UIDが current と結果のrun、attempt、署名済み表示、コミット、ハッシュを検査してから固定コミットだけに軽量タグを作ります。エラー後は同一タグが同じコミットを指すかを照合し、上書きや再起動をしません。通信失敗時の再試行は制限されます。制限に達したら原因を修正し、サービスとpathの失敗状態を解除して再起動します。

### 既存の private repo 名・ワークフローを変更する移行手順

`install-check.sh` は `/opt/waa-check/` の検査コードと systemd unit だけを更新し、private repository の `.github/workflows/check.yml` と `/etc/waa-check/workflow-commit` は変更しません。リポジトリ名変更などで `private.yml.in` を更新する場合は、次の順序で移行します。

1. `waa-trigger.path` と `waa-actions-runner.service` を停止し、実行中の `waa-trigger.service` とジョブが完了するまで待ちます。
2. 新しい `private.yml.in` を private repository の `.github/workflows/check.yml` に配置し、レビュー済みコミットの40桁 SHA を確認します。
3. `/etc/waa-check/workflow-commit` を新しい40桁 SHA（root 所有 0644）に更新してから、検証済みの運用バンドルで `install-check.sh` を実行し、`/opt/waa-check/` を更新します。
4. `waa-actions-runner.service` を再開し、続けて `waa-trigger.path` を有効化します。
5. 移行前に旧固定コミットで既に送信済みの軽量タグは不変であり、`/var/lib/waa-trigger/check-*` にはその旧コミットが記録されています。既存タグを上書き・削除したり送信記録を削除したりしないでください（同一タグが旧コミットを指したままでは新ピンと一致せず失敗します）。新しい署名付き配備が新しい `run`/`attempt` で完了すると新しいタグが発行され、更新後のワークフローで検査されます。

## 検査範囲と保守

private の固定ジョブは checkout を行いません。管理者が別途設置した検証コードが公開署名・GitHub-hosted runner・ソースと実行を照合し、GitHub の同一コミットから許可したファイルだけを読みます。取得したアプリコードやビルドスクリプトを実行しません。固定レシピで npm ci --ignore-scripts を使い、再生成したアーカイブ、稼働ツリー、公開JS・CLIと署名を比較します。ファイル一覧、Nodeや依存の取得元、公開パスを変更する際は、事前に管理者用レシピと検査項目を更新してください。

署名と再計算を組み合わせても、そのホストの管理者やOSに対する信頼は残ります。外部の利用者は別の端末で [公開手順](../../../hosted/README.md#公開版を照合する) を実行してください。検査にはダウンロード、ディスクI/O、CPU時間、runner更新の負担があります。private repo や固定ランナーを不要とする場合は、同等の検査を専用UIDの固定サービスで実行する運用も可能です。

## 開始フックとプロキシ

ランナーの起動前に /etc/waa-check/https-proxy を root 所有 0644 で用意し、許可リストを設定した専用ローカル CONNECT プロキシの URL（http スキーム、IPv4 ループバック、ポート番号必須、認証情報なし）だけを記録します。runner サービス自体にも同じ https_proxy と HTTPS_PROXY を設定します。再検査コードはこのファイルを必須として、Python、gh、curl、npm に設定を渡します。直接外部通信はOSで遮断します。プロキシでは codeload.github.com、registry.npmjs.org、nodejs.org、公開サービス、GitHub Actionsの必要なホストだけを許可します。タグ送信用UIDのSSHは別経路です。

管理者設置の start.sh を ACTIONS_RUNNER_HOOK_JOB_STARTED に指定します。runner を再起動し、最初の軽量タグの Set up runner で成功行を確認します。固定パス .github/workflows/check.yml、非公開リポジトリ、固定コミット、タグ作成push、現在の署名付き成功記録を照合します。必須フィールド欠落、上書き、別のワークフローは失敗します。値はコマンドやログに展開しません。フックは多層防御の一部です。runner 自体、ジョブ準備処理や private repo の書き込み権限を持つ管理者に対する隔離を保証しません。OSの権限制限は必須です。

[GitHub の開始スクリプト仕様](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/run-scripts) と [runner の公開実装](https://github.com/actions/runner/blob/main/src/Runner.Worker/JobHookProvider.cs) を参照してください。
