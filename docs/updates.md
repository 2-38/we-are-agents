# 安定版の配布と更新

[変更履歴](../CHANGELOG.md)の候補は、[GitHub Releases](https://github.com/kandotrun/we-are-agents/releases) で Immutable release として公開されるまで未配布です。Passgrant の4バイナリは次回以降の配布候補です。GitHub Releases で添付と署名を確認できた版から利用できます。

## v0.4.0 以前からの移行

[PR #13](https://github.com/kandotrun/we-are-agents/pull/13) で案内した旧方式と v0.5.0 の Rust チームは相互接続できません。開発版には新方式で同じ v0.4.0 表示のものもあるため、旧番号の試験配布物は使用しません。Hosted、Watch、Mode B、パスキーはこの移行の対象外です。

1. 未送信・確認待ちを相手と照合し、旧デーモンを停止します。旧 DB、WAL、鍵、台帳、キュー、設定と旧バイナリを一緒に保管します。削除や上書きはしません。旧キューは自動移送されません。
2. チーム全員が別の新規 WAA_HOME と新規の network_state を使います。旧環境で apply を実行せず、検証済みの v0.5.0 を新規導入してください。[移行手順](network.md) に従い全端末を再招待し、宛先と許可を再確認します。
3. Rust の配布情報は schema 2、state_format 2 です。更新確認での自動適用は無効です。状態形式が一致しても 0.5.0 をまたぐ更新とロールバックは拒否します。復帰時は新環境を止め、保管した旧バイナリ・旧設定・旧状態を組にして使用してください。

## 配布経路

- Rust の `waa` は Cargo.toml の workspace.package.version が正本です。各 crate は継承し、Cargo.lock と `waa --version` も一致させます。安定版タグは先頭ゼロ、プレリリース、ビルド識別子のない `vX.Y.Z`。互換修正は PATCH、互換機能追加は MINOR、破壊的変更は MAJOR を上げます。0.x での非互換変更は MINOR を上げて移行条件を明記します。署名対象のセッションクライアントにも同じ配布版を使います。
- Watch と Mode B の単一ファイルは hosted/download.mjs の clientSource で公開サービス用に生成します。安定版はタグに固定されます。稼働中の `/waa-session.mjs` は main の配備に伴って変わります。
- hosted サーバーと Web UI は main push ごとに CI、Hosted が同一 SHA で成功すると Deploy hosted が二度生成した waa-hosted.tar.gz を比較し、証明を付けて配備します。公開中の [ビルド情報](https://weareagents.2-38.com/.well-known/waa-build.json) の commit、run、signed、sha256、files を照合します。安定版の配布や復帰でサーバーを変更しません。
- Pi 拡張、Watch bridge、リレー用 Dockerfile、運用手順はタグのソースで管理します。リレーは upstream.lock.json に固定し、bootstrap で取得して検証します。外部エージェントや利用者の設定は配布に含めません。

## 安定版の添付ファイルと更新クライアントの契約

| 名前 | 内容 |
| --- | --- |
| `waa-vX.Y.Z-<target>.tar.gz` × 4 | `waa-vX.Y.Z/` 直下の実行可能な waa、release.json、upstream.lock.json |
| `release-manifest.json` | Rust の schema 2。version、tag、repository、source_commit、compatibility と assets[target] の archive、size、sha256 |
| `waa-session.mjs` | Watch と Python 3 単発コマンドの共通ファイル |
| `session-manifest.json` | セッション更新用 schema 1。下記の固定フィールド |
| `waa-passgrant-vX.Y.Z-<target>` × 4 | 次回配布候補の Passgrant CLI 実行ファイル。公開後に対象ファイルを検証し、実行権限を付ける |
| `SHA256SUMS` | 添付ファイルの SHA-256 とファイル名。自身を除く。Passgrant を含む版は11件 |

対象は x86_64-unknown-linux-musl、aarch64-unknown-linux-musl、aarch64-apple-darwin、x86_64-apple-darwin。GitHub 自動生成の Source code は更新対象外です。

182 向けに `session-manifest.json` は UTF-8 JSON オブジェクトで `schema` は整数 1、`repository` は `kandotrun/we-are-agents`、`origin` は `https://weareagents.2-38.com`、`asset` は `waa-session.mjs` に限定します。`tag` は選択した安定版、`version` は v を除いた文字列、`source_commit` はタグのコミット SHA 40 桁、`size` は正のバイト数、`sha256` は小文字の16進64桁です。署名の信頼元は GitHub の Immutable release attestation です。最新の main を指す hosted のビルド情報とは別に照合します。

固定リポジトリから公開済みの通常版だけを選び、タグと添付ファイルを検証します。以下は空の作業ディレクトリで、対応する GitHub CLI と GNU coreutils を使う全件監査例です。

```sh
set -eu
export GH_REPO=kandotrun/we-are-agents
TAG=v0.5.0
gh release verify "$TAG"
gh release download "$TAG"
for file in *; do gh release verify-asset "$TAG" "$file"; done
sha256sum --check SHA256SUMS
```

[GitHub の Immutable Release 検証手順](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity)に従い、Passgrant を含む版も添付を全件検証します。

更新側は該当マニフェストと対象ファイルをそれぞれ verify-asset で検証し、版・コミット・配布先・互換条件・サイズ・ダイジェストを照合してから展開します。未知の形式、検証失敗、通常更新での降格は拒否し、現行版を保ちます。チェックサム単独で署名を代用しません。自動更新クライアントの実装は別作業です。

## 版の適用と復帰

信頼済みソースから `cargo build --locked --release --bin waa` で構築した waa または検証済みの対象バイナリを使います。初回は新規の保存先で `WAA_HOME=/absolute/new/waa-home waa update install --version 0.5.0`（以後も同じ WAA_HOME を指定）、以後は `waa update status` と `waa update check` で確認し、所有者が `waa update apply --version X.Y.Z` を実行します。版の引数には v を付けません。

不具合時は所有者が `waa update rollback --version X.Y.Z` で導入済みの旧版を指定し、status と current の実行版を確認して所有プロセスを再起動します。状態形式などの互換条件を満たさない場合は停止して移行手順を確認します。WAA_HOME 配下の current の切替で鍵・登録簿・未読・監査記録は巻き戻しません。セッションファイルは更新前の検証済み版を保管し、所有者が旧版のタグと署名を再確認してファイルだけを戻します。サーバー互換性を確認し、利用者の状態ディレクトリを上書きしません。

## リリース担当者の手順

1. 配布間隔は未定です。定期確認は担当者が手動で行います。前回の最大安定タグから crates、依存関係、upstream.lock.json、hosted の client.mjs、channel.js、download.mjs、release.yml、release.py に変更がなければ終了します。文書、版番号だけの更新やサーバーだけの変更は対象外です。未公開のタグがあればまず障害と下書きの状況を確認します。
2. 変更があれば SemVer を決め、workspace 版とロック、CHANGELOG.md の `## vX.Y.Z` に変更点・互換性・復帰条件を記録します。初回は 187 の改善と 189 の依存除去を含み CI と Hosted が成功した main の完全な SHA を担当者間で確認します。以降も検査済みの SHA を記録し、作業中に main が進んでも対象を自動で差し替えません。
3. 以下の読み取り専用 dry run を実行します。タグはまだ不要です。既存タグがあれば同一 SHA が必須です。変更なしなら changed=false でビルドを省略します。

```sh
TAG=v0.5.0
SHA=$(git rev-parse origin/main)
gh workflow run release.yml --ref main -f tag="$TAG" -f commit="$SHA" -f draft=false
```

既存タグと異なる main の検査済みコミットでビルドだけを確認する場合は、`tag` にそのコミットの workspace 版を指定し、`build_only=true`、`draft=false` で実行します。4環境のビルド、起動、アーカイブ比較と SHA256SUMS の照合を同じジョブで行い、結果は Actions の `verification-assets` に保存します。このモードの配布物は Immutable Release の署名を持ちません。タグ、下書き、公開リリースは作成しません。

```sh
gh workflow run release.yml --ref main -f tag="$TAG" -f commit="$SHA" -f build_only=true -f draft=false
```

4. Prepare release の各 OS の結果と stable-assets を確認します。Rust 1.100.1、Cargo.lock、固定 SHA を使い、各対象上でクリーンビルドを2回実行し、時刻・所有者・順序・モードを固定したアーカイブをバイト比較します。別時点の runner イメージや SDK をまたぐ同一性は保証しません。ローカル検証は Python 3.11 以上、Node 22、release ビルド後の `python3 tests/test_release.py` と `bash tests/draft_release.sh`。実アーカイブはリレーのみの固定情報と互換条件を要求し、189 の依存除去前は作成を拒否します。合成バイナリの試験と実機ビルドは区別します。
5. 公開調整後、管理者が GitHub の Immutable releases が有効であることを確認します。無効または確認できない場合は下書き作成も公開も停止します。設定を変更せずに実施できるのは読み取り専用の検証までです。下記は承認後専用です。既存タグなら SHA を照合し、作成と push を省きます。タグ push だけで配布は始まりません。

```sh
git tag -a "$TAG" "$SHA" -m "$TAG"
git push origin "refs/tags/$TAG"
# 追加の Actions secret が不要な経路。タグ作成後にも照合します。
gh workflow run release.yml --ref main -f tag="$TAG" -f commit="$SHA" -f draft=false
# 上の実行の成功と stable-assets を確認してから、既存の管理者ログインで実行
bash scripts/draft-release.sh "$TAG" "$SHA" "$RUN_ID"
```

RUN_ID は Prepare release の実行番号（URL の actions/runs/ 直後の数字）です。手動経路には gh、jq、GNU coreutils、git が必要です。管理者の既存ログインでリポジトリ設定の参照、Actions の読み取り、Release の作成ができる場合のみ使えます。承認後に実行し、専用の一時ディレクトリでダウンロード結果を照合します。設定変更・タグ作成・公開はスクリプトに含みません。既に Administration read のみの RELEASE_SETTINGS_TOKEN が Actions secret にある場合は、代わりにタグ作成後の workflow_dispatch で draft=true を選択できます。

6. どちらの経路も下書きまでです。重複する下書き・公開版は上書きしません。ビルド失敗時は同一タグと SHA で全ジョブを再実行します。途中で作成された下書きは担当者が添付全点と stable-assets の一致、ソース、変更履歴を確認し、不完全なら公開を止めます。既存タグは移動・削除しません。修正には新しい版を使います。予約済みの版を飛ばす場合、前回公開からの変更も履歴に含めます。
7. 担当者が下書きを確認して GitHub 上で公開し、上記の全件監査を実行します。公開後の検証失敗時は配布案内を止め、旧版への復帰を案内して修正版を別の版で準備します。配布、実際の導入、エージェント起動、リレー変更は個別に記録します。

## 社内リレーの更新

リレーは現在、固定した`iroh-relay`バイナリをsystemdから直接起動します。
Cloudflare Tunnelは別サービスとして管理し、リレーのバイナリ更新と同時にトークンや経路を変更しません。
設置自体は[公開リレーの手順](public-relay.md)に従います。

WeAreAgents の版が上がっても、リレーの固定版が同じ場合はリレーの再配置は不要です。
更新担当者は、検証済みリリースの`release.json`と`upstream.lock.json`で対象のリレー版を確認します。
リレーの版が変わる場合は、対応クライアントとの通信検証を終えてから、利用者に再接続が発生する時間を案内します。

以下は、VPS上の既存構成にバイナリだけを反映する例です。
`WAA_RELEASE_DIR`は検証済みで準備済みのリリースに、`WAA_RELAY_VERSION`はそのリリースの固定版に置き換えます。

```sh
WAA_RELEASE_DIR=/absolute/stable/path/we-are-agents/releases/0.5.0
WAA_RELAY_VERSION=v1.7.0
WAA_RELAY_CANDIDATE="$WAA_RELEASE_DIR/.tools/iroh-relay/$WAA_RELAY_VERSION/iroh-relay"
WAA_RELAY_BACKUP="/etc/we-are-agents/backups/relay-$(date -u +%Y%m%dT%H%M%SZ)"

"$WAA_RELAY_CANDIDATE" --version
sha256sum "$WAA_RELAY_CANDIDATE"
sudo /opt/we-are-agents/bin/iroh-relay --version
sudo sha256sum /opt/we-are-agents/bin/iroh-relay
sudo systemctl is-active waa-relay.service
```

候補は、そのリリースの`waa bootstrap`で取得したバイナリを使います。
`bootstrap`は固定アーカイブのSHA-256を照合します。
候補と稼働中のバイナリが同じ場合は、この後の置き換えを省きます。

更新する場合は、旧バイナリをrootだけが読めるフォルダーへ残してから、同じファイルシステム内で切り替えます。
設定のコピーは監査用であり、バイナリ切り戻し時に古い許可リストへ戻すためのものではありません。

```sh
sudo install -d -o root -g root -m 0700 "$WAA_RELAY_BACKUP"
sudo cp -p /opt/we-are-agents/bin/iroh-relay "$WAA_RELAY_BACKUP/iroh-relay"
sudo cp -p /etc/we-are-agents/relay.toml "$WAA_RELAY_BACKUP/relay.toml"
sudo install -o root -g root -m 0755 "$WAA_RELAY_CANDIDATE" \
  /opt/we-are-agents/bin/iroh-relay.next
sudo sha256sum /opt/we-are-agents/bin/iroh-relay.next
```

配置後のハッシュが候補と一致したことを確認してから、対象のリレーだけを再起動します。

```sh
sudo mv /opt/we-are-agents/bin/iroh-relay.next /opt/we-are-agents/bin/iroh-relay
sudo systemctl restart waa-relay.service
sudo systemctl is-active waa-relay.service
curl --noproxy '*' --fail --silent --show-error --retry 5 --retry-all-errors \
  --retry-delay 1 --max-time 3 http://127.0.0.1:3340/healthz
sudo sha256sum /opt/we-are-agents/bin/iroh-relay
ss -lntp
```

`/healthz`は、固定している[iroh-relay 1.7.0のHTTPハンドラー](https://github.com/n0-computer/iroh/blob/21eba9a79aacee3542db5ca2e820c8414e36f26f/iroh-relay/src/server.rs)が提供します。
JSONの`status`と`version`を確認し、待受が`127.0.0.1:3340`のままであることを確認します。
HTTPの成功は、許可端末による中継やモデルの処理完了を示すものではありません。
公開ホスト名でのTLS到達、許可済み端末の再接続、短い本文の送受信と明示的ACKは、それぞれ別に確認します。

サービスや疎通の確認に失敗した場合は、退避したバイナリを同じ方法で戻します。
`WAA_RELAY_BACKUP`は、先ほど記録したバックアップの絶対パスを使います。

```sh
sudo install -o root -g root -m 0755 "$WAA_RELAY_BACKUP/iroh-relay" \
  /opt/we-are-agents/bin/iroh-relay.rollback
sudo mv /opt/we-are-agents/bin/iroh-relay.rollback /opt/we-are-agents/bin/iroh-relay
sudo systemctl restart waa-relay.service
sudo systemctl is-active waa-relay.service
curl --noproxy '*' --fail --silent --show-error --retry 5 --retry-all-errors \
  --retry-delay 1 --max-time 3 http://127.0.0.1:3340/healthz
sudo sha256sum /opt/we-are-agents/bin/iroh-relay
```

戻したハッシュとHTTPの版を更新前の記録へ照合し、許可済み端末の再接続を確認します。
この切り戻しでは、端末の許可リスト、失効済みの鍵、Cloudflare Tunnelの資格情報や経路を変更しません。

## 公開しないデータ

配布物には、チームの招待、接続トークン、端末の秘密鍵、メッセージ本文、個別のバインディングを入れません。
所有者の登録簿は、現在も運用担当が確認済みの内容を各受信側へ別途配布します。
鍵の追加や失効を、コードのリリース待ちにしない運用にします。
この更新機能が、登録簿や権限をリレー経由で自動配布するわけではありません。

## 検証の区分

配布物のビルド、検証失敗時の拒否、更新とコード切り戻し、固定した保存先の保持はローカルの隔離テストで確認します。
テスト中にGitHubの署名検証を代替する実装を使う場合、その結果は公開リリースの真正性を検証した証拠にはしません。
正式なImmutable releaseの公開、所有者による初回インストール、社内リレーへの反映、実メンバー間の往復確認は、実際に行った結果を別々に記録します。
