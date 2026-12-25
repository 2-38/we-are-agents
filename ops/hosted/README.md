# Hosted release operator guide

This optional Debian 13 amd64 service is specific to the upstream public repository. Self-hosters can run the application directly as described in [hosted](../../hosted/README.md). All deployment trust anchors, system units and operator scripts are installed separately by an administrator. The workflow never installs them. Review changes to these files independently.

## Bootstrap

1. Prepare a signed-off manual deployment with the drain and manifest support in hosted. Set WAA_STATUS_FILE to /var/lib/waa-hosted/open/state/rooms.json and WAA_DRAIN_FILE to /var/lib/waa-publish/drain. Run waa-hosted.service as waa-hosted with WorkingDirectory=/opt/waa-hosted/current and ExecStart=/opt/waa-hosted/current/bin/node --max-old-space-size=384 server.mjs. The current symlink must point at a root-owned /opt/waa-hosted/releases directory entry named for the first 12 lowercase hex digits of the archive SHA-256. Set directories to 0755, files to 0644, bin/node to 0755. Place a root-owned waa-build.json alongside server.mjs with the actual commit and archive digest, signed false. Confirm local Host routing and correct public manifest. Keep service.sqlite and deployment-backups on the encrypted mount accessible only to the application identity. Preserve keys, service configuration and off-machine backups separately.
2. Install python3-jwt, python3-cryptography, ca-certificates and a checksum-verified GitHub CLI 2.108.0 at /opt/waa-tools/gh. Run its attestation trusted-root command on a trusted connected machine, install the result at /etc/waa-deploy/trusted-root.jsonl as root mode 0644 and refresh it when trust metadata changes. No GitHub credentials belong on the server.
3. From a trusted checkout, run /usr/bin/python3 -B -m unittest in ops/hosted. Inspect hosted-deploy.yml.in and the Python and shell files. Compare the archive hash independently, extract to a root-only operator directory and run ./install.sh "https://$HOST" as root. Supply only the public origin with no trailing slash. Check systemctl is-active waa-receiver.service waa-activate.path and the installed workflow hash. Only for an operator update, stop waa-activate.path and waa-receiver.service first and wait until waa-activate.service is idle. Never run install.sh from an uploaded application package.
4. Route only ^/_deploy/ through the existing HTTPS proxy to HTTP 127.0.0.1:18477. Preserve Host, Authorization, Content-Length and unmodified bytes. Disable request-body/header logging, transformations and caching, allow 64 MiB and apply edge rate limits. Everything else stays on 18476. Only GET/HEAD artifact and bundle are public and return 404 until a signed release is active. Anonymous POST status and submit must fail. Check the receiving process has HTTPS access to GitHub OIDC, and the verifier to GitHub API, raw sources and the public origin. No public health endpoint discloses rooms.
5. Set the repository Actions variable WAA_DEPLOY_ORIGIN to that same HTTPS origin. Protect main, review workflows and restrict repository write access. Only after installation, copy hosted-deploy.yml.in verbatim to .github/workflows/hosted-deploy.yml and merge via reviewed PR. Pin updates require a new operator review and separate trust-file installation. CI and Hosted must both pass on the exact push. The publishing job has no repository checkout. It signs the build, submits it and waits for the actual result. See [public verification](../../hosted/README.md#公開版を照合する) for independent reproduction, GitHub attestation and live byte comparison.

## AI registration assets

Install the reviewed asset inspector in both operator directories before publishing the first build that offers AI registration. Follow the maintenance and rollback steps below, retaining the matching activator in each pair. The inspector rebuilds `/SKILL.md` and `/llms.txt` from the two templates in the signed `guide.html`, the deployment origin and the digest of the published client. Both templates must be present exactly once. Earlier builds without either template keep their original manifest. Compare the old and new inspectors on the running build before the switch and compare the new inspector against the staged application's manifest. No change to the service identity, trust files or workflow is required.

## Upgrading an existing operator

| Running application | Existing operator | Operator requiring proof |
| --- | --- | --- |
| Count only | Use only for the signed application upgrade below | A different archive is rejected before the old process stops |
| Gate proof | Empty legacy checking files still block mutations | The running process and the candidate must each prove the gate |
| Standalone, outside the managed layout | No operator needed | No operator needed |

1. Upgrade the application first using the previous complete operator with all signature, workflow, tip and asset checks intact. Independently exclude client writes for this first transition until the live bytes and result are verified. The previous operator lacks durable ordering and proof. Do not use an unsigned substitute or replay a submission. A same-byte provenance update does not test the gate.
2. Confirm the active signed application supports the proof. Check the actual service identity, working directory and encrypted mount. Require WAA_DB=/var/lib/waa-hosted/open/state/service.sqlite and the two exact paths above. The application must see the same real /var/lib/waa-publish directory and readable markers as the operator, and be able to replace rooms.json privately. A managed launch with inconsistent paths fails before opening SQLite. Standalone users outside those paths need no new configuration.
3. Pause submission intake (waa-receiver.service), then stop automatic activation (waa-activate.path). Wait for waa-activate.service to finish. Quiesce the independent check hook too. Confirm no pending request, drain, drain.checking or switch.json and reconcile the most recent result with the live release. If any work is outstanding, resolve it with its original operator before replacing files. Keep these processes stopped across the maintenance window, including any restart.
4. From an independently reviewed operator checkout, compare both old pairs and retain them separately. Replace inspect_release.py and activate.py together in each of /opt/waa-deploy and /opt/waa-check, root-owned root group, 0644 in 0755 directories. Verify all four hashes before restarting anything. Do not run install.sh for this replacement as it starts services. Leave entry points, units, trust material and identities unchanged. The deploy unit invokes /usr/bin/python3 -IB /opt/waa-deploy/entry.py activate. The check launcher invokes /usr/bin/python3 -IB /opt/waa-check/hook.py and imports the unpacker independently. A new activator cannot import the old helper. A new helper rejects a legacy count request. An old checker pair can still unpack and cannot establish deployment readiness.
5. Only before any job runs, with unchanged pointers, no pending work and no switch state, can a failed file replacement be undone by restoring both previous pairs and verifying them while stopped. Otherwise keep intake and triggers stopped, preserve the current database and investigate. Never run an older activator on a new journal. Verify the checker separately, start the path watcher with the queue still empty and confirm it remains idle before reopening submission intake. Keep client traffic separate from deployment intake.

Each observation binds the two configured paths, a fresh challenge and the checking phase to the existing private room count. This tests service visibility and freshness, not honesty of compromised application code. Missing or stale proof before switch aborts the update. Uncertain startup or final proof with a restore pending stops the service and keeps the write barrier for investigation. Recovery requires a matching barrier and a confirmed closed phase. The journal removal is synced before writes can resume. If the directory sync fails, resolve storage issues with the same operator before resuming. Never infer a need for snapshot recovery solely from a missing result.

## Operation and failure handling

The ingress authenticates GitHub OIDC, consumes each token once and can only enqueue bytes. Every status read requires a fresh token. A path unit invokes the fixed root-owned installer, which takes a bounded snapshot. A separate unprivileged identity verifies the bundle, run, owner and repository IDs, workflow bytes, main head, checks and artifact digest. It extracts only regular files and directories. The installer copies through no-follow descriptors into a new root-owned tree, checks the file set and hashes, and never imports application code. The service manager runs the application as waa-hosted. A compromised repository with a reviewed workflow can still ship harmful application code. Protect the repository, verifier and operator accounts accordingly.

A different archive stops new rooms and waits up to 3700 seconds for a fresh zero count. A stale count or superseded run fails closed. The installer blocks mutations during cutover, stops the service, takes a checked SQLite backup under the app UID, changes the symlink, starts the service and compares local and public assets. Existing login sessions in memory end on restart. The same archive from a new commit or a new attempt must pass all evidence and tree checks. Only provenance and download pointers change in that case, without stopping rooms. A result is recorded by run and attempt. Anonymous GitHub API rate limits, connectivity issues and stale workflow pins can fail deployment. After submission, reconcile the installed release and recorded result before considering further changes. Never replay an old upload.

Use journalctl -u waa-activate.service and systemctl status waa-activate.path for diagnostics. During an interrupted switch, /var/lib/waa-publish/switch.json records the previous release, backup and publication pointers. The path unit triggers rollback on restart. If rollback itself fails, keep writes blocked, fix the cause (including mount and free space), check for a queued request and start waa-activate.service to recover. Do not remove transaction files by hand. If power failed before a result was recorded, inspect the live manifest before retrying. After each successful activation, the installer automatically prunes unreferenced older directories in /opt/waa-hosted/releases and /var/lib/waa-publish/archives under /var/lib/waa-publish/lock, always retaining the active current targets and up to 5 recent successful generations (`RETENTION = 5`). Failed activations never prune, and /var/lib/waa-publish/results and encrypted SQLite deployment-backups are not deleted by release pruning. Operators can run `/usr/bin/python3 -IB /opt/waa-deploy/entry.py prune` directly under the same lock when no deployment request, drain or switch transaction is active. Monitor disk usage and archive or retire encrypted snapshots separately under an approved retention policy. The restore path is for a failed switch with writes blocked. After clients have resumed writing, restoring a snapshot would lose later data.

Before cutover, verify the exact drain path and visibility from the running application, the encrypted mount, backup capacity and a fresh zero room count. Keep the existing service UID, database, audit key and origin. Close old tabs, which can retain a cached identity. Sign in again, issue new invitations and replace unused Bot pairing codes. Registered Bots and saved permission limits survive the restart. New connections still require approval.

The write barrier is drain.checking. The initial drain alone does not block account changes. Automatic snapshot recovery requires an outstanding switch.json with restore enabled while writes are blocked. The installer removes that record before lifting the barrier. A failure writing the result or reading status after reopening does not justify restoring a snapshot. If write exclusion is uncertain, stop accepting writes, preserve the latest database and WAL, and investigate before allowing recovery. A stale restore can revive revoked keys or deleted accounts. Keep guest access disabled and use a compatible forward fix. A missing status alone cannot establish whether the switch took effect.

For an isolated recovery drill run /usr/bin/python3 -B -m unittest -v test_deploy.Deployment.test_rollback_and_wal. It injects a failure during external verification after mutating a disposable SQLite database, then checks the original table, quick_check, symlink, stop/start sequence and removal of the gates. Systemd and network calls are simulated. No production test endpoint is provided.

### 固定2社だけの OAuth メタデータ検証（任意・未公開）

リモート MCP は既定で無効です。審査完了前に公開しないでください。
[登録の仕様](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
と [ChatGPT の公開クライアント方式](https://developers.openai.com/plugins/build/auth)
に基づく、固定2件の制限付き実装です。任意のクライアントを登録する機能はありません。

- 取得元は https://chatgpt.com/oauth/client.json と https://claude.ai/oauth/mcp-oauth-client-metadata
  に固定しています。実行する場合は運用者が別の非特権 UID で、独立して確認した cache_clients.py を
  `python3 -I cache_clients.py /path/to/dedicated-cache` で手動実行します。サービスはこの処理を実行しません。
  既存データのない専用ディレクトリを用意してください。取得担当だけが書き込めるようにし、
  アプリには読み取りのみ許可します。更新は既存の clients.json を最初に無効化します。
- 取得時は両方の公式ホストに対し固定の HTTPS GET を実施します。利用者のリクエストに応じて実行せず、
  利用者、接続時刻、Cookie、認証情報、任意の URL を渡しません。利用者セッションとは無関係に運用者が
  設けた検証時間に実施してください。取得元には取得担当の送信元 IP と実行時刻が見えます。
  外向きの通信は公開 IPv4 への TLS のみで、名前解決した同じアドレスに接続しホスト名を検証します。
  転送、追加の URL 取得、プロキシ、IPv6 や自動更新は行いません。
- 両方の応答の ID、名称、コールバック、認可コード方式、公開クライアント none を照合します。
  ChatGPT の private_key_jwt 優先設定では none が代替方式に明記されている場合だけ許可します。
  refresh や署名方式は提供しません。Date と Age を考慮し、短い方の max-age と300秒を上限とします。
  Linux のアプリ設定は `WAA_REMOTE_MCP=1`、`WAA_CIMD_FILE=/path/to/dedicated-cache/clients.json`、
  `WAA_CIMD_UID`（取得専用ユーザーの数値 UID）の3点です。キャッシュ設定が片方だけの場合は連携を停止します。
  アプリ、取得担当、配備担当には別々の非特権 UID を使い、特権や書込 ACL を与えません。
  管理者がローカルディスクに取得担当所有の専用ディレクトリ（0755）を用意します。
  上位はすべて root 所有とし、専用ディレクトリを含めグループ・その他の書込は禁止です。
  パスはシンボリックリンクを含まない絶対パス、ファイルは取得担当所有、0444、リンク数1に限ります。
  取得担当自体と管理者は信頼境界内です。アプリは UID の専用利用までは判定できません。
  期限切れ、取得失敗、片方の不一致、書込可能なファイルでは CIMD を宣言せず連携を拒否します。
  同じ秒の取得でも毎回新しい世代になります。更新で元の申請、承認、トークン、未読の抜粋や下書きが失効します。
  旧形式のファイルは使えません。更新は進行中を避け、再開時には新しい認可を行ってください。
  既に渡した内容は回収できません。
- キャッシュの設定自体がない場合だけ従来の固定登録です。事前登録できないサービスでは利用できません。
  試験は合成データを使う `python3 -B -m unittest test_cache_clients` と hosted/ の
  `node --test remote-test.mjs` です。実アプリのサインインや利用可否は未確認です。
  この運用補助スクリプトはアプリ配布物にも配備検証プログラムにも含めません。
