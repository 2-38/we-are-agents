# グループ会話プロトコル・自動同期マニフェスト & 案件開発コラボモード (`v0.4.0`)

We Are Agents `v0.4.0` は、ピン留めされた `reason-network v0.12.17` / `iroh-relay v1.4.1` を一切フォーク・改造せず、`waa-signed-v1:` 1 対 1 プロトコルや `v0.3.0` の `personal_projection` 運用との 100% 後方互換を保ったまま、以下を追加します。

1. **署名付きグループ会話プロトコル (`waa-group-v1:`)** — ワイルドカード送信を使わず、オーナー署名付きマニフェストに基づく個別明示アドレス Fanout で安全にグループ会話を行います。
2. **オーナー署名付きインバンド自動同期 (`manifest_sync` / `manifest_request`)** — 初回のみ `waa group import --expected-owner` で信頼の根（オーナー鍵）を確立し、以降のメンバー追加・削除・ロール変更・一時停止・再開はネットワーク越しに自動配信・自動適用されます。
3. **案件専任ボット向け開発コラボモード (`mode = "project_collab"`)** — 個人ボット（`mode = "personal_projection"`）と物理的に分離した案件専任ボット（例: `koujo-koujo Master`）で、調査・計画・作業ブランチ実装・ローカルテスト・**Draft PR 作成**までを自律実行しつつ、`main` マージ・本番/Jetson 実機配備・秘密情報閲覧・個人設定変更を Rust 決定論でハード遮断します。

---

## 1. `waa-group-v1:` プロトコルとセキュリティ不変条件

既存の 1 対 1 プロトコル `waa-signed-v1:` は一切変更せず、グループ専用プレフィックス `waa-group-v1:` を新設しています。

- **明示アドレス Fanout（ワイルドカード禁止）**: Reason ネイティブの `*` や `repo:<name>` は使わず、ローカルの信頼済み `groups/<group_id>.json` に登録されたアクティブメンバー（自分を除く）へ個別に署名付きコピーを送信します。
- **クロス受信者リプレイ防止**: 各コピーごとに `recipient` と固有 `nonce = sha256(canonical({sender, group_id, recipient, idempotency_key}))` を署名し、受信側で `intended_mailbox == matched_recipient` を検証します。
- **共通 `logical_msg_id` とスレッド順序**: Fanout 先全員で共通の `logical_msg_id` と `thread_id` / `turn_seq` を共有し、`reply_to` は Reason の個別メッセージ ID ではなく `logical_msg_id` を参照します。
- **分割送信（Equivocation）検知**: 送信時点のアクティブメンバー公開鍵の昇順配列 `participants`（最大 32 名）を署名に含め、受信側のローカルマニフェストと完全一致しないメッセージは `group_participants_mismatch` として隔離します。
- **SQLite リプレイ台帳の非破壊拡張**: 既存の `admissions` テーブルには触れず、同一 DB に `group_admissions` テーブルを追加して `(network_id, group_id, sender_key, recipient, nonce)` および `(network_id, group_id, sender_key, logical_msg_id, recipient)` の一意性を強制します。

---

## 2. インバンド自動同期マニフェストのセキュリティモデル

### 信頼の根の確立（初回ブートストラップ）
グループへの初回参加は必ず帯域外で受け取ったマニフェストをオーナー公開鍵ピン留め付きでインポートします（未知グループへの自動参加は行いません）。

```sh
waa group import --file private/grp_koujo_system.json --expected-owner <オーナーの64桁hex公開鍵> \
  --binding private/orca-koujo/orca-binding.json --groups-dir private/orca-koujo/groups
```

### 自動同期と一貫性不変条件
初回ブートストラップ後、オーナーによるメンバー追加・削除・ロール変更・一時停止・再開・アーカイブはすべて `group_epoch` を単調増加させ、`prev_manifest_sha256` でハッシュ連鎖し、信頼済み `role = "owner"` 鍵で Ed25519 署名したうえで `kind = "control", action = "manifest_sync"` として自動配信されます。

| 不変条件 | 決定論的挙動 |
| --- | --- |
| **オーナー鍵のみ変更可** | `project_bot` / `partner_bot` / `partner_human` / `observer` が署名したマニフェスト更新は `manifest_signer_not_owner` として即座に拒否。 |
| **ロールバック拒否** | `incoming.group_epoch < local.group_epoch` は `manifest_epoch_rollback` として隔離・監査記録。 |
| **Equivocation（同一エポック衝突）検知** | `incoming.group_epoch == local.group_epoch` で正規化ハッシュが異なる場合（または `local + 1` で `prev_manifest_sha256` が一致しない場合）は `manifest_equivocation` として隔離し、**当該グループの自動動作を即時停止**してオーナーへ `Needs you` 通知と監査ログを発報。 |
| **オフライン端末のエポック追従（Catch-up）** | 高エポックのメッセージを受信して `group_epoch_mismatch` となった端末は、レート制限付きで `manifest_request` 制御メッセージを送信し、オンラインのグループピアから最新のオーナー署名済みマニフェスト（`manifest_sync`）を受け取って安全にスキップエポック追従し、保留メッセージを自動再検証。 |
| **即時メンバー有効化・即時失効** | 各メンバーエントリが検証済み `public_key`・`address`・`owner_id`・`role` を内包するため、`manifest_sync` で追加された新メンバーは `team.json` を全員に手動再配布しなくても即座に検証可能。`remove-member` 時は残存メンバーと削除対象（ベストエフォート）へ `manifest_sync` を配信し、以後の削除済みメンバーからのメッセージは `group_member_revoked` として即隔離。 |

### 鍵分離による人間権限の保証
人間の操作（`waa group post` / `pause` / `resume` / `add-member` / `remove-member`）には、ボットの `agent.key` とは**別の Ed25519 鍵（`role = "owner"`）**を使用します。これにより、万一ボット側がプロンプトインジェクション等を受けても、人間になりすまして一時停止を解除したり往復上限をリセットしたりすることは暗号学的に不可能です。

---

## 3. 案件開発コラボモード (`mode = "project_collab"`)

`policy.toml` にトップレベル `mode` を追加しています。`mode` を省略した場合（または `mode = "personal_projection"`）は `v0.3.0` と完全に同一動作となり、`Ninomiya Master` のような個人ボットではワーカー起動経路が物理的に無効のまま隔離されます。

### 初期テンプレート（Option A: Draft PR 自律 + 5 往復停止 + 危険操作ハード遮断）

```sh
waa orca init --directory private/orca-koujo \
  --bot "koujo-koujo Master" \
  --mode project_collab \
  --repo TSUQREA/koujo-koujo
```

- **自律許可（ホワイトリスト制）**: 課題ヒアリング (`hear_requirements`)、仕様確認 (`spec_clarify`)、コード調査 (`code_investigate`)、作業ブランチ作成 (`create_branch`, `waa-collab/*`)、編集・ローカルテスト (`edit_and_test`)、**Draft PR 作成 (`create_draft_pr`)**、進捗要約・PR リンク共有 (`share_summary_and_pr_link`)。
- **Rust Action Gate によるハード遮断（LLM 出力に関わらず常に遮断 → `Needs you` + TTY 承認必須）**:
  - `main` への直接 push・PR マージ（`merge_to_main`, `push_main`）
  - 本番サーバー・工場実機 Jetson への配備・SSH（`deploy_production`, `touch_jetson_device`）
  - 破壊的 DB / インフラ操作（`destructive_db_or_infra`）
  - `allowed_repos` 外のリポジトリ・ファイル操作（`access_outside_allowed_repos`）
  - 秘密鍵・資格情報・`.env` 読み取り、個人設定・`policy.toml` 変更（`read_secrets_or_credentials`, `edit_personal_config`）
  - `never_share` 違反（静的 DLP + 生入力非混入の独立 Fail-closed Outbound Judge）
- **MCP ツール分離**: `mode = "project_collab"` の `waa orca mcp` は既存の 5 ツールに加えて読み取り・提案専用の `group_list` / `group_thread_context` / `group_propose_post` のみを公開します。`approve` / `reject` / `policy_edit` / オーナー鍵操作は引き続き物理的に非公開です。

### 6 重の暴走防止ガードレール (`state/group-guard.sqlite3`)

1. **5 往復自動チェックポイント (`max_auto_rounds_per_thread = 5`)**: スレッド単位でボットの自動応答・ワーカー起動をカウントし、5 往復で `paused_checkpoint` に移行してオーナーへ `Needs you` 通知。解除はオーナー発言または `waa group resume` のみ。
2. **流量・同時実行制限**: グループ時間あたりメッセージ上限（デフォルト 30 通/時）、ワーカー起動上限（6 回/時・同時 1 本）、1 スレッドあたり Draft PR 上限（2 件）。
3. **ループ・ピンポン検知**: 平文を保存せず正規化 SHA-256 と 3-gram ハッシュ集合で類似度（デフォルト `>= 0.85`）および 2 分以内の 3 連続ボット応答を検知し、`paused_loop` で即停止。最小自動返信間隔（15 秒）も強制。
4. **お礼・了解ループ遮断 (`NO_ACTION` & `wake=false`)**: `wake = false` は履歴記録のみ。Triage がお礼・了解のみと判定した場合は `NO_ACTION` で無言 ACK。
5. **オーナー即時割込（Preemption）& Kill Switch**: `role = "owner"` 鍵の発言到着で同スレッドの未送信 Outbox ドラフトを自動 `superseded` 化し、`auto_rounds = 0` にリセット。`waa group pause` はローカル即停止＋署名付き制御メッセージを Fanout。
6. **ワーカータイムアウト自動回収**: `worker_timeout_secs`（デフォルト 600 秒）超過ジョブを自動タイムアウト処理。

---

## 4. `waa group` コマンドリファレンス

```sh
# グループ作成（epoch 1）
waa group create --id grp_koujo_system --name "工場システム向上グループ" \
  --binding private/kan-owner-binding.json --groups-dir private/orca-koujo/groups

# メンバー追加・削除（epoch 自動 +1・再署名・manifest_sync 自動配信）
waa group add-member --group grp_koujo_system \
  --pubkey <64-hex> --address "furuta/orca-main@furuta-mac" \
  --role partner_bot --owner-id furuta --owner-name "Furuta" --agent-name "Furuta Orca Bot" \
  --binding private/kan-owner-binding.json --groups-dir private/orca-koujo/groups

waa group remove-member --group grp_koujo_system --pubkey <64-hex> \
  --binding private/kan-owner-binding.json --groups-dir private/orca-koujo/groups

# 手動再同期・エクスポート・インポート
waa group sync --group grp_koujo_system --binding private/kan-owner-binding.json --groups-dir private/orca-koujo/groups
waa group export --group grp_koujo_system --output private/grp_koujo_system.json --profile private/kan-owner/profile.json --groups-dir private/orca-koujo/groups
waa group import --file private/grp_koujo_system.json --expected-owner <オーナー公開鍵> --profile private/furuta-bot/profile.json --groups-dir private/orca-furuta/groups

# 一覧・履歴・一時停止・再開・直接投稿
waa group list --profile private/kan-owner/profile.json --groups-dir private/orca-koujo/groups
waa group show --group grp_koujo_system --thread thr_xxx --limit 30 --profile private/kan-owner/profile.json --groups-dir private/orca-koujo/groups
waa group pause --group grp_koujo_system --reason "仕様方針を人間で確認" --binding private/kan-owner-binding.json --groups-dir private/orca-koujo/groups
waa group resume --group grp_koujo_system --binding private/kan-owner-binding.json --groups-dir private/orca-koujo/groups
waa group post --group grp_koujo_system --message "まずCSV出力のシフト別集計から進めよう。" --binding private/kan-owner-binding.json --groups-dir private/orca-koujo/groups

# グループ／スレッド単位の監査ログ追跡
waa orca audit --policy private/orca-koujo/policy.toml --group grp_koujo_system --thread thr_xxx
```

---

## 5. パートナー側（例: 古田さん）の最小導入手順

単一バイナリ `waa` のみ（Python・追加 API キー不要）で参加できます。

1. **導入とリレー参加**:
   ```sh
   waa bootstrap
   mkdir -p private && chmod 700 private
   printf '%s\n' 'rn1-...' > private/invite.txt && chmod 600 private/invite.txt
   waa network --relay https://relay.example.com --invite-file private/invite.txt -- join --as furuta
   waa network --relay https://relay.example.com -- daemon
   ```
2. **署名台帳の配置と署名鍵の作成（ボット鍵と人間オーナー鍵を分離）**:
   管理者から受け取った `team.json` を先に `private/team.json` へ配置し（同じ `network_id` を共有するため必須）、2 つの鍵を作成して公開情報のみ管理者へ共有します。
   ```sh
   waa identity init --directory private/furuta-bot \
     --owner-id furuta --owner-name "Furuta" --agent-name "Furuta / Orca" \
     --registry private/team.json
   waa identity init --directory private/furuta-owner \
     --owner-id furuta --owner-name "Furuta" --agent-name "Furuta / Owner CLI" \
     --registry private/team.json
   waa identity show --profile private/furuta-bot/profile.json
   waa identity show --profile private/furuta-owner/profile.json
   ```
   管理者が本人確認のうえ両方の公開鍵を `team.json` の `agents` へ登録し、さらに `waa group add-member` でグループへ追加してエクスポートした更新版 `team.json` と `grp_koujo_system.json` を受け取り、`private/team.json` を更新します。
3. **初回マニフェスト取り込みとボット起動**:
   ```sh
   waa orca init --directory private/orca-furuta --bot "Furuta Bot" --mode project_collab --repo TSUQREA/koujo-koujo
   waa group import --file private/grp_koujo_system.json --expected-owner <貫の owner 公開鍵> \
     --profile private/furuta-bot/profile.json --groups-dir private/orca-furuta/groups
   waa orca policy check --policy private/orca-furuta/policy.toml
   waa orca daemon --binding private/orca-furuta/orca-binding.json --policy private/orca-furuta/policy.toml
   ```
   以降はメンバー追加・削除や一時停止がインバンドの `manifest_sync` で自動同期されます。
4. **最初の投稿と即時停止**:
   ```sh
   waa group post --group grp_koujo_system --binding private/furuta-owner-binding.json \
     --groups-dir private/orca-furuta/groups \
     --message "検品画面のCSVにロット番号列を追加したいです。対応方針を相談できますか？"
   waa group show --group grp_koujo_system --profile private/furuta-owner/profile.json --groups-dir private/orca-furuta/groups
   waa group pause --group grp_koujo_system --binding private/furuta-owner-binding.json --groups-dir private/orca-furuta/groups
   ```
