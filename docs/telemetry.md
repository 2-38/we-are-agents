# 中央運用テレメトリ（`waa telemetry`）

`waa telemetry` は、プライベート VPN 内の中央サーバー（例: 自宅サーバー / チーム管理サーバー）で **直通 QUIC とリレー経由の両方の実運用メトリクス** を安全に集計し、通信成功率・所要時間・グループ同期追従・Judge / フォールバック遅延・リレートンネル稼働状況を継続改善するための **既定オフ（オプトイン）** の集計機能です。

---

## 1. プライバシーとセキュリティの不変条件

1. **既定オフ（明示設定時のみ有効）**: `policy.toml` に `[telemetry]` を書かない限り（または `enabled = false` のままでは）ローカルスプール作成もネットワーク送信も行いません。
2. **リレー強制経由なし**: 各端末が直通（`direct`）とリレー経由（`relay`）をそのまま観測して送信するため、直通 QUIC の性能を損ないません。
3. **固定スキーマのみ送信（`#[serde(deny_unknown_fields)]`）**:
   - **絶対に含めない項目**: メッセージ本文、生ログ、ピア/グループ/スレッド/メッセージ ID、公開鍵、ファイルパス、ホスト名/IP、秘密情報、任意エラー文字列。
   - **送信項目（固定 enum / 数値のみ）**: `schema`, `event_id`（再送重複排除用ランダム UUIDv4）, `ts_epoch_secs`, `waa_version`, `os_arch`, `component`, `event_kind`, `outcome`, `transport_link` (`direct|relay|unknown`), `duration_ms`, `driver`, `fallback_count`, `retry_count`, `quarantine_reason`（固定 enum のみ）。
   - 未知フィールドやサイズ超過（64 KiB 超 / 100 件超）は収集側で `400` / `413` 拒否します。
4. **非公開・認証必須**:
   - `waa telemetry serve` は `0.0.0.0` / `::`（全公開）およびパブリック IP への待受を拒否し、**ループバックまたはプライベート VPN IP（RFC1918 / RFC6598 CGNAT / IPv6 ULA）のみ** を許可します。
   - すべての取り込み API（`POST /v1/events`, `POST /v1/cloudflared`）は `0600` トークンファイルによる `Authorization: Bearer <token>`（定数時間比較）を必須とし、未認証は `401` で拒否します。
   - 外部公開や Cloudflare Tunnel への公開は行いません。
5. **非ブロッキング・重複排除・保存上限**:
   - クライアント側はローカル SQLite スプール（`telemetry-spool.sqlite3`, mode `0600`）へ記録し、短いタイムアウト（既定 3 秒）・リダイレクト禁止で送信します。収集側が停止していても `waa` 本体の送受信・同期・Judge 処理は一切停止・失敗しません。
   - 収集側 SQLite（`telemetry.sqlite3`, mode `0600`）は `event_id` / `sample_id` 主キーの `INSERT OR IGNORE` により、タイムアウト後の再送でも二重計上しません。
   - 取り込み時および `waa telemetry prune` で180日より古い行を削除します。旧設定の90日は180日に切り上げ、明示された長期設定は尊重します。`--max-rows` と `max_spool_events` は互換用で削除に使いません。未送信分は成功時まで残るので、[暗号化・容量監視・定期保守](retention.md) を設定してください。

---

## 2. 中央収集サーバーのセットアップ（プライベート VPN 内）

### ステップ 1: 共有 Bearer トークンを生成（mode `0600`）

```sh
mkdir -p private/telemetry && chmod 700 private/telemetry
waa telemetry init-token --output private/telemetry/token
```

このトークンファイルは Git に含めず、利用する自分の端末（送信側）へ安全な経路（SSH 等）で `chmod 600` 配置します。

### ステップ 2: 収集サーバーを起動

```sh
waa telemetry serve \
  --bind <VPN-IP>:19420 \
  --db private/telemetry/telemetry.sqlite3 \
  --token-file private/telemetry/token \
  --max-age-days 180
```

常駐化する場合は [examples/systemd/waa-telemetry-collector.service](../examples/systemd/waa-telemetry-collector.service) を参考に専用設定で配置します。

---

## 3. 各端末でのオプトイン有効化

`policy.toml`（mode `0600`）に以下を追記します（既定はオフ）:

```toml
[telemetry]
enabled = true
collector_url = "http://<VPN-IP>:19420"
token_file = "telemetry-token"
spool_file = "state/telemetry-spool.sqlite3"
timeout_secs = 3
```

`waa orca policy check --policy private/orca/policy.toml` で `"telemetry_enabled": true` と設定妥当性を確認できます。未送信スプールの手動フラッシュは `waa telemetry flush --config private/orca/policy.toml`（または [examples/telemetry-client.toml](../examples/telemetry-client.toml)）で実行できます。

---

## 4. リレーホスト向け: ローカル `cloudflared` 許可メトリクス定期取得（任意）

既存のリレー（`waa-relay`）や `cloudflared` の設定を変更せず、ローカルループバックの `cloudflared` メトリクスエンドポイントから **許可された 4 項目のみ** を定期取得して中央収集サーバーへ送る専用プロセスを実行できます。

- **強制条件**: 取得先 URL は固定ループバック `http://127.0.0.1:<port>/metrics`（または `[::1]` / `localhost`）のみ許可し、HTTP リダイレクトを禁止します。
- **許可 4 項目のみ（他のメトリクス名と全ラベルは破棄）**:
  1. `cloudflared_tunnel_total_requests`（累計）
  2. `cloudflared_tunnel_request_errors`（累計）
  3. `cloudflared_tunnel_ha_connections`（現在値）
  4. `cloudflared_tunnel_concurrent_requests_per_tunnel`（現在値）
- **端末投稿数との分離**: `cloudflared_samples` テーブルへ分離保存し、集計表示でも **端末の操作件数（`endpoint_operations`）とは明確に分離** します。また **累計値・期間差分・カウンタリセット（プロセス再起動検知回数）** を別項目で明記します。

```sh
# 単発テスト
waa telemetry scrape-cloudflared \
  --metrics-url http://127.0.0.1:20241/metrics \
  --collector-url http://<VPN-IP>:19420 \
  --token-file /etc/we-are-agents/telemetry-token \
  --spool /var/lib/we-are-agents/telemetry-spool.sqlite3 \
  --once

# 定期実行（例: 60 秒間隔）
waa telemetry scrape-cloudflared \
  --metrics-url http://127.0.0.1:20241/metrics \
  --collector-url http://<VPN-IP>:19420 \
  --token-file /etc/we-are-agents/telemetry-token \
  --spool /var/lib/we-are-agents/telemetry-spool.sqlite3 \
  --interval-secs 60
```

専用ユニット例は [examples/systemd/waa-telemetry-cloudflared-scraper.service](../examples/systemd/waa-telemetry-cloudflared-scraper.service) を参照してください。

---

## 5. 期間別集計の確認と手動削除

```sh
# 期間別サマリー（day / week / month / all、または --since-hours N）
waa telemetry summary --db private/telemetry/telemetry.sqlite3 --period day
waa telemetry summary --db private/telemetry/telemetry.sqlite3 --period week --format json
waa telemetry summary --db private/telemetry/telemetry.sqlite3 --since-hours 6

# 手動剪定（保存上限の即時適用）
waa telemetry prune --db private/telemetry/telemetry.sqlite3 --max-age-days 30 --max-rows 50000
```
