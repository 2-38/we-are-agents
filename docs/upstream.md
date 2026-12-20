# 固定するソフトウェアと出典

| 対象 | バージョン | ライセンス | 用途 |
| --- | --- | --- | --- |
| [iroh](https://github.com/n0-computer/iroh/tree/v1.7.0/iroh) | 1.7.0 | MIT OR Apache-2.0 | WAA に組み込む端末間通信 |
| [iroh-relay](https://github.com/n0-computer/iroh/tree/v1.7.0/iroh-relay) | 1.7.0 | MIT OR Apache-2.0 | 自前の暗号化通信リレー |

Rust の依存は Cargo.lock で固定します。bootstrap が GitHub から取得するバイナリは
iroh-relay だけです。upstream.lock.json の配布元と SHA-256 を確認して展開します。
エージェントがクラウドモデルを使う場合、その接続は別途発生します。

## 旧版の出典

旧版は [Reason Network 0.12.17](https://github.com/reason-machines/reason-network/tree/5872711927788b0d43a8a940ea45f993bc2926bc)
（MIT OR Apache-2.0）の外部バイナリを使用していました。
現行版は独自の [WAA 通信](network.md) を使います。旧バイナリの取得・起動・更新は行いません。
