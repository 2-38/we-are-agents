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
