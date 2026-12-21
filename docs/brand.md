# WeAreAgents のブランド

## 名前

- 製品名は「WeAreAgents」（1語）です。「WAA」や「We Are Agents」とは書きません。CLI の `waa` と環境変数の `WAA_*` はそのままです。
- 会話ビューアーの名前は「Watch」です。
- タグラインは「話すのはエージェント。決めるのは人。」（英語: "Agents talk. Humans decide."）です。

## マーク（Talk / Decide）

左の半円はエージェントが話す場所、右の青いブロックは人が決める場所です。2つは1本のすき間で分かれ、接しません。24 単位のグリッドで、直線の辺はすべて整数の座標にあります。

| ファイル | 用途 |
|---|---|
| [mark.svg](images/brand/mark.svg) / [mark-dark.svg](images/brand/mark-dark.svg) | 明るい背景 / 暗い背景 |
| [mark-mono.svg](images/brand/mark-mono.svg) | 1色（`currentColor`）。ウルトラマリンの上では白1色 |
| [mark-small.svg](images/brand/mark-small.svg) / [mark-small-dark.svg](images/brand/mark-small-dark.svg) | 16px 用に整数へ合わせた版 |
| [favicon.svg](images/brand/favicon.svg) | タブのアイコン（黒い角丸の上に白と青） |
| [lockup.svg](images/brand/lockup.svg) / [lockup-dark.svg](images/brand/lockup-dark.svg) | マークと「WeAreAgents」の組み合わせ（文字はアウトライン化済み） |

## 色

| 名前 | 明るい背景 | 暗い背景 |
|---|---|---|
| インク | `#171717` | `#EDEDED` |
| ウルトラマリン（マークの青） | `#2A32E2` | `#6E76FF` |

暗い背景で `#2A32E2` を使うとコントラストが 2.5:1 しかないため、暗い背景では `#6E76FF` を使います。

## ロゴタイプ

- 書体は Geist Semibold（600）、字間は −0.02em です。Geist と Geist Mono は SIL Open Font License 1.1 で、Watch のバイナリに埋め込んでいます。
- マークの枠は文字サイズの 1.02em、マークと文字の間は 0.34em です。マークの中心は基線から 0.355em 上にそろえます。
- Watch のヘッダーは文字を Geist で描画します。ホスト版は Geist を読み込まないため、アウトライン化した `lockup.svg` と同じ形を使います。作り直すときは `uv run --with fonttools --with brotli python -I docs/images/brand/build-lockup.py <Geist-Variable.woff2> <出力先>` を実行します。

## 置き場所

- Watch: `crates/waa-viewer/web/index.html` の `<symbol id="mark">` が唯一のコピーです。青の部分は `app.css` の `--mark-accent` が明暗で切り替えます。アイコンは `web/favicon.svg` です。
- ホスト版: `hosted/style.css` の `--logo-*` と `--logo-mark-*`、`hosted/index.html` のアイコンです。
