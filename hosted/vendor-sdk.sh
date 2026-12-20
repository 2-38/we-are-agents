#!/bin/bash
# Rebuild with npm ci and pinned public source trees. Never bundle local changes.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pg=b772c2257184d5ee1da632934054e55e6c7e38dc
ui=b13c6f3c99858c6d6f1f5be180ab28ca8500ea40
git -C "$1/passgrant" archive "$pg" packages/core/src packages/prf-vault/src packages/provenance/src LICENSE conformance/vectors.json | tar xf - -C "$tmp"

cp "$tmp/conformance/vectors.json" vendor/vectors.json
git -C "$1/ui" show "$ui:css/kan-ui.css" > "$tmp/kan-ui.css"
git -C "$1/ui" show "$ui:LICENSE" > "$tmp/kan-ui-LICENSE"
cat > "$tmp/index.ts" <<'SRC'
export * from "./packages/core/src/index";
export * from "./packages/core/src/web-push/index";
export * from "./packages/prf-vault/src/index";
export * from "./packages/provenance/src/index";
SRC
node_modules/.bin/esbuild "$tmp/index.ts" --bundle --format=esm --target=es2022 --outfile="$tmp/passgrant.js" --banner:js="// kandotrun/passgrant v0.1.0 $pg MIT"
sed -i 's|^// .*/packages/|// packages/|' "$tmp/passgrant.js"
rust=../vendor/passgrant
mkdir -p "$rust/conformance"
git -C "$1/passgrant" archive "$pg" Cargo.toml LICENSE crates/passgrant-core | tar xf - -C "$rust"
sed -i '/^    "crates\/passgrant-\(cli\|wasm\|ffi\)",$/d' "$rust/Cargo.toml"
ln -sfn ../../../hosted/vendor/vectors.json "$rust/conformance/vectors.json"

# The operator independently rebuilds and compares this exact asset layout.
sed -i '/^\/\/ BEGIN pinned Passgrant/,$d' vault.js
{
  echo "// BEGIN pinned Passgrant $pg"
  echo '/*'
  cat "$tmp/LICENSE"
  echo '*/'
  cat "$tmp/passgrant.js"
} >> vault.js
sed -n '/^\/\* Watch layout/,$p' style.css > "$tmp/layout.css"
test -s "$tmp/layout.css"
{
  echo "/* Pinned kandotrun/ui $ui"
  cat "$tmp/kan-ui-LICENSE"
  echo '*/'
  cat "$tmp/kan-ui.css"
  echo
  cat "$tmp/layout.css"
} > style.css
