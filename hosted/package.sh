#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p dist
tmp=$(mktemp -d "$PWD/dist/stage-XXXXXXXX")
stage="$tmp/root"
mkdir "$stage"
trap 'rm -rf "$tmp"' EXIT
cp public-build.mjs verify.html README.md SECURITY.md server.mjs admin.mjs admin.css download.mjs rooms.mjs contacts.mjs client.mjs channel.js vault.js app.js index.html guide.html style.css watch-share.png package.json package-lock.json service.env.example waa-hosted.service "$stage/"
mkdir "$stage/fonts"
cp fonts/Geist-Variable.woff2 fonts/GeistMono-Variable.woff2 fonts/OFL.txt "$stage/fonts/"
(cd "$stage" && npm ci --omit=dev --ignore-scripts --no-fund --no-audit)
archive=node-v22.24.0-linux-x64.tar.xz
curl -fsSL --proto "=https" --proto-redir "=https" "https://nodejs.org/dist/v22.24.0/$archive" -o "dist/$archive"
echo "d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2  dist/$archive" | sha256sum -c -
tar -xJf "dist/$archive" -C "$stage" --strip-components=1 node-v22.24.0-linux-x64/bin/node node-v22.24.0-linux-x64/LICENSE
mv "$stage/LICENSE" "$stage/NODE-LICENSE"
rm -f "$stage/node_modules/.package-lock.json"
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/bin/node"

unset TAR_OPTIONS GZIP
export LC_ALL=C
tar --format=gnu --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -cf "$stage.tar" -C "$stage" .
gzip -n -6 -c "$stage.tar" >dist/waa-hosted.tar.gz
sha256sum dist/waa-hosted.tar.gz
