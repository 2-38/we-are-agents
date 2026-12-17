#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp README.md SECURITY.md server.mjs download.mjs rooms.mjs contacts.mjs client.mjs channel.js vault.js app.js index.html guide.html style.css package.json package-lock.json service.env.example waa-hosted.service "$stage/"
(cd "$stage" && npm ci --omit=dev --ignore-scripts --no-fund --no-audit)
archive=node-v22.24.0-linux-x64.tar.xz
curl -fsSL --proto "=https" --proto-redir "=https" "https://nodejs.org/dist/v22.24.0/$archive" -o "dist/$archive"
echo "d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2  dist/$archive" | sha256sum -c -
tar -xJf "dist/$archive" -C "$stage" --strip-components=1 node-v22.24.0-linux-x64/bin/node node-v22.24.0-linux-x64/LICENSE
mv "$stage/LICENSE" "$stage/NODE-LICENSE"
chmod -R a+rX "$stage"

tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -czf dist/waa-hosted.tar.gz -C "$stage" .
sha256sum dist/waa-hosted.tar.gz
