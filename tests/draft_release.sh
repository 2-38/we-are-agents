#!/usr/bin/env bash
# Mock both remote commands. No tags, network, secrets or GitHub writes.
set -euo pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export TMPDIR=$dir PATH="$dir:$PATH"
export SHA=0123456789012345678901234567890123456789
cat > "$dir/git" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $1 == ls-remote ]]
echo "tag-object refs/tags/v0.5.0"
echo "$SHA refs/tags/v0.5.0^{}"
MOCK
cat > "$dir/gh" <<'MOCK'
#!/usr/bin/env bash
set -eu
case "$1 $2" in
  "api repos/$GH_REPO/actions/runs/42")
    echo '{"repository":{"full_name":"kandotrun/we-are-agents"},"event":"workflow_dispatch","head_branch":"main","path":".github/workflows/release.yml","conclusion":"success"}' ;;
  "run download")
    mkdir assets
    cd assets
    printf '{"tag":"v0.5.0","version":"0.5.0","repository":"%s","source_commit":"%s"}' "$GH_REPO" "$SHA" > release-manifest.json
    cp release-manifest.json session-manifest.json
    touch waa-session.mjs waa-v0.5.0-{aarch64,x86_64}-{apple-darwin,unknown-linux-musl}.tar.gz
    touch waa-passgrant-v0.5.0-{aarch64,x86_64}-{apple-darwin,unknown-linux-musl}
    LC_ALL=C sha256sum * > SHA256SUMS
    if [[ $CASE == corrupt ]]; then echo tampered >> waa-passgrant-v0.5.0-aarch64-apple-darwin; fi ;;
  "api repos/$GH_REPO/immutable-releases")
    if [[ $CASE == disabled ]]; then echo '{"enabled":false}'; else echo '{"enabled":true}'; fi ;;
  "api --paginate")
    if [[ $CASE == duplicate ]]; then echo v0.5.0; fi ;;
  "release create")
    [[ " $* " == *" --draft "* && " $* " == *" --verify-tag "* ]]
    touch "$TMPDIR/created" ;;
  "release download") cp -r assets downloaded ;;
  *) exit 1 ;;
esac
MOCK
chmod +x "$dir/gh" "$dir/git"
for CASE in disabled duplicate corrupt; do
  export CASE
  if bash scripts/draft-release.sh v0.5.0 "$SHA" 42 >/dev/null; then exit 1; fi
  test ! -e "$dir/created"
done
CASE=approved bash scripts/draft-release.sh v0.5.0 "$SHA" 42
test -e "$dir/created"
