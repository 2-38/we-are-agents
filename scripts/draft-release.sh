#!/usr/bin/env bash
# Run locally only after approval, using an existing authenticated gh session.
set -euo pipefail
export GH_REPO=kandotrun/we-are-agents
tag=${1:?expected tag}
sha=${2:?expected commit}
run=${3:?expected Actions run ID}
[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ ! $tag =~ ^v0\.[0-4]\. ]]
[[ $sha =~ ^[0-9a-f]{40}$ && $run =~ ^[1-9][0-9]*$ ]]
work=$(mktemp -d)
echo "Review workspace: $work"
cd "$work"
gh api "repos/$GH_REPO/actions/runs/$run" |
  jq -e --arg repo "$GH_REPO" '.repository.full_name==$repo and .head_branch=="main" and
    .event=="workflow_dispatch" and .path==".github/workflows/release.yml" and .conclusion=="success"'
gh run download "$run" -n stable-assets -D assets
(
  cd assets
  for file in release-manifest.json session-manifest.json; do
    jq -e --arg tag "$tag" --arg sha "$sha" --arg repo "$GH_REPO" \
      '.tag==$tag and .source_commit==$sha and .repository==$repo and .version==$tag[1:]' "$file"
  done
  printf '%s\n' release-manifest.json session-manifest.json waa-session.mjs \
    "waa-$tag-"{x86_64,aarch64}-{unknown-linux-musl,apple-darwin}.tar.gz \
    "waa-passgrant-$tag-"{x86_64,aarch64}-{unknown-linux-musl,apple-darwin} |
    LC_ALL=C sort > ../names
  { cat ../names; echo SHA256SUMS; } | LC_ALL=C sort > ../expected
  find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort | diff - ../expected
  while read -r file; do sha256sum "$file"; done < ../names | diff - SHA256SUMS
)
gh api "repos/$GH_REPO/immutable-releases" | jq -e '.enabled == true'
gh api --paginate "repos/$GH_REPO/releases" --jq '.[].tag_name' > existing
if grep -Fxq "$tag" existing; then echo "Existing release or draft" >&2; exit 1; fi
git ls-remote --exit-code --tags "https://github.com/$GH_REPO.git" \
  "refs/tags/$tag" "refs/tags/$tag^{}" > refs
test "$(awk 'END {print $1}' refs)" = "$sha"
gh release create "$tag" assets/* --verify-tag --target "$sha" --draft \
  --title "$tag" --notes "Source $sha. [Changelog](https://github.com/$GH_REPO/blob/$sha/CHANGELOG.md). [Rust team migration](https://github.com/$GH_REPO/blob/$sha/docs/network.md) from pre-0.5.0 requires fresh state and invitations. Preserve old databases, keys and pending queues. Hosted is unaffected."
gh release download "$tag" --dir downloaded
diff -qr assets downloaded
