#!/usr/bin/env bash
# Local only. Use an already installed browser, never fetch one during a test.
set -euo pipefail
cd "$(dirname "$0")"
browsers=${PLAYWRIGHT_BROWSERS_PATH:-"$PWD/node_modules/.demo-browsers"}
for tool in bwrap node; do
  command -v "$tool" >/dev/null || { echo "NOT RUN — missing $tool" >&2; exit 1; }
done
if [[ ! -d "$browsers" || ! -d node_modules/playwright ]]; then
  echo 'NOT RUN — prepare Playwright and Chromium first (DEMO.md / DEMO.en.md).' >&2
  exit 1
fi
# Fixed localhost origins matter to passkeys. Give this run its own loopback
# and /tmp, including when the checkout itself lives below the host's /tmp.
echo 'Required: daily ja, daily en, six regressions. No final PASS means incomplete.'
exec bwrap --unshare-net --unshare-pid --die-with-parent \
  --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp \
  --ro-bind "$PWD" /tmp/work --ro-bind "$browsers" /tmp/browsers \
  --ro-bind "$(command -v node)" /tmp/runtime/node \
  --clearenv --setenv PATH /tmp/runtime:/usr/bin:/bin --setenv LANG C.UTF-8 \
  --setenv HOME /tmp/home --setenv TMPDIR /tmp/run \
  --setenv PLAYWRIGHT_BROWSERS_PATH /tmp/browsers --chdir /tmp/work bash -s <<'CHECK'
set -euo pipefail
umask 077
mkdir "$HOME" "$TMPDIR"
trap 'echo "INCOMPLETE — checks without PASS were not completed." >&2' ERR
for lang in ja en; do
  args=(--daily)
  if [[ $lang == en ]]; then args+=(--en); fi
  node demo.mjs "${args[@]}" | tee /tmp/result
  grep -qx "PASS daily $lang" /tmp/result
  test -z "$(find "$TMPDIR" -mindepth 1 -print -quit)"
done
# Keep the suite sequential. Print test titles and counts only, never
# assertion data, Playwright traces, browser errors or request URLs.
node --test --test-concurrency=1 --test-reporter=tap \
  --test-name-pattern='^(large chat lists|offline chat pauses|Watch flags|Watch detects|Watch holds a delayed|Group concurrent)' \
  watch-ui-test.mjs group-test.mjs 2>&1 |
  awk '/^(not )?ok [0-9]+ - / { print }
       /^# (tests|pass|fail|skipped) / { print; n[$2]=$3 }
       END { exit !(n["tests"]==6 && n["pass"]==6 && n["fail"]==0 && n["skipped"]==0) }'
test -z "$(find "$TMPDIR" -mindepth 1 -print -quit)"
echo 'PASS daily ja + en and 6 regressions'
CHECK
