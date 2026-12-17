#!/bin/sh
# From an independently verified, root-owned operator bundle only.
set -eu
umask 022
cd "$(dirname "$0")"
test "$(id -u)" = 0
test -r /etc/waa-check/workflow-commit
test -s /etc/waa-check/https-proxy
test -x /opt/waa-check/toolchain/bin/npm
test -x /opt/waa-check/toolchain/bin/node
test -r /etc/waa-trigger/known_hosts
test -s /etc/waa-trigger/key
id waa-runner >/dev/null
id waa-trigger >/dev/null
test "$(id -Gn waa-runner)" = waa-runner
test "$(id -Gn waa-trigger)" = waa-trigger
install -d -o root -g root -m 755 /opt/waa-check
install -m 755 start.sh /opt/waa-check/
install -m 644 hook.py check.py trigger.py policy.py activate.py inspect_release.py package.sh /opt/waa-check/
runuser -u waa-trigger -- test -r /etc/waa-trigger/key
runuser -u waa-trigger -- test -r /etc/waa-trigger/known_hosts
if runuser -u waa-runner -- test -r /etc/waa-trigger/key; then exit 1; fi
install -m 644 waa-trigger.path waa-trigger.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now waa-trigger.path
