#!/bin/sh
# Run only from an independently reviewed operator bundle in a root-owned directory.
set -eu
umask 022
cd "$(dirname "$0")"
test "$(id -u)" = 0
test "$#" = 1
/usr/bin/python3 -IB -c 'import re, sys, jwt, cryptography; assert re.fullmatch(r"https://[a-z0-9.-]+", sys.argv[1])' "$1"
test -x /opt/waa-tools/gh
test -s /etc/waa-deploy/trusted-root.jsonl
test -L /opt/waa-hosted/current
test -s /opt/waa-hosted/current/waa-build.json
test ! -e /var/lib/waa-publish/switch.json
test ! -e /var/lib/waa-publish/drain
if systemctl is-active --quiet waa-activate.service || systemctl is-active --quiet waa-activate.path; then
  echo "Wait for any activation and stop the watch before updating." >&2
  exit 1
fi
for user in waa-verify waa-receiver; do
  if ! id "$user" >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
  fi
  test "$(id -gn "$user")" = "$user"
  test "$(id -Gn "$user")" = "$user"
done
install -d -o root -g root -m 0755 /opt/waa-deploy /etc/waa-deploy /var/lib/waa-publish /var/lib/waa-publish/results /var/lib/waa-publish/archives
install -m 0644 policy.py activate.py entry.py receiver.py inspect_release.py /opt/waa-deploy/
install -m 0644 hosted-deploy.yml.in /etc/waa-deploy/trusted-workflow.yml
printf '%s\n' "$1" > /etc/waa-deploy/origin
chmod 0644 /etc/waa-deploy/origin
runuser -u waa-verify -- test -r /etc/waa-deploy/trusted-root.jsonl
runuser -u waa-verify -- test -x /opt/waa-tools/gh
runuser -u waa-verify -- test -r /opt/waa-hosted/current/waa-build.json
runuser -u waa-hosted -- test -r /var/lib/waa-hosted/open/state/service.sqlite
runuser -u waa-verify -- /usr/bin/python3 -IB /opt/waa-deploy/entry.py local "$(readlink -f /opt/waa-hosted/current)"
install -m 0644 waa-activate.path waa-activate.service waa-receiver.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable waa-receiver.service waa-activate.path
systemctl restart waa-receiver.service
systemctl start waa-activate.path
