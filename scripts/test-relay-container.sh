#!/usr/bin/env bash
# Isolated Docker startup check (no identities, team traffic, or host services).
set -euo pipefail

IMAGE="${1:?usage: $0 <image>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# 1. Verify .dockerignore allowlist excludes local/private files from build context.
TMP_CTX="$(mktemp -d "${TMPDIR:-/tmp}/waa-ctx-XXXXXX")"
cleanup() {
  rm -rf "$TMP_CTX"
  if [ -n "${CONTAINER_ID:-}" ]; then
    docker rm -f "$CONTAINER_ID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

mkdir -p "$TMP_CTX/context/examples" "$TMP_CTX/context/private" "$TMP_CTX/context/.local" "$TMP_CTX/output"
cp "$ROOT/Dockerfile" "$ROOT/.dockerignore" "$ROOT/upstream.lock.json" "$TMP_CTX/context/"
cp "$ROOT/examples/docker-relay.toml" "$TMP_CTX/context/examples/"
printf 'SYNTHETIC EXCLUDED\n' > "$TMP_CTX/context/private/token"
printf 'SYNTHETIC EXCLUDED\n' > "$TMP_CTX/context/.local/state"
printf 'SYNTHETIC EXCLUDED\n' > "$TMP_CTX/context/examples/private-token"

cat > "$TMP_CTX/context.Dockerfile" <<'EOF'
FROM scratch
COPY . /
EOF

docker build --file "$TMP_CTX/context.Dockerfile" --output "type=local,dest=$TMP_CTX/output" "$TMP_CTX/context" >/dev/null
EXPORTED="$(cd "$TMP_CTX/output" && find . -type f | sed 's|^\./||' | sort)"
EXPECTED="$(printf 'Dockerfile\nexamples/docker-relay.toml\nupstream.lock.json')"
if [ "$EXPORTED" != "$EXPECTED" ]; then
  echo "Unexpected Docker build context:" >&2
  echo "$EXPORTED" >&2
  exit 1
fi

# 2. Check pinned iroh-relay version.
EXPECTED_VER="$(grep -A4 '"iroh-relay"' "$ROOT/upstream.lock.json" | grep '"version"' | head -n1 | sed -E 's/.*"v([^"]+)".*/\1/')"
ACTUAL_VER="$(docker run --rm "$IMAGE" --version | tr -d '\r')"
if [ "$ACTUAL_VER" != "iroh-relay $EXPECTED_VER" ]; then
  echo "Expected 'iroh-relay $EXPECTED_VER', got '$ACTUAL_VER'" >&2
  exit 1
fi

# 3. Run hardened read-only non-root container bound strictly to loopback.
CONTAINER_ID="$(docker run -d --read-only --cap-drop ALL --security-opt no-new-privileges:true -p 127.0.0.1::3340 "$IMAGE")"

USER_VAL="$(docker inspect --format '{{.Config.User}}' "$CONTAINER_ID")"
SIGNAL_VAL="$(docker inspect --format '{{.Config.StopSignal}}' "$CONTAINER_ID")"
RO_VAL="$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$CONTAINER_ID")"
HOST_IP="$(docker inspect --format '{{(index (index .NetworkSettings.Ports "3340/tcp") 0).HostIp}}' "$CONTAINER_ID")"
HOST_PORT="$(docker inspect --format '{{(index (index .NetworkSettings.Ports "3340/tcp") 0).HostPort}}' "$CONTAINER_ID")"

[ "$USER_VAL" = "65532:65532" ]
[ "$SIGNAL_VAL" = "SIGINT" ]
[ "$RO_VAL" = "true" ]
[ "$HOST_IP" = "127.0.0.1" ]

OK=0
for _ in $(seq 1 50); do
  if curl -fsS --noproxy '*' --max-time 1 "http://127.0.0.1:${HOST_PORT}/" >/dev/null 2>&1; then
    OK=1
    break
  fi
  sleep 0.1
done
[ "$OK" -eq 1 ]

docker stop --time 5 "$CONTAINER_ID" >/dev/null
RUNNING="$(docker inspect --format '{{.State.Running}}' "$CONTAINER_ID")"
OOM="$(docker inspect --format '{{.State.OOMKilled}}' "$CONTAINER_ID")"
EXIT_CODE="$(docker inspect --format '{{.State.ExitCode}}' "$CONTAINER_ID")"
[ "$RUNNING" = "false" ]
[ "$OOM" = "false" ]
[ "$EXIT_CODE" = "0" ]

echo "Relay container: version, nonroot/read-only startup, loopback HTTP, stop OK"
echo "Not a team, relay data-path, or real-agent acceptance test"
