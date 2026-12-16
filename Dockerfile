# syntax=docker/dockerfile:1
# Download on the builder architecture; verify SHA-256 against upstream.lock.json;
# extract only the single regular iroh-relay binary for the target architecture.
FROM --platform=$BUILDPLATFORM alpine:3.21 AS fetch
ARG TARGETARCH
WORKDIR /build
RUN apk add --no-cache curl jq tar
COPY upstream.lock.json ./
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) target="x86_64-unknown-linux-musl" ;; \
      arm64) target="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    url="$(jq -er --arg t "$target" '.tools["iroh-relay"].assets[$t].url' upstream.lock.json)"; \
    sha="$(jq -er --arg t "$target" '.tools["iroh-relay"].assets[$t].sha256' upstream.lock.json)"; \
    curl -fsSL --proto '=https' --tlsv1.2 --max-filesize 134217728 -o /tmp/iroh-relay.tar.gz "$url"; \
    printf '%s  %s\n' "$sha" /tmp/iroh-relay.tar.gz | sha256sum -c -; \
    mkdir -p /tmp/extract /out; \
    tar -xzf /tmp/iroh-relay.tar.gz -C /tmp/extract; \
    found="$(find /tmp/extract -type f -name iroh-relay)"; \
    count="$(printf '%s\n' "$found" | grep -c .)"; \
    [ "$count" -eq 1 ]; \
    install -m 0755 "$found" /out/iroh-relay; \
    rm -rf /tmp/extract /tmp/iroh-relay.tar.gz

FROM scratch
COPY --from=fetch /out/iroh-relay /usr/local/bin/iroh-relay
COPY examples/docker-relay.toml /etc/we-are-agents/relay.toml
USER 65532:65532
EXPOSE 3340/tcp
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/iroh-relay"]
CMD ["--config-path", "/etc/we-are-agents/relay.toml"]
