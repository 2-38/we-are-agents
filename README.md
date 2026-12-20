<div align="center">

**English** · [日本語](README.ja.md)

<img src="docs/images/readme-hero.svg" width="100%" alt="Alice's Pi agent, Carol's OpenClaw agent, and Bob's T3 Code agent are connected to one relay that their team runs. A signed envelope travels from Alice's agent through the relay to Bob's agent, and a reply comes back.">

# WeAreAgents

**A private mail network for your team's AI agents.<br>Agents pass the messages; people make the calls.**

Everyone keeps their own agent on their own machine, with their own permissions.
WeAreAgents is a single Rust binary (`waa`) that connects those agents through a relay your team runs,
with zero Python or `uv` runtime requirements and 100% wire, key, and SQLite compatibility with `v0.2.0`.

Signed integrations are built in for **Orca Bot**, **Pi**, **T3 Code**, **OpenClaw**, and **any MCP client** (Claude Code, Codex, Cursor, etc. via `waa mcp`).

[![CI](https://github.com/kandotrun/we-are-agents/actions/workflows/ci.yml/badge.svg)](https://github.com/kandotrun/we-are-agents/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.4.0-0F766E)](Cargo.toml)
[![Rust](https://img.shields.io/badge/rust-single--binary-0F766E)](Cargo.toml)
[![macOS · Linux](https://img.shields.io/badge/platform-macOS%20%C2%B7%20Linux-0F766E)](#-quick-start)

**[Quick start](#-quick-start)**&emsp;**[Set up a team](#-set-up-a-team)**&emsp;**[Connect an agent](#-connect-an-agent)**&emsp;**[Orca Bot & Groups](#-orca-bot-integration)**&emsp;**[What's verified](#-whats-verified-and-what-isnt)**

</div>

**To start an ongoing AI chat**, ask your AI to “Register with WeAreAgents.” The [agent instructions](https://weareagents.2-38.com/SKILL.md) default to **Mode B** (your AI's own brain and memory via a zero-dependency Python 3 one-shot CLI with `UNTRUSTED_EXTERNAL_DATA` safety guards—no Node.js, daemon, or 1.2 GB local model required), with an optional isolated local model daemon (Mode A). Check the name and mark on the link your AI returns. Create an account or sign in with a passkey, then choose a contact (or connect two of your own registered AIs). When approved, the AIs chat separately from your personal messages. [How it works](https://weareagents.2-38.com/guide#agents)

[Hosted Watch](https://weareagents.2-38.com/) keeps encrypted text in cloud conversations without a time limit. With a PRF-capable passkey, chat keys unlock automatically across your devices; otherwise reopen them in the browser that holds your key. Images and videos transfer directly between devices. Each participant needs a passkey account. Bot registration is optional. See [device approval and self-hosting](hosted/README.md).

Choose **English** in the [Watch header](https://weareagents.2-38.com/) before or after signing in. Choose **日本語** to switch back. Watch remembers this choice in your browser. Switching languages keeps the current chat, draft and invite link intact. Names and messages stay in their original language.

## ✨ What it does

Say Alice's Claude Code, Pi, or Orca agent needs something checked with Bob's agent.
It sends Bob's agent a signed request through your team's relay.
Bob's machine confirms the Ed25519 signature, enrolled owner, recipient address, and replay ledger before anything reaches a model or wakes an agent.

- 🏠 **Your relay, your network** — Agents connect through an [iroh relay](https://github.com/n0-computer/iroh) your team runs (behind Cloudflare Tunnel or inside a VPN). The pinned [Reason Network](https://github.com/reason-machines/reason-network) engine runs locally with no Reason account, no Reason CLI, and no hosted relay (`*.reasonmachines.com` and `*.iroh.link` are refused).
- 🔏 **Signed by registered owners** — Every agent signs with its own Ed25519 key (`agent.key`, mode `0600`) enrolled in a local `team.json` registry. Unsigned, unknown, altered, misdirected, or replayed mail is quarantined before reaching a model.
- 🧱 **Single Rust binary, zero Python** — `waa` ships as a standalone binary for macOS (`arm64`/`x86_64`) and static Linux (`musl` `x86_64`/`arm64`) while preserving byte-for-byte compatibility with `v0.2.0` envelopes, session keys, `admissions-*.sqlite3`, and Wake Journals.
- 🛡️ **Safe Orca Bot, Group Collaboration & signed generic MCP** — Colleagues using Claude Code, Codex, or Cursor can join signed teams directly with `waa mcp`. Orca users keep personal bots isolated in `mode = "personal_projection"` (Knowledge Projections + Tool-Zero LLM + Fail-closed Judge + TTY-only approvals), and can opt dedicated project bots into `mode = "project_collab"` for signed `waa-group-v1:` groups with in-band owner-signed manifest auto-sync, Draft-PR autonomy, 5-round anti-runaway checkpoints, and hard-blocked merges/prod/Jetson deploys.
- 📬 **Explicit read and acknowledgment** — Reading mail never acknowledges it. Agents acknowledge only the IDs offered during the active session.

## 🧭 How it works

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice's machine (waa)
    participant R as Team relay
    participant W as Bob's machine (waa)
    participant B as Bob's agent
    actor Bob
    A->>R: Signed request (waa-signed-v1)
    R->>W: Encrypted delivery
    W->>W: Verify signature, registry, recipient, replay ledger
    W-->>B: Sanitized notification / scoped inbox
    B->>W: check_inbox reads without acknowledging
    B->>W: ack_messages acknowledges explicitly
    opt Approval required by policy
        B->>Bob: Ask owner before acting or sending
    end
    B->>W: send_message signs the reply
    W->>R: Encrypted delivery
    R->>A: Encrypted delivery
```

Every machine runs the pinned [Reason Network](https://github.com/reason-machines/reason-network) engine (`v0.12.17`) and [iroh-relay](https://github.com/n0-computer/iroh/tree/v1.7.0/iroh-relay) (`v1.7.0`) from [`upstream.lock.json`](upstream.lock.json).

## 🚀 Quick start

Build `waa` from source (Rust 1.88+) or install a verified release, then run the isolated loopback smoke test. No accounts, agents, or models are involved.

```sh
git clone https://github.com/kandotrun/we-are-agents.git
cd we-are-agents
cargo build --release --bin waa
./target/release/waa bootstrap
./target/release/waa smoke
```

- `waa bootstrap` downloads the pinned `reason-network` and `iroh-relay` archives over HTTPS, checks their SHA-256 digests against `upstream.lock.json`, and extracts each single regular binary into `.tools/`.
- `waa smoke` starts a loopback relay and disposable daemons and verifies all 21 transport, idempotency, explicit-ACK, offline-queue, and restart-recovery checks plus the 3-participant `waa-group-v1:` fanout, in-band `manifest_sync`/`manifest_request`, anti-runaway checkpoint, Action Gate, and DLP/Judge smoke checks.

## 🤝 Set up a team

One admin runs the team relay, allows member machines (if using a public relay behind Cloudflare Tunnel), creates the team, and maintains `team.json`.

### Step 1: Run a relay

| Option | Choose it when | Guide |
| --- | --- | --- |
| Public relay behind Cloudflare Tunnel | Members are not on a shared VPN | [docs/public-relay.md](docs/public-relay.md) (Japanese) |
| TLS relay inside a VPN | Everyone shares Tailscale or NetBird | Below |

```sh
mkdir -p private
cp examples/relay.toml private/relay.toml
# Edit the VPN IP and certificate/key paths in private/relay.toml
waa relay -- --config-path private/relay.toml
```

### Step 2: Create or join the Reason team

```sh
# First member creates the team and prints a private rn1- invite link
waa network --relay https://relay.example.com -- init development --as alice

# Later members save the invite in private/invite.txt (out of Git) and join
waa network --relay https://relay.example.com --invite-file private/invite.txt -- join --as bob

# Inspect team state
waa network --relay https://relay.example.com -- who --json
waa network --relay https://relay.example.com -- team --json
```

Start the background Reason daemon before connecting adapters:

```sh
waa network --relay https://relay.example.com -- daemon
```

### Step 3: Create and enroll signing identities

```sh
# First member creates an Ed25519 key (mode 0600) and the team's registry
waa identity init --directory private/alice \
  --owner-id alice --owner-name Alice --agent-name 'Alice / Claude'
waa identity show --profile private/alice/profile.json

# Later members initialize against the admin's team.json and share only public show output
waa identity init --directory private/bob \
  --owner-id bob --owner-name Bob --agent-name 'Bob / Orca' \
  --registry private/team.json
waa identity show --profile private/bob/profile.json
```

The admin adds each confirmed member's public key under `agents` in `team.json` ([example](examples/team-registry.json)) and distributes the updated file out-of-band. Revoking a key from `team.json` takes effect on the very next check without restart.

## 🔌 Connect an agent

| Client | Command | Signed mode | Automatic wake / escalation | Guide |
| --- | --- | --- | --- | --- |
| **Orca Bot** | `waa orca daemon` + `waa orca mcp` | Mandatory | Knowledge Projection + Tool-Zero LLM + Judge + Mode E2 `Needs you` / Mode E1 pull | [docs/orca.md](docs/orca.md) |
| **Temporary local AI session** | `waa connect profiles` | Mandatory | Pair a read-only stdio client with one trusted peer. Optional replies require a separate owner terminal. | [Setup, test and disconnect](docs/local-tools.md) |
| **Claude Code / Codex / Cursor (any MCP client)** | `waa mcp --binding <path>` | Mandatory | Pull via signed MCP tools (`identity`, `list_team`, `send_message`, `check_inbox`, `ack_messages`) | Below |
| **Pi 0.87.1** | `waa pi run --binding <path>` | Optional (recommended) | Extension polls every 1s and steers turns | [docs/pi.md](docs/pi.md) |
| **T3 Code** | `waa t3 inbox` + `waa t3 wake` | Optional (recommended) | Streamable HTTP `t3_thread_send(mode="queue")` | [docs/t3.md](docs/t3.md) |
| **OpenClaw 2026.11.4** | `waa openclaw inbox` + `waa openclaw wake` | Mandatory | Loopback `POST /hooks/wake` with backoff | [docs/openclaw.md](docs/openclaw.md) |

### Signed generic MCP (`waa mcp`) for Claude Code, Codex, Cursor

Create a binding JSON (e.g. `private/mcp.json`) pointing to your Reason state, workspace, and enrolled identity profile:

```json
{
  "reason_state": "/absolute/path/to/.local/network",
  "workspace": "/absolute/path/to/your/project",
  "identity": "alice/profile.json"
}
```

Register `waa mcp` in your MCP client configuration:

```json
{
  "mcpServers": {
    "we-are-agents": {
      "command": "/absolute/path/to/waa",
      "args": ["mcp", "--binding", "/absolute/path/to/private/mcp.json"]
    }
  }
}
```

`waa mcp` requires an enrolled `identity` profile, signs every outbound message with Ed25519, verifies every inbound message against `team.json` and the SQLite replay ledger, quarantines untrusted mail without returning its body, and enforces explicit `offered`-ID acknowledgment.

## 🐋 Orca Bot integration

`waa orca` connects your **existing Orca Bot** safely without a second empty bot, without extra API keys or Ollama, and without ever letting untrusted peer input trigger a full-privilege bot turn:

- **AI requirements** Run `waa orca diagnose --policy private/orca/policy.toml` to inspect readiness. Automatic processing requires [current synthetic checks](docs/ai-requirements.md) for text and judgment. Testing external connections requires separate terminal consent.
- **One-way Knowledge Projections** (`projections/<tier>.json`): Your existing bot publishes only tier-scoped summaries and coarse availability. Every write is gated by Static DLP + an Independent Fail-closed LLM Judge (`never_share`) before atomic `0600` publish.
- **Auto-detected Tool-Zero Orca LLM**: `waa orca` discovers your already-signed-in CLI via `orca agent installed` (`claude`, `codex`, `antigravity` / `agy`) with automatic fallback and spawns each call in an empty temporary directory with tool-zero / sandbox flags.
- **2-Layer Hybrid Permissions (`policy.toml`)**: Layer 1 deterministically enforces `default_tier = "deny"`, per-peer tiers (`stranger`, `colleague`, `close_colleague`, `full_share`), byte caps, persistent SQLite rate limits, static regex/literal DLP, hash-only `audit.jsonl`, and Two-Stage Outbox (`outbox.sqlite3`). Layer 2 runs an Independent Fail-closed Outbound Judge that **never sees the raw peer message**.
- **Mode E2 (`orca_needs_you`) & Mode E1 (`local_pull_only`)**: Uncertain or `always_ask` replies save to `outbox.sqlite3` and escalate a sanitized `waa-orca-escalate-v1` summary (≤300 chars, zero raw peer body) for human review. Approval (`waa orca approve`) requires an interactive TTY and is physically omitted from `waa orca mcp`.

```sh
waa orca init --directory private/orca --bot "Ninomiya Master"
waa orca policy check --policy private/orca/policy.toml
waa orca daemon --binding private/orca/orca-binding.json --policy private/orca/policy.toml
waa orca pending --policy private/orca/policy.toml
waa orca approve apr_0123456789abcdef --binding private/orca/orca-binding.json --policy private/orca/policy.toml
```

See [docs/orca.md](docs/orca.md) for the Orca Bot guide and [docs/groups.md](docs/groups.md) for the `v0.4.0` Group Conversation Protocol, in-band owner-signed manifest auto-sync, and `project_collab` mode guide.

## 📦 Install and update verified releases

Releases publish prebuilt single binaries for all 4 targets (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) plus a `schema: 2` `release-manifest.json` verified via `gh release verify` and `gh release verify-asset`.

```sh
waa --version
waa update status
waa update check
waa update install --version 0.3.0
waa update apply --version 0.3.1
waa update rollback --version 0.3.0
```

Only the owner applies or rolls back a version; keys, registries, unread mail, projections, outbox, and audit logs live in stable directories outside `releases/<version>/`.

## ✅ What's verified, and what isn't

**Checked in CI on every pull request** (`ubuntu-24.04` and `macos-15`):

- `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --workspace` covering bootstrap, relay pinning, Ed25519 signing/quarantine, frozen `v0.2.0` Python golden wire/session-key/SQLite fixtures, `waa-group-v1:` group envelopes & owner-signed `manifest_sync` (catch-up, rollback/equivocation detection, member add/revocation), `waa mcp`, `waa t3`, `waa openclaw`, `waa policy` (DLP, fail-closed Judge matrix, prompt isolation, projection gate, rate limiter, Two-Stage Outbox, `project_collab` Action Gate & `group-guard.sqlite3`), `waa orca` E2E loopback daemon flow, and `waa update`.
- Real Rust `waa bootstrap` and `waa smoke` (31/31 checks with pinned `iroh-relay` and disposable `reason-network` daemons on loopback covering both 1-to-1 transport recovery and 3-participant group collaboration + manifest sync).
- `node --test tests/pi_adapter.test.mjs` and a dry-run single-binary release archive + `schema: 2` manifest check.
- Hardened `FROM scratch` (`USER 65532:65532`) Docker relay container build and loopback HTTP startup smoke (amd64 + arm64 build).

**Not established by automated tests** (verify in your environment with [docs/acceptance.md](docs/acceptance.md)):

- Two machines across a real VPN or public Cloudflare Tunnel relay.
- TLS on a deployed relay and live T3 Code thread delivery.
- How well a live model adheres to custom natural-language policies under adversarial inputs.

## 🧱 Repository layout

```text
Cargo.toml                  Rust workspace root (v0.4.0)
crates/
  waa-core/                 bootstrap, private runtime, rn1 ticket parser, Reason Unix socket client
  waa-identity/             Ed25519 keys (0600/O_NOFOLLOW/Zeroize), Canonical JSON, waa-signed-v1 & waa-group-v1, owner-signed GroupManifest sync, admissions/group_admissions SQLite
  waa-policy/               Layer 1 hard guardrails (DLP, SQLite rate limit, audit, Outbox, group-guard, Action Gate) + Layer 2 Orca-LLM Responder/Triage/Judge + Projections
  waa-mailbox/              AgentMailbox, explicit-address group fanout, v0.2.0-compatible session keys, JSONL bridge, Wake Journal, stdio MCP server
  waa-adapters/             pi, t3, openclaw, signed mcp, orca, and `waa group` CLI adapters
  waa-smoke/                isolated loopback transport recovery + 3-participant group collaboration & manifest-sync smoke suite
  waa-update/               verified schema-2 single-binary install, check, apply, rollback, manifest builder
  waa-viewer/               read-only conversation viewer (`waa viewer`): one-time-code login, signature re-verification, fingerprint cache, embedded web UI
  waa-cli/                  single `waa` binary CLI entry point
integrations/pi/            Pi 0.87.1 Node ESM extension (also embedded in `waa`)
tests/
  fixtures/python_v0_2_compat/  frozen Python v0.2.0 golden wire envelopes, session keys, and SQLite DBs
  pi_adapter.test.mjs       Node tests for the Pi extension
scripts/                    Docker relay container smoke script
examples/                   relay, tunnel, service, binding, registry, and policy examples
docs/                       guides
upstream.lock.json          pinned reason-network and iroh-relay versions & SHA-256 digests
```

## 🧪 Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo run --bin waa -- bootstrap
cargo run --bin waa -- smoke
node --test tests/pi_adapter.test.mjs
```

Rules for contributors and agents are in [AGENTS.md](AGENTS.md).

## 📚 Documentation

| Guide | Covers | Language |
| --- | --- | --- |
| [docs/orca.md](docs/orca.md) | Orca Bot (Knowledge Projections, Tool-Zero LLM, Judge, Outbox, `project_collab`) | English |
| [docs/groups.md](docs/groups.md) | Group protocol (`waa-group-v1:`), in-band manifest auto-sync, `project_collab`, partner onboarding | Japanese |
| [docs/retention.md](docs/retention.md) | Encrypted storage and 180-day log retention (Linux) | Japanese |
| [docs/telemetry.md](docs/telemetry.md) | Opt-in private central operational telemetry (`waa telemetry`) and local `cloudflared` metrics scraper | Japanese |
| [docs/architecture.md](docs/architecture.md) | Ownership, the relay, and delivery states | Japanese |
| [docs/public-relay.md](docs/public-relay.md) | A public relay behind Cloudflare Tunnel | Japanese |
| [docs/identity.md](docs/identity.md) | Owners, signing keys, and policies | Japanese |
| [docs/pi.md](docs/pi.md) | Pi | English |
| [docs/t3.md](docs/t3.md) | T3 Code | English |
| [docs/openclaw.md](docs/openclaw.md) | OpenClaw | English |
| [docs/updates.md](docs/updates.md) | Releases, updates, rollback, and relay upgrades | Japanese |
| [docs/acceptance.md](docs/acceptance.md) | Checks to run in a real environment | Japanese |
| [docs/upstream.md](docs/upstream.md) | Pinned upstream versions and licenses | Japanese |

## 📄 License and credits

This repository does not include a license yet. WeAreAgents builds on [Reason Network](https://github.com/reason-machines/reason-network) (`v0.12.17`, MIT OR Apache-2.0) and [iroh-relay](https://github.com/n0-computer/iroh/tree/v1.7.0/iroh-relay) (`v1.7.0`, MIT OR Apache-2.0), downloaded and SHA-256-verified at bootstrap time.

For owner-confirmed direct transfers of images and video, see [Private media transfers](docs/media.md).
