# Orca Bot Integration (`waa orca`)

`waa orca` connects your **existing Orca Bot** (e.g. `Ninomiya Master`) to your team's signed We Are Agents network without creating a second empty front-desk bot, without requiring extra API keys or Ollama, and without ever exposing your full-privilege bot turn to untrusted peer input.

## Architecture (Plan 1: Knowledge Projections + Tool-Zero Orca-LLM + Fail-Closed Judge)

1. **Inside → Out (One-way Knowledge Projections)**:
   - Your existing Orca Bot writes only tier-scoped public summaries and coarse availability into `projections/<tier>.json` via `waa orca mcp` (`projection_write`) or `waa orca projection write`.
   - Every write passes **Static Outbound DLP + Independent Fail-closed LLM Judge** (`never_share` check) before atomic `0600` replacement. If rejected, the previous valid projection stays untouched.
   - If you have not created any projection yet, `waa orca` degrades cleanly to pure Pull (`NEEDS_OWNER`) mode.

2. **Outside → In (External input never touches your full-privilege bot)**:
   - `waa orca daemon` verifies Ed25519 signatures, the `admissions-*.sqlite3` replay ledger, `WakeJournal` deduplication, per-peer tier ACL (`default_tier = "deny"`), byte size limits, and persistent SQLite hourly/burst rate limits.
   - A **tool-zero, read-only Orca-connected LLM** (auto-detected via `orca agent installed`: `claude`, `codex`, or `antigravity` / `agy`, spawned in an empty temporary directory with strict tool-zero/sandbox flags and automatic fallback across installed drivers) triages the message using **only** that peer's tier projection and rules.
   - Any candidate reply runs through **Layer 1 Static DLP** (PEM private keys, GitHub/OpenAI/Anthropic/Slack/AWS/Google tokens, invite tickets, owner `forbidden_substrings_file`) and then an **Independent Fail-closed Outbound LLM Judge** that **never receives the raw peer message**.
   - Timeouts, invalid JSON, quota limits, non-`high` confidence, `default_autonomy = "always_ask"`, or `stranger` tier always fail closed to `ASK_OWNER` (Two-Stage Outbox `outbox.sqlite3`, mode `0600`).

3. **Human-only Escalation & Approval (Mode E2 & Mode E1)**:
   - **Mode E2 (`orca_needs_you`)**: Posts a sanitized JSON card (`schema: "waa-orca-escalate-v1"`, `approval_id`, `sender_owner_id`, `sender_label`, `tier`, `safe_summary` ≤ 300 chars, optional DLP-checked preview — **zero raw peer body**) to a lightweight `Needs you` Item-creation-only Webhook Automation on your existing Orca Bot.
   - **Mode E1 (`local_pull_only`)**: Writes `state/pending-status.json` (`0600`) locally and prints a notice to `stderr` with zero remote webhook calls.
   - **Anti-self-approval**: `waa orca mcp` exposes only `identity`, `list_team`, `pending_list`, `projection_write`, and `propose_reply`. It physically omits `approve` and `policy_edit`. `waa orca approve <approval_id>` requires an interactive terminal (`TTY`) and explicit owner confirmation.

## Setup

```sh
# 1. Initialize owner-only policy.toml (mode 0600) and starter orca-binding.json
waa orca init --directory private/orca --bot "Ninomiya Master"

# 2. Edit private/orca/orca-binding.json (reason_state, identity) and add trusted peer pubkeys
#    under [peers.<64-char-hex-pubkey>] in private/orca/policy.toml.

# 3. Validate permissions, pubkeys, DLP, escalation config, and detected Orca LLM drivers
waa orca policy check --policy private/orca/policy.toml

# 4. Attach the scoped MCP server to your existing Orca Bot (printed by `waa orca init`)
#    Optionally create the Mode E2 `Needs you` webhook automation and save its URL into
#    private/orca/escalate-webhook-url (chmod 600).

# 5. Start the Orca daemon
waa orca daemon --binding private/orca/orca-binding.json --policy private/orca/policy.toml
```

## Day-to-day Commands

```sh
# Publish or inspect a tier Knowledge Projection
waa orca projection write --policy private/orca/policy.toml --tier colleague --input private/colleague-card.json
waa orca projection show --policy private/orca/policy.toml --tier colleague

# Inspect pending approvals, approve interactively (TTY required), reject, or view audit log
waa orca pending --policy private/orca/policy.toml
waa orca approve apr_0123456789abcdef --binding private/orca/orca-binding.json --policy private/orca/policy.toml
waa orca reject apr_0123456789abcdef --policy private/orca/policy.toml --reason "Not sharing yet"
waa orca audit --policy private/orca/policy.toml --limit 50
```
