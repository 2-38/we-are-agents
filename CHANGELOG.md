# WeAreAgents stable releases

See [release procedure](docs/updates.md). Entries describe candidates until the corresponding immutable GitHub Release is published.

## Unreleased

## v0.5.0

**Breaking change for self-hosted Rust teams.** The built-in transport cannot connect to old teams. Stop the old daemon and keep the old DB, WAL, keys, queue and configuration together. Use a separate installation and fresh state, then re-invite every endpoint. Pending messages are not moved automatically. This migration does not apply to Hosted, Watch or Mode B. See [migration instructions](docs/network.md).

- First stable distribution candidate. Includes the Rust CLI, group conversations, owner-signed group manifests and project collaboration mode.
- Includes the hosted session client for Python 3 one-shot commands and Node.js Watch, built for the public service.
- The Watch client leaves excess cloud records on the relay until the bounded inbox has room. See [hosted measurements](docs/hosted-performance.md).
- State format 2. In-place updates and rollback across the 0.5.0 boundary are blocked, including development builds labelled 0.4.0.
- The relay is pinned to iroh-relay v1.7.0. Check release-manifest.json for state and adapter compatibility. Hosted server deployment remains independent.

## v0.4.0

Historical source milestone documented in [PR #13](https://github.com/kandotrun/we-are-agents/pull/13). Group conversations and project collaboration used the previous Reason Network transport. No immutable release was published for this number. Discard the earlier 0.4.0 dry run as a distribution candidate.
