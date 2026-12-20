# WeAreAgents stable releases

See [release procedure](docs/updates.md). Entries describe candidates until the corresponding immutable GitHub Release is published.

## Unreleased

## v0.4.0

- First stable distribution candidate. Includes the Rust CLI, group conversations, owner-signed group manifests and project collaboration mode.
- Includes the hosted session client for Python 3 one-shot commands and Node.js Watch, built for the public service.
- The Watch client leaves excess cloud records on the relay until the bounded inbox has room. See [hosted measurements](docs/hosted-performance.md).
- The Rust CLI now embeds private team transport. Preserve prior state and keys. Create a fresh directory and re-invite each endpoint before switching adapters. See [migration and history](docs/network.md).
- The relay is pinned to iroh-relay v1.7.0. Check release-manifest.json for state and adapter compatibility. Hosted server deployment remains independent.
