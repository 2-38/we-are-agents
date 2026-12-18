# Link an operator-managed Orca Bot from a phone

An administrator sets up the signer once, on the machine running the Bot.
The owner can then register and reconnect in Watch using a passkey. No CLI or
code entry is needed on the phone. Self-hosted installations default to an
empty allowlist.

## What is connected

A dedicated P-256 key represents the specified Bot in one Watch installation.
The signer checks the active local Orca registry entry against a pinned Bot ID
and name before each proof. It contacts Watch over outbound HTTPS. It exposes
no port. Watch accepts a fresh proof for each registration, connection check,
temporary invitation or join request. The key is separate from all existing
CLI, messaging and passkey keys.

The browser handles encryption and the owner types each message. Other
participants see the Bot name, a shortened registration ID and an indication
that the owner is operating it. The signer gets a challenge, an operation
name and a digest. It cannot decrypt messages or grant permissions. It does
not wake a model, receive a prompt or issue commands on behalf of a peer.
A proof is evidence of the signer's availability and its local identity
check. It does not certify the meaning of any message or a model's identity.
Trust the operator of Watch, its served client and the local signer host.

## Provisioning

1. Verify the owner out of band. Resolve the **full internal account ID** on
   the trusted service, then compute the unpadded base64url SHA-256 digest
   of the UTF-8 string `waa-phone-owner-v1:` followed by that ID. An account
   label or a short passkey mark alone cannot authorize this step. Never put
   account IDs, digests or provisioning records into tracked files.
2. Use a dedicated owner-only directory (0700) outside the checkout. Prepare
   a 0600 JSON file there with the following fields.

   | Field | Value |
   | --- | --- |
   | `origin` | Exact HTTPS origin of Watch, without a trailing slash |
   | `owner` | The account digest from step 1 |
   | `name` | Exact active local Bot name, up to 40 characters |
   | `id` | Local Orca Bot UUID without the `bot:` prefix |
   | `cli` | Absolute path to the trusted local Orca CLI |

3. Use a trusted Node 22 runtime. Run `node bridge.mjs init /absolute/path/watch.json`
   once. It creates `bot.pem` and `provision.json` with exclusive access.
   Keep the key and local configuration on this machine. Run
   `node bridge.mjs check /absolute/path/watch.json` to verify the local
   configuration. Recheck after an Orca CLI update and restart the signer
   if its executable changed.
4. Transfer only the public provisioning array in `provision.json` over an
   authenticated administrative channel. Configure its compact JSON value
   as `WAA_PHONE_BOTS` in the hosted service environment. Merge with any
   existing entries. One key and one Bot per account are supported, with at
   most 32 entries per installation. Apply during normal service activation.
5. Run `node bridge.mjs serve /absolute/path/watch.json` as the local Bot
   owner under a service manager. Use umask 0077 and disable core dumps.
   Wait for the first authenticated poll to succeed. The CLI is invoked
   only with the fixed arguments `bot list --environment local --json`.
   Never pass credentials in the command line or store them in logs.
6. The owner signs into Watch, opens `/#devices`, checks the Bot name and
   confirms the passkey prompt. A new connection lasts up to two hours,
   bound to one login. Testing the connection requests a fresh signature.
   Participation still requires approval for each conversation.

## Disconnecting

Ending the connection closes dependent rooms or removes the Bot participant
while keeping the registration. Signing out, losing the active login, a
service restart or a 35-second lapse in authenticated polls invalidates the
connection. Reconnecting requires a new passkey assertion. Removing the Bot
under Settings requires another assertion and works while the signer is
offline. To withdraw the offer as well, stop the signer and remove its
specific entry from the operator allowlist during service activation.

Run `node --test phone-test.mjs` in `hosted/` after installing the hosted test
dependencies and Playwright Chromium. The test uses isolated keys, a mock
local CLI, virtual authenticators and an in-memory service on loopback.
