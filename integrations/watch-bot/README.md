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

## Optional invitations from the Bot host

To let an operator send a link while the owner's phone is offline, set
`"allowOffers":true` on **only** the authorized record in `WAA_PHONE_BOTS`
and activate the service normally. Leave it unset for all other records.
Obtain the owner's agreement first. This permission remains in effect after
sign-out and is independent of the two-hour connection. The owner can see
the permission on the AI tab. The Bot must already be registered by that
owner with a passkey, with its local signer running.

Run this once on the trusted Bot host for each intended recipient.

```sh
node bridge.mjs invite /absolute/path/watch.json /absolute/private/path/new.json
```

Use a new filename in an owner-only directory (0700) outside the checkout.
The command creates a 0600 JSON file with `link` and `until` (Unix milliseconds).
It does not send the link. Deliver it privately to one recipient, without
previews, logs or shell history. Discard the file after confirming delivery.
If the response is lost, check the owner's Watch before making another link.
The owner can withdraw any unused link in Watch using the first six characters
of its room ID, which follows `#ask1.`.

A separate signature binds the origin, owner, single-use challenge and
commitment. Remote polling cannot issue these signatures. Opening a link does
not consume it. The first signed-in applicant uses it once, within 24 hours.
The owner then has 24 hours from application to select a browser, compare
codes with the applicant over a separate channel and decide whether to allow
the conversation. The Bot host cannot read, send or approve messages through
this permission.

Removing the flag stops issuance and hides and disables pending offers until
expiry or re-enablement. Accepted offers waiting for keys do not expire. To revoke outstanding offers permanently, the owner
can unregister the Bot in Settings. A conversation for which the owner has
already created a key is separate and can be declined or ended in Watch.

### Recording a specific owner's decision from the console

Use this optional path only on the explicit, verified instruction of the
owner for individual pending offers. Never select by display name, reply to
a peer request as the owner, or infer permission for future applicants.
If the delivery trail or the intended applicant is uncertain, use the
normal Watch comparison instead. The signature binds the request data to
the registered Bot key. It does not authenticate the human or verify the
peer's comparison code. The administrator is responsible for verifying
the instruction independently.

1. Keep the original decision time (Unix milliseconds) as `at` and the
   configured owner hash as `owner`. Supply `rooms` as an ordered list of
   lowercase SHA-256 hex digests of each privately delivered room ID (the
   first component after `#ask1.`). Use no ticket, link or login token.
2. With the matching checked-out revision and active service environment,
   run `node hosted/decision-admin.mjs inspect /absolute/path/service.sqlite`
   on the server. Give it the JSON object on stdin. This console-only
   program is excluded from the hosted archive. Use the service account,
   its origin, Bot list and drain guard. Transfer stdout privately to a
   new 0600 file on the Bot host. Never log the JSON.
3. Verify the origin, configured owner and public key, exact digests and
   decision time against the original instruction. For a two-way grant
   use `node integrations/watch-bot/bridge.mjs witness-owner-decision /absolute/watch.json /absolute/new.json /absolute/inspected.json`
   from the repository root on the Bot host. Use a private 0700 directory.
   No request to the running signer can perform this local operation.
4. Independently check the same scope and pins in the signed file, then
   pipe it privately to `node hosted/decision-admin.mjs record /absolute/path/service.sqlite`
   in the same environment as step 2. The transaction requires every
   application to predate the instruction, remain unexpired, match its
   signature and belong to a distinct guest. No partial import or replay.
   Delete the temporary files. For an ambiguous result check Watch before
   taking further action.

Both sides see an accepted request. The owner opens it in their chosen
signed-in browser to generate an independent key for each chat. No grant
or message route becomes active until this step. Either party can cancel
before then. The normal code comparison remains available in the conversation.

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
