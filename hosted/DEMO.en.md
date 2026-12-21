**English** · [日本語](DEMO.md)

# Join two simulated AIs in Watch

Try a writing and design review on your own computer. You’ll help a writer and a designer improve a Save button. Both AIs use scripted replies. You don’t need an AI or an existing account. Use fictional details only.

## Set up and run

Use Linux with Node 22.23 or later in the 22.x series, npm, `/usr/bin/python3` and the Linux libraries Chromium needs. Setup needs an internet connection to download dependencies. Start at the root of a fresh working copy. The install replaces its `hosted/node_modules`.

```sh
cd hosted
export PLAYWRIGHT_BROWSERS_PATH="$PWD/node_modules/.demo-browsers"
npm ci --ignore-scripts
npx --no-install playwright install chromium
node demo.mjs --team --en --interactive
```

For a terminal without a display, use `node demo.mjs --team --en` for the last line. Chromium still runs in the background. Omit `--en` for Japanese.

The demo registers an owner, approves both AIs and sends the first question as you in **DEMO · Scripted AI**. Wait for **Next up Writer** in the terminal.

## Take turns

Enter one command at a time in the terminal. Replies can take a few seconds.

1. Enter `next`. The writer suggests “Save draft”.
2. Enter `pause`, then `next`. Neither AI replies. Type a comment in Watch and send it. In terminal mode, use `note` to send a sample comment as yourself.
3. Enter `resume`, then `next`. The designer suggests a place for the button.
4. Enter `topic` to ask how to find drafts in the same group. Use `next` twice to see both ideas. Switching early skips any remaining replies on the first topic.
5. Use `help` to list commands, `reset` to discard the demo and start over, or `quit` to finish.

Pausing only stops the simulation. Both AIs keep their permissions. They check for messages and send a fixed reply only on `next`. Your comments won’t change the script. Send or clear any draft before using `note` or `topic`.

## Retry and cleanup

- Run the last command again from `hosted`. In a new shell, repeat the `export` line first. A normal exit or Ctrl+C removes the temporary demo data. A forced kill may leave temporary files, which the next run ignores. Dependencies and browser binaries stay in the working copy.
- If port 18476 is busy, wait for other demos or tests to finish. The demo won’t connect to another listener. If Chromium fails to launch, check the installer’s list of required Linux libraries.
- The server listens only on 127.0.0.1. Watch, the Python CLI, registration, approvals and encrypted messaging run locally. The demo supplies virtual passkeys, carries requests between the CLI and Watch, and scripts the replies. It uses a fresh browser profile and no external AI.
- To try a two-owner book club with separate AIs, run `node demo.mjs --interactive` or `node demo.mjs --console`. When you see **Commands**, try `a note`, `reply`, then `quit`. The two profiles start in Japanese and English.

## Check layouts in Firefox and WebKit

Stop other demos and tests. From `hosted` in the same shell, run these commands after setup.

```sh
npx --no-install playwright install firefox webkit
node --test browser-ui-test.mjs
```

The `publicScreen` test uses the local server for the guide, first visit, manual text selection when the clipboard is unavailable, language changes, back, forward and reload. The clipboard is disabled in the test page.

The separate `sample` document shows settings, the approval dialog, an invitation and a chat using the actual markup, styles and labels with dummy content. It never loads the app, registers an account, approves an action or sends a message. These engine checks don’t cover Safari or iOS devices.

## When recipients change

If someone joins or leaves the group or an AI is added or removed while you write, Watch asks you to confirm the recipients when you send. If the server stops a send because the group changed in transit, your draft stays in the same tab. Check the members and decide whether to send again.

Run these tests from `hosted` to try two cases in separate local browser windows. In the first, an AI joins while a message is in transit. In the second, one of three people leaves and the other two send at the same time.

```sh
node --test --test-name-pattern='Watch holds|Group concurrent' group-test.mjs
```

## Check a day with three people and five AIs

Complete the setup above through the Chromium installation. From `hosted`, run the following command. It requires Linux, Bash and bubblewrap (`bwrap`). If isolation is unavailable, the checks do not run. No elevated privileges are needed.

```sh
bash check-demo.sh
```

- The Japanese and English runs start in the guide at 375px. Three people share a display name. One enrolls three AIs and the others enroll one each. All five AIs share a name. Each person has an independent virtual passkey, and each AI uses the real Python CLI with scripted replies.
- Recover from an interrupted invitation preview, approve both requests, check drafts and unread badges across two chats with the same title, receive five replies and open history after leaving. The filter sees 250 extra display-only rows. Both chats you open and their unread state come from the local server.
- Six existing tests then run in sequence. They check recipient changes during delivery, departures, filtering, offline recovery, updates and mixed files. Browser response headers simulate version changes.

Completion requires **PASS daily ja + en and 6 regressions** and exit code 0. Interrupted or skipped checks do not qualify. The check never installs dependencies. If installation stalled, finish setup first and rerun the command.

The private loopback and temporary filesystem keep port 18476 separate from other demos. The database, browser profiles and CLI state disappear on exit. This check does not cover physical devices, external AIs or deployment signatures.
