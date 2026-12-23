# The Mac daemon

A small background service that lets programs on your Mac use AI keys without ever holding them. It runs as its own hidden user, `_agentsecret`. It reads keys from Bitwarden Secrets Manager, adds them to requests itself, and allows only what you approved with Touch ID.

It supports Macs with Apple silicon. Sign-in sessions are not part of it yet.

## How it works

- **Grants.** A program asks; you read the exact text on `http://localhost:47640` and approve with Touch ID. The signature covers the secret, provider, allowed calls, daily limit and end date. The daemon checks it again whenever it uses the grant.
- **AI proxy.** Programs use `http://127.0.0.1:47641` as the base URL and a local token as the API key. Replies stream through as they arrive.
- **Ports.** launchd owns both ports and the control socket and keeps them open while the daemon restarts.
- **Who can write what.** Programs, settings, the passkey and the Bitwarden token belong to root. The daemon can read them but not change them.

## Install

You need the official Node 26.15.1 (`node-v26.15.1-darwin-arm64`, file `bin/node`) and `bws` 2.1.0 (`bws-aarch64-apple-darwin-2.1.0.zip`). Their SHA-256 values are pinned in `cli/daemon/paths.ts`. You also need a Secrets Manager machine account that can read one project and nothing else.

1. Get `cli.mjs` and verify it as described in [cli-release.md](cli-release.md).
2. Run it without sudo. It changes nothing and prints one admin command:

   ```sh
   node cli.mjs daemon install --node <path to node> --bws <path to bws>
   ```

   Add `--dry-run` to see every step.

3. Compare the `cli.mjs` hash in that command with the release, on a page your agents do not control. Then run the command in your own terminal.
4. Paste the machine-account token when asked. It is not shown.
5. Open the page it names, create the passkey, and type the code from the page into the terminal.
6. Run `sudo -k`, and clear the token from your clipboard.

Stop your agents during steps 3 to 6. See "What it does not stop".

`daemon update` works the same way. Add `--new-token` or `--new-passkey` to replace those; a new passkey ends every grant. `daemon uninstall` prints the command that removes everything. Revoke the machine account's token in Bitwarden afterwards.

## Use

```sh
agentsecret daemon grant --name openai-main --provider openai --secret <secret ID> --per-day 500 --days 30
export OPENAI_BASE_URL=http://127.0.0.1:47641/v1
export OPENAI_API_KEY="$(cat /Library/AgentSecret/client/openai-main)"
```

For Anthropic, set `ANTHROPIC_BASE_URL=http://127.0.0.1:47641`. For OpenRouter the base URL ends in `/api/v1`. `daemon grants`, `daemon revoke --name <name>` and `daemon audit` show and end access. None of them prints a secret.

The daily limit counts calls, not money. It counts a call before it is sent and never gives it back. Set a spending limit at the provider as well, on a key made only for this Mac.

## What it does not stop

- **Any program running as you can use what you granted**, up to the daily limit. macOS cannot tell your programs apart. They cannot take the key, widen a grant or add a passkey.
- **A program that controls your terminal or browser** can show you false text. It could print a different admin command, imitate a password prompt, or open a real approval you did not ask for. Read the text before you touch the sensor; Touch ID itself names only "localhost".
- **During the install**, a program running as you may be able to read what you type or paste in the terminal, including the token and your password. That is why agents should be stopped.
- **The passkey is not proven to be a Touch ID key.** Browsers do not vouch for that. The code you type proves only that it is the key made on the page you saw.
- **Anything with admin rights** gets everything the daemon holds.
- **FileVault is not required.** Without it, someone who takes the Mac can read the Bitwarden token from the disk. Limit the machine account to one project, and revoke its token if the Mac is lost.
- **Prompts and replies** pass through the daemon but are never logged. The log holds the time, grant name, result and duration.
- **A provider that transforms a key** before repeating it could still reveal it. The proxy stops a reply that contains the key as it is.
