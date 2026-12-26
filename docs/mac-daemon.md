# The Mac daemon

The Mac daemon lets programs use proxied AI keys without ever holding them. With a separate grant, programs can replace the value of an existing Bitwarden secret. It runs as its own hidden user, `_agentsecret`. It keeps keys in Bitwarden Secrets Manager, adds them to requests itself, and allows only what you approved with Touch ID.

It supports Macs with Apple silicon. Sign-in sessions are not part of it yet.

## How it works

- **Grants.** A program asks; you read the exact text on the daemon's own page and approve with Touch ID. The signature covers the secret, allowed operation, daily limit and end date. Proxy grants also pin the provider and paths. Update grants pin the starting revision. The daemon checks it again whenever it uses the grant.
- **AI proxy.** Programs use `http://127.0.0.1:47641` as the base URL and a local token as the API key. Replies stream through as they arrive.
- **The page's address** is a random name such as `http://3f…c1.localhost:47640`. Root picks it at install, so no program can prepare that address beforehand by leaving a script or cache in your browser. If the ports were ever free, or an update has to free them, the update gives the page a new address and you create a new passkey. If launchd could not get a port at a start, the daemon stays down until you run `daemon update`.
- **Ports.** launchd owns both ports and the control socket and keeps them open while the daemon restarts.
- **Bitwarden.** The proxy reads keys through the official `bws` program. The daemon uses HTTPS directly for `daemon add` and for reading full secret records. It refuses redirects. Writes go over HTTPS because `bws` takes a value only as an argument, which every local account can see.
- **Who can write what.** Programs, settings, the passkey and the Bitwarden token belong to root. The daemon can read them but not change them.

## Install

For the first time, follow the short list in [mac-daemon-acceptance.md](mac-daemon-acceptance.md). In short: make a Bitwarden machine account and its access token, then

```sh
agentsecret daemon setup --files /Users/Shared/agentsecret
agentsecret daemon add --name openai-main --provider openai --per-day 500 --days 30
```

**Which hash to trust.** The admin command holds the SHA-256 of `cli.mjs`, so that hash must come from somewhere your agents cannot change. The release page is not such a place: an agent that uses your GitHub login could replace both the file and the hash shown there.

- **Published release:** in your phone's browser, open <https://github.com/omar391/agentsecret/attestations> and the entry for the release. Check that "Commit" is the reviewed commit and that "Workflow File" is `.github/workflows/cli-release.yml`. Under "Subjects", use the SHA-256 shown for `cli.mjs`. The commit matters: an agent with your login could also have another commit built and attested.
- **Local build:** no independent hash exists. Whoever could change the source or the build on this Mac could change the result. Use a local build only with one low-value key that has a hard spending limit at the provider.

You need three files in one folder, here `/Users/Shared/agentsecret`:

| File      | Where from                                                              |
| --------- | ----------------------------------------------------------------------- |
| `cli.mjs` | The release. Verify it as described in [cli-release.md](cli-release.md) |
| `node`    | `bin/node` from the official `node-v26.15.1-darwin-arm64` archive       |
| `bws`     | The official `bws-aarch64-apple-darwin-2.1.0.zip`                       |

You also need:

- **A Secrets Manager machine account and one access token.** Give it no project: `daemon add` creates one named `agentsecret`, and the account can then write to it. See [Which account](#which-account) for the stricter way.
- **A provider key made only for this Mac, with a hard spending limit set at the provider.** This is required: the daemon's daily limit counts calls, not money.

### One command: `daemon setup`

`agentsecret daemon setup --files /Users/Shared/agentsecret` checks the three files, shows the summary, and runs the admin command below itself. It runs `/usr/bin/sudo -k` with your terminal, so sudo asks for your password and the root process asks for the token, without echo. Then come the passkey steps 5 and 6 below. `--owner` defaults to your account; `--bws-server` is as below. It refuses without a terminal, and on a Mac where the daemon is already installed.

**It is weaker than the printed command in a clean window:**

- The program that starts sudo is your own `agentsecret`, which any program running as you can change. A changed one can run a different command as root, or show a false prompt. You cannot compare a command before you type your password.
- It runs in your daily terminal. A program there may read your password and the token.
- It takes the hashes from the files in the folder. Compare the `cli.mjs` hash in the summary with the one you trust, before you type your password.

Use it for a low-value key. For anything more, use the steps below.

### The printed command

Run the admin command from a separate admin account if you have one. Programs in your daily account cannot see or change that account's terminal. If you use your daily account, stop your agents first.

1. Copy the command below from this document at the reviewed commit. Replace `HASH_OF_CLI_MJS` with the SHA-256 from the attestation, read on your phone as described above, and `ACCOUNT` with the account that will use the daemon.

   `agentsecret daemon install --files /Users/Shared/agentsecret --owner ACCOUNT` prints the same command filled in, and changes nothing. If you use that print, compare all of it with this one, not only the hashes. Add `--dry-run` to see every step.

2. Run it. It always asks for the password and leaves no sudo ticket behind.

```sh
/usr/bin/sudo -k /bin/bash -c 'set -eu; umask 077; export PATH=/usr/bin:/bin:/usr/sbin:/sbin
d=$(mktemp -d /var/root/agentsecret.XXXXXX); trap "rm -rf $d" EXIT
for f in node bws cli.mjs; do cp "$1/$f" $d/$f; done; shift; cd $d
printf "%s\n" "7bc30ef77e903a8c55b5a37593066215598f18069d0f054d4b90db5011749470  node" "2ab334434f09c1d4f3dcd4266661208cfc317c246fae02896163a1d93633aff8  bws" "HASH_OF_CLI_MJS  cli.mjs" | shasum -a 256 -c -
chmod 700 node bws; env -i PATH="$PATH" TERM="${TERM:-dumb}" $d/node $d/cli.mjs daemon "$@"' agentsecret /Users/Shared/agentsecret install --owner ACCOUNT
```

3. Read what it prints: the account, the Bitwarden server, the versions and the hashes. Stop with Ctrl-C if anything is wrong or if it warns about the server.
4. Paste the machine-account token. It is not shown. Then clear your clipboard.
5. In the account that will use the daemon, open exactly the address the admin window prints. `agentsecret daemon status` shows it there too, for copying; compare it with the admin window. Then check the whole address, including `:47640` at the end, in the very tab where you read the code. Another port on the same name is another program.
6. Create the passkey, keep the page open, and type its code into the admin window.

For a Bitwarden server other than the default, such as `https://vault.bitwarden.eu`, add `--bws-server` and the address at the end.

### Update

Add `--new-token` or `--new-passkey` at the end to replace those. A new passkey ends every grant.

```sh
/usr/bin/sudo -k /bin/bash -c 'set -eu; umask 077; export PATH=/usr/bin:/bin:/usr/sbin:/sbin
d=$(mktemp -d /var/root/agentsecret.XXXXXX); trap "rm -rf $d" EXIT
for f in node bws cli.mjs; do cp "$1/$f" $d/$f; done; shift; cd $d
printf "%s\n" "7bc30ef77e903a8c55b5a37593066215598f18069d0f054d4b90db5011749470  node" "2ab334434f09c1d4f3dcd4266661208cfc317c246fae02896163a1d93633aff8  bws" "HASH_OF_CLI_MJS  cli.mjs" | shasum -a 256 -c -
chmod 700 node bws; env -i PATH="$PATH" TERM="${TERM:-dumb}" $d/node $d/cli.mjs daemon "$@"' agentsecret /Users/Shared/agentsecret update
```

### Uninstall

```sh
/usr/bin/sudo -k /Library/AgentSecret/bin/node /Library/AgentSecret/app/cli.mjs daemon uninstall
```

The command removes the token first and can be run again if it was interrupted. macOS keeps a small folder of its own caches for the removed user under `/private/var/folders` and protects it even from root; the uninstall names it and goes on. The daemon stores nothing there.

If an install stopped half-way, that program may be missing. Then `agentsecret daemon uninstall --files <folder>` prints a command that uses checked copies instead. Afterwards, revoke the machine account's token in Bitwarden, and remove the base URLs from your programs: once the daemon is gone, any program can take its port and receive what they send.

### Node updates

The daemon calls two system functions through Node's experimental `node:ffi`, so Node is pinned. When the pin in `cli/daemon/paths.ts` changes, run `tests/daemon-service.test.ts` with the new Node on a Mac before release.

## Use

Add a new key with one command:

```sh
agentsecret daemon add --name openai-main --provider openai --per-day 500 --days 30
```

It asks for the key without showing it, stores it in Bitwarden as a secret called `openai-main`, and opens the usual request to approve with Touch ID. If you do not approve in time, the secret stays in Bitwarden and the command prints the `daemon grant` line that asks again. The daemon can create secrets and replace values under an update grant. It cannot show or delete a secret. It takes three new keys a minute.

For a key that is already in Bitwarden:

```sh
agentsecret daemon grant --name openai-main --provider openai --secret <secret ID> --per-day 500 --days 30
export OPENAI_BASE_URL=http://127.0.0.1:47641/v1
export OPENAI_API_KEY="$(cat /Library/AgentSecret/client/openai-main)"
```

For Anthropic, set `ANTHROPIC_BASE_URL=http://127.0.0.1:47641`. For OpenRouter the base URL ends in `/api/v1`. `daemon grants`, `daemon revoke --name <name>` and `daemon audit` show and end access. None of them prints a secret.

The daily limit counts a call before it is sent and never gives it back. Days are in UTC. If the clock jumps ahead and is then set back, the count stays on the later day until that day has passed.

The daemon rereads a key every 10 minutes. If that fails, it keeps the key it has for at most one hour after the last successful read, then refuses calls until a read works. To stop a key at once, revoke the grant or the key at the provider. A reply that is already streaming when you revoke a grant runs to its end; only new calls are refused.

Any program running as you can ask for a grant, and so can learn the name of a secret whose ID it knows. It cannot learn the value. It can also use up the ten requests a minute, so that your own request has to wait. The audit log shows requests that got as far as a page to approve.

### Replace a stored value

Create the secret in Bitwarden first, in a single project the machine account may write. A placeholder is enough. Use a separate secret from your AI keys.

```sh
agentsecret daemon grant-update --name yt-token --secret <id> --per-day 10 --days 90
printf %s "$NEW" | agentsecret daemon update-secret --name yt-token
```

Approve the first command with Touch ID. Run the second whenever you need to store a replacement, for example a rotated refresh token. Without a pipe the terminal prompts without echo. Piped input keeps spaces and newlines. Supply 1 to 8,192 bytes of UTF-8 without NUL. Never pass the value as an argument.

**Any program on your account can now substitute its own value.** A hostile program could break your refresh token or send future uploads to its account. It cannot retrieve the stored value. The grant creates no local token. The maximum is 10 attempts a day for 90 days. For one-time work use `--per-day 2 --days 1` so you can retry once. Failed comparisons and retries count too. Revoke with `daemon revoke --name yt-token`.

The daemon reads the record fresh and preserves the name, note and project. It allows one update at a time and ten full reads per minute, including failures and read-backs. Success returns `updated: true` and `previousKept`. Before writing, it checks whether Bitwarden history contains the value about to be replaced. The approval page says “Old value: in Bitwarden's history now. 10 later changes can remove it”. Bitwarden keeps only the last 10 versions. A true `previousKept` applies only at the moment of the check. A retry can repeat the original receipt. History can be off, unreadable or missing that value even when enabled. In those cases `previousKept` is false. Check the web vault for recovery. The daemon keeps no backup.

A change outside this grant stops it with `secret_changed_elsewhere`. Check the secret, revoke the old grant and request a new one. Bitwarden has no conditional write, so a change between the read and the write can still be overwritten. After `save_outcome_unknown`, retry with the same value. The daemon checks for a late write using a keyed digest and reads back every attempted write. If the replacement already arrived, it avoids a second write. In that case it can also accept a revision where someone else changed only the name, note or project.

### Secret classes

Adding an AI key or approving its first proxy grant permanently marks that Bitwarden ID as `proxy`. A request alone claims nothing. Approving an update marks the ID as `open`. An `open` secret cannot become a proxy key, and a proxy key cannot become open. Use a new secret if you need a different class. Revocation, expiry and restarts leave the class in place.

Updating a proxy key could redirect your prompts to someone else's account. As a second check, updates refuse current and replacement values containing a standalone `sk-` prefix followed by at least 16 letters, digits, underscores or hyphens, even inside JSON. Other key shapes can pass this check.

Keep `state/secret-classes.json` across upgrades. If missing, the daemon marks every ID still in `grants.json` as a proxy key, including revoked and expired grants. It stops if the class file is damaged. Version 3.2.0 ignores this file and drops update grants the next time it saves grants. On every start the daemon marks all stored AI grants as proxy keys, even if previously open. A key added or granted under 3.2.0 whose grant is no longer stored can remain unmarked. Keep those keys separate from open secrets.

### Proxy settings on your Mac

If `HTTP_PROXY` or `http_proxy` is set, a program may send calls for `127.0.0.1` to that proxy, with the local token and everything in the call. We saw this with curl, Bun, and Node when `NODE_USE_ENV_PROXY=1`. Set `NO_PROXY=127.0.0.1,localhost` (and `no_proxy`) for every program that uses the daemon.

## Which account

- **No project (shortest).** `daemon add` creates the project `agentsecret`. The machine account that made it can also write to it, so whoever gets the token can add and change keys, not only read them.
- **Read only (stricter).** Create a project yourself, give the machine account "Can read" on it and on nothing else, add keys in Bitwarden, and use `daemon grant`. `daemon add` then refuses. This holds while that is the only project the account sees.
- **One project with "Can read, write"** works with `daemon add` too. With several projects, `daemon add` uses the one named `agentsecret` and leaves the others alone; if none has that name, it creates it. Among several of that name it takes the oldest that the account may write, and refuses if it may write none of them. If your plan is at its project limit, Bitwarden refuses the creation: then name a writable project `agentsecret`. AgentSecret never deletes a project; two setups at the same moment can leave a second `agentsecret`. It is usually empty, but check that it holds no secrets before you delete it in Bitwarden.

## What it does not stop

- **Any program running as you can use what you granted**, up to the daily limit. macOS cannot tell your programs apart. They cannot take the key, widen a grant or add a passkey.
- **A program that controls your terminal or browser** can show you false text. It could print a different admin command, imitate a password prompt, or open a real approval you did not ask for. Read the text before you touch the sensor; Touch ID itself names only the page's address.
- **During an install from your daily account**, a program running as you may be able to read what you type or paste in the terminal, including the token and your password. That is why a separate admin account is better.
- **An address other than the printed one.** An old or false page, for example at plain `localhost:47640`, can show anything. It cannot approve a grant, but it could show a false code during the install.
- **Time without the service.** In safe mode, or when an administrator has switched the service off, launchd may not hold the ports, and the daemon cannot notice that afterwards. Uninstall and install again before you approve anything.
- **The passkey is not proven to be a Touch ID key.** Browsers do not vouch for that. The code you type proves only that it is the key made on the page you saw.
- **A key typed into `daemon add` passes through your terminal and the `agentsecret` process you run.** A hostile program running as you could read it there, or replace either one. For a valuable key, add it in Bitwarden itself and use `daemon grant`.
- **Any program running as you can ask `daemon add`** to store a value of its own, and to create the `agentsecret` project if there is none. It cannot use the key without your Touch ID, so read the name and ID before you approve.
- **Anything with admin rights** gets everything the daemon holds, including the token's right to write.
- **FileVault is not required.** Without it, someone who takes the Mac can read the Bitwarden token from the disk. Limit the machine account to one project, and revoke its token if the Mac is lost.
- **Prompts and replies** pass through the daemon but are never logged. The log holds the time, grant name, result and duration.
- **What the provider stores.** Some calls let the provider keep prompts, files or replies. A granted program can use those options, and the daemon does not check request bodies.
- **A provider that transforms a key** before repeating it, for example as Base64, could still reveal it. The proxy stops only a reply that contains the key as it is.
