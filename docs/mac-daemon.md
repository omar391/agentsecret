# The Mac daemon

The Mac daemon lets programs use proxied AI keys without ever holding them. It runs as its own hidden user, `_agentsecret`. It keeps keys in Bitwarden Secrets Manager, adds them to requests itself, and allows only what you approved with Touch ID.

It supports Macs with Apple silicon. Sign-in sessions are not part of it yet.

## How it works

- **Grants.** A program asks; you read the exact text on the daemon's own page and approve with Touch ID. The signature covers the secret, allowed operation, daily limit and end date. Proxy grants also pin the provider and paths. The daemon checks it again whenever it uses the grant.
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

The daemon calls system functions through Node's experimental `node:ffi`, so Node is pinned. When the pin in `cli/daemon/paths.ts` changes, run `tests/daemon-service.test.ts` and `tests/daemon-deploy.test.ts` with the new Node on a Mac before release.

## Use

Add a new key with one command:

```sh
agentsecret daemon add --name openai-main --provider openai --per-day 500 --days 30
```

The command opens the daemon's approval page and prints its address. Check the same random `.localhost` name and port `:47640` you used at enrolment. If you see a terminal prompt for the key, stop. Use matching versions of the CLI and daemon.

1. Check the name, permanent `proxy` class, provider, Bitwarden server, organization and project ID. If a new project is needed, the page says it will create `agentsecret`. The daemon checks the destination again before saving.
2. Type the key only in the masked field. Touch ID approves one create with that exact entry. The CLI sends only public choices and a page ticket. It accepts no key through arguments, standard input, the environment or a file.
3. The command finishes when storage is confirmed. The browser opens a separate grant for the new secret ID. Check the provider paths, daily limit and expiry before approving access. If the grant fails or expires, the key stays in Bitwarden. Use its ID with `daemon grant` below.

An add, Worker deposit or Worker deploy can wait for approval for five minutes. Only one can be pending at a time. Cancel on the page or stop the waiting command before the write. Expiry and daemon restart discard pending approvals. The daemon allows three add attempts per minute.

Only `stored` confirms a save. A write already sent cannot be cancelled. After `save_outcome_unknown` or a lost connection, check Bitwarden before requesting another approval. The daemon never retries the write. It cannot show, change or delete the key.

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

### Worker deposits (off by default)

Keep deposits off for sensitive values until deploys are independently checked and other deploy paths are closed. Anyone who can deploy code to the Worker can read its secrets. Pinning a version to a request does not prove the Worker's code was reviewed. A separate deploy can still happen between the daemon's last check and the write.

The only switch is the optional `workerDeposit` object in root's daemon `config.json`. Omit it to disable deposits. Remove the old `version` and `bindings` fields if present. Root configures the following at startup.

- `account`, `worker` and `binding` select one existing script and one destination. The destination must be absent or already a `secret_text` binding.
- `tokenId` and `tokenRevision` identify a dedicated Bitwarden record and its exact revision date. Set `scope` to `single-worker-editor` only after verifying that the token has solely [Editor on this Worker](https://developers.cloudflare.com/workers/authorization/workers/). The daemon trusts that review. It cannot detect later policy changes from the token itself. Its ID is permanently reserved as `cloudflare`.
- Optional `secretId` clears one separate Bitwarden ID for the `deposit` class. Never select AI or OAuth credentials. Keep class state through restarts and avoid downgrades.

Each request pins the live version, which must be the latest and serve 100% of traffic. The approval page shows that version and every binding's name and type in name order. Binding values, IDs and other details stay hidden. The daemon checks the version and full bindings again just before writing. It refuses changes, unreadable lists, malformed names or types, and duplicate names.

```sh
agentsecret daemon deposit --worker <script> --binding <name> --mode live --source new
```

Enter a new single-line value only in the masked field on the trusted page. For a stored value, replace `new` with the cleared ID. Check the account, version, source and bindings. Touch ID approves one immediate live deployment within five minutes of the request. Cancel on the page or stop the waiting command before the write. Restart discards pending approvals.

Only `stored` confirms success. After `outcome_unknown` or a lost connection, check Cloudflare before requesting another approval. The daemon never retries. A successful write creates a new version. The next request reads it without a config change or restart.

### Checked Worker deploys (off by default)

Root may set `workerDeploy` in the daemon config at startup. Use the same `account`, `worker`, `tokenId`, `tokenRevision` and `scope` as for deposits, plus `environment`. Both switches work independently. When both are on they must pin the same existing Worker and token.

**Only a disposable, isolated test Worker with no bindings can deploy in this build.** Root must verify isolation before choosing `isolated-test`. Use `production` otherwise. Production and any Worker with bindings require independent proof and return `independent_build_unavailable` without it. The daemon has a verifier interface only. A verifier must authenticate the artifact digest and reviewed commit against a trusted off-Mac builder, repository and workflow for that Worker. Require branch protection and independent review that the local login cannot bypass or change. The CLI release workflow attests a different artifact and relies on an external command.

```sh
agentsecret daemon deploy --worker <script> --folder <absolute-path> --commit <40-lowercase-hex-digits>
```

Supply a folder containing only a self-contained UTF-8 ES module named `worker.js` (1 byte to 3 MiB). The owner must own both folder and file and the daemon must be able to read them. Use a physical path without links. The daemon reads the file once, computes SHA-256 over its bytes and generates the [upload metadata](https://developers.cloudflare.com/workers/configuration/multipart-upload-metadata/) with the live compatibility date. It runs no build commands. Changing the file later cannot change this upload.

**Static assets are not kept.** Check the compatibility date on the approval page. The daemon requires `script_runtime` to contain only a valid compatibility date. It refuses flags, limits, exports, migration tags and all other runtime fields. It rechecks the date after approval and on the staged version before routing traffic.

Review the account, Worker, live version, bindings, secret names, commit and digest on the approval page. The test commit is caller-supplied. Each attempt needs its own Touch ID approval within five minutes. There are no standing grants. The daemon cross-checks the secret list against the live version. With independent proof the supported binding shapes are existing D1 IDs, KV namespace IDs, R2 bucket names and secret names. Cloudflare retains secret values. Unknown or changed bindings stop the deploy.

The daemon [uploads one version](https://developers.cloudflare.com/api/workers/legacy/scripts/versions/methods/create/), checks the returned bindings, latest version and original live version, then [deploys that version](https://developers.cloudflare.com/api/workers/deployments/methods/create/) at 100%. Another writer can still race the final checks. Only `deployed` with a `versionId` confirms success. After `outcome_unknown` or a lost reply, inspect Cloudflare before requesting another approval. An upload can remain staged. The daemon never retries and refuses a live version that is no longer latest.

### Secret classes

Adding an AI key or approving its first proxy grant permanently marks that Bitwarden ID as `proxy`. A request alone claims nothing. An `open` secret cannot become a proxy key, and a proxy key cannot become open. Use a new secret if you need a different class. Revocation, expiry and restarts leave the class in place.

Keep `state/secret-classes.json` across upgrades. If missing, the daemon marks every ID still in `grants.json` as a proxy key, including revoked and expired grants. It stops if the class file is damaged. Version 3.2.0 ignores this file. On every start the daemon marks all stored AI grants as proxy keys, even if previously open. A conflict with a reserved Worker ID stops startup. A key added or granted under 3.2.0 whose grant is no longer stored can remain unmarked. Keep those keys separate from open secrets.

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
- **A watched browser, screen or clipboard** can still expose a key. Use a trusted browser and check the address before typing. Any program running as you can request an add or deposit, so check the operation and destination before approving.
- **Anything with admin rights** gets everything the daemon holds, including the token's right to write.
- **FileVault is not required.** Without it, someone who takes the Mac can read the Bitwarden token from the disk. Limit the machine account to one project, and revoke its token if the Mac is lost.
- **Prompts and replies** pass through the daemon but are never logged. The log holds the time, grant name, result and duration.
- **What the provider stores.** Some calls let the provider keep prompts, files or replies. A granted program can use those options, and the daemon does not check request bodies.
- **A provider that transforms a key** before repeating it, for example as Base64, could still reveal it. The proxy stops only a reply that contains the key as it is.
