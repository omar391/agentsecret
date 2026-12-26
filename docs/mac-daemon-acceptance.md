# First use of the Mac daemon

The short list below takes one sitting, about 30 minutes, and no restart. It starts with an invented value and ends with one low-value key. The further checks after it can wait; each says when it is needed.

If any step shows something else than described, go to [If a step fails](#if-a-step-fails).

## Before you start

**The files.** `/Users/Shared/agentsecret` must hold four files: `cli.mjs`, `accept-mac-daemon.mjs`, `node` and `bws`. [Collecting the files](#collecting-the-files) says how to put them there.

**In Bitwarden Secrets Manager** (the web page): create a machine account, give it **no** project, and create an access token for it. Bitwarden shows the token once. Keep that page open until step 9.

The daemon creates a project named `agentsecret` at step 17, and this account can write to it. To keep the account read-only instead, see [Which account](mac-daemon.md#which-account) and use `daemon grant`.

**At OpenAI:** create a project with a hard spending limit you can afford to lose, and a key in it. Do not put the key anywhere yet.

## Short list

Two windows are used. The **clean window** is for everything with your password. The **normal window** is an ordinary terminal in your daily account.

1. **Stop every agent.** Quit their apps and close the terminals they run in. Then, in the normal window:

   ```sh
   ps -axww -o pid=,command= | grep -iE '[c]laude|[c]odex|[l]ocalloop|[/ ]agy( |$)|[C]ursor\.app' | cut -c1-150
   ```

   You should see nothing. Add the names of any other agents you use. If a line stays, run `kill` with the number at its start. If it comes back, a background service starts it: switch that off in System Settings > General > Login Items & Extensions, and repeat this step.

2. **Open the clean window.** If you have a separate administrator account, do this there. In Terminal choose Shell > New Command, switch "Run command inside a shell" off, enter this and click Run:

   ```sh
   /usr/bin/env -i TERM=xterm-256color /bin/bash --noprofile --norc
   ```

   You should see a plain prompt such as `bash-3.2$`.

3. **Look for commands that need no password.** In the clean window:

   ```sh
   /usr/bin/sudo -k /bin/cat /etc/sudoers.d/*
   ```

   You should see only rules you know, each for named commands. Stop if a line gives `NOPASSWD: ALL` to any account that you or your agents use, or names a program file that such an account can change: that account already has admin rights, and the daemon cannot protect anything from it.

4. **Look for scheduled jobs.** In the clean window:

   ```sh
   /usr/bin/sudo -k /bin/ls -l /var/at/tabs
   ```

   You should see `total 0`, or files only for accounts whose scheduled jobs you know. A file named `root` that you did not make is a reason to stop.

5. **Check the program.** In the normal window:

   ```sh
   shasum -a 256 /Users/Shared/agentsecret/cli.mjs
   ```

   You should see the hash of the reviewed program. For a release, read that hash on your phone, as [Which hash to trust](mac-daemon.md#install) describes. For a local build, use the hash the review names; it has no independent source, so use this build only with the low-value key.

`agentsecret daemon setup` does steps 6 to 9 in one command. It is weaker, as [`daemon setup`](mac-daemon.md#one-command-daemon-setup) says, so this first use keeps the printed command.

6. **Print the install command.** In the normal window:

   ```sh
   node /Users/Shared/agentsecret/cli.mjs daemon install --files /Users/Shared/agentsecret --owner "$(id -un)"
   ```

   You should see a command that starts with `/usr/bin/sudo -k /bin/bash -c`. Compare it with the one under "Install" in [mac-daemon.md](mac-daemon.md): only the `cli.mjs` hash, which must be the one from step 5, and the account name at the end may differ.

7. **Run it.** Copy it into the clean window, press Return and type your password. In a separate administrator account, copy it from [mac-daemon.md](mac-daemon.md) instead and fill in the hash and your daily account's name. You should see `node: OK`, `bws: OK` and `cli.mjs: OK`.

8. **Read the summary.** You should see your daily account, `bitwarden.com (Bitwarden's default)`, and the hash from step 5. If anything differs or a warning appears, press Ctrl-C.

9. **Paste the access token** from Bitwarden into the clean window and press Return. Nothing appears while you paste. You should then see the install steps and an address that ends in `.localhost:47640/enrol`.

10. **Clear the clipboard.** In the normal window, run `pbcopy < /dev/null`. It prints nothing.

11. **Open the address** from step 9 in the browser of your daily account. Compare the whole address in that tab with the clean window, including `:47640`. You should see "Create the approval passkey".

12. **Create the passkey.** Click "Create passkey with Touch ID". You should see a code of 12 letters and digits. Leave the page open.

13. **Type the code** into the clean window. You should see `The passkey is stored.` and `Done.`

14. **Check the install.** In the normal window:

    ```sh
    node /Users/Shared/agentsecret/accept-mac-daemon.mjs installed
    ```

    You should see a last line that says all checks passed.

15. **Find a second account.** In the normal window:

    ```sh
    dscl . -list /Users UniqueID | awk '$2 > 500 {print $1}'
    ```

    You should see your own account and perhaps others. Take another one and check that it is not an administrator, with its name in place of `SECOND`:

    ```sh
    dseditgroup -o checkmember -m SECOND admin
    ```

    You should see "is NOT a member of admin". If you have no such account, skip step 16.

16. **Check from that account.** In the clean window, with its name in place of `SECOND`:

    ```sh
    cd /
    /usr/bin/sudo -k -u SECOND /Library/AgentSecret/bin/node /Users/Shared/agentsecret/accept-mac-daemon.mjs other
    ```

    You should see a last line that says all checks passed.

17. **Add the invented value.** In the normal window:

    ```sh
    node /Users/Shared/agentsecret/cli.mjs daemon add --name first --provider openai --per-day 5 --days 1
    ```

    At `Secret value (hidden):` type `invented-value-not-a-key` and press Return. Nothing appears. You should then see `Stored in Bitwarden as secret` with an ID, the text of the grant and an address. The command then waits.

18. **Approve it.** Open that address and check that it is on the same `.localhost:47640` name as before. Read every line: `"first"`, `https://api.openai.com`, `Daily limit: 5 calls`, and tomorrow's date. Click "Approve with Touch ID". You should see "Approved." on the page and in the normal window.

19. **Make one call with the invented value.** In the normal window:

    ```sh
    printf 'Authorization: Bearer %s' "$(cat /Library/AgentSecret/client/first)" |
      curl -sS -w '\nHTTP %{http_code}\n' -H @- -H 'Content-Type: application/json' \
        -d '{"model":"gpt-4o-mini","max_tokens":5,"messages":[{"role":"user","content":"Say hi"}]}' \
        http://127.0.0.1:47641/v1/chat/completions
    ```

    You should see OpenAI's message that the API key is incorrect, and `HTTP 401`. A message that starts with `AgentSecret:` comes from the daemon instead, and means that this step failed.

20. **Read the log.** In the normal window:

    ```sh
    node /Users/Shared/agentsecret/cli.mjs daemon audit
    ```

    You should see `secret_added`, `grant_requested`, `grant_approved` and `ai_call` with status 401 for `first`, and no key. Refusals from the checks in steps 14 and 16 are there too.

21. **Put the low-value key in.** In Bitwarden, in the project `agentsecret`, change the value of the secret `first` to the OpenAI key. Do not create a new secret: the grant is for this ID. Then clear the clipboard as in step 10.

22. **Wait 10 minutes.** The daemon reads a changed value only then.

23. **Call again** with the command from step 19. You should see `HTTP 200` and a short reply. `HTTP 404` with a message about the model also shows that the key works; the model name has then been retired.

Your agents may run again now. The grant ends after a day. Ask for a longer one as [Use](mac-daemon.md#use) describes.

**At the next ordinary restart of the Mac,** before you approve anything, run this in the normal window:

```sh
node /Users/Shared/agentsecret/accept-mac-daemon.mjs restarted
```

You should see a last line that says all checks passed. If not, approve nothing and go to the next section.

## If a step fails

1. In Bitwarden, open the machine account and revoke its access token.
2. If step 21 is done, delete the key at OpenAI.
3. Stop. Keep what the terminal printed; it holds no secret.

To remove the daemon, run the command under "Uninstall" in [mac-daemon.md](mac-daemon.md) in the clean window. If the install stopped half-way, that section says what to use instead.

## Collecting the files

In the normal window. Start in an empty folder.

1. Get `cli.mjs` and the checker. For a published release, download `cli.mjs` from it, and take `scripts/accept-mac-daemon.mjs` from the same commit. For a local build, run this with the address of this repository, or the path of a checkout, in place of `REPOSITORY`, and the reviewed commit in place of `COMMIT`:

   ```sh
   git clone REPOSITORY agentsecret-clean
   cd agentsecret-clean
   git checkout COMMIT
   command npm ci
   command npm run build:cli
   ```

   `command` skips an alias that turns `npm` into another program. Only npm uses this repository's lockfile, and another program gives another hash.

2. Get Node and bws. Each checksum line should end in `OK`.

   ```sh
   curl -fsSLO https://nodejs.org/dist/v26.15.1/node-v26.15.1-darwin-arm64.tar.xz
   curl -fsSLO https://github.com/bitwarden/sdk-sm/releases/download/bws-v2.1.0/bws-aarch64-apple-darwin-2.1.0.zip
   tar xf node-v26.15.1-darwin-arm64.tar.xz
   unzip -q bws-aarch64-apple-darwin-2.1.0.zip bws
   echo "7bc30ef77e903a8c55b5a37593066215598f18069d0f054d4b90db5011749470  node-v26.15.1-darwin-arm64/bin/node" | shasum -a 256 -c
   echo "2ab334434f09c1d4f3dcd4266661208cfc317c246fae02896163a1d93633aff8  bws" | shasum -a 256 -c
   ```

3. Put all four in place. This is for a local build; for a release, use the two downloaded files instead of the first two.

   ```sh
   mkdir /Users/Shared/agentsecret
   cp dist/cli.mjs scripts/accept-mac-daemon.mjs node-v26.15.1-darwin-arm64/bin/node bws /Users/Shared/agentsecret/
   ```

## Further checks

None of these is needed for the first low-value key. `CHECK` means `node /Users/Shared/agentsecret/accept-mac-daemon.mjs` in the normal window, and should end with all checks passed. `UPDATE` and `UNINSTALL` mean the commands under those headings in [mac-daemon.md](mac-daemon.md), in the clean window. Fill in the hash of the `cli.mjs` that is in the folder. `sudo` commands belong in the clean window.

### Replace a synthetic secret with Touch ID

1. In Bitwarden, create a disposable secret with value `practice-old` and a note in one writable project. Check whether the web vault lists that value in history on your cloud account.
2. Run `agentsecret daemon grant-update --name practice --secret <id> --per-day 3 --days 1`. Check the ID, daily limit, substitution warning and history line. Approve once with Touch ID.
3. Run `printf %s practice-new | agentsecret daemon update-secret --name practice`. Expect `updated` to be true. Compare `previousKept` with the history you saw. Verify the new value, unchanged name, note and project, and whether history now includes both values. Record whether cloud history was available.
4. Change the value in the web vault. Repeat step 3 and expect `secret_changed_elsewhere`. Verify the web edit remains. Run `agentsecret daemon revoke --name practice`.

### Update with the ports kept

**When:** at your first update.

1. `CHECK updated` before the update, so that the current address is recorded.
2. `UPDATE`. You should see `Done.` and no request for a passkey.
3. `CHECK updated`.

### Update that changes the address

**When:** the first time an update announces a new address, or before you store a more valuable key.

1. To cause it on purpose, change the service definition:

   ```sh
   /usr/bin/sudo -k /usr/bin/plutil -insert ThrottleInterval -integer 11 /Library/LaunchDaemons/com.astronlab.agentsecret.plist
   ```

2. `UPDATE`. You should see that the page gets a new address. Create a new passkey as in steps 11 to 13. All grants end.
3. `CHECK readdressed`.

### A port that another program took first

**When:** before you store a more valuable key. It needs a restart.

1. Stop the service:

   ```sh
   /usr/bin/sudo -k /bin/launchctl bootout system/com.astronlab.agentsecret
   ```

2. `CHECK hold-port`. It says that it holds the port. Leave it running.
3. Start the service:

   ```sh
   /usr/bin/sudo -k /bin/launchctl bootstrap system /Library/LaunchDaemons/com.astronlab.agentsecret.plist
   ```

4. Wait 15 seconds, press Return in the holding window, then `CHECK lost`: the daemon stays down.
5. Restart the Mac, then `CHECK lost`: it stays down although the port is free.
6. `UPDATE`, and create a new passkey as in steps 11 to 13.
7. `CHECK readdressed`.

### Interrupted uninstall and install

**When:** before a release that changes install or uninstall. Use only an install you want to lose.

1. Remove part of it, as an interrupted uninstall would:

   ```sh
   /usr/bin/sudo -k /bin/rm -rf /Library/AgentSecret/config /Library/AgentSecret/state
   ```

2. `UNINSTALL`. You should see "Removed."
3. `CHECK removed`.
4. Install as in steps 6 to 9, but add `--bws-server https://localhost:9` to the command in step 6, but press Ctrl-C when it asks for the token.
5. `CHECK removed`: nothing was left behind.
6. Install the same way again, and paste this invented token: `0.00000000-0000-4000-8000-000000000000.FAKEFAKEFAKEFAKE:AAAAAAAAAAAAAAAAAAAAAA==`. The warning about the server is expected; the token is sent nowhere. Create a passkey as in steps 11 to 13.
7. Ask for a grant that Bitwarden cannot serve, in the normal window. You should see `vault_unavailable`.

   ```sh
   node /Users/Shared/agentsecret/cli.mjs daemon grant --name try --provider openai --secret 11111111-2222-4333-8444-555555555555 --per-day 1 --days 1
   ```

8. Make it a half-finished install:

   ```sh
   /usr/bin/sudo -k /bin/rm -rf /Library/AgentSecret/app
   ```

9. Print the command that removes it, in the normal window:

   ```sh
   node /Users/Shared/agentsecret/cli.mjs daemon uninstall --files /Users/Shared/agentsecret
   ```

10. Compare it with `UPDATE`: only the last word differs. Run it in the clean window. You should see "Removed."
11. `CHECK removed`.

When you no longer need the daemon, also delete `/Users/Shared/agentsecret` and the passkeys named "agentsecret" in your browser or in Passwords.
