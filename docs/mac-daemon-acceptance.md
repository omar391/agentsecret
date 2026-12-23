# Trying the Mac daemon out

A throwaway install that uses no real secret and contacts nobody. It checks what tests cannot: the hidden user, launchd, restarts and Touch ID. Allow about 40 minutes and two restarts.

- **Admin window**: a terminal in a separate administrator account. Create one in System Settings, Users & Groups, if there is none.
- **Daily window**: a terminal in your normal account, here called `ACCOUNT`.

In place of a real token, use this invented one: `0.00000000-0000-4000-8000-000000000000.FAKEFAKEFAKEFAKE:AAAAAAAAAAAAAAAAAAAAAA==`

`--bws-server https://localhost:9` makes sure it is never sent anywhere. The warning about the server is expected.

## Prepare (daily window)

1. Build from a clean checkout. For a published release, download `cli.mjs` instead.

   ```sh
   git clone --branch feat/mac-daemon <repository> agentsecret-clean
   cd agentsecret-clean && command npm ci && command npm run build:cli
   ```

   `command` skips any alias that turns `npm` into another program; only npm uses this repository's lockfile.

2. Collect the files.

   ```sh
   mkdir /Users/Shared/agentsecret
   cp dist/cli.mjs scripts/accept-mac-daemon.mjs <official node> <official bws> /Users/Shared/agentsecret/
   shasum -a 256 /Users/Shared/agentsecret/cli.mjs
   ```

   Below, `CHECK` means `node /Users/Shared/agentsecret/accept-mac-daemon.mjs`, and `INSTALL` and `UPDATE` mean the two long commands in [mac-daemon.md](mac-daemon.md) with that hash filled in. `INSTALL` also gets `--bws-server https://localhost:9` at the end.

## Run

| #   | Window | Do                                                                                                                                                    | Expect                                                                  |
| --- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| 1   | Admin  | `INSTALL`, then press Ctrl-C at the token question                                                                                                    | It stops                                                                |
| 2   | Daily  | `CHECK removed`                                                                                                                                       | All pass: nothing was left                                              |
| 3   | Admin  | `INSTALL`, paste the invented token                                                                                                                   | It prints an address and waits for a code                               |
| 4   | Daily  | Open that address, check all of it including `:47640`, create the passkey with Touch ID, keep the page open                                           | The page shows a code                                                   |
| 5   | Admin  | Type the code                                                                                                                                         | "The passkey is stored."                                                |
| 6   | Daily  | `CHECK installed`                                                                                                                                     | All pass                                                                |
| 7   | Admin  | `sudo -k -u SECOND /Library/AgentSecret/bin/node /Users/Shared/agentsecret/accept-mac-daemon.mjs other`, with another ordinary account for `SECOND`   | All pass                                                                |
| 8   | Daily  | `node /Users/Shared/agentsecret/cli.mjs daemon grant --name try --provider openai --secret 11111111-2222-4333-8444-555555555555 --per-day 1 --days 1` | `vault_unavailable`                                                     |
| 9   | Admin  | `UPDATE`                                                                                                                                              | "Done.", without a new passkey                                          |
| 10  | Daily  | `CHECK updated`                                                                                                                                       | All pass                                                                |
| 11  | Admin  | `sudo -k plutil -insert ThrottleInterval -integer 11 /Library/LaunchDaemons/com.astronlab.agentsecret.plist`, then `UPDATE`                           | It announces a new address. Create a passkey again, as in steps 4 and 5 |
| 12  | Daily  | `CHECK readdressed`                                                                                                                                   | All pass                                                                |
| 13  | Both   | Restart the Mac. Daily: `CHECK restarted`                                                                                                             | All pass                                                                |
| 14  | Admin  | `sudo -k launchctl bootout system/com.astronlab.agentsecret`                                                                                          |                                                                         |
| 15  | Daily  | `CHECK hold-port`, and leave it running                                                                                                               | It holds the port                                                       |
| 16  | Admin  | `sudo -k launchctl bootstrap system /Library/LaunchDaemons/com.astronlab.agentsecret.plist`                                                           |                                                                         |
| 17  | Daily  | Wait 15 seconds, press Return in the holding window, then `CHECK lost`                                                                                | All pass: the daemon stays down                                         |
| 18  | Both   | Restart the Mac. Daily: `CHECK lost`                                                                                                                  | All pass: it stays down although the port is free                       |
| 19  | Admin  | `UPDATE`                                                                                                                                              | A new address. Create a passkey again                                   |
| 20  | Daily  | `CHECK readdressed`                                                                                                                                   | All pass                                                                |
| 21  | Admin  | `sudo -k rm -rf /Library/AgentSecret/config /Library/AgentSecret/state`, then the uninstall command from mac-daemon.md                                | "Removed.", as after an interrupted uninstall                           |
| 22  | Daily  | `CHECK removed`                                                                                                                                       | All pass                                                                |
| 23  | Admin  | `INSTALL`, paste the token, press Return at the code. Then `sudo -k rm -rf /Library/AgentSecret/app`                                                  | A half-finished install                                                 |
| 24  | Daily  | `node /Users/Shared/agentsecret/cli.mjs daemon uninstall --files /Users/Shared/agentsecret`                                                           | It prints the long command, ending in `uninstall`                       |
| 25  | Admin  | Compare that command with `UPDATE`: only the last word differs. Run it                                                                                | "Removed."                                                              |
| 26  | Daily  | `CHECK removed`                                                                                                                                       | All pass                                                                |

If a check fails, stop and keep the output; it holds no secret.

## What this leaves out

Approving a grant with Touch ID, a real `bws` read and a real provider reply need a secret that Bitwarden can return. To try them without risk, repeat steps 3 to 8 without `--bws-server`, with a machine account that can read one project holding one invented value. Step 8 then opens a real approval page, and the provider refuses the invented key.

Clean up afterwards: delete `/Users/Shared/agentsecret`, the checkout, and the passkeys named "agentsecret" in your browser or in Passwords.
