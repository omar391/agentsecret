/**
 * `daemon setup`: the install in one command. It builds the same admin command that `daemon install`
 * prints and runs it itself, so sudo asks for the password and the root process asks for the token.
 *
 * What is weaker than pasting the printed command into a clean window: this program, which the
 * owner's account can change, is what starts sudo. See docs/mac-daemon.md.
 */
import { spawnSync } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { userInfo } from "node:os";
import { ownerAccount, summary } from "./admin";
import { adminRun, checkedHashes, SUDO } from "./bootstrap";
import { callDaemon, checkedServer } from "./commands";
import { PLIST, ROOT } from "./paths";

const world = {
  platform: () => `${process.platform}-${process.arch}`,
  uid: () => process.getuid!(),
  account: () => userInfo().username,
  terminal: () =>
    Boolean(
      process.stdin.isTTY && process.stdout.isTTY && process.stderr.isTTY,
    ),
  installed: () => existsSync(ROOT) || existsSync(PLIST),
  /** The terminal is handed over as it is: nothing is read or recorded here. */
  run: (program: string, args: string[]) =>
    spawnSync(program, args, { stdio: "inherit" }).status,
  /** Undefined when the service cannot be asked, as from another account. */
  passkey: () =>
    callDaemon("status").then(
      (status) => (status as { passkey: boolean }).passkey,
      () => undefined,
    ),
  say: (line: string) => console.log(line),
  /** The official builds; tests use stand-ins. */
  pinned: undefined as { node: string; bws: string } | undefined,
};

export async function setup(
  values: { files?: string; owner?: string; "bws-server"?: string },
  deps: typeof world = world,
): Promise<void> {
  if (deps.platform() !== "darwin-arm64")
    throw new Error("The daemon supports Macs with Apple silicon only.");
  if (!deps.terminal())
    throw new Error(
      "daemon setup needs a terminal, because sudo and the token prompt read from it. Run it yourself in a terminal window.",
    );
  if (deps.uid() === 0)
    throw new Error("Run daemon setup without sudo; it asks for the password.");
  if (deps.installed())
    throw new Error(
      "The daemon is already installed. Add a key with `agentsecret daemon add`. For new program files run `agentsecret daemon update --files <folder>`; to start over run `agentsecret daemon uninstall` first.",
    );
  if (!values.files)
    throw new Error(
      "Pass --files <folder> with node, bws and cli.mjs, as docs/mac-daemon.md describes.",
    );
  const bwsServer = checkedServer(values["bws-server"]);
  const owner = ownerAccount(values.owner ?? deps.account());
  const folder = realpathSync(values.files);
  // Hashed once: the summary and the command root runs cannot disagree.
  const hashes = checkedHashes(folder, deps.pinned);
  const args = adminRun(hashes, folder, [
    "install",
    "--owner",
    owner.name,
    ...(bwsServer ? ["--bws-server", bwsServer] : []),
  ]);
  summary(owner, bwsServer, hashes).forEach(deps.say);
  deps.say(
    `\nRunning the admin command of docs/mac-daemon.md with ${SUDO}. It asks for your password, then for the token.\n`,
  );
  if (deps.run("/usr/bin/sudo", args) !== 0)
    throw new Error(
      `Setup did not finish. If files are left, \`agentsecret daemon uninstall --files ${values.files}\` prints the command that removes them.`,
    );
  if (owner.name === deps.account() && (await deps.passkey()) === false) {
    deps.say(
      `\nNo passkey is stored yet. Run: agentsecret daemon update --files ${values.files} --new-passkey`,
    );
    return;
  }
  deps.say(
    `\nNext, ${owner.name === deps.account() ? "" : `in the account ${owner.name}, `}add a key:\n\n  agentsecret daemon add --name openai-main --provider openai --per-day 500 --days 30`,
  );
}
