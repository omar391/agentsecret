/**
 * Closes most of the "swapped installer" gap.
 *
 * The files that a user can write are never run as root. The admin command below uses only
 * programs that macOS protects: it copies three files into a new folder under root's own home,
 * checks their SHA-256 there, and runs the copies. Swapping a file before the copy fails the check;
 * swapping it after the copy changes nothing.
 *
 * What remains: the command itself is text. A program that controls the owner's terminal could show
 * a different command, or a false password prompt. So docs/mac-daemon.md holds the whole command and
 * the owner starts from that copy, not from what this Mac prints. Running it from a separate admin
 * account, whose terminal the owner's programs cannot touch, closes most of the rest.
 */
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { BWS, NODE } from "./paths";

export const ROOT_HOME = "/var/root";
const sha256 = (file: string) =>
  createHash("sha256").update(readFileSync(file)).digest("hex");
const quote = (part: string) =>
  /^[\w@%+=:,./-]+$/.test(part) ? part : `'${part.replaceAll("'", `'\\''`)}'`;

/** What every install folder holds, by these names. */
export const FILES = ["node", "bws", "cli.mjs"] as const;
export type Hashes = Record<(typeof FILES)[number], string>;

/** The script that `sudo /bin/bash -c` runs. $1 is the folder, then come the daemon's arguments. */
export function adminScript(hashes: Hashes): string {
  const list = FILES.map((name) => `"${hashes[name]}  ${name}"`).join(" ");
  return [
    "set -eu; umask 077; export PATH=/usr/bin:/bin:/usr/sbin:/sbin",
    `d=$(mktemp -d ${ROOT_HOME}/agentsecret.XXXXXX); trap "rm -rf $d" EXIT`,
    `for f in ${FILES.join(" ")}; do cp "$1/$f" $d/$f; done; shift; cd $d`,
    `printf "%s\\n" ${list} | shasum -a 256 -c -`,
    `chmod 700 node bws; env -i PATH="$PATH" TERM="\${TERM:-dumb}" $d/node $d/cli.mjs daemon "$@"`,
  ].join("\n");
}

/** `-k` makes sudo ask for the password and leave no ticket for later commands to use. */
export const SUDO = "/usr/bin/sudo -k";

/** What `sudo -k` runs: the script, then the folder and the daemon's arguments. */
const adminArgv = (hashes: Hashes, folder: string, args: string[]) => [
  "/bin/bash",
  "-c",
  adminScript(hashes),
  "agentsecret",
  folder,
  ...args,
];

/** The whole command. For one release only the folder and the arguments differ between Macs. */
export const adminCommandFor = (
  hashes: Hashes,
  folder: string,
  args: string[],
): string => [SUDO, ...adminArgv(hashes, folder, args).map(quote)].join(" ");

export const hashesIn = (folder: string): Hashes => ({
  node: sha256(join(folder, "node")),
  bws: sha256(join(folder, "bws")),
  "cli.mjs": sha256(join(folder, "cli.mjs")),
});

/** Check the user's own files first, so a wrong file is found before any password is typed. */
export function checkedHashes(
  folder: string,
  pinned: { node: string; bws: string } = PINNED,
): Hashes {
  const hashes = hashesIn(folder);
  for (const name of ["node", "bws"] as const)
    if (hashes[name] !== pinned[name])
      throw new Error(
        `${join(folder, name)} is not the pinned official ${name} build.`,
      );
  return hashes;
}

const PINNED = { node: NODE.sha256, bws: BWS.sha256 };

export const adminCommand = (
  folder: string,
  args: string[],
  pinned = PINNED,
): string => adminCommandFor(checkedHashes(folder, pinned), folder, args);

/**
 * The same command as arguments, for `daemon setup` to run without a shell in between. It takes
 * hashes already made, so what the owner was shown is what root enforces.
 */
export const adminRun = (
  hashes: Hashes,
  folder: string,
  args: string[],
): string[] => ["-k", ...adminArgv(hashes, folder, args)];

/** As root, refuse to go on unless we ourselves run from a folder that only root can change. */
export function checkRunningFrom(
  self: { node: string; cli: string },
  trusted: { home: string; uid: number } = { home: ROOT_HOME, uid: 0 },
): string {
  const folder = dirname(realpathSync(self.cli));
  if (
    dirname(folder) !== realpathSync(trusted.home) ||
    realpathSync(self.node) !== join(folder, "node")
  )
    throw new Error(
      "Refusing to run as root from here. Run `agentsecret daemon install` without sudo; it prints the command to use.",
    );
  for (const path of [folder, ...FILES.map((name) => join(folder, name))]) {
    const info = lstatSync(path);
    if (info.isSymbolicLink() || info.uid !== trusted.uid || info.mode & 0o022)
      throw new Error("The staged files can be changed by others.");
  }
  return folder;
}
