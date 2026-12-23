/**
 * Closes most of the "swapped installer" gap.
 *
 * The files that a user can write are never run as root. The admin command below uses only
 * programs that macOS protects: it copies three files into a new folder under root's own home,
 * checks their SHA-256 there, and runs the copies. Swapping a file before the copy fails the check;
 * swapping it after the copy changes nothing.
 *
 * What remains: the command itself is text. A program that controls the owner's terminal could show
 * a different command or a different hash, or a false password prompt. The owner must compare the
 * cli.mjs hash with the published release, on a page the Mac's agents do not control.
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

/** The script that `sudo /bin/bash -c` runs. $1 node, $2 cli.mjs, $3 bws, then the daemon command. */
export function adminScript(hashes: {
  node: string;
  cli: string;
  bws: string;
}): string {
  return [
    "set -eu; umask 077; export PATH=/usr/bin:/bin:/usr/sbin:/sbin",
    `d=$(mktemp -d ${ROOT_HOME}/agentsecret.XXXXXX); trap "rm -rf $d" EXIT`,
    `cp "$1" $d/node; cp "$2" $d/cli.mjs; cp "$3" $d/bws; shift 3; cd $d`,
    `printf "%s\\n" "${hashes.node}  node" "${hashes.cli}  cli.mjs" "${hashes.bws}  bws" | shasum -a 256 -c -`,
    `chmod 700 node bws; env -i PATH="$PATH" TERM="\${TERM:-dumb}" SUDO_UID="$SUDO_UID" $d/node $d/cli.mjs daemon "$@"`,
  ].join("\n");
}

/** Check the user's own files first, so a wrong file is found before any password is typed. */
export function adminCommand(
  files: { node: string; cli: string; bws: string },
  args: string[],
  pinned = { node: NODE.sha256, bws: BWS.sha256 },
): string {
  for (const name of ["node", "bws"] as const)
    if (sha256(files[name]) !== pinned[name])
      throw new Error(
        `${files[name]} is not the pinned official ${name} build.`,
      );
  const script = adminScript({ ...pinned, cli: sha256(files.cli) });
  return [
    "/usr/bin/sudo",
    "/bin/bash",
    "-c",
    script,
    "agentsecret",
    files.node,
    files.cli,
    files.bws,
    ...args,
  ]
    .map(quote)
    .join(" ");
}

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
  for (const path of [
    folder,
    ...["node", "cli.mjs", "bws"].map((name) => join(folder, name)),
  ]) {
    const info = lstatSync(path);
    if (info.isSymbolicLink() || info.uid !== trusted.uid || info.mode & 0o022)
      throw new Error("The staged files can be changed by others.");
  }
  return folder;
}
