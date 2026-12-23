/**
 * The part that runs as root: install, update and uninstall.
 *
 * It runs only from a folder that root alone can write, from files whose SHA-256 was checked there
 * (see bootstrap.ts). Every change goes through `Admin`, which prints it and, in a dry run, stops
 * at printing. Secrets are never part of a printed step.
 */
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  chownSync,
  existsSync,
  lstatSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  closeEnrolment,
  openEnrolment,
  pickCandidate,
  readJson,
  savePasskey,
} from "./enrolment";
import {
  ACCOUNT,
  ACCOUNT_NOTE,
  CONTROL_SOCKET,
  LABEL,
  PAGE_PORT,
  PLIST,
  PROXY_PORT,
  ROOT,
} from "./paths";

const quiet = (program: string, args: string[]) =>
  spawnSync(program, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  });

export class Admin {
  constructor(
    readonly dry: boolean,
    private readonly print: (line: string) => void = console.log,
  ) {}

  say(text: string): void {
    this.print(text);
  }
  run(program: string, ...args: string[]): void {
    this.print(
      `  ${[program, ...args].map((part) => (/^[\w@%+=:,./-]+$/.test(part) ? part : JSON.stringify(part))).join(" ")}`,
    );
    if (this.dry) return;
    if (
      spawnSync(program, args, { stdio: ["ignore", "inherit", "inherit"] })
        .status !== 0
    )
      throw new Error(`Step failed: ${program}`);
  }
  /** A step that may have nothing to do. */
  attempt(program: string, ...args: string[]): void {
    try {
      this.run(program, ...args);
    } catch {
      this.print("  (skipped: not needed or not possible)");
    }
  }
  write(file: string, content: string, mode: number, gid = 0): void {
    this.print(`  write ${file} (root:${gid || "wheel"}, ${mode.toString(8)})`);
    if (this.dry) return;
    const next = `${file}.new`;
    rmSync(next, { force: true });
    writeFileSync(next, content, { mode, flag: "wx" });
    chownSync(next, 0, gid);
    chmodSync(next, mode); // whatever the umask was
    renameSync(next, file);
  }
}

const dictionary = (name: string, entries: string) =>
  `<key>${name}</key><dict>${entries}</dict>`;
const text = (name: string, value: string) =>
  `<key>${name}</key><string>${value}</string>`;
const port = (name: string, family: string, address: string, number: number) =>
  dictionary(
    name,
    text("SockFamily", family) +
      text("SockNodeName", address) +
      text("SockServiceName", String(number)) +
      text("SockType", "stream"),
  );

/** launchd opens both local addresses: browsers try ::1 first for "localhost". */
export function launchdPlist(): string {
  const program = [`${ROOT}/bin/node`, `${ROOT}/app/cli.mjs`, "daemon", "serve"]
    .map((part) => `<string>${part}</string>`)
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
${text("Label", LABEL)}
${text("UserName", ACCOUNT)}${text("GroupName", ACCOUNT)}
<key>ProgramArguments</key><array>${program}</array>
${text("WorkingDirectory", `${ROOT}/state`)}
${dictionary("EnvironmentVariables", text("HOME", `${ROOT}/state`) + text("TMPDIR", `${ROOT}/state/tmp`) + text("PATH", "/usr/bin:/bin") + text("NODE_NO_WARNINGS", "1"))}
${dictionary(
  "Sockets",
  [
    port("PageV4", "IPv4", "127.0.0.1", PAGE_PORT),
    port("PageV6", "IPv6", "::1", PAGE_PORT),
    port("ProxyV4", "IPv4", "127.0.0.1", PROXY_PORT),
    port("ProxyV6", "IPv6", "::1", PROXY_PORT),
    dictionary(
      "Control",
      `${text("SockPathName", CONTROL_SOCKET)}<key>SockPathMode</key><integer>438</integer>`,
    ),
  ].join("\n"),
)}
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>Umask</key><integer>63</integer>
${dictionary("HardResourceLimits", "<key>Core</key><integer>0</integer>")}
${text("StandardOutPath", `${ROOT}/state/daemon.log`)}${text("StandardErrorPath", `${ROOT}/state/daemon.log`)}
</dict></plist>
`;
}

/** Names what is already on this Mac, so install never takes over something it did not make. */
export function existingParts(): string[] {
  const found = [ROOT, PLIST].filter((file) => {
    try {
      return Boolean(lstatSync(file));
    } catch {
      return false;
    }
  });
  for (const record of [`/Users/${ACCOUNT}`, `/Groups/${ACCOUNT}`])
    if (
      quiet("/usr/bin/dscl", [".", "-read", record, "RecordName"]).status === 0
    )
      found.push(record);
  if (quiet("/bin/launchctl", ["print", `system/${LABEL}`]).status === 0)
    found.push(`service ${LABEL}`);
  return found;
}

function busyPorts(): number[] {
  const listening = quiet("/usr/sbin/netstat", ["-an", "-p", "tcp"])
    .stdout.split("\n")
    .filter((line) => line.includes("LISTEN"));
  return [PAGE_PORT, PROXY_PORT].filter((number) =>
    listening.some((line) => line.includes(`.${number} `)),
  );
}

function freeId(): number {
  const used = ["/Users UniqueID", "/Groups PrimaryGroupID"].flatMap((query) =>
    [
      ...quiet("/usr/bin/dscl", [
        ".",
        "-list",
        ...query.split(" "),
      ]).stdout.matchAll(/(-?\d+)$/gm),
    ].map((match) => Number(match[1])),
  );
  if (!used.includes(501)) throw new Error("The user list could not be read.");
  for (let id = 470; id >= 400; id--) if (!used.includes(id)) return id;
  throw new Error("No free user number between 400 and 470.");
}

export interface Owner {
  uid: number;
  name: string;
}

export interface InstallInput {
  /** Root-only folder holding the checked node, bws and cli.mjs. */
  from: string;
  owner: Owner;
  bwsServer?: string;
  /** Machine-account token, already read without echo. Empty in a dry run. */
  token: string;
}

function copyPrograms(admin: Admin, from: string): void {
  for (const [source, target] of [
    ["node", "bin/node"],
    ["bws", "bin/bws"],
    ["cli.mjs", "app/cli.mjs"],
  ]) {
    const next = join(ROOT, `${target}.new`);
    admin.run("/bin/cp", join(from, source!), next);
    admin.run("/usr/sbin/chown", "root:wheel", next);
    admin.run("/bin/chmod", target!.startsWith("bin/") ? "755" : "644", next);
    admin.run("/bin/mv", "-f", next, join(ROOT, target!));
  }
}

export function install(
  admin: Admin,
  { from, owner, bwsServer, token }: InstallInput,
): number {
  const existing = existingParts();
  if (existing.length)
    throw new Error(
      `Already present: ${existing.join(", ")}. Use daemon update or daemon uninstall.`,
    );
  const busy = busyPorts();
  if (busy.length) throw new Error(`Port in use: ${busy.join(", ")}.`);
  const id = freeId();

  admin.say(`1. Programs, owned by root, in ${ROOT}`);
  admin.run("/bin/mkdir", "-m", "755", ROOT, `${ROOT}/bin`, `${ROOT}/app`);
  copyPrograms(admin, from);

  admin.say(
    `2. Hidden user ${ACCOUNT} (number ${id}): no password, no login shell`,
  );
  const create = (record: string, ...pair: string[]) =>
    admin.run(
      "/usr/bin/dscl",
      ".",
      "-create",
      `/${record}/${ACCOUNT}`,
      ...pair,
    );
  create("Groups", "PrimaryGroupID", String(id));
  create("Groups", "Password", "*");
  create("Users", "RealName", ACCOUNT_NOTE);
  create("Users", "UniqueID", String(id));
  create("Users", "PrimaryGroupID", String(id));
  create("Users", "Password", "*");
  create("Users", "UserShell", "/usr/bin/false");
  create("Users", "NFSHomeDirectory", `${ROOT}/state`);
  create("Users", "IsHidden", "1");

  admin.say(
    "3. Folders: config is written by root only, state is private to the daemon, the rest admits one account",
  );
  admin.run(
    "/bin/mkdir",
    "-m",
    "700",
    `${ROOT}/config`,
    `${ROOT}/state`,
    `${ROOT}/state/tmp`,
    `${ROOT}/client`,
    `${ROOT}/run`,
  );
  admin.run("/usr/sbin/chown", `0:${id}`, `${ROOT}/config`);
  admin.run("/bin/chmod", "750", `${ROOT}/config`);
  admin.run("/usr/bin/touch", `${ROOT}/state/daemon.log`);
  admin.run(
    "/usr/sbin/chown",
    "-R",
    `${id}:${id}`,
    `${ROOT}/state`,
    `${ROOT}/client`,
  );
  admin.attempt(
    "/usr/bin/tmutil",
    "addexclusion",
    `${ROOT}/config`,
    `${ROOT}/state`,
  ); // keep the token out of Time Machine
  for (const rule of accessRules(owner.name))
    for (const folder of ["client", "run"])
      admin.run("/bin/chmod", "+a", rule, `${ROOT}/${folder}`);
  admin.write(
    `${ROOT}/config/config.json`,
    JSON.stringify({
      ownerUid: owner.uid,
      ...(bwsServer ? { bwsServer } : {}),
    }),
    0o640,
    id,
  );
  admin.write(`${ROOT}/config/bws-token`, token, 0o640, id);

  admin.say("4. Service, started by launchd, which owns its ports");
  admin.write(PLIST, launchdPlist(), 0o644);
  admin.run("/bin/launchctl", "bootstrap", "system", PLIST);
  return id;
}

/** Let one named account into a folder and read the files that appear in it. */
export const accessRules = (account: string) => [
  `user:${account} allow list,search`,
  `user:${account} allow read,file_inherit,only_inherit`,
];

export function update(
  admin: Admin,
  { from, token }: { from: string; token?: string },
): void {
  if (!existsSync(`${ROOT}/config/config.json`))
    throw new Error("The daemon is not installed.");
  admin.say("1. Replace the programs");
  copyPrograms(admin, from);
  if (token)
    admin.write(
      `${ROOT}/config/bws-token`,
      token,
      0o640,
      lstatSync(`${ROOT}/config`).gid,
    );
  admin.say("2. Restart");
  if (existsSync(PLIST) && readFileSync(PLIST, "utf8") === launchdPlist()) {
    admin.run("/bin/launchctl", "kickstart", "-k", `system/${LABEL}`); // launchd keeps the ports
    return;
  }
  admin.say(
    "  The service definition changed, so the ports close for a moment.",
  );
  admin.attempt("/bin/launchctl", "bootout", `system/${LABEL}`);
  admin.write(PLIST, launchdPlist(), 0o644);
  admin.run("/bin/launchctl", "bootstrap", "system", PLIST);
}

export function uninstall(admin: Admin): void {
  admin.say("1. Stop the service");
  admin.attempt("/bin/launchctl", "bootout", `system/${LABEL}`);
  // Act by user number only if the account is the one install made.
  const record = quiet("/usr/bin/dscl", [
    ".",
    "-read",
    `/Users/${ACCOUNT}`,
    "UniqueID",
    "RealName",
  ]).stdout;
  const id = /^UniqueID: (4\d\d)$/m.exec(record)?.[1];
  if (id && record.includes(ACCOUNT_NOTE)) {
    admin.say(
      "2. End its processes and remove the temporary folders macOS made for it",
    );
    admin.attempt("/usr/bin/pkill", "-9", "-u", id);
    const folders = quiet("/usr/bin/find", [
      "/private/var/folders",
      "-mindepth",
      "2",
      "-maxdepth",
      "2",
      "-type",
      "d",
      "-user",
      id,
    ]).stdout;
    for (const folder of folders.split("\n").filter(Boolean))
      admin.run("/bin/rm", "-rf", folder);
  }
  admin.say("3. Remove files and the account");
  admin.run("/bin/rm", "-f", PLIST);
  admin.run("/bin/rm", "-rf", ROOT);
  for (const kind of ["Users", "Groups"])
    admin.attempt("/usr/bin/dscl", ".", "-delete", `/${kind}/${ACCOUNT}`);
  if (admin.dry) return;
  const left = existingParts();
  if (left.length) throw new Error(`Still there: ${left.join(", ")}`);
  admin.say(
    "Removed. Now revoke the machine account's access token in Bitwarden.",
  );
}

/**
 * Root stores the one passkey whose check code the owner types. `ask` reads a line from the
 * terminal. Without a match nothing is stored.
 */
export async function enrol(
  ask: (question: string) => Promise<string>,
  say: (line: string) => void,
  { configDir, stateDir }: { configDir: string; stateDir: string } = {
    configDir: `${ROOT}/config`,
    stateDir: `${ROOT}/state`,
  },
): Promise<boolean> {
  closeEnrolment(configDir, stateDir);
  openEnrolment(configDir);
  try {
    say(
      `\nOpen http://localhost:${PAGE_PORT}/enrol in your own browser and create the passkey with Touch ID.`,
    );
    for (let tries = 0; tries < 5; tries++) {
      const typed = await ask(
        "Type the code shown on that page (Return alone stops): ",
      );
      if (!typed.trim()) return false;
      try {
        savePasskey(configDir, pickCandidate(stateDir, typed));
        return true;
      } catch (error) {
        if (!(error instanceof Error) || error.message !== "check_code_unknown")
          throw error;
        say(
          "No passkey with that code was offered. Check the page and type it again.",
        );
      }
    }
    return false;
  } finally {
    closeEnrolment(configDir, stateDir);
  }
}

export const installedOwner = () =>
  (readJson(`${ROOT}/config/config.json`) as { ownerUid?: number } | null)
    ?.ownerUid;
