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
import { VERSION } from "../../src/version";
import { FILES, hashesIn } from "./bootstrap";
import {
  newPageHost,
  pageOrigin,
  readConfig,
  type DaemonConfig,
} from "./config";
import {
  closeEnrolment,
  openEnrolment,
  expectPasskey,
  savePasskey,
  takePasskey,
} from "./enrolment";
import {
  ACCOUNT,
  ACCOUNT_NOTE,
  BWS,
  CONTROL_SOCKET,
  LABEL,
  NODE,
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
    if (!this.execute(program, args))
      throw new Error(`Step failed: ${program}`);
  }
  protected execute(program: string, args: string[]): boolean {
    const stdio = ["ignore", "inherit", "inherit"] as const;
    return spawnSync(program, args, { stdio: [...stdio] }).status === 0;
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

/** The account that will use the daemon. Always named, never guessed from whoever ran sudo. */
export function ownerAccount(name: string | undefined): Owner {
  if (!name || !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/.test(name))
    throw new Error(
      "Name the account that will use the daemon: --owner <account>.",
    );
  const uid = Number(quiet("/usr/bin/id", ["-u", name]).stdout.trim() || NaN);
  if (!Number.isInteger(uid) || uid < 501)
    throw new Error(`There is no ordinary account named ${name}.`);
  return { uid, name };
}

/** What root is about to set up, shown before the token is asked for. */
export function summary(
  owner: Owner,
  bwsServer: string | undefined,
  from: string,
): string[] {
  const hashes = hashesIn(from);
  const versions = { node: NODE.version, bws: BWS.version, "cli.mjs": VERSION };
  return [
    "Check every line. Press Ctrl-C to stop; nothing has changed yet.",
    `  Account that may use the daemon: ${owner.name} (${owner.uid})`,
    `  Bitwarden server: ${bwsServer ?? "bitwarden.com (Bitwarden's default)"}`,
    ...(bwsServer
      ? [
          "  WARNING: this is NOT Bitwarden's default server. It will receive the token you type.",
          "  Go on only if you run this server or use bitwarden.eu on purpose.",
        ]
      : []),
    ...FILES.map(
      (name) => `  ${name} ${versions[name]}  SHA-256 ${hashes[name]}`,
    ),
  ];
}

const configText = (config: DaemonConfig) => JSON.stringify(config);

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

/** Stop before anything is asked or changed if this Mac is not ready for an install. */
export function checkFree(): void {
  const existing = existingParts();
  if (existing.length)
    throw new Error(
      `Already present: ${existing.join(", ")}. Use daemon update or daemon uninstall.`,
    );
  const busy = busyPorts();
  if (busy.length) throw new Error(`Port in use: ${busy.join(", ")}.`);
}

export function install(
  admin: Admin,
  { from, owner, bwsServer, token }: InstallInput,
): void {
  checkFree();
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
  create("Groups", "RealName", ACCOUNT_NOTE); // first, so uninstall knows a half-made one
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
    configText({
      ownerUid: owner.uid,
      ownerName: owner.name,
      bwsServer,
      pageHost: newPageHost(),
    }),
    0o640,
    id,
  );
  admin.write(`${ROOT}/config/bws-token`, token, 0o640, id);

  admin.say("4. Service, started by launchd, which owns its ports");
  admin.write(PLIST, launchdPlist(), 0o644);
  admin.run("/bin/launchctl", "bootstrap", "system", PLIST);
}

/** Let one named account into a folder and read the files that appear in it. */
export const accessRules = (account: string) => [
  `user:${account} allow list,search`,
  `user:${account} allow read,file_inherit,only_inherit`,
];

/** Whether launchd has held the ports all along and can go on doing so through an update. */
export const portsStayHeld = (): boolean =>
  existsSync(PLIST) &&
  readFileSync(PLIST, "utf8") === launchdPlist() &&
  quiet("/bin/launchctl", ["print", `system/${LABEL}`]).status === 0;

/**
 * Replace the programs. If the ports were or will be free for even a moment, another program could
 * have served the page's address, so that address and its passkey are given up for new ones.
 * Returns whether a new passkey is needed.
 */
export function update(
  admin: Admin,
  input: { from: string; token?: string; config: DaemonConfig; held: boolean },
): boolean {
  const { from, token, config, held } = input;
  const gid = admin.dry ? 0 : lstatSync(`${ROOT}/config`).gid;
  admin.say("1. Replace the programs");
  copyPrograms(admin, from);
  if (token) admin.write(`${ROOT}/config/bws-token`, token, 0o640, gid);
  admin.say("2. Restart");
  if (held) {
    admin.run("/bin/launchctl", "kickstart", "-k", `system/${LABEL}`);
    return false;
  }
  admin.say(
    "  The ports close for a moment, so the page gets a new address and needs a new passkey.",
  );
  admin.attempt("/bin/launchctl", "bootout", `system/${LABEL}`);
  admin.run("/bin/rm", "-f", `${ROOT}/config/passkey.json`);
  admin.write(
    `${ROOT}/config/config.json`,
    configText({ ...config, pageHost: newPageHost() }),
    0o640,
    gid,
  );
  admin.write(PLIST, launchdPlist(), 0o644);
  admin.run("/bin/launchctl", "bootstrap", "system", PLIST);
  return true;
}

/** What an uninstall looks up on this Mac. Tests supply their own. */
export interface Traces {
  /** The hidden user's number, only if install made that user. */
  accountId(): string | undefined;
  /** User and group records that install made. */
  records(): string[];
  /** Folders macOS made for that user under /private/var/folders. */
  systemFolders(id: string): string[];
  parts(): string[];
}

const thisMac: Traces = {
  accountId() {
    const read = [".", "-read", `/Users/${ACCOUNT}`, "UniqueID", "RealName"];
    const record = quiet("/usr/bin/dscl", read).stdout;
    const id = /^UniqueID: (4\d\d)$/m.exec(record)?.[1];
    return record.includes(ACCOUNT_NOTE) ? id : undefined;
  },
  records: () =>
    [`/Users/${ACCOUNT}`, `/Groups/${ACCOUNT}`].filter((path) =>
      quiet("/usr/bin/dscl", [".", "-read", path, "RealName"]).stdout.includes(
        ACCOUNT_NOTE,
      ),
    ),
  systemFolders(id) {
    const where = ["/private/var/folders", "-mindepth", "2", "-maxdepth", "2"];
    const found = quiet("/usr/bin/find", [...where, "-type", "d", "-user", id]);
    return found.stdout.split("\n").filter(Boolean);
  },
  parts: existingParts,
};

/**
 * No step may stop the ones after it. Secrets go first. The programs go last, so that the same
 * command can be run again if this one was interrupted.
 */
export function uninstall(admin: Admin, traces: Traces = thisMac): void {
  const id = traces.accountId();
  const folders = id ? traces.systemFolders(id) : [];
  admin.say("1. Stop the service");
  admin.attempt("/bin/launchctl", "bootout", `system/${LABEL}`);
  if (id) admin.attempt("/usr/bin/pkill", "-9", "-u", id);
  admin.say("2. Remove the token and everything else the daemon stored");
  for (const name of ["config", "state", "client", "run"])
    admin.attempt("/bin/rm", "-rf", `${ROOT}/${name}`);
  admin.say("3. Remove the service definition, the account and the programs");
  admin.attempt("/bin/rm", "-f", PLIST);
  for (const folder of folders) admin.attempt("/bin/rm", "-rf", folder);
  for (const record of traces.records())
    admin.attempt("/usr/bin/dscl", ".", "-delete", record);
  admin.attempt("/bin/rm", "-rf", ROOT);
  if (admin.dry) return;

  const kept = folders.filter((folder) => existsSync(folder));
  if (kept.length)
    admin.say(
      `macOS protects its own caches for the removed user, even from root, and kept: ${kept.join(", ")}. The daemon never stored anything there.`,
    );
  const left = traces.parts();
  if (left.length)
    throw new Error(
      `Still there: ${left.join(", ")}. Run the uninstall again.`,
    );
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
  places = { configDir: `${ROOT}/config`, stateDir: `${ROOT}/state` },
  patienceMs = 60_000,
): Promise<boolean> {
  const { configDir, stateDir } = places;
  const address = `${pageOrigin(readConfig(configDir).pageHost)}/enrol`;
  closeEnrolment(configDir, stateDir);
  openEnrolment(configDir);
  try {
    say(
      `\nIn the owner's account, open exactly this address and create the passkey with Touch ID:\n\n  ${address}\n`,
    );
    for (let tries = 0; tries < 5; tries++) {
      const typed = await ask(
        "Keep the page open. Type the code it shows (Return alone stops): ",
      );
      if (!typed.trim()) return false;
      try {
        expectPasskey(configDir, typed);
      } catch (error) {
        if ((error as Error).message !== "check_code_invalid") throw error;
        say("The code has 12 letters and digits.");
        continue;
      }
      for (const end = Date.now() + patienceMs; Date.now() < end;) {
        const passkey = takePasskey(stateDir, typed);
        if (passkey) {
          savePasskey(configDir, passkey);
          say("The passkey is stored.");
          return true;
        }
        await new Promise((resolve) => setTimeout(resolve, 200));
      }
      say(
        "The page did not offer a passkey with that code. Check that it is open and type the code again.",
      );
    }
    return false;
  } finally {
    closeEnrolment(configDir, stateDir);
  }
}
