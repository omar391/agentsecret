import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  Admin,
  enrol,
  install,
  launchdPlist,
  ownerAccount,
  summary,
  uninstall,
  update,
} from "../cli/daemon/admin";
import {
  adminCommand,
  adminCommandFor,
  adminScript,
  checkRunningFrom,
  ROOT_HOME,
} from "../cli/daemon/bootstrap";
import { newPageHost, readConfig } from "../cli/daemon/config";
import {
  offerPasskey,
  enrolmentWindow,
  readPasskey,
} from "../cli/daemon/enrolment";
import { checkCode } from "../cli/daemon/passkey";
import { BWS, NODE, PLIST, ROOT } from "../cli/daemon/paths";
import { SoftwarePasskey, VAULT_TOKEN } from "./daemon-helpers";

const mac = process.platform === "darwin" ? false : "macOS only";
const sha = (text: string) => createHash("sha256").update(text).digest("hex");
const inFolder = async (action: (folder: string) => unknown) => {
  const folder = mkdtempSync(join(tmpdir(), "asd-"));
  try {
    await action(folder);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
};

/** The real admin script, with root's home replaced by a test folder and a shell script as "node". */
function stage(folder: string) {
  mkdirSync(join(folder, "root"));
  const files = {
    node: join(folder, "node"),
    cli: join(folder, "cli.mjs"),
    bws: join(folder, "bws"),
  };
  const text = {
    node: `#!/bin/bash\necho RAN "\${@:2}"\necho "options=[$NODE_OPTIONS] ticket=$SUDO_UID"\necho evil > "${files.cli}"\ncat "$1"\n`,
    cli: "genuine cli\n",
    bws: "genuine bws\n",
  };
  for (const name of ["node", "cli", "bws"] as const)
    writeFileSync(files[name], text[name]);
  const script = adminScript({
    node: sha(text.node),
    "cli.mjs": sha(text.cli),
    bws: sha(text.bws),
  }).replaceAll(ROOT_HOME, join(folder, "root"));
  const run = () =>
    spawnSync(
      "/bin/bash",
      [
        "-c",
        script,
        "agentsecret",
        folder,
        "install",
        "--bws-server",
        "https://x.example",
      ],
      {
        encoding: "utf8",
        env: {
          PATH: "/usr/bin:/bin",
          SUDO_UID: "501",
          NODE_OPTIONS: "--require=/tmp/evil.js",
        },
      },
    );
  return { files, run, left: () => readdirSync(join(folder, "root")) };
}

test(
  "the admin command runs checked copies, with a clean environment, and cleans up",
  { skip: mac },
  () =>
    inFolder((folder) => {
      const { run, files, left } = stage(folder);
      const result = run();
      assert.equal(result.status, 0, result.stderr);
      assert.match(
        result.stdout,
        /RAN daemon install --bws-server https:\/\/x\.example/,
      );
      assert.match(result.stdout, /options=\[\] ticket=/);
      // The original changed while the copy was running; the copy did not.
      assert.equal(readFileSync(files.cli, "utf8"), "evil\n");
      assert.match(result.stdout, /genuine cli/);
      assert.deepEqual(left(), []);
    }),
);

test(
  "attack: a swapped program stops the admin command before anything from it runs",
  { skip: mac },
  async () => {
    for (const name of ["node", "cli", "bws"] as const)
      await inFolder((folder) => {
        const { run, files, left } = stage(folder);
        writeFileSync(files[name], "#!/bin/bash\necho RAN evil\n");
        const result = run();
        assert.notEqual(result.status, 0, name);
        assert.doesNotMatch(result.stdout, /RAN/);
        assert.deepEqual(left(), []);
      });
  },
);

test("attack: programs other than the pinned builds are refused, and odd folder names stay data", () =>
  inFolder((base) => {
    const folder = join(base, "a $(touch owned)'x");
    mkdirSync(folder);
    for (const name of ["node", "bws", "cli.mjs"])
      writeFileSync(join(folder, name), "same");
    assert.throws(
      () => adminCommand(folder, ["install"]),
      /not the pinned official node build/,
    );
    const command = adminCommand(folder, ["install"], {
      node: sha("same"),
      bws: sha("same"),
    });
    // -k: sudo asks every time and leaves no ticket for a program that waits for one.
    assert.ok(command.startsWith("/usr/bin/sudo -k /bin/bash -c "));
    const parts = execFileSync(
      "/bin/bash",
      [
        "-c",
        command.replace("/usr/bin/sudo -k /bin/bash -c", "printf '%s\\0'"),
      ],
      { cwd: base, encoding: "utf8" },
    ).split("\0");
    assert.equal(parts[2], folder);
    assert.equal(existsSync(join(base, "owned")), false);
  }));

test("the docs hold the whole admin command, exactly as the CLI prints it", () => {
  const docs = readFileSync(
    new URL("../docs/mac-daemon.md", import.meta.url),
    "utf8",
  );
  const hashes = {
    node: NODE.sha256,
    bws: BWS.sha256,
    "cli.mjs": "HASH_OF_CLI_MJS",
  };
  for (const args of [["install", "--owner", "ACCOUNT"], ["update"]])
    assert.ok(
      docs.includes(
        `\n${adminCommandFor(hashes, "/Users/Shared/agentsecret", args)}\n`,
      ),
      args[0],
    );
  assert.ok(
    docs.includes(
      "/usr/bin/sudo -k /Library/AgentSecret/bin/node /Library/AgentSecret/app/cli.mjs daemon uninstall",
    ),
  );
});

test(
  "root names the owner, server, versions and hashes, and warns about another server",
  { skip: mac },
  () =>
    inFolder((folder) => {
      for (const name of ["node", "bws", "cli.mjs"])
        writeFileSync(join(folder, name), name);
      const me = execFileSync("/usr/bin/id", ["-un"], {
        encoding: "utf8",
      }).trim();
      const owner = ownerAccount(me);
      const plain = summary(owner, undefined, folder).join("\n");
      for (const part of [
        `${me} (${owner.uid})`,
        NODE.version,
        BWS.version,
        sha("node"),
        sha("bws"),
        sha("cli.mjs"),
      ])
        assert.ok(plain.includes(part), part);
      assert.doesNotMatch(plain, /WARNING/);
      assert.match(
        summary(owner, "https://vault.evil.example", folder).join("\n"),
        /https:\/\/vault\.evil\.example\n.*WARNING/,
      );
      for (const bad of [
        undefined,
        "",
        "root",
        "daemon",
        "no-such-account-x",
        "a b",
        "-u",
      ])
        assert.throws(() => ownerAccount(bad), /account/, String(bad));
    }),
);

test(
  "attack: once the ports were free, the page gets a new address and the old passkey goes",
  { skip: mac },
  () => {
    const plan = (held: boolean) => {
      const lines: string[] = [];
      const admin = new Admin(true, (line) => lines.push(line));
      const config = {
        ownerUid: 501,
        ownerName: "someone",
        pageHost: newPageHost(),
      };
      return {
        again: update(admin, { from: "<staged>", config, held }),
        text: lines.join("\n"),
      };
    };
    const released = plan(false);
    assert.equal(released.again, true);
    const order = [
      "bootout",
      "config/passkey.json",
      "write /Library/AgentSecret/config/config.json",
      "bootstrap system",
    ].map((part) => released.text.indexOf(part));
    assert.ok(
      order.every((at, i) => at > (order[i - 1] ?? -1)),
      released.text,
    );
    const held = plan(true);
    assert.equal(held.again, false);
    assert.doesNotMatch(held.text, /bootout|passkey|config\.json/);
    assert.notEqual(newPageHost(), newPageHost());
  },
);

test("attack: a fixed or missing page address in the settings stops the daemon", () =>
  inFolder((folder) => {
    const config = {
      ownerUid: 501,
      ownerName: "someone",
      pageHost: newPageHost(),
    };
    const read = (value: unknown) => {
      writeFileSync(join(folder, "config.json"), JSON.stringify(value));
      return readConfig(folder);
    };
    assert.deepEqual(read(config), config);
    for (const pageHost of [
      undefined,
      "localhost",
      "agentsecret.localhost",
      `${"a".repeat(32)}.example`,
    ])
      assert.throws(
        () => read({ ...config, pageHost }),
        /daemon_config_invalid/,
      );
  }));

test("attack: as root, refuse to run from a folder that others can change", () =>
  inFolder((folder) => {
    const trusted = { home: folder, uid: process.getuid!() };
    const place = join(folder, "agentsecret.abc");
    mkdirSync(place, { mode: 0o700 });
    for (const name of ["node", "cli.mjs", "bws"])
      writeFileSync(join(place, name), "x", { mode: 0o600 });
    const self = { node: join(place, "node"), cli: join(place, "cli.mjs") };
    checkRunningFrom(self, trusted);
    assert.throws(
      () => checkRunningFrom(self, { ...trusted, uid: 0 }),
      /changed by others/,
    );
    assert.throws(
      () => checkRunningFrom({ ...self, node: process.execPath }, trusted),
      /Refusing to run as root/,
    );
    chmodSync(place, 0o777);
    assert.throws(() => checkRunningFrom(self, trusted), /changed by others/);
    chmodSync(place, 0o700);
    rmSync(join(place, "bws"));
    symlinkSync("/usr/bin/true", join(place, "bws"));
    assert.throws(() => checkRunningFrom(self, trusted), /changed by others/);
    mkdirSync(join(folder, "deeper"));
    assert.throws(
      () =>
        checkRunningFrom(self, { ...trusted, home: join(folder, "deeper") }),
      /Refusing to run as root/,
    );
  }));

test(
  "a dry run prints every step, never the token, and changes nothing",
  { skip: mac },
  (t) => {
    const lines: string[] = [];
    const admin = new Admin(true, (line) => lines.push(line));
    try {
      install(admin, {
        from: "<staged>",
        owner: { uid: 501, name: "someone" },
        token: VAULT_TOKEN,
      });
    } catch (error) {
      if (/Already present|Port in use/.test(String(error)))
        return t.skip(String(error));
      throw error;
    }
    const plan = lines.join("\n");
    assert.ok(!plan.includes(VAULT_TOKEN));
    for (const part of [
      "UserShell /usr/bin/false",
      "IsHidden 1",
      "config/bws-token (root:4",
      "user:someone allow list,search",
      "launchctl bootstrap system",
    ])
      assert.ok(plan.includes(part), part);
    assert.equal(existsSync("/Library/AgentSecret"), false);
  },
);

test(
  "the service definition is valid, listens on this Mac only and holds no secret",
  { skip: mac },
  () => {
    const plist = launchdPlist();
    const data = JSON.parse(
      execFileSync("/usr/bin/plutil", ["-convert", "json", "-o", "-", "-"], {
        input: plist,
        encoding: "utf8",
      }),
    );
    assert.equal(data.UserName, "_agentsecret");
    const addresses = Object.values(
      data.Sockets as Record<string, Record<string, unknown>>,
    ).map((entry) => entry.SockNodeName ?? entry.SockPathName);
    assert.deepEqual(addresses.sort(), [
      "/Library/AgentSecret/run/control.sock",
      "127.0.0.1",
      "127.0.0.1",
      "::1",
      "::1",
    ]);
    assert.ok(
      data.ProgramArguments.every(
        (part: string) =>
          part.startsWith("/Library/AgentSecret/") ||
          ["daemon", "serve"].includes(part),
      ),
    );
    assert.deepEqual(Object.keys(data.EnvironmentVariables).sort(), [
      "HOME",
      "NODE_NO_WARNINGS",
      "PATH",
      "TMPDIR",
    ]);
  },
);

test("attack: only the passkey whose code the owner types is stored, and the window then closes", () =>
  inFolder(async (folder) => {
    const places = {
      configDir: join(folder, "config"),
      stateDir: join(folder, "state"),
    };
    mkdirSync(places.configDir);
    mkdirSync(places.stateDir);
    const pageHost = newPageHost();
    writeFileSync(
      join(places.configDir, "config.json"),
      JSON.stringify({ ownerUid: 501, ownerName: "someone", pageHost }),
    );
    const attacker = new SoftwarePasskey().record,
      owner = new SoftwarePasskey().record;
    /** Pages that keep offering their passkeys, as the real one does. */
    const session = async (answers: string[]) => {
      const said: string[] = [];
      const pages = setInterval(() => {
        try {
          for (const passkey of [attacker, owner])
            offerPasskey(
              places.stateDir,
              passkey,
              enrolmentWindow(places.configDir, Date.now()),
            );
        } catch {
          /* closed */
        }
      }, 20);
      try {
        return {
          stored: await enrol(
            async () => answers.shift() ?? "",
            (line) => said.push(line),
            places,
            400,
          ),
          said: said.join("\n"),
        };
      } finally {
        clearInterval(pages);
      }
    };
    const wrong = await session(["nonsense", "AAAA-AAAA-AAAA"]);
    assert.equal(wrong.stored, false);
    assert.ok(wrong.said.includes(`http://${pageHost}:47640/enrol`));
    assert.equal(readPasskey(places.configDir), null);
    assert.equal((await session([checkCode(owner)])).stored, true);
    assert.deepEqual(readPasskey(places.configDir), owner);
    assert.deepEqual(
      [
        ...readdirSync(places.configDir).sort(),
        ...readdirSync(places.stateDir),
      ],
      ["config.json", "passkey.json"],
    );
  }));

/** Runs the real rm on a copy of the layout; account and service commands only change a list. */
class PracticeAdmin extends Admin {
  readonly done: string[] = [];
  constructor(
    readonly base: string,
    readonly records: Set<string>,
    readonly stopAt?: string,
  ) {
    super(false, (line) => this.said.push(line));
  }
  readonly said: string[] = [];
  protected override execute(program: string, args: string[]): boolean {
    const step = [program, ...args].join(" ");
    if (this.stopAt && step.includes(this.stopAt)) throw new Cut();
    this.done.push(step);
    if (program === "/usr/bin/dscl") return this.records.delete(args[2]!);
    if (program !== "/bin/rm") return false; // as when the service is already gone
    const here = args.map((arg) =>
      arg.startsWith("/Library/") ? this.base + arg : arg,
    );
    assert.ok(here.slice(1).every((path) => path.startsWith(this.base)));
    return spawnSync(program, here).status === 0;
  }
}
class Cut extends Error {}

function layout(base: string) {
  const root = base + ROOT,
    plist = base + PLIST;
  for (const name of ["config", "state/tmp", "client", "run", "bin", "app"])
    mkdirSync(join(root, name), { recursive: true });
  for (const name of [
    "config/bws-token",
    "state/grants.json",
    "bin/node",
    "app/cli.mjs",
  ])
    writeFileSync(join(root, name), "synthetic");
  mkdirSync(join(base, "/Library/LaunchDaemons"));
  writeFileSync(plist, "");
  const cache = join(base, "folders/zz/abc");
  mkdirSync(join(cache, "C/com.apple.trustd"), { recursive: true });
  // The owner-immutable flag makes rm fail with "Operation not permitted", as macOS's protection does.
  execFileSync("/usr/bin/chflags", ["uchg", join(cache, "C/com.apple.trustd")]);
  const records = new Set(["/Users/_agentsecret", "/Groups/_agentsecret"]);
  const traces = {
    accountId: () => (records.has("/Users/_agentsecret") ? "470" : undefined),
    records: () => [...records],
    systemFolders: () => [cache].filter((path) => existsSync(path)),
    parts: () => [
      ...[root, plist].filter((path) => existsSync(path)),
      ...records,
    ],
  };
  return {
    root,
    plist,
    cache,
    records,
    traces,
    unlock: () => execFileSync("/usr/bin/chflags", ["-R", "nouchg", cache]),
  };
}

test(
  "a folder that macOS will not delete does not stop the uninstall",
  { skip: mac },
  () =>
    inFolder((base) => {
      const { root, plist, cache, records, traces, unlock } = layout(base);
      try {
        const admin = new PracticeAdmin(base, records);
        uninstall(admin, traces);
        assert.deepEqual(
          [existsSync(root), existsSync(plist), records.size],
          [false, false, 0],
        );
        assert.ok(existsSync(cache));
        assert.ok(admin.said.some((line) => line.includes(`kept: ${cache}`)));
        const at = (part: string) =>
          admin.done.findIndex((step) => step.includes(part));
        assert.ok(
          at(`${ROOT}/config`) < at(PLIST) && at(PLIST) < at(cache),
          "secrets first",
        );
        assert.equal(admin.done.at(-1), `/bin/rm -rf ${ROOT}`);
        uninstall(new PracticeAdmin(base, records), traces); // again, with nothing left
      } finally {
        unlock();
      }
    }),
);

test(
  "an uninstall cut short anywhere is finished by running it again",
  { skip: mac },
  async () => {
    for (const stopAt of [
      "pkill",
      "/state",
      PLIST,
      "folders/zz",
      "/Users/_agentsecret",
      "/Groups/_agentsecret",
    ])
      await inFolder((base) => {
        const { root, plist, records, traces, unlock } = layout(base);
        try {
          const cut = new PracticeAdmin(base, records, stopAt);
          cut.attempt = (program, ...args) => {
            try {
              cut.run(program, ...args);
            } catch (error) {
              if (error instanceof Cut) throw error;
            }
          };
          assert.throws(() => uninstall(cut, traces), Cut, stopAt);
          assert.ok(
            existsSync(join(root, "bin/node")) &&
              existsSync(join(root, "app/cli.mjs")),
            "the same command still works",
          );
          uninstall(new PracticeAdmin(base, records), traces);
          assert.deepEqual(
            [existsSync(root), existsSync(plist), records.size],
            [false, false, 0],
            stopAt,
          );
        } finally {
          unlock();
        }
      });
  },
);

test("an uninstall names whatever is left", { skip: mac }, () =>
  inFolder((base) => {
    const { root, records, traces, unlock } = layout(base);
    execFileSync("/usr/bin/chflags", ["uchg", join(root, "bin/node")]);
    try {
      assert.throws(
        () => uninstall(new PracticeAdmin(base, records), traces),
        (error: Error) =>
          error.message.includes(root) && !error.message.includes("/Users/"),
      );
      assert.equal(existsSync(join(root, "config")), false);
    } finally {
      execFileSync("/usr/bin/chflags", ["nouchg", join(root, "bin/node")]);
      unlock();
    }
  }),
);
