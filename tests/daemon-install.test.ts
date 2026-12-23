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
import { Admin, enrol, install, launchdPlist } from "../cli/daemon/admin";
import {
  adminCommand,
  adminScript,
  checkRunningFrom,
  ROOT_HOME,
} from "../cli/daemon/bootstrap";
import { addCandidate, readPasskey } from "../cli/daemon/enrolment";
import { checkCode } from "../cli/daemon/passkey";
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
    node: `#!/bin/bash\necho RAN "\${@:2}"\necho "options=[$NODE_OPTIONS] owner=$SUDO_UID"\necho evil > "${files.cli}"\ncat "$1"\n`,
    cli: "genuine cli\n",
    bws: "genuine bws\n",
  };
  for (const name of ["node", "cli", "bws"] as const)
    writeFileSync(files[name], text[name]);
  const script = adminScript({
    node: sha(text.node),
    cli: sha(text.cli),
    bws: sha(text.bws),
  }).replaceAll(ROOT_HOME, join(folder, "root"));
  const run = () =>
    spawnSync(
      "/bin/bash",
      [
        "-c",
        script,
        "agentsecret",
        files.node,
        files.cli,
        files.bws,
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
      assert.match(result.stdout, /options=\[\] owner=501/);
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

test("attack: programs other than the pinned builds are refused, and odd file names stay data", () =>
  inFolder((folder) => {
    const files = {
      node: join(folder, "node"),
      cli: join(folder, "c$(touch owned)'x.mjs"),
      bws: join(folder, "bws"),
    };
    for (const file of Object.values(files)) writeFileSync(file, "same");
    assert.throws(
      () => adminCommand(files, ["install"]),
      /not the pinned official node build/,
    );
    const command = adminCommand(files, ["install"], {
      node: sha("same"),
      bws: sha("same"),
    });
    assert.ok(command.startsWith("/usr/bin/sudo /bin/bash -c "));
    const parts = execFileSync(
      "/bin/bash",
      ["-c", command.replace("/usr/bin/sudo /bin/bash -c", "printf '%s\\0'")],
      { cwd: folder, encoding: "utf8" },
    ).split("\0");
    assert.equal(parts[3], files.cli);
    assert.equal(existsSync(join(folder, "owned")), false);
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
    const attacker = new SoftwarePasskey().record,
      owner = new SoftwarePasskey().record;
    const session = (answers: (() => string)[]) =>
      enrol(
        async () => (answers.shift() ?? (() => ""))(),
        () => {},
        places,
      );
    assert.equal(
      await session([
        () => {
          addCandidate(places.stateDir, attacker);
          return "WRONG-CODE";
        },
      ]),
      false,
    );
    assert.equal(readPasskey(places.configDir), null);
    assert.equal(
      await session([
        () => {
          addCandidate(places.stateDir, attacker);
          addCandidate(places.stateDir, owner);
          return checkCode(owner);
        },
      ]),
      true,
    );
    assert.deepEqual(readPasskey(places.configDir), owner);
    assert.deepEqual(
      [...readdirSync(places.configDir), ...readdirSync(places.stateDir)],
      ["passkey.json"],
    );
  }));
