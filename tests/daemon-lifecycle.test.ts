/** Updates and uninstalls that are interrupted, or that meet things which refuse to go. */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Admin, launchdPlist } from "../cli/daemon/admin";
import { newPageHost, readSettings } from "../cli/daemon/config";
import { readPasskey, savePasskey } from "../cli/daemon/enrolment";
import { PLIST, ROOT } from "../cli/daemon/paths";
import { uninstall } from "../cli/daemon/uninstall";
import { portsStayHeld, update, type PortFacts } from "../cli/daemon/update";
import { SoftwarePasskey } from "./daemon-helpers";

const mac = process.platform === "darwin" ? false : "macOS only";
const inFolder = async (action: (folder: string) => unknown) => {
  const folder = mkdtempSync(join(tmpdir(), "asd-"));
  try {
    await action(folder);
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
};

/** Stands in for root: real file changes on a copy of the layout, everything else only recorded. */
class PracticeAdmin extends Admin {
  readonly done: string[] = [];
  readonly said: string[] = [];
  constructor(
    readonly base: string,
    readonly records: Set<string>,
    /** Stop before a step holding this text, or after this many steps. */
    readonly stopAt?: string | number,
  ) {
    super(false, (line) => this.said.push(line));
  }
  readonly here = (path: string) =>
    path.startsWith("/Library/") ? this.base + path : path;
  #step(step: string): void {
    const { stopAt } = this;
    if (
      typeof stopAt === "number"
        ? this.done.length >= stopAt
        : stopAt && step.includes(stopAt)
    )
      throw new Cut();
    this.done.push(step);
  }
  override attempt(program: string, ...args: string[]): void {
    try {
      this.run(program, ...args);
    } catch (error) {
      if (error instanceof Cut) throw error;
    }
  }
  override waitUntilUnloaded(): void {}
  protected override store(file: string, content: string): void {
    this.#step(`write ${file}`);
    writeFileSync(this.here(file), content);
  }
  protected override execute(program: string, args: string[]): boolean {
    this.#step([program, ...args].join(" "));
    if (program === "/usr/bin/dscl") return this.records.delete(args[2]!);
    if (program === "/usr/sbin/chown") return true;
    if (!["/bin/rm", "/bin/cp", "/bin/mv", "/bin/chmod"].includes(program))
      return !args.includes("bootout"); // as if already stopped
    const here = args.map(this.here);
    if (program === "/bin/rm")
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

/** An installed daemon with an address and a passkey, and new programs to put in. */
function installed(base: string) {
  const { root, plist, unlock } = layout(base);
  unlock();
  const old = newPageHost(),
    config = join(root, "config"),
    from = join(base, "from");
  writeFileSync(
    join(config, "config.json"),
    JSON.stringify({ ownerUid: 501, ownerName: "someone", pageHost: old }),
  );
  writeFileSync(plist, launchdPlist());
  savePasskey(config, new SoftwarePasskey().record);
  mkdirSync(from);
  for (const name of ["node", "bws", "cli.mjs"])
    writeFileSync(join(from, name), "new");
  const facts = (change: Partial<PortFacts> = {}): PortFacts => ({
    answering: Boolean(readSettings(config).pageHost),
    lost: existsSync(join(root, "state/ports-lost")),
    loaded: true,
    plist: existsSync(plist) ? readFileSync(plist, "utf8") : null,
    ...change,
  });
  const go = (now: PortFacts, stopAt?: number) => {
    const admin = new PracticeAdmin(base, new Set(), stopAt);
    const settings = readSettings(config);
    const held = portsStayHeld(settings, now);
    let finished = true;
    try {
      update(admin, { from, settings, held, gid: 0 });
    } catch (error) {
      if (!(error instanceof Cut)) throw error;
      finished = false;
    }
    return { finished, held, done: admin.done };
  };
  const address = () => readSettings(config).pageHost;
  return {
    root,
    plist,
    config,
    old,
    facts,
    go,
    address,
    passkey: () => readPasskey(config),
  };
}

test(
  "an update with the ports held keeps the address and the passkey",
  { skip: mac },
  () =>
    inFolder((base) => {
      const mac = installed(base);
      const { held, done } = mac.go(mac.facts());
      assert.equal(held, true);
      assert.equal(mac.address(), mac.old);
      assert.ok(mac.passkey());
      assert.ok(done.at(-1)!.includes("kickstart"));
      assert.ok(!done.some((step) => step.includes("bootout")));
      assert.equal(readFileSync(join(mac.root, "app/cli.mjs"), "utf8"), "new");
    }),
);

test(
  "attack: any sign that the ports were free ends the old address and passkey, and reloads the service",
  { skip: mac },
  async () => {
    for (const change of [
      { lost: true },
      { answering: false },
      { loaded: false },
      { plist: "older" },
      { plist: null },
    ])
      await inFolder((base) => {
        const mac = installed(base);
        writeFileSync(join(mac.root, "state/ports-lost"), "");
        const { held, done } = mac.go(mac.facts({ lost: false, ...change }));
        const name = JSON.stringify(change);
        assert.equal(held, false, name);
        assert.notEqual(mac.address(), mac.old, name);
        assert.ok(mac.address(), name);
        assert.equal(mac.passkey(), null, name);
        assert.equal(
          existsSync(join(mac.root, "state/ports-lost")),
          false,
          name,
        );
        assert.ok(
          done.some((step) => step.includes("bootout")) &&
            done.at(-1)!.includes("bootstrap"),
          name,
        );
      });
  },
);

test(
  "attack: an update stopped after any step, then a restart of the Mac, never brings the old pair back",
  { skip: mac },
  async () => {
    let steps = 1;
    for (let stopAt = 0; stopAt < steps; stopAt++)
      await inFolder((base) => {
        const mac = installed(base);
        const { finished, done } = mac.go(
          mac.facts({ plist: "older" }),
          stopAt,
        );
        if (finished) return;
        steps = stopAt + 2;
        const released = done.some((step) => step.includes("bootout"));
        if (released) {
          assert.notEqual(
            mac.address(),
            mac.old,
            `address after ${done.at(-1)}`,
          );
          assert.equal(mac.passkey(), null, `passkey after ${done.at(-1)}`);
        }
        // After the restart launchd holds the ports again. The next update must end well from here.
        const again = mac.go(mac.facts());
        assert.equal(again.finished, true);
        const { pageHost: _, ...rest } = readSettings(mac.config);
        assert.equal(
          portsStayHeld(rest, mac.facts({ answering: true })),
          false,
          "no address, nothing to keep",
        );
        assert.ok(mac.address());
        if (released) assert.notEqual(mac.address(), mac.old);
        assert.equal(
          readFileSync(join(mac.root, "app/cli.mjs"), "utf8"),
          "new",
        );
      });
    assert.ok(steps > 15, `${steps} steps tried`);
  },
);
