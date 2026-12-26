import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { adminCommand, adminRun, hashesIn } from "../cli/daemon/bootstrap";
import { setup } from "../cli/daemon/setup";

const mac = process.platform !== "darwin" && "macOS only";

/** `daemon setup` with everything around it replaced, and stand-ins for node and bws. */
function installer(change: Record<string, unknown> = {}) {
  const folder = mkdtempSync(join(tmpdir(), "as-setup-"));
  const pinned = { node: "", bws: "" };
  for (const name of ["node", "bws", "cli.mjs"]) {
    writeFileSync(join(folder, name), name);
    if (name !== "cli.mjs")
      pinned[name as "node"] = createHash("sha256").update(name).digest("hex");
  }
  const ran: [string, string[]][] = [];
  const said: string[] = [];
  const deps = {
    platform: () => "darwin-arm64",
    uid: () => 501,
    account: () => userInfo().username,
    terminal: () => true,
    installed: () => false,
    run: (program: string, args: string[]) => {
      ran.push([program, args]);
      return 0 as number | null;
    },
    passkey: async (): Promise<boolean | undefined> => true,
    say: (line: string) => void said.push(line),
    pinned: pinned as { node: string; bws: string } | undefined,
    ...change,
  };
  return {
    folder,
    ran,
    said: () => said.join("\n"),
    start: () => setup({ files: folder }, deps),
    deps,
    close: () => rmSync(folder, { recursive: true, force: true }),
  };
}

test(
  "daemon setup shows the summary and runs exactly the printed admin command",
  { skip: mac },
  async () => {
    const i = installer();
    try {
      await i.start();
      const owner = userInfo().username;
      const [program, args] = i.ran[0]!;
      assert.equal(program, "/usr/bin/sudo");
      assert.deepEqual(args.slice(0, 3), ["-k", "/bin/bash", "-c"]);
      const folder = args[5]!;
      const rest = ["install", "--owner", owner];
      assert.deepEqual(args.slice(4), ["agentsecret", folder, ...rest]);
      assert.deepEqual(args, adminRun(hashesIn(folder), folder, rest));
      assert.ok(
        adminCommand(folder, rest, i.deps.pinned).includes(args[3]!),
        "the same script as the printed command",
      );
      assert.match(i.said(), /Check every line/);
      assert.match(i.said(), /agentsecret daemon add --name/);
    } finally {
      i.close();
    }
  },
);

test(
  "attack: cli.mjs swapped during setup cannot make the shown hash differ from the enforced one",
  { skip: mac },
  async () => {
    const i = installer();
    try {
      const { node, bws } = i.deps.pinned!;
      i.deps.pinned = {
        node,
        // Read while the programs are being checked, after the folder was hashed.
        get bws() {
          writeFileSync(join(i.folder, "cli.mjs"), "swapped");
          return bws;
        },
      };
      await i.start();
      const shown = /cli\.mjs \S+ {2}SHA-256 ([0-9a-f]{64})/.exec(
        i.said(),
      )![1]!;
      assert.ok(i.ran[0]![1][3]!.includes(`"${shown}  cli.mjs"`));
    } finally {
      i.close();
    }
  },
);

test(
  "daemon setup refuses without a terminal, as root, when installed, or with wrong programs",
  { skip: mac },
  async () => {
    for (const [change, reason] of [
      [{ terminal: () => false }, /needs a terminal/],
      [{ uid: () => 0 }, /without sudo/],
      [{ installed: () => true }, /already installed.*daemon add.*update/],
      [{ pinned: undefined }, /not the pinned official/],
    ] as const) {
      const i = installer(change);
      try {
        await assert.rejects(i.start(), reason);
        assert.deepEqual(i.ran, []);
      } finally {
        i.close();
      }
    }
  },
);

test(
  "daemon setup says when it did not finish or no passkey was stored",
  { skip: mac },
  async () => {
    const failed = installer({ run: () => 1 });
    const bare = installer({ passkey: async () => false });
    try {
      await assert.rejects(failed.start(), /did not finish/);
      await bare.start();
      assert.match(bare.said(), /--new-passkey/);
    } finally {
      failed.close();
      bare.close();
    }
  },
);

test(
  "the built CLI refuses setup when it has no terminal",
  { skip: mac },
  () => {
    const cli = fileURLToPath(new URL("../dist/cli.mjs", import.meta.url));
    const result = spawnSync(
      process.execPath,
      [cli, "daemon", "setup", "--files", "/nonexistent"],
      { encoding: "utf8", input: "" },
    );
    assert.equal(result.status, 1);
    assert.match(result.stderr, /needs a terminal|Apple silicon/);
  },
);
