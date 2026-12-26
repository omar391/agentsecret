import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { adminCommand, adminRun, hashesIn } from "../cli/daemon/bootstrap";
import { add, callDaemon } from "../cli/daemon/commands";
import { setup } from "../cli/daemon/setup";
// @ts-expect-error plain JavaScript fixture, shared with the .mjs tests
import { ACCESS_TOKEN, fakeBitwarden } from "./bitwarden-fake.mjs";
import { rig, SECRET_ID, VAULT_TOKEN, type Rig } from "./daemon-helpers";

const VALUE = "sk-SYNTHETIC-new-key-must-not-escape-0123456789";
const VALUES = {
  name: "fresh",
  provider: "openai",
  "per-day": "5",
  days: "2",
};
const INPUT = {
  name: "fresh",
  provider: "openai",
  value: VALUE,
  perDay: 5,
  days: 2,
};
const mac = process.platform !== "darwin" && "macOS only";

/** A daemon behind a real control socket, with a fake Bitwarden and a `bws` that notes its argv. */
async function world(options: Record<string, unknown> = {}) {
  const r = await rig();
  const bws = fakeBitwarden({ secretId: SECRET_ID, ...options });
  writeFileSync(join(r.options.configDir, "bws-token"), ACCESS_TOKEN);
  const real = `${r.options.bws}-real`;
  renameSync(r.options.bws, real);
  writeFileSync(
    r.options.bws,
    `#!/bin/sh\necho "$@" >> "${r.folder}/bws-argv"\nBWS_ACCESS_TOKEN="$(cat "${r.folder}/token-for-bws")" exec "${real}" "$@"\n`,
  );
  chmodSync(r.options.bws, 0o755);
  writeFileSync(join(r.folder, "token-for-bws"), VAULT_TOKEN);
  r.options.fetch = bws.fetch;
  r.options.peerUid = () => process.getuid!();
  r.restart();
  const short = mkdtempSync(join(tmpdir(), "as-")); // socket paths are limited in length
  const socket = join(short, "c.sock");
  const server = createServer((peer) => r.daemon.control(peer));
  await new Promise<void>((resolve) => server.listen(socket, resolve));
  return {
    r,
    bws,
    socket,
    secretAdd: (change = {}) =>
      r.daemon.command({ command: "secret.add", ...INPUT, ...change }),
    async close() {
      server.close();
      rmSync(short, { recursive: true, force: true });
      await r.close();
    },
  };
}

const everyFile = (folder: string): string =>
  readdirSync(folder)
    .map((name) => join(folder, name))
    .map((path) =>
      statSync(path).isDirectory()
        ? everyFile(path)
        : readFileSync(path, "utf8"),
    )
    .join("\n");

/** Collect what a command prints, and react to it as the owner would. */
function printed(
  t: import("node:test").TestContext,
  react = (_: string) => {},
) {
  const lines: string[] = [];
  for (const method of ["log", "error"] as const)
    t.mock.method(console, method, (...parts: unknown[]) => {
      lines.push(parts.join(" "));
      react(parts.join(" "));
    });
  return () => lines.join("\n");
}

const approve = (r: Rig, id: string) => {
  const proposal = r.daemon.grants.proposal(id);
  r.daemon.grants.approve(id, {
    ...r.passkey.sign(proposal, { origin: r.origin }),
    text: proposal.text,
  });
};
const requestId = (line: string) => /\/grant\/([0-9a-f]{32})/.exec(line)?.[1];

test("daemon add stores a new key and asks for the usual approval, and the value stays out of argv, logs and files", async (t) => {
  const w = await world();
  try {
    const said = printed(t, (line) => {
      const id = requestId(line);
      if (id) approve(w.r, id);
    });
    await add(VALUES, async () => ` ${VALUE}\n`, w.socket);
    assert.deepEqual(w.bws.names(), ["agentsecret"]);
    assert.equal(w.bws.secrets[0].plain.value, VALUE);
    assert.equal(w.bws.secrets[0].plain.key, "fresh");
    assert.equal(w.r.daemon.grants.active("fresh").fields.secretId, SECRET_ID);
    const seen = [
      said(),
      everyFile(w.r.folder),
      JSON.stringify(await w.r.daemon.command({ command: "audit" })),
      JSON.stringify(w.bws.requests),
      process.argv.join(" "),
    ];
    for (const text of seen) assert.equal(text.includes(VALUE), false);
    assert.match(
      readFileSync(join(w.r.folder, "bws-argv"), "utf8"),
      /^secret get /,
    );
    assert.match(seen[2]!, /"secret_added","grant":"fresh"/);
    // Create and read back: nothing is changed or deleted.
    assert.deepEqual(
      w.bws.requests.map((request: { method: string }) => request.method),
      ["POST", "GET", "POST", "GET", "POST", "GET"],
    );
  } finally {
    await w.close();
  }
});

test("daemon add makes its own project next to several others", async () => {
  const w = await world({ names: ["a", "b"] });
  try {
    await w.secretAdd();
    assert.deepEqual(w.bws.names(), ["a", "b", "agentsecret"]);
    assert.deepEqual(w.bws.secrets[0].projectIds, [w.bws.projects[2].id]);
  } finally {
    await w.close();
  }
});

test("daemon add answers with an ID only", async () => {
  const w = await world();
  try {
    assert.deepEqual(await w.secretAdd(), { secretId: SECRET_ID });
    assert.deepEqual(
      JSON.parse(
        readFileSync(join(w.r.options.stateDir, "secret-classes.json"), "utf8"),
      ),
      { [SECRET_ID]: "proxy" },
    );
  } finally {
    await w.close();
  }
});

test("an approval that times out leaves the secret and gives the retry command", async (t) => {
  const w = await world();
  try {
    const said = printed(t, (line) => {
      if (requestId(line)) w.r.clock.value += 6 * 60_000;
    });
    await assert.rejects(
      add(VALUES, async () => VALUE, w.socket),
      /request_expired/,
    );
    assert.equal(w.bws.secrets.length, 1);
    assert.ok(
      said().includes(
        `agentsecret daemon grant --name fresh --provider openai --secret ${SECRET_ID} --per-day 5 --days 2`,
      ),
    );
    assert.equal(said().includes(VALUE), false);
  } finally {
    await w.close();
  }
});

test("a read-only account is told what to change, and nothing is written", async (t) => {
  const w = await world({ names: ["ci"], write: false });
  try {
    const said = printed(t);
    await assert.rejects(
      add(VALUES, async () => VALUE, w.socket),
      /^Error: vault_account_read_only$/,
    );
    assert.match(said(), /Can read, write/);
    assert.equal(w.bws.secrets.length, 0);
    assert.equal(said().includes(VALUE), false);
  } finally {
    await w.close();
  }
});

test("failures answer with short codes and are audited without the value", async () => {
  for (const [options, code] of [
    [{ refuse: "sign-in" }, "vault_token_rejected"],
    [{ down: true }, "vault_provider_unavailable"],
    [
      { names: ["a", "b"], refuse: "project" },
      "bitwarden_project_create_rejected",
    ],
    [{ refuse: "project" }, "bitwarden_project_create_rejected"],
    [{ refuse: "secret" }, "vault_write_refused"],
    [{ refuse: "secret", status: 500 }, "save_outcome_unknown"],
    [{ refuse: "sign-in", status: 503 }, "vault_provider_unavailable"],
    [{ losesReadBack: true }, "save_outcome_unknown"],
  ] as const) {
    const w = await world(options);
    try {
      await assert.rejects(
        callDaemon("secret.add", INPUT, w.socket),
        new RegExp(`^Error: ${code}$`),
      );
      const audit = JSON.stringify(
        await w.r.daemon.command({ command: "audit" }),
      );
      if ("losesReadBack" in options)
        assert.equal(
          JSON.parse(
            readFileSync(
              join(w.r.options.stateDir, "secret-classes.json"),
              "utf8",
            ),
          )[SECRET_ID],
          "proxy",
        );
      assert.ok(audit.includes(code), code);
      assert.equal(audit.includes(VALUE), false);
    } finally {
      await w.close();
    }
  }
});

test("attack: a request that cannot be granted reaches no provider, and additions are limited", async () => {
  const w = await world();
  try {
    for (const [change, code] of [
      [{ name: "../x" }, "name_invalid"],
      [{ perDay: 0 }, "daily_limit_invalid"],
      [{ days: 999 }, "days_invalid"],
      [{ provider: "evil" }, "provider_unknown"],
      [{ value: "has a space in it" }, "secret_value_unusable"],
      [{ value: 12345678 }, "secret_value_unusable"],
    ] as const)
      await assert.rejects(w.secretAdd(change), new RegExp(code));
    assert.deepEqual(w.bws.requests, []);
    for (let i = 0; i < 3; i++) await w.secretAdd();
    await assert.rejects(w.secretAdd(), /too_many_requests/);
    assert.equal(w.bws.secrets.length, 3);
    w.r.clock.value += 61_000;
    await w.secretAdd();
  } finally {
    await w.close();
  }
});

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
