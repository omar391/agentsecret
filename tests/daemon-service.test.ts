import assert from "node:assert/strict";
import {
  execFileSync,
  spawn,
  spawnSync,
  type ChildProcess,
} from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { connect, createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { accessRules } from "../cli/daemon/admin";
import { callDaemon } from "../cli/daemon/commands";
import { newPageHost, portsLost } from "../cli/daemon/config";
import type { DaemonOptions } from "../cli/daemon/daemon";
import { savePasskey } from "../cli/daemon/enrolment";
import { claimSockets, launchdSocket, SOCKET_NAMES } from "../cli/daemon/serve";
import { fakeBws, send, SoftwarePasskey, VAULT_TOKEN } from "./daemon-helpers";

const ffi = process.getBuiltinModule("node:ffi");
const ready =
  process.platform === "darwin" &&
  Boolean(ffi) &&
  spawnSync("/usr/bin/cc", ["--version"]).status === 0;
const skip = ready ? false : "needs macOS, node:ffi and a C compiler";
const uid = process.getuid!();
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Open a listening socket without accepting on it, as launchd does. */
function holdSocket(
  address: { host: string; port: number } | { path: string },
): number {
  const { functions: c } = ffi!.dlopen("/usr/lib/libSystem.B.dylib", {
    socket: { return: "i32", arguments: ["i32", "i32", "i32"] },
    bind: { return: "i32", arguments: ["i32", "buffer", "u32"] },
    listen: { return: "i32", arguments: ["i32", "i32"] },
  });
  let family = 1,
    body: Buffer;
  if ("path" in address) {
    body = Buffer.alloc(106);
    body.write(address.path, 2);
  } else if (address.host === "::1") {
    family = 30;
    body = Buffer.alloc(28);
    body.writeUInt16BE(address.port, 2);
    body[23] = 1;
  } else {
    family = 2;
    body = Buffer.alloc(16);
    body.writeUInt16BE(address.port, 2);
    body.set([127, 0, 0, 1], 4);
  }
  body[0] = body.length;
  body[1] = family;
  const fd = c.socket(family, 1, 0);
  assert.equal(c.bind(fd, body, body.length), 0, JSON.stringify(address));
  assert.equal(c.listen(fd, 64), 0);
  return fd;
}

/** A library with launchd's function, answering from FAKE_<name> variables. */
function fakeLibrary(folder: string): string {
  writeFileSync(
    join(folder, "fake.c"),
    `#include <stdlib.h>
#include <stdio.h>
int launch_activate_socket(const char *name, int **fds, size_t *count) {
  char key[64]; snprintf(key, sizeof key, "FAKE_%s", name);
  const char *value = getenv(key);
  if (!value) return 2;
  *fds = malloc(sizeof(int)); (*fds)[0] = atoi(value); *count = 1; return 0;
}`,
  );
  execFileSync("/usr/bin/cc", [
    "-dynamiclib",
    "-o",
    join(folder, "fake.dylib"),
    join(folder, "fake.c"),
  ]);
  return join(folder, "fake.dylib");
}

const tryBind = (port: number, host: string) =>
  new Promise<Server | string>((resolve) => {
    const server = createServer((socket) =>
      socket.end("HTTP/1.1 200 OK\r\n\r\nstolen"),
    );
    server.once("error", (error: NodeJS.ErrnoException) =>
      resolve(error.code!),
    );
    server.listen({ port, host, ipv6Only: host.includes(":") }, () =>
      resolve(server),
    );
  });

async function service(change: Partial<DaemonOptions> = {}) {
  const folder = mkdtempSync(join(tmpdir(), "asd-"));
  for (const name of ["config", "state", "client"])
    mkdirSync(join(folder, name), { mode: 0o700 });
  writeFileSync(join(folder, "config/bws-token"), VAULT_TOKEN);
  savePasskey(join(folder, "config"), new SoftwarePasskey().record);
  const pagePort = 40_000 + Math.floor(Math.random() * 9000),
    proxyPort = pagePort + 1;
  const control = join(folder, "control.sock");
  const fds = [
    holdSocket({ host: "127.0.0.1", port: pagePort }),
    holdSocket({ host: "::1", port: pagePort }),
    holdSocket({ host: "127.0.0.1", port: proxyPort }),
    holdSocket({ host: "::1", port: proxyPort }),
    holdSocket({ path: control }),
  ];
  const library = fakeLibrary(folder);
  const pageHost = newPageHost();
  const options: DaemonOptions = {
    pageHost,
    configDir: join(folder, "config"),
    stateDir: join(folder, "state"),
    clientDir: join(folder, "client"),
    bws: fakeBws(folder),
    ownerUid: uid,
    pagePort,
    proxyPort,
    ...change,
  };
  let child: ChildProcess;
  const start = () => {
    child = spawn(
      process.execPath,
      [
        "--import",
        "tsx",
        "tests/daemon-serve-fixture.ts",
        JSON.stringify({ options, library }),
      ],
      {
        stdio: ["ignore", "inherit", "pipe", ...fds],
        env: {
          ...process.env,
          ...Object.fromEntries(
            SOCKET_NAMES.map((name, i) => [`FAKE_${name}`, String(3 + i)]),
          ),
        },
      },
    );
    return child;
  };
  const stop = async () => {
    const gone = new Promise((resolve) => child.once("exit", resolve));
    child.kill("SIGKILL");
    await gone;
  };
  start();
  await callDaemon("status", {}, control).catch(() => {});
  return {
    folder,
    pageHost,
    pagePort,
    proxyPort,
    control,
    start,
    stop,
    async close() {
      await stop();
      rmSync(folder, { recursive: true, force: true });
    },
  };
}

test(
  "attack: nobody can take the ports or answer for the daemon while it is down",
  { skip },
  async () => {
    const s = await service();
    const thieves: Server[] = [];
    try {
      const before = (await callDaemon("status", {}, s.control)) as {
        pid: number;
      };
      await s.stop();
      for (const port of [s.pagePort, s.proxyPort])
        for (const host of ["127.0.0.1", "::1"])
          assert.equal(
            await tryBind(port, host),
            "EADDRINUSE",
            `${host}:${port}`,
          );
      for (const host of ["0.0.0.0", "::"]) {
        const thief = await tryBind(s.pagePort, host);
        if (typeof thief !== "string") thieves.push(thief);
      }
      // Asked while down; launchd's socket keeps the request until the real daemon is back.
      const waiting = send(s.pagePort, "/enrol", {
        method: "GET",
        headers: { host: `${s.pageHost}:${s.pagePort}` },
      });
      await pause(300);
      s.start();
      const reply = await waiting;
      assert.match(reply.body, /AgentSecret approval/);
      assert.ok(!reply.body.includes("stolen"));
      const after = (await callDaemon("status", {}, s.control)) as {
        pid: number;
      };
      assert.notEqual(after.pid, before.pid);
    } finally {
      for (const thief of thieves) thief.close();
      await s.close();
    }
  },
);

test(
  "attack: the kernel's caller ID decides who may use the control socket",
  { skip },
  async () => {
    const mine = await service();
    try {
      assert.equal(
        ((await callDaemon("status", {}, mine.control)) as { passkey: boolean })
          .passkey,
        true,
      );
      await assert.rejects(
        callDaemon("constructor", {}, mine.control),
        /command_unknown/,
      );
      await assert.rejects(
        callDaemon("enrol", {}, mine.control),
        /command_unknown/,
      );
      await assert.rejects(
        callDaemon("status", { padding: "x".repeat(20_000) }, mine.control),
      );
    } finally {
      await mine.close();
    }
    // To a daemon that belongs to someone else, we are the second account.
    const theirs = await service({ ownerUid: uid + 1 });
    try {
      for (const command of ["status", "grant.list", "audit", "grant.revoke"])
        await assert.rejects(
          callDaemon(command, {}, theirs.control),
          /caller_refused/,
        );
      assert.match(
        readFileSync(join(theirs.folder, "state/audit.jsonl"), "utf8"),
        /caller_refused/,
      );
    } finally {
      await theirs.close();
    }
  },
);

test(
  "attack: the folder rule admits the named account and nobody else",
  { skip: process.platform === "darwin" ? false : "macOS access rules" },
  () => {
    const folder = mkdtempSync(join(tmpdir(), "asd-"));
    try {
      // Mode 000 takes away our rights as the folder's owner, so only the access rule is left.
      for (const [account, admitted] of [
        ["daemon", false],
        [
          execFileSync("/usr/bin/id", ["-un"], { encoding: "utf8" }).trim(),
          true,
        ],
      ] as const) {
        const place = join(folder, account);
        mkdirSync(place);
        for (const rule of accessRules(account))
          execFileSync("/bin/chmod", ["+a", rule, place]);
        writeFileSync(join(place, "token"), "synthetic", { mode: 0o000 });
        chmodSync(place, 0o000);
        const attempt = (action: () => unknown) => {
          try {
            action();
            return true;
          } catch {
            return false;
          }
        };
        assert.equal(
          attempt(() => readdirSync(place)),
          admitted,
          `${account} list`,
        );
        assert.equal(
          attempt(() => readFileSync(join(place, "token"))),
          admitted,
          `${account} read`,
        );
        assert.equal(
          attempt(() => writeFileSync(join(place, "new"), "")),
          false,
          `${account} add`,
        );
        assert.equal(
          attempt(() => rmSync(join(place, "token"))),
          false,
          `${account} remove`,
        );
        chmodSync(place, 0o700);
      }
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  },
);

test(
  "attack: silent connections do not block approvals or AI calls",
  { skip },
  async () => {
    const s = await service();
    const silent: Socket[] = [];
    try {
      await callDaemon("status", {}, s.control);
      const open = (
        target: { port: number; host: string } | { path: string },
        count: number,
      ) => {
        for (let i = 0; i < count; i++)
          silent.push(
            connect(target as { path: string })
              .on("error", () => {})
              .resume(),
          );
      };
      open({ port: s.pagePort, host: "127.0.0.1" }, 300);
      open({ port: s.proxyPort, host: "127.0.0.1" }, 300);
      open({ path: s.control }, 60);
      await pause(700);
      assert.equal(
        (await send(s.pagePort, "/enrol", { method: "GET" })).status,
        403,
      );
      assert.equal(
        (await send(s.proxyPort, "/v1/chat/completions")).status,
        401,
      );
      await callDaemon("status", {}, s.control);
      await pause(7000);
      assert.ok(
        silent.every((socket) => socket.destroyed),
        "silent connections are closed",
      );
    } finally {
      for (const socket of silent) socket.destroy();
      await s.close();
    }
  },
);

test(
  "attack: once launchd could not give a port, the daemon stays down until an update",
  { skip },
  () => {
    const folder = mkdtempSync(join(tmpdir(), "asd-"));
    const set = (names: readonly string[]) => {
      for (const name of SOCKET_NAMES) delete process.env[`FAKE_${name}`];
      names.forEach(
        (name, i) => (process.env[`FAKE_${name}`] = String(100 + i)),
      );
    };
    try {
      const library = fakeLibrary(folder);
      set(SOCKET_NAMES);
      assert.equal(claimSockets(folder, library).PageV6, 101);
      assert.equal(portsLost(folder), false);
      for (const missing of SOCKET_NAMES) {
        set(SOCKET_NAMES.filter((name) => name !== missing));
        assert.throws(
          () => claimSockets(folder, library),
          /launchd_socket_missing/,
          missing,
        );
        set(SOCKET_NAMES); // the next, normal start
        assert.throws(
          () => claimSockets(folder, library),
          /ports_lost/,
          missing,
        );
        rmSync(join(folder, "ports-lost"));
        assert.equal(claimSockets(folder, library).PageV4, 100);
      }
    } finally {
      set([]);
      rmSync(folder, { recursive: true, force: true });
    }
  },
);

test(
  "a spare file that cannot be written stops the daemon, but does not mark good ports as lost",
  { skip },
  () => {
    const folder = mkdtempSync(join(tmpdir(), "asd-"));
    SOCKET_NAMES.forEach(
      (name, i) => (process.env[`FAKE_${name}`] = String(100 + i)),
    );
    try {
      const library = fakeLibrary(folder);
      mkdirSync(join(folder, "ports-lost.spare")); // a folder in its place cannot be written as a file
      assert.throws(() => claimSockets(folder, library), /EISDIR/);
      assert.equal(portsLost(folder), false);
      rmSync(join(folder, "ports-lost.spare"), { recursive: true });
      assert.equal(claimSockets(folder, library).PageV4, 100);
    } finally {
      for (const name of SOCKET_NAMES) delete process.env[`FAKE_${name}`];
      rmSync(folder, { recursive: true, force: true });
    }
  },
);

test("without launchd there are no sockets to serve on", { skip }, () => {
  assert.throws(() => launchdSocket("PageV4"), /launchd_socket_missing/);
});
