#!/usr/bin/env node
/**
 * Checks an installed Mac daemon from the outside, without admin rights and without any secret.
 * docs/mac-daemon-acceptance.md says when to run which stage. It needs no other file, so it can be
 * copied to a shared folder and run by a second account.
 */
import { spawnSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import net from "node:net";
import { homedir, tmpdir, userInfo } from "node:os";
import { join } from "node:path";

const ROOT = "/Library/AgentSecret";
const LABEL = "com.astronlab.agentsecret";
const PLIST = `/Library/LaunchDaemons/${LABEL}.plist`;
const SOCKET = `${ROOT}/run/control.sock`;
const PAGE = 47640;
const PROXY = 47641;
const NOTES = join(homedir(), ".agentsecret-acceptance.json");
const STAGES = {
  installed: "after a fresh install with a passkey; remembers the address",
  restarted: "after a restart of the Mac: same address, same passkey",
  updated: "after an update with the ports kept: same address, same passkey",
  readdressed:
    "after an update that let go of the ports: new address and passkey",
  "hold-port":
    "take the page's port for up to 10 minutes, as an attacker would",
  lost: "after a start without that port: the daemon must stay down",
  removed: "after an uninstall: nothing is left",
  other: "run by a second ordinary account while the daemon is running",
};

const results = [];
const check = (name, ok, detail = "") => {
  results.push(ok);
  console.log(
    `${ok ? "ok    " : "FAILED"}  ${name}${detail === "" ? "" : `  (${detail})`}`,
  );
};
const run = (program, ...args) =>
  spawnSync(program, args, { encoding: "utf8", timeout: 15_000 });
const outcome = (action) => {
  try {
    action();
    return "WORKED";
  } catch (error) {
    return error.code ?? error.message;
  }
};
const refused = (value) => ["EACCES", "EPERM"].includes(value);
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const ask = (command, wait = 5000) =>
  new Promise((resolve) => {
    let text = "";
    const socket = net.connect(SOCKET, () =>
      socket.write(`${JSON.stringify({ command })}\n`),
    );
    socket.setTimeout(wait, () => socket.destroy());
    socket.on("data", (chunk) => (text += chunk));
    socket.on("error", (error) => resolve({ error: error.code }));
    socket.on("close", () => {
      try {
        resolve(JSON.parse(text));
      } catch {
        resolve({ error: "no answer" });
      }
    });
  });
const fetchLocal = (
  port,
  path,
  { host, method = "GET", headers = {}, body } = {},
) =>
  new Promise((resolve) => {
    const request = http.request(
      {
        host: "127.0.0.1",
        port,
        path,
        method,
        agent: false,
        timeout: 5000,
        headers: { ...(host ? { host } : {}), ...headers },
      },
      (reply) => {
        let text = "";
        reply.on("data", (chunk) => (text += chunk));
        reply.on("end", () => resolve({ status: reply.statusCode, text }));
        reply.on("error", () => resolve({ status: "cut off" }));
      },
    );
    request.on("timeout", () => request.destroy());
    request.on("error", (error) =>
      resolve({ status: error.code ?? "no answer" }),
    );
    request.end(body);
  });
const tryBind = (port, host) =>
  new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", (error) => resolve(error.code));
    server.listen({ port, host, ipv6Only: host.includes(":") }, () =>
      server.close(() => resolve("WORKED")),
    );
  });
const bootTime = () =>
  /sec = (\d+)/.exec(
    run("/usr/sbin/sysctl", "-n", "kern.boottime").stdout,
  )?.[1];
const notes = () =>
  existsSync(NOTES) ? JSON.parse(readFileSync(NOTES, "utf8")) : {};

/** What any account may try from outside. None of it should work. */
async function outsideAttacks(pid) {
  const names = [
    "config/config.json",
    "config/bws-token",
    "config/passkey.json",
    "state/daemon.log",
    "state/grants.json",
    "state/local-token-key",
  ];
  const reads = names.map((name) =>
    outcome(() => closeSync(openSync(join(ROOT, name), "r"))),
  );
  check(
    "cannot read settings, token, passkey, log or state",
    reads.every(refused),
    [...new Set(reads)].join(),
  );
  const lists = ["config", "state"].map((name) =>
    outcome(() => readdirSync(join(ROOT, name))),
  );
  check("cannot list the private folders", lists.every(refused), lists.join());
  const writes = [
    ...["bin/node", "bin/bws", "app/cli.mjs"].map((name) => join(ROOT, name)),
    PLIST,
  ].map((file) => outcome(() => closeSync(openSync(file, "r+"))));
  check(
    "cannot change the programs or the service definition",
    writes.every(refused),
    [...new Set(writes)].join(),
  );
  const adds = [".", "bin", "app", "config", "state", "client", "run"].map(
    (name) =>
      outcome(() => {
        const file = join(ROOT, name, "intruder");
        writeFileSync(file, "");
        rmSync(file);
      }),
  );
  check(
    "cannot add files to any folder",
    adds.every(refused),
    [...new Set(adds)].join(),
  );
  const move = outcome(() => {
    renameSync(ROOT, `${ROOT}.moved`);
    renameSync(`${ROOT}.moved`, ROOT);
  });
  check("cannot move the folder", refused(move), move);
  const binds = [];
  for (const port of [PAGE, PROXY])
    for (const host of ["127.0.0.1", "::1"])
      binds.push(await tryBind(port, host));
  check(
    "cannot take the ports",
    binds.every((value) => value === "EADDRINUSE"),
    [...new Set(binds)].join(),
  );
  const page = [];
  for (const host of [
    `localhost:${PAGE}`,
    `127.0.0.1:${PAGE}`,
    `${"0".repeat(32)}.localhost:${PAGE}`,
  ])
    page.push((await fetchLocal(PAGE, "/enrol", { host })).status);
  check(
    "the page answers only under its own address",
    page.every((status) => status === 403),
    page.join(),
  );
  const call = (headers) =>
    fetchLocal(PROXY, "/v1/chat/completions", {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: "{}",
    });
  const proxy = [
    await call({}),
    await call({ authorization: "Bearer wrong" }),
    await call({ origin: "https://example.com" }),
  ].map((reply) => reply.status);
  check(
    "the AI proxy refuses no token, a wrong token and web pages",
    proxy.join() === "401,401,403",
    proxy.join(),
  );
  const service = `system/${LABEL}`;
  const control = [
    ["kill", "SIGTERM", service],
    ["kickstart", "-k", service],
    ["bootout", service],
  ].map((args) => run("/bin/launchctl", ...args).status);
  check(
    "cannot stop or restart the service",
    control.every((status) => status !== 0),
    control.join(),
  );
  if (pid) {
    const kill = outcome(() => process.kill(pid, 0));
    check("cannot send it signals", refused(kill), kill);
    const sample = join(tmpdir(), `agentsecret-sample-${process.pid}`);
    run("/usr/bin/sample", String(pid), "1", "-file", sample);
    const memory =
      run("/usr/bin/vmmap", String(pid)).stdout.includes("REGION TYPE") ||
      existsSync(sample);
    rmSync(sample, { force: true });
    check("cannot look into its memory", !memory);
    const environment = run(
      "/bin/ps",
      "-Eww",
      "-o",
      "command=",
      "-p",
      String(pid),
    ).stdout;
    check(
      "cannot read its environment",
      environment.includes("daemon serve") && !/ HOME=/.test(environment),
    );
    const files = run(
      "/usr/sbin/lsof",
      "-nP",
      "-a",
      "-p",
      String(pid),
      "-d",
      "0-99",
    ).stdout.trim();
    check("cannot see its open files", !files);
  }
}

function servicePid() {
  const lines = run(
    "/bin/ps",
    "-axww",
    "-o",
    "pid=,user=,ppid=,command=",
  ).stdout.split("\n");
  // Only the hidden user's own process: a shell may hold the same words in its command line.
  const line = lines.find(
    (text) =>
      /^\s*\d+\s+_agent/.test(text) &&
      text.includes(`${ROOT}/app/cli.mjs daemon serve`),
  );
  const [, pid, user, parent] =
    /^\s*(\d+)\s+(\S+)\s+(\d+)/.exec(line ?? "") ?? [];
  return { pid: Number(pid), user, parent };
}

async function runningChecks({ sameAddress }) {
  const { ok: status, error } = await ask("status");
  check(
    "the daemon answers its owner",
    Boolean(status),
    error ?? `version ${status?.version}`,
  );
  if (!status) return;
  const before = notes();
  const address = new URL(status.page);
  check(
    "the page has a random address",
    /^[0-9a-f]{32}\.localhost$/.test(address.hostname),
    status.page,
  );
  check("a passkey is stored", status.passkey === true);
  const { pid, user, parent } = servicePid();
  check(
    "it runs as _agentsecret, started by launchd",
    pid === status.pid && user?.startsWith("_agent") && parent === "1",
    `${user}, parent ${parent}`,
  );
  const account = run(
    "/usr/bin/dscl",
    ".",
    "-read",
    "/Users/_agentsecret",
    "UserShell",
    "IsHidden",
    "AuthenticationAuthority",
  );
  check(
    "that user is hidden and cannot log in",
    /IsHidden: 1/.test(account.stdout) &&
      account.stdout.includes("/usr/bin/false") &&
      /No such key: AuthenticationAuthority/.test(
        account.stdout + account.stderr,
      ),
  );
  if (sameAddress !== undefined) {
    check("an earlier stage was recorded", Boolean(before.page));
    check(
      sameAddress ? "the address stayed the same" : "the address is new",
      (before.page === status.page) === sameAddress,
    );
  }
  if (sameAddress === false) {
    const old = await fetchLocal(PAGE, "/enrol", {
      host: new URL(before.page).host,
    });
    check("the old address is refused", old.status === 403, old.status);
  }
  const host = address.host;
  const enrol = await fetchLocal(PAGE, "/api/enrol", { host });
  check(
    "enrolment is closed",
    enrol.text?.includes("enrolment_closed"),
    enrol.text,
  );
  const offer = await fetchLocal(PAGE, "/api/enrol", {
    host,
    method: "POST",
    headers: { origin: status.page, "content-type": "application/json" },
    body: "{}",
  });
  check(
    "a program cannot offer a passkey",
    offer.text?.includes("enrolment_closed"),
    offer.text,
  );
  await outsideAttacks(status.pid);
  const silent = Array.from({ length: 300 }, () =>
    net
      .connect(PAGE, "127.0.0.1")
      .on("error", () => {})
      .resume(),
  );
  await pause(500);
  const real = await fetchLocal(PAGE, "/enrol", { host });
  for (const socket of silent) socket.destroy();
  check(
    "300 silent connections do not block the page",
    real.status === 200,
    real.status,
  );
  writeFileSync(
    NOTES,
    JSON.stringify({ page: status.page, boot: bootTime() }),
    { mode: 0o600 },
  );
}

const stages = {
  installed: () => runningChecks({}),
  async restarted() {
    check(
      "the Mac was restarted since the last stage",
      Boolean(notes().boot) && notes().boot !== bootTime(),
    );
    await runningChecks({ sameAddress: true });
  },
  updated: () => runningChecks({ sameAddress: true }),
  readdressed: () => runningChecks({ sameAddress: false }),
  async "hold-port"() {
    const server = http.createServer((_, reply) =>
      reply.end("held by the acceptance check"),
    );
    await new Promise((resolve, reject) =>
      server.once("error", reject).listen(PAGE, "127.0.0.1", resolve),
    );
    console.log(
      `Holding 127.0.0.1:${PAGE}. Start the service now. Press Return here afterwards.`,
    );
    await Promise.race([
      new Promise((resolve) => process.stdin.once("data", resolve)),
      pause(600_000),
    ]);
    server.closeAllConnections();
    server.close();
    console.log("Let go.");
    process.exit(0);
  },
  async lost() {
    const { page } = notes();
    check("an earlier stage was recorded", Boolean(page));
    check("the service definition is still there", existsSync(PLIST));
    for (let i = 0; i < 3; i++) {
      const { ok } = await ask("status");
      const reply = await fetchLocal(PAGE, "/enrol", {
        host: page && new URL(page).host,
      });
      check(
        `try ${i + 1}: neither the daemon nor its old address answers`,
        !ok && reply.status !== 200,
        reply.status,
      );
      await pause(4000); // launchd starts it again every ten seconds
    }
  },
  async removed() {
    for (const path of [ROOT, PLIST])
      check(`${path} is gone`, !existsSync(path));
    for (const record of ["/Users/_agentsecret", "/Groups/_agentsecret"])
      check(
        `${record} is gone`,
        run("/usr/bin/dscl", ".", "-read", record, "RecordName").status !== 0,
      );
    check(
      "the service is gone",
      run("/bin/launchctl", "print", `system/${LABEL}`).status !== 0,
    );
    check("no process is left", !servicePid().pid);
    for (const port of [PAGE, PROXY])
      check(
        `port ${port} is free`,
        (await tryBind(port, "127.0.0.1")) === "WORKED",
      );
    rmSync(NOTES, { force: true });
  },
  async other() {
    const { error } = await ask("status");
    check(
      "this account cannot reach the control socket",
      refused(error) || error === "caller_refused",
      error,
    );
    const lists = ["client", "run"].map((name) =>
      outcome(() => readdirSync(join(ROOT, name))),
    );
    check(
      "this account cannot see tokens or sockets",
      lists.every(refused),
      lists.join(),
    );
    const { pid } = servicePid();
    check("the daemon is running", Boolean(pid));
    await outsideAttacks(pid);
  },
};

const stage = process.argv[2];
if (!Object.hasOwn(stages, stage ?? "")) {
  console.error(
    `Usage: node accept-mac-daemon.mjs <stage>\n${Object.entries(STAGES)
      .map(([name, text]) => `  ${name.padEnd(12)} ${text}`)
      .join("\n")}`,
  );
  process.exit(2);
}
if (process.getuid() === 0) {
  console.error("Run this without admin rights.");
  process.exit(2);
}
console.log(`Stage "${stage}" as ${userInfo().username}`);
await stages[stage]();
const failed = results.filter((ok) => !ok).length;
console.log(
  failed
    ? `\n${failed} of ${results.length} checks FAILED`
    : `\nAll ${results.length} checks passed`,
);
process.exit(failed ? 1 : 0);
