import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { closeSync, constants, mkdtempSync, openSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { readSecretFd, releaseExitCode } from "../cli/secret-io";

test("release exit codes: 3 only for a missing release, 5 for environment problems", () => {
  for (const code of ["release_trust_not_configured", "release_not_configured"])
    assert.equal(releaseExitCode(403, code), 3, code);
  for (const code of ["workload_trust_unconfigured", "no_workload_assertion"])
    assert.equal(releaseExitCode(503, code), 5, code);
  assert.equal(releaseExitCode(undefined, "no_workload_assertion"), 5);
  assert.equal(releaseExitCode(403, "ambiguous_workload_trust"), 4);
  assert.equal(releaseExitCode(429, "rate_limited"), 5);
  assert.equal(releaseExitCode(undefined), 5);
});

test(
  "readSecretFd waits on an empty non-blocking descriptor instead of spinning",
  {
    skip: process.platform === "win32",
  },
  async (t) => {
    const folder = mkdtempSync(join(tmpdir(), "secret-io-"));
    t.after(() => rmSync(folder, { recursive: true, force: true }));
    const fifo = join(folder, "value");
    await new Promise<void>((resolve, reject) =>
      spawn("mkfifo", [fifo], { stdio: "ignore" }).on("close", (code) =>
        code === 0 ? resolve() : reject(new Error("mkfifo failed")),
      ),
    );
    // Reading end first, non-blocking: reads now answer EAGAIN until the writer sends.
    const fd = openSync(fifo, constants.O_RDONLY | constants.O_NONBLOCK);
    t.after(() => {
      try {
        closeSync(fd);
      } catch {
        /* already closed */
      }
    });
    const writer = spawn(
      "sh",
      [
        "-c",
        'exec 3>"$1"; echo ready; sleep 1; printf %s synthetic-slow-value >&3',
        "sh",
        fifo,
      ],
      { stdio: ["ignore", "pipe", "inherit"] },
    );
    await new Promise<void>((resolve) =>
      writer.stdout.once("data", () => resolve()),
    );
    const before = process.cpuUsage();
    const value = readSecretFd(fd);
    const spent = process.cpuUsage(before);
    assert.equal(value, "synthetic-slow-value");
    // Spinning on EAGAIN would burn about a full second of CPU while the writer sleeps.
    assert.ok(
      spent.user + spent.system < 400_000,
      "CPU microseconds while waiting: " + (spent.user + spent.system),
    );
  },
);
