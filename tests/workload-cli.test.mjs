import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const cli = fileURLToPath(new URL("../dist/cli.mjs", import.meta.url));
const fixture = new URL("./workload-cli-fixture.mjs", import.meta.url);
function request({
  flags = ["--workload"],
  mode = 204,
  stored = true,
  actions = true,
} = {}) {
  return runCli(
    [
      "request",
      "--alias",
      "TEST",
      "--url",
      "https://api.example.test/health",
      ...flags,
    ],
    { mode, stored, actions },
  );
}

function runCli(args, options) {
  const result = spawnSync(
    process.execPath,
    ["--import", fixture.href, cli, ...args],
    {
      env: { REQUEST_FIXTURE: JSON.stringify(options) },
      encoding: "utf8",
      timeout: 10000,
      stdio: ["ignore", "pipe", "pipe", "pipe"],
    },
  );
  assert.ifError(result.error);
  const streams = result.output.join("");
  assert.equal(
    streams.includes("SYNTHETIC_LEAK_CANARY"),
    false,
    "canary leaked",
  );
  return {
    code: result.status,
    out: result.stdout,
    err: result.stderr,
    calls: result.output[3].trim().split("\n").filter(Boolean),
  };
}

const local = ["stored", "keychain", "local", "redeem"];
const fresh = ["mint", "exchange", "workload", "redeem"];
function check(result, status, calls) {
  const ok = status >= 200 && status < 300;
  assert.deepEqual(result, {
    code: ok ? 0 : 1,
    out: JSON.stringify({ status, ok }) + "\n",
    err: "",
    calls,
  });
}

test("request ignores ambient Actions and supplied tokens without --workload", () => {
  for (const actions of [true, false]) {
    check(request({ flags: ["--status-only"], actions }), 204, local);
  }
  check(request({ flags: ["--status-only"], stored: false }), null, []);
});

test("secrets list cannot use ambient OIDC in place of a device session", () => {
  for (const actions of [false, true]) {
    const result = runCli(["secrets", "list"], { stored: false, actions });
    assert.deepEqual(result.calls, []);
    assert.equal(result.code, 1);
    assert.equal(result.out, "");
    assert.match(result.err, /Authenticate first/);
  }
});

test("workload skips local state and mints a fresh assertion in preference to an ambient token", () => {
  check(request(), 204, fresh);
  check(
    request({ flags: ["--workload", "--status-only"], mode: 299 }),
    299,
    fresh,
  );
  check(request({ actions: false, stored: false }), 204, fresh.slice(1));
});

test("ordinary request retains valid broker output and fails for upstream 500", () => {
  const result = request({ flags: [], mode: "plain" });
  assert.equal(result.code, 1);
  assert.deepEqual(result.calls, local);
  assert.deepEqual(JSON.parse(result.out), {
    status: 500,
    headers: {},
    data: "unavailable",
    redactionsCount: 0,
  });
  const malformed = request({ flags: [], mode: "malformed" });
  assert.equal(malformed.code, 1);
  assert.equal(malformed.out, "");
});

for (const mode of [199, 200, 302, 401, 500]) {
  test("outer 200 reports only typed upstream status " + mode, () => {
    check(request({ mode }), mode, fresh);
  });
}
for (const mode of [
  "200",
  200.5,
  600,
  "missing",
  "duplicate",
  "malformed",
  "invalid-utf8",
  "bad-headers",
  "contradictory",
  "outer",
  "network",
]) {
  test(
    "invalid or unsuccessful broker response fails closed (" +
      JSON.stringify(mode) +
      ")",
    () => {
      check(request({ mode }), null, fresh);
    },
  );
}

test("workload refuses unsafe or incomplete minting without falling back to either stored credential", () => {
  for (const actions of ["unsafe", "partial"])
    check(request({ actions }), null, []);
  check(request({ mode: "mint-error" }), null, ["mint"]);
});

test("workload errors and duplicate switches never expose provider or broker text", () => {
  for (const mode of [
    "denied",
    "broken-exchange",
    "invalid-token",
    "expired-session",
  ])
    check(request({ mode }), null, fresh.slice(0, 2));
  check(request({ mode: "issue-error" }), null, fresh.slice(0, 3));
  for (const flag of ["--workload", "--status-only"])
    check(request({ flags: [flag, flag] }), null, []);
});

test("invalid valued switches cannot silently fall back to a full response", () => {
  for (const flag of ["--workload=true", "--status-only=true"]) {
    const result = request({ flags: [flag] });
    assert.equal(result.code, 1);
    assert.equal(result.out, "");
    assert.deepEqual(result.calls, []);
  }
});
