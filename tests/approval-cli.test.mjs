import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const cli = fileURLToPath(new URL("../dist/cli.mjs", import.meta.url));
const fixture = new URL("./approval-cli-fixture.mjs", import.meta.url);

function denied(mode, ...flags) {
  const result = spawnSync(
    process.execPath,
    [
      "--import",
      fixture.href,
      cli,
      "request",
      "--alias",
      "TEST",
      "--url",
      "https://api.example.test/health",
      ...flags,
    ],
    {
      env: { REQUEST_FIXTURE: JSON.stringify({ mode, stored: true }) },
      encoding: "utf8",
      timeout: 10000,
      stdio: ["ignore", "pipe", "pipe", "pipe"],
    },
  );
  assert.ok(!result.output.join("").includes("SYNTHETIC_LEAK_CANARY"));
  assert.equal(result.status, 1);
  assert.equal(result.output[3], "stored\nkeychain\nlocal\n");
  return [result.stdout, result.stderr];
}

test("request prints only the broker review link on stderr for an approval denial", () => {
  assert.deepEqual(denied("review"), [
    "",
    "Approval required: https://broker.example.test/oauth/connector-approval?id=" +
      "r".repeat(43) +
      "\n",
  ]);
});

test("request suppresses untrusted links and other capability errors", () => {
  for (const mode of [
    "external",
    "suffix",
    "control",
    "path",
    "other",
    "malformed",
    "wrong-status",
  ])
    assert.deepEqual(denied(mode), ["", "Broker rejected the request.\n"]);
});

test("status-only suppresses even a valid approval URL", () => {
  for (const mode of ["review", "external"])
    assert.deepEqual(denied(mode, "--status-only"), [
      '{"status":null,"ok":false}\n',
      "",
    ]);
});
