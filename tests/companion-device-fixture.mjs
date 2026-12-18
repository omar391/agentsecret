import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const accessToken = "synthetic-device-session-canary";

// Run in the CLI preload before syncBuiltinESMExports. Only the private
// fixture directory is real. Session data and signing keys stay in memory.
export async function installDeviceSession(storage, { server, tenant }) {
  const file = path.join(process.env.AGENTSECRET_CONFIG_DIR, "session.json");
  const { lstatSync, readFileSync } = fs;
  fs.lstatSync = (name, ...args) =>
    name === file
      ? { isSymbolicLink: () => false, isFile: () => true, mode: 0o600 }
      : lstatSync(name, ...args);
  const session = JSON.stringify({
    server,
    tenant,
    accessToken,
    expiresAt: Date.now() + 60000,
  });
  fs.readFileSync = (name, ...args) =>
    name === file ? session : readFileSync(name, ...args);

  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const key = await crypto.subtle.exportKey("jwk", pair.privateKey);
  storage.set(
    "AgentSecret-v3:" + Buffer.from(server).toString("base64url"),
    Buffer.from(JSON.stringify(key)).toString("base64url"),
  );

  return (url, headers) => {
    if (
      url.origin !== server ||
      headers?.Authorization !== "DPoP " + accessToken ||
      !headers.DPoP
    )
      throw new Error("Expected device-authenticated MCP request");
  };
}

export function assertPrivateOutput(result, pattern) {
  assert.ifError(result.error);
  const output = result.stdout + result.stderr;
  assert.equal(
    output.includes(accessToken) || pattern.test(output),
    false,
    "canary leaked",
  );
}
