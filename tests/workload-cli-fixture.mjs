// Preload for the packaged CLI. Keep credentials synthetic and in memory.
import child from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";

const { mode, stored, actions } = JSON.parse(process.env.REQUEST_FIXTURE);
const server = "https://broker.example.test";
const marker = "SYNTHETIC_LEAK_CANARY";
const session = "as2.ZGVmYXVsdA." + marker.padEnd(43, "X");
const capability = "aspc1.default." + marker.padEnd(43, "X");
const trace = (name) => fs.writeSync(3, name + "\n");
const unexpected = () => {
  trace("unexpected");
  throw new Error(marker);
};

Object.defineProperty(process, "platform", { value: "darwin" });
const folder = join(process.cwd(), "virtual-config");
process.env.AGENTSECRET_CONFIG_DIR = folder;
process.env.AGENTSECRET_SERVER = server;
process.env.AGENTSECRET_OIDC_TOKEN = marker + "-supplied";
if (actions) {
  process.env.ACTIONS_ID_TOKEN_REQUEST_URL =
    actions === "unsafe"
      ? "https://attacker.example.test/token"
      : "https://runner.actions.githubusercontent.com/token?audience=old";
  if (actions !== "partial")
    process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN = marker + "-bearer";
}

const file = join(folder, "session.json");
const stat = fs.lstatSync;
const read = fs.readFileSync;
fs.lstatSync = (path, ...args) => {
  if (path !== folder && path !== file) return stat(path, ...args);
  if (!stored) throw Object.assign(new Error(), { code: "ENOENT" });
  return {
    isSymbolicLink: () => false,
    isDirectory: () => path === folder,
    isFile: () => path === file,
    mode: 0o600,
  };
};
fs.readFileSync = (path, ...args) => {
  if (path !== file) return read(path, ...args);
  trace("stored");
  return JSON.stringify({
    accessToken: marker + "-stored",
    tenant: "default",
    server,
    expiresAt: Date.now() + 60000,
  });
};
const pair = await crypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" },
  true,
  ["sign", "verify"],
);
const key = await crypto.subtle.exportKey("jwk", pair.privateKey);
child.execFileSync = (command, args) => {
  if (command !== "/usr/bin/security" || args[0] !== "find-generic-password")
    unexpected();
  trace("keychain");
  return Buffer.from(JSON.stringify(key)).toString("base64url");
};
syncBuiltinESMExports();

globalThis.fetch = async (input, init) => {
  const url = new URL(input);
  if (init.redirect !== "error") unexpected();
  const auth = init.headers.Authorization;
  if (url.origin === "https://runner.actions.githubusercontent.com") {
    trace("mint");
    if (
      url.searchParams.get("audience") !== server ||
      auth !== "Bearer " + marker + "-bearer"
    )
      unexpected();
    if (mode === "mint-error") return new Response(marker, { status: 503 });
    return Response.json({ value: marker + "-fresh" });
  }
  if (url.origin !== server) unexpected();
  if (url.pathname === "/oauth/token/oidc") {
    trace("exchange");
    if (
      !init.headers.DPoP ||
      JSON.parse(init.body).oidc_token !==
        marker + (actions ? "-fresh" : "-supplied")
    )
      unexpected();
    if (mode === "denied")
      return Response.json({ error: marker }, { status: 403 });
    if (mode === "invalid-token")
      return Response.json({ access_token: marker, expires_in: 120 });
    if (mode === "expired-session")
      return Response.json({ access_token: session, expires_in: 0 });
    if (mode === "broken-exchange") return new Response(marker);
    return Response.json({ access_token: session, expires_in: 120 });
  }
  if (url.pathname === "/api/agent/proxy-capabilities") {
    if (auth === "DPoP " + session) trace("workload");
    else if (auth === "DPoP " + marker + "-stored") trace("local");
    else unexpected();
    if (mode === "issue-error")
      return Response.json({ status: 200, data: marker }, { status: 403 });
    return Response.json({
      capability,
      expiresAt: Math.floor(Date.now() / 1000) + 90,
    });
  }
  if (
    url.pathname !== "/proxy/capability" ||
    auth !== "AgentSecret " + capability
  )
    unexpected();
  trace("redeem");
  const outer = { headers: { "X-Fake": marker } };
  const envelope = {
    status: mode,
    headers: { etag: marker },
    data: marker,
    redactionsCount: 0,
  };
  switch (mode) {
    case "plain":
      return Response.json({
        status: 500,
        headers: {},
        data: "unavailable",
        redactionsCount: 0,
      });
    case "outer":
      return Response.json(
        { ...envelope, status: 200 },
        { ...outer, status: 502 },
      );
    case "network":
      throw new Error(marker);
    case "invalid-utf8":
      return new Response(
        Buffer.concat([
          Buffer.from('{"status":200,"data":"'),
          Buffer.from([255]),
          Buffer.from('"}'),
        ]),
      );
    case "malformed":
      return new Response(marker);
    case "duplicate":
      return new Response('{"status":500,"status":200}');
    case "missing":
      return Response.json({ data: marker });
    case "bad-headers":
      return Response.json({ ...envelope, status: 200, headers: marker });
    case "contradictory":
      return Response.json({ ...envelope, status: 200, redirectBlocked: true });
    case 302:
      envelope.redirectBlocked = true;
  }
  return Response.json(envelope, outer);
};
