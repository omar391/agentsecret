/**
 * The owner opt-ins that let a cloud agent use a key: full JSON replies, a key for an approved CLI
 * login, and a one-time pickup code for a hosted MCP connector. Real routes and the packaged CLI
 * (dist/cli.mjs) against an in-process broker; the vault value and upstream are synthetic.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { build } from "esbuild";
import { digest, keys, proof, random } from "./unit-helpers.mjs";

const root = new URL("../", import.meta.url).pathname;
await build({
  entryPoints: [root + "tests/app-harness.ts"],
  bundle: true,
  platform: "node",
  format: "esm",
  outfile: root + "tmp/tests/app-release.mjs",
  banner: {
    js: 'import { createRequire } from "node:module"; const require = createRequire(import.meta.url);',
  },
});
const app = await import(root + "tmp/tests/app-release.mjs");
const SECRET = "synthetic-key-value-7f3a";
const upstream = "https://8.8.8.8/models";

async function broker(t) {
  const dir = await mkdtemp(join(tmpdir(), "as-release-"));
  const raw = new DatabaseSync(":memory:");
  raw.function("unixepoch", () => Math.floor(Date.now() / 1000));
  app.applyRegistryMigrations(raw, root + "migrations/");
  raw.exec(
    "INSERT INTO accounts (id, status, name, email, avatar_url, version, created_at, updated_at) VALUES ('default', 'active', 'Owner', '', '', 1, 0, 0)",
  );
  let handle;
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const reply = await handle(req.url, {
      method: req.method,
      headers: req.headers,
      ...(chunks.length && { body: Buffer.concat(chunks) }),
    });
    res.writeHead(reply.status, Object.fromEntries(reply.headers));
    res.end(Buffer.from(await reply.arrayBuffer()));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = "http://127.0.0.1:" + server.address().port;
  const redirect = "https://connector.example.test/callback";
  const env = {
    PUBLIC_ORIGIN: origin,
    DB: new app.SqliteRegistryDatabase(raw),
    SECRET_AA_API: SECRET,
    SECRET_OTHER: "synthetic-other-value-91c2",
    OAUTH_CLIENTS: JSON.stringify({
      connector: { connector: true, redirectUris: [redirect] },
    }),
  };
  const host = new app.NodeAuthorityHost({ dataDir: dir, env });
  env.SECURITY = host.namespace();
  t.after(async () => {
    server.close();
    host.close();
    raw.close();
    await rm(dir, { recursive: true, force: true });
  });
  const request = (path, init) =>
    app.handleApplicationRequest({
      request: new Request(origin + path, init),
      clientIp: "192.0.2.1",
      env,
      adapters: {
        assets: {
          available: () => false,
          fetch: async () => new Response(null, { status: 404 }),
        },
        background: { waitUntil: () => {} },
        alarms: { available: () => false, setAlarm: async () => {} },
        authority: {
          available: () => true,
          dispatch: (tenant, command) => host.dispatch(tenant, command),
        },
      },
    });
  handle = request;
  const cookie =
    "agentsecret_session=" + (await app.signInSession(env, origin, "default"));
  const owner = async (path, data, method = "POST") => {
    const response = await request(path, {
      method: data ? method : "GET",
      headers: {
        Cookie: cookie,
        Origin: origin,
        "Content-Type": "application/json",
      },
      body: data && JSON.stringify(data),
    });
    return { status: response.status, data: await response.json() };
  };
  const page = async (path, fields) => {
    const shown = await request(path, { headers: { Cookie: cookie } });
    const text = await shown.text();
    if (!fields) return text;
    const consent = /name="consent_id" value="([^"]*)"/.exec(text)?.[1];
    return {
      text,
      reply: await request(path.startsWith("/device") ? "/device" : path, {
        method: "POST",
        headers: { Cookie: cookie, Origin: origin },
        body: new URLSearchParams({ consent_id: consent, ...fields }),
      }),
    };
  };
  for (const alias of ["AA_API", "OTHER"]) {
    const saved = await owner("/api/user/policies", {
      alias,
      description: "synthetic",
      allowedDomains: ["8.8.8.8"],
      allowedMethods: ["GET"],
      injectionType: "header",
      headerName: "x-api-key",
    });
    assert.equal(saved.status, 200, JSON.stringify(saved.data));
  }
  const allow = async (access, alias = "AA_API") => {
    const saved = await owner(
      "/api/user/policies",
      {
        alias,
        agentAccess: { fullReply: false, keyRelease: false, ...access },
      },
      "PATCH",
    );
    assert.equal(saved.status, 200, JSON.stringify(saved.data));
  };

  /** Authorize the hosted connector and return its tool caller. */
  async function connect(aliases = "AA_API") {
    const verifier = random();
    const resource = origin + "/mcp";
    const path =
      "/oauth/authorize?" +
      new URLSearchParams({
        response_type: "code",
        client_id: "connector",
        redirect_uri: redirect,
        resource,
        code_challenge: await digest(verifier),
        code_challenge_method: "S256",
        state: "s",
        scope: "secrets:read secrets:proxy",
        aliases,
      });
    const { reply } = await page(path, { aliases });
    const callback = /href="([^"]+)"/.exec(await reply.text())[1];
    const code = new URL(callback.replaceAll("&amp;", "&")).searchParams.get(
      "code",
    );
    const exchanged = await request("/oauth/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: "connector",
        redirect_uri: redirect,
        code,
        code_verifier: verifier,
        resource,
      }),
    });
    const { access_token: token } = await exchanged.json();
    const rpc = async (method, params) => {
      const response = await request("/mcp", {
        method: "POST",
        headers: { Authorization: "Bearer " + token },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      return (await response.json()).result;
    };
    const tool = async (name, args = {}) => {
      const result = await rpc("tools/call", { name, arguments: args });
      const text = result.content[0].text;
      return result.isError ? { error: text } : JSON.parse(text);
    };
    return { rpc, tool };
  }
  const decide = async (pending, decision = "approved") => {
    assert.equal(pending.status, "approval_required", JSON.stringify(pending));
    const url = new URL(pending.approval_url);
    const { text, reply } = await page(url.pathname + url.search, { decision });
    assert.equal(reply.status, 200);
    return text;
  };

  /** Run the packaged CLI; its key store is the file-backed test shim. */
  const config = join(dir, "cli");
  const cli = (args, { onStderr, folder = config, stdin = "ignore" } = {}) =>
    new Promise((resolve) => {
      const child = spawn(
        process.execPath,
        [
          "--import",
          new URL("./e2e/keychain-shim.mjs", import.meta.url).href,
          root + "dist/cli.mjs",
          ...args,
        ],
        {
          env: {
            PATH: process.env.PATH,
            HOME: dir,
            AGENTSECRET_CONFIG_DIR: folder,
            AGENTSECRET_SERVER: origin,
          },
          stdio: [stdin, "pipe", "pipe"],
        },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (chunk) => (stdout += chunk));
      child.stderr.on("data", (chunk) => {
        stderr += chunk;
        onStderr?.(stderr, child);
      });
      child.on("close", (status) => resolve({ status, stdout, stderr }));
    });
  /** `agentsecret login --device --release`, approved with the given form fields. */
  async function login(fields, aliases = "AA_API") {
    let review;
    const result = await cli(
      ["login", "--device", "--release", "--tenant", "default"].concat(
        "--aliases",
        aliases,
      ),
      {
        onStderr: (text) => {
          const url = /Open (\S+)[\s\S]*Confirm code: (\S+)/.exec(text);
          if (!url || review) return;
          const target = new URL(url[1]);
          review = page(target.pathname + target.search, {
            user_code: url[2],
            aliases,
            ...fields,
          });
        },
      },
    );
    assert.equal(result.status, 0, result.stderr);
    const { text, reply } = await review;
    assert.equal(reply.status, 200);
    return { ...result, text };
  }
  return {
    dir,
    env,
    host,
    origin,
    request,
    owner,
    page,
    allow,
    connect,
    decide,
    cli,
    login,
    audit: async () => (await owner("/api/user/audit")).data.logs,
  };
}

test("both opt-ins are off by default and only a boolean pair changes them", async (t) => {
  const f = await broker(t);
  const policy = async () =>
    (await f.owner("/api/user/policies")).data.policies.find(
      (item) => item.alias === "AA_API",
    );
  const before = await policy();
  assert.equal(Object.hasOwn(before, "agentRelease"), false);
  assert.equal(Object.hasOwn(before, "response_fields"), false);
  for (const agentAccess of [
    null,
    {},
    { fullReply: true },
    { fullReply: 1, keyRelease: true },
  ]) {
    const refused = await f.owner(
      "/api/user/policies",
      { alias: "AA_API", agentAccess },
      "PATCH",
    );
    assert.equal(refused.data.error, "invalid_agent_access");
  }
  await f.allow({ fullReply: true, keyRelease: true });
  const on = await policy();
  assert.equal(on.agentRelease, true);
  assert.equal(on.response_fields, "full_json");
  assert.equal(on.headerName, "x-api-key", "nothing else changes");
  await f.allow({});
  assert.deepEqual(await policy(), before);

  const mcp = await f.connect();
  const refused = await mcp.tool("request_secret_pickup", {
    secret_alias: "AA_API",
    recipient_key: "A".repeat(43),
  });
  assert.equal(refused.error, "release_not_configured");
});

test("an approved connector gets the full JSON reply only when the owner allows it", async (t) => {
  const f = await broker(t);
  t.mock.getter(navigator, "userAgent", () => "Cloudflare-Workers");
  const seen = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    seen.push(new Headers(init.headers).get("x-api-key"));
    return Response.json({
      tier: "free",
      data: [{ name: "Model A", scores: { index: 51.5 }, price_per_token: 2 }],
    });
  });
  const call = { secret_alias: "AA_API", url: upstream };

  const plain = await f.connect();
  await f.decide(await plain.tool("proxy_http_request", call));
  assert.equal((await plain.tool("proxy_http_request", call)).data, null);

  await f.allow({ fullReply: true });
  assert.ok((await plain.tool("proxy_http_request", call)).error);
  const full = await f.connect();
  const [listed] = (await full.tool("list_available_secrets"))
    .available_secrets;
  assert.equal(listed.reply, "full_json");
  await f.decide(await full.tool("proxy_http_request", call));
  const reply = await full.tool("proxy_http_request", call);
  assert.deepEqual(reply.data, {
    tier: "free",
    data: [{ name: "Model A", scores: { index: 51.5 }, price_per_token: 2 }],
  });
  assert.deepEqual([...new Set(seen)], [SECRET]);
});

test("a connector picks a key up through the CLI beside it, never in a tool result", async (t) => {
  const f = await broker(t);
  await f.allow({ keyRelease: true });
  const mcp = await f.connect("AA_API,OTHER");
  assert.ok(
    (await mcp.rpc("tools/list", {})).tools.some(
      (tool) => tool.name === "request_secret_pickup",
    ),
  );
  const made = await f.cli(["credential", "key"]);
  assert.equal(made.status, 0, made.stderr);
  const recipient = JSON.parse(made.stdout).recipient_key;
  const ask = (alias = "AA_API") =>
    mcp.tool("request_secret_pickup", {
      secret_alias: alias,
      recipient_key: recipient,
    });
  assert.equal((await ask("OTHER")).error, "release_not_configured");

  // Approving ordinary requests does not approve handing the key over.
  const proxy = await mcp.tool("proxy_http_request", {
    secret_alias: "AA_API",
    url: upstream,
  });
  await f.decide(proxy);
  const text = await f.decide(await ask());
  assert.match(text, /Hand over a key to an agent\?/);
  assert.match(text, /copy and send the key anywhere/);

  const pickup = await ask();
  assert.match(pickup.pickup_code, /^pk1\./);
  assert.ok(pickup.next.includes(`credential pickup --server ${f.origin} `));
  assert.equal(JSON.stringify(pickup).includes(SECRET), false);

  // The code alone is useless: another key cannot redeem it, and does not spend it.
  const route = "/api/agent/credentials/pickup";
  const thief = await keys();
  const stolen = JSON.stringify({ code: pickup.pickup_code });
  const refused = await f.request(route, {
    method: "POST",
    headers: {
      DPoP: await proof(thief, "POST", f.origin + route, undefined, stolen),
    },
    body: stolen,
  });
  assert.equal(refused.status, 403);
  assert.deepEqual(await refused.json(), { error: "invalid_pickup" });

  const redeem = (code, ...rest) =>
    f.cli([
      "credential",
      "pickup",
      "--recipient",
      recipient,
      "--code",
      code,
      ...rest,
    ]);
  // An option after `--` belongs to the program and is never read by AgentSecret.
  const ran = await redeem(
    pickup.pickup_code,
    "--env",
    "AA_KEY",
    "--",
    process.execPath,
    "-e",
    "console.log(process.env.AA_KEY.length, process.argv.slice(1).join()); process.exit(7)",
    "--",
    "--out-file",
    "x",
  );
  assert.equal(ran.status, 7, ran.stderr);
  assert.equal(ran.stdout.trim(), SECRET.length + " --out-file,x");
  assert.equal((ran.stdout + ran.stderr).includes(SECRET), false);
  assert.deepEqual(
    (await readdir(join(f.dir, "cli"))).filter((name) =>
      name.startsWith("pickup-"),
    ),
    [],
    "the key is deleted once used",
  );
  const again = await redeem(pickup.pickup_code, "--out-file", f.dir + "/k");
  assert.equal(again.status, 4);

  const events = await f.audit();
  const names = events.map((event) => event.event);
  for (const name of [
    "agent_access_changed",
    "connector_release_approval",
    "credential_pickup_created",
    "credential_issued",
  ])
    assert.ok(names.includes(name), name);
  assert.equal(JSON.stringify(events).includes(SECRET), false);
});

test("a pickup code is single use, and dies with the opt-in or a denial", async (t) => {
  const f = await broker(t);
  await f.allow({ keyRelease: true });
  const mcp = await f.connect();
  const pair = await keys();
  const { calculateJwkThumbprint, exportJWK } = await import("jose");
  const args = {
    secret_alias: "AA_API",
    recipient_key: await calculateJwkThumbprint(
      await exportJWK(pair.publicKey),
    ),
  };
  const route = "/api/agent/credentials/pickup";
  const redeem = async (code) => {
    const text = JSON.stringify({ code });
    const response = await f.request(route, {
      method: "POST",
      headers: {
        DPoP: await proof(pair, "POST", f.origin + route, undefined, text),
      },
      body: text,
    });
    return { status: response.status, data: await response.json() };
  };
  await f.decide(await mcp.tool("request_secret_pickup", args));
  const first = await mcp.tool("request_secret_pickup", args);
  const second = await mcp.tool("request_secret_pickup", args);
  assert.equal((await redeem(first.pickup_code)).data.value, SECRET);
  assert.equal((await redeem(first.pickup_code)).data.error, "invalid_pickup");
  await f.allow({});
  assert.equal((await redeem(second.pickup_code)).data.error, "invalid_pickup");

  // Turned off while the value is being read: nothing leaves.
  await f.allow({ keyRelease: true });
  const racing = await f.connect();
  await f.decide(await racing.tool("request_secret_pickup", args));
  const third = await racing.tool("request_secret_pickup", args);
  let turnedOff;
  Object.defineProperty(f.env, "SECRET_AA_API", {
    configurable: true,
    get() {
      turnedOff ??= f.host.dispatch("default", {
        op: "update_policy_agent_access",
        principal: { bootstrap: true, purpose: "control", scopes: ["admin"] },
        alias: "AA_API",
        fullReply: false,
        keyRelease: false,
      });
      return SECRET;
    },
  });
  const raced = await redeem(third.pickup_code);
  assert.equal((await turnedOff).ok, true);
  assert.deepEqual(raced, { status: 403, data: { error: "invalid_pickup" } });

  await f.allow({ keyRelease: true });
  const other = await f.connect();
  await f.decide(await other.tool("request_secret_pickup", args), "denied");
  assert.equal(
    (await other.tool("request_secret_pickup", args)).error,
    "approval_denied",
  );
});

test("a device-approved CLI login receives a key only when its owner ticked it", async (t) => {
  const f = await broker(t);
  await f.allow({ keyRelease: true });
  const file = join(f.dir, "key");
  const issue = (alias, out = file) =>
    f.cli(["credential", "issue", "--alias", alias, "--out-file", out]);

  const none = await issue("AA_API");
  assert.equal(none.status, 4);
  assert.match(none.stderr, /Sign in first/);

  const unticked = await f.login({});
  assert.match(unticked.text, /off unless ticked/);
  assert.match(unticked.stderr, /did not allow handing over keys/);
  const refused = await issue("AA_API");
  assert.equal(refused.status, 4);
  assert.match(refused.stderr, /insufficient_scope/);
  await assert.rejects(stat(file), "a refusal leaves no file");

  await f.login({ release: "on" }, "AA_API,OTHER");
  const issued = await issue("AA_API");
  assert.equal(issued.status, 0, issued.stderr);
  assert.equal(JSON.parse(issued.stdout).kind, "static");
  assert.equal((issued.stdout + issued.stderr).includes(SECRET), false);
  assert.equal(await readFile(file, "utf8"), SECRET);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.equal((await issue("OTHER", file + "2")).status, 3);

  const ran = await f.cli([
    "credential",
    "exec",
    "--alias",
    "AA_API",
    "--",
    process.execPath,
    "-e",
    "console.log(process.env.AA_API.length)",
  ]);
  assert.equal(ran.status, 0, ran.stderr);
  assert.equal(ran.stdout.trim(), String(SECRET.length));

  await f.allow({});
  assert.equal((await issue("AA_API", file + "3")).status, 3);
});

test("a login that did not ask to receive keys cannot be given the right", async (t) => {
  const f = await broker(t);
  await f.allow({ keyRelease: true });
  const verifier = random();
  const query = async (extra) =>
    "/oauth/authorize?" +
    new URLSearchParams({
      response_type: "code",
      code_challenge: await digest(verifier),
      code_challenge_method: "S256",
      state: "s",
      aliases: "AA_API",
      ...extra,
    });
  const connector = await f.page(
    await query({
      client_id: "connector",
      redirect_uri: "https://connector.example.test/callback",
      resource: f.origin + "/mcp",
      scope: "secrets:proxy secrets:release",
    }),
  );
  assert.match(connector, /invalid_scope/);

  const redirect = "http://127.0.0.1:12345/callback";
  const { text, reply } = await f.page(
    await query({
      client_id: "agentsecret-cli",
      redirect_uri: redirect,
      scope: "secrets:proxy secrets:read",
    }),
    { aliases: "AA_API", release: "on" },
  );
  assert.doesNotMatch(text, /Hand over keys to this CLI/);
  const pair = await keys();
  const exchanged = await f.request("/oauth/token", {
    method: "POST",
    headers: { DPoP: await proof(pair, "POST", f.origin + "/oauth/token") },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: new URL(reply.headers.get("location")).searchParams.get("code"),
      code_verifier: verifier,
      client_id: "agentsecret-cli",
      redirect_uri: redirect,
    }),
  });
  const session = await exchanged.json();
  assert.equal(session.scope, "secrets:proxy secrets:read");
  const route = "/api/agent/credentials/issue";
  const body = JSON.stringify({ alias: "AA_API" });
  const refused = await f.request(route, {
    method: "POST",
    headers: {
      Authorization: "DPoP " + session.access_token,
      DPoP: await proof(
        pair,
        "POST",
        f.origin + route,
        session.access_token,
        body,
      ),
    },
    body,
  });
  assert.deepEqual(await refused.json(), { error: "insufficient_scope" });
});
