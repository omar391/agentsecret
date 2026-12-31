import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  rm,
  readFile,
  writeFile,
  utimes,
} from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { EventEmitter } from "node:events";
import { syncBuiltinESMExports } from "node:module";
import tls from "node:tls";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { test, type TestContext } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { signProof } from "../protocol/dpop";
import { handleApplicationRequest } from "../src/core/application";
import type { AuthorityKernel } from "../src/state/authority-kernel";
import type { Env, SecretPolicy } from "../src/types";
import { hash } from "../src/security/primitives";
import {
  CONNECTOR_MAX_ROTATIONS,
  CONNECTOR_MIN_REFRESH_INTERVAL,
} from "../src/security/connector";
import {
  REGISTRATION_LIMIT,
  REGISTRATION_PEER_LIMIT,
  REGISTRATION_RATE_LIMIT,
  REGISTRATION_TTL,
} from "../src/registry/oauth-clients";
import {
  isAllowedCimdId,
  resolveExternalClient,
} from "../src/security/oauth-clients";
import { encryptConfig } from "../src/vaults/encryption";
import { deleteCustomerAccount } from "../src/registry/lifecycle";
import {
  fenceDeletionAttempt,
  updateAccountProfile,
} from "../src/registry/store";
import { refreshSession, signInSession } from "../src/auth/sessions";
import { pinnedFetch } from "../src/security/pinned-fetch";
import { NodeAuthorityHost } from "../src/server/authority-host";
import type { SqliteAuthorityStorage } from "../src/server/authority-storage";
import { fetchCimdDocument, startNodeServer } from "../src/server/index";
import { toHeaders } from "../src/server/http";
import {
  applyRegistryMigrations,
  SqliteRegistryDatabase,
} from "../src/server/registry";

async function temporaryDir(prefix: string): Promise<string> {
  return mkdtemp(join(tmpdir(), prefix));
}

async function waitFor(
  condition: () => boolean | Promise<boolean>,
  timeoutMs = 10_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await condition()) return;
    if (Date.now() > deadline) throw new Error("waitFor timed out");
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

type AuthorityRuntimeProbe = {
  runtime(tenant: string): {
    kernel: AuthorityKernel;
    storage: SqliteAuthorityStorage;
    db: DatabaseSync;
  };
};

test("Node/SQLite registry returns committed RETURNING rows and serializes batches", async () => {
  const raw = new DatabaseSync(":memory:");
  raw.exec("CREATE TABLE sample (id INTEGER PRIMARY KEY, value TEXT NOT NULL)");
  const db = new SqliteRegistryDatabase(raw);
  const created = await db
    .prepare("INSERT INTO sample (value) VALUES (?) RETURNING id, value")
    .bind("created")
    .run<{ id: number; value: string }>();
  assert.equal(created.results[0]?.id, 1);
  assert.equal(created.results[0]?.value, "created");

  const first = db.batch([
    db.prepare("INSERT INTO sample (value) VALUES (?)").bind("first-a"),
    db.prepare("INSERT INTO sample (value) VALUES (?)").bind("first-b"),
  ]);
  const second = db.batch([
    db.prepare("INSERT INTO sample (value) VALUES (?)").bind("second-a"),
    db.prepare("INSERT INTO sample (value) VALUES (?)").bind("second-b"),
  ]);
  const ordinary = db
    .prepare("INSERT INTO sample (value) VALUES (?)")
    .bind("ordinary")
    .run();
  await Promise.all([first, second, ordinary]);
  const values = await db.prepare("SELECT value FROM sample ORDER BY id").all();
  assert.equal(values.results.length, 6);

  await assert.rejects(
    db.batch([
      db.prepare("INSERT INTO sample (value) VALUES (?)").bind("rollback"),
      db.prepare("INSERT INTO missing_table (value) VALUES (?)").bind("fail"),
    ]),
  );
  const count = await db
    .prepare("SELECT COUNT(*) AS count FROM sample")
    .first<{ count: number }>("count");
  assert.equal(count, 6);
  raw.close();
});

test("Node/SQLite server: second process sharing the data directory is rejected", async (t) => {
  const dir = await temporaryDir("agentsecret-node-lock-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const first = await startNodeServer({
    dataDir: dir,
    port: 0,
    env: {},
  });
  t.after(() => first.close());
  await assert.rejects(
    () => startNodeServer({ dataDir: dir, port: 0, env: {} }),
    /already running/,
  );
});

test("Node server releases startup resources after an occupied-port failure", async (t) => {
  const dir = await temporaryDir("agentsecret-node-startup-retry-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const blocker = createServer();
  await new Promise<void>((resolve) => blocker.listen(0, "127.0.0.1", resolve));
  const address = blocker.address();
  assert.ok(typeof address === "object" && address);
  await assert.rejects(
    () => startNodeServer({ dataDir: dir, port: address.port, env: {} }),
    /EADDRINUSE/,
  );
  await new Promise<void>((resolve, reject) =>
    blocker.close((error) => (error ? reject(error) : resolve())),
  );
  const retry = await startNodeServer({
    dataDir: dir,
    port: address.port,
    env: {},
  });
  await retry.close();
});

test("Node server recovers ownerless lock and abandoned recovery directories", async (t) => {
  const dir = await temporaryDir("agentsecret-node-lock-recovery-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const lock = join(dir, "server.lock");
  await mkdir(lock);
  await mkdir(lock + ".recovery");
  const stale = new Date(Date.now() - 5000);
  await utimes(lock, stale, stale);
  await utimes(lock + ".recovery", stale, stale);
  const server = await startNodeServer({ dataDir: dir, port: 0, env: {} });
  await server.close();
});

test("Node/SQLite server: registry migrations are idempotent across restarts", async (t) => {
  const dir = await temporaryDir("agentsecret-node-migrate-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const first = await startNodeServer({ dataDir: dir, port: 0, env: {} });
  const address = first.server.address();
  assert.ok(typeof address === "object" && address);
  await first.close();
  const second = await startNodeServer({
    dataDir: dir,
    port: address.port,
    env: {},
  });
  await second.close();
});

test("Node registry rolls back the connector schema if recording the migration fails", (t) => {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const directory = fileURLToPath(new URL("../migrations/", import.meta.url));
  db.exec(`
    CREATE TABLE _migrations (name TEXT PRIMARY KEY, applied_at INTEGER NOT NULL);
    CREATE TRIGGER refuse_0007 BEFORE INSERT ON _migrations
    WHEN NEW.name = '0007_oauth_client_registrations.sql'
    BEGIN SELECT RAISE(ABORT, 'fixture_failure'); END;
  `);
  assert.throws(
    () => applyRegistryMigrations(db, directory),
    /fixture_failure/,
  );
  assert.equal(
    db
      .prepare(
        "SELECT name FROM pragma_table_info('oauth_transactions') WHERE name = 'connector_return_to'",
      )
      .get(),
    undefined,
  );
  db.exec("DROP TRIGGER refuse_0007");
  assert.doesNotThrow(() => applyRegistryMigrations(db, directory));
});

test("Node/SQLite server: unknown route returns the same shape as the Worker", async (t) => {
  const dir = await temporaryDir("agentsecret-node-routes-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const handle = await startNodeServer({
    dataDir: dir,
    port: 0,
    env: {},
  });
  t.after(() => handle.close());
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const origin = "http://127.0.0.1:" + address.port;

  const health = await fetch(origin + "/health");
  assert.equal(health.status, 200);

  const missing = await fetch(origin + "/api/definitely-not-a-route");
  assert.equal(missing.status, 404);
  assert.equal((await missing.json()).error, "not_found");

  const unauthorized = await fetch(origin + "/api/user/policies");
  assert.ok([401, 403].includes(unauthorized.status));
});

test("Node HTTP adapter rejects oversized request bodies with a sanitized 413", async (t) => {
  const dir = await temporaryDir("agentsecret-node-body-limit-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const handle = await startNodeServer({ dataDir: dir, port: 0, env: {} });
  t.after(() => handle.close());
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const response = await fetch(
    "http://127.0.0.1:" + address.port + "/api/user/profile",
    {
      method: "POST",
      body: "x".repeat(65 * 1024),
    },
  );
  assert.equal(response.status, 413);
  assert.deepEqual(await response.json(), { error: "request_too_large" });
});

test("Node HTTP adapter replaces a client supplied connecting IP with its socket peer", () => {
  const headers = toHeaders({
    headers: { "cf-connecting-ip": "203.0.113.9", host: "localhost" },
    socket: { remoteAddress: "127.0.0.1" },
  } as Parameters<typeof toHeaders>[0]);
  assert.equal(headers.get("cf-connecting-ip"), "127.0.0.1");
});

test("Node HTTP adapter rejects authority-bearing request targets", async (t) => {
  const dir = await temporaryDir("agentsecret-node-target-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const publicOrigin = "https://public.example.test";
  const handle = await startNodeServer({
    dataDir: dir,
    port: 0,
    publicOrigin,
    env: {},
  });
  t.after(() => handle.close());
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const accountId = "acct_request_target";
  const timestamp = Date.now();
  await handle.env.DB.prepare(
    "INSERT INTO accounts (id, status, name, email, avatar_url, version, created_at, updated_at) VALUES (?, 'active', ?, ?, '', 1, ?, ?)",
  )
    .bind(
      accountId,
      "Original Name",
      "target@example.test",
      timestamp,
      timestamp,
    )
    .run();
  const session = await signInSession(handle.env, publicOrigin, accountId);

  async function submit(path: string, origin: string): Promise<number> {
    return new Promise((resolve, reject) => {
      const request = httpRequest(
        {
          host: "127.0.0.1",
          port: address.port,
          method: "POST",
          path,
          headers: {
            Cookie: "agentsecret_session=" + session,
            Origin: origin,
            "Content-Type": "application/json",
          },
        },
        (response) => {
          response.resume();
          response.once("end", () => resolve(response.statusCode ?? 0));
        },
      );
      request.once("error", reject);
      request.write(JSON.stringify({ name: "Attacker Name" }));
      request.end();
    });
  }

  assert.equal(
    await submit(
      "//evil.example.test/api/user/onboarding",
      "https://evil.example.test",
    ),
    400,
  );
  assert.equal(
    await submit(
      "/\\evil.example.test/api/user/onboarding",
      "https://evil.example.test",
    ),
    400,
  );
  assert.equal(
    await submit(
      "http://evil.example.test/api/user/onboarding",
      "https://evil.example.test",
    ),
    400,
  );
  assert.equal(
    await handle.env.DB.prepare(
      "SELECT display_name FROM account_onboarding WHERE account_id = ?",
    )
      .bind(accountId)
      .first(),
    null,
    "rejected authority-bearing targets must not mutate authenticated state",
  );
  assert.equal(
    await submit("/api/user/onboarding", publicOrigin),
    200,
    "a normal origin-relative target reaches the shared application handler",
  );
});

test("Node HTTP adapter applies one device-code limit across forged client IP headers", async (t) => {
  const dir = await temporaryDir("agentsecret-node-device-limit-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const portProbe = createServer();
  await new Promise<void>((resolve) =>
    portProbe.listen(0, "127.0.0.1", resolve),
  );
  const portAddress = portProbe.address();
  assert.ok(typeof portAddress === "object" && portAddress);
  await new Promise<void>((resolve, reject) =>
    portProbe.close((error) => (error ? reject(error) : resolve())),
  );
  const port = portAddress.port;
  const handle = await startNodeServer({
    dataDir: dir,
    port,
    host: "127.0.0.1",
    publicOrigin: "http://127.0.0.1:" + port,
    env: {},
  });
  t.after(() => handle.close());
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const origin = "http://127.0.0.1:" + address.port;
  const pair = await generateKeyPair("ES256");
  const jwk = await exportJWK(pair.publicKey);
  const statuses: number[] = [];
  const responseBodies: string[] = [];
  for (let attempt = 0; attempt < 11; attempt += 1) {
    const proof = await new SignJWT({
      htm: "POST",
      htu: origin + "/oauth/device/code",
    })
      .setProtectedHeader({ typ: "dpop+jwt", alg: "ES256", jwk })
      .setIssuedAt()
      .setJti("device-limit-" + attempt)
      .sign(pair.privateKey);
    const response = await fetch(origin + "/oauth/device/code", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100." + (attempt + 1),
        DPoP: proof,
      },
      body: JSON.stringify({ client_id: "agentsecret-cli" }),
    });
    statuses.push(response.status);
    responseBodies.push(await response.text());
  }
  assert.deepEqual(
    statuses,
    [...Array<number>(10).fill(200), 429],
    JSON.stringify(responseBodies),
  );
});

test("OAuth publishes MCP resource metadata and binds code exchanges to the approved resource", async (t) => {
  const dir = await temporaryDir("agentsecret-node-oauth-resource-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const origin = "https://oauth.example.test";
  const tenant = "acct_oauth_resource";
  const raw = new DatabaseSync(":memory:");
  t.after(() => raw.close());
  applyRegistryMigrations(
    raw,
    fileURLToPath(new URL("../migrations/", import.meta.url)),
  );
  raw
    .prepare(
      "INSERT INTO accounts (id, status, name, email, avatar_url, version, created_at, updated_at) VALUES (?, 'active', 'OAuth Test', '', '', 1, 0, 0)",
    )
    .run(tenant);
  const env: Env = {
    PUBLIC_ORIGIN: origin,
    DB: new SqliteRegistryDatabase(raw),
    OAUTH_CLIENTS: JSON.stringify({
      connector: {
        connector: true,
        redirectUris: ["https://connector.example.test/callback"],
      },
    }),
  };
  const host = new NodeAuthorityHost({ dataDir: dir, env });
  t.after(() => host.close());
  env.SECURITY = host.namespace();
  const request = (path: string, init?: RequestInit) =>
    handleApplicationRequest({
      request: new Request(origin + path, init),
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
          dispatch: (account, command) => host.dispatch(account, command),
        },
      },
    });
  const mcpResource = origin + "/mcp";
  const metadataPath = "/.well-known/oauth-protected-resource";
  const metadata = {
    authorization_servers: [origin],
    scopes_supported: ["secrets:proxy", "secrets:read", "secrets:write"],
  };
  const root = await request(metadataPath);
  assert.equal(root.status, 200);
  assert.deepEqual(await root.json(), {
    ...metadata,
    resource: origin,
    bearer_methods_supported: ["header"],
  });
  const mcp = await request(metadataPath + "/mcp");
  assert.equal(mcp.status, 200);
  assert.deepEqual(await mcp.json(), {
    ...metadata,
    scopes_supported: ["secrets:proxy", "secrets:read"],
    resource: mcpResource,
    bearer_methods_supported: ["header"],
  });

  const customer = await signInSession(env, origin, tenant);
  const cookie = "agentsecret_session=" + customer;
  const pair = await generateKeyPair("ES256");
  const verifier = "v".repeat(43);
  const params = new URLSearchParams({
    response_type: "code",
    client_id: "connector",
    redirect_uri: "https://connector.example.test/callback",
    code_challenge: await hash(verifier),
    code_challenge_method: "S256",
    state: "resource-test",
  });
  const authorize = (consentId?: string) =>
    request("/oauth/authorize?" + params, {
      headers: { Cookie: cookie, Origin: origin },
      ...(consentId && {
        method: "POST",
        body: new URLSearchParams({ consent_id: consentId }),
      }),
    });
  async function expectError(
    response: Response,
    status: number,
    error: string,
  ) {
    assert.equal(response.status, status);
    assert.equal((await response.json()).error, error);
  }
  for (const resource of [
    "",
    origin + "/proxy",
    "https://other.example.test",
  ]) {
    params.set("resource", resource);
    await expectError(await authorize(), 400, "invalid_target");
  }
  params.set("resource", origin);
  params.append("resource", mcpResource);
  await expectError(await authorize(), 400, "invalid_target");

  async function review() {
    const response = await authorize();
    assert.equal(response.status, 200);
    const consentId = /name="consent_id" value="([^"]+)"/.exec(
      await response.text(),
    )?.[1];
    assert.ok(consentId);
    return consentId;
  }
  const exchange = async (body: URLSearchParams | string, dpop = false) =>
    request("/oauth/token", {
      method: "POST",
      headers: {
        ...(dpop && {
          DPoP: await signProof(pair, "POST", origin + "/oauth/token"),
        }),
        ...(typeof body === "string" && { "Content-Type": "application/json" }),
      },
      body,
    });

  for (const [approved, requested] of [
    [mcpResource, mcpResource],
    [mcpResource, undefined],
    [origin, origin],
    [undefined, undefined],
  ]) {
    if (approved === undefined) params.delete("resource");
    else params.set("resource", approved);
    const consentId = await review();
    if (requested === mcpResource) {
      params.set("resource", origin);
      await expectError(await authorize(consentId), 409, "consent_stale");
      params.set("resource", mcpResource);
    }
    const approvedResponse = await authorize(consentId);
    const callback = await consentCallback(
      approvedResponse,
      approved === mcpResource,
    );
    const code = callback.searchParams.get("code");
    assert.ok(code);
    const tokenParams = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: "connector",
      redirect_uri: "https://connector.example.test/callback",
      code,
      code_verifier: verifier,
    });
    tokenParams.set(
      "resource",
      approved === mcpResource ? origin : mcpResource,
    );
    await expectError(
      await exchange(tokenParams, approved !== mcpResource),
      400,
      "invalid_target",
    );
    if (approved === mcpResource) {
      tokenParams.set("resource", "https://other.example.test");
      tokenParams.append("resource", mcpResource);
      await expectError(await exchange(tokenParams), 400, "invalid_target");
    }
    tokenParams.delete("resource");
    if (requested !== undefined) tokenParams.set("resource", requested);
    const tokenResponse = await exchange(
      approved === undefined
        ? JSON.stringify(Object.fromEntries(tokenParams))
        : tokenParams,
      approved !== mcpResource,
    );
    assert.equal(tokenResponse.status, 200);
    const { access_token: accessToken, token_type: tokenType } =
      await tokenResponse.json();
    assert.equal(tokenType, approved === mcpResource ? "Bearer" : "DPoP");
    const statusPath = "/api/agent/status";
    const status = await request(statusPath, {
      headers: {
        Authorization: "DPoP " + accessToken,
        DPoP: await signProof(pair, "GET", origin + statusPath, accessToken),
      },
    });
    if (approved === mcpResource) {
      await expectError(status, 401, "invalid_token");
      const mcpResponse = await request("/mcp", {
        method: "POST",
        headers: {
          Authorization: "Bearer " + accessToken,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      assert.equal(mcpResponse.status, 200);
    } else {
      assert.equal(status.status, 200);
    }
  }
  const refresh = new URLSearchParams({ grant_type: "refresh_token" });
  await expectError(await exchange(refresh, true), 400, "invalid_dpop_proof");
  refresh.set("resource", mcpResource);
  await expectError(await exchange(refresh, true), 400, "invalid_dpop_proof");
  refresh.set("resource", origin + "/proxy");
  await expectError(await exchange(refresh), 400, "invalid_target");
});

async function consentCallback(response: Response, connector: boolean) {
  if (!connector) {
    assert.equal(response.status, 302);
    return new URL(response.headers.get("Location")!);
  }
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("Location"), null);
  assert.match(
    response.headers.get("Content-Security-Policy") ?? "",
    /form-action 'self'/,
  );
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.equal(response.headers.get("Referrer-Policy"), "no-referrer");
  const target = /^0; url=(.+)$/.exec(
    response.headers.get("Refresh") ?? "",
  )?.[1];
  assert.ok(target);
  assert.ok(
    (await response.text()).includes(
      'href="' + target.replaceAll("&", "&amp;") + '"',
    ),
  );
  return new URL(target);
}

async function hostedConnectorFixture(t: TestContext) {
  const dir = await temporaryDir("agentsecret-node-connector-");
  const origin = "https://broker.example.test";
  const resource = origin + "/mcp";
  const redirect = "https://connector.example.test/callback";
  const raw = new DatabaseSync(":memory:");
  raw.function("unixepoch", () => Math.floor(Date.now() / 1000));
  applyRegistryMigrations(
    raw,
    fileURLToPath(new URL("../migrations/", import.meta.url)),
  );
  const insert = raw.prepare(
    "INSERT INTO accounts (id, status, name, email, avatar_url, version, created_at, updated_at) VALUES (?, 'active', ?, '', '', 1, 0, 0)",
  );
  insert.run("default", "Connector owner");
  insert.run("acct_other", "Other owner");
  const env: Env = {
    PUBLIC_ORIGIN: origin,
    DB: new SqliteRegistryDatabase(raw),
    OAUTH_CLIENTS: JSON.stringify({
      connector: {
        name: "Example Connector",
        redirectUris: [redirect],
        connector: true,
      },
      other: { redirectUris: [redirect], connector: true },
      legacy: { redirectUris: [redirect] },
      "string-flag": { redirectUris: [redirect], connector: "true" },
    }),
    MONTHLY_ALLOWANCE: "2",
    SECRET_TEST_ALIAS: "synthetic-broker-credential",
  };
  let host = new NodeAuthorityHost({ dataDir: dir, env });
  env.SECURITY = host.namespace();
  t.after(async () => {
    host.close();
    raw.close();
    await rm(dir, { recursive: true, force: true });
  });
  const restart = () => {
    host.close();
    host = new NodeAuthorityHost({ dataDir: dir, env });
    env.SECURITY = host.namespace();
  };
  const request = (path: string, init?: RequestInit, clientIp = "192.0.2.1") =>
    handleApplicationRequest({
      request: new Request(new URL(path, origin), init),
      clientIp,
      env,
      adapters: {
        assets: {
          available: () => false,
          fetch: async () => new Response(null, { status: 404 }),
        },
        background: {
          waitUntil: (work) => {
            void work;
          },
        },
        alarms: { available: () => false, setAlarm: async () => {} },
        authority: {
          available: () => true,
          dispatch: (tenant, command) => host.dispatch(tenant, command),
        },
      },
    });
  const ownerToken = await signInSession(env, origin, "default");
  const cookie = "agentsecret_session=" + ownerToken;
  const otherCookie =
    "agentsecret_session=" + (await signInSession(env, origin, "acct_other"));
  const principal = { tenant: "default", hash: await hash(ownerToken) };
  const policy: SecretPolicy = {
    alias: "TEST_ALIAS",
    description: "Connector fixture",
    allowedDomains: ["8.8.8.8", "8.8.4.4"],
    allowedMethods: ["GET", "POST"],
    pathPatterns: ["/allowed"],
    injectionType: "header",
    headerName: "X-Test-Credential",
    secretWrite: { delete: true },
  };
  async function policyCommand(command: Record<string, unknown>) {
    const result = (await host.dispatch("default", {
      ...command,
      principal,
    })) as {
      ok: boolean;
    };
    assert.equal(result.ok, true);
  }
  await policyCommand({ op: "save_policy", policy });
  await policyCommand({
    op: "save_policy",
    policy: { ...policy, alias: "UNSELECTED" },
  });
  const verifier = "c".repeat(43);
  const challenge = await hash(verifier);
  async function codeParams({
    clientId = "connector",
    audience = ["legacy", "string-flag", "agentsecret-cli"].includes(clientId)
      ? origin
      : resource,
    aliases = policy.alias,
    scope = "secrets:read secrets:proxy secrets:write",
    redirectUri = clientId === "agentsecret-cli"
      ? "http://127.0.0.1:9876/callback"
      : redirect,
    state = "connector-test" as string | null,
  } = {}) {
    const params = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      resource: audience,
      code_challenge: challenge,
      code_challenge_method: "S256",
      ...(state === null ? {} : { state }),
      scope,
      aliases,
    });
    const path = "/oauth/authorize?" + params;
    const review = await request(path, { headers: { Cookie: cookie } });
    assert.equal(review.status, 200);
    const consentId = /name="consent_id" value="([^"]+)"/.exec(
      await review.text(),
    )?.[1];
    assert.ok(consentId);
    const consent = await request(path, {
      method: "POST",
      headers: { Cookie: cookie, Origin: origin },
      body: new URLSearchParams({ consent_id: consentId, aliases }),
    });
    const callback = await consentCallback(consent, audience === resource);
    assert.equal(callback.origin, new URL(redirectUri).origin);
    assert.equal(callback.searchParams.get("state"), state);
    const code = callback.searchParams.get("code");
    assert.ok(code);
    return {
      grant_type: "authorization_code",
      client_id: clientId,
      redirect_uri: redirectUri,
      code,
      code_verifier: verifier,
      resource: audience,
    };
  }
  const token = (params: Record<string, string>, headers?: HeadersInit) =>
    request("/oauth/token", {
      method: "POST",
      headers,
      body: new URLSearchParams(params),
    });
  async function exchange(params: Record<string, string>) {
    const response = await token(params);
    assert.equal(response.status, 200);
    return await response.json();
  }
  const refreshParams = (refresh: string) => ({
    grant_type: "refresh_token",
    client_id: "connector",
    refresh_token: refresh,
    resource,
  });
  const mcp = (
    access: string,
    method: string,
    params = {},
    headers?: HeadersInit,
  ) =>
    request("/mcp", {
      method: "POST",
      headers: { Authorization: "Bearer " + access, ...headers },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
  async function tool(access: string, name: string, args = {}) {
    const response = await mcp(access, "tools/call", { name, arguments: args });
    assert.equal(response.status, 200);
    const { result } = await response.json();
    const value = result.content[0].text;
    return result.isError ? value : JSON.parse(value);
  }
  const proxy = (access: string, args = {}) =>
    tool(access, "proxy_http_request", {
      secret_alias: "TEST_ALIAS",
      url: "https://8.8.8.8/allowed?private=omitted",
      method: "GET",
      ...args,
    });
  const grants = async (ownerCookie = cookie) => {
    const response = await request("/api/user/connector-grants", {
      headers: { Cookie: ownerCookie },
    });
    assert.equal(response.status, 200);
    return (await response.json()).grants;
  };
  const db = (host as unknown as AuthorityRuntimeProbe).runtime("default").db;
  return {
    origin,
    resource,
    cookie,
    otherCookie,
    env,
    registry: raw,
    db,
    dispatch: (command: Record<string, unknown>) =>
      host.dispatch("default", command),
    restart,
    request,
    codeParams,
    token,
    exchange,
    refreshParams,
    mcp,
    tool,
    proxy,
    grants,
    policy,
    policyCommand,
  };
}

async function connectorError(
  response: Response,
  status: number,
  code: string,
) {
  assert.equal(response.status, status);
  assert.equal((await response.json()).error, code);
}

function connectorClock(t: TestContext) {
  let clock = Math.floor(Date.now() / 1000) * 1000;
  t.mock.method(Date, "now", () => clock);
  return (seconds = CONNECTOR_MIN_REFRESH_INTERVAL) => {
    clock += seconds * 1000;
  };
}

const publicRedirect = "https://client.example.test/return";
const registration = {
  client_name: 'Connector <script>"test"</script>',
  redirect_uris: [publicRedirect],
  token_endpoint_auth_method: "none",
  grant_types: ["authorization_code", "refresh_token"],
};

function registrationRequest(metadata: unknown): RequestInit {
  return {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(metadata),
  };
}

test("Node serves DCR with the socket peer and persists registrations across restart", async (t) => {
  const dir = await temporaryDir("agentsecret-node-dcr-");
  const options = {
    dataDir: dir,
    port: 0,
    publicOrigin: "https://broker.example.test",
  };
  let handle = await startNodeServer(options);
  t.after(async () => {
    await handle.close();
    await rm(dir, { recursive: true, force: true });
  });
  connectorClock(t);
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const endpoint = "http://127.0.0.1:" + address.port + "/oauth/register";
  const oversized = await fetch(
    endpoint,
    registrationRequest({
      ...registration,
      ignored: "x".repeat(8192),
    }),
  );
  assert.equal(oversized.status, 413);
  const chunkedStatus = await new Promise<number>((resolve, reject) => {
    const request = httpRequest(endpoint, { method: "POST" }, (response) => {
      // The response must start while the client still has more body to send.
      request.end("remaining bytes");
      response.resume();
      response.once("end", () => resolve(response.statusCode ?? 0));
    });
    request.once("error", reject);
    request.setTimeout(2000, () => request.destroy(new Error("missing 413")));
    request.write("x".repeat(8193));
  });
  assert.equal(chunkedStatus, 413);
  let clientId: string | undefined;
  for (let i = 0; i <= REGISTRATION_RATE_LIMIT; i++) {
    const response = await fetch(endpoint, {
      ...registrationRequest(registration),
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "192.0.2." + i,
        "X-Forwarded-For": "192.0.2." + i,
      },
    });
    assert.equal(response.status, i < REGISTRATION_RATE_LIMIT ? 201 : 429);
    if (i < REGISTRATION_RATE_LIMIT)
      clientId = (await response.json()).client_id;
  }
  await handle.close();
  handle = await startNodeServer(options);
  const peerAddress = handle.server.address();
  assert.ok(typeof peerAddress === "object" && peerAddress);
  const after = "http://127.0.0.1:" + peerAddress.port + "/oauth/register";
  assert.equal(
    (await fetch(after, registrationRequest(registration))).status,
    429,
  );
  assert.equal(
    await handle.env.DB?.prepare(
      "SELECT client_id FROM oauth_client_registrations WHERE client_id = ?",
    )
      .bind(clientId)
      .first("client_id"),
    clientId,
  );
});

test("Node DCR uses the last client address reported by an explicitly trusted proxy", async (t) => {
  const dir = await temporaryDir("agentsecret-node-dcr-proxy-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const handle = await startNodeServer({
    dataDir: dir,
    port: 0,
    env: { NODE_TRUSTED_PROXY_IPS: "::ffff:127.0.0.1" },
  });
  t.after(() => handle.close());
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const url = "http://127.0.0.1:" + address.port + "/oauth/register";
  const attempt = (chain: string) =>
    fetch(url, {
      ...registrationRequest(registration),
      headers: { "Content-Type": "application/json", "X-Forwarded-For": chain },
    });
  for (let i = 0; i < REGISTRATION_RATE_LIMIT; i++)
    assert.equal((await attempt("203.0.113." + i + ", 192.0.2.1")).status, 201);
  await connectorError(
    await attempt("203.0.113.15, 192.0.2.1"),
    429,
    "rate_limited",
  );
  assert.equal((await attempt("192.0.2.2")).status, 201);
});

async function publicAuthorizeParams(
  clientId: string,
  redirect = publicRedirect,
  resource?: string,
) {
  return new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirect,
    state: "fixture-state",
    response_type: "code",
    code_challenge_method: "S256",
    code_challenge: await hash("c".repeat(43)),
    ...(resource !== undefined && { resource }),
  });
}

test("DCR publishes public connector metadata and preserves the Bearer-only boundary", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const metadata = await (
    await f.request("/.well-known/oauth-authorization-server")
  ).json();
  assert.equal(metadata.registration_endpoint, f.origin + "/oauth/register");
  assert.equal(metadata.client_id_metadata_document_supported, false);
  assert.ok(metadata.token_endpoint_auth_methods_supported.includes("none"));
  const response = await f.request(
    "/oauth/register",
    registrationRequest({
      ...registration,
      client_id: "agentsecret-cli",
      connector: false,
      redirect_uris: [
        publicRedirect,
        "http://127.0.0.1/return?mode=cli",
        "http://[::1]:42/return",
        "http://localhost:43/return",
      ],
    }),
  );
  assert.equal(response.status, 201);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  const registered = await response.json();
  assert.match(registered.client_id, /^mcp-dcr-[\w-]{43}$/);
  assert.equal(registered.client_secret, undefined);
  assert.equal(registered.token_endpoint_auth_method, "none");
  assert.deepEqual(registered.grant_types, [
    "authorization_code",
    "refresh_token",
  ]);
  assert.deepEqual(registered.response_types, ["code"]);

  const clientId = registered.client_id;
  const headers = { Cookie: f.cookie };
  const check = (params: URLSearchParams) =>
    f.request("/oauth/authorize?" + params, { headers });
  const redirectUri = "http://127.0.0.1:54321/return?mode=cli";
  const params = await publicAuthorizeParams(clientId, redirectUri, f.resource);
  for (const uri of [
    redirectUri,
    "http://[::1]:54321/return",
    "http://localhost:54321/return",
    publicRedirect,
  ]) {
    params.set("redirect_uri", uri);
    const consent = await check(params);
    assert.equal(consent.status, 200);
    const html = await consent.text();
    assert.match(html, /Unverified client/);
    assert.ok(html.includes("Redirect host: " + new URL(uri).host));
    assert.ok(
      html.includes("Connector &lt;script&gt;&quot;test&quot;&lt;/script&gt;"),
    );
    assert.ok(!html.includes("<script>"));
  }
  for (const bad of [
    "http://127.0.0.1:54321/return",
    "http://localhost:54321/callback",
    "http://127.0.0.2:54321/return?mode=cli",
    "http://127.1:54321/return?mode=cli",
    "https://client.example.test:444/return",
    "https://client.example.test/elsewhere",
  ]) {
    params.set("redirect_uri", bad);
    await connectorError(await check(params), 400, "invalid_redirect_uri");
  }
  params.set("redirect_uri", redirectUri);
  for (const resource of [undefined, f.origin, f.origin + "/elsewhere"]) {
    if (resource === undefined) params.delete("resource");
    else params.set("resource", resource);
    await connectorError(await check(params), 400, "invalid_target");
  }
  params.set("resource", f.resource);
  params.append("resource", f.resource);
  await connectorError(await check(params), 400, "invalid_target");
  params.set("resource", f.resource);
  params.set("code_challenge_method", "plain");
  await connectorError(
    await check(params),
    400,
    "invalid_authorization_request",
  );
  params.set("code_challenge_method", "S256");
  for (const scope of ["secrets:proxy secrets:write", "admin", ""]) {
    params.set("scope", scope);
    await connectorError(await check(params), 400, "invalid_scope");
  }

  const code = await f.codeParams({
    clientId,
    redirectUri,
    scope: "secrets:read secrets:proxy",
    state: null,
  });
  const pair = await generateKeyPair("ES256");
  await connectorError(
    await f.token(code, {
      DPoP: await signProof(pair, "POST", f.origin + "/oauth/token"),
    }),
    400,
    "invalid_dpop_proof",
  );
  await connectorError(
    await f.token({ ...code, client_secret: "fixture" }),
    400,
    "invalid_client",
  );
  await connectorError(
    await f.token({ ...code, client_id: "agentsecret-cli" }),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.token({
      ...code,
      redirect_uri: redirectUri.replace("54321", "12345"),
    }),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.token({ ...code, code_verifier: "w".repeat(43) }),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.token({
      ...code,
      scope: "secrets:read secrets:proxy secrets:write",
    }),
    400,
    "invalid_scope",
  );
  await connectorError(
    await f.request("/oauth/device/code", {
      method: "POST",
      headers: {
        DPoP: await signProof(pair, "POST", f.origin + "/oauth/device/code"),
      },
      body: new URLSearchParams({ client_id: clientId }),
    }),
    400,
    "invalid_client",
  );
  const issued = await f.exchange(code);
  assert.equal(issued.token_type, "Bearer");
  assert.deepEqual(issued.assigned_aliases, ["TEST_ALIAS"]);
  assert.equal((await f.grants())[0].clientName, registration.client_name);
  await connectorError(
    await f.request("/api/agent/status", {
      headers: { Authorization: "Bearer " + issued.access_token },
    }),
    401,
    "invalid_token",
  );
  const { result } = await (
    await f.mcp(issued.access_token, "tools/list")
  ).json();
  assert.deepEqual(
    result.tools.map((tool: { name: string }) => tool.name).sort(),
    ["list_available_secrets", "proxy_http_request", "request_secret_pickup"],
  );
  const pending = await f.proxy(issued.access_token);
  assert.equal(pending.status, "approval_required");
  const approval = await f.request(pending.approval_url, { headers });
  const approvalMarkup = await approval.text();
  assert.match(approvalMarkup, /Connector &lt;script&gt;/);
  assert.match(approvalMarkup, /Unverified client/);
  assert.ok(approvalMarkup.includes("Client ID: " + clientId));
  assert.ok(
    approvalMarkup.includes("Callback origin: " + new URL(redirectUri).origin),
  );
  const refresh = {
    ...f.refreshParams(issued.refresh_token),
    client_id: clientId,
  };
  advance();
  await connectorError(
    await f.token({ ...refresh, scope: "secrets:write" }),
    400,
    "invalid_scope",
  );
  await connectorError(
    await f.token(refresh, {
      DPoP: await signProof(pair, "POST", f.origin + "/oauth/token"),
    }),
    400,
    "invalid_dpop_proof",
  );
  f.restart();
  const rotated = await f.exchange(refresh);
  assert.equal(rotated.token_type, "Bearer");
  await connectorError(await f.token(refresh), 400, "invalid_grant");
  assert.equal((await f.mcp(rotated.access_token, "ping")).status, 401);
});

test("DCR rejects invalid callbacks, metadata, JSON and oversized bodies", async (t) => {
  const f = await hostedConnectorFixture(t);
  let peer = 0;
  const register = (input: unknown) =>
    f.request(
      "/oauth/register",
      registrationRequest(input),
      "192.0.2." + ++peer,
    );
  for (const uri of [
    "http://client.example.test/return",
    "file:///return",
    "ftp://host/return",
    "com.example:/return",
    "//client.example.test/return",
    "http://127.1/return",
    "http://[::ffff:127.0.0.1]/return",
    "http://localhost.evil.dev/return",
    "http://127.0.0.1:0/return",
    "http://localhost:65536/return",
    publicRedirect + "#",
    "https://user@client.example.test/return",
    "https://@client.example.test/return",
    "https://*.example.test/return",
    "https://client.example.test/*",
    "https://client.example.test/" + "a".repeat(2048),
  ])
    await connectorError(
      await register({ ...registration, redirect_uris: [uri] }),
      400,
      "invalid_redirect_uri",
    );
  for (const redirects of [
    [],
    [publicRedirect, publicRedirect],
    Array.from({ length: 9 }, (_, index) => publicRedirect + index),
  ]) {
    await connectorError(
      await register({ ...registration, redirect_uris: redirects }),
      400,
      "invalid_redirect_uri",
    );
  }
  for (const fields of [
    { token_endpoint_auth_method: undefined },
    { token_endpoint_auth_method: "client_secret_basic" },
    { grant_types: ["client_credentials"] },
    { grant_types: ["refresh_token"] },
    { response_types: ["token"] },
    { client_secret: "fixture" },
    { client_name: "a".repeat(121) },
    { client_name: "A\u202eB" },
    { scope: "secrets:write" },
    { scope: "a".repeat(129) },
  ])
    await connectorError(
      await register({ ...registration, ...fields }),
      400,
      "invalid_client_metadata",
    );
  for (const init of [
    { method: "POST", body: JSON.stringify(registration) },
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{",
    },
  ])
    await connectorError(
      await f.request("/oauth/register", init, "192.0.2." + ++peer),
      400,
      "invalid_client_metadata",
    );
  await connectorError(
    await register({ ...registration, ignored: "z".repeat(8192) }),
    413,
    "payload_too_large",
  );
  assert.equal((await f.request("/oauth/register")).status, 404);
  assert.equal(
    f.registry
      .prepare("SELECT count(*) AS n FROM oauth_client_registrations")
      .get()?.n,
    0,
  );
});

test("DCR persists per-peer limits, atomically caps registrations, and reclaims expired rows", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const init = registrationRequest(registration);
  const attempts = await Promise.all(
    Array.from({ length: REGISTRATION_RATE_LIMIT + 2 }, (_, index) =>
      f.request("/oauth/register", {
        ...init,
        headers: {
          ...init.headers,
          "X-Forwarded-For": "192.0.2." + index,
          "CF-Connecting-IP": "192.0.2." + index,
        },
      }),
    ),
  );
  assert.equal(
    attempts.filter((response) => response.status === 201).length,
    REGISTRATION_RATE_LIMIT,
  );
  assert.equal(
    attempts.filter((response) => response.status === 429).length,
    2,
  );
  assert.equal(
    (await f.request("/oauth/register", init, "192.0.2.2")).status,
    201,
  );
  advance(60);
  assert.equal((await f.request("/oauth/register", init)).status, 201);
  const inserted = REGISTRATION_RATE_LIMIT + 2;
  f.registry
    .prepare(
      "WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i < ?) " +
        "INSERT INTO oauth_client_registrations (client_id, metadata, peer_hash, expires_at) " +
        "SELECT 'fixture-' || i, '{}', 'fixture-peer', ? FROM seq",
    )
    .run(REGISTRATION_LIMIT - inserted - 1, Math.floor(Date.now() / 1000) + 1);
  const capped = await Promise.all(
    ["192.0.2.3", "192.0.2.4", "192.0.2.5"].map((peer) =>
      f.request("/oauth/register", init, peer),
    ),
  );
  assert.equal(capped.filter((response) => response.status === 201).length, 1);
  for (const response of capped.filter((item) => item.status !== 201))
    await connectorError(response, 503, "registration_capacity_reached");
  advance(1);
  assert.equal((await f.request("/oauth/register", init)).status, 201);
  assert.equal(
    f.registry
      .prepare("SELECT count(*) AS n FROM oauth_client_registrations")
      .get()?.n,
    inserted + 2,
  );
});

test("DCR expiry blocks unused registrations and expired refresh families, and successful exchange renews usage", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const register = async () =>
    (
      await (
        await f.request("/oauth/register", registrationRequest(registration))
      ).json()
    ).client_id;
  const unused = await register();
  const clientId = await register();
  const expiry = (id: string) =>
    f.registry
      .prepare(
        "SELECT expires_at FROM oauth_client_registrations WHERE client_id = ?",
      )
      .get(id)?.expires_at;
  const firstExpiry = expiry(clientId);
  advance(2);
  const issued = await f.exchange(
    await f.codeParams({
      clientId,
      redirectUri: publicRedirect,
      scope: "secrets:read",
    }),
  );
  assert.equal(expiry(clientId), Number(firstExpiry) + 2);
  const refresh = {
    ...f.refreshParams(issued.refresh_token),
    client_id: clientId,
  };
  advance(REGISTRATION_TTL - 2);
  const cookie =
    "agentsecret_session=" + (await signInSession(f.env, f.origin, "default"));
  const params = await publicAuthorizeParams(
    unused,
    publicRedirect,
    f.resource,
  );
  await connectorError(
    await f.request("/oauth/authorize?" + params, {
      headers: { Cookie: cookie },
    }),
    400,
    "invalid_redirect_uri",
  );
  const rotated = await f.exchange(refresh);
  assert.equal(
    expiry(clientId),
    Math.floor(Date.now() / 1000) + REGISTRATION_TTL,
  );
  advance(REGISTRATION_TTL);
  await connectorError(
    await f.token({ ...refresh, refresh_token: rotated.refresh_token }),
    400,
    "invalid_grant",
  );
  assert.equal(expiry(clientId), Math.floor(Date.now() / 1000));
});

test("DCR limits live registrations per peer and reclaims expired capacity", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const peer = "192.0.2.1";
  f.registry
    .prepare(
      "WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i < ?) " +
        "INSERT INTO oauth_client_registrations (client_id, metadata, peer_hash, expires_at) " +
        "SELECT 'fixture-' || i, '{}', ?, unixepoch() + 1 FROM seq",
    )
    .run(REGISTRATION_PEER_LIMIT - 1, await hash(peer));
  const register = (source = peer) =>
    f.request("/oauth/register", registrationRequest(registration), source);
  const responses = await Promise.all([register(), register()]);
  assert.deepEqual(
    responses.map((response) => response.status).sort(),
    [201, 503],
  );
  assert.equal((await register("192.0.2.2")).status, 201);
  advance(1);
  assert.equal((await register()).status, 201);
});

test("DCR code exchange does not renew a registration after owner logout", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const { client_id: clientId } = await (
    await f.request("/oauth/register", registrationRequest(registration))
  ).json();
  const code = await f.codeParams({
    clientId,
    redirectUri: publicRedirect,
    scope: "secrets:read",
  });
  const expiry = () =>
    f.registry
      .prepare(
        "SELECT expires_at FROM oauth_client_registrations WHERE client_id = ?",
      )
      .get(clientId)?.expires_at;
  const before = expiry();
  advance(30);
  assert.equal(
    (
      await f.request("/api/auth/logout", {
        method: "POST",
        headers: { Cookie: f.cookie, Origin: f.origin },
      })
    ).status,
    200,
  );
  await connectorError(await f.token(code), 400, "invalid_grant");
  assert.equal(expiry(), before);
});

test("CIMD uses only an allowlisted address-pinned HTTPS transport and validates documents before consent", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const hostname = "cimd-client.fixture.dev";
  const clientOrigin = "https://" + hostname;
  const redirectUri = "http://[::1]:4567/return";
  const metadata = async () =>
    await (await f.request("/.well-known/oauth-authorization-server")).json();
  f.env.CIMD_ALLOWED_HOSTS =
    "  " + hostname.toUpperCase() + ",127.0.0.1,[::1],169.254.169.254,10.0.0.1";
  assert.equal((await metadata()).client_id_metadata_document_supported, false);
  f.env.CIMD_FETCH = fetchCimdDocument;
  assert.equal((await metadata()).client_id_metadata_document_supported, false);
  f.env.CIMD_ADVERTISED_ISSUER = "https://different.example.test";
  assert.equal((await metadata()).client_id_metadata_document_supported, false);
  f.env.CIMD_ADVERTISED_ISSUER = f.origin;
  assert.equal((await metadata()).client_id_metadata_document_supported, true);
  f.env.CIMD_ALLOWED_ORIGINS = clientOrigin + ":8443";
  assert.ok(isAllowedCimdId(f.env, clientOrigin + ":8443/valid"));
  assert.ok(!isAllowedCimdId(f.env, clientOrigin + ":9443/valid"));
  f.env.CIMD_ALLOWED_ORIGINS = undefined;

  const answers: Record<string, string> = {
    [hostname]: "8.8.8.8",
    "private.fixture.dev": "10.0.0.1",
    "loopback.fixture.dev": "127.0.0.10",
    "metadata.fixture.dev": "169.254.169.254",
    "mixed.fixture.dev": "8.8.4.4",
  };
  f.env.CIMD_ALLOWED_HOSTS += "," + Object.keys(answers).join(",");
  const dns = t.mock.method(globalThis, "fetch", async (input, init) => {
    const query = new URL(String(input));
    assert.equal(query.pathname, "/dns-query");
    assert.equal(init?.redirect, "manual");
    const host = query.searchParams.get("name") ?? "";
    assert.ok(Object.hasOwn(answers, host));
    const records =
      query.searchParams.get("type") === "A"
        ? [{ type: 1, data: answers[host] }]
        : host === "mixed.fixture.dev"
          ? [{ type: 28, data: "fd00:ec2::254" }]
          : [];
    return Response.json({ Status: 0, Answer: records });
  });
  const paths: string[] = [];
  let stopped = false;
  let activeRedirect = "http://[::1]/return";
  const sockets = t.mock.method(tls, "connect", (options, connected) => {
    assert.equal(options.host, "8.8.8.8");
    assert.equal(options.servername, hostname);
    assert.equal(options.rejectUnauthorized, true);
    const socket = Object.assign(new EventEmitter(), {
      authorized: true,
      alpnProtocol: "http/1.1",
      setTimeout: () => socket,
      destroy: () => {
        stopped = true;
        return socket;
      },
      write: (bytes: string) => {
        assert.match(bytes, /\r\naccept: application\/json\r\n/);
        assert.match(
          bytes,
          new RegExp("\r\nhost: " + hostname.replaceAll(".", "\\.") + "\r\n"),
        );
        assert.ok(!/\r\n(?:authorization|cookie):/i.test(bytes));
        const path = /^GET (\S+) HTTP\/1\.1/.exec(bytes)?.[1] || "";
        paths.push(path);
        if (path === "/slow") {
          stopped = false;
          socket.emit(
            "data",
            Buffer.from(
              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            ),
          );
          return true;
        }
        const doc: Record<string, unknown> = {
          ...registration,
          client_id: new URL(path, clientOrigin).href,
          redirect_uris: [activeRedirect],
        };
        if (path === "/wrong-id")
          doc.client_id = clientOrigin + "/something-else";
        if (path === "/unsafe-redirect")
          doc.redirect_uris = ["http://client.fixture.dev/return"];
        if (path === "/wrong-auth")
          doc.token_endpoint_auth_method = "client_secret_post";
        if (path === "/extra-scope") doc.scope = "secrets:write";
        if (path === "/long-name") doc.client_name = "x".repeat(121);
        const body = path === "/broken-json" ? "[" : JSON.stringify(doc);
        let reply =
          "HTTP/1.1 200 OK\r\nContent-Type: " +
          (path === "/html" ? "text/html" : "application/json") +
          "\r\nContent-Length: " +
          Buffer.byteLength(body) +
          "\r\n\r\n" +
          body;
        if (path === "/redirect")
          reply =
            "HTTP/1.1 302 Found\r\nLocation: " +
            clientOrigin +
            "/valid\r\nContent-Length: 0\r\n\r\n";
        if (path === "/oversize")
          reply =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8193\r\n\r\n";
        if (path === "/oversize-chunk")
          reply =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2001\r\n";
        if (path === "/oversize-unframed")
          reply =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" +
            " ".repeat(8193);
        queueMicrotask(() => socket.emit("data", Buffer.from(reply)));
        return true;
      },
    });
    queueMicrotask(connected);
    return socket;
  });
  syncBuiltinESMExports();
  t.after(() => {
    sockets.mock.restore();
    syncBuiltinESMExports();
  });

  const authorize = async (
    id: string,
    redirect = redirectUri,
    cookie = f.cookie,
  ) =>
    f.request(
      "/oauth/authorize?" +
        (await publicAuthorizeParams(id, redirect, f.resource)),
      {
        headers: cookie ? { Cookie: cookie } : {},
      },
    );
  for (const id of [
    "http://" + hostname + "/valid",
    clientOrigin,
    clientOrigin + "/",
    clientOrigin + "/valid#",
    clientOrigin + ":8443/valid",
    "https://@" + hostname + "/valid",
    "https://not-" + hostname + "/valid",
    "https://" + hostname + ".invalid/valid",
    "https://127.0.0.1/valid",
    "https://[::1]/valid",
    "https://10.0.0.1/valid",
    "https://169.254.169.254/valid",
  ])
    await connectorError(await authorize(id), 400, "invalid_redirect_uri");
  assert.equal(dns.mock.callCount(), 0);
  assert.equal(
    (await authorize(clientOrigin + "/valid", redirectUri, "")).status,
    200,
  );
  assert.equal(dns.mock.callCount(), 0);
  for (const host of Object.keys(answers).filter((item) => item !== hostname))
    await connectorError(
      await authorize("https://" + host + "/valid"),
      400,
      "invalid_client_metadata",
    );
  assert.equal(sockets.mock.callCount(), 0);

  for (const path of [
    "/redirect",
    "/oversize",
    "/oversize-chunk",
    "/oversize-unframed",
    "/wrong-id",
    "/unsafe-redirect",
    "/wrong-auth",
    "/extra-scope",
    "/long-name",
    "/broken-json",
    "/html",
  ])
    await connectorError(
      await authorize(clientOrigin + path),
      400,
      "invalid_client_metadata",
    );
  assert.ok(!paths.includes("/valid"));

  const clientId = clientOrigin + "/valid";
  const results = await Promise.all([authorize(clientId), authorize(clientId)]);
  assert.deepEqual(
    results.map((result) => result.status),
    [200, 200],
  );
  const consent = await results[0].text();
  assert.match(consent, /Unverified client/);
  assert.ok(consent.includes("Redirect host: [::1]:4567"));
  assert.ok(
    consent.includes("Connector &lt;script&gt;") &&
      !consent.includes("<script>"),
  );
  await connectorError(
    await authorize(clientId, "http://[::1]:4567/wrong"),
    400,
    "invalid_redirect_uri",
  );
  const code = await f.codeParams({
    clientId,
    redirectUri,
    scope: "secrets:proxy",
  });
  const issued = await f.exchange(code);
  assert.equal(issued.token_type, "Bearer");
  assert.equal(paths.filter((path) => path === "/valid").length, 1);
  const refresh = {
    ...f.refreshParams(issued.refresh_token),
    client_id: clientId,
  };
  advance(61);
  activeRedirect = "http://[::1]/changed";
  await connectorError(await f.token(refresh), 400, "invalid_grant");
  await connectorError(await authorize(clientId), 400, "invalid_redirect_uri");
  assert.equal(paths.filter((path) => path === "/valid").length, 2);

  // A response that keeps the socket active but never finishes still hits the absolute deadline.
  await connectorError(
    await authorize(clientOrigin + "/slow"),
    400,
    "invalid_client_metadata",
  );
  assert.equal(stopped, true);
  f.env.CIMD_ALLOWED_HOSTS = "";
  assert.equal((await metadata()).client_id_metadata_document_supported, false);
  assert.equal((await f.mcp(issued.access_token, "ping")).status, 401);
  await connectorError(await authorize(clientId), 400, "invalid_redirect_uri");
});

test("legacy Node pinned fetch keeps the DNS and TLS timeouts independent", async (t) => {
  const caller = new AbortController();
  t.mock.method(globalThis, "fetch", async (input, init) => {
    assert.notEqual(init?.signal, caller.signal);
    const query = new URL(String(input));
    return Response.json({
      Status: 0,
      Answer:
        query.searchParams.get("type") === "A"
          ? [{ type: 1, data: "8.8.8.8" }]
          : [],
    });
  });
  const connect = t.mock.method(tls, "connect", (_options, connected) => {
    const socket = Object.assign(new EventEmitter(), {
      authorized: true,
      alpnProtocol: "http/1.1",
      setTimeout: () => socket,
      destroy: () => socket,
      write: () => {
        queueMicrotask(() =>
          socket.emit(
            "data",
            Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
          ),
        );
      },
    });
    queueMicrotask(() => {
      caller.abort();
      connected();
    });
    return socket;
  });
  syncBuiltinESMExports();
  t.after(() => {
    connect.mock.restore();
    syncBuiltinESMExports();
  });
  const response = await pinnedFetch("https://legacy.fixture.dev/resource", {
    signal: caller.signal,
  });
  assert.equal(await response.text(), "ok");
});

test("CIMD bounds cached documents and concurrent lookups", async () => {
  const host = "cache.fixture.dev";
  const id = (index: number) => "https://" + host + "/metadata/" + index;
  let calls = 0;
  const { promise: pending, resolve: release } = Promise.withResolvers<void>();
  const env: Env = {
    CIMD_ALLOWED_HOSTS: host,
    CIMD_FETCH: async (url) => {
      calls++;
      if (Number(url.split("/").at(-1)) >= 1000) await pending;
      return Response.json({ ...registration, client_id: url });
    },
  };
  const resolve = (index: number, tenant = "acct_one") =>
    resolveExternalClient(env, id(index), "cimd", tenant);
  for (let i = 0; i < 129; i++) assert.ok(await resolve(i));
  assert.equal(calls, 129);
  assert.ok(await resolve(128));
  assert.equal(calls, 129);
  assert.ok(await resolve(0));
  assert.equal(calls, 130);
  const firstTenant = Array.from({ length: 4 }, (_, index) =>
    resolve(1000 + index),
  );
  const shared = resolve(1000);
  const active = [...firstTenant, shared];
  try {
    await assert.rejects(resolve(1004), /client_metadata_unavailable/);
    for (let index = 4; index < 16; index++)
      active.push(resolve(1000 + index, "acct_" + Math.floor(index / 4)));
    await assert.rejects(
      resolve(1016, "acct_another"),
      /client_metadata_unavailable/,
    );
    assert.equal(calls, 146);
  } finally {
    release();
    await Promise.all(active);
  }
  assert.ok(await resolve(1016));
});

test("unflagged OAuth registrations retain origin-wide DPoP exchanges", async (t) => {
  const f = await hostedConnectorFixture(t);
  const pair = await generateKeyPair("ES256");
  const configuredId = "mcp-dcr-" + "A".repeat(43);
  const redirect = "https://connector.example.test/callback";
  f.env.OAUTH_CLIENTS = JSON.stringify({
    ...JSON.parse(f.env.OAUTH_CLIENTS!),
    [configuredId]: { redirectUris: [redirect] },
  });
  const unsupported = await publicAuthorizeParams(
    "legacy",
    redirect,
    f.resource,
  );
  await connectorError(
    await f.request("/oauth/authorize?" + unsupported, {
      headers: { Cookie: f.cookie },
    }),
    400,
    "invalid_target",
  );
  for (const clientId of [
    "legacy",
    "string-flag",
    "agentsecret-cli",
    configuredId,
  ]) {
    const code = await f.codeParams({ clientId, audience: f.origin });
    await connectorError(await f.token(code), 400, "invalid_dpop_proof");
    const response = await f.token(code, {
      DPoP: await signProof(pair, "POST", f.origin + "/oauth/token"),
    });
    assert.equal(response.status, 200);
    const {
      access_token: access,
      token_type: type,
      scope,
      refresh_token: refresh,
    } = await response.json();
    assert.equal(type, "DPoP");
    assert.match(scope, /secrets:write/);
    // Only the first-party CLI gets a rolling, DPoP-bound login.
    if (clientId === "agentsecret-cli") assert.match(refresh, /^dr2\./);
    else assert.equal(refresh, undefined);
    const path = "/api/agent/status";
    const status = await f.request(path, {
      headers: {
        Authorization: "DPoP " + access,
        DPoP: await signProof(pair, "GET", f.origin + path, access),
      },
    });
    assert.equal(status.status, 200);
  }

  const code = await f.codeParams();
  const issued = await f.exchange(await f.codeParams());
  f.env.OAUTH_CLIENTS = JSON.stringify({
    connector: { redirectUris: [code.redirect_uri], connector: false },
  });
  await connectorError(await f.token(code), 400, "invalid_grant");
  await connectorError(
    await f.mcp(issued.access_token, "ping"),
    401,
    "invalid_token",
  );
});

test("MCP discovery puts path-specific Bearer first for anonymous and connector requests", async (t) => {
  const f = await hostedConnectorFixture(t);
  const bearer = `Bearer resource_metadata="${f.origin}/.well-known/oauth-protected-resource/mcp"`;
  const dpop = `DPoP resource_metadata="${f.origin}/.well-known/oauth-protected-resource"`;
  for (const headers of [
    {},
    { Authorization: "Bearer mca2.invalid" },
    { Authorization: "DPoP mca2.invalid", DPoP: "invalid" },
  ]) {
    const response = await f.request("/mcp", {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert.equal(response.status, 401);
    assert.equal(
      response.headers.get("WWW-Authenticate"),
      `${bearer}, ${dpop}`,
    );
  }
  const legacy = await f.mcp(
    "",
    "ping",
    {},
    {
      Authorization: "DPoP as2.invalid",
    },
  );
  assert.equal(legacy.status, 401);
  assert.equal(legacy.headers.get("WWW-Authenticate"), `${dpop}, ${bearer}`);
});

test("connector access accepts a lowercase Bearer authentication scheme", async (t) => {
  const f = await hostedConnectorFixture(t);
  const issued = await f.exchange(await f.codeParams());
  const credential = "bearer   " + issued.access_token;
  const response = await f.mcp(
    issued.access_token,
    "ping",
    {},
    {
      Authorization: credential,
    },
  );
  assert.equal(response.status, 200);
  await connectorError(
    await f.mcp(
      issued.access_token,
      "ping",
      {},
      {
        Authorization: credential,
        DPoP: "invalid",
      },
    ),
    401,
    "invalid_token",
  );
});

test("hosted MCP connectors use Bearer only for configured MCP code exchanges and expose only the three permitted tools", async (t) => {
  const f = await hostedConnectorFixture(t);
  const unauthorized = await f.mcp("", "ping");
  assert.equal(unauthorized.status, 401);
  const challenges = unauthorized.headers.get("WWW-Authenticate");
  assert.ok(
    challenges?.includes(
      `DPoP resource_metadata="${f.origin}/.well-known/oauth-protected-resource"`,
    ),
  );
  assert.ok(
    challenges?.includes(
      `Bearer resource_metadata="${f.origin}/.well-known/oauth-protected-resource/mcp"`,
    ),
  );
  const metadata = await (
    await f.request("/.well-known/oauth-authorization-server")
  ).json();
  assert.ok(metadata.grant_types_supported.includes("refresh_token"));

  for (const opts of [
    { clientId: "agentsecret-cli" },
    { audience: f.origin },
  ]) {
    await connectorError(
      await f.token(await f.codeParams(opts)),
      400,
      "invalid_dpop_proof",
    );
  }
  const pair = await generateKeyPair("ES256");
  const devicePath = "/oauth/device/code";
  const device = await f.request(devicePath, {
    method: "POST",
    headers: { DPoP: await signProof(pair, "POST", f.origin + devicePath) },
    body: JSON.stringify({
      client_id: "agentsecret-cli",
      aliases: ["TEST_ALIAS"],
    }),
  });
  assert.equal(device.status, 200);
  const { device_code, verification_uri_complete } = await device.json();
  const review = await f.request(verification_uri_complete, {
    headers: { Cookie: f.cookie },
  });
  const deviceConsent = /name="consent_id" value="([^"]+)"/.exec(
    await review.text(),
  )?.[1];
  assert.ok(deviceConsent);
  const deviceApproval = await f.request("/device", {
    method: "POST",
    headers: { Cookie: f.cookie, Origin: f.origin },
    body: new URLSearchParams({
      user_code: new URL(verification_uri_complete).searchParams.get("code")!,
      consent_id: deviceConsent,
      aliases: "TEST_ALIAS",
    }),
  });
  assert.equal(deviceApproval.status, 200);
  const deviceExchange = {
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    client_id: "agentsecret-cli",
    device_code,
  };
  await connectorError(
    await f.token(deviceExchange),
    400,
    "invalid_dpop_proof",
  );
  const deviceToken = await f.token(
    { ...deviceExchange, resource: f.resource },
    { DPoP: await signProof(pair, "POST", f.origin + "/oauth/token") },
  );
  assert.equal(deviceToken.status, 200);
  const deviceIssued = await deviceToken.json();
  assert.equal(deviceIssued.token_type, "DPoP");
  // A CLI device login is a rolling family: its refresh token is DPoP-bound and distinct
  // from the connector's Bearer refresh token.
  assert.match(deviceIssued.refresh_token, /^dr2\./);

  const code = await f.codeParams();
  await connectorError(
    await f.token(code, { DPoP: "" }),
    400,
    "invalid_dpop_proof",
  );
  await connectorError(
    await f.token(code, {
      DPoP: await signProof(pair, "POST", f.origin + "/oauth/token"),
    }),
    400,
    "invalid_dpop_proof",
  );
  await connectorError(
    await f.token({ ...code, scope: "secrets:read secrets:write" }),
    400,
    "invalid_scope",
  );
  const codeKey = "grant:" + (await hash(code.code));
  const storedCode = f.db
    .prepare("SELECT value FROM records WHERE key = ?")
    .get(codeKey);
  assert.deepEqual(JSON.parse(String(storedCode?.value)).scopes, [
    "secrets:read",
    "secrets:proxy",
  ]);
  f.db
    .prepare(
      "UPDATE records SET value = json_remove(value, '$.connectorPolicyRevisions') WHERE key = ?",
    )
    .run(codeKey);
  await connectorError(
    await f.token(code, {
      DPoP: await signProof(pair, "POST", f.origin + "/oauth/token"),
    }),
    400,
    "invalid_grant",
  );
  f.db
    .prepare("UPDATE records SET value = ? WHERE key = ?")
    .run(storedCode!.value, codeKey);
  await connectorError(
    await f.token({ ...code, code_verifier: "w".repeat(43) }),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.token({ ...code, client_id: "other" }),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.token({ ...code, resource: f.origin }),
    400,
    "invalid_target",
  );
  const { resource: _resource, ...withoutResource } = code;
  const clients = f.env.OAUTH_CLIENTS;
  f.env.OAUTH_CLIENTS = "{}";
  await connectorError(await f.token(withoutResource), 400, "invalid_grant");
  await connectorError(
    await f.token(withoutResource, {
      DPoP: await signProof(pair, "POST", f.origin + "/oauth/token"),
    }),
    400,
    "invalid_dpop_proof",
  );
  f.env.OAUTH_CLIENTS = clients;
  const issued = await f.exchange(withoutResource);
  assert.equal(issued.token_type, "Bearer");
  assert.ok(issued.expires_in <= 300 && issued.expires_in >= 299);
  assert.equal(issued.scope, "secrets:read secrets:proxy");
  await connectorError(await f.token(code), 400, "invalid_grant");

  const listed = await (await f.mcp(issued.access_token, "tools/list")).json();
  assert.deepEqual(
    listed.result.tools.map(({ name }: { name: string }) => name),
    ["list_available_secrets", "proxy_http_request", "request_secret_pickup"],
  );
  const aliases = await f.tool(issued.access_token, "list_available_secrets");
  assert.deepEqual(
    aliases.available_secrets.map(({ alias }: { alias: string }) => alias),
    ["TEST_ALIAS"],
  );
  assert.equal(
    Object.hasOwn(aliases.available_secrets[0], "owner_write_grant"),
    false,
  );
  for (const tool of [
    "secrets_find",
    "secrets_delete",
    "secrets_save",
    "prepare_local_execution",
    "admin",
  ]) {
    assert.equal(
      await f.tool(issued.access_token, tool, { reference: "fixture" }),
      "tool_forbidden",
    );
  }
  assert.equal(
    await f.proxy(issued.access_token, { secret_alias: "UNSELECTED" }),
    "alias_forbidden",
  );
  assert.equal(
    await f.proxy(issued.access_token, { url: "https://8.8.8.8/denied" }),
    "policy_denied",
  );
  assert.equal(
    await f.proxy(issued.access_token, { method: "DELETE" }),
    "policy_denied",
  );
  for (const path of [
    "/api/agent/status",
    "/api/user/audit",
    "/api/user/connector-grants",
    "/health",
    "/mcp/",
  ]) {
    const response = await f.request(path, {
      headers: { Authorization: "Bearer " + issued.access_token },
    });
    assert.ok(
      !response.headers
        .get("WWW-Authenticate")
        ?.includes("Bearer resource_metadata"),
    );
    await connectorError(response, 401, "invalid_token");
  }
  await connectorError(
    await f.request("/proxy", {
      method: "POST",
      headers: { Authorization: "Bearer " + issued.access_token },
      body: JSON.stringify({
        secret_alias: "TEST_ALIAS",
        url: "https://8.8.8.8/allowed",
      }),
    }),
    401,
    "invalid_token",
  );
  await connectorError(
    await f.mcp(
      issued.access_token,
      "ping",
      {},
      {
        Authorization: "DPoP " + issued.access_token,
      },
    ),
    401,
    "invalid_token",
  );
  await connectorError(
    await f.request("/mcp", {
      method: "POST",
      headers: { Cookie: "agentsecret_session=" + issued.access_token },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    }),
    401,
    "invalid_token",
  );
});

test("legacy DPoP sessions accept Bearer with a valid, unreplayed proof", async (t) => {
  const f = await hostedConnectorFixture(t);
  const pair = await generateKeyPair("ES256");
  const proof = await signProof(pair, "POST", f.origin + "/oauth/token");
  const dpop = await f.token(await f.codeParams({ audience: f.origin }), {
    DPoP: proof,
  });
  assert.equal(dpop.status, 200);
  const bound = await dpop.json();
  assert.equal(bound.token_type, "DPoP");
  assert.equal(Object.hasOwn(bound, "refresh_token"), false);
  const pingProof = await signProof(
    pair,
    "POST",
    f.resource,
    bound.access_token,
  );
  await connectorError(
    await f.mcp(bound.access_token, "ping"),
    401,
    "invalid_dpop_proof",
  );
  assert.equal(
    (await f.mcp(bound.access_token, "ping", {}, { DPoP: pingProof })).status,
    200,
  );
  const dpopHeaders = {
    Authorization: "DPoP " + bound.access_token,
    DPoP: pingProof,
  };
  await connectorError(
    await f.mcp(bound.access_token, "ping", {}, dpopHeaders),
    401,
    "replayed_proof",
  );
});

test("an exact connector-prefixed bootstrap credential retains its legacy access", async (t) => {
  const f = await hostedConnectorFixture(t);
  const bootstrap = "mca2." + "b".repeat(32);
  f.env.MCP_AUTH_TOKEN = bootstrap;
  assert.equal((await f.mcp(bootstrap, "ping")).status, 200);
  const revoke = (token: string) =>
    f.request("/oauth/revoke", {
      method: "POST",
      headers: { Authorization: "Bearer " + token },
      body: new URLSearchParams({ grantId: "a".repeat(43) }),
    });
  assert.equal((await revoke(bootstrap)).status, 200);
  await connectorError(await revoke(bootstrap + "x"), 401, "invalid_token");
});

test("connector refresh rotates hashed tokens atomically, persists across restart, and revokes the family on reuse", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const issued = await f.exchange(await f.codeParams());
  const original = f.refreshParams(issued.refresh_token);
  const stored = f.db
    .prepare(
      "SELECT key, value FROM records WHERE key LIKE 'connector-refresh:%'",
    )
    .all();
  assert.equal(stored.length, 1);
  assert.ok(
    stored[0].key === "connector-refresh:" + (await hash(issued.refresh_token)),
  );
  assert.ok(!JSON.stringify(stored).includes(issued.refresh_token));
  const [grant] = await f.grants();
  assert.deepEqual(await f.grants(f.otherCookie), []);
  assert.ok(grant.expiresAt - Math.floor(Date.now() / 1000) >= 30 * 86400 - 1);
  assert.ok(grant.expiresAt - Math.floor(Date.now() / 1000) <= 30 * 86400);
  advance();

  await connectorError(
    await f.token({ ...original, client_id: "other" }),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.token({ ...original, resource: f.origin }),
    400,
    "invalid_target",
  );
  await connectorError(
    await f.token({ ...original, scope: "admin" }),
    400,
    "invalid_scope",
  );
  await connectorError(
    await f.token(original, { DPoP: "invalid" }),
    400,
    "invalid_dpop_proof",
  );
  const rotated = await f.exchange({ ...original, scope: "secrets:read" });
  assert.equal(rotated.scope, "secrets:read");
  assert.ok(rotated.refresh_token !== issued.refresh_token);
  const stepUp = await f.mcp(rotated.access_token, "tools/call", {
    name: "proxy_http_request",
    arguments: {
      secret_alias: "TEST_ALIAS",
      url: "https://8.8.8.8/allowed",
      method: "GET",
    },
  });
  assert.equal(
    stepUp.headers.get("WWW-Authenticate"),
    `Bearer error="insufficient_scope", scope="secrets:proxy", resource_metadata="${f.origin}/.well-known/oauth-protected-resource/mcp"`,
  );
  await connectorError(stepUp, 403, "insufficient_scope");
  f.restart();
  assert.equal((await f.mcp(rotated.access_token, "ping")).status, 200);
  await connectorError(
    await f.token({ ...original, client_id: "other" }),
    400,
    "invalid_grant",
  );
  assert.equal((await f.mcp(issued.access_token, "ping")).status, 200);
  advance();
  const concurrent = await Promise.all([
    f.token(f.refreshParams(rotated.refresh_token)),
    f.token(f.refreshParams(rotated.refresh_token)),
  ]);
  assert.deepEqual(
    concurrent.map((response) => response.status).sort(),
    [200, 400],
  );
  const newest = await concurrent.find((response) => response.ok)!.json();
  assert.equal(
    (await concurrent.find((response) => !response.ok)!.json()).error,
    "invalid_grant",
  );
  for (const candidate of [issued, rotated, newest]) {
    await connectorError(
      await f.mcp(candidate.access_token, "ping"),
      401,
      "invalid_token",
    );
    await connectorError(
      await f.token(f.refreshParams(candidate.refresh_token)),
      400,
      "invalid_grant",
    );
  }
  assert.deepEqual(await f.grants(), []);

  const revocable = await f.exchange(await f.codeParams());
  const [revocableGrant] = await f.grants();
  const revoke = (cookie: string) =>
    f.request("/api/user/revoke", {
      method: "POST",
      headers: { Cookie: cookie, Origin: f.origin },
      body: JSON.stringify({ grantId: revocableGrant.grantId }),
    });
  assert.equal((await revoke(f.otherCookie)).status, 200);
  assert.equal((await f.mcp(revocable.access_token, "ping")).status, 200);
  assert.equal((await revoke(f.cookie)).status, 200);
  await connectorError(
    await f.mcp(revocable.access_token, "ping"),
    401,
    "invalid_token",
  );
  await connectorError(
    await f.token(f.refreshParams(revocable.refresh_token)),
    400,
    "invalid_grant",
  );
});

test("connector refresh enforces a minimum interval without consuming the current token", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const issued = await f.exchange(await f.codeParams());
  const rows = f.db.prepare(
    "SELECT key, value, expires FROM records WHERE key LIKE 'connector-%' OR key LIKE 'session:%' ORDER BY key",
  );
  const before = rows.all();
  advance(CONNECTOR_MIN_REFRESH_INTERVAL - 1);
  await connectorError(
    await f.token(f.refreshParams(issued.refresh_token)),
    429,
    "slow_down",
  );
  assert.deepEqual(rows.all(), before);
  advance(1);
  const rotated = await f.exchange(f.refreshParams(issued.refresh_token));
  const after = rows.all();
  await connectorError(
    await f.token(f.refreshParams(rotated.refresh_token)),
    429,
    "slow_down",
  );
  assert.deepEqual(rows.all(), after);
  await connectorError(
    await f.token(f.refreshParams(issued.refresh_token)),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.mcp(rotated.access_token, "ping"),
    401,
    "invalid_token",
  );
});

test("connector refresh caps successful rotations and retains replay protection", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const issued = await f.exchange(await f.codeParams());
  const [grant] = await f.grants();
  const grantKey = "connector-grant:" + grant.grantId;
  // Advance the persisted count to exercise the boundary without 12,000 exchanges.
  f.db
    .prepare(
      "UPDATE records SET value = json_set(value, '$.rotationCount', ?) WHERE key = ?",
    )
    .run(CONNECTOR_MAX_ROTATIONS - 1, grantKey);
  advance();
  const last = await f.exchange(f.refreshParams(issued.refresh_token));
  const rows = f.db.prepare(
    "SELECT key, value, expires FROM records WHERE key LIKE 'connector-refresh:%' OR key LIKE 'session:%' ORDER BY key",
  );
  const before = rows.all();
  const replayKey = "connector-refresh:" + (await hash(issued.refresh_token));
  const marker = before.find(({ key }) => key === replayKey);
  assert.ok(marker);
  assert.equal(JSON.parse(String(marker.value)).rotated, true);
  assert.equal(marker.expires, grant.expiresAt);
  await connectorError(
    await f.token(f.refreshParams(last.refresh_token)),
    400,
    "invalid_grant",
  );
  assert.deepEqual(rows.all(), before);
  assert.equal((await f.mcp(last.access_token, "ping")).status, 200);
  await connectorError(
    await f.token(f.refreshParams(issued.refresh_token)),
    400,
    "invalid_grant",
  );
  await connectorError(
    await f.mcp(last.access_token, "ping"),
    401,
    "invalid_token",
  );
});

test("OAuth refresh-token revocation is client-bound, idempotent, and scoped to one family", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const metadata = await f.request("/.well-known/oauth-authorization-server");
  assert.deepEqual(
    (await metadata.json()).revocation_endpoint_auth_methods_supported,
    ["none"],
  );
  const issued = await f.exchange(await f.codeParams());
  advance();
  const rotated = await f.exchange(f.refreshParams(issued.refresh_token));
  const other = await f.exchange(await f.codeParams({ clientId: "other" }));
  const revoke = (refresh: string, clientId = "connector") =>
    f.request("/oauth/revoke", {
      method: "POST",
      body: new URLSearchParams({
        token: refresh,
        client_id: clientId,
        token_type_hint: "refresh_token",
      }),
    });
  assert.equal((await revoke(rotated.refresh_token, "other")).status, 200);
  await connectorError(
    await revoke(rotated.access_token),
    400,
    "unsupported_token_type",
  );
  assert.equal((await f.mcp(rotated.access_token, "ping")).status, 200);
  const response = await revoke(issued.refresh_token);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "");
  // Check the successor first, so replaying the original cannot mask a failure to revoke.
  await connectorError(
    await f.token(f.refreshParams(rotated.refresh_token)),
    400,
    "invalid_grant",
  );
  for (const token of [issued.access_token, rotated.access_token])
    await connectorError(await f.mcp(token, "ping"), 401, "invalid_token");
  assert.equal((await revoke(rotated.refresh_token)).status, 200);
  assert.equal((await f.mcp(other.access_token, "ping")).status, 200);
  assert.equal((await revoke(other.refresh_token, "other")).status, 200);
  await connectorError(
    await f.mcp(other.access_token, "ping"),
    401,
    "invalid_token",
  );
});

test("pending connector approval reuses a short-lived nonce per owner session", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const issued = await f.exchange(await f.codeParams());
  const pending = await f.proxy(issued.access_token);
  assert.equal(pending.status, "approval_required");
  const read = async (cookie: string, site = "cross-site") => {
    const response = await f.request(pending.approval_url, {
      headers: { Cookie: cookie, "Sec-Fetch-Site": site },
    });
    assert.equal(response.status, 200);
    const nonce = /name="consent_id" value="([^"]+)"/.exec(
      await response.text(),
    )?.[1];
    assert.ok(nonce);
    return { nonce, cookie: response.headers.get("Set-Cookie")?.split(";")[0] };
  };
  const rows = f.db.prepare(
    "SELECT key, value, expires FROM records WHERE key LIKE 'connector-consent:%'",
  );
  const first = await read(f.cookie);
  const before = rows.all();
  assert.equal(before.length, 1);
  advance(1);
  const repeated = await Promise.all(
    Array.from({ length: 4 }, () => read(f.cookie)),
  );
  assert.ok(repeated.every(({ nonce }) => nonce === first.nonce));
  assert.deepEqual(rows.all(), before);

  f.env.SESSION_ROTATION_SECONDS = "1";
  const rotated = await read(f.cookie, "same-origin");
  assert.ok(rotated.cookie);
  assert.equal((await read(rotated.cookie)).nonce, first.nonce);
  const anotherSession = await signInSession(f.env, f.origin, "default");
  const anotherCookie = "agentsecret_session=" + anotherSession;
  const another = await read(anotherCookie);
  assert.notEqual(another.nonce, first.nonce);
  const decide = (cookie: string, nonce: string) =>
    f.request(pending.approval_url, {
      method: "POST",
      headers: { Cookie: cookie, Origin: f.origin },
      body: new URLSearchParams({ consent_id: nonce, decision: "approved" }),
    });
  await connectorError(
    await decide(anotherCookie, first.nonce),
    403,
    "approval_consent_required",
  );
  advance(600);
  const fresh = await read(rotated.cookie);
  assert.notEqual(fresh.nonce, first.nonce);
  await connectorError(
    await decide(rotated.cookie, first.nonce),
    403,
    "approval_consent_required",
  );
  assert.equal((await decide(rotated.cookie, fresh.nonce)).status, 200);
});

test("committed connector approval survives a concurrent browser session rotation", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const issued = await f.exchange(await f.codeParams());
  const { approval_url: url } = await f.proxy(issued.access_token);
  const review = await f.request(url, { headers: { Cookie: f.cookie } });
  const consentId = /name="consent_id" value="([^"]+)"/.exec(
    await review.text(),
  )?.[1];
  assert.ok(consentId);
  f.env.SESSION_ROTATION_SECONDS = "1";
  advance(2);
  const dispatch = NodeAuthorityHost.prototype.dispatch;
  let rotated: string | null = null;
  t.mock.method(
    NodeAuthorityHost.prototype,
    "dispatch",
    async function (
      this: NodeAuthorityHost,
      tenant: string,
      command: { op: string; principal: Parameters<typeof refreshSession>[1] },
    ) {
      const result = await dispatch.call(this, tenant, command);
      if (command.op === "decide_connector_approval")
        rotated = await refreshSession(f.env, command.principal);
      return result;
    },
  );
  const approval = await f.request(url, {
    method: "POST",
    headers: { Cookie: f.cookie, Origin: f.origin },
    body: new URLSearchParams({ consent_id: consentId, decision: "approved" }),
  });
  assert.ok(rotated);
  assert.equal(approval.status, 200);
  assert.match(await approval.text(), /Connector request approved/);
  assert.deepEqual(approval.headers.getSetCookie(), []);
  const current = await f.request(url, {
    headers: { Cookie: "agentsecret_session=" + rotated },
  });
  assert.match(await current.text(), /This connector request was approved/);
});

test("first-use connector approval gates upstream and quota, is tenant-bound, and audits decisions", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  let upstream = 0;
  const socketMock = t.mock.method(tls, "connect", (_options, connected) => {
    const socket = Object.assign(new EventEmitter(), {
      authorized: true,
      alpnProtocol: "http/1.1",
      setTimeout: () => socket,
      destroy: () => socket,
      write: (bytes: string) => {
        upstream++;
        assert.match(bytes, /^GET \/allowed\?private=omitted HTTP\/1\.1/m);
        assert.ok(
          bytes
            .toLowerCase()
            .includes("x-test-credential: synthetic-broker-credential"),
        );
        const response = Buffer.from(
          "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
        );
        queueMicrotask(() => socket.emit("data", response));
        return true;
      },
    });
    queueMicrotask(connected);
    return socket;
  });
  syncBuiltinESMExports();
  t.after(() => {
    socketMock.mock.restore();
    syncBuiltinESMExports();
  });
  const issued = await f.exchange(
    await f.codeParams({ aliases: "TEST_ALIAS,UNSELECTED" }),
  );
  const pending = await Promise.all([
    f.proxy(issued.access_token),
    f.proxy(issued.access_token),
  ]);
  assert.equal(pending[0].status, "approval_required");
  assert.deepEqual(pending[1], pending[0]);
  const url = new URL(pending[0].approval_url);
  assert.equal(url.origin, f.origin);
  assert.equal(upstream, 0);
  assert.equal(socketMock.mock.callCount(), 0);
  const review = (url: URL, cookie: string) =>
    f.request(url.toString(), { headers: { Cookie: cookie } });
  async function readReview(url: URL) {
    const response = await review(url, f.cookie);
    assert.equal(response.status, 200);
    const markup = await response.text();
    const consent = /name="consent_id" value="([^"]+)"/.exec(markup)?.[1];
    assert.ok(consent);
    return { consent, markup };
  }
  const { consent, markup } = await readReview(url);
  for (const entry of [
    "Example Connector",
    "TEST_ALIAS",
    "https://8.8.8.8",
    "GET",
    "header X-Test-Credential",
  ]) {
    assert.ok(markup.includes(entry));
  }
  assert.ok(!markup.includes("private=omitted"));
  const decide = (
    url: URL,
    cookie: string,
    consent: string,
    decision: string,
    extra: HeadersInit = {},
  ) =>
    f.request(url.toString(), {
      method: "POST",
      headers: { Cookie: cookie, ...extra },
      body: new URLSearchParams({ consent_id: consent, decision }),
    });
  const origin = { Origin: f.origin };
  await connectorError(
    await review(url, f.otherCookie),
    404,
    "approval_not_found",
  );
  await connectorError(
    await decide(url, f.otherCookie, consent, "approved", origin),
    404,
    "approval_not_found",
  );
  await connectorError(
    await decide(url, f.cookie, consent, "approved"),
    403,
    "origin_denied",
  );
  await connectorError(
    await decide(url, f.cookie, consent, "approved", {
      ...origin,
      "Sec-Fetch-Site": "cross-site",
    }),
    403,
    "origin_denied",
  );
  await connectorError(
    await decide(url, f.cookie, "wrong", "approved", origin),
    403,
    "approval_consent_required",
  );

  const denied = await f.proxy(issued.access_token, {
    secret_alias: "UNSELECTED",
  });
  assert.equal(denied.status, "approval_required");
  const deniedUrl = new URL(denied.approval_url);
  const deniedReview = await readReview(deniedUrl);
  await connectorError(
    await decide(deniedUrl, f.cookie, consent, "denied", origin),
    403,
    "approval_consent_required",
  );
  assert.equal(
    (await decide(deniedUrl, f.cookie, deniedReview.consent, "denied", origin))
      .status,
    200,
  );
  assert.equal(
    await f.proxy(issued.access_token, { secret_alias: "UNSELECTED" }),
    "approval_denied",
  );
  assert.equal(upstream, 0);
  assert.equal(
    (await decide(url, f.cookie, consent, "approved", origin)).status,
    200,
  );
  await connectorError(
    await decide(url, f.cookie, consent, "denied", origin),
    409,
    "approval_already_decided",
  );

  const first = await f.proxy(issued.access_token);
  assert.equal(first.status, 200);
  assert.equal(first.data, null); // No response fields granted.
  advance();
  const rotated = await f.exchange(f.refreshParams(issued.refresh_token));
  assert.equal((await f.proxy(rotated.access_token)).status, 200);
  assert.equal(upstream, 2);
  assert.equal(await f.proxy(rotated.access_token), "quota_exceeded");
  assert.equal(upstream, 2);
  const { logs } = await (
    await f.request("/api/user/audit", { headers: { Cookie: f.cookie } })
  ).json();
  assert.deepEqual(
    logs
      .filter(({ event }: { event: string }) => event === "connector_approval")
      .map(({ decision }: { decision: string }) => decision)
      .sort(),
    ["approved", "denied"],
  );
  assert.equal(
    logs.filter(({ event }: { event: string }) => event === "proxy_intent")
      .length,
    upstream,
  );
  assert.ok(!JSON.stringify(logs).includes("private=omitted"));
});

test("policy removal and revision changes block refreshed connector aliases and require fresh review", async (t) => {
  const f = await hostedConnectorFixture(t);
  const advance = connectorClock(t);
  const issued = await f.exchange(
    await f.codeParams({ aliases: "TEST_ALIAS,UNSELECTED" }),
  );
  const pending = await f.proxy(issued.access_token);
  const url = new URL(pending.approval_url);
  const ownerHeaders = { Cookie: f.cookie, Origin: f.origin };
  const review = await f.request(url.toString(), { headers: ownerHeaders });
  const consent = /name="consent_id" value="([^"]+)"/.exec(
    await review.text(),
  )?.[1];
  assert.ok(consent);
  assert.equal(
    (
      await f.request(url.toString(), {
        method: "POST",
        headers: ownerHeaders,
        body: new URLSearchParams({
          consent_id: consent,
          decision: "approved",
        }),
      })
    ).status,
    200,
  );
  await f.policyCommand({
    op: "save_policy",
    policy: { ...f.policy, description: "Revision two" },
  });
  await f.policyCommand({ op: "save_policy", policy: f.policy });
  await f.policyCommand({ op: "delete_policy", alias: "UNSELECTED" });
  assert.equal(await f.proxy(issued.access_token), "grant_policy_changed");
  await connectorError(
    await f.request(url.toString(), { headers: ownerHeaders }),
    404,
    "approval_not_found",
  );
  advance();
  const rotated = await f.exchange(f.refreshParams(issued.refresh_token));
  assert.deepEqual(rotated.assigned_aliases, []);
  assert.deepEqual(
    await f.tool(rotated.access_token, "list_available_secrets"),
    { available_secrets: [] },
  );
  assert.equal(await f.proxy(rotated.access_token), "alias_forbidden");
  const reconsented = await f.exchange(await f.codeParams());
  const newPending = await f.proxy(reconsented.access_token);
  assert.equal(newPending.status, "approval_required");
  assert.ok(newPending.approval_url !== pending.approval_url);
});

test("connector dispatch and audit respect authorization changes and account deletion", async (t) => {
  for (const change of [
    "policy during lookup",
    "revoke during lookup",
    "revoke during TLS",
    "deletion during Node TLS",
    "deletion during Workers vault lookup",
    "deletion before audit",
  ]) {
    await t.test(change, async (t) => {
      const f = await hostedConnectorFixture(t);
      const connectionId = "a".repeat(24);
      const revision = 1;
      const itemId = "b".repeat(26);
      const vaultId = "c".repeat(26);
      f.env.VAULT_ACTIVE_KEY = "test";
      f.env.VAULT_KEYS = JSON.stringify({
        test: Buffer.alloc(32, 42).toString("base64url"),
      });
      const envelope = await encryptConfig(
        {
          type: "onepassword-connect",
          apiUrl: "https://8.8.4.4",
          accessToken: "synthetic-vault-token",
          vaultId,
        },
        "default",
        f.env,
        { accountId: "default", connectionId, revision },
      );
      await f.policyCommand({
        op: "save_connection",
        connection: {
          id: connectionId,
          revision,
          alias: "Fixture",
          provider: "onepassword-connect",
          envelope,
        },
      });
      const policy = {
        ...f.policy,
        connectionId,
        connectionRevision: revision,
        secretId: itemId + "#fixture",
      };
      await f.policyCommand({ op: "save_policy", policy });
      const issued = await f.exchange(await f.codeParams());
      const pending = await f.proxy(issued.access_token);
      assert.equal(pending.status, "approval_required");
      const review = await f.request(pending.approval_url, {
        headers: { Cookie: f.cookie },
      });
      const consent = /name="consent_id" value="([^"]+)"/.exec(
        await review.text(),
      )?.[1];
      assert.ok(consent);
      const approval = await f.request(pending.approval_url, {
        method: "POST",
        headers: { Cookie: f.cookie, Origin: f.origin },
        body: new URLSearchParams({
          consent_id: consent,
          decision: "approved",
        }),
      });
      assert.equal(approval.status, 200);

      let resume: (() => void) | undefined;
      let upstreamWrites = 0;
      const pauseDuringTls =
        change === "revoke during TLS" || change === "deletion during Node TLS";
      const pauseDuringResponse = change === "deletion before audit";
      const workers = change === "deletion during Workers vault lookup";
      if (workers) {
        t.mock.getter(navigator, "userAgent", () => "Cloudflare-Workers");
        t.mock.method(globalThis, "fetch", (input) => {
          if (new URL(String(input)).hostname === "8.8.4.4") {
            return new Promise<Response>((resolve) => {
              resume = () =>
                resolve(
                  Response.json({
                    id: itemId,
                    vault: { id: vaultId },
                    fields: [
                      { id: "fixture", value: "synthetic-broker-credential" },
                    ],
                  }),
                );
            });
          }
          upstreamWrites++;
          return Promise.resolve(new Response("ok"));
        });
      }
      const socketMock = t.mock.method(tls, "connect", (options, connected) => {
        const vault = options.host === "8.8.4.4";
        const socket = Object.assign(new EventEmitter(), {
          authorized: true,
          alpnProtocol: "http/1.1",
          setTimeout: () => socket,
          destroy: () => socket,
          write: () => {
            if (!vault) upstreamWrites++;
            const body = vault
              ? JSON.stringify({
                  id: itemId,
                  vault: { id: vaultId },
                  fields: [
                    { id: "fixture", value: "synthetic-broker-credential" },
                  ],
                })
              : "ok";
            const type = vault ? "application/json" : "text/plain";
            const reply = () =>
              socket.emit(
                "data",
                Buffer.from(
                  `HTTP/1.1 200 OK\r\nContent-Type: ${type}\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`,
                ),
              );
            if (pauseDuringResponse ? !vault : vault && !pauseDuringTls)
              resume = reply;
            else queueMicrotask(reply);
            return true;
          },
        });
        if (!vault && pauseDuringTls) resume = connected;
        else queueMicrotask(connected);
        return socket;
      });
      syncBuiltinESMExports();
      t.after(() => {
        socketMock.mock.restore();
        syncBuiltinESMExports();
      });

      const request = f.proxy(issued.access_token);
      await waitFor(() => resume !== undefined);
      try {
        if (change === "policy during lookup") {
          await f.policyCommand({
            op: "save_policy",
            policy: {
              ...policy,
              description: "Changed while lookup was pending",
            },
          });
          await f.policyCommand({ op: "save_policy", policy });
        } else if (pauseDuringResponse) {
          assert.equal(upstreamWrites, 1);
          await deleteCustomerAccount(f.env, "default");
          assert.ok(
            f.db
              .prepare("SELECT 1 FROM records WHERE key = 'account:tombstone'")
              .get(),
          );
        } else if (change.startsWith("deletion")) {
          const prepared = (await f.dispatch({
            op: "prepare_deletion",
            tenant: "default",
          })) as { ok: boolean; value: { generation: number } };
          assert.equal(prepared.ok, true);
          const fence = await fenceDeletionAttempt(
            f.env.DB!,
            "default",
            prepared.value.generation,
          );
          assert.equal(fence.committed, true);
          assert.ok(
            f.db
              .prepare("SELECT 1 FROM records WHERE key = 'account:deleting'")
              .get(),
          );
          assert.equal(
            f.db
              .prepare("SELECT 1 FROM records WHERE key = 'account:tombstone'")
              .get(),
            undefined,
          );
        } else {
          const [grant] = await f.grants();
          const revoked = await f.request("/api/user/revoke", {
            method: "POST",
            headers: { Cookie: f.cookie, Origin: f.origin },
            body: JSON.stringify({ grantId: grant.grantId }),
          });
          assert.equal(revoked.status, 200);
        }
      } finally {
        resume!();
      }
      const result = await request;
      if (pauseDuringResponse) {
        assert.equal(result.status, 200);
        assert.deepEqual(
          f.db
            .prepare("SELECT key FROM records WHERE key LIKE 'audit:%'")
            .all(),
          [],
        );
        return;
      }
      assert.equal(upstreamWrites, 0);
      assert.equal(
        result,
        change === "policy during lookup"
          ? "grant_policy_changed"
          : change.startsWith("deletion")
            ? "account_deleted"
            : "invalid_token",
      );
    });
  }
});

test("connector access expires in five minutes and refresh and approvals have an absolute 30-day limit", async (t) => {
  const f = await hostedConnectorFixture(t);
  let clock = Math.floor(Date.now() / 1000) * 1000;
  t.mock.method(Date, "now", () => clock);
  const issued = await f.exchange(await f.codeParams());
  assert.equal(issued.expires_in, 300);
  const pending = await f.proxy(issued.access_token);
  assert.equal(pending.status, "approval_required");
  clock += 300_000;
  await connectorError(
    await f.mcp(issued.access_token, "ping"),
    401,
    "invalid_token",
  );
  clock += (30 * 86400 - 300 - 1) * 1000;
  const rotated = await f.exchange(f.refreshParams(issued.refresh_token));
  assert.equal(rotated.expires_in, 1);
  assert.deepEqual(await f.proxy(rotated.access_token), pending);
  clock += 1000;
  await connectorError(
    await f.mcp(rotated.access_token, "ping"),
    401,
    "invalid_token",
  );
  await connectorError(
    await f.token(f.refreshParams(rotated.refresh_token)),
    400,
    "invalid_grant",
  );
  const owner = await signInSession(f.env, f.origin, "default");
  await connectorError(
    await f.request(pending.approval_url, {
      headers: { Cookie: "agentsecret_session=" + owner },
    }),
    404,
    "approval_not_found",
  );
});

test("Node/SQLite server: health reports the authority and registry are configured", async (t) => {
  const dir = await temporaryDir("agentsecret-node-health-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const handle = await startNodeServer({ dataDir: dir, port: 0, env: {} });
  t.after(() => handle.close());
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const response = await fetch("http://127.0.0.1:" + address.port + "/health");
  const body = (await response.json()) as Record<string, unknown>;
  assert.equal(body.service, "agentsecret");
  assert.equal(body.configured, true);
  assert.equal(body.rawExport, false);
});

test("Node/SQLite registry: updateAccountProfile commits and returns the updated row", async (t) => {
  const raw = new DatabaseSync(":memory:");
  t.after(() => raw.close());
  const migrationsDir = fileURLToPath(
    new URL("../migrations/", import.meta.url),
  );
  applyRegistryMigrations(raw, migrationsDir);
  const db = new SqliteRegistryDatabase(raw);
  const timestamp = Date.now();
  raw
    .prepare(
      "INSERT INTO accounts (id, status, name, email, avatar_url, version, created_at, updated_at) VALUES (?, 'active', ?, ?, '', 1, ?, ?)",
    )
    .run("acct_profile", "Old Name", "old@example.com", timestamp, timestamp);

  const updated = await updateAccountProfile(db, "acct_profile", {
    name: "New Name",
  });
  assert.equal(updated.name, "New Name");
  assert.equal(updated.version, 2);

  const row = raw
    .prepare("SELECT name, version FROM accounts WHERE id = ?")
    .get("acct_profile") as { name: string; version: number } | undefined;
  assert.equal(row?.name, "New Name");
  assert.equal(row?.version, 2);
  const staged = raw
    .prepare("SELECT COUNT(*) AS count FROM pending_profile_updates")
    .get() as { count: number };
  assert.equal(staged.count, 0);
});

test("Node authority host retires handled alarms, retries failures and resumes persisted alarms", async (t) => {
  const dir = await temporaryDir("agentsecret-node-alarm-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const host = new NodeAuthorityHost({ dataDir: dir, env: {} as Env });
  t.after(() => host.close());
  const runtime = (host as unknown as AuthorityRuntimeProbe).runtime("default");

  // A successfully handled alarm with no replacement is retired durably.
  await runtime.storage.setAlarm(Date.now() - 1000);
  await waitFor(() => runtime.storage.alarmAt() === null);
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal(runtime.storage.alarmAt(), null);

  // A failing alarm keeps its persisted instant so the host retries it.
  const original = runtime.kernel.alarm.bind(runtime.kernel);
  let calls = 0;
  runtime.kernel.alarm = async () => {
    calls += 1;
    if (calls === 1) throw new Error("synthetic_alarm_failure");
    return original();
  };
  await runtime.storage.setAlarm(Date.now() - 1000);
  await waitFor(() => calls >= 2 && runtime.storage.alarmAt() === null);
  runtime.kernel.alarm = original;

  // A persisted due alarm survives a restart and is fired and retired by the
  // resumed host. The row is written directly so the live host cannot fire it
  // before shutdown.
  runtime.db
    .prepare(
      "INSERT OR REPLACE INTO authority_alarm (id, alarm_at) VALUES (1, ?)",
    )
    .run(Date.now() - 1000);
  host.close();

  const resumed = new NodeAuthorityHost({ dataDir: dir, env: {} as Env });
  t.after(() => resumed.close());
  resumed.resume();
  const resumedRuntime = (resumed as unknown as AuthorityRuntimeProbe).runtime(
    "default",
  );
  await waitFor(() => resumedRuntime.storage.alarmAt() === null);
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.equal(resumedRuntime.storage.alarmAt(), null);
});

test("connector sign-in resumes the original local authorization in the initiating browser", async (t) => {
  const f = await hostedConnectorFixture(t);
  f.env.GITHUB_OAUTH_CLIENT_ID = "fixture";
  f.env.GITHUB_OAUTH_CLIENT_SECRET = "fixture";
  const params = await publicAuthorizeParams(
    "connector",
    "https://connector.example.test/callback",
    f.resource,
  );
  params.set("link", "1");
  const local = "/oauth/authorize?" + params;
  const login = await f.request(local);
  assert.equal(login.status, 200);
  const providerStart = /href="(\/auth\/github\?[^"]+)"/.exec(
    await login.text(),
  )?.[1];
  assert.ok(providerStart);
  const start = await f.request(providerStart.replaceAll("&amp;", "&"));
  assert.equal(start.status, 302);
  const binding = start.headers.getSetCookie()[0].split(";")[0];
  const state = new URL(start.headers.get("Location")!).searchParams.get(
    "state",
  );
  assert.ok(state);

  const provider = t.mock.method(globalThis, "fetch", async (input) => {
    const url = String(input);
    if (url === "https://github.com/login/oauth/access_token")
      return Response.json({ access_token: "fixture" });
    if (url === "https://api.github.com/user")
      return Response.json({ id: 424243, login: "fixture", name: "Fixture" });
    if (url === "https://api.github.com/user/emails") return Response.json([]);
    throw new Error("Unexpected request: " + url);
  });
  const callback =
    "/auth/github/callback?" +
    new URLSearchParams({
      state,
      code: "fixture",
      connector_return_to: "//elsewhere.example.test/",
    });
  await connectorError(
    await f.request(callback, {
      headers: { Cookie: "agentsecret_oauth_github=wrong-browser" },
    }),
    400,
    "invalid_state",
  );
  assert.equal(provider.mock.callCount(), 0);
  const signedIn = await f.request(callback, { headers: { Cookie: binding } });
  assert.equal(signedIn.status, 303);
  assert.equal(signedIn.headers.get("Location"), local);
  const session = signedIn.headers
    .getSetCookie()
    .find((cookie) => cookie.startsWith("agentsecret_session="))
    ?.split(";")[0];
  assert.ok(session);
  const consent = await f.request(local, { headers: { Cookie: session } });
  assert.equal(consent.status, 200);
  assert.match(await consent.text(), /Authorize Example Connector/);
});

test("Node HTTP adapter forwards every Set-Cookie through a real social callback", async (t) => {
  const dir = await temporaryDir("agentsecret-node-cookies-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const handle = await startNodeServer({
    dataDir: dir,
    port: 0,
    env: {
      GITHUB_OAUTH_CLIENT_ID: "test-client-id",
      GITHUB_OAUTH_CLIENT_SECRET: "test-client-secret",
    },
  });
  t.after(() => handle.close());
  const address = handle.server.address();
  assert.ok(typeof address === "object" && address);
  const origin = "http://127.0.0.1:" + address.port;

  const realFetch = globalThis.fetch;
  let beginTokenExchange!: () => void;
  let finishTokenExchange!: (response: Response) => void;
  const tokenExchangeStarted = new Promise<void>((resolve) => {
    beginTokenExchange = resolve;
  });
  const tokenExchange = new Promise<Response>((resolve) => {
    finishTokenExchange = resolve;
  });
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input.url;
    if (url === "https://github.com/login/oauth/access_token") {
      beginTokenExchange();
      return tokenExchange;
    }
    if (url === "https://api.github.com/user") {
      return Response.json({
        id: 424242,
        login: "octocat",
        name: "Octo Cat",
        avatar_url: "https://avatars.githubusercontent.com/u/424242",
      });
    }
    if (url === "https://api.github.com/user/emails") {
      return Response.json([
        { email: "octocat@example.com", primary: true, verified: true },
      ]);
    }
    return realFetch(input, init);
  }) as typeof fetch;
  t.after(() => {
    globalThis.fetch = realFetch;
  });

  const start = await fetch(origin + "/auth/github", { redirect: "manual" });
  assert.equal(start.status, 302);
  const location = start.headers.get("Location");
  assert.ok(location);
  const state = new URL(location).searchParams.get("state");
  assert.ok(state);
  const transactionSetCookie = start.headers
    .getSetCookie()
    .find((cookie) => cookie.startsWith("agentsecret_oauth_github="));
  assert.ok(transactionSetCookie);
  const binding = transactionSetCookie
    .slice("agentsecret_oauth_github=".length)
    .split(";")[0]
    .trim();
  assert.ok(binding.length > 0);

  const callbackPromise = fetch(
    origin +
      "/auth/github/callback?code=fake-code&state=" +
      encodeURIComponent(state),
    {
      redirect: "manual",
      headers: { Cookie: "agentsecret_oauth_github=" + binding },
    },
  );
  await tokenExchangeStarted;
  let callbackSettled = false;
  const callbackObserved = callbackPromise.then((response) => {
    callbackSettled = true;
    return response;
  });
  const closing = handle.close();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(
    callbackSettled,
    false,
    "shutdown must wait for the provider callback",
  );
  finishTokenExchange(Response.json({ access_token: "gho_test_token" }));
  const callback = await callbackObserved;
  await closing;
  assert.equal(callback.status, 303);
  assert.equal(callback.headers.get("Location"), "/?view=dashboard");
  const cookies = callback.headers.getSetCookie();
  assert.equal(cookies.length, 2);
  assert.ok(
    cookies.some((cookie) => cookie.startsWith("agentsecret_session=")),
    "the session cookie must survive alongside the transaction expiry",
  );
  assert.ok(
    cookies.some(
      (cookie) =>
        cookie.startsWith("agentsecret_oauth_github=") &&
        cookie.includes("Max-Age=0"),
    ),
    "the transaction cookie must be expired, not dropped",
  );
});

test("Node server lock: synchronized startups with stale lock and recovery directories admit exactly one process", async (t) => {
  const dir = await temporaryDir("agentsecret-node-lock-race-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  const lockDir = join(dir, "server.lock");
  const recoveryDir = lockDir + ".recovery";
  const staleOwner = JSON.stringify({ pid: 2_147_483_647, token: "stale" });
  const stale = new Date(Date.now() - 5000);
  for (const path of [lockDir, recoveryDir]) {
    await mkdir(path);
    await writeFile(join(path, "owner.json"), staleOwner);
    await utimes(path, stale, stale);
  }

  const root = fileURLToPath(new URL("..", import.meta.url));
  const lockModule = pathToFileURL(join(root, "src/server/lock.ts")).href;
  const script = [
    'import { acquireServerLock } from "' + lockModule + '";',
    'process.stdout.write("READY\\n");',
    'process.stdin.once("data", () => {',
    "  try {",
    "    acquireServerLock(" + JSON.stringify(dir) + ");",
    '    console.log("ACQUIRED:" + process.pid);',
    "    setInterval(() => {}, 1000);",
    "  } catch (error) {",
    '    console.log("FAILED:" + (error && error.message ? error.message : String(error)));',
    "    process.exit(1);",
    "  }",
    "});",
  ].join("\n");

  const children = Array.from({ length: 2 }, () =>
    spawn(
      process.execPath,
      ["--import", "tsx", "--input-type=module", "-e", script],
      { cwd: root, stdio: ["pipe", "pipe", "pipe"] },
    ),
  );
  t.after(() => {
    for (const child of children) {
      try {
        child.kill("SIGKILL");
      } catch {
        // Already exited.
      }
    }
  });

  const ready = new Set<number>();
  const results = new Map<number, string>();
  for (const child of children) {
    const pid = child.pid;
    assert.ok(pid);
    let buffer = "";
    const lines = createInterface({ input: child.stdout });
    lines.on("line", (line) => {
      if (line === "READY") ready.add(pid);
      else if (line.startsWith("ACQUIRED:") || line.startsWith("FAILED:"))
        results.set(pid, line);
    });
    child.stderr.resume();
  }

  await waitFor(() => ready.size === children.length);
  for (const child of children) child.stdin.write("GO\n");
  await waitFor(() => results.size === children.length);

  const outcomes = [...results.entries()];
  const acquired = outcomes.filter(([, result]) =>
    result.startsWith("ACQUIRED:"),
  );
  const failed = outcomes.filter(([, result]) => result.startsWith("FAILED:"));
  assert.equal(acquired.length, 1, JSON.stringify(outcomes));
  assert.equal(failed.length, 1, JSON.stringify(outcomes));
  assert.match(
    failed[0]?.[1] ?? "",
    /^FAILED:agentsecret server is already running for this data directory$/,
  );
  const acquiredPid = Number(acquired[0]?.[1].slice("ACQUIRED:".length));
  assert.equal(acquiredPid, acquired[0]?.[0]);
  assert.doesNotThrow(() => process.kill(acquiredPid, 0));
});

type ApprovalFixture = Awaited<ReturnType<typeof hostedConnectorFixture>>;

async function approvalFixture(t: TestContext) {
  const f = await hostedConnectorFixture(t);
  const pair = await generateKeyPair("ES256");
  const policy = { ...f.policy, pathPatterns: ["/allowed", "!/blocked"] };
  await f.policyCommand({ op: "save_policy", policy });
  const params = { secret_alias: policy.alias, url: "https://8.8.8.8/allowed" };
  const issuePath = "/api/agent/proxy-capabilities";
  const count = (prefix: string) =>
    f.db
      .prepare("SELECT count(*) AS n FROM records WHERE key LIKE ?")
      .get(prefix + ":%")!.n;
  let sends = 0;
  const canary = String(f.env.SECRET_TEST_ALIAS);
  function clean(value: unknown) {
    assert.ok(!JSON.stringify(value).includes(canary), "credential leaked");
  }
  t.mock.getter(navigator, "userAgent", () => "Cloudflare-Workers");
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    sends++;
    const intents = f.db
      .prepare(
        "SELECT value FROM records WHERE key LIKE 'audit:%' AND json_extract(value, '$.event') = 'proxy_intent'",
      )
      .all();
    assert.equal(intents.length, sends);
    assert.ok(new Headers(init.headers).get("X-Test-Credential") === canary);
    return new Response("ok");
  });
  const login = async () => {
    const code = await f.codeParams({
      clientId: "agentsecret-cli",
      aliases: "TEST_ALIAS,UNSELECTED",
      scope: "secrets:read secrets:proxy",
    });
    const response = await f.token(code, {
      DPoP: await signProof(pair, "POST", f.origin + "/oauth/token"),
    });
    assert.equal(response.status, 200);
    const { access_token: token } = await response.json();
    const post = async (path: string, input: unknown = params) => {
      const body = JSON.stringify(input);
      const proof = await signProof(
        pair,
        "POST",
        f.origin + path,
        token,
        await hash(body),
      );
      const send = () =>
        f.request(path, {
          method: "POST",
          headers: { Authorization: "DPoP " + token, DPoP: proof },
          body,
        });
      const result = await send();
      const data = await result.json();
      clean(data);
      return { status: result.status, data, send };
    };
    const tool = async (name = "prepare_local_execution", args = {}) => {
      const { data, status } = await post("/mcp", {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name, arguments: { ...params, ...args } },
      });
      if (status !== 200) return data.error;
      const text = data.result.content[0].text;
      return data.result.isError ? text : JSON.parse(text);
    };
    const get = async (path: string) => {
      const proof = await signProof(pair, "GET", f.origin + path, token);
      const result = await f.request(path, {
        headers: { Authorization: "DPoP " + token, DPoP: proof },
      });
      return { status: result.status, data: await result.json() };
    };
    return {
      digest: await hash(token),
      get,
      post,
      direct: () => post("/proxy"),
      issue: () => post(issuePath),
      logout: () => post("/api/agent/logout"),
      tool,
    };
  };
  const redeem = async (capability: string) => {
    const response = await f.request("/proxy/capability", {
      method: "POST",
      headers: { Authorization: "AgentSecret " + capability },
      body: JSON.stringify(params),
    });
    const data = await response.json();
    clean(data);
    return { status: response.status, data };
  };
  return { ...f, policy, login, redeem, count, clean, sends: () => sends };
}

async function decideProxy(
  f: ApprovalFixture,
  url: string,
  decision = "approved",
) {
  const review = await f.request(url, { headers: { Cookie: f.cookie } });
  assert.equal(review.status, 200);
  const markup = await review.text();
  assert.ok(!markup.includes(String(f.env.SECRET_TEST_ALIAS)));
  assert.ok(markup.includes("Path rules (! excludes): /allowed"));
  if (markup.includes("TEST_ALIAS")) assert.ok(markup.includes("!/blocked"));
  const consent = /name="consent_id" value="([^"]+)"/.exec(markup)?.[1];
  assert.ok(consent);
  const response = await f.request(url, {
    method: "POST",
    headers: { Cookie: f.cookie, Origin: f.origin },
    body: new URLSearchParams({ consent_id: consent, decision }),
  });
  assert.equal(response.status, 200);
}

test("DPoP first use shares one review across CLI, direct proxy and MCP local preparation", async (t) => {
  const f = await approvalFixture(t);
  const agent = await f.login();
  const [issue, direct, local, proxy] = await Promise.all([
    agent.issue(),
    agent.direct(),
    agent.tool(),
    agent.tool("proxy_http_request"),
  ]);
  assert.equal(issue.status, 403);
  assert.equal(direct.status, 403);
  assert.equal(issue.data.error, "approval_required");
  assert.equal(Object.hasOwn(issue.data, "capability"), false);
  assert.deepEqual(direct.data, issue.data);
  const url = issue.data.approval_url;
  assert.equal(new URL(url).origin, f.origin);
  assert.deepEqual(local, { status: "approval_required", approval_url: url });
  assert.deepEqual(proxy, local);
  assert.equal(f.count("connector-review"), 1);
  assert.equal(f.count("proxy-capability"), 0);
  assert.equal(f.count("usage"), 0);
  assert.equal(f.sends(), 0);
  await connectorError(await issue.send(), 401, "replayed_proof");
  await connectorError(await direct.send(), 401, "replayed_proof");
  await connectorError(
    await f.request(url, { headers: { Cookie: f.otherCookie } }),
    404,
    "approval_not_found",
  );
  const id = new URL(url).searchParams.get("id");
  const ownerHash = await hash(f.cookie.split("=")[1]);
  const review = (await f.dispatch({
    op: "review_connector_approval",
    principal: { hash: ownerHash },
    id,
  })) as { value: { approval: { pathPatterns: string[] } } };
  assert.deepEqual(review.value.approval.pathPatterns, f.policy.pathPatterns);
  f.clean(review.value.approval);
  await decideProxy(f, url);
  const prepared = await agent.tool();
  assert.deepEqual(prepared.argv, [
    "request",
    "--alias",
    "TEST_ALIAS",
    "--url",
    "https://8.8.8.8/allowed",
  ]);
  assert.equal(Object.hasOwn(prepared, "env"), false);
  assert.equal(
    await agent.tool(undefined, { mode: "env" }),
    "invalid_tool_arguments",
  );
  assert.equal(
    await agent.tool(undefined, { url: "https://8.8.8.8/blocked" }),
    "policy_denied",
  );
  const other = await agent.tool(undefined, { secret_alias: "UNSELECTED" });
  assert.equal(other.status, "approval_required");
  assert.notEqual(other.approval_url, url);
  await decideProxy(f, other.approval_url, "denied");
  assert.equal(
    await agent.tool(undefined, { secret_alias: "UNSELECTED" }),
    "approval_denied",
  );
  assert.equal(f.sends(), 0);
  assert.equal((await agent.direct()).data.status, 200);
  const { capability } = (await agent.issue()).data;
  assert.ok(capability);
  assert.equal((await f.redeem(capability)).data.status, 200);
  assert.equal((await f.redeem(capability)).status, 401);
  assert.equal(f.sends(), 2);
  f.clean(
    f.db.prepare("SELECT value FROM records WHERE key LIKE 'audit:%'").all(),
  );
});

test("signed-in agent reports status, lists only granted aliases, and refuses off-list hosts and missing aliases", async (t) => {
  const f = await approvalFixture(t);
  const agent = await f.login();
  const status = await agent.get("/api/agent/status");
  assert.equal(status.status, 200);
  assert.deepEqual(Object.keys(status.data).sort(), ["expiresAt", "status"]);
  assert.equal(status.data.status, "authenticated");
  const response = await agent.post("/mcp", {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "list_available_secrets", arguments: {} },
  });
  assert.equal(response.status, 200);
  const listed = JSON.parse(response.data.result.content[0].text);
  const aliases = listed.available_secrets.map(
    (entry: { alias: string }) => entry.alias,
  );
  assert.ok(aliases.includes("TEST_ALIAS"));
  assert.ok(!aliases.includes("CLOUDFLARE_API"));
  const offList = await agent.tool(undefined, {
    url: "https://8.8.4.4/allowed",
  });
  assert.notEqual(offList.status, "ready");
  assert.equal(
    typeof offList === "string" || offList.status === "approval_required",
    true,
  );
  const missing = await agent.tool(undefined, {
    secret_alias: "CLOUDFLARE_API",
  });
  assert.notEqual(missing.status, "ready");
  assert.equal(f.sends(), 0);
  assert.equal((await f.request("/api/agent/status")).status, 401);
});

test("DPoP first use blocks stale grants and capabilities and deduplicates reconsent", async (t) => {
  for (const change of [
    "expiry",
    "revocation",
    "revision",
    "approval withdrawn",
  ]) {
    await t.test(change, async (t) => {
      const f = await approvalFixture(t);
      const agent = await f.login();
      const pending = await agent.tool();
      await decideProxy(f, pending.approval_url);
      const { capability } = (await agent.issue()).data;
      assert.ok(capability);
      if (change === "expiry") {
        f.db
          .prepare("UPDATE records SET expires = 0 WHERE key = ?")
          .run("session:" + agent.digest);
      } else if (change === "revocation") {
        assert.equal((await agent.logout()).status, 200);
      } else if (change === "revision") {
        await f.policyCommand({
          op: "save_policy",
          policy: { ...f.policy, pathPatterns: ["/allowed"] },
        });
        await f.policyCommand({ op: "save_policy", policy: f.policy });
      } else {
        f.db.exec(
          "UPDATE records SET value = json_set(value, '$.status', 'pending') WHERE key LIKE 'connector-review:%'",
        );
      }
      const error =
        change === "revision"
          ? "grant_policy_changed"
          : change === "approval withdrawn"
            ? "approval_required"
            : "invalid_token";
      assert.equal((await f.redeem(capability)).data.error, error);
      assert.equal((await agent.direct()).data.error, error);
      assert.equal((await agent.issue()).data.error, error);
      const local = await agent.tool();
      assert.equal(local.status || local, error);
      assert.equal(f.sends(), 0);
      assert.equal(f.count("usage"), 0);
      if (change === "expiry") {
        // An expired access token does not end a rolling CLI login, so the login's pending
        // review stays open for its next refreshed session.
        const review = await f.request(pending.approval_url, {
          headers: { Cookie: f.cookie },
        });
        assert.equal(review.status, 200);
      } else if (change !== "approval withdrawn") {
        await connectorError(
          await f.request(pending.approval_url, {
            headers: { Cookie: f.cookie },
          }),
          404,
          "approval_not_found",
        );
      }
      if (change === "revision") {
        const next = await f.login();
        const [direct, issue, prepare] = await Promise.all([
          next.direct(),
          next.issue(),
          next.tool(),
        ]);
        assert.equal(prepare.status, "approval_required");
        assert.notEqual(prepare.approval_url, pending.approval_url);
        assert.equal(issue.data.approval_url, prepare.approval_url);
        assert.equal(direct.data.approval_url, prepare.approval_url);
        assert.equal(f.count("connector-review"), 2);
        assert.equal(f.sends(), 0);
        await decideProxy(f, prepare.approval_url);
        assert.equal((await next.direct()).data.status, 200);
        assert.equal(f.sends(), 1);
      }
    });
  }
});

test("proxy audit intent failure prevents connector, DPoP and CLI dispatch", async (t) => {
  const f = await approvalFixture(t);
  const agent = await f.login();
  await decideProxy(f, (await agent.issue()).data.approval_url);
  const { capability } = (await agent.issue()).data;
  assert.ok(capability);
  const connector = await f.exchange(await f.codeParams());
  await decideProxy(f, (await f.proxy(connector.access_token)).approval_url);
  f.db.exec(`CREATE TRIGGER reject_intent BEFORE INSERT ON records
    WHEN NEW.key LIKE 'audit:%'
    BEGIN SELECT RAISE(ABORT, 'unavailable'); END`);
  assert.equal(await f.proxy(connector.access_token), "audit_unavailable");
  assert.equal((await agent.direct()).data.error, "audit_unavailable");
  assert.equal((await f.redeem(capability)).data.error, "audit_unavailable");
  assert.equal(f.count("usage"), 0);
  assert.equal(f.sends(), 0);
});

test("workload approval exemption comes only from the stored rule match", async (t) => {
  const f = await approvalFixture(t);
  const agent = await f.login();
  // Model the internal exchange after OIDC verification with the same proof
  // key. A workload identifier or flag supplied by a caller is insufficient.
  const session = (
    (await f.dispatch({
      op: "get_session",
      hash: agent.digest,
    })) as { value: { jkt: string; exp: number } }
  ).value;
  const proof = {
    jkt: session.jkt,
    jti: "workload-test",
    expiresAt: session.exp,
    requestHash: "digest",
  };
  f.db
    .prepare(
      "UPDATE records SET value = json_set(value, '$.agentId', 'workload') WHERE key = ?",
    )
    .run("session:" + agent.digest);
  const denied = (await f.dispatch({
    op: "execute",
    principal: {
      hash: agent.digest,
      tenant: "default",
      workloadRuleMatched: true,
    },
    proof,
    requestHash: "digest",
    alias: f.policy.alias,
    url: "https://8.8.8.8/allowed",
    method: "GET",
  })) as { ok: boolean; code: string };
  assert.equal(denied.ok, false);
  assert.equal(denied.code, "approval_required");
  assert.equal(f.sends(), 0);
  // A legacy exchange stored the boolean even for unpinned GitLab rules.
  f.db
    .prepare(
      "UPDATE records SET value = json_set(value, '$.workloadRuleMatched', json('true')) WHERE key = ?",
    )
    .run("session:" + agent.digest);
  assert.equal((await agent.direct()).data.error, "approval_required");
  assert.equal(f.sends(), 0);
  const workload = await f.login();
  const exchange = (await f.dispatch({
    op: "federate",
    matchedWorkloadIssuer: "https://gitlab.com",
    session: {
      tenant: "default",
      purpose: "agent",
      audience: f.origin,
      jkt: session.jkt,
      agentId: "workload",
      aliases: [f.policy.alias],
      scopes: ["secrets:proxy"],
      exp: session.exp,
    },
    tokenHash: workload.digest,
    proof: { ...proof, jti: "federation" },
    assertionHash: "verified-assertion",
    assertionExp: session.exp,
  })) as { ok: boolean };
  assert.equal(exchange.ok, true);
  assert.equal((await workload.direct()).data.status, 200);
  const { capability } = (await workload.issue()).data;
  assert.ok(capability);
  assert.equal((await f.redeem(capability)).data.status, 200);
  assert.equal(f.sends(), 2);
  assert.equal(f.count("connector-review"), 1);
  const local = await workload.tool();
  assert.equal(local, "insufficient_scope");
  f.clean(
    f.db.prepare("SELECT value FROM records WHERE key LIKE 'audit:%'").all(),
  );
});

test("connector reports a failed outcome audit after persisting the dispatch intent", async (t) => {
  const f = await approvalFixture(t);
  const connector = await f.exchange(await f.codeParams());
  await decideProxy(f, (await f.proxy(connector.access_token)).approval_url);
  f.db.exec(`CREATE TRIGGER reject_outcome BEFORE INSERT ON records
    WHEN NEW.key LIKE 'audit:%' AND json_extract(NEW.value, '$.status') IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'unavailable'); END`);
  assert.equal(
    await f.proxy(connector.access_token),
    "security_authority_unavailable",
  );
  assert.equal(f.sends(), 1);
  f.clean(
    f.db.prepare("SELECT value FROM records WHERE key LIKE 'audit:%'").all(),
  );
});

test("DPoP first use requires a live approval even while session and capability remain valid", async (t) => {
  const f = await approvalFixture(t);
  const agent = await f.login();
  const first = (await agent.direct()).data;
  await decideProxy(f, first.approval_url);
  const { capability } = (await agent.issue()).data;
  assert.ok(capability);
  f.db.exec(`UPDATE records SET expires = 0
    WHERE key LIKE 'connector-review:%' OR key LIKE 'connector-approval:%'`);
  assert.equal((await f.redeem(capability)).status, 403);
  const next = await agent.tool();
  assert.equal(next.status, "approval_required");
  assert.notEqual(next.approval_url, first.approval_url);
  assert.equal((await agent.issue()).data.approval_url, next.approval_url);
  assert.equal((await agent.direct()).data.approval_url, next.approval_url);
  assert.equal(f.count("usage"), 0);
  assert.equal(f.sends(), 0);
});
