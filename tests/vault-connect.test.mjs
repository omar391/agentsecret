import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { build } from "esbuild";
import { digest, keys, proof, random } from "./unit-helpers.mjs";
import { ACCESS_TOKEN, fakeBitwarden } from "./bitwarden-fake.mjs";

const root = new URL("../", import.meta.url).pathname;
await build({
  entryPoints: [root + "tests/app-harness.ts"],
  bundle: true,
  platform: "node",
  format: "esm",
  outfile: root + "tmp/tests/app.mjs",
  banner: {
    js: 'import { createRequire } from "node:module"; const require = createRequire(import.meta.url);',
  },
  plugins: [
    {
      name: "synthetic-provider-transport",
      setup(build) {
        build.onResolve({ filter: /pinned-fetch/ }, ({ importer }) =>
          importer.endsWith("src/bitwarden/client.ts")
            ? { path: root + "tests/provider-pinned-fetch-fixture.ts" }
            : undefined,
        );
      },
    },
  ],
});
const app = await import(root + "tmp/tests/app.mjs");
const origin = "https://broker.example.test";

async function broker(t) {
  const dir = await mkdtemp(join(tmpdir(), "as-connect-"));
  const raw = new DatabaseSync(":memory:");
  raw.function("unixepoch", () => Math.floor(Date.now() / 1000));
  app.applyRegistryMigrations(raw, root + "migrations/");
  raw.exec(
    "INSERT INTO accounts (id, status, name, email, avatar_url, version, created_at, updated_at) VALUES ('default', 'active', 'Owner', '', '', 1, 0, 0)",
  );
  const env = {
    PUBLIC_ORIGIN: origin,
    DB: new app.SqliteRegistryDatabase(raw),
    VAULT_ACTIVE_KEY: "test",
    VAULT_KEYS: JSON.stringify({
      test: Buffer.alloc(32, 7).toString("base64url"),
    }),
  };
  const host = new app.NodeAuthorityHost({ dataDir: dir, env });
  env.SECURITY = host.namespace();
  t.after(async () => {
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
  const owner =
    "agentsecret_session=" + (await app.signInSession(env, origin, "default"));
  const dashboard = async (path, data, method = "POST") => {
    const response = await request(path, {
      method: data ? method : "GET",
      headers: {
        Cookie: owner,
        Origin: origin,
        "Content-Type": "application/json",
      },
      body: data && JSON.stringify(data),
    });
    return { status: response.status, data: await response.json() };
  };

  /** A CLI login by the loopback flow; `configure` is what the owner ticks. */
  async function login(configure = {}) {
    const verifier = random();
    const redirect = "http://127.0.0.1:12345/callback";
    const path =
      "/oauth/authorize?" +
      new URLSearchParams({
        response_type: "code",
        client_id: "agentsecret-cli",
        redirect_uri: redirect,
        code_challenge: await digest(verifier),
        code_challenge_method: "S256",
        state: random(),
        scope: "secrets:read secrets:configure",
        aliases: "TEST",
      });
    const review = await request(path, { headers: { Cookie: owner } });
    const consent = /name="consent_id" value="([^"]+)"/.exec(
      await review.text(),
    )[1];
    const granted = await request(path, {
      method: "POST",
      headers: { Cookie: owner, Origin: origin },
      body: new URLSearchParams({
        consent_id: consent,
        aliases: "TEST",
        ...configure,
      }),
    });
    const code = new URL(granted.headers.get("location")).searchParams.get(
      "code",
    );
    const pair = await keys();
    const exchanged = await request("/oauth/token", {
      method: "POST",
      headers: { DPoP: await proof(pair, "POST", origin + "/oauth/token") },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        client_id: "agentsecret-cli",
        redirect_uri: redirect,
      }),
    });
    const { access_token: token } = await exchanged.json();
    return async (name) => {
      const route = "/api/agent/configure/vault-connections";
      const text = JSON.stringify({
        provider: "bitwarden-sm",
        name,
        token: ACCESS_TOKEN,
      });
      const response = await request(route, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "DPoP " + token,
          DPoP: await proof(pair, "POST", origin + route, token, text),
        },
        body: text,
      });
      return { status: response.status, data: await response.json() };
    };
  }

  const saved = await dashboard("/api/user/policies", {
    alias: "TEST",
    description: "synthetic",
    allowedDomains: ["api.github.com"],
    allowedMethods: ["GET"],
    injectionType: "bearer",
  });
  assert.equal(saved.status, 200, JSON.stringify(saved.data));
  const links = async () =>
    (await dashboard("/api/user/vault-connections")).data.connections.length;
  return { dashboard, login, links, env, request, cookie: owner };
}

/** A Bitwarden with no project, so that preparing a connection would create one. */
function bitwarden(t, options) {
  const bws = fakeBitwarden(options);
  t.mock.method(globalThis, "fetch", bws.fetch);
  return bws;
}

test("a login without secrets:configure reaches no provider", async (t) => {
  const f = await broker(t);
  const connect = await f.login();
  const bws = bitwarden(t);
  const refused = await connect("sm");
  assert.equal(refused.status, 403, JSON.stringify(refused.data));
  assert.equal(refused.data.error, "configure_scope_required");
  assert.deepEqual(bws.requests, []);
});

test("a duplicate alias reaches no provider, from a login or the dashboard", async (t) => {
  const f = await broker(t);
  const connect = await f.login({
    configure: "on",
    configure_hosts: "api.github.com",
  });
  bitwarden(t, { names: ["ci"] });
  const linked = await connect("sm");
  assert.equal(linked.status, 200, JSON.stringify(linked.data));
  const bws = bitwarden(t);
  for (const again of [
    await connect("sm"),
    await f.dashboard("/api/user/vault-connections", {
      alias: "sm",
      config: { type: "bitwarden", accessToken: ACCESS_TOKEN },
    }),
  ]) {
    assert.equal(again.status, 409, JSON.stringify(again.data));
    assert.equal(again.data.error, "vault_connection_alias_exists");
  }
  assert.deepEqual(bws.requests, []);
});

test("a rejected token leaves no link; a good one creates the project", async (t) => {
  const f = await broker(t);
  const save = () =>
    f.dashboard("/api/user/vault-connections", {
      alias: "sm",
      config: { type: "bitwarden", accessToken: ACCESS_TOKEN },
    });
  bitwarden(t, { refuse: "sign-in" });
  const refused = await save();
  assert.equal(refused.data.error, "bitwarden_token_rejected");
  assert.equal(await f.links(), 0);
  const bws = bitwarden(t);
  assert.equal((await save()).status, 200);
  assert.equal(await f.links(), 1);
  assert.deepEqual(bws.names(), ["agentsecret"]);
});

test("the owner lists saved keys by name, and CI rules only for this account", async (t) => {
  const f = await broker(t);
  bitwarden(t);
  const linked = await f.dashboard("/api/user/vault-connections", {
    alias: "sm",
    config: { type: "bitwarden", accessToken: ACCESS_TOKEN },
  });
  const connectionId = linked.data.connection.id;
  const value = "synthetic-listed-value-4411";
  const saved = await f.dashboard("/api/user/secrets/save", {
    connectionId,
    operationId: "save_" + "a".repeat(32),
    title: "DEPLOY_TOKEN",
    value,
  });
  assert.equal(saved.status, 200, JSON.stringify(saved.data));
  const rule = (tenant, aliases) => ({
    tenant,
    aliases,
    scopes: ["secrets:proxy"],
    ref: "refs/heads/main",
    repositoryId: "100000001",
    jobWorkflowRef:
      "example/tools/.github/workflows/check.yml@" + "b".repeat(40),
  });
  f.env.WORKLOAD_TRUST = JSON.stringify([
    rule("default", ["DEPLOY_TOKEN"]),
    rule("acc_someone_else_000000000000", ["NOT_MINE"]),
  ]);

  const listed = await f.dashboard("/api/user/keys");
  assert.equal(listed.status, 200, JSON.stringify(listed.data));
  const [key, ...rest] = listed.data.keys;
  assert.equal(rest.length, 0);
  assert.equal(key.name, "DEPLOY_TOKEN");
  assert.equal(key.connectionId, connectionId);
  assert.equal(key.reference, saved.data.reference);
  assert.ok(Math.abs(key.savedAt - Math.floor(Date.now() / 1000)) <= 5);
  assert.deepEqual(listed.data.ci, [
    {
      alias: "DEPLOY_TOKEN",
      workflow: "example/tools/.github/workflows/check.yml",
      ref: "refs/heads/main",
      proxy: true,
      release: false,
    },
  ]);
  const text = JSON.stringify(listed.data);
  assert.ok(!text.includes(value));
  assert.ok(!text.includes(ACCESS_TOKEN));
  assert.equal((await f.request("/api/user/keys")).status, 401);

  // A disconnected vault's keys are no longer listed.
  await f.request("/api/user/vault-connections?id=" + connectionId, {
    method: "DELETE",
    headers: { Cookie: f.cookie, Origin: origin },
  });
  assert.deepEqual((await f.dashboard("/api/user/keys")).data.keys, []);
});
