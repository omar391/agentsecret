import { test } from "node:test";
import assert from "node:assert/strict";
import { unit } from "./unit-helpers.mjs";
import { ACCESS_TOKEN, fakeBitwarden } from "./bitwarden-fake.mjs";

const config = { type: "bitwarden", accessToken: ACCESS_TOKEN };
function use(t, options) {
  const bws = fakeBitwarden(options);
  t.mock.method(globalThis, "fetch", bws.fetch);
  return bws;
}
const writes = (bws) =>
  bws.requests.filter(
    (request) =>
      request.method !== "GET" && !request.url.endsWith("/connect/token"),
  );
const refused = (code, status) => (error) =>
  error.code === code && error.status === status && error.message === code;

test("connecting with no project creates one called agentsecret, its name encrypted", async (t) => {
  const bws = use(t);
  await unit.prepareBitwardenProject(config);
  assert.deepEqual(bws.names(), ["agentsecret"]);
  const [create] = writes(bws);
  assert.match(create.url, /\/organizations\/[0-9a-f-]{36}\/projects$/);
  assert.deepEqual(Object.keys(JSON.parse(create.body)), ["name"]);
  assert.match(JSON.parse(create.body).name, /^2\./);
});

test("connecting changes nothing when there is a project, read-only or not", async (t) => {
  for (const options of [
    { names: ["ci"], write: false },
    { names: ["ci", "web"] },
    { names: ["ci", "agentsecret"] },
  ]) {
    const bws = use(t, options);
    await unit.prepareBitwardenProject(config);
    assert.deepEqual(writes(bws), []);
  }
});

test("new secrets go to the only project, or the only one called agentsecret", async (t) => {
  for (const [names, chosen] of [
    [["ci"], 0],
    [["ci", "agentsecret"], 1],
    [["ci", "agentsecret", "agentsecret"], 1], // the oldest of that name
    [[], 0], // an older connection that has no project yet
  ]) {
    const bws = use(t, { names });
    const saved = await unit.createBitwardenSecret(config, "title", "value-1");
    assert.equal(saved.verified, true);
    assert.deepEqual(bws.secrets[0].projectIds, [bws.projects[chosen].id]);
  }
  const bws = use(t, { names: ["ci", "web"] });
  await assert.rejects(
    unit.createBitwardenSecret(config, "title", "value-1"),
    refused("bitwarden_project_ambiguous", 409),
  );
  assert.deepEqual(writes(bws), []);
});

test("projects of the same age are told apart by ID", async (t) => {
  const bws = use(t, { names: ["agentsecret", "agentsecret"] });
  for (const project of bws.projects)
    project.creationDate = "2026-01-01T00:00:00Z";
  const [first] = bws.projects.map((project) => project.id).sort();
  bws.projects.sort((a, b) => b.id.localeCompare(a.id));
  await unit.createBitwardenSecret(config, "title", "value-1");
  assert.deepEqual(bws.secrets[0].projectIds, [first]);
});

test("two connections at the same moment delete nothing and agree on the oldest", async (t) => {
  const bws = use(t, { raceFirstLists: true });
  await Promise.all([
    unit.prepareBitwardenProject(config),
    unit.prepareBitwardenProject(config),
  ]);
  assert.deepEqual(bws.names(), ["agentsecret", "agentsecret"]);
  assert.equal(
    bws.requests.some((request) => request.url.includes("delete")),
    false,
  );
  const oldest = bws.projects[0].id;
  await unit.createBitwardenSecret(config, "title", "value-1");
  assert.deepEqual(bws.secrets[0].projectIds, [oldest]);
});

test("a project list without its data creates nothing", async (t) => {
  const bws = use(t, { noData: true });
  await assert.rejects(
    unit.createBitwardenSecret(config, "title", "value-1"),
    refused("invalid_bitwarden_response", 502),
  );
  await unit.prepareBitwardenProject(config);
  assert.deepEqual(writes(bws), []);
});

test("a bad token refuses the connection with a plain code", async (t) => {
  for (const status of [400, 401]) {
    const bws = use(t, { refuse: "sign-in", status });
    await assert.rejects(
      unit.prepareBitwardenProject(config),
      refused("bitwarden_token_rejected", 400),
    );
    assert.deepEqual(writes(bws), []);
  }
  const bws = use(t);
  const [head] = ACCESS_TOKEN.split(":");
  for (const [accessToken, code] of [
    ["0.cut-short", "invalid_bitwarden_configuration"],
    [`${head}:AAAAAAAA`, "invalid_bitwarden_seed"], // a truncated seed
    [`${head}:not!base64`, "invalid_encoding"],
  ])
    await assert.rejects(
      unit.prepareBitwardenProject({ ...config, accessToken }),
      refused(code, 400),
    );
  // Not an access token at all: stored as before, and no provider is asked.
  await unit.prepareBitwardenProject({
    ...config,
    accessToken: "synthetic-placeholder-token",
  });
  assert.deepEqual(bws.requests, []);
});

test("an outage or a refused project does not stop the connection; the first write says why", async (t) => {
  for (const options of [
    { down: true },
    { refuse: "sign-in", status: 503 },
    { refuse: "sign-in", status: 429 },
    { refuse: "project" },
  ]) {
    const bws = use(t, options);
    await unit.prepareBitwardenProject(config);
    assert.deepEqual(bws.projects, []);
  }
  use(t, { refuse: "project" });
  await assert.rejects(
    unit.createBitwardenSecret(config, "title", "value-1"),
    refused("bitwarden_project_create_rejected", 502),
  );
});
