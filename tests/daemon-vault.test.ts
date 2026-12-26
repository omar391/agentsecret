import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { VaultApi, openValue } from "../cli/daemon/vault-api";
import { inHistory, updateSecret, type Transport } from "../protocol/bitwarden";
// @ts-expect-error plain JavaScript fixture
import { ACCESS_TOKEN, fakeBitwarden } from "./bitwarden-fake.mjs";
import { rig, SECRET_ID, KEY } from "./daemon-helpers";

async function setup(t: TestContext) {
  const r = await rig();
  t.after(() => r.close());
  const fake = fakeBitwarden({ secretId: SECRET_ID, names: ["project"] });
  const record = fake.seed("title", "old value", "notes");
  const tokenFile = join(r.options.configDir, "bws-token");
  writeFileSync(tokenFile, ACCESS_TOKEN);
  const options = {
    tokenFile,
    server: "https://test.example",
    tick: r.options.tick!,
    fetch: fake.fetch as Transport,
  };
  return { r, fake, record, options, api: new VaultApi(options) };
}

test("details are fresh and PUT preserves the ciphertext and the project", async (t) => {
  const { fake, record, api } = await setup(t);
  const { key, note, projectIds, revisionDate } = record;
  const next = "\ufeff two lines\n世界 ";
  await api.readDetails(SECRET_ID, async (secret, session, transport) => {
    assert.equal(secret.name, "title");
    assert.equal(secret.value, "old value");
    assert.equal(await inHistory(transport, session, secret), true);
    assert.equal(secret.write, true);
    await updateSecret(transport, session, secret, next, () =>
      api.reserveRead(),
    );
  });
  await api.readDetails(SECRET_ID, async (secret) => {
    assert.equal(secret.value, next);
    assert.deepEqual(
      [secret.key, secret.note, secret.projectIds],
      [key, note, projectIds],
    );
    assert.notEqual(secret.revisionDate, revisionDate);
  });
  const put = fake.requests.find(
    (request: { method: string }) => request.method === "PUT",
  );
  assert.equal(put.url, "https://test.example/api/secrets/" + SECRET_ID);
  const body = JSON.parse(put.body);
  assert.deepEqual(body, {
    key,
    note,
    value: record.value,
    projectIds,
    valueChanged: true,
  });
  delete body.projectIds;
  await fake.fetch(put.url, { method: "PUT", body: JSON.stringify(body) });
  assert.deepEqual(record.projectIds, []);
});

test("attack: details reject a different secret or organization, block redirects and bound failed reads", async (t) => {
  const { r, options, fake } = await setup(t);
  let wrong = "id";
  const api = new VaultApi({
    ...options,
    fetch: async (url, init) => {
      assert.equal(init.redirect, "error");
      assert.ok(init.signal);
      const response = await fake.fetch(url, init);
      if (!url.endsWith(SECRET_ID) || !wrong) return response;
      return Response.json({ ...(await response.json()), [wrong]: "other" });
    },
  });
  const read = () => api.readDetails(SECRET_ID, async (secret) => secret.name);
  const first = read();
  await assert.rejects(read(), /vault_busy/);
  await assert.rejects(first, /vault_reply_invalid/);
  wrong = "organizationId";
  for (let i = 1; i < 10; i++)
    await assert.rejects(read(), /vault_reply_invalid/);
  wrong = "";
  await assert.rejects(read(), /too_many_requests/);
  r.clock.value += 60_000;
  assert.equal(await read(), "title");
  const insecure = new VaultApi({ ...options, server: "http://example.com" });
  const before = fake.requests.length;
  await assert.rejects(
    insecure.readDetails(SECRET_ID, async () => {}),
    /vault_unavailable/,
  );
  assert.equal(fake.requests.length, before);
});

test("open values are bounded by UTF-8 bytes and exclude AI keys even in JSON", () => {
  for (const bad of ["", "\0", "\ud800", "é".repeat(4097), null, 42])
    assert.throws(() => openValue(bad), /secret_value_unusable/);
  for (const bad of [KEY, JSON.stringify({ key: KEY }), "sk-" + "a".repeat(16)])
    assert.throws(() => openValue(bad), /secret_looks_like_ai_key/);
  for (const good of [" ", "é".repeat(4096), "x" + KEY, "\n"])
    assert.equal(openValue(good), good);
});
