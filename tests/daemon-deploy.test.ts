import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  realpathSync,
  symlinkSync,
  writeFileSync,
  renameSync,
  truncateSync,
  linkSync,
} from "node:fs";
import { once } from "node:events";
import { createServer } from "node:net";
import { deploy } from "../cli/daemon/client";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { entryPage } from "./daemon-helpers";
import { fixture, version, ok, echoed, token, value } from "./worker-fixture";
import type { WorkerDeploy } from "../cli/daemon/worker";

const commit = "f".repeat(40);
const source = "\ufeff// original é\r\nthrow new Error('must never run');\n";
const digest = createHash("sha256").update(source).digest("hex");
const next = "22222222-2222-4222-8222-222222222222";
const db = {
  name: "DB",
  type: "d1",
  id: "33333333-3333-4333-8333-333333333333",
};
const secret = { name: "API", type: "secret_text" };
const rollout = {
  strategy: "percentage",
  versions: [{ version_id: next, percentage: 100 }],
};
const deployed = { result: "deployed", versionId: next };
const runtime = { compatibility_date: "2024-02-29" };

async function setup(t: TestContext) {
  const w = await fixture(t, "deploy");
  const { r, state, target } = w;
  const { binding, secretId, ...pin } = target;
  const config: WorkerDeploy = { ...pin, environment: "isolated-test" };
  const folder = join(realpathSync(r.folder), "bundle");
  mkdirSync(folder);
  const file = join(folder, "worker.js");
  writeFileSync(file, source);
  const input = {
    command: "worker.deploy",
    ticket: w.request.ticket,
    worker: target.worker,
    folder,
    commit,
  };
  const request = (patch = {}) => r.daemon.command({ ...input, ...patch });
  state.bindings = [];
  state.runtime = runtime;
  const upload = () =>
    ok({
      id: next,
      resources: { bindings: state.bindings, script_runtime: state.runtime },
    });
  const activate = () =>
    ok({ ...rollout, id: "44444444-4444-4444-8444-444444444444" });
  state.post = async (path) => {
    if (path === "/versions") {
      state.latest = next;
      return upload();
    }
    if (path === "/deployments") return activate();
    throw new Error(echoed);
  };
  const posts = () => w.calls.filter(([, q]) => q.method === "POST");
  r.options.workerDeploy = () => config;
  r.restart();
  return { ...w, config, folder, file, request, posts, upload, activate };
}

test("the switch is independent, default off, single-target and closed to caller metadata", async (t) => {
  const w = await setup(t);
  for (const fields of [
    { worker: "elsewhere" },
    { commit: "main" },
    { commit: [] },
    { digest },
    { verifyBuild: true },
    { environment: "isolated-test" },
    { metadata: { bindings: [db] } },
    { bindings: [db] },
    { file: "../other" },
    { url: echoed },
    { source: value },
  ])
    assert.equal(await w.request(fields), "deploy_invalid");
  w.r.options.workerDeploy = undefined;
  w.r.restart();
  assert.equal(await w.request(), "deploy_disabled");
  assert.equal(w.calls.length, 0);
  assert.equal(w.fake.requests.length, 0);
  for (const change of [
    { scope: "admin" },
    { worker: "another" },
    { environment: "dev" },
    { bypass: true },
  ]) {
    w.r.options.workerDeploy = () =>
      ({ ...w.config, ...change }) as WorkerDeploy;
    assert.throws(w.r.restart, /worker_config_invalid/);
  }
});

test("only one bounded regular module under an absolute symlink-free path", async (t) => {
  const w = await setup(t);
  const { folder, file } = w;
  const outside = folder + "-other";
  const link = folder + "-link";
  symlinkSync(folder, link);
  for (const path of [
    link,
    link + "/../bundle",
    folder + "/../bundle",
    "bundle",
  ])
    assert.equal(await w.request({ folder: path }), "deploy_refused");
  writeFileSync(file, Buffer.from([255]));
  assert.equal(await w.request(), "deploy_refused");
  truncateSync(file, 3 * 1024 * 1024 + 1);
  assert.equal(await w.request(), "deploy_refused");
  writeFileSync(file, source);
  renameSync(file, outside);
  symlinkSync(outside, file);
  assert.equal(await w.request(), "deploy_refused");
  renameSync(file, folder + "-s");
  linkSync(outside, file);
  assert.equal(await w.request(), "deploy_refused");
  renameSync(file, folder + "-h");
  writeFileSync(file, source);
  writeFileSync(join(folder, "metadata.json"), "{}");
  assert.equal(await w.request(), "deploy_refused");
  assert.equal(w.calls.length, 0);
});

test("production, secrets and privileged bindings fail closed without an independent build", async (t) => {
  const w = await setup(t);
  w.config.environment = "production";
  w.r.restart();
  assert.equal(await w.request(), "independent_build_unavailable");
  w.config.environment = "isolated-test";
  w.r.restart();
  w.state.bindings = [db];
  assert.equal(await w.request(), "independent_build_unavailable");
  w.state.secrets = w.state.bindings = [secret];
  assert.equal(await w.request(), "independent_build_unavailable");
  w.r.options.verifyBuild = async () => {
    throw new Error(echoed);
  };
  w.r.restart();
  assert.equal(await w.request(), "independent_build_unavailable");
  assert.deepEqual(await w.view(), { error: "request_unknown" });
  assert.equal(w.posts().length, 0);
  w.clean();
});

test("a binding-free isolated Worker must pass a configured verifier", async (t) => {
  const w = await setup(t);
  w.r.options.verifyBuild = async () => undefined;
  w.r.restart();
  const receipt = w.request();
  assert.deepEqual(await w.view(), { error: "request_unknown" });
  assert.equal(await receipt, "independent_build_unavailable");
});

test("refuse a paged secret list even when the first page matches", async (t) => {
  const w = await setup(t);
  w.state.secretPage = { page: 1, total_pages: 2 };
  const receipt = w.request();
  assert.deepEqual(await w.view(), { error: "request_unknown" });
  assert.equal(await receipt, "deploy_refused");
});

test("deploy requires a valid compatibility date and no other runtime settings", async (t) => {
  const w = await setup(t);
  for (const settings of [
    undefined,
    {},
    { compatibility_date: "2025-02-29" },
    { ...runtime, compatibility_flags: ["nodejs_compat"] },
    { ...runtime, limits: { cpu_ms: 10 } },
    { ...runtime, exports: {} },
    { ...runtime, migration_tag: "v1" },
    { ...runtime, unknown: false },
  ]) {
    w.state.runtime = settings;
    const receipt = w.request();
    assert.deepEqual(await w.view(), { error: "request_unknown" });
    assert.equal(await receipt, "deploy_refused");
  }
});

test("independent build must match the full commit and original bytes, even during approval", async (t) => {
  const w = await setup(t);
  const proof = { digest, commit: "0".repeat(40) };
  w.config.environment = "production";
  w.r.options.verifyBuild = async () => proof;
  w.r.restart();
  assert.equal(await w.request(), "independent_build_mismatch");
  proof.commit = commit;
  const receipt = w.request();
  const signed = await w.sign();
  proof.digest = "a".repeat(64);
  await w.post(signed);
  assert.equal(await receipt, "independent_build_mismatch");
  assert.equal(w.posts().length, 0);
});

test("page and passkey cover targets and secrets, multipart contains exactly the approved bytes", async (t) => {
  const w = await setup(t);
  const kv = { type: "kv_namespace", name: "KV", namespace_id: "b".repeat(32) };
  const bucket = {
    type: "r2_bucket",
    name: "BUCKET",
    bucket_name: "test-bucket",
  };
  w.state.bindings = [kv, db, secret, bucket];
  w.state.secrets = [secret];
  const { account, worker } = w.config;
  w.config.environment = "production";
  const requests: unknown[] = [];
  w.r.options.verifyBuild = async (args) => {
    requests.push(args);
    return { commit, digest };
  };
  w.r.restart();
  const receipt = w.request();
  const page = await entryPage(w.r, w.path);
  const text = page.nodes.text.textContent;
  for (const part of [
    account,
    worker,
    version,
    commit,
    digest,
    "API (secret_text)",
    "Existing secrets: API",
    "compatibility date " + runtime.compatibility_date,
    "Static assets are not kept.",
    "DB (d1) -> " + db.id,
    "KV (kv_namespace) -> " + kv.namespace_id,
    "BUCKET (r2_bucket) -> test-bucket",
    "100%",
    "production",
  ])
    assert.ok(text.includes(part), part);
  for (const hidden of [source, token, value, echoed])
    assert.ok(!text.includes(hidden));
  w.state.onRead = async () => writeFileSync(w.file, "// replacement");
  await page.nodes.go.onclick();
  assert.deepEqual(await receipt, deployed);
  assert.deepEqual(page.reply(), deployed);
  assert.deepEqual(requests, Array(2).fill({ account, worker, commit }));
  const reads = [
    "/deployments",
    "/versions",
    "/versions/" + version,
    "/secrets",
  ];
  assert.deepEqual(
    w.calls.map(([url]) => url),
    [
      ...reads,
      ...reads,
      "/versions",
      "/versions",
      "/deployments",
      "/deployments",
    ].map((path) => w.base + path),
  );
  for (const [, q] of w.calls)
    assert.equal(q.headers.Authorization, "Bearer " + token);
  const upload = w.posts()[0]![1];
  const form = await new Response(upload.body, {
    headers: { "Content-Type": upload.headers["Content-Type"]! },
  }).formData();
  assert.deepEqual([...form.keys()], ["metadata", "worker.js"]);
  assert.deepEqual(JSON.parse(String(form.get("metadata"))), {
    main_module: "worker.js",
    compatibility_date: runtime.compatibility_date,
    bindings: [bucket, db, kv],
    keep_bindings: ["secret_text"],
  });
  const module = form.get("worker.js") as File;
  assert.equal(module.type, "application/javascript+module");
  assert.deepEqual(
    Buffer.from(await module.arrayBuffer()),
    Buffer.from(source),
  );
  const post = w.posts()[1]![1];
  assert.equal(post.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(post.body!), rollout);
  const audit = (await w.r.daemon.command({ command: "audit" })) as any[];
  assert.deepEqual(Object.keys(audit.at(-1)).sort(), [
    "at",
    "event",
    "request",
    "result",
  ]);
  assert.equal(audit.at(-1).event, "worker_deploy");
  assert.equal(audit.at(-1).result, "deployed");
  assert.ok(!JSON.stringify(audit).includes(commit));
  w.clean(page.reply(), audit);
});

for (const scenario of [
  "secret list",
  "unknown binding",
  "extra field",
  "changed target",
  "changed runtime",
  "new binding",
  "live version",
  "expiry",
  "edited text",
  "redirect",
  "token revision",
]) {
  test("no upload after " + scenario, async (t) => {
    const w = await setup(t);
    w.state.bindings = [db];
    w.r.options.verifyBuild = async () => ({ commit, digest });
    w.r.restart();
    const receipt = w.request();
    const signed = await w.sign();
    if (scenario === "secret list") w.state.secrets = [secret];
    if (scenario === "unknown binding")
      w.state.bindings = [{ type: "mystery", name: "DB" }];
    if (scenario === "extra field") w.state.bindings = [{ ...db, text: value }];
    if (scenario === "changed target") w.state.bindings = [{ ...db, id: next }];
    if (scenario === "changed runtime")
      w.state.runtime = { compatibility_date: "2025-01-01" };
    if (scenario === "new binding")
      w.state.bindings = [db, { ...db, name: "SECOND" }];
    if (scenario === "live version") w.state.live = w.state.latest = next;
    if (scenario === "expiry") w.r.clock.value += 300000;
    if (scenario === "edited text")
      signed.text = signed.text.replace(digest, "x");
    if (scenario === "redirect") w.state.status = 302;
    if (scenario === "token revision")
      w.auth.revisionDate = "2022-01-01T00:00:00.000Z";
    const reply = await w.post(signed);
    assert.match(
      String(await receipt),
      /^(deploy_refused|deploy_invalid|request_expired)$/,
    );
    assert.equal(w.posts().length, 0);
    w.clean(reply);
  });
}

for (const scenario of [
  "redirect",
  "partial",
  "timeout",
  "extra binding",
  "changed runtime",
  "live race",
  "cancel",
  "expiry",
  "success",
]) {
  test(
    "one approval holds the deposit lock across staging: " + scenario,
    async (t) => {
      const w = await setup(t);
      w.state.post = async () => {
        if (scenario === "timeout") throw new Error(token);
        if (scenario === "redirect") return { status: 307, body: echoed };
        if (scenario === "partial") return ok({ id: next });
        w.state.latest = next;
        if (scenario === "extra binding") w.state.bindings = [db];
        if (scenario === "changed runtime")
          w.state.runtime = { compatibility_date: "2025-01-01" };
        if (scenario === "live race") w.state.live = next;
        if (scenario === "expiry") w.r.clock.tick = w.r.clock.value + 300000;
        if (scenario === "cancel") await w.post({ cancel: true });
        return w.posts().length === 1 ? w.upload() : w.activate();
      };
      const receipt = w.request();
      const signed = await w.sign();
      const original = w.state.post;
      const entered = Promise.withResolvers<void>();
      const proceed = Promise.withResolvers<void>();
      w.state.post = async (path) => {
        entered.resolve();
        await proceed.promise;
        return original(path);
      };
      const reply = w.post(signed);
      await entered.promise;
      assert.equal(await w.start(), "worker_busy");
      assert.equal(await w.request(), "worker_busy");
      assert.deepEqual(await w.post(signed), { result: "request_unknown" });
      proceed.resolve();
      const success = scenario === "success";
      const result = await receipt;
      assert.deepEqual(result, success ? deployed : "outcome_unknown");
      assert.deepEqual(await reply, success ? deployed : { result });
      assert.deepEqual(await w.post(signed), { error: "request_unknown" });
      assert.equal(w.posts().length, success ? 2 : 1);
      w.clean(result);
    },
  );
}

for (const scenario of [
  "timeout",
  "partial",
  "redirect",
  "split",
  "wrong version",
  "errors",
]) {
  test("no retry or leak on deployment " + scenario, async (t) => {
    const w = await setup(t);
    const send = w.state.post;
    w.state.post = async (path) => {
      if (path === "/versions") return send(path);
      if (scenario === "timeout") throw new Error(echoed);
      if (scenario === "redirect") return { status: 307, body: token };
      if (scenario === "partial") return ok({ id: next });
      if (scenario === "errors")
        return {
          status: 200,
          body: JSON.stringify({
            success: true,
            errors: [token],
            result: { ...rollout, id: next },
          }),
        };
      return ok({
        ...rollout,
        id: next,
        versions: [
          {
            version_id: scenario === "split" ? next : version,
            percentage: scenario === "split" ? 90 : 100,
          },
        ],
      });
    };
    const receipt = w.request();
    const reply = await w.post(await w.sign());
    assert.equal(await receipt, "outcome_unknown");
    assert.deepEqual(reply, { result: "outcome_unknown" });
    assert.equal(w.posts().length, 2);
    w.clean(reply);
  });
}

test("same ticket cannot reuse an earlier passkey assertion", async (t) => {
  const w = await setup(t);
  const first = w.request();
  const signed = await w.sign();
  await w.post({ cancel: true });
  assert.equal(await first, "cancelled");
  const second = w.request();
  const fresh = await w.sign();
  assert.notEqual(signed.text, fresh.text);
  await w.post({ ...signed, text: fresh.text });
  assert.equal(await second, "deploy_refused");
  assert.equal(w.posts().length, 0);
});

test("CLI waits on the local socket and prints only the confirmed receipt", async (t) => {
  const w = await setup(t);
  w.r.options.workerDeposit = undefined;
  w.r.restart();
  assert.equal(await w.start(), "deposit_disabled");
  const path = join(w.r.folder, "control");
  const server = createServer(w.r.daemon.control);
  t.after(() => server.close());
  server.listen(path);
  await once(server, "listening");
  const output: string[] = [];
  const link = Promise.withResolvers<string>();
  t.mock.method(console, "error", (s: string) => link.resolve(s));
  t.mock.method(console, "log", (s: string) => output.push(s));
  const args = [
    "--worker",
    w.target.worker,
    "--commit",
    commit,
    "--folder",
    w.folder,
  ];
  await assert.rejects(
    deploy([...args, "--metadata", echoed], path),
    /deploy_invalid/,
  );
  const done = deploy(args, path);
  const url = new URL((await link.promise).split(" ").at(-1)!);
  assert.equal(url.origin, w.r.origin);
  assert.match(url.pathname, /^\/deploy\/[a-f0-9]{32}$/);
  const page = await entryPage(w.r, url.pathname);
  assert.deepEqual(output, []);
  await page.nodes.go.onclick();
  await done;
  assert.deepEqual(output, [JSON.stringify(deployed)]);
  w.clean(output);
});
