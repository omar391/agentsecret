import assert from "node:assert/strict";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { savePasskey } from "../cli/daemon/enrolment";
import { deposit } from "../cli/daemon/client";
import { SecretClasses } from "../cli/daemon/classes";
import {
  REQUEST,
  SECRET_ID,
  OTHER_SECRET_ID,
  SoftwarePasskey,
  KEY,
} from "./daemon-helpers";
import { fixture, value, token, echoed, version } from "./worker-fixture";

test("only one root-selected live destination, never terminal or socket data", async (t) => {
  const w = await fixture(t);
  for (const args of [
    ["--value", value],
    ["--stdin"],
    [value],
    ["--file", "file"],
    ["--source", "new", "--source", "new"],
  ])
    await assert.rejects(deposit(args), /deposit_invalid|one_secret_only/);
  for (const change of [
    { value },
    { url: "https://example.invalid" },
    { worker: "../scripts" },
    { binding: "OTHER" },
    { source: OTHER_SECRET_ID },
    { source: "other" },
    { mode: "staged" },
    { source: [SECRET_ID] },
    { secrets: [] },
    { workerDeposit: true },
  ]) {
    assert.match(
      String(await w.start(change)),
      /^(deposit_invalid|live_only|one_secret_only)$/,
    );
  }
  const { r } = w;
  r.options.workerDeposit = undefined;
  r.restart();
  assert.equal(await w.start(), "deposit_disabled");
  assert.equal(w.fake.requests.length, 0);
  for (const secretId of [SECRET_ID, OTHER_SECRET_ID])
    await assert.rejects(
      r.daemon.grants.propose({
        ...REQUEST,
        fields: { provider: "openai", secretId },
      }),
      /secret_class_conflict/,
    );
  assert.equal(w.calls.length, 0);
});

test("disabled deposit floods preserve earlier audit entries", async (t) => {
  const w = await fixture(t);
  w.r.options.workerDeposit = undefined;
  w.r.restart();
  const audit = () => w.r.daemon.command({ command: "audit" });
  const before = (await audit()) as unknown[];
  for (let i = 0; i < 250; i++)
    assert.equal(await w.start(), "deposit_disabled");
  const after = (await audit()) as unknown[];
  assert.deepEqual(after.slice(0, before.length), before);
  assert.equal(after.length, before.length + 20);
  assert.equal(w.calls.length, 0);
});

test("config rejects unknown or broad rights, obsolete pins, path tricks and class changes", async (t) => {
  const { r, target } = await fixture(t);
  for (const change of [
    { scope: "admin" },
    { scope: undefined },
    { worker: "other/../test" },
    { version },
    { account: "a/../" },
    { secretId: OTHER_SECRET_ID },
    { bindings: ["OLD"] },
    { tokenId: SECRET_ID, secretId: undefined },
    { url: "elsewhere" },
  ]) {
    r.options.workerDeposit = () => ({ ...target, ...change });
    assert.throws(r.restart, /worker_config_invalid|secret_class_conflict/);
  }
  const classes = new SecretClasses(r.options.stateDir);
  assert.throws(
    () => classes.claim(OTHER_SECRET_ID, "deposit"),
    /secret_class_conflict/,
  );
  assert.throws(
    () => classes.claim(SECRET_ID, "proxy"),
    /secret_class_conflict/,
  );
});

test("stored source shows sorted mixed bindings, reads twice and sends one live PUT", async (t) => {
  const w = await fixture(t);
  const db = { name: "DB", type: "d1", id: "synthetic-db-id" };
  const plain = { name: "LABEL", type: "plain_text", text: echoed };
  const old = { name: "OLD", type: "secret_text" };
  w.state.bindings = [old, plain, db];
  const receipt = w.start();
  const page = await w.view();
  for (const hidden of [echoed, db.id])
    assert.ok(!JSON.stringify(page).includes(hidden));
  const signed = await w.sign();
  const { text } = signed;
  for (const part of [
    "test source",
    SECRET_ID,
    "TARGET (secret_text)",
    w.target.account,
    w.target.worker,
    "default (live)",
    version,
    "  DB (d1)\n  LABEL (plain_text)\n  OLD (secret_text)\nOther binding details are not shown.",
    "deploy a new version immediately",
    "Use: one time",
    new Date(w.r.clock.value + 300000).toISOString(),
  ])
    assert.ok(text.includes(part), part);
  for (const secret of [value, token, echoed])
    assert.ok(!text.includes(secret));
  assert.match(text, /Request: [a-f0-9]{32}$/);
  w.state.bindings = [
    db,
    old,
    { text: echoed, type: "plain_text", name: "LABEL" },
  ];
  const reply = await w.post(signed);
  assert.deepEqual(reply, { result: "stored" });
  assert.equal(await receipt, "stored");
  assert.deepEqual(await w.post(signed), { error: "request_unknown" });
  const paths = ["/deployments", "/versions", "/versions/" + version];
  assert.deepEqual(
    w.calls.map(([url]) => url),
    [...paths, ...paths, "/secrets"].map((p) => w.base + p),
  );
  for (const [, init] of w.calls)
    assert.equal(init.headers.Authorization, "Bearer " + token);
  assert.deepEqual(JSON.parse(w.writes()[0]![1].body!), {
    name: "TARGET",
    type: "secret_text",
    text: value,
  });
  assert.equal(
    w.fake.requests.filter((q: { url: string }) => q.url.includes("/secrets/"))
      .length,
    4,
  );
  const audit = (await w.r.daemon.command({ command: "audit" })) as Record<
    string,
    string
  >[];
  assert.deepEqual(Object.keys(audit.at(-1)!).sort(), [
    "at",
    "event",
    "request",
    "result",
  ]);
  w.clean(reply, audit);
});

test("each deposit pins the current version without a restart or config edit", async (t) => {
  const w = await fixture(t);
  w.state.bindings = [];
  for (const live of [version, "22222222-2222-4222-8222-222222222222"]) {
    w.state.live = w.state.latest = live;
    const receipt = w.start();
    const signed = await w.sign();
    assert.ok(signed.text.includes("Version: " + live));
    assert.deepEqual(await w.post(signed), { result: "stored" });
    assert.equal(await receipt, "stored");
    w.state.bindings = [{ name: "TARGET", type: "secret_text" }];
  }
  assert.equal(w.writes().length, 2);
});

test("the served page masks, freezes, signs and clears the entered value", async (t) => {
  const w = await fixture(t);
  const receipt = w.start({ source: "new" });
  assert.match(
    (await w.get(w.path)).body,
    /type="password" autocomplete="off"/,
  );
  const nodes: Record<string, any> = { value: {} };
  const page = await w.view();
  assert.equal(page.enter, true);
  let shown = "";
  const script = (await w.get("/page.js")).body;
  await runInNewContext(script, {
    location: { pathname: w.path, hostname: new URL(w.r.origin).hostname },
    document: { getElementById: (id: string) => (nodes[id] ??= {}) },
    fetch: async (path: string, init?: RequestInit) => ({
      json: () => (init ? w.post(JSON.parse(String(init.body))) : page),
    }),
    navigator: {
      credentials: {
        get: async ({ publicKey }: any) => {
          shown = nodes.text.textContent;
          assert.equal(nodes.value.value, "");
          const proof = w.r.passkey.sign(
            { id: "", text: shown },
            {
              origin: w.r.origin,
              challenge: Buffer.from(publicKey.challenge).toString("base64url"),
            },
          );
          const bytes = (s: string) => Buffer.from(s, "base64url");
          return {
            id: proof.credentialId,
            response: {
              authenticatorData: bytes(proof.authenticatorData),
              clientDataJSON: bytes(proof.clientDataJSON),
              signature: bytes(proof.signature),
            },
          };
        },
      },
    },
    atob,
    btoa,
    crypto,
    TextEncoder,
  });
  assert.equal(nodes.entry.hidden, false);
  nodes.value.value = value;
  await nodes.go.onclick();
  assert.equal(nodes.say.textContent, "stored");
  assert.equal(shown, page.text);
  assert.equal(await receipt, "stored");
  assert.equal(JSON.parse(w.writes()[0]![1].body!).text, value);
  w.clean(nodes.say.textContent);
});

for (const [reason, change] of Object.entries({
  unreadable: { bindings: null },
  name: { bindings: [{ name: "BAD\nNAME", type: "secret_text" }] },
  type: { bindings: [{ name: "OLD", type: "bad type" }] },
  duplicate: { bindings: Array(2).fill({ name: "OLD", type: "secret_text" }) },
  destination: { bindings: [{ name: "TARGET", type: "d1", id: echoed }] },
  version: { live: "?foo", latest: "?foo" },
  redirect: { status: 302 },
  denial: { status: 403 },
  staged: { latest: SECRET_ID },
  build: { live: SECRET_ID },
  split: { percent: 50 },
}))
  test("refuse " + reason + " at preparation and recheck", async (t) => {
    const w = await fixture(t);
    const receipt = w.start();
    const signed = await w.sign();
    Object.assign(w.state, change);
    const reply = await w.post(signed);
    assert.equal(await receipt, "deposit_refused");
    assert.equal(await w.start(), "deposit_refused");
    assert.equal(w.writes().length, 0);
    w.clean(reply);
  });

for (const reason of [
  "live version",
  "plain text",
  "nested binding",
  "edit",
  "revision",
  "inconsistent",
  "token",
  "passkey",
  "target",
  "cancel",
  "expiry",
  "signature",
  "extra",
  "entry",
  "AI",
  "same token",
]) {
  test("approval cannot survive " + reason, async (t) => {
    const w = await fixture(t);
    const plain = { name: "LABEL", type: "plain_text", text: echoed };
    const other = { name: "OTHER", type: "custom", config: { id: 1 } };
    w.state.bindings = [plain, other];
    const entry =
      reason === "entry"
        ? value
        : reason === "AI"
          ? KEY
          : reason === "same token"
            ? token
            : undefined;
    const receipt = w.start(entry ? { source: "new" } : {});
    const proof = await w.sign(entry);
    switch (reason) {
      case "live version":
        w.state.live = w.state.latest = "22222222-2222-4222-8222-222222222222";
        break;
      case "plain text":
        plain.text = "changed";
        break;
      case "nested binding":
        other.config.id++;
        break;
      case "edit":
        proof.text += "!";
        break;
      case "inconsistent": {
        const revision = w.data.revisionDate;
        w.fake.edit(w.data, "different");
        w.data.revisionDate = revision;
        break;
      }
      case "revision":
        w.fake.edit(w.data, value);
        break;
      case "token":
        w.fake.edit(w.auth, token);
        break;
      case "passkey":
        savePasskey(w.r.options.configDir, new SoftwarePasskey().record);
        break;
      case "target":
        w.target.binding = "NEW";
        break;
      case "cancel":
        await w.post({ cancel: true });
        break;
      case "expiry":
        w.r.clock.value += 300000;
        break;
      case "signature":
        proof.signature = "";
        break;
      case "extra":
        Object.assign(proof, { mode: "live" });
        break;
      case "entry":
        proof.value = "changed";
        break;
    }
    const reply = await w.post(proof);
    assert.match(
      String(await receipt),
      /^(deposit_invalid|deposit_refused|request_expired|passkey_changed|target_changed|cancelled)$/,
    );
    assert.deepEqual(await w.post(proof), { error: "request_unknown" });
    assert.equal(w.writes().length, 0);
    w.clean(reply);
  });
}
