import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { inspect } from "node:util";
import { tsImport } from "tsx/esm/api";

const { execute, executeCapability, sendAuthorizedProxy, validatePolicy } =
  await tsImport("../src/broker.ts", import.meta.url);
const marker = "{{AGENTSECRET_SECRET}}";

const origin = "https://8.8.8.8";
const read = {
  alias: "FIXTURE",
  description: "offline",
  allowedDomains: ["8.8.8.8"],
  allowedMethods: ["GET"],
  injectionType: "bearer",
};
const write = {
  ...read,
  allowedMethods: ["POST"],
  pathPatterns: ["/store"],
  injectionType: "body_placeholder",
  body_templates: {
    save: {
      body: {
        auth: { value: marker },
        message: "{{slot:text}}",
        options: ["{{slot:count}}", "{{slot:enabled}}"],
      },
      slots: { text: "string", count: "number", enabled: "boolean" },
    },
  },
  response_fields: ["ok"],
};
const slots = { text: '"}, "auth": {}', count: 5, enabled: true };
const store = {
  method: "POST",
  url: origin + "/store",
  body: { template: "save", slots },
};

// Deterministic synthetic values only. Assertions report a boolean or a fixed
// error code, never the response, request, exception or captured console text.
const synthetic = (seed) =>
  createHash("sha256").update(seed).digest("base64url");
const canary = synthetic("broker fixture") + 'é /+"\\$&?';
const fresh = synthetic("unstored fixture");
const bytes = Buffer.from(canary);
const echoes = {
  raw: canary,
  url: encodeURIComponent(canary),
  lowerPercent: encodeURIComponent(canary).replace(/%[A-F0-9]{2}/g, (v) =>
    v.toLowerCase(),
  ),
  fullPercent: bytes.toString("hex").replace(/../g, "%$&"),
  latin1: btoa(canary),
  form: new URLSearchParams({ v: canary }).toString().slice(2),
  base64: bytes.toString("base64"),
  base64url: bytes.toString("base64url"),
  escaped: JSON.stringify(canary).slice(1, -1),
  hex: bytes.toString("hex"),
  upperHex: bytes.toString("hex").toUpperCase(),
  reversed: [...canary].reverse().join(""),
};
const fragments = [fresh, ...Object.values(echoes)].flatMap((value) =>
  Array.from({ length: value.length - 7 }, (_, i) => value.slice(i, i + 8)),
);
function clean(value) {
  const text = inspect(value, {
    depth: null,
    maxStringLength: null,
    maxArrayLength: null,
    showHidden: true,
  });
  assert.equal(
    fragments.some((fragment) => text.includes(fragment)),
    false,
  );
}

function fixture(t, policy = read) {
  const principal = { tenant: "default" };
  const logs = [];
  const audits = [];
  const order = [];
  for (const method of ["error", "warn", "log", "info", "debug", "trace"])
    t.mock.method(console, method, (...args) => logs.push(args));
  t.after(() => {
    clean(logs);
    clean(audits);
  });
  const f = {
    order,
    audits,
    policy,
    requests: 0,
    respond: (_url, _init) => Response.json({ ok: true }),
    persist: async () => true,
  };
  // Literal IP skips DNS. Workers transport calls only the in-memory fixture.
  t.mock.getter(navigator, "userAgent", () => "Cloudflare-Workers");
  t.mock.method(globalThis, "fetch", async (url, init) => {
    f.requests++;
    order.push("dispatch");
    return f.respond(url, init);
  });
  const env = {
    SECRET_FIXTURE: canary,
    SECURITY: {
      getByName: () => ({
        async dispatch(command) {
          if (["execute", "execute_proxy_capability"].includes(command.op))
            return {
              ok: true,
              value: { policy: f.policy, vault: null, principal },
            };
          if (command.op !== "record_audit") throw new Error();
          audits.push(command.event);
          const value = await f.persist();
          order.push(
            command.event.event === "proxy_outcome" ? "outcome" : "audit",
          );
          return { ok: true, value };
        },
      }),
    },
  };
  const ctx = { waitUntil: () => assert.fail("background audit") };
  async function call(options = {}, via = "execute") {
    const params = {
      secret_alias: read.alias,
      url: origin + "/read",
      method: "GET",
      ...options,
    };
    try {
      const result =
        via === "connector"
          ? await sendAuthorizedProxy(
              params,
              { policy: f.policy, vault: null },
              { ...principal, connectorGrantId: "fixture" },
              env,
              (event) => {
                audits.push(event);
                order.push("outcome");
              },
              () => {
                order.push("recheck");
              },
            )
          : via === "capability"
            ? await executeCapability(
                params,
                "aspc1.default." + "a".repeat(32),
                env,
                ctx,
              )
            : await execute(params, principal, undefined, "", env, ctx);
      clean(result);
      return JSON.parse(JSON.stringify(result));
    } catch (error) {
      clean(error);
      const code = error.code;
      if (!code) throw new Error("unexpected broker exception");
      return { error: code };
    }
  }
  return Object.assign(f, { call });
}

test("policies need positive path rules at save and use, including mixed-method reads", async (t) => {
  const f = fixture(t);
  for (const pathPatterns of [undefined, [], ["!/private"]]) {
    for (const policy of [
      { ...read, allowedMethods: ["GET", "POST"] },
      { ...read, allowedMethods: ["HEAD"] },
      { ...write, allowedMethods: ["GET"] },
    ]) {
      f.policy = { ...policy, pathPatterns };
      assert.throws(() => validatePolicy(f.policy), {
        code: "path_policy_required",
      });
      assert.equal((await f.call()).error, "path_policy_required");
    }
  }
  f.policy = write;
  assert.equal(
    (await f.call({ ...store, url: origin + "/denied" })).error,
    "policy_denied",
  );
  assert.equal(f.requests, 0);
});

test("policy validation rejects unsafe templates and response grants", () => {
  assert.deepEqual(JSON.parse(JSON.stringify(validatePolicy(write))), write);
  assert.throws(() => validatePolicy({ ...write, body_templates: undefined }), {
    code: "body_templates_required",
  });
  assert.throws(
    () => validatePolicy({ ...read, body_templates: write.body_templates }),
    { code: "invalid_body_template" },
  );
  for (const template of [
    { body: { a: marker, b: marker }, slots: {} },
    { body: { a: "prefix" + marker }, slots: {} },
    { body: { [marker]: marker }, slots: {} },
    { body: { a: marker, b: "{{slot:other}}" }, slots: {} },
    { body: { a: marker }, slots: { unused: "string" } },
    { body: { a: marker, b: "{{slot:x}}" }, slots: { x: "object" } },
  ])
    assert.throws(
      () => validatePolicy({ ...write, body_templates: { save: template } }),
      { code: "invalid_body_template" },
    );
  for (const response_fields of [
    [],
    null,
    "*",
    ["*"],
    ["access_token"],
    ["password"],
    ["sessionId"],
    ["__proto__"],
    [123],
  ]) {
    assert.throws(() => validatePolicy({ ...read, response_fields }), {
      code: "invalid_response_fields",
    });
  }
});

test("agent placeholders, unknown templates and invalid slots never reach upstream", async (t) => {
  const f = fixture(t, write);
  for (const body of [
    marker,
    { [marker]: 1 },
    { nested: [marker] },
    { template: "save", slots: { ...slots, text: marker } },
  ]) {
    assert.equal(
      (await f.call({ ...store, body })).error,
      "agent_placeholder_forbidden",
    );
  }
  for (const body of [
    {},
    { template: "toString", slots },
    { ...store.body, extra: 1 },
  ])
    assert.equal(
      (await f.call({ ...store, body })).error,
      "body_template_required",
    );
  for (const bad of [
    {},
    { ...slots, extra: 1 },
    { ...slots, count: "1" },
    { ...slots, text: {} },
    { ...slots, enabled: 0 },
  ])
    assert.equal(
      (await f.call({ ...store, body: { template: "save", slots: bad } }))
        .error,
      "invalid_template_slots",
    );
  f.policy = { ...read, allowedMethods: ["POST"], pathPatterns: ["/store"] };
  assert.equal(
    (await f.call({ ...store, body: marker })).error,
    "agent_placeholder_forbidden",
  );
  assert.equal(f.requests, 0);
  assert.equal(f.audits.length, 0);
});

test("a policy template binds typed values and a stored credential cannot be read back", async (t) => {
  const f = fixture(t, validatePolicy(write));
  let stored;
  let correct = false;
  f.respond = (_url, init) => {
    const body = JSON.parse(String(init.body));
    stored = body.auth.value;
    correct =
      stored === canary &&
      body.message === slots.text &&
      body.options[0] === 5 &&
      body.options[1] === true &&
      new Headers(init.headers).get("content-type") === "application/json";
    return Response.json({ ok: true, extra: fresh });
  };
  const result = await f.call({
    ...store,
    headers: { "Content-Type": "text/plain" },
  });
  assert.equal(correct, true);
  assert.deepEqual(result.data, { ok: true });
  f.policy = { ...read, response_fields: ["message"] };
  f.respond = () => Response.json({ message: stored });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  assert.equal(f.requests, 2);
});

test("legacy GET and explicit status_only return no body or headers", async (t) => {
  const f = fixture(t, validatePolicy(read));
  f.respond = () => new Response(fresh, { headers: { etag: fresh } });
  for (const policy of [
    read,
    validatePolicy({ ...read, response_fields: "status_only" }),
  ]) {
    f.policy = policy;
    const result = await f.call();
    assert.equal(result.status, 200);
    assert.equal(result.data, null);
    assert.deepEqual(result.headers, {});
  }
  assert.equal(
    (await f.call({ response_mode: "git" })).error,
    "unsupported_response_mode",
  );
  assert.equal(f.requests, 2);
});

test("response grants select only named scalar fields, including on errors", async (t) => {
  const f = fixture(
    t,
    validatePolicy({
      ...read,
      response_fields: ["id", "ok", "name", "nested", "items", "missing"],
    }),
  );
  f.respond = () =>
    Response.json(
      {
        id: 7,
        ok: false,
        name: "demo",
        nested: { value: fresh },
        items: [fresh],
        extra: fresh,
      },
      { status: 422, headers: { etag: fresh } },
    );
  const result = await f.call();
  assert.equal(result.status, 422);
  assert.deepEqual(result.data, { id: 7, ok: false, name: "demo" });
  assert.deepEqual(result.headers, {});
  f.respond = () => Response.json({ name: fresh });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  f.respond = () =>
    new Response("broken", { headers: { "Content-Type": "application/json" } });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
});

test("full_json returns the nested reply and withholds what looks like a credential", async (t) => {
  const f = fixture(
    t,
    validatePolicy({ ...read, response_fields: "full_json" }),
  );
  const models = [
    {
      id: "6f1c0a52-9d1e-4b7a-8c35-0a2f4be1d977",
      name: "Model A",
      scores: { index: 51.5, coding: null },
      output_tokens_per_second: 90.25,
      price_per_token: { input: 1, output: 2 },
      open: true,
    },
  ];
  f.respond = () => Response.json({ tier: "free", data: models });
  const whole = await f.call();
  assert.deepEqual(JSON.parse(JSON.stringify(whole.data)), {
    tier: "free",
    data: models,
  });
  assert.equal(whole.redactionsCount, 0);
  f.respond = () => Response.json(models);
  assert.equal((await f.call()).data.length, 1);

  // Opaque values cost only themselves, not the rest of the reply.
  f.respond = () =>
    Response.json({
      ok: true,
      note: fresh,
      login: { session_id: "short", scopes: ["a", 1] },
      nested: { password: "hunter2" },
    });
  const partial = await f.call();
  assert.deepEqual(JSON.parse(JSON.stringify(partial.data)), {
    ok: true,
    note: "[REDACTED:HIGH_ENTROPY_TOKEN]",
    login: { session_id: "[REDACTED:CREDENTIAL_FIELD]", scopes: ["a", 1] },
    nested: { password: "[REDACTED:CREDENTIAL_FIELD]" },
  });
  assert.equal(partial.redactionsCount, 3);

  const refused = [
    ...Object.values(echoes).map((echo) => ({ data: [{ deep: echo }] })),
    { data: { [canary]: 1 } },
    { data: ["ghp_" + "a1B2".repeat(9)] },
    "text",
  ];
  for (const body of refused) {
    f.respond = () => Response.json(body);
    assert.equal((await f.call()).error, "unsafe_upstream_response");
  }
  f.respond = () => Response.json({ ok: 1 }, { headers: { etag: canary } });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  f.respond = () =>
    new Response("<p>", { headers: { "Content-Type": "text/html" } });
  assert.equal((await f.call()).error, "unsupported_response_type");
});

for (const [name, echo] of Object.entries(echoes)) {
  test("refuses " + name + " echoes even outside the allowlist", async (t) => {
    const f = fixture(t, { ...read, response_fields: ["answer"] });
    for (const body of [
      { answer: "prefix " + echo },
      { hidden: [{ [echo]: true }] },
    ]) {
      f.respond = () => Response.json(body);
      assert.equal((await f.call()).error, "unsafe_upstream_response");
    }
    f.respond = () => new Response(echo);
    f.policy = read;
    assert.equal((await f.call()).error, "unsafe_upstream_response");
    assert.equal(f.requests, 3);
  });
}

test("header echoes, query and basic authentication copies and transport errors fail safely", async (t) => {
  const f = fixture(t);
  f.respond = () =>
    Response.json({ ok: true }, { headers: { "x-extra": echoes.hex } });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  f.policy = {
    ...read,
    injectionType: "query_param",
    queryParamName: "access",
  };
  f.respond = (url) => Response.json({ url });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  f.policy = { ...read, injectionType: "basic", username: "fixture" };
  f.respond = (_, init) =>
    Response.json({
      copy: new Headers(init.headers).get("authorization")?.slice(6),
    });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  f.respond = () => {
    throw new Error(canary);
  };
  assert.equal((await f.call()).error, "upstream_unavailable");
});

test("token minting, exchange and session routes are denied before dispatch", async (t) => {
  const f = fixture(t, {
    ...read,
    allowedMethods: ["GET", "POST"],
    pathPatterns: ["/**"],
  });
  for (const path of [
    "/accounts/123/tokens",
    "/oauth/%74oken",
    "/v2/token-exchange",
    "/exchange",
    "/auth/SESSION",
    "/auth/createSession",
    "/auth/refresh",
    "/rpc?Action=AssumeRole",
    "/api?grant_type=refresh_token",
  ]) {
    assert.equal(
      (await f.call({ url: origin + path, method: "POST" })).error,
      "credential_endpoint_forbidden",
    );
  }
  assert.equal(f.requests, 0);
});

for (const via of ["execute", "capability", "connector"]) {
  test(
    via + " requires durable audit acknowledgement before dispatch",
    async (t) => {
      const f = fixture(t);
      for (const failure of [
        async () => {
          throw new Error(canary);
        },
        async () => false,
        async () => undefined,
      ]) {
        f.persist = failure;
        // A flag in the caller's input cannot stand in for authority storage.
        assert.equal(
          (await f.call({ intentRecorded: true }, via)).error,
          "audit_unavailable",
        );
        assert.equal(f.requests, 0);
      }
      f.order.length = 0;
      f.persist = async () => {
        await new Promise((resolve) => setImmediate(resolve));
        return true;
      };
      assert.equal(
        (await f.call({ url: origin + "/read?private=omitted" }, via)).status,
        200,
      );
      assert.deepEqual(
        f.order,
        via === "connector"
          ? ["audit", "recheck", "dispatch", "outcome"]
          : ["audit", "dispatch", "outcome"],
      );
      assert.equal(f.audits.length, 5);
      assert.equal(JSON.stringify(f.audits).includes("private"), false);
      assert.equal(f.audits[3].event, "proxy_intent");
      assert.equal(f.audits[4].event, "proxy_outcome");
      assert.equal(f.audits[4].status, 200);
      if (via !== "connector") {
        f.policy = { ...read, response_fields: ["ok"] };
        f.respond = () =>
          Response.json({ ok: true, hidden: fresh }, { status: 422 });
        for (const failure of [false, undefined, new Error(canary)]) {
          f.persist = async () => {
            if (f.audits.at(-1).event === "proxy_intent") return true;
            if (failure instanceof Error) throw failure;
            return failure;
          };
          assert.deepEqual(await f.call({}, via), {
            error: "audit_unavailable",
          });
          assert.equal(f.audits.at(-1).status, 422);
        }
        assert.equal(f.requests, 4);
      }
    },
  );
}

test("redirects, empty bodies and non-JSON media cannot return granted fields", async (t) => {
  const f = fixture(t, { ...read, response_fields: ["id"] });
  f.respond = () =>
    new Response(null, {
      status: 302,
      headers: { location: origin + "/" + fresh },
    });
  const redirect = await f.call();
  assert.equal(redirect.redirectBlocked, true);
  assert.equal(redirect.data, null);
  assert.equal(f.requests, 1);
  f.respond = () =>
    new Response(null, {
      status: 302,
      headers: { location: origin + "/" + echoes.hex },
    });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  f.respond = () => new Response(null, { status: 204 });
  assert.equal((await f.call()).data, null);
  f.respond = () => new Response('{"id":1}');
  assert.equal((await f.call()).error, "unsupported_response_type");
  f.respond = () =>
    new Response('{"id":1}', {
      headers: { "Content-Type": "application/vnd.api+json" },
    });
  assert.deepEqual((await f.call()).data, { id: 1 });
});

test("bare JSON POSTs remain usable with header injection and a positive path rule", async (t) => {
  const f = fixture(
    t,
    validatePolicy({
      ...read,
      allowedMethods: ["POST"],
      pathPatterns: ["/store"],
      response_fields: ["ok"],
    }),
  );
  f.respond = (_, init) =>
    Response.json({
      ok:
        new Headers(init.headers).get("Authorization") === "Bearer " + canary &&
        JSON.parse(init.body).message === "hello",
    });
  assert.deepEqual(
    (await f.call({ ...store, body: { message: "hello" } })).data,
    { ok: true },
  );
});

test("overdeep responses and decoded JSON escapes fail closed", async (t) => {
  const f = fixture(t, { ...read, response_fields: ["answer"] });
  f.respond = () =>
    Response.json({
      answer: "ok",
      nested: Array.from({ length: 70 }).reduce((value) => [value], "deep"),
    });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
  f.respond = () =>
    new Response(JSON.stringify({ answer: canary }).replace("é", "\\u00e9"), {
      headers: { "Content-Type": "application/json" },
    });
  assert.equal((await f.call()).error, "unsafe_upstream_response");
});
